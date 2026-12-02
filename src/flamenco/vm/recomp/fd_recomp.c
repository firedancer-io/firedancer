#define _GNU_SOURCE
#include "fd_recomp.h"
#include "fd_recomp_ir.h"
#include "fd_recomp_x86.h"
#include "../fd_vm_private.h"
#include "../syscall/fd_vm_syscall.h"
#include "../../runtime/tests/fd_dump_pb.h"
#include "../../../ballet/murmur3/fd_murmur3.h"

#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>

/* Multi-program direct-mapped fast TB jump cache entry (32 bytes, accessed inline by x86) */
typedef struct __attribute__((aligned(32))) fd_recomp_jmp_cache_entry {
  uint64_t      pc;
  uint8_t *     code;
  uint64_t      prog_key;
  uint64_t      _pad;
} fd_recomp_jmp_cache_entry_t;

FD_STATIC_ASSERT( sizeof(fd_recomp_jmp_cache_entry_t) == 32UL, jmp_cache_entry_sz );
FD_STATIC_ASSERT( offsetof(fd_recomp_jmp_cache_entry_t, pc)       ==  0UL, jmp_cache_pc_off );
FD_STATIC_ASSERT( offsetof(fd_recomp_jmp_cache_entry_t, code)     ==  8UL, jmp_cache_code_off );
FD_STATIC_ASSERT( offsetof(fd_recomp_jmp_cache_entry_t, prog_key) == 16UL, jmp_cache_key_off );
FD_STATIC_ASSERT( sizeof(fd_vm_shadow_t) == 48UL, vm_shadow_sz );

/* Runtime bridge struct passed on-stack to trampoline_enter (100% CPI-reentrant!) */
typedef struct fd_recomp_rt {
  fd_recomp_jmp_cache_entry_t * jmp_cache;
  uint64_t prog_key;
  uint32_t exit_kind;
  uint32_t exit_fault;
  uint32_t exit_insns;
  uint32_t exit_tb_idx;
  uint32_t exit_slot;
  uint32_t _pad;
  uint64_t exit_pc;

  ulong (* fn_mmu_ld    )( fd_vm_t * vm, ulong vaddr, ulong sz );
  ulong (* fn_mmu_st    )( fd_vm_t * vm, ulong vaddr, ulong sz );
  void  (* fn_stack_grow)( fd_vm_t * vm );
  uint  (* fn_syscall   )( fd_vm_t * vm, uint hash );
} fd_recomp_rt_t;

/* Translation Block descriptor (keyed by text + prog_sig + pc) */
typedef struct fd_recomp_tb {
  ulong const * text;
  uint64_t      prog_sig;
  uint64_t      pc;
  uint64_t      exit_pc[2];
  uint8_t *     code;
  uint8_t *     jmp_patch[2];
  uint32_t      code_sz;
  uint32_t      ic_cnt;
  uint8_t       chained_mask;
  uint8_t       allow_stack_fast;
  uint32_t      next_hash; /* 0 = end of chain, else tb_idx + 1 */
} fd_recomp_tb_t;

/* Tier-0 -> Tier-1 per-program heat tracker (direct-mapped, zero alloc) */
#define FD_RECOMP_HEAT_SZ (4096U)
typedef struct fd_recomp_heat_entry {
  uint64_t prog_key;
  uint64_t cum_cu;
} fd_recomp_heat_entry_t;

struct fd_recomp {
  uint8_t * code_buf;
  ulong     code_cap;
  ulong     meta_cap;
  uint32_t  stubs_end;
  uint32_t  code_pos;

  fd_recomp_x86_layout_t lay;
  fd_recomp_x86_stubs_t  stubs;

  /* Active CPI nesting depth (never flush while active_depth > 0!) */
  uint32_t active_depth;

  /* Syscall feature-gate mask currently baked into cached V0 TBs */
  uint32_t cached_syscall_set;
  int      has_syscall_set;

  /* Tier-0 -> Tier-1 promotion threshold in cumulative CUs (0 = immediate JIT) */
  ulong    heat_threshold;

  /* TB store & lookup tables (single anonymous mmap, zero-sentinel initialized) */
  uint32_t                   tb_cnt;
  fd_recomp_tb_t *              tbs;
  uint32_t *                 tb_hash; /* 0 = empty, else tb_idx + 1 */
  fd_recomp_jmp_cache_entry_t * jmp_cache;
  fd_recomp_heat_entry_t        heat[ FD_RECOMP_HEAT_SZ ];

  /* Reusable translation scratch buffer (only used during compilation, never re-entered) */
  fd_recomp_ir_t ir_scratch;

  /* Statistics */
  fd_recomp_stats_t stats;
};

/* --- Normal-ABI C helper wrappers (shield preserve_most / inline helpers) --- */

static ulong
fd_recomp_helper_mmu_ld_slow( fd_vm_t * vm, ulong vaddr, ulong sz ) {
  return fd_vm_mem_haddr_ld_slow( vm, vaddr, sz );
}

static ulong
fd_recomp_helper_mmu_st_slow( fd_vm_t * vm, ulong vaddr, ulong sz ) {
  return fd_vm_mem_haddr_st_slow( vm, vaddr, sz );
}

static void
fd_recomp_helper_stack_grow( fd_vm_t * vm ) {
  fd_vm_stack_grow( vm, (vm->frame_cnt + 1UL) * FD_VM_STACK_FRAME_SZ );
}

static uint
fd_recomp_helper_syscall( fd_vm_t * vm, uint hash ) {
  fd_vm_syscall_t const * syscall = fd_vm_syscall_query( hash, vm->syscall_set );
  if( FD_UNLIKELY( !syscall ) ) {
    return FD_RECOMP_FAULT_UNSUP_INSN;
  }

  ulong _ic_save = vm->ic;
  ulong _fc_save = vm->frame_cnt;
  ulong cu_in    = vm->cu;

  if( FD_UNLIKELY( vm->dump_syscall_to_pb ) ) {
    fd_dump_vm_syscall_to_protobuf( vm, syscall->name );
  }

  int err = syscall->func( vm, vm->reg[1], vm->reg[2], vm->reg[3], vm->reg[4], vm->reg[5] );
  vm->ic        = _ic_save;
  vm->frame_cnt = _fc_save;

  ulong cu_req = vm->cu;
  ulong cu_out = fd_ulong_min( cu_req, cu_in );
  if( FD_UNLIKELY( err ) ) {
    if( err == FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED ) cu_out = 0UL;
    vm->cu = cu_out;
    FD_VM_TEST_ERR_EXISTS( vm );
    return FD_RECOMP_FAULT_SYSCALL;
  }
  vm->cu = cu_out;
  return FD_RECOMP_FAULT_NONE;
}

static int
recomp_v0_resolve_call( void const * ctx, uint32_t imm, uint64_t * out_target_pc ) {
  fd_vm_t const * vm = (fd_vm_t const *)ctx;
  fd_vm_syscall_t const * syscall = fd_vm_syscall_query( imm, vm->syscall_set );
  if( syscall ) return 0; /* syscall */

  ulong target_pc;
  if( FD_UNLIKELY( imm == 0x71e3cf81U ) ) { /* "entrypoint" */
    target_pc = vm->entry_pc;
  } else {
    target_pc = (ulong)fd_pchash_inverse( imm );
    if( FD_UNLIKELY( target_pc >= vm->text_cnt || !fd_sbpf_calldests_test( vm->calldests, target_pc ) ) ) {
      return -1; /* sigillbr */
    }
  }
  *out_target_pc = target_pc;
  return 1; /* local call */
}

static int
recomp_fault_to_vm_err( uint fault, fd_vm_t const * vm ) {
  switch( fault ) {
  case FD_RECOMP_FAULT_NONE:             return FD_VM_SUCCESS;
  case FD_RECOMP_FAULT_DIV_ZERO:         return FD_VM_ERR_EBPF_DIVIDE_BY_ZERO;
  case FD_RECOMP_FAULT_INVALID_INSN:     return FD_VM_ERR_EBPF_INVALID_INSTRUCTION;
  case FD_RECOMP_FAULT_UNSUP_INSN:       return FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
  case FD_RECOMP_FAULT_EXEC_OVERRUN:     return FD_VM_ERR_EBPF_EXECUTION_OVERRUN;
  case FD_RECOMP_FAULT_CALL_DEPTH:       return FD_VM_ERR_EBPF_CALL_DEPTH_EXCEEDED;
  case FD_RECOMP_FAULT_CALL_OUTSIDE_TEXT:return FD_VM_ERR_EBPF_CALL_OUTSIDE_TEXT_SEGMENT;
  case FD_RECOMP_FAULT_EXCEEDED_CU:      return FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS;
  case FD_RECOMP_FAULT_ACCESS_VIOLATION: return fd_vm_generate_access_violation( vm->segv_vaddr, vm->sbpf_version );
  case FD_RECOMP_FAULT_SYSCALL:          return FD_VM_ERR_EBPF_SYSCALL_ERROR;
  default:                            return FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
  }
}

/* Populate layout offsets from real C structs */
static void
recomp_init_layout( fd_recomp_x86_layout_t * lay ) {
  lay->vm_reg_off          = (int32_t)offsetof( fd_vm_t, reg );
  lay->vm_pc_off           = (int32_t)offsetof( fd_vm_t, pc );
  lay->vm_ic_off           = (int32_t)offsetof( fd_vm_t, ic );
  lay->vm_cu_off           = (int32_t)offsetof( fd_vm_t, cu );
  lay->vm_frame_cnt_off    = (int32_t)offsetof( fd_vm_t, frame_cnt );
  lay->vm_stack_clean_off  = (int32_t)offsetof( fd_vm_t, stack_clean );
  lay->vm_text_ptr_off     = (int32_t)offsetof( fd_vm_t, text );
  lay->vm_text_cnt_off     = (int32_t)offsetof( fd_vm_t, text_cnt );
  lay->vm_text_off_off     = (int32_t)offsetof( fd_vm_t, text_off );
  lay->vm_region_haddr_off = (int32_t)offsetof( fd_vm_t, region_haddr );
  lay->vm_region_ld_sz_off = (int32_t)offsetof( fd_vm_t, region_ld_sz );
  lay->vm_region_st_sz_off = (int32_t)offsetof( fd_vm_t, region_st_sz );
  lay->vm_region_voff_off  = (int32_t)offsetof( fd_vm_t, region_voff );
  lay->vm_shadow_off       = (int32_t)offsetof( fd_vm_t, shadow );
  lay->vm_stack_off        = (int32_t)offsetof( fd_vm_t, stack );

  lay->rt_jmp_cache_off     = (int32_t)offsetof( fd_recomp_rt_t, jmp_cache );
  lay->rt_prog_key_off      = (int32_t)offsetof( fd_recomp_rt_t, prog_key );
  lay->rt_exit_kind_off     = (int32_t)offsetof( fd_recomp_rt_t, exit_kind );
  lay->rt_exit_fault_off    = (int32_t)offsetof( fd_recomp_rt_t, exit_fault );
  lay->rt_exit_insns_off    = (int32_t)offsetof( fd_recomp_rt_t, exit_insns );
  lay->rt_exit_pc_off       = (int32_t)offsetof( fd_recomp_rt_t, exit_pc );
  lay->rt_exit_tb_idx_off   = (int32_t)offsetof( fd_recomp_rt_t, exit_tb_idx );
  lay->rt_exit_slot_off     = (int32_t)offsetof( fd_recomp_rt_t, exit_slot );
  lay->rt_fn_mmu_ld_off     = (int32_t)offsetof( fd_recomp_rt_t, fn_mmu_ld );
  lay->rt_fn_mmu_st_off     = (int32_t)offsetof( fd_recomp_rt_t, fn_mmu_st );
  lay->rt_fn_stack_grow_off = (int32_t)offsetof( fd_recomp_rt_t, fn_stack_grow );
  lay->rt_fn_syscall_off    = (int32_t)offsetof( fd_recomp_rt_t, fn_syscall );
}

void
fd_recomp_flush( fd_recomp_t * recomp ) {
  if( !recomp ) return;
  if( recomp->tb_cnt > 0U ) {
    memset( recomp->tb_hash, 0, (ulong)FD_RECOMP_TB_HASH_SZ * sizeof(uint32_t) );
    memset( recomp->jmp_cache, 0, (ulong)FD_RECOMP_JMP_CACHE_SZ * sizeof(fd_recomp_jmp_cache_entry_t) );
  }
  recomp->code_pos = recomp->stubs_end;
  recomp->tb_cnt   = 0U;
  recomp->stats.cache_flush_cnt++;
  recomp->stats.code_bytes_used = recomp->code_pos;
}

void
fd_recomp_set_heat_threshold( fd_recomp_t * recomp, ulong cu_threshold ) {
  if( recomp ) recomp->heat_threshold = cu_threshold;
}

fd_recomp_t *
fd_recomp_new( ulong code_cap ) {
  if( !code_cap ) code_cap = FD_RECOMP_DEFAULT_CODE_CAP;
  if( code_cap < 65536UL ) code_cap = 65536UL;
  if( code_cap > (1UL << 30) ) code_cap = (1UL << 30);

  /* Pack fd_recomp_t + jmp_cache + tb_hash + tbs into a single anonymous mmap:
     - 4096-byte page aligned (satisfies 32-byte jmp_cache alignment under UBSan)
     - Zero-initialized lazily by the kernel (zero resident pages touched until used)
     - Zero libc heap allocations inside sandboxed tiles */
  ulong off_recomp   = 0UL;
  ulong off_jc    = (sizeof(fd_recomp_t) + 63UL) & ~63UL;
  ulong off_hash  = off_jc + (ulong)FD_RECOMP_JMP_CACHE_SZ * sizeof(fd_recomp_jmp_cache_entry_t);
  ulong off_tbs   = (off_hash + (ulong)FD_RECOMP_TB_HASH_SZ * sizeof(uint32_t) + 63UL) & ~63UL;
  ulong meta_cap  = (off_tbs + (ulong)FD_RECOMP_MAX_TBS * sizeof(fd_recomp_tb_t) + 4095UL) & ~4095UL;

  void * meta = mmap( NULL, meta_cap, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  if( meta == MAP_FAILED ) return NULL;

  void * mem = mmap( NULL, code_cap, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  if( mem == MAP_FAILED ) {
    munmap( meta, meta_cap );
    return NULL;
  }
#ifdef MADV_HUGEPAGE
  (void)madvise( mem, code_cap, MADV_HUGEPAGE );
#endif

  uint8_t * base = (uint8_t *)meta;
  fd_recomp_t * recomp = (fd_recomp_t *)(void *)(base + off_recomp);
  recomp->meta_cap  = meta_cap;
  recomp->jmp_cache = (fd_recomp_jmp_cache_entry_t *)(void *)(base + off_jc);
  recomp->tb_hash   = (uint32_t *)(void *)(base + off_hash);
  recomp->tbs       = (fd_recomp_tb_t *)(void *)(base + off_tbs);
  recomp->code_buf  = (uint8_t *)mem;
  recomp->code_cap  = code_cap;
  recomp_init_layout( &recomp->lay );

  fd_recomp_emit_t e;
  e.buf      = recomp->code_buf;
  e.pos      = 0U;
  e.cap      = (uint32_t)recomp->code_cap;
  e.overflow = 0;

  if( fd_recomp_x86_emit_stubs( &e, &recomp->lay, &recomp->stubs ) != 0 ) {
    munmap( recomp->code_buf, recomp->code_cap );
    munmap( meta, meta_cap );
    return NULL;
  }

  /* 16-byte align start of TB region; tb_hash & jmp_cache are already zeroed by mmap! */
  recomp->stubs_end = (e.pos + 15U) & ~15U;
  recomp->code_pos  = recomp->stubs_end;
  recomp->stats.code_bytes_used = recomp->code_pos;
  return recomp;
}

void
fd_recomp_delete( fd_recomp_t * recomp ) {
  if( !recomp ) return;
  uint8_t * code_buf = recomp->code_buf;
  ulong     code_cap = recomp->code_cap;
  ulong     meta_cap = recomp->meta_cap;
  if( code_buf ) munmap( code_buf, code_cap );
  munmap( recomp, meta_cap );
}

void
fd_recomp_stats_query( fd_recomp_t const * recomp, fd_recomp_stats_t * out ) {
  if( !recomp || !out ) return;
  *out = recomp->stats;
  out->code_bytes_used = recomp->code_pos;
}

/* --- Multi-program TB lookup & on-the-fly translation --- */

static inline uint64_t
recomp_prog_sig_content( fd_vm_t const * vm ) {
  uint64_t seed = (vm->text_cnt * 0x9E3779B97F4A7C15ULL)
                ^ ((uint64_t)vm->sbpf_version << 56)
                ^ (vm->entry_pc << 32)
                ^ (vm->text_off << 16);
  uint64_t h = (vm->text && vm->text_cnt > 0UL)
             ? fd_hash( seed, vm->text, vm->text_cnt * sizeof(ulong) )
             : fd_recomp_mix64_bijective( seed ? seed : 1ULL );
  if( vm->calldests ) {
    ulong word_cnt = fd_sbpf_calldests_private_hdr_from_set_const( vm->calldests )->word_cnt;
    h = fd_hash( h ^ (word_cnt * 0xBF58476D1CE4E5B9ULL), vm->calldests, word_cnt * sizeof(ulong) );
  }
  /* Clear top 2 bits so content-hash keys live in a disjoint space from prog_rev keys */
  h &= 0x3FFFFFFFFFFFFFFFULL;
  return h ? h : 1ULL;
}

static inline uint32_t
tb_hash_key( ulong const * text, uint64_t pc ) {
  uint64_t h = (((uint64_t)(uintptr_t)text >> 3) * 0xBF58476D1CE4E5B9ULL)
             ^ (pc * 0x9E3779B97F4A7C15ULL);
  return (uint32_t)((h >> (64U - 20U)) & (FD_RECOMP_TB_HASH_SZ - 1U));
}

static inline uint32_t
jmp_cache_slot( uint64_t prog_key, uint64_t pc ) {
  return (uint32_t)((prog_key ^ pc) & (FD_RECOMP_JMP_CACHE_SZ - 1U));
}

static int32_t
recomp_tb_lookup( fd_recomp_t const * recomp,
               ulong const *    text,
               uint64_t         prog_sig,
               uint64_t         pc,
               uint8_t          allow_stack_fast ) {
  uint32_t ent = recomp->tb_hash[ tb_hash_key( text, pc ) ];
  while( ent != 0U ) {
    uint32_t idx = ent - 1U;
    fd_recomp_tb_t const * tb = &recomp->tbs[ idx ];
    if( tb->pc == pc && tb->text == text && tb->prog_sig == prog_sig &&
        tb->allow_stack_fast == allow_stack_fast ) {
      return (int32_t)idx;
    }
    ent = tb->next_hash;
  }
  return -1;
}

static int32_t
recomp_tb_find_or_compile( fd_recomp_t *      recomp,
                        fd_vm_t const * vm,
                        uint64_t        prog_sig,
                        uint64_t        prog_key,
                        uint64_t        pc,
                        int             allow_stack_fast ) {
  ulong const * text = vm->text;
  int32_t idx = recomp_tb_lookup( recomp, text, prog_sig, pc, (uint8_t)allow_stack_fast );
  if( FD_LIKELY( idx >= 0 ) ) {
    uint32_t slot = jmp_cache_slot( prog_key, pc );
    recomp->jmp_cache[ slot ].pc       = pc;
    recomp->jmp_cache[ slot ].code     = recomp->tbs[ idx ].code;
    recomp->jmp_cache[ slot ].prog_key = prog_key;
    return idx;
  }

  /* Flush cache if TB pool or code cache is nearly full — ONLY when active_depth == 1
     (Wait: never flush if a parent TB is active on the native stack!) */
  if( FD_UNLIKELY( recomp->tb_cnt >= FD_RECOMP_MAX_TBS ||
                   (ulong)recomp->code_pos + 32768UL >= recomp->code_cap ) ) {
    if( recomp->active_depth > 1U ) return -1; /* parent CPI active: safe interpreter fallback */
    fd_recomp_flush( recomp );
  }

  /* 1. Frontend: sBPFv0 / sBPFv3 -> RECOMP IR */
  int is_v0 = (vm->sbpf_version == FD_SBPF_V0);
  fd_recomp_translate_tb_ex( text, vm->text_cnt, pc, allow_stack_fast,
                          is_v0, is_v0 ? recomp_v0_resolve_call : NULL, vm,
                          &recomp->ir_scratch );

  /* 2. Middle-end: RECOMP IR optimization */
  fd_recomp_opt_tb( &recomp->ir_scratch );

  /* 3. Backend: RECOMP IR -> x86_64 machine code */
  uint32_t aligned_pos = (recomp->code_pos + 15U) & ~15U;
  fd_recomp_emit_t e;
  e.buf      = recomp->code_buf;
  e.pos      = aligned_pos;
  e.cap      = (uint32_t)recomp->code_cap;
  e.overflow = 0;

  uint32_t new_idx = recomp->tb_cnt;
  fd_recomp_tb_emit_info_t info;
  if( FD_UNLIKELY( fd_recomp_x86_emit_tb( &e, &recomp->ir_scratch, new_idx, &recomp->lay, &recomp->stubs, &info ) != 0 ) ) {
    if( recomp->active_depth > 1U ) return -1;
    fd_recomp_flush( recomp );
    aligned_pos = (recomp->code_pos + 15U) & ~15U;
    e.pos       = aligned_pos;
    e.overflow  = 0;
    new_idx     = recomp->tb_cnt;
    if( fd_recomp_x86_emit_tb( &e, &recomp->ir_scratch, new_idx, &recomp->lay, &recomp->stubs, &info ) != 0 ) {
      return -1;
    }
  }

  fd_recomp_tb_t * tb     = &recomp->tbs[ new_idx ];
  tb->text             = text;
  tb->prog_sig         = prog_sig;
  tb->pc               = pc;
  tb->exit_pc[0]       = recomp->ir_scratch.exit_pc[0];
  tb->exit_pc[1]       = recomp->ir_scratch.exit_pc[1];
  tb->code             = recomp->code_buf + aligned_pos;
  tb->code_sz          = info.code_sz;
  tb->ic_cnt           = recomp->ir_scratch.ic_cnt;
  tb->jmp_patch[0]     = (info.jmp_patch_off[0] != UINT32_MAX) ? (tb->code + info.jmp_patch_off[0]) : NULL;
  tb->jmp_patch[1]     = (info.jmp_patch_off[1] != UINT32_MAX) ? (tb->code + info.jmp_patch_off[1]) : NULL;
  tb->chained_mask     = 0U;
  tb->allow_stack_fast = (uint8_t)allow_stack_fast;

  uint32_t h    = tb_hash_key( text, pc );
  tb->next_hash = recomp->tb_hash[ h ];
  recomp->tb_hash[ h ] = new_idx + 1U;

  recomp->tb_cnt   = new_idx + 1U;
  recomp->code_pos = e.pos;

  uint32_t slot = jmp_cache_slot( prog_key, pc );
  recomp->jmp_cache[ slot ].pc       = pc;
  recomp->jmp_cache[ slot ].code     = tb->code;
  recomp->jmp_cache[ slot ].prog_key = prog_key;

  recomp->stats.tb_compiled_cnt++;
  recomp->stats.code_bytes_used = recomp->code_pos;
  return (int32_t)new_idx;
}

typedef uint32_t (* fd_recomp_trampoline_fn_t)( fd_vm_t * vm, uint8_t * tb_code, fd_recomp_rt_t * rt );

#if defined(__clang__)
__attribute__((no_sanitize("function")))
#endif
static inline uint32_t
call_trampoline( uint8_t * trampoline, fd_vm_t * vm, uint8_t * tb_code, fd_recomp_rt_t * rt ) {
  fd_recomp_trampoline_fn_t fn = (fd_recomp_trampoline_fn_t)(uintptr_t)trampoline;
  return fn( vm, tb_code, rt );
}

int
fd_recomp_exec_rev( fd_recomp_t * recomp, fd_vm_t * vm, ulong prog_rev ) {
  /* Fallback to interpreter for unsupported sBPF versions (v1/v2) or traced execution */
  if( FD_UNLIKELY( !recomp ||
                   (vm->sbpf_version != FD_SBPF_V0 && vm->sbpf_version != FD_SBPF_V3) ||
                   vm->trace != NULL ) ) {
    return fd_vm_exec( vm );
  }

  /* Verify canonical stack pointer invariant:
       r10 == FD_VM_MEM_MAP_STACK_REGION_START + (frame_cnt + 1) * 4096
     and stack_frame_sz == 4096.  True for all fd_vm_init()'d sBPFv0 & sBPFv3 VMs! */
  int allow_stack_fast = (vm->stack_frame_sz == FD_VM_STACK_FRAME_SZ) &&
                         (vm->frame_cnt < FD_VM_STACK_FRAME_MAX) &&
                         (vm->reg[10] == FD_VM_MEM_MAP_STACK_REGION_START +
                                         (vm->frame_cnt + 1UL) * FD_VM_STACK_FRAME_SZ);

  /* Key TBs and jmp_cache entries by an immutable bijective 64-bit program
     revision when provided (e.g. progcache (rec_idx, generation)), or a full
     content hash over text + calldests when prog_rev == 0.
     Bit 63 encodes allow_stack_fast; bit 62 separates rev keys (1) from
     content-hash keys (0).  recomp_mix64_bijective preserves injectivity and
     maps non-zero -> non-zero (0 is the empty jmp_cache sentinel). */
  uint64_t prog_sig;
  if( FD_LIKELY( prog_rev != 0ULL ) ) {
    prog_sig = fd_recomp_prog_sig_rev( prog_rev, allow_stack_fast );
  } else {
    prog_sig = fd_recomp_prog_sig_from_hash( recomp_prog_sig_content( vm ), allow_stack_fast );
  }
  uint64_t prog_key = fd_recomp_mix64_bijective( prog_sig );

  /* Tier-0 -> Tier-1 heat gate: keep cold / short-lived programs in the interpreter
     so we only spend JIT compile time & i-cache on hot programs! */
  if( recomp->heat_threshold ) {
    uint32_t hi = (uint32_t)(prog_key >> (64U - 12U));
    fd_recomp_heat_entry_t * he = &recomp->heat[ hi ];
    if( he->prog_key != prog_key || he->cum_cu < recomp->heat_threshold ) {
      ulong cu_before = vm->cu;
      int err = fd_vm_exec( vm );
      ulong spent = (cu_before >= vm->cu) ? (cu_before - vm->cu) : 0UL;
      if( he->prog_key != prog_key ) {
        he->prog_key = prog_key;
        he->cum_cu   = spent;
      } else {
        he->cum_cu += spent;
      }
      return err;
    }
  }

  /* Proactive top-level housekeeping (only when no parent TB is on the native stack) */
  if( recomp->active_depth == 0U ) {
    if( FD_UNLIKELY( (recomp->has_syscall_set && recomp->cached_syscall_set != vm->syscall_set) ||
                     recomp->tb_cnt >= (FD_RECOMP_MAX_TBS - 8192U) ||
                     (ulong)recomp->code_pos + (2UL << 20) >= recomp->code_cap ) ) {
      fd_recomp_flush( recomp );
    }
    recomp->cached_syscall_set = vm->syscall_set;
    recomp->has_syscall_set    = 1;
  } else if( FD_UNLIKELY( recomp->cached_syscall_set != vm->syscall_set ) ) {
    return fd_vm_exec( vm );
  }

  /* Stack-local rt bridge makes fd_recomp_exec 100% re-entrant across nested CPIs! */
  fd_recomp_rt_t rt;
  rt.jmp_cache     = recomp->jmp_cache;
  rt.prog_key      = prog_key;
  rt.fn_mmu_ld     = fd_recomp_helper_mmu_ld_slow;
  rt.fn_mmu_st     = fd_recomp_helper_mmu_st_slow;
  rt.fn_stack_grow = fd_recomp_helper_stack_grow;
  rt.fn_syscall    = fd_recomp_helper_syscall;

  recomp->active_depth++;

  uint64_t next_pc   = vm->pc;
  int32_t  prev_tb   = -1;
  uint32_t prev_slot = 0U;
  int      ret       = FD_VM_SUCCESS;

  for(;;) {
    uint32_t flush_before = (uint32_t)recomp->stats.cache_flush_cnt;
    int32_t tb_idx = recomp_tb_find_or_compile( recomp, vm, prog_sig, prog_key, next_pc, allow_stack_fast );
    if( FD_UNLIKELY( tb_idx < 0 ) ) {
      vm->pc = next_pc;
      recomp->active_depth--;
      return fd_vm_exec( vm );
    }

    /* Direct TB Chaining: patch prev_tb's exit jump directly to tbs[tb_idx].code! */
    if( prev_tb >= 0 && (uint32_t)recomp->stats.cache_flush_cnt == flush_before ) {
      fd_recomp_tb_t * ptb = &recomp->tbs[ prev_tb ];
      if( prev_slot < 2U && ptb->jmp_patch[ prev_slot ] && !(ptb->chained_mask & (1U << prev_slot)) ) {
        if( fd_recomp_x86_patch_rel32( ptb->jmp_patch[ prev_slot ], recomp->tbs[ tb_idx ].code ) == 0 ) {
          ptb->chained_mask |= (uint8_t)(1U << prev_slot);
          recomp->stats.tb_chain_cnt++;
        }
      }
    }

    recomp->stats.trampoline_entry_cnt++;
    uint32_t exit_kind = call_trampoline( recomp->stubs.trampoline_enter, vm, recomp->tbs[ tb_idx ].code, &rt );

    if( FD_LIKELY( exit_kind == FD_RECOMP_EXIT_HALT ) ) {
      ret = FD_VM_SUCCESS;
      break;
    }

    if( exit_kind == FD_RECOMP_EXIT_CHAIN ) {
      uint32_t from_tb = rt.exit_tb_idx;
      uint32_t slot    = rt.exit_slot;
      if( FD_UNLIKELY( from_tb >= recomp->tb_cnt || slot >= 2U ) ) {
        ret = FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
        break;
      }
      prev_tb   = (int32_t)from_tb;
      prev_slot = slot;
      next_pc   = recomp->tbs[ from_tb ].exit_pc[ slot ];
      continue;
    }

    if( exit_kind == FD_RECOMP_EXIT_INDIRECT ) {
      prev_tb = -1;
      next_pc = vm->pc;
      continue;
    }

    if( FD_UNLIKELY( exit_kind == FD_RECOMP_EXIT_INTERP ) ) {
      /* Remaining CU is below this TB's cutoff: hand off to the interpreter
         before executing any instruction of this TB so exact dispatch-cutoff
         semantics (pc, ic, cu, registers, stores, faults) match fd_vm_exec. */
      recomp->active_depth--;
      return fd_vm_exec( vm );
    }

    /* FD_RECOMP_EXIT_FAULT */
    ret = recomp_fault_to_vm_err( rt.exit_fault, vm );
    break;
  }

  recomp->active_depth--;
  return ret;
}

int
fd_recomp_exec( fd_recomp_t * recomp, fd_vm_t * vm ) {
  return fd_recomp_exec_rev( recomp, vm, 0ULL );
}
