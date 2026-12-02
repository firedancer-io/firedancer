#ifndef HEADER_fd_src_flamenco_vm_recomp_fd_recomp_x86_h
#define HEADER_fd_src_flamenco_vm_recomp_fd_recomp_x86_h

/* Verification-friendly x86_64 code emitter and RECOMP backend.

   Standalone (no Firedancer runtime dependencies) so CBMC can verify
   the actual x86_64 machine-code encoding and lowering directly! */

#include "fd_recomp_ir.h"
#include "fd_recomp_idiv.h"

/* x86_64 GPR encodings */
enum {
  X86_RAX = 0,  X86_RCX = 1,  X86_RDX = 2,  X86_RBX = 3,
  X86_RSP = 4,  X86_RBP = 5,  X86_RSI = 6,  X86_RDI = 7,
  X86_R8  = 8,  X86_R9  = 9,  X86_R10 = 10, X86_R11 = 11,
  X86_R12 = 12, X86_R13 = 13, X86_R14 = 14, X86_R15 = 15
};

/* Fixed sBPF -> x86_64 register assignment (live across chained TBs) */
static uint8_t const fd_recomp_x86_reg_map[ FD_RECOMP_REG_CNT ] = {
  X86_RAX, /* r0  */
  X86_RSI, /* r1  (syscall arg 1) */
  X86_RDX, /* r2  (syscall arg 2) */
  X86_RCX, /* r3  (syscall arg 3) */
  X86_R8,  /* r4  (syscall arg 4) */
  X86_R9,  /* r5  (syscall arg 5) */
  X86_R10, /* r6  */
  X86_R11, /* r7  */
  X86_RBX, /* r8  */
  X86_R13, /* r9  */
  X86_R14  /* r10 (stack frame pointer) */
};

#define X86_REG_VM   X86_R12 /* fd_vm_t * (pinned VM context pointer) */
#define X86_REG_CU   X86_RBP /* remaining CUs */
#define X86_REG_TMP0 X86_RDI /* scratch 0 */
#define X86_REG_TMP1 X86_R15 /* scratch 1 */

/* Trampoline host stack frame layout (72 bytes; + 6*8 pushes + 8 ret = 128 = 16*8) */
#define FD_RECOMP_STK_FRAME_SZ    (72)
#define FD_RECOMP_STK_RT          (0)  /* fd_recomp_rt_t * */
#define FD_RECOMP_STK_FRAME_HADDR (8)  /* (u64)vm->stack + (frame_cnt+1)*4096 */
#define FD_RECOMP_STK_FRAME_CLEAN (16) /* vm->stack_clean >> 12 */
#define FD_RECOMP_STK_ANCHOR      (24) /* vm->ic + vm->cu */
#define FD_RECOMP_STK_SCRATCH0    (32) /* scratch 0 (vaddr / saved rax) */
#define FD_RECOMP_STK_SCRATCH1    (40) /* scratch 1 (saved rdx / fault pc) */
#define FD_RECOMP_STK_SCRATCH2    (48) /* scratch 2 */
#define FD_RECOMP_STK_JMP_CACHE   (56) /* fd_recomp_jmp_cache_entry_t * */
#define FD_RECOMP_STK_PROG_KEY    (64) /* 64-bit unique program+version+mode key */

/* Direct-mapped jump cache size (power of 2; 32B entries for multi-program safety) */
#define FD_RECOMP_JMP_CACHE_BITS  (15U)
#define FD_RECOMP_JMP_CACHE_SZ    (1U << FD_RECOMP_JMP_CACHE_BITS)

/* Exit reasons returned from trampoline to C execution loop */
enum {
  FD_RECOMP_EXIT_HALT     = 0, /* normal EXIT at frame_cnt == 0 */
  FD_RECOMP_EXIT_FAULT    = 1, /* fault (details in rt->exit_*) */
  FD_RECOMP_EXIT_CHAIN    = 2, /* unchained direct TB exit (tb_idx, slot) */
  FD_RECOMP_EXIT_INDIRECT = 3, /* indirect jump (EXIT/CALL_REG) missed jmp_cache */
  FD_RECOMP_EXIT_INTERP   = 4  /* remaining CU < TB cutoff: fall back to interpreter before TB */
};

/* Offsets into fd_vm_t and fd_recomp_rt_t supplied by runtime (keeps
   fd_recomp_x86.c decoupled from fd_vm.h for standalone CBMC verification) */
typedef struct fd_recomp_x86_layout {
  int32_t vm_reg_off;          /* offsetof(fd_vm_t, reg) */
  int32_t vm_pc_off;           /* offsetof(fd_vm_t, pc) */
  int32_t vm_ic_off;           /* offsetof(fd_vm_t, ic) */
  int32_t vm_cu_off;           /* offsetof(fd_vm_t, cu) */
  int32_t vm_frame_cnt_off;    /* offsetof(fd_vm_t, frame_cnt) */
  int32_t vm_stack_clean_off;  /* offsetof(fd_vm_t, stack_clean) */
  int32_t vm_text_ptr_off;     /* offsetof(fd_vm_t, text) */
  int32_t vm_text_cnt_off;     /* offsetof(fd_vm_t, text_cnt) */
  int32_t vm_text_off_off;     /* offsetof(fd_vm_t, text_off) */
  int32_t vm_region_haddr_off; /* offsetof(fd_vm_t, region_haddr) */
  int32_t vm_region_ld_sz_off; /* offsetof(fd_vm_t, region_ld_sz) */
  int32_t vm_region_st_sz_off; /* offsetof(fd_vm_t, region_st_sz) */
  int32_t vm_region_voff_off;  /* offsetof(fd_vm_t, region_voff) */
  int32_t vm_shadow_off;       /* offsetof(fd_vm_t, shadow) */
  int32_t vm_stack_off;        /* offsetof(fd_vm_t, stack) */

  int32_t rt_jmp_cache_off;
  int32_t rt_prog_key_off;
  int32_t rt_exit_kind_off;
  int32_t rt_exit_fault_off;
  int32_t rt_exit_insns_off;
  int32_t rt_exit_pc_off;
  int32_t rt_exit_tb_idx_off;
  int32_t rt_exit_slot_off;
  int32_t rt_fn_mmu_ld_off;
  int32_t rt_fn_mmu_st_off;
  int32_t rt_fn_stack_grow_off;
  int32_t rt_fn_syscall_off;
} fd_recomp_x86_layout_t;

/* Addresses of shared stubs emitted once at the start of the code cache */
typedef struct fd_recomp_x86_stubs {
  uint8_t * trampoline_enter;
  uint8_t * stub_exit_halt;
  uint8_t * stub_exit_chain;
  uint8_t * stub_exit_indirect;
  uint8_t * stub_exit_interp;  /* remaining CU < TB cutoff -> resume in interpreter */
  uint8_t * stub_fault;        /* mid-TB fault (bills insn_idx) */
  uint8_t * stub_fault_cur;    /* post-CU-bill fault (insns already billed) */
  uint8_t * stub_ooc;          /* out-of-CU at TB terminator */
  uint8_t * stub_mmu_ld_slow;
  uint8_t * stub_mmu_st_slow;
  uint8_t * stub_stack_grow;
  uint8_t * stub_syscall;
} fd_recomp_x86_stubs_t;

/* Code emission buffer */
typedef struct fd_recomp_emit {
  uint8_t * buf;
  uint32_t  pos;
  uint32_t  cap;
  int       overflow;
} fd_recomp_emit_t;

/* Per-TB emitted metadata */
typedef struct fd_recomp_tb_emit_info {
  uint32_t  code_sz;
  uint32_t  jmp_patch_off[2]; /* offset from TB start to rel32, or UINT32_MAX */
} fd_recomp_tb_emit_info_t;

/* Emit shared trampoline and runtime stubs into code cache */
int
fd_recomp_x86_emit_stubs( fd_recomp_emit_t *             e,
                       fd_recomp_x86_layout_t const * lay,
                       fd_recomp_x86_stubs_t *        stubs );

/* Compile one optimized RECOMP IR TB to x86_64 machine code */
int
fd_recomp_x86_emit_tb( fd_recomp_emit_t *             e,
                    fd_recomp_ir_t const *         ir,
                    uint32_t                    tb_idx,
                    fd_recomp_x86_layout_t const * lay,
                    fd_recomp_x86_stubs_t const *  stubs,
                    fd_recomp_tb_emit_info_t *     out_info );

/* Emit a single ALU/endian IR op (exposed for CBMC byte-level equivalence verification!) */
void
fd_recomp_x86_emit_pure_op( fd_recomp_emit_t *     e,
                         fd_recomp_op_t const * op );

/* Patch a 4-byte rel32 jump displacement at patch_site to jump to target */
static inline int
fd_recomp_x86_patch_rel32( uint8_t * patch_site, uint8_t const * target ) {
  int64_t diff = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)patch_site + 4U);
  if( diff < INT32_MIN || diff > INT32_MAX ) return -1;
  int32_t rel = (int32_t)diff;
  memcpy( patch_site, &rel, 4 );
  return 0;
}

#endif /* HEADER_fd_src_flamenco_vm_recomp_fd_recomp_x86_h */
