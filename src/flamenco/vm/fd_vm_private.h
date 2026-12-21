#ifndef HEADER_fd_src_flamenco_vm_fd_vm_private_h
#define HEADER_fd_src_flamenco_vm_fd_vm_private_h

#include "fd_vm.h"

#include "../runtime/fd_runtime_const.h"
#include "../runtime/fd_runtime.h"
#include "fd_vm_base.h"

/* FD_VM_ALIGN_RUST_{} define the alignments for relevant rust types.
   Alignments are derived with std::mem::align_of::<T>() and are enforced
   by the VM (with the exception of v1 loader).

   In our implementation, when calling FD_VM_MEM_HADDR_ST / FD_VM_MEM_HADDR_LD,
   we need to make sure we're passing the correct alignment based on the Rust
   type in the corresponding mapping in Agave.

   FD_VM_ALIGN_RUST_{} has been generated with this Rust code:
   ```rust
      pub type Epoch = u64;
      pub struct Pubkey(pub [u8; 32]);
      pub struct AccountMeta {
          pub lamports: u64,
          pub rent_epoch: Epoch,
          pub owner: Pubkey,
          pub executable: bool,
      }

      pub struct PodScalar(pub [u8; 32]);

      fn main() {
          println!("u8: {}", std::mem::align_of::<u8>());
          println!("u32: {}", std::mem::align_of::<u32>());
          println!("u64: {}", std::mem::align_of::<u64>());
          println!("u128: {}", std::mem::align_of::<u128>());
          println!("&[u8]: {}", std::mem::align_of::<&[u8]>());
          println!("AccountMeta: {}", std::mem::align_of::<AccountMeta>());
          println!("PodScalar: {}", std::mem::align_of::<PodScalar>());
          println!("Pubkey: {}", std::mem::align_of::<Pubkey>());
      }
    ``` */

#define FD_VM_ALIGN_RUST_U8                       (1UL)
#define FD_VM_ALIGN_RUST_U32                      (4UL)
#define FD_VM_ALIGN_RUST_I32                      (4UL)
#define FD_VM_ALIGN_RUST_U64                      (8UL)
#define FD_VM_ALIGN_RUST_SLICE_U8_REF             (8UL)
#define FD_VM_ALIGN_RUST_POD_U8_ARRAY             (1UL)
#define FD_VM_ALIGN_RUST_PUBKEY                   (1UL)
#define FD_VM_ALIGN_RUST_SYSVAR_CLOCK             (8UL)
#define FD_VM_ALIGN_RUST_SYSVAR_EPOCH_SCHEDULE    (8UL)
#define FD_VM_ALIGN_RUST_SYSVAR_RENT              (8UL)
#define FD_VM_ALIGN_RUST_SYSVAR_LAST_RESTART_SLOT (8UL)
#define FD_VM_ALIGN_RUST_SYSVAR_EPOCH_REWARDS    (16UL)

/* fd_vm_vec_t is the in-memory representation of a vector descriptor.
   Equal in layout to the Rust slice header &[_] and various vector
   types in the C version of the syscall API. */
/* FIXME: WHEN IS VADDR NULL AND/OR SZ 0 OKAY? */
/* FIXME: MOVE FD_VM_RUST_VEC_T FROM SYSCALL/FD_VM_CPI.H HERE TOO? */

#define FD_VM_VEC_ALIGN FD_VM_ALIGN_RUST_SLICE_U8_REF
#define FD_VM_VEC_SIZE  (16UL)

struct __attribute__((packed)) fd_vm_vec {
  ulong addr; /* FIXME: NAME -> VADDR */
  ulong len;  /* FIXME: NAME -> SZ */
};

typedef struct fd_vm_vec fd_vm_vec_t;

FD_STATIC_ASSERT( sizeof(fd_vm_vec_t)==FD_VM_VEC_SIZE, fd_vm_vec size mismatch );

/* SBPF version and features
   https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L21
   Note: SIMDs enable or disable features, e.g. BPF instructions.
   If we have macros with names ENABLE vs DISABLE, we have the advantage that
   the condition is always pretty clear: sbpf_version <= activation_version,
   but the disadvantage of inconsistent names.
   Vice versa, calling everything ENABLE has the risk to invert a <= with a >=
   and create a huge mess.
   We define both, so hopefully it's foolproof. */

/* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L36-L110 */
/* SIMD-0166 */
#define FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP(v)              ( v == FD_SBPF_V1 || v == FD_SBPF_V2 ) /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L49-L51 */
/* SIMD-0174 */
#define FD_VM_SBPF_ENABLE_PQR(v)                           ( v == FD_SBPF_V2 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L58-L60 */
#define FD_VM_SBPF_EXPLICIT_SIGN_EXTENSION_OF_RESULTS(v)   ( v == FD_SBPF_V2 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L62-L64 */
#define FD_VM_SBPF_SWAP_SUB_REG_IMM_OPERANDS(v)            ( v == FD_SBPF_V2 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L66-L68 */
#define FD_VM_SBPF_DISABLE_NEG(v)                          ( v == FD_SBPF_V2 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L70-L72 */
/* SIMD-0173 */
#define FD_VM_SBPF_CALLX_USES_SRC_REG(v)                   ( v == FD_SBPF_V2 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L75-L77 */
#define FD_VM_SBPF_DISABLE_LDDW(v)                         ( v == FD_SBPF_V2 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L79-L81 */
#define FD_VM_SBPF_DISABLE_LE(v)                           ( v == FD_SBPF_V2 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L83-L85 */
#define FD_VM_SBPF_MOVE_MEMORY_IX_CLASSES(v)               ( v == FD_SBPF_V2 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L87-L89 */
/* SIMD-0178 */
#define FD_VM_SBPF_STATIC_SYSCALLS(v)                      ( v >= FD_SBPF_V3 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L92-L94 */
/* SIMD-0189 */
#define FD_VM_SBPF_ENABLE_STRICTER_ELF_HEADERS(v)          ( v >= FD_SBPF_V3 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L96-L98 */
#define FD_VM_SBPF_ENABLE_LOWER_RODATA_VADDR(v)            ( v >= FD_SBPF_V3 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L100-L102 */
/* SIMD-0377 */
#define FD_VM_SBPF_ENABLE_JMP32(v)                         ( v >= FD_SBPF_V3 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L104-L106 */
#define FD_VM_SBPF_CALLX_USES_DST_REG(v)                   ( v >= FD_SBPF_V3 )                    /* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/program.rs#L108-L110 */

#define FD_VM_OFFSET_MASK (0xffffffffUL)

/* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/lib.rs#L23 */
#define FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION ((long)(FD_RUNTIME_ACC_SZ_MAX * 2UL))

/* Kept equal to the canonical constant in fd_runtime_const.h, which the
   bpf loader serialization buffer bound relies on. */
FD_STATIC_ASSERT( FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION==(long)FD_RUNTIME_ACC_DATA_GROWTH_MAX_PER_TXN, account_data_growth_cap );

FD_PROTOTYPES_BEGIN

/* Error logging handholding assertions */

#ifdef FD_RUNTIME_ERR_HANDHOLDING
/* Asserts that the error and error kind are populated (non-zero) */
#define FD_VM_TEST_ERR_EXISTS( vm )                                       \
    FD_TEST( vm->instr_ctx->txn_out->err.exec_err );                      \
    FD_TEST( vm->instr_ctx->txn_out->err.exec_err_kind )

/* Used prior to a FD_VM_ERR_FOR_LOG_INSTR call to deliberately
   bypass overwrite handholding checks.
   Only use this if you know what you're doing. */
#define FD_VM_PREPARE_ERR_OVERWRITE( vm )                                 \
   vm->instr_ctx->txn_out->err.exec_err = 0;                              \
   vm->instr_ctx->txn_out->err.exec_err_kind = 0

/* Asserts that the error and error kind are not populated (zero) */
#define FD_VM_TEST_ERR_OVERWRITE( vm )                                    \
    FD_TEST( !vm->instr_ctx->txn_out->err.exec_err );                     \
    FD_TEST( !vm->instr_ctx->txn_out->err.exec_err_kind )
#else
#define FD_VM_TEST_ERR_EXISTS( vm ) ( ( void )0 )
#define FD_VM_PREPARE_ERR_OVERWRITE( vm ) ( ( void )0 )
#define FD_VM_TEST_ERR_OVERWRITE( vm ) ( ( void )0 )
#endif

/* Log error within the instr_ctx to match Agave/Rust error. */

#define FD_VM_ERR_FOR_LOG_EBPF( vm, err_ ) (__extension__({                \
    FD_VM_TEST_ERR_OVERWRITE( vm );                                        \
    vm->instr_ctx->txn_out->err.exec_err = err_;                           \
    vm->instr_ctx->txn_out->err.exec_err_kind = FD_EXECUTOR_ERR_KIND_EBPF; \
  }))

#define FD_VM_ERR_FOR_LOG_SYSCALL( vm, err_ ) (__extension__({                \
    FD_VM_TEST_ERR_OVERWRITE( vm );                                           \
    vm->instr_ctx->txn_out->err.exec_err = err_;                              \
    vm->instr_ctx->txn_out->err.exec_err_kind = FD_EXECUTOR_ERR_KIND_SYSCALL; \
  }))

#define FD_VM_ERR_FOR_LOG_INSTR( vm, err_ ) (__extension__({                \
    FD_VM_TEST_ERR_OVERWRITE( vm );                                         \
    vm->instr_ctx->txn_out->err.exec_err = err_;                            \
    vm->instr_ctx->txn_out->err.exec_err_kind = FD_EXECUTOR_ERR_KIND_INSTR; \
  }))

#define FD_VADDR_TO_REGION( _vaddr ) fd_ulong_min( (_vaddr) >> FD_VM_MEM_MAP_REGION_VIRT_ADDR_BITS, FD_VM_HIGH_REGION )

/* fd_vm_instr APIs ***************************************************/

/* FIXME: MIGRATE FD_SBPF_INSTR_T STUFF TO THIS API */

/* fd_vm_instr returns the SBPF instruction word corresponding to the
   given fields. */

FD_FN_CONST static inline ulong
fd_vm_instr( ulong opcode, /* Assumed valid */
             ulong dst,    /* Assumed in [0,FD_VM_REG_CNT) */
             ulong src,    /* Assumed in [0,FD_VM_REG_CNT) */
             short offset,
             uint  imm ) {
  return opcode | (dst<<8) | (src<<12) | (((ulong)(ushort)offset)<<16) | (((ulong)imm)<<32);
}

/* fd_vm_instr_* return the SBPF instruction field for the given word.
   fd_vm_instr_{normal,mem}_* only apply to {normal,mem} opclass
   instructions. */

FD_FN_CONST static inline ulong fd_vm_instr_opcode( ulong instr ) { return   instr      & 255UL;       } /* In [0,256) */
FD_FN_CONST static inline ulong fd_vm_instr_dst   ( ulong instr ) { return ((instr>> 8) &  15UL);      } /* In [0,16)  */
FD_FN_CONST static inline ulong fd_vm_instr_src   ( ulong instr ) { return ((instr>>12) &  15UL);      } /* In [0,16)  */
FD_FN_CONST static inline ulong fd_vm_instr_offset( ulong instr ) { return (ulong)(long)((int)(uint)instr >> 16); }
FD_FN_CONST static inline uint  fd_vm_instr_imm   ( ulong instr ) { return (uint)(instr>>32);          }

FD_FN_CONST static inline ulong fd_vm_instr_opclass       ( ulong instr ) { return  instr      & 7UL; } /* In [0,8)  */
FD_FN_CONST static inline ulong fd_vm_instr_normal_opsrc  ( ulong instr ) { return (instr>>3) &  1UL; } /* In [0,2)  */
FD_FN_CONST static inline ulong fd_vm_instr_normal_opmode ( ulong instr ) { return (instr>>4) & 15UL; } /* In [0,16) */
FD_FN_CONST static inline ulong fd_vm_instr_mem_opsize    ( ulong instr ) { return (instr>>3) &  3UL; } /* In [0,4)  */
FD_FN_CONST static inline ulong fd_vm_instr_mem_opaddrmode( ulong instr ) { return (instr>>5) &  7UL; } /* In [0,8)  */

/* fd_vm_mem API ******************************************************/

/* fd_vm_mem APIs support the fast mapping of virtual address ranges to
   host address ranges.  The SBPF virtual address space consists of
   5 consecutive 4 GiB regions (see fd_vm_base.h for layout).  The
   mappable size of each region is less than 4 GiB (as implied by
   FD_VM_MEM_MAP_REGION_SZ==2^32-1 and that Solana protocol limits are
   much smaller still), so a valid virtual address range cannot span
   multiple regions. */

/* fd_vm_mem_cfg configures the vm's tlb arrays.  Assumes vm is valid
   and vm already has configured the rodata, stack, heap and input
   regions.  Returns vm. */

static inline fd_vm_t *
fd_vm_mem_cfg( fd_vm_t * vm ) {
  if( FD_VM_SBPF_ENABLE_LOWER_RODATA_VADDR( vm->sbpf_version ) ) {
    /* In SBPF V3, rodata is at vaddr 0:
       [rodata@0, empty@0x100000000, stack@0x200000000, heap@0x300000000, input@0x400000000]

       This is so that we don't need to do any relocations - all rodata
       accesses are direct offsets from 0.

       https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/elf.rs#L583
       https://github.com/anza-xyz/agave/blob/v4.0.0-beta.4/syscalls/src/lib.rs#L346 */
    vm->region_haddr[0]                  = (ulong)vm->rodata; vm->region_ld_sz[0]                  = (uint)vm->rodata_sz;   vm->region_st_sz[0]                  = (uint)0UL;
    vm->region_haddr[FD_VM_PROG_REGION]  = 0UL;               vm->region_ld_sz[FD_VM_PROG_REGION]  = (uint)0UL;             vm->region_st_sz[FD_VM_PROG_REGION]  = (uint)0UL;
  } else {
    /* V0-V2: region 0 unused, rodata at region 1 (vaddr 0x100000000) */
    vm->region_haddr[0]                  = 0UL;               vm->region_ld_sz[0]                  = (uint)0UL;             vm->region_st_sz[0]                  = (uint)0UL;
    vm->region_haddr[FD_VM_PROG_REGION]  = (ulong)vm->rodata; vm->region_ld_sz[FD_VM_PROG_REGION]  = (uint)vm->rodata_sz;   vm->region_st_sz[FD_VM_PROG_REGION]  = (uint)0UL;
  }
  vm->region_haddr[FD_VM_STACK_REGION]   = (ulong)vm->stack;  vm->region_ld_sz[FD_VM_STACK_REGION] = (uint)vm->stack_clean; vm->region_st_sz[FD_VM_STACK_REGION] = (uint)vm->stack_clean;
  vm->region_haddr[FD_VM_HEAP_REGION]    = (ulong)vm->heap;   vm->region_ld_sz[FD_VM_HEAP_REGION]  = (uint)vm->heap_clean;  vm->region_st_sz[FD_VM_HEAP_REGION]  = (uint)vm->heap_clean;
  vm->region_haddr[FD_VM_INPUT_REGION]   = 0UL;               vm->region_ld_sz[FD_VM_INPUT_REGION] = (uint)0UL;             vm->region_st_sz[FD_VM_INPUT_REGION] = (uint)0UL;
  vm->region_haddr[5]                    = 0UL;               vm->region_ld_sz[5]                  = (uint)0UL;             vm->region_st_sz[5]                  = (uint)0UL;
  memset( vm->region_voff, 0, sizeof(vm->region_voff) );
  vm->input_cur_idx  = 0U;
  vm->input_prev_idx = 0U;
  return vm;
}

/* Simplified version of Agave's `generate_access_violation()` function
   that simply returns either FD_VM_ERR_EBPF_ACCESS_VIOLATION or
   FD_VM_ERR_EBPF_STACK_ACCESS_VIOLATION. This has no consensus
   effects and is purely for logging purposes for fuzzing. Returns
   FD_VM_ERR_EBPF_STACK_ACCESS_VIOLATION if the provided vaddr is in the
   stack (0x200000000) and FD_VM_ERR_EBPF_ACCESS_VIOLATION otherwise.

   https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/memory_region.rs#L1068-L1096 */
static FD_FN_PURE inline int
fd_vm_generate_access_violation( ulong vaddr, ulong sbpf_version ) {
  /* rel_offset can be negative because there is an edge case where the
     first "frame" right before the stack region should also throw a
     stack access violation. */
  long rel_offset = fd_long_sat_sub( (long)vaddr, (long)FD_VM_MEM_MAP_STACK_REGION_START );
  long stack_frame = rel_offset / (long)FD_VM_STACK_FRAME_SZ;
  if( !fd_sbpf_manual_stack_frame_bump_enabled( sbpf_version ) &&
      stack_frame>=-1L && stack_frame<=(long)FD_VM_MAX_CALL_DEPTH ) {
    return FD_VM_ERR_EBPF_STACK_ACCESS_VIOLATION;
  }
  return FD_VM_ERR_EBPF_ACCESS_VIOLATION;
}

/* fd_vm_mem_haddr translates the vaddr range [vaddr,vaddr+sz) (in
   infinite precision math) into the non-wrapping haddr range
   [haddr,haddr+sz).  On success, returns haddr and every byte in the
   haddr range is a valid address.  On failure, returns sentinel and
   there was at least one byte in the virtual address range that did not
   have a corresponding byte in the host address range.

   IMPORTANT SAFETY TIP!  When sz==0, the return value currently is
   arbitrary.  This is often fine as there should be no
   actual accesses to a sz==0 region.  However, this also means that
   testing return for sentinel is insufficient to tell if mapping
   failed.  That is, assuming sentinel is a location that could never
   happen on success:

     sz!=0 and ret!=sentinel -> success
     sz!=0 and ret==sentinel -> failure
     sz==0 -> ignore ret, application specific handling

   With ~O(2) extra fast branchless instructions, the below could be
   tweaked in the sz==0 case to return NULL or return a non-NULL
   sentinel value.  What is most optimal practically depends on how
   empty ranges and NULL vaddr handling is defined in the application. */


/* fd_vm_get_input_mem_region_idx returns the index into the input memory
   region array with the largest region offset that is <= the offset that
   is passed in.  This function makes NO guarantees about the input being
   a valid input region offset; the caller is responsible for safely handling
   it. */
#ifdef __has_builtin
#define FD_VM_HAS_BUILTIN(x) __has_builtin(x)
#else
#define FD_VM_HAS_BUILTIN(x) 0
#endif

static inline ulong
fd_vm_get_input_mem_region_idx( fd_vm_t const * vm, ulong offset ) {
  fd_vm_input_region_t const * regions = vm->input_mem_regions;
  uint cnt  = vm->input_mem_regions_cnt;
  uint prev = vm->input_prev_idx;
  if( FD_LIKELY( prev<cnt ) ) {
    fd_vm_input_region_t const * rp = &regions[ prev ];
    if( offset>=rp->vaddr_offset && offset - rp->vaddr_offset < rp->address_space_reserved ) return prev;
  }
  uint cur1 = vm->input_cur_idx + 1U;
  if( FD_LIKELY( cur1<cnt ) ) {
    fd_vm_input_region_t const * r1 = &regions[ cur1 ];
    if( offset>=r1->vaddr_offset && offset - r1->vaddr_offset < r1->address_space_reserved ) return cur1;
    if( cur1 + 1U < cnt ) {
      fd_vm_input_region_t const * r2 = &regions[ cur1 + 1U ];
      if( offset>=r2->vaddr_offset && offset - r2->vaddr_offset < r2->address_space_reserved ) return cur1 + 1U;
    }
  }
  if( offset>=regions[ cnt - 1U ].vaddr_offset ) return cnt - 1U;

  uint base = 0U;
  uint n    = cnt;
  while( n>1U ) {
    uint half = n >> 1;
    uint mid  = base + half;
    int  ge   = (offset>=regions[ mid ].vaddr_offset);
#   if FD_VM_HAS_BUILTIN(__builtin_unpredictable)
    base = __builtin_unpredictable( ge ) ? mid : base;
#   else
    base = fd_uint_if( ge, mid, base );
#   endif
    n   -= half;
  }
  return base;
}

/* fd_vm_input_region_sync points region at acc's data if it still maps
   acc's prior data (the shared cache line of a lazy write). */

static inline void
fd_vm_input_region_sync( fd_vm_input_region_t * region,
                         fd_acc_t const *       acc ) {
  if( FD_UNLIKELY( acc->prior_data && region->haddr==(ulong)acc->prior_data ) ) region->haddr = (ulong)acc->data;
}

/* fd_vm_input_region_materialize makes acc's data private before region
   is written through, keeping region on acc's data. */

static inline void
fd_vm_input_region_materialize( fd_vm_input_region_t * region,
                                fd_acc_t *             acc ) {
  if( FD_UNLIKELY( acc && fd_accdb_acc_data_is_shared( acc ) ) ) {
    fd_accdb_acc_data_mut( acc, acc->data_len ); /* keep all: the program writes in place */
    fd_vm_input_region_sync( region, acc );
  }
}

/* If the region is an account, handle the resizing logic. This logic
   corresponds to
   solana_transaction_context::TransactionContext::access_violation_handler

   https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L678-L792 */
static inline void
fd_vm_handle_input_mem_region_oob( fd_vm_t const * vm,
                                   ulong           offset,
                                   ulong           sz,
                                   ulong           region_idx,
                                   uchar           write ) {
  /* If the access is not a write, we don't need to do anything
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L690-L692 */
  if( FD_UNLIKELY( !write ) ) {
    return;
  }

  fd_vm_input_region_t * region = &vm->input_mem_regions[ region_idx ];
  /* If the region is not writable, we don't need to do anything
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L693-L696 */
  if( FD_UNLIKELY( !region->is_writable ) ) {
    return;
  }

  /* Calculate the requested length
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L697-L705 */
  ulong requested_len = fd_ulong_sat_sub( fd_ulong_sat_add( offset, sz ), region->vaddr_offset );
  if( FD_UNLIKELY( requested_len > region->address_space_reserved ) ) {
    return;
  }

  /* Calculate the remaining allowed growth
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L715-L717 */
  long remaining_growth_signed = fd_long_sat_sub(
    FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION,
    vm->instr_ctx->txn_out->details.accounts_resize_delta );
  ulong remaining_allowed_growth = (remaining_growth_signed > 0L)
    ? (ulong)remaining_growth_signed
    : 0UL;

  /* If the requested length is greater than the size of the region,
     resize the region
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L719-L781 */
  if( FD_UNLIKELY( requested_len > region->region_sz ) ) {
    /* Calculate the new region size
       https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L724-L726 */
    ulong new_region_sz = fd_ulong_min(
      fd_ulong_min( region->address_space_reserved, FD_RUNTIME_ACC_SZ_MAX ),
      fd_ulong_sat_add( region->region_sz, remaining_allowed_growth ) );

    /* Resize the account and the region
       https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L747-L780 */
    if( FD_UNLIKELY( new_region_sz > region->region_sz ) ) {
      /* Safe because new_region_sz > region->region_sz */
      long growth = (long)(new_region_sz - region->region_sz);
      vm->instr_ctx->txn_out->details.accounts_resize_delta = fd_long_sat_add(
        vm->instr_ctx->txn_out->details.accounts_resize_delta, growth );

      fd_acc_t * acc = vm->acc_region_metas[ region->acc_region_meta_idx ].acc;
      fd_vm_input_region_materialize( region, acc );
      ulong memset_sz = fd_ulong_sat_sub( new_region_sz, acc->data_len );
      fd_memset( acc->data+acc->data_len, 0, memset_sz );
      acc->data_len = new_region_sz;
      /* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L741-L744 */
      *vm->acc_region_metas[ region->acc_region_meta_idx ].touched = 1;
      region->region_sz = (uint)new_region_sz;
    }
  }
}

static inline __attribute__((always_inline)) ulong
fd_vm_find_input_mem_region( fd_vm_t * vm,
                             ulong     offset,
                             ulong     sz,
                             uchar     write,
                             ulong     sentinel ) {
  uint cnt = vm->input_mem_regions_cnt;
  if( FD_UNLIKELY( !cnt ) ) return sentinel;

  ulong region_idx = fd_vm_get_input_mem_region_idx( vm, offset );
  if( FD_UNLIKELY( region_idx>=(ulong)cnt ) ) return sentinel;
  fd_vm_input_region_t * region = &vm->input_mem_regions[ region_idx ];

  if( FD_UNLIKELY( offset<region->vaddr_offset ) ) return sentinel;
  ulong rel_off         = offset - region->vaddr_offset;
  ulong bytes_in_region = fd_ulong_sat_sub( (ulong)region->region_sz, rel_off );

  if( FD_UNLIKELY( sz>bytes_in_region ) ) {
    if( !write ) return sentinel;
    fd_vm_handle_input_mem_region_oob( vm, offset, sz, region_idx, 1U );
    bytes_in_region = fd_ulong_sat_sub( (ulong)region->region_sz, rel_off );
    if( FD_LIKELY( sz>bytes_in_region ) ) return sentinel;
  }

  fd_vm_acc_region_meta_t * meta = NULL;
  if( FD_LIKELY( vm->acc_region_metas!=NULL ) && region->acc_region_meta_idx!=ULONG_MAX ) meta = &vm->acc_region_metas[ region->acc_region_meta_idx ];

  if( write ) {
    if( FD_UNLIKELY( !region->is_writable ) ) return sentinel;
    if( meta ) {
      fd_vm_input_region_materialize( region, meta->acc );
      if( FD_LIKELY( meta->touched ) ) *meta->touched = 1;
    }
  }

  /* Publish the mapping after bounds and write-side bookkeeping succeed. */
  if( (uint)region_idx != vm->input_cur_idx ) {
    vm->input_prev_idx = vm->input_cur_idx;
    vm->input_cur_idx  = (uint)region_idx;
  }
  if( FD_LIKELY( region->vaddr_offset + (ulong)region->region_sz <= (1UL<<32) ) ) {
    vm->region_voff [FD_VM_INPUT_REGION] = (uint)region->vaddr_offset;
    vm->region_haddr[FD_VM_INPUT_REGION] = region->haddr - region->vaddr_offset;
    vm->region_ld_sz[FD_VM_INPUT_REGION] = region->region_sz;
    /* Fast stores skip the write bookkeeping above, so only once the
       account is marked touched and its data is no longer shared. */
    int touched = !meta || !meta->touched || *meta->touched;
    int shared  = meta && meta->acc && fd_accdb_acc_data_is_shared( meta->acc );
    int fast_st = region->is_writable && ( write || ( touched && !shared ) );
    vm->region_st_sz[FD_VM_INPUT_REGION] = fast_st ? region->region_sz : 0U;
  }

  return region->haddr + offset - region->vaddr_offset;
}

/* FD_VM_GROW_MIN amortizes {stack,heap} growth by rounding up request
   sizes. */

#define FD_VM_GROW_MIN (16384UL)

/* fd_vm_{stack,heap}_grow lazily grow the stack and heap */

static inline void
fd_vm_region_grow( fd_vm_t * vm,
                   ulong     region,
                   uchar *   base,
                   ulong *   pclean,
                   ulong     cap,
                   ulong     sz ) {
  ulong clean = *pclean;
  if( FD_LIKELY( sz<=clean ) ) return; /* nothing to do */

  sz = fd_ulong_min( fd_ulong_align_up( sz, FD_VM_GROW_MIN ), cap );

  fd_memset( base + clean, 0, sz-clean );

  *pclean                        = sz;
  vm->region_ld_sz[ region ]     = (uint)sz;
  vm->region_st_sz[ region ]     = (uint)sz;
}

static inline void
fd_vm_stack_grow( fd_vm_t * vm,
                  ulong     sz ) {
  fd_vm_region_grow( vm, FD_VM_STACK_REGION, vm->stack, &vm->stack_clean, FD_VM_STACK_MAX, sz );
}

static inline void
fd_vm_heap_grow( fd_vm_t * vm,
                 ulong     sz ) {
  fd_vm_region_grow( vm, FD_VM_HEAP_REGION, vm->heap, &vm->heap_clean, vm->heap_max, sz );
}

/* fd_vm_mem_init_full eagerly initializes the whole stack and heap. */

static inline void
fd_vm_mem_init_full( fd_vm_t * vm ) {
  fd_vm_stack_grow( vm, FD_VM_STACK_MAX );
  fd_vm_heap_grow ( vm, vm->heap_max    );
}

ulong
fd_vm_mem_haddr_slow( fd_vm_t *     vm,
                      ulong         vaddr,
                      ulong         sz,
                      ulong const * vm_region_haddr, /* indexed [0,6) */
                      uint  const * vm_region_sz,    /* indexed [0,6) */
                      uchar         write,           /* 1 if the access is a write, 0 if it is a read */
                      ulong         sentinel );

ulong
fd_vm_mem_haddr_ld_slow( fd_vm_t * vm,
                         ulong     vaddr,
                         ulong     sz );

ulong
fd_vm_mem_haddr_st_slow( fd_vm_t * vm,
                         ulong     vaddr,
                         ulong     sz );

static inline __attribute__((always_inline)) ulong
fd_vm_mem_haddr( fd_vm_t *       vm,
                 ulong           vaddr,
                 ulong           sz,
                 ulong const *   vm_region_haddr, /* indexed [0,6) */
                 uint  const *   vm_region_sz,    /* indexed [0,6) */
                 uchar           write,           /* 1 if the access is a write, 0 if it is a read */
                 ulong           sentinel ) {
  ulong region = vaddr >> FD_VM_MEM_MAP_REGION_VIRT_ADDR_BITS;
  ulong offset = vaddr & FD_VM_OFFSET_MASK;
  if( FD_LIKELY( region<5UL ) ) {
    ulong rel       = (ulong)((uint)offset - vm->region_voff[ region ]);
    ulong region_sz = (ulong)vm_region_sz[ region ];
    if( FD_LIKELY( sz && sz<=region_sz && rel<=region_sz - sz ) ) {
      return vm_region_haddr[ region ] + offset;
    }
  }
  return fd_vm_mem_haddr_slow( vm, vaddr, sz, vm_region_haddr, vm_region_sz, write, sentinel );
}


FD_FN_PURE static inline ulong fd_vm_mem_ld_1( ulong haddr ) {
  return (ulong)*(uchar const *)haddr;
}

FD_FN_PURE static inline ulong fd_vm_mem_ld_2( ulong haddr ) {
  ushort t;
  memcpy( &t, (void const *)haddr, sizeof(ushort) );
  return (ulong)t;
}

FD_FN_PURE static inline ulong fd_vm_mem_ld_4( ulong haddr ) {
  uint t;
  memcpy( &t, (void const *)haddr, sizeof(uint) );
  return (ulong)t;
}

FD_FN_PURE static inline ulong fd_vm_mem_ld_8( ulong haddr ) {
  ulong t;
  memcpy( &t, (void const *)haddr, sizeof(ulong) );
  return t;
}

static inline void fd_vm_mem_st_1( ulong haddr, uchar val ) {
  *(uchar *)haddr = val;
}

static inline void fd_vm_mem_st_2( ulong  haddr,
                                   ushort val ) {
  memcpy( (void *)haddr, &val, sizeof(ushort) );
}

static inline void fd_vm_mem_st_4( ulong haddr,
                                   uint  val ) {
  memcpy( (void *)haddr, &val, sizeof(uint) );
}

static inline void fd_vm_mem_st_8( ulong haddr,
                                   ulong val ) {
  memcpy( (void *)haddr, &val, sizeof(ulong) );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_private_h */
