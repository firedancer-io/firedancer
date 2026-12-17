#include "fd_vm_syscall.h"

#include "../../../ballet/keccak256/fd_keccak256.h"
#include "../../../ballet/sha512/fd_sha512.h"

/* Syscalls for sha256, keccak256, sha512, keccak_p1600. */

/* Agave has a single generic hash syscall:
   https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2823-L2893
   With trait impl for sha256 and keccak256:
   https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L174-L270

   Notes:
   1. Max slices, base cost and byte cost are the same for all hash functions:
      - https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L207-L215
      - https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L261-L269
   2. Poseidon doesn't follow this generic hash implementation (so we left it in fd_vm_syscall_crypto.c):
      - https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2563

   Implementation notes.
   Because of the notes above, we implemented fd_vm_syscall_sol_sha256() following the generic hash
   syscall step by step.
   The other implementations are just a copy & paste, replacing the hash function.
   Resisted the temptation to do a macro, because it would complicate future changes, for example if
   we were to modify CU costs. */

int
fd_vm_syscall_sol_sha256( /**/            void *  _vm,
                          /**/            ulong   vals_addr,
                          /**/            ulong   vals_len,
                          /**/            ulong   result_addr,
                          FD_PARAM_UNUSED ulong   r4,
                          FD_PARAM_UNUSED ulong   r5 ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2824 */
  fd_vm_t * vm = (fd_vm_t *)_vm;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2842-L2851 */
  if( FD_UNLIKELY( FD_VM_SHA256_MAX_SLICES < vals_len ) ) {
    /* Max msg_sz = 61 - 8 + 6 + 20 + 20 = 99 < 127 => we can use printf */
    fd_log_collector_printf_dangerous_max_127( vm->instr_ctx,
      "%s Hashing %lu sequences in one syscall is over the limit %lu",
      "Sha256", vals_len, FD_VM_SHA256_MAX_SLICES );
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_TOO_MANY_SLICES );
    return FD_VM_SYSCALL_ERR_TOO_MANY_SLICES; /* SyscallError::TooManySlices */
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2853 */
  FD_VM_CU_UPDATE( vm, FD_VM_SHA256_BASE_COST );
  uchar * hash_result = FD_VM_HADDR_QUERY_U8_SLICE( vm, result_addr, 32UL );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2866 */
  fd_sha256_t sha[1];
  fd_sha256_init( sha );

  if( vals_len > 0 ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2867-L2869 */
    fd_vm_vec_t const * input_vec_haddr = (fd_vm_vec_t const *)FD_VM_MEM_HADDR_LD( vm, vals_addr, FD_VM_VEC_ALIGN, vals_len*sizeof(fd_vm_vec_t) );
    for( ulong i=0UL; i<vals_len; i++ ) {
      /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2872 */
      ulong val_len = input_vec_haddr[i].len;
      void const * bytes = FD_VM_MEM_SLICE_HADDR_LD( vm, input_vec_haddr[i].addr, FD_VM_ALIGN_RUST_U8, val_len );

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2873-L2876 */
      ulong cost = fd_ulong_max( FD_VM_MEM_OP_BASE_COST,
                                 fd_ulong_sat_mul( FD_VM_SHA256_BYTE_COST, (val_len / 2) ) );

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2877-L2880 */
      FD_VM_CU_UPDATE( vm, cost );

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2881 */
      fd_sha256_append( sha, bytes, val_len );
    }
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2890-L2891 */
  fd_sha256_fini( sha, hash_result );
  vm->reg[0] = 0UL;
  return FD_VM_SUCCESS;
}

int
fd_vm_syscall_sol_keccak256( /**/            void *  _vm,
                             /**/            ulong   vals_addr,
                             /**/            ulong   vals_len,
                             /**/            ulong   result_addr,
                             FD_PARAM_UNUSED ulong   r4,
                             FD_PARAM_UNUSED ulong   r5 ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2824 */
  fd_vm_t * vm = (fd_vm_t *)_vm;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2842-L2851 */
  if( FD_UNLIKELY( FD_VM_SHA256_MAX_SLICES < vals_len ) ) {
    /* Max msg_sz = 61 - 8 + 9 + 20 + 20 = 102 < 127 => we can use printf */
    fd_log_collector_printf_dangerous_max_127( vm->instr_ctx,
      "%s Hashing %lu sequences in one syscall is over the limit %lu",
      "Keccak256", vals_len, FD_VM_SHA256_MAX_SLICES );
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_TOO_MANY_SLICES );
    return FD_VM_SYSCALL_ERR_TOO_MANY_SLICES; /* SyscallError::TooManySlices */
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2853 */
  FD_VM_CU_UPDATE( vm, FD_VM_SHA256_BASE_COST );
  uchar * hash_result = FD_VM_HADDR_QUERY_U8_SLICE( vm, result_addr, 32UL );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2866 */
  fd_keccak256_t sha[1];
  fd_keccak256_init( sha );

  if( vals_len > 0 ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2867-L2869 */
    fd_vm_vec_t const * input_vec_haddr = (fd_vm_vec_t const *)FD_VM_MEM_HADDR_LD( vm, vals_addr, FD_VM_VEC_ALIGN, vals_len*sizeof(fd_vm_vec_t) );
    for( ulong i=0UL; i<vals_len; i++ ) {
      /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2872 */
      ulong val_len = input_vec_haddr[i].len;
      void const * bytes = FD_VM_MEM_SLICE_HADDR_LD( vm, input_vec_haddr[i].addr, FD_VM_ALIGN_RUST_U8, val_len );

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2873-L2876 */
      ulong cost = fd_ulong_max( FD_VM_MEM_OP_BASE_COST,
                                  fd_ulong_sat_mul( FD_VM_SHA256_BYTE_COST, (val_len / 2) ) );

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2877-L2880 */
      FD_VM_CU_UPDATE( vm, cost );

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2881 */
      fd_keccak256_append( sha, bytes, val_len );
    }
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/lib.rs#L2890-L2891 */
  fd_keccak256_fini( sha, hash_result );
  vm->reg[0] = 0UL;
  return FD_VM_SUCCESS;
}

int
fd_vm_syscall_sol_sha512( /**/            void *  _vm,
                          /**/            ulong   vals_addr,
                          /**/            ulong   vals_len,
                          /**/            ulong   result_addr,
                          FD_PARAM_UNUSED ulong   r4,
                          FD_PARAM_UNUSED ulong   r5 ) {
  fd_vm_t * vm = (fd_vm_t *)_vm;

  if( FD_UNLIKELY( FD_VM_SHA256_MAX_SLICES < vals_len ) ) {
    fd_log_collector_printf_dangerous_max_127( vm->instr_ctx,
      "%s Hashing %lu sequences in one syscall is over the limit %lu",
      "Sha512", vals_len, FD_VM_SHA256_MAX_SLICES );
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_TOO_MANY_SLICES );
    return FD_VM_SYSCALL_ERR_TOO_MANY_SLICES;
  }

  FD_VM_CU_UPDATE( vm, FD_VM_SHA256_BASE_COST );
  uchar * hash_result = FD_VM_HADDR_QUERY_U8_SLICE( vm, result_addr, FD_SHA512_HASH_SZ );

  fd_sha512_t sha[1];
  fd_sha512_init( sha );

  if( vals_len > 0 ) {
    fd_vm_vec_t const * input_vec_haddr = (fd_vm_vec_t const *)FD_VM_MEM_HADDR_LD( vm, vals_addr, FD_VM_VEC_ALIGN, vals_len*sizeof(fd_vm_vec_t) );
    for( ulong i=0UL; i<vals_len; i++ ) {
      ulong val_len = input_vec_haddr[i].len;
      void const * bytes = FD_VM_MEM_SLICE_HADDR_LD( vm, input_vec_haddr[i].addr, FD_VM_ALIGN_RUST_U8, val_len );

      ulong cost = fd_ulong_max( FD_VM_MEM_OP_BASE_COST,
                                 fd_ulong_sat_mul( FD_VM_SHA256_BYTE_COST, (val_len / 2) ) );

      FD_VM_CU_UPDATE( vm, cost );

      fd_sha512_append( sha, bytes, val_len );
    }
  }

  fd_sha512_fini( sha, hash_result );
  vm->reg[0] = 0UL;
  return FD_VM_SUCCESS;
}

/* https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md */

int
fd_vm_syscall_sol_keccak_p1600( /**/            void *  _vm,
                                /**/            ulong   state_addr,
                                /**/            ulong   rounds,
                                FD_PARAM_UNUSED ulong   r3,
                                FD_PARAM_UNUSED ulong   r4,
                                FD_PARAM_UNUSED ulong   r5 ) {
  fd_vm_t * vm = (fd_vm_t *)_vm;

  if( FD_UNLIKELY( rounds!=12UL && rounds!=24UL ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE );
    return FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE;
  }

  FD_VM_CU_UPDATE( vm, FD_VM_KECCAK_P1600_BASE_COST + rounds*FD_VM_KECCAK_P1600_ROUND_COST );

  if( FD_UNLIKELY( !fd_ulong_is_aligned( state_addr, FD_VM_ALIGN_RUST_U64 ) ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_UNALIGNED_POINTER );
    return FD_VM_SYSCALL_ERR_UNALIGNED_POINTER;
  }

  fd_vm_haddr_query_t state_query = {
    .vaddr    = state_addr,
    .align    = FD_VM_ALIGN_RUST_U8,
    .sz       = 25UL*sizeof(ulong),
    .is_slice = 0,
  };
  fd_vm_haddr_query_t * queries[] = { &state_query };
  FD_VM_TRANSLATE_MUT( vm, queries );

  /* alignment */
  ulong state[ 25 ];
  memcpy( state, state_query.haddr, sizeof(state) );
  fd_keccak256_p1600( state, rounds );
  memcpy( state_query.haddr, state, sizeof(state) );

  vm->reg[0] = 0UL;
  return FD_VM_SUCCESS;
}
