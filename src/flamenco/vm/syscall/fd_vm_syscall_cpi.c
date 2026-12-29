#include "fd_vm_syscall.h"
#include "../../runtime/fd_borrowed_account.h"
#include "../../runtime/fd_system_ids.h"
#include "../../runtime/fd_executor.h"

/* FIXME: ALGO EFFICIENCY */
static inline int
fd_vm_syscall_cpi_is_signer( fd_pubkey_t const * account,
           fd_pubkey_t const * signers,
           ulong               signers_cnt ) {
  for( ulong i=0UL; i<signers_cnt; i++ ) if( !memcmp( account->uc, signers[i].uc, sizeof(fd_pubkey_t) ) ) return 1;
  return 0;
}

/*
fd_vm_prepare_instruction populates instruction_accounts and instruction_accounts_cnt
with the instruction accounts ready for execution.

The majority of this logic is taken from
https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L332-L491,
and is not vm-specific, but a part of the runtime.
TODO: should we move this out of the CPI section?

The bulk of the logic is concerned with unifying the privileges for each duplicated account,
ensuring that each duplicate account referenced has the same privileges. It also performs some
privilege checks, for example ensuring the necessary signatures are present.

TODO: instruction calling convention: const parameters after non-const.

Assumptions:
- callee_instr and instr_ctx are valid.
- callee_instr->acct_cnt is at most FD_TXN_INSTR_ACCT_MAX.
- instr_acct_keys has at least callee_instr->acct_cnt entries.
- Account index_in_transaction values are USHORT_MAX for missing accounts
  or valid transaction indices below MAX_TX_ACCOUNT_LOCKS.
- Account index_in_caller values are USHORT_MAX for missing accounts
  or valid indices into the caller instruction.
- callee_instr->program_id is UCHAR_MAX if the program is not in the transaction.
- instruction_accounts has room for FD_TXN_INSTR_ACCT_MAX entries.

Parameters:
- callee_instr
- instr_ctx
- instruction_accounts
- instruction_accounts_cnt
- signers
- signers_cnt

Returns:
- instruction_accounts
- instruction_accounts_cnt
Populated with the instruction accounts with normalized permissions.

TODO: is it possible to pass the transaction indexes of the accounts in?
This would allow us to make some of these algorithms more efficient.
*/
int
fd_vm_prepare_instruction( fd_instr_info_t *        callee_instr,
                           fd_exec_instr_ctx_t *    instr_ctx,
                           fd_pubkey_t const *      callee_program_id_pubkey,
                           fd_pubkey_t const        instr_acct_keys[ FD_TXN_INSTR_ACCT_MAX ],
                           fd_instruction_account_t instruction_accounts[ FD_TXN_INSTR_ACCT_MAX ],
                           ulong *                  instruction_accounts_cnt,
                           fd_pubkey_t const *      signers,
                           ulong                    signers_cnt ) {

  /* De-duplicate the instruction accounts, using the same logic as Solana */
  ulong deduplicated_instruction_accounts_cnt = 0;
  fd_instruction_account_t deduplicated_instruction_accounts[ FD_TXN_INSTR_ACCT_MAX ] = {0};
  ulong duplicate_indicies_cnt                                                                     = 0;
  ulong duplicate_indices[ FD_TXN_INSTR_ACCT_MAX ]                                    = {0};
  uchar dedup_idx[ MAX_TX_ACCOUNT_LOCKS ]; /* index_in_transaction -> deduplicated index, UCHAR_MAX if none */
  memset( dedup_idx, 0xff, sizeof(dedup_idx) );

  /* This function is either called by a true CPI or by a native cpi invocation.
     The native CPI invocation is never called with more than 3 instruction
     accounts, and the true CPI is never called with more than
     FD_TXN_INSTR_ACCT_MAX. */
  if( FD_UNLIKELY( callee_instr->acct_cnt > FD_TXN_INSTR_ACCT_MAX ) ) {
    FD_LOG_CRIT(( "invariant violation: too many accounts %u", callee_instr->acct_cnt ));
  }

  /* Normalize the privileges of each instruction account in the callee, after de-duping
     the account references.
    https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L414-L454 */
  for( ulong i=0UL; i<callee_instr->acct_cnt; i++ ) {
    ushort index_in_transaction = callee_instr->accounts[i].index_in_transaction;
    ushort index_in_caller      = callee_instr->accounts[i].index_in_caller;

    if( index_in_transaction==USHORT_MAX ) {
      /* In this case the callee instruction is referencing an unknown account not listed in the
         transactions accounts. */
      FD_BASE58_ENCODE_32_BYTES( instr_acct_keys[i].uc, id_b58 );
      fd_log_collector_msg_many( instr_ctx, 2, "Instruction references an unknown account ", 42UL, id_b58, id_b58_len );
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
    }

    /* If there was an instruction account before this one which referenced the same
       transaction account index, find it's index in the deduplicated_instruction_accounts
       array. */
    ulong duplicate_index = dedup_idx[ index_in_transaction ]!=UCHAR_MAX ? (ulong)dedup_idx[ index_in_transaction ] : ULONG_MAX;

    /* If this was account referenced in a previous iteration, update the flags to include those set
       in this iteration. This ensures that after all the iterations, the de-duplicated account flags
       for each account are the union of all the flags in all the references to that account in this instruction. */

    /* TODO: FD_UNLIKELY? Need to check which branch is more common by running against a larger mainnet ledger */
    /* TODO: this code would maybe be easier to read if we inverted the branches */
    if( duplicate_index!=ULONG_MAX ) {
      if ( FD_UNLIKELY( duplicate_index >= deduplicated_instruction_accounts_cnt ) ) {
        FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
        return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      }

      duplicate_indices[duplicate_indicies_cnt++] = duplicate_index;
      fd_instruction_account_t * instruction_account = &deduplicated_instruction_accounts[duplicate_index];
      instruction_account->is_signer   = !!(instruction_account->is_signer   | callee_instr->accounts[i].is_signer);
      instruction_account->is_writable = !!(instruction_account->is_writable | callee_instr->accounts[i].is_writable);
    } else {
      /* In the case where the callee instruction is NOT a duplicate, we need to
         create the deduplicated_instruction_accounts fd_instruction_account_t object. */

      /* Add the instruction account to the duplicate indices array */
      dedup_idx[ index_in_transaction ] = (uchar)deduplicated_instruction_accounts_cnt;
      duplicate_indices[duplicate_indicies_cnt++] = deduplicated_instruction_accounts_cnt;

      /* Initialize the instruction account in the deduplicated_instruction_accounts array */
      fd_instruction_account_t * instruction_account = &deduplicated_instruction_accounts[deduplicated_instruction_accounts_cnt++];
      *instruction_account = fd_instruction_account_init( index_in_transaction,
                                                          index_in_caller,
                                                          (ushort)i,
                                                          !!(callee_instr->accounts[i].is_writable),
                                                          !!(callee_instr->accounts[i].is_signer) );
    }
  }

  /* The callee program must be one of the transaction accounts.  Agave
     checks this before the privilege checks below.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L466-L472 */
  ulong program_idx_in_txn = fd_runtime_find_index_of_account( instr_ctx->txn_out, callee_program_id_pubkey );
  if( FD_UNLIKELY( program_idx_in_txn==ULONG_MAX ) ) {
    FD_BASE58_ENCODE_32_BYTES( callee_program_id_pubkey->uc, id_b58 );
    fd_log_collector_msg_many( instr_ctx, 2, "Unknown program ", 16UL, id_b58, id_b58_len );
    FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
    return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
  }

  /* Check the normalized account permissions for privilege escalation.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L340-L377 */
  for( ulong i = 0; i < deduplicated_instruction_accounts_cnt; i++ ) {
    fd_instruction_account_t * instruction_account = &deduplicated_instruction_accounts[i];

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L348-L362 */
    ushort caller_idx                 = instruction_account->index_in_caller;
    fd_pubkey_t const * caller_pubkey = NULL;
    int err = fd_exec_instr_ctx_get_key_of_account_at_index( instr_ctx, caller_idx, &caller_pubkey );
    if( FD_UNLIKELY( err ) ) {
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
    }

    /* Check that the account is not read-only in the caller but writable in the callee */
    if( FD_UNLIKELY( instruction_account->is_writable && !fd_instr_acc_is_writable_idx( instr_ctx->instr, caller_idx ) ) ) {
      FD_BASE58_ENCODE_32_BYTES( caller_pubkey->uc, id_b58 );
      fd_log_collector_msg_many( instr_ctx, 2, id_b58, id_b58_len, "'s writable privilege escalated", 31UL );
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION;
    }

    /* If the account is signed in the callee, it must be signed by the caller or the program */
    if ( FD_UNLIKELY( instruction_account->is_signer && !( fd_instr_acc_is_signer_idx( instr_ctx->instr, caller_idx, NULL ) || fd_vm_syscall_cpi_is_signer( caller_pubkey, signers, signers_cnt ) ) ) ) {
      FD_BASE58_ENCODE_32_BYTES( caller_pubkey->uc, id_b58 );
      fd_log_collector_msg_many( instr_ctx, 2, id_b58, id_b58_len, "'s signer privilege escalated", 29UL );
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION;
    }
  }

  /* Copy the accounts with their normalized permissions over to the final instruction_accounts array,
     and set the callee_instr acct_flags. */
  for (ulong i = 0; i < duplicate_indicies_cnt; i++) {
    ulong duplicate_index = duplicate_indices[i];

    /* Failing this condition is technically impossible, but it is probably safest to keep this in
       so that we throw InstructionError::NotEnoughAccountKeys at the same point at Solana does,
       in the event any surrounding code is changed.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L432-L445 */
    if ( FD_LIKELY( duplicate_index < deduplicated_instruction_accounts_cnt ) ) {
      instruction_accounts[i] = deduplicated_instruction_accounts[duplicate_index];
      callee_instr->accounts[i].is_writable = !!(instruction_accounts[i].is_writable);
      callee_instr->accounts[i].is_signer   = !!(instruction_accounts[i].is_signer);
    } else {
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
    }
  }

  /* The callee program must also be one of the caller instruction
     accounts.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L379-L392 */
  ushort caller_map[ MAX_TX_ACCOUNT_LOCKS ];
  fd_exec_instr_ctx_instr_account_map( instr_ctx, caller_map );
  if( FD_UNLIKELY( caller_map[ program_idx_in_txn ]==USHORT_MAX ) ) {
    FD_BASE58_ENCODE_32_BYTES( callee_program_id_pubkey->uc, id_b58 );
    fd_log_collector_msg_many( instr_ctx, 2, "Unknown program ", 16UL, id_b58, id_b58_len );
    FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
    return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
  }

  *instruction_accounts_cnt = duplicate_indicies_cnt;

  return 0;
}

/**********************************************************************
   CROSS PROGRAM INVOCATION (Generic logic)
 **********************************************************************/

/* FD_CPI_MAX_SIGNER_CNT is the max amount of PDA signer addresses that
   a cross-program invocation can include in an instruction.

   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L63 */

#define FD_CPI_MAX_SIGNER_CNT              (16UL)

/* "Maximum number of account info structs that can be used in a single CPI
   invocation. A limit on account info structs is effectively the same as
   limiting the number of unique accounts.

   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L184-L185
   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L225-L235 */

#define FD_CPI_MAX_ACCOUNT_INFOS (255UL)

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L227 */
static inline ulong
get_cpi_max_account_infos( void ) {
  return FD_CPI_MAX_ACCOUNT_INFOS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/execution_budget.rs#L20-L21 */
static inline ulong
get_cpi_invoke_unit_cost( void ) {
  return FD_VM_INVOKE_UNITS;
}

/* fd_vm_syscall_cpi_check_instruction contains common instruction acct
   count and data sz checks. */

static int
fd_vm_syscall_cpi_check_instruction( ulong           acct_cnt,
                                     ulong           data_sz ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L207-L222 */
  if( FD_UNLIKELY( acct_cnt > FD_TXN_INSTR_ACCT_MAX ) ) {
    // SyscallError::MaxInstructionAccountsExceeded
    return FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNTS_EXCEEDED;
  }
  if( FD_UNLIKELY( data_sz>FD_RUNTIME_CPI_MAX_INSTR_DATA_LEN ) ) {
    // SyscallError::MaxInstructionDataLenExceeded
    return FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_DATA_LEN_EXCEEDED;
  }

  return FD_VM_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1341-L1382 */
static inline int
fd_vm_cpi_update_caller_account_region( fd_vm_t *                              vm,
                                        fd_vm_cpi_translated_account_t const * translated_account,
                                        fd_borrowed_account_t *                borrowed_account ) {
  fd_vm_cpi_caller_account_t const * caller_account = &translated_account->caller_account;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1352-L1354 */
  ulong address_space_reserved_for_account;
  if( vm->is_deprecated ) {
    address_space_reserved_for_account = caller_account->orig_data_len;
  } else {
    address_space_reserved_for_account = fd_ulong_sat_add( caller_account->orig_data_len, MAX_PERMITTED_DATA_INCREASE );
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1356-L1379 */
  if( address_space_reserved_for_account > 0UL ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1359-L1361 */
    fd_vm_acc_region_meta_t * acc_region_meta = &vm->acc_region_metas[ translated_account->index_in_caller ];
    fd_vm_input_region_t *    region          = &vm->input_mem_regions[ acc_region_meta->region_idx + 1UL ];

    /* Serialization already created a data region for every account,
       so Agave's modify_memory_region_of_account and
       create_memory_region_of_account reduce to the update below. */
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1366-L1371 */
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L23-L54 */
    fd_vm_input_region_sync( region, borrowed_account->acc );
    region->region_sz = (uint)fd_borrowed_account_get_data_len( borrowed_account );

    int err;
    int is_writable = fd_borrowed_account_can_data_be_changed( borrowed_account, &err );

    region->is_writable = (uchar)is_writable && ( err == FD_EXECUTOR_INSTR_SUCCESS );

    /* CPI can change cached input bounds and write permissions. */
    vm->region_ld_sz[ FD_VM_INPUT_REGION ] = 0U;
    vm->region_st_sz[ FD_VM_INPUT_REGION ] = 0U;
  }

  return FD_VM_SUCCESS;
}

/**********************************************************************
  CROSS PROGRAM INVOCATION HELPERS
 **********************************************************************/

static inline int
fd_vm_syscall_cpi_check_id( fd_pubkey_t const * program_id,
          uchar const * loader ) {
  return !memcmp( program_id, loader, sizeof(fd_pubkey_t) );
}

/* fd_vm_syscall_cpi_is_precompile returns true if the given program_id
   corresponds to a precompile. It does this by checking against a hardcoded
   list of known pre-compiles.

   This mirrors the behaviour in solana_sdk::precompiles::is_precompile
   https://github.com/anza-xyz/agave/blob/v4.5.0/precompiles/src/lib.rs#L75
 */
static inline int
fd_vm_syscall_cpi_is_precompile( fd_pubkey_t const * program_id ) {
  return fd_vm_syscall_cpi_check_id(program_id, fd_solana_keccak_secp_256k_program_id.key) |
         fd_vm_syscall_cpi_check_id(program_id, fd_solana_ed25519_sig_verify_program_id.key) |
         fd_vm_syscall_cpi_check_id(program_id, fd_solana_secp256r1_program_id.key);
}

/* fd_vm_syscall_cpi_check_authorized_program corresponds to
solana_bpf_loader_program::syscalls::cpi::check_authorized_program:
https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L238

It determines if the given program_id is authorized to execute a CPI call.
Returns 1 if authorized, 0 otherwise.
*/
static inline int
fd_vm_syscall_cpi_check_authorized_program( fd_pubkey_t const * program_id,
                                            uchar const *       instruction_data,
                                            ulong               instruction_data_len ) {
  /* FIXME: do this in a branchless manner? using bitwise comparison would probably be faster */
  return !( fd_vm_syscall_cpi_check_id(program_id, fd_solana_native_loader_id.key) ||
           fd_vm_syscall_cpi_check_id(program_id, fd_solana_bpf_loader_program_id.key) ||
           fd_vm_syscall_cpi_check_id(program_id, fd_solana_bpf_loader_deprecated_program_id.key) ||
           ( fd_vm_syscall_cpi_check_id(program_id, fd_solana_bpf_loader_upgradeable_program_id.key) &&
             !(( instruction_data_len != 0 && instruction_data[0] == FD_BPF_INSTR_UPGRADE ) ||
               ( instruction_data_len != 0 && instruction_data[0] == FD_BPF_INSTR_SET_AUTHORITY ) ||
               ( instruction_data_len != 0 && instruction_data[0] == FD_BPF_INSTR_SET_AUTHORITY_CHECKED ) ||
               ( instruction_data_len != 0 && instruction_data[0] == FD_BPF_INSTR_CLOSE ))) ||
           fd_vm_syscall_cpi_is_precompile( program_id ) );
}

/* The data and lamports fields are in an Rc<Refcell<T>> in the Rust ABI AccountInfo.
   These macros perform the equivalent of Rc<Refcell<T>>.as_ptr() in Agave.
   This function doesn't actually touch any memory.
   It performs pointer arithmetic.
 */
FD_FN_CONST static inline
ulong vm_syscall_cpi_acc_info_rc_refcell_as_ptr( ulong rc_refcell_vaddr ) {
  return rc_refcell_vaddr + offsetof(fd_vm_rc_refcell_t, payload);
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L529-L535
 */
FD_FN_CONST static inline
ulong vm_syscall_cpi_data_len_vaddr_c( ulong acct_info_vaddr, ulong data_len_haddr, ulong acct_info_haddr ) {
  return fd_ulong_sat_sub( fd_ulong_sat_add( acct_info_vaddr, data_len_haddr ), acct_info_haddr );
}

/**********************************************************************
  CROSS PROGRAM INVOCATION (C ABI)
 **********************************************************************/

#define VM_SYSCALL_CPI_ABI                     c
#define VM_SYSCALL_CPI_INSTR_T                 fd_vm_c_instruction_t
#define VM_SYSCALL_CPI_INSTR_ALIGN             (FD_VM_C_INSTRUCTION_ALIGN)
#define VM_SYSCALL_CPI_INSTR_SIZE              (FD_VM_C_INSTRUCTION_SIZE)
#define VM_SYSCALL_CPI_ACC_META_T              fd_vm_c_account_meta_t
#define VM_SYSCALL_CPI_ACC_META_ALIGN          (FD_VM_C_ACCOUNT_META_ALIGN)
#define VM_SYSCALL_CPI_ACC_META_SIZE           (FD_VM_C_ACCOUNT_META_SIZE)
#define VM_SYSCALL_CPI_ACC_INFO_T              fd_vm_c_account_info_t
#define VM_SYSCALL_CPI_ACC_INFO_ALIGN          (FD_VM_C_ACCOUNT_INFO_ALIGN)
#define VM_SYSCALL_CPI_ACC_INFO_SIZE           (FD_VM_C_ACCOUNT_INFO_SIZE)

/* VM_SYSCALL_CPI_INSTR_T accessors */
#define VM_SYSCALL_CPI_INSTR_DATA_ADDR( instr ) instr->data_addr
#define VM_SYSCALL_CPI_INSTR_DATA_LEN( instr )  instr->data_len
#define VM_SYSCALL_CPI_INSTR_ACCS_ADDR( instr ) instr->accounts_addr
#define VM_SYSCALL_CPI_INSTR_ACCS_LEN( instr )  instr->accounts_len
#define VM_SYSCALL_CPI_INSTR_PROGRAM_ID( vm, instr ) \
  FD_VM_MEM_HADDR_LD( vm, instr->program_id_addr, alignof(uchar), sizeof(fd_pubkey_t)  )

/* VM_SYSCALL_CPI_ACC_META_T accessors */
#define VM_SYSCALL_CPI_ACC_META_IS_WRITABLE( acc_meta ) acc_meta->is_writable
#define VM_SYSCALL_CPI_ACC_META_IS_SIGNER( acc_meta ) acc_meta->is_signer
#define VM_SYSCALL_CPI_ACC_META_PUBKEY( vm, acc_meta ) \
  FD_VM_MEM_HADDR_LD( vm, acc_meta->pubkey_addr, alignof(uchar), sizeof(fd_pubkey_t) )

/* VM_SYSCALL_CPI_ACC_INFO_T accessors */
#define VM_SYSCALL_CPI_ACC_INFO_PUBKEY_VADDR( vm, acc_info ) acc_info->pubkey_addr
#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR( vm, acc_info, decl ) \
  ulong decl = acc_info->lamports_addr;
#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS( vm, acc_info, decl ) \
  void * decl = FD_VM_MEM_HADDR_ST( vm, acc_info->lamports_addr, alignof(ulong), sizeof(ulong) );

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L548 */
#define VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR( vm, acc_info, decl ) \
  ulong decl = acc_info->data_addr;
#define VM_SYSCALL_CPI_ACC_INFO_METADATA( vm, acc_info, decl ) \
  ulong FD_EXPAND_THEN_CONCAT2(decl, _vm_addr) = acc_info->data_addr; \
  ulong FD_EXPAND_THEN_CONCAT2(decl, _len) = acc_info->data_sz;

#include "fd_vm_syscall_cpi_common.c"

#undef VM_SYSCALL_CPI_ABI
#undef VM_SYSCALL_CPI_INSTR_T
#undef VM_SYSCALL_CPI_INSTR_ALIGN
#undef VM_SYSCALL_CPI_INSTR_SIZE
#undef VM_SYSCALL_CPI_ACC_META_T
#undef VM_SYSCALL_CPI_ACC_META_ALIGN
#undef VM_SYSCALL_CPI_ACC_META_SIZE
#undef VM_SYSCALL_CPI_ACC_INFO_T
#undef VM_SYSCALL_CPI_ACC_INFO_ALIGN
#undef VM_SYSCALL_CPI_ACC_INFO_SIZE
#undef VM_SYSCALL_CPI_INSTR_DATA_ADDR
#undef VM_SYSCALL_CPI_INSTR_DATA_LEN
#undef VM_SYSCALL_CPI_INSTR_ACCS_ADDR
#undef VM_SYSCALL_CPI_INSTR_ACCS_LEN
#undef VM_SYSCALL_CPI_INSTR_PROGRAM_ID
#undef VM_SYSCALL_CPI_ACC_META_IS_WRITABLE
#undef VM_SYSCALL_CPI_ACC_META_IS_SIGNER
#undef VM_SYSCALL_CPI_ACC_META_PUBKEY
#undef VM_SYSCALL_CPI_ACC_INFO_PUBKEY_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS
#undef VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_METADATA

/**********************************************************************
   CROSS PROGRAM INVOCATION (Rust ABI)
 **********************************************************************/

#define VM_SYSCALL_CPI_ABI                     rust
#define VM_SYSCALL_CPI_INSTR_T                 fd_vm_rust_instruction_t
#define VM_SYSCALL_CPI_INSTR_ALIGN             (FD_VM_RUST_INSTRUCTION_ALIGN)
#define VM_SYSCALL_CPI_INSTR_SIZE              (FD_VM_RUST_INSTRUCTION_SIZE)
#define VM_SYSCALL_CPI_ACC_META_T              fd_vm_rust_account_meta_t
#define VM_SYSCALL_CPI_ACC_META_ALIGN          (FD_VM_RUST_ACCOUNT_META_ALIGN)
#define VM_SYSCALL_CPI_ACC_META_SIZE           (FD_VM_RUST_ACCOUNT_META_SIZE)
#define VM_SYSCALL_CPI_ACC_INFO_T              fd_vm_rust_account_info_t
#define VM_SYSCALL_CPI_ACC_INFO_ALIGN          (FD_VM_RUST_ACCOUNT_INFO_ALIGN)
#define VM_SYSCALL_CPI_ACC_INFO_SIZE           (FD_VM_RUST_ACCOUNT_INFO_SIZE)

/* VM_SYSCALL_CPI_INSTR_T accessors */
#define VM_SYSCALL_CPI_INSTR_DATA_ADDR( instr ) instr->data.addr
#define VM_SYSCALL_CPI_INSTR_DATA_LEN( instr )  instr->data.len
#define VM_SYSCALL_CPI_INSTR_ACCS_ADDR( instr ) instr->accounts.addr
#define VM_SYSCALL_CPI_INSTR_ACCS_LEN( instr )  instr->accounts.len
#define VM_SYSCALL_CPI_INSTR_PROGRAM_ID( vm, instr ) instr->pubkey

/* VM_SYSCALL_CPI_ACC_META_T accessors */
#define VM_SYSCALL_CPI_ACC_META_IS_WRITABLE( acc_meta ) acc_meta->is_writable
#define VM_SYSCALL_CPI_ACC_META_IS_SIGNER( acc_meta ) acc_meta->is_signer
#define VM_SYSCALL_CPI_ACC_META_PUBKEY( vm, acc_meta ) acc_meta->pubkey

/* VM_SYSCALL_CPI_ACC_INFO_T accessors */
#define VM_SYSCALL_CPI_ACC_INFO_PUBKEY_VADDR( vm, acc_info ) acc_info->pubkey_addr

/* The lamports and the account data are stored behind RefCells,
   so we have an additional layer of indirection to unwrap. */
#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR( vm, acc_info, decl )                                                                             \
    void const * FD_EXPAND_THEN_CONCAT2(decl, _hptr_) =                                                                                          \
      FD_VM_MEM_HADDR_LD( vm, vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->lamports_box_addr ), FD_VM_RC_REFCELL_ALIGN, sizeof(ulong) ); \
    /* Extract the vaddr embedded in the RefCell */                                                                                              \
    ulong decl = FD_LOAD( ulong, FD_EXPAND_THEN_CONCAT2(decl, _hptr_) );

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L392-L408 */
#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS( vm, acc_info, decl )                                                                                                     \
    ulong FD_EXPAND_THEN_CONCAT2(decl, _vaddr_) =                                                                                                                  \
      FD_LOAD( ulong, FD_VM_MEM_HADDR_LD( vm, vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->lamports_box_addr ), FD_VM_RC_REFCELL_ALIGN, sizeof(ulong) ) ); \
    void * decl = FD_VM_MEM_HADDR_ST( vm, FD_EXPAND_THEN_CONCAT2(decl, _vaddr_), alignof(ulong), sizeof(ulong) );

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L416-L428 */
#define VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR( vm, acc_info, decl )                                                                                   \
    if( FD_UNLIKELY( vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr ) >= FD_VM_MEM_MAP_INPUT_REGION_START ) ) {                \
      FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_POINTER );                                                                          \
      return FD_VM_SYSCALL_ERR_INVALID_POINTER;                                                                                                    \
    }                                                                                                                                              \
    /* Translate the vaddr to the slice */                                                                                                         \
    fd_vm_vec_t const * FD_EXPAND_THEN_CONCAT2(decl, _hptr_) =                                                                                     \
      FD_VM_MEM_HADDR_LD( vm, vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr ), FD_VM_RC_REFCELL_ALIGN, sizeof(fd_vm_vec_t) ); \
    /* Extract the vaddr embedded in the slice */                                                                                                  \
    ulong decl = FD_EXPAND_THEN_CONCAT2(decl, _hptr_)->addr;

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L162-L164 */
#define VM_SYSCALL_CPI_ACC_INFO_DATA_LEN_VADDR( vm, acc_info, decl ) \
    ulong decl = fd_ulong_sat_add( vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr ), sizeof(ulong) );

#define VM_SYSCALL_CPI_ACC_INFO_METADATA( vm, acc_info, decl )                                                                                     \
    /* Translate the vaddr to the slice */                                                                                                         \
    fd_vm_vec_t const * FD_EXPAND_THEN_CONCAT2(decl, _hptr_) =                                                                                     \
      FD_VM_MEM_HADDR_LD( vm, vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr ), FD_VM_RC_REFCELL_ALIGN, sizeof(fd_vm_vec_t) ); \
    /* Declare the vaddr of the slice's underlying byte array */                                                                                   \
    ulong FD_EXPAND_THEN_CONCAT2(decl, _vm_addr) = FD_EXPAND_THEN_CONCAT2(decl, _hptr_)->addr;                                                     \
    /* Declare the size of the slice's underlying byte array */                                                                                    \
    ulong FD_EXPAND_THEN_CONCAT2(decl, _len) = FD_EXPAND_THEN_CONCAT2(decl, _hptr_)->len;

#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_RC_REFCELL_VADDR( vm, acc_info, decl ) \
    ulong decl = vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->lamports_box_addr );

#define VM_SYSCALL_CPI_ACC_INFO_DATA_RC_REFCELL_VADDR( vm, acc_info, decl ) \
    ulong decl = vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr );

#include "fd_vm_syscall_cpi_common.c"

#undef VM_SYSCALL_CPI_ABI
#undef VM_SYSCALL_CPI_INSTR_T
#undef VM_SYSCALL_CPI_INSTR_ALIGN
#undef VM_SYSCALL_CPI_INSTR_SIZE
#undef VM_SYSCALL_CPI_ACC_META_T
#undef VM_SYSCALL_CPI_ACC_META_ALIGN
#undef VM_SYSCALL_CPI_ACC_META_SIZE
#undef VM_SYSCALL_CPI_ACC_INFO_T
#undef VM_SYSCALL_CPI_ACC_INFO_ALIGN
#undef VM_SYSCALL_CPI_ACC_INFO_SIZE
#undef VM_SYSCALL_CPI_INSTR_DATA_ADDR
#undef VM_SYSCALL_CPI_INSTR_DATA_LEN
#undef VM_SYSCALL_CPI_INSTR_ACCS_ADDR
#undef VM_SYSCALL_CPI_INSTR_ACCS_LEN
#undef VM_SYSCALL_CPI_INSTR_PROGRAM_ID
#undef VM_SYSCALL_CPI_ACC_META_IS_WRITABLE
#undef VM_SYSCALL_CPI_ACC_META_IS_SIGNER
#undef VM_SYSCALL_CPI_ACC_META_PUBKEY
#undef VM_SYSCALL_CPI_ACC_INFO_PUBKEY_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS
#undef VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_DATA_LEN_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_METADATA
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_RC_REFCELL_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_DATA_RC_REFCELL_VADDR

/**********************************************************************
   CROSS PROGRAM INVOCATION (V2 ABI)
 **********************************************************************/

#define VM_SYSCALL_CPI_ABI                     v2
#define VM_SYSCALL_CPI_V2                      1
#define VM_SYSCALL_CPI_INSTR_T                 fd_vm_c_instruction_t
#define VM_SYSCALL_CPI_INSTR_ALIGN             (FD_VM_C_INSTRUCTION_ALIGN)
#define VM_SYSCALL_CPI_INSTR_SIZE              (FD_VM_C_INSTRUCTION_SIZE)
#define VM_SYSCALL_CPI_ACC_META_T              fd_vm_v2_account_meta_t
#define VM_SYSCALL_CPI_ACC_META_ALIGN          (FD_VM_V2_ACCOUNT_META_ALIGN)
#define VM_SYSCALL_CPI_ACC_META_SIZE           (FD_VM_V2_ACCOUNT_META_SIZE)
#define VM_SYSCALL_CPI_ACC_INFO_T              fd_vm_v2_account_meta_t
#define VM_SYSCALL_CPI_ACC_INFO_ALIGN          (FD_VM_V2_ACCOUNT_META_ALIGN)
#define VM_SYSCALL_CPI_ACC_INFO_SIZE           (FD_VM_V2_ACCOUNT_META_SIZE)

#define VM_SYSCALL_CPI_INSTR_DATA_ADDR( instr ) instr->data_addr
#define VM_SYSCALL_CPI_INSTR_DATA_LEN( instr )  instr->data_len
#define VM_SYSCALL_CPI_INSTR_ACCS_ADDR( instr ) instr->accounts_addr
#define VM_SYSCALL_CPI_INSTR_ACCS_LEN( instr )  instr->accounts_len
#define VM_SYSCALL_CPI_INSTR_PROGRAM_ID( vm, instr ) \
  FD_VM_MEM_HADDR_LD( vm, instr->program_id_addr, alignof(uchar), sizeof(fd_pubkey_t)  )

#define VM_SYSCALL_CPI_ACC_META_IS_WRITABLE( acc_meta ) acc_meta->is_writable
#define VM_SYSCALL_CPI_ACC_META_IS_SIGNER( acc_meta ) acc_meta->is_signer
/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L967-L971 */
#define VM_SYSCALL_CPI_ACC_META_PUBKEY( vm, acc_meta ) (__extension__({                                      \
    ushort _account_index = acc_meta->account_index;                                                         \
    if( FD_UNLIKELY( _account_index>=vm->instr_ctx->instr->acct_cnt ) ) {                                    \
      FD_VM_ERR_FOR_LOG_INSTR( vm, FD_EXECUTOR_INSTR_ERR_MISSING_ACC );                                      \
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;                                                              \
    }                                                                                                        \
    (void const *)&vm->instr_ctx->txn_out->accounts.keys[                                                    \
      vm->instr_ctx->instr->accounts[ _account_index ].index_in_transaction ];                               \
  }))

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L912-L917 */
#define VM_SYSCALL_CPI_ACC_INFO_PUBKEY_VADDR( vm, acc_info ) (__extension__({                                \
    ushort _account_index = acc_info->account_index;                                                         \
    if( FD_UNLIKELY( _account_index>=vm->instr_ctx->instr->acct_cnt ) ) {                                    \
      FD_VM_ERR_FOR_LOG_INSTR( vm, FD_EXECUTOR_INSTR_ERR_MISSING_ACC );                                      \
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;                                                              \
    }                                                                                                        \
    vm->acc_region_metas[ _account_index ].vm_key_addr;                                                      \
  }))

static int
fd_vm_syscall_cpi_v2( void * _vm,
                      ulong  instruction_va,
                      ulong  acct_infos_va,
                      ulong  acct_info_cnt,
                      ulong  signers_seeds_va,
                      ulong  signers_seeds_cnt );

#include "fd_vm_syscall_cpi_common.c"

#undef VM_SYSCALL_CPI_ABI
#undef VM_SYSCALL_CPI_V2
#undef VM_SYSCALL_CPI_INSTR_T
#undef VM_SYSCALL_CPI_INSTR_ALIGN
#undef VM_SYSCALL_CPI_INSTR_SIZE
#undef VM_SYSCALL_CPI_ACC_META_T
#undef VM_SYSCALL_CPI_ACC_META_ALIGN
#undef VM_SYSCALL_CPI_ACC_META_SIZE
#undef VM_SYSCALL_CPI_ACC_INFO_T
#undef VM_SYSCALL_CPI_ACC_INFO_ALIGN
#undef VM_SYSCALL_CPI_ACC_INFO_SIZE
#undef VM_SYSCALL_CPI_INSTR_DATA_ADDR
#undef VM_SYSCALL_CPI_INSTR_DATA_LEN
#undef VM_SYSCALL_CPI_INSTR_ACCS_ADDR
#undef VM_SYSCALL_CPI_INSTR_ACCS_LEN
#undef VM_SYSCALL_CPI_INSTR_PROGRAM_ID
#undef VM_SYSCALL_CPI_ACC_META_IS_WRITABLE
#undef VM_SYSCALL_CPI_ACC_META_IS_SIGNER
#undef VM_SYSCALL_CPI_ACC_META_PUBKEY
#undef VM_SYSCALL_CPI_ACC_INFO_PUBKEY_VADDR

/* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/cpi.rs#L95-L123 */
int
fd_vm_syscall_sol_invoke_signed_v2( void * _vm,
                                    ulong  instruction_va,
                                    ulong  signers_seeds_va,
                                    ulong  signers_seeds_cnt,
                                    ulong  r4 FD_PARAM_UNUSED,
                                    ulong  r5 FD_PARAM_UNUSED ) {
  fd_vm_t * vm = (fd_vm_t *)_vm;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/cpi.rs#L103-L109 */
  if( FD_UNLIKELY( vm->is_deprecated ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_UNALIGNED_POINTER );
    return FD_VM_SYSCALL_ERR_SEGFAULT;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/cpi.rs#L111-L113 */
  fd_vm_c_instruction_t const * instruction =
    FD_VM_MEM_HADDR_LD( vm, instruction_va, FD_VM_C_INSTRUCTION_ALIGN, FD_VM_C_INSTRUCTION_SIZE );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/syscalls/src/cpi.rs#L115-L122 */
  return fd_vm_syscall_cpi_v2( vm, instruction_va, instruction->accounts_addr, instruction->accounts_len, signers_seeds_va, signers_seeds_cnt );
}
