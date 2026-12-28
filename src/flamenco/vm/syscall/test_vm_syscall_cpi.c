#include "fd_vm_syscall.h"

FD_STATIC_ASSERT( offsetof( fd_vm_vec_t, addr )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_vec_t, len  )== 8UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_vec_t       )==16UL, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_vec_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, program_id_addr )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, accounts_addr   )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, accounts_len    )==16UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, data_addr       )==24UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, data_len        )==32UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_c_instruction_t                  )==FD_VM_C_INSTRUCTION_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_c_instruction_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_c_account_meta_t, pubkey_addr )==0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_meta_t, is_writable )==8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_meta_t, is_signer   )==9UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_meta_t, _padding_0  )==10UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_c_account_meta_t              )==FD_VM_C_ACCOUNT_META_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_c_account_meta_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, pubkey_addr   )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, lamports_addr )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, data_sz       )==16UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, data_addr     )==24UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, owner_addr    )==32UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, rent_epoch    )==40UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, is_signer     )==48UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, is_writable   )==49UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, executable    )==50UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, _padding_0    )==51UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_c_account_info_t                )==FD_VM_C_ACCOUNT_INFO_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_c_account_info_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_rust_vec_t, addr )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_vec_t, cap  )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_vec_t, len  )==16UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_rust_vec_t       )==FD_VM_RUST_VEC_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_rust_vec_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_rust_instruction_t, accounts )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_instruction_t, data     )==24UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_instruction_t, pubkey   )==48UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_rust_instruction_t           )==FD_VM_RUST_INSTRUCTION_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_rust_instruction_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_meta_t, pubkey      )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_meta_t, is_signer   )==32UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_meta_t, is_writable )==33UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_rust_account_meta_t              )==FD_VM_RUST_ACCOUNT_META_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_rust_account_meta_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, pubkey_addr       )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, lamports_box_addr )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, data_box_addr     )== 16UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, owner_addr        )==24UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, rent_epoch        )==32UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, is_signer         )==40UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, is_writable       )==41UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, executable        )==42UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, _padding_0        )==43UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_rust_account_info_t                    )==FD_VM_RUST_ACCOUNT_INFO_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_rust_account_info_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_v2_account_meta_t, account_index )==0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_v2_account_meta_t, is_writable   )==2UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_v2_account_meta_t, is_signer     )==3UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_v2_account_meta_t                )==FD_VM_V2_ACCOUNT_META_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_v2_account_meta_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, borrow_state )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, is_signer    )== 1UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, is_writable  )== 2UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, executable   )== 3UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, _padding_0   )== 4UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, pubkey       )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, owner        )==40UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, lamports     )==72UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_runtime_account_t, data_len     )==80UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_runtime_account_t               )==FD_VM_RUNTIME_ACCOUNT_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_runtime_account_t )==1UL, layout );

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  /* TODO: Add runtime tests here */

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
