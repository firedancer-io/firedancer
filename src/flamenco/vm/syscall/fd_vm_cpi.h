#ifndef HEADER_fd_src_flamenco_vm_syscall_fd_vm_cpi_h
#define HEADER_fd_src_flamenco_vm_syscall_fd_vm_cpi_h

#ifndef HEADER_fd_src_flamenco_vm_syscall_fd_vm_syscall_h
#error "Do not include this directly; use fd_vm_syscall.h"
#endif

/* fd_vm_cpi contains type definitions for the cross-program-invocation
   (CPI) API.  These types are passed from the virtual machine to the
   CPI syscall handlers and are thus untrusted.  Addresses are in VM
   address space.  Struct parameter offsets and sizes match exactly.
   Structs also have alignment requirements in VM address space.  These
   alignments are provided as const macros.  Alignment is not checked
   for deprecated loader programs, so host addresses may be unaligned.
   Thus, all structs support unaligned access (i.e. alignof(type)==1UL).

   Unfortunately, the Solana protocol provides this API twice:
   In a C-style ABI and in Rust ABI. */


/* Structs fd_vm_c_{...}_t are part of the C ABI for the cross-program
   invocation syscall API. */

#define FD_VM_C_INSTRUCTION_ALIGN (8UL)
#define FD_VM_C_INSTRUCTION_SIZE  (40UL)

struct __attribute__((packed)) fd_vm_c_instruction {
  ulong  program_id_addr;
  ulong  accounts_addr;
  ulong  accounts_len;
  ulong  data_addr;
  ulong  data_len;
};

typedef struct fd_vm_c_instruction fd_vm_c_instruction_t;

#define FD_VM_C_ACCOUNT_META_ALIGN (8UL)
#define FD_VM_C_ACCOUNT_META_SIZE  (16UL)
struct __attribute__((packed)) fd_vm_c_account_meta {
  ulong pubkey_addr;
  uchar is_writable;
  uchar is_signer;
  uchar _padding_0[6];
};

typedef struct fd_vm_c_account_meta fd_vm_c_account_meta_t;

#define FD_VM_C_ACCOUNT_INFO_ALIGN (8UL)
#define FD_VM_C_ACCOUNT_INFO_SIZE  (56UL)

struct __attribute__((packed)) fd_vm_c_account_info {
  ulong pubkey_addr;
  ulong lamports_addr;
  ulong data_sz;
  ulong data_addr;
  ulong owner_addr;
  ulong rent_epoch;
  uchar is_signer;
  uchar is_writable;
  uchar executable;
  uchar _padding_0[5];
};

typedef struct fd_vm_c_account_info fd_vm_c_account_info_t;

/* Structs fd_vm_rust_{...}_t are part of the Rust ABI for the
   cross-program-invocation syscall API. */

/* fd_vm_rust_vec_t is Rust type Vec<_> using the default allocator. */

#define FD_VM_RUST_VEC_ALIGN (8UL)
#define FD_VM_RUST_VEC_SIZE  (24UL)

struct __attribute__((packed)) fd_vm_rust_vec {
  ulong addr;
  ulong cap;
  ulong len;
};

typedef struct fd_vm_rust_vec fd_vm_rust_vec_t;

#define FD_VM_RUST_RC_ALIGN (8UL)

#define FD_VM_RUST_INSTRUCTION_ALIGN (8UL)
#define FD_VM_RUST_INSTRUCTION_SIZE  (80UL)

struct __attribute__((packed)) fd_vm_rust_instruction {
  fd_vm_rust_vec_t accounts;    /* points to fd_vm_rust_account_meta_t */
  fd_vm_rust_vec_t data;        /* points to bytes */
  uchar            pubkey[32];
};

typedef struct fd_vm_rust_instruction fd_vm_rust_instruction_t;

#define FD_VM_RUST_ACCOUNT_META_SIZE  (34UL)
#define FD_VM_RUST_ACCOUNT_META_ALIGN (1UL)

struct __attribute__((packed)) fd_vm_rust_account_meta {
  uchar pubkey[32];
  uchar is_signer;
  uchar is_writable;
};

typedef struct fd_vm_rust_account_meta fd_vm_rust_account_meta_t;

#define FD_VM_RUST_ACCOUNT_INFO_ALIGN (8UL)
#define FD_VM_RUST_ACCOUNT_INFO_SIZE  (48UL)

struct __attribute__((packed)) fd_vm_rust_account_info {
  ulong pubkey_addr;          /* points to uchar[32] */
  ulong lamports_box_addr;    /* points to Rc with embedded RefCell which points to u64 */
  ulong data_box_addr;        /* points to Rc with embedded RefCell which contains slice which points to bytes */
  ulong owner_addr;           /* points to uchar[32] */
  ulong rent_epoch;
  uchar is_signer;
  uchar is_writable;
  uchar executable;
  uchar _padding_0[5];
};

typedef struct fd_vm_rust_account_info fd_vm_rust_account_info_t;

/* fd_vm_v2_account_meta_t is part of the sol_invoke_signed_v2 ABI.  The
   instruction itself is a fd_vm_c_instruction_t. */

#define FD_VM_V2_ACCOUNT_META_ALIGN (2UL)
#define FD_VM_V2_ACCOUNT_META_SIZE  (4UL)

struct __attribute__((packed)) fd_vm_v2_account_meta {
  ushort account_index; /* index into the caller's instruction accounts */
  uchar  is_writable;
  uchar  is_signer;
};

typedef struct fd_vm_v2_account_meta fd_vm_v2_account_meta_t;

/* fd_vm_runtime_account_t is the header of an account serialized into
   the ABIv1 input region.  Account data follows immediately after. */

#define FD_VM_RUNTIME_ACCOUNT_ALIGN (8UL)
#define FD_VM_RUNTIME_ACCOUNT_SIZE  (88UL)

struct __attribute__((packed)) fd_vm_runtime_account {
  uchar borrow_state;
  uchar is_signer;
  uchar is_writable;
  uchar executable;
  uchar _padding_0[4];
  uchar pubkey[32];
  uchar owner[32];
  ulong lamports;
  ulong data_len;
};

typedef struct fd_vm_runtime_account fd_vm_runtime_account_t;

FD_STATIC_ASSERT( sizeof(fd_vm_v2_account_meta_t)==FD_VM_V2_ACCOUNT_META_SIZE, layout );
FD_STATIC_ASSERT( sizeof(fd_vm_runtime_account_t)==FD_VM_RUNTIME_ACCOUNT_SIZE, layout );

/* These define the in-memory layout of Rc<Refcell<T>> types to
   facilitate checks on Rust AccountInfo fields.
 */

#define FD_VM_RC_REFCELL_ALIGN (8UL)

struct __attribute__((packed)) fd_vm_rc_refcell {
  ulong strong;    /* Rc */
  ulong weak;      /* Rc */
  ulong borrow;    /* RefCell */
  ulong payload[]; /* Underlying data */
};
typedef struct fd_vm_rc_refcell fd_vm_rc_refcell_t;

struct __attribute__((packed)) fd_vm_rc_refcell_vec {
  ulong strong; /* Rc */
  ulong weak;   /* Rc */
  ulong borrow; /* RefCell */
  ulong addr;   /* Slice */
  ulong len;    /* Slice */
};
typedef struct fd_vm_rc_refcell_vec fd_vm_rc_refcell_vec_t;

FD_STATIC_ASSERT( sizeof(fd_vm_rc_refcell_t)+sizeof(fd_vm_vec_t)==sizeof(fd_vm_rc_refcell_vec_t), sizeof_fd_vm_rc_refcell_vec_t );

struct __attribute__((packed)) fd_vm_rc_refcell_ref {
  ulong strong; /* Rc */
  ulong weak;   /* Rc */
  ulong borrow; /* RefCell */
  ulong addr;   /* Ref */
};
typedef struct fd_vm_rc_refcell_ref fd_vm_rc_refcell_ref_t;

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L263-L286

   This struct caches the result of a translated CallerAccount,
   which could be translated from the Rust, C, or v2 ABI.
   It serves the same purpose as the corresponding struct in Agave.
   Essentially, it caches the results of translations that have been
   performed leading up to the CPI.
   vm_data_vaddr retains the caller's VM data address for account
   synchronization.
 */
struct fd_vm_cpi_caller_account {
  void *        lamports;         /* ulong, possibly unaligned */
  fd_pubkey_t * owner;
  ulong         orig_data_len;
  ulong         vm_data_vaddr;
  void *        ref_to_len_in_vm; /* ulong, possibly unaligned */
};
typedef struct fd_vm_cpi_caller_account fd_vm_cpi_caller_account_t;

/* TranslatedAccount is responsible for storing the result of Agave's
   solana_program_runtime::cpi::SyscallInvokeSigned::translate_accounts.

   The control and data flow matches Agave 1-1 for ease of auditability.

   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1095-L1101 */
struct fd_vm_cpi_translated_account {
  ushort                     index_in_caller;
  fd_vm_cpi_caller_account_t caller_account;
  uchar                      update_caller_account_region;
  uchar                      update_caller_account_info;
};
typedef struct fd_vm_cpi_translated_account fd_vm_cpi_translated_account_t;

#endif /* HEADER_fd_src_flamenco_vm_syscall_fd_vm_cpi_h */
