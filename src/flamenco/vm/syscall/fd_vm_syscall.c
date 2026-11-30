#include "fd_vm_syscall.h"

/* https://github.com/anza-xyz/agave/blob/v2.2.20/programs/bpf_loader/src/syscalls/mod.rs#L392-L396 */

fd_vm_syscall_t const fd_vm_syscall_tbl[ FD_SBPF_SYSCALL_SLOT_CNT ] = {
# define X( key, name, func, gate_ ) [ FD_SBPF_SYSCALL_SLOT( key ) ] = { key, gate_, func, name },
  FD_SBPF_SYSCALLS( X )
# undef X
};
