#include "fd_vm_base.h"
#include "fd_vm_private.h"
#include "../../ballet/murmur3/fd_murmur3.h"
#include "../runtime/tests/fd_dump_pb.h"

/* Experiment: place the interpreter at a fixed 4 KiB-aligned address and
   shift everything after the entry block by FD_VM_INTERP_SHIFT+5 bytes
   (a jmp rel32 over int3 padding, executed once per call). */
#ifndef FD_VM_INTERP_SHIFT
#define FD_VM_INTERP_SHIFT 0
#endif

__attribute__((aligned(4096))) int
fd_vm_exec_notrace( fd_vm_t * vm ) {

  __asm__ volatile( ".byte 0xe9\n\t.long 1f-.-4\n\t.skip %c0, 0xcc\n1:" :: "i"(FD_VM_INTERP_SHIFT) );

# undef FD_VM_INTERP_EXE_TRACING_ENABLED

  ulong const * FD_RESTRICT text = vm->text;

  int err = FD_VM_SUCCESS;

  /* Run the VM */
# include "fd_vm_interp_core.c"

  return err;
}

int
fd_vm_exec_trace( fd_vm_t * vm ) {

# define FD_VM_INTERP_EXE_TRACING_ENABLED 1

  ulong const * FD_RESTRICT text = vm->text;

  int err = FD_VM_SUCCESS;

  /* Run the VM */
# include "fd_vm_interp_core.c"

# undef FD_VM_INTERP_EXE_TRACING_ENABLED

  return err;
}
