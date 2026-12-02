#ifndef HEADER_fd_src_flamenco_vm_recomp_fd_recomp_h
#define HEADER_fd_src_flamenco_vm_recomp_fd_recomp_h

/* On-the-fly basic-block JIT recompiler and execution engine
   for sBPFv3 on x86_64.

   Features:
   - On-demand Translation Block (TB) compilation: sBPFv3 -> RECOMP IR ->
     Optimized RECOMP IR -> native x86_64 machine code.
   - Direct TB chaining (in-place rel32 jump patching) + inline
     direct-mapped TB jump cache for CALL_REG and EXIT.
   - All 11 sBPF registers + vm pointer + CU counter live in x86_64
     GPRs across chained TBs, zero modifications to fd_vm_t layout.
   - Drop-in replacement for fd_vm_exec() on sBPFv3 VMs. */

#include "../fd_vm.h"

#define FD_RECOMP_DEFAULT_CODE_CAP (128UL * 1024UL * 1024UL) /* 128 MiB code cache */
#define FD_RECOMP_MAX_TBS          (524288U)
#define FD_RECOMP_TB_HASH_SZ       (1048576U) /* power of 2 */

struct fd_recomp;
typedef struct fd_recomp fd_recomp_t;

typedef struct fd_recomp_stats {
  ulong tb_compiled_cnt;      /* total TBs translated */
  ulong tb_chain_cnt;         /* direct TB-to-TB jump patches applied */
  ulong trampoline_entry_cnt; /* entries from C loop into native code */
  ulong cache_flush_cnt;      /* full code-cache flushes */
  ulong code_bytes_used;      /* current native code cache bytes */
} fd_recomp_stats_t;

FD_PROTOTYPES_BEGIN

/* fd_recomp_new allocates and initializes a RECOMP JIT context with an
   executable code cache of size code_cap (0 selects default 4 MiB). */
fd_recomp_t *
fd_recomp_new( ulong code_cap );

/* fd_recomp_delete releases all resources held by recomp.  No-op if NULL. */
void
fd_recomp_delete( fd_recomp_t * recomp );

/* fd_recomp_flush clears all translated TBs and resets the code cache
   (preserving the shared runtime trampoline/stubs). */
void
fd_recomp_flush( fd_recomp_t * recomp );

/* fd_recomp_exec_rev executes vm using the RECOMP JIT with an optional
   caller-supplied immutable 62-bit program revision prog_rev (non-zero
   for progcache-backed immutable records, e.g. (rec_idx<<32)|generation,
   avoiding content hashing and guaranteeing zero stale-TB reuse across
   arena evictions).  When prog_rev == 0, hashes the full program text
   and calldests metadata.  Returns the exact same FD_VM_SUCCESS or
   FD_VM_ERR_EBPF_* code as fd_vm_exec, with bit-exact vm state. */
int
fd_recomp_exec_rev( fd_recomp_t * recomp,
                 fd_vm_t *  vm,
                 ulong      prog_rev );

/* fd_recomp_exec is a convenience wrapper for fd_recomp_exec_rev(recomp, vm, 0). */
int
fd_recomp_exec( fd_recomp_t * recomp,
             fd_vm_t *  vm );

/* fd_recomp_set_heat_threshold sets the cumulative CU threshold before a
   program promotes from Tier-0 (interpreter) to Tier-1 (RECOMP JIT).
   0 (default) compiles immediately on first execution. */
void
fd_recomp_set_heat_threshold( fd_recomp_t * recomp,
                           ulong      cu_threshold );

/* fd_recomp_stats_query copies runtime JIT statistics into *out. */
void
fd_recomp_stats_query( fd_recomp_t const * recomp,
                    fd_recomp_stats_t * out );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_recomp_fd_recomp_h */
