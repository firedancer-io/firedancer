/* fd_solfuzz.c contains support routines */

#define _GNU_SOURCE
#include "fd_solfuzz.h"
#include "../fd_bank.h"
#include "../fd_runtime_stack_tmpl.h"
#include "../fd_runtime.h"
#include "../../progcache/fd_progcache_admin.h"
#include <errno.h>
#include <sys/mman.h>
#include <unistd.h>
#include "../../../util/shmem/fd_shmem_private.h"

fd_wksp_t *
fd_wksp_demand_paged_new( char const * name,
                          uint         seed,
                          ulong        part_max,
                          ulong        data_max ) {
  ulong footprint = fd_wksp_footprint( part_max, data_max );
  if( FD_UNLIKELY( !footprint ) ) {
    FD_LOG_WARNING(( "invalid workspace params (part_max=%lu data_max=%lu)", part_max, data_max ));
    return NULL;
  }

  /* Round up footprint to nearest huge page size */
  footprint = fd_ulong_align_up( footprint, FD_SHMEM_HUGE_PAGE_SZ );

  /* Acquire anonymous demand-paged memory */
  void * mem;
  int    map_err = fd_shmem_private_map_rand( footprint, FD_SHMEM_HUGE_PAGE_SZ, FD_SHMEM_JOIN_MODE_READ_WRITE, &mem );
  if( FD_UNLIKELY( map_err ) ) {
    FD_LOG_WARNING(( "fd_shmem_private_map_rand() failed (%i-%s)", map_err, fd_io_strerror( map_err ) ));
    return NULL;
  }

  /* Indicate to kernel that hugepages are a fine backing store
     (Transparent Huge Pages) */
  if( FD_UNLIKELY( 0!=madvise( mem, footprint, MADV_HUGEPAGE ) ) ) {
    FD_LOG_WARNING(( "madvise() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    munmap( mem, footprint );
    return NULL;
  }

  /* Create workspace */
  fd_wksp_t * wksp = fd_wksp_join( fd_wksp_new( mem, name, seed, part_max, data_max ) );
  if( FD_UNLIKELY( !wksp ) ) {
    FD_LOG_WARNING(( "fd_wksp_new() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    munmap( mem, footprint );
    return NULL;
  }

  /* Register shared memory region */
  ulong fake_page_cnt = footprint>>FD_SHMEM_HUGE_LG_PAGE_SZ;
  int join_err = fd_shmem_join_anonymous(
      name,
      FD_SHMEM_JOIN_MODE_READ_WRITE,
      wksp,
      mem,
      FD_SHMEM_HUGE_PAGE_SZ,
      fake_page_cnt
  );
  if( FD_UNLIKELY( join_err ) ) {
    FD_LOG_WARNING(( "fd_shmem_join_anonymous() failed (%i-%s)", join_err, fd_io_strerror( join_err ) ));
    fd_wksp_delete( fd_wksp_leave( wksp ) );
    munmap( mem, footprint );
    return NULL;
  }

  return wksp;
}

void
fd_wksp_demand_paged_delete( fd_wksp_t * wksp ) {
  fd_wksp_delete_anon( wksp );
}

fd_solfuzz_runner_t *
fd_solfuzz_runner_new( fd_wksp_t *                         wksp,
                       ulong                               wksp_tag,
                       fd_solfuzz_runner_options_t const * options ) {

  int accdb_fd             = -1;
  int stake_delegations_fd = -1;

  /* Allocate objects */
  ulong const txn_max  = 16UL;
  ulong const progcache_sz = fd_progcache_shmem_min_sz( txn_max );
  ulong const spad_max = 2300000000UL; /* 2.3GB: 128 accounts * ~10MB + 100MB execute_wrapper
                                          out buf + 64MB cmp_binary_strict scratch + headroom
                                          + 4 more VM trace buffers of 128MiB */
  ulong const bank_max = 2UL;

  ulong const max_accounts         = 1024UL;
  ulong const max_live_slots       = txn_max;
  ulong const writes_per_slot      = 1024UL;
  ulong const partition_cnt        = 8192UL;
  ulong const partition_sz         = (1UL<<30UL);
  ulong const acquire_acct_max     = fd_accdb_cache_acquire_acct_max( 1 );
  ulong cache_footprint = 0UL;
  for( ulong class_idx=0UL; class_idx<FD_ACCDB_CACHE_CLASS_CNT; class_idx++ ) {
    cache_footprint += fd_accdb_cache_class_min_reserved( acquire_acct_max, class_idx ) * fd_accdb_cache_slot_sz[ class_idx ];
  }

  ulong accdb_shmem_sz = fd_accdb_shmem_footprint( max_accounts, max_live_slots,
                                                   writes_per_slot, partition_cnt,
                                                   cache_footprint, acquire_acct_max, 1UL, 0UL );
  ulong accdb_join_sz  = fd_accdb_footprint( max_live_slots, 0 );

  fd_solfuzz_runner_t * runner       = fd_wksp_alloc_laddr( wksp, alignof(fd_solfuzz_runner_t), sizeof(fd_solfuzz_runner_t),                                 wksp_tag );
  void *                accdb_shmem  = fd_wksp_alloc_laddr( wksp, fd_accdb_shmem_align(),       accdb_shmem_sz,                                              wksp_tag );
  void *                accdb_join   = fd_wksp_alloc_laddr( wksp, fd_accdb_align(),             accdb_join_sz,                                               wksp_tag );
  void *                pcache_mem   = fd_wksp_alloc_laddr( wksp, fd_progcache_shmem_align(),   fd_progcache_shmem_footprint( txn_max, progcache_sz ),       wksp_tag );
  uchar *               scratch      = fd_wksp_alloc_laddr( wksp, FD_PROGCACHE_SCRATCH_ALIGN,   FD_PROGCACHE_SCRATCH_FOOTPRINT,                              wksp_tag );
  void *                spad_mem     = fd_wksp_alloc_laddr( wksp, fd_spad_align(),              fd_spad_footprint( spad_max ),                               wksp_tag );
  void *                banks_mem    = fd_wksp_alloc_laddr( wksp, fd_banks_align(),             fd_banks_footprint( bank_max, 8UL, 2048UL, 2048UL ), wksp_tag );
  if( FD_UNLIKELY( !runner       ) ) { FD_LOG_WARNING(( "fd_wksp_alloc(solfuzz_runner) failed"                                            )); goto bail1; }
  if( FD_UNLIKELY( !accdb_shmem  ) ) { FD_LOG_WARNING(( "fd_wksp_alloc(accdb_shmem) failed"                                               )); goto bail1; }
  if( FD_UNLIKELY( !accdb_join   ) ) { FD_LOG_WARNING(( "fd_wksp_alloc(accdb_join) failed"                                                )); goto bail1; }
  if( FD_UNLIKELY( !pcache_mem   ) ) { FD_LOG_WARNING(( "fd_wksp_alloc(pcache) failed"                                                    )); goto bail1; }
  if( FD_UNLIKELY( !scratch      ) ) { FD_LOG_WARNING(( "fd_wksp_alloc(scratch) failed"                                                   )); goto bail1; }
  if( FD_UNLIKELY( !spad_mem     ) ) { FD_LOG_WARNING(( "fd_wksp_alloc(spad) failed (spad_max=%g)", (double)spad_max                      )); goto bail1; }
  if( FD_UNLIKELY( !banks_mem    ) ) { FD_LOG_WARNING(( "fd_wksp_alloc(banks) failed (bank_max=%lu)", bank_max                            )); goto bail1; }

  /* Create objects */
  fd_memset( runner, 0, sizeof(fd_solfuzz_runner_t) );
  runner->wksp     = wksp;
  runner->wksp_tag = wksp_tag;

  /* Create accdb backed by memfd */
  accdb_fd = memfd_create( "accdb_fuzz", 0 );
  if( FD_UNLIKELY( accdb_fd<0 ) ) { FD_LOG_WARNING(( "memfd_create failed (%i-%s)", errno, fd_io_strerror( errno ) )); goto bail1; }
  runner->accdb_fd = accdb_fd;
  stake_delegations_fd = memfd_create( "stake_delegations_fuzz", 0 );
  if( FD_UNLIKELY( stake_delegations_fd<0 ) ) { FD_LOG_WARNING(( "memfd_create failed (%i-%s)", errno, fd_io_strerror( errno ) )); goto bail1; }
  runner->stake_delegations_fd = stake_delegations_fd;

  fd_accdb_shmem_t * shmem = fd_accdb_shmem_join(
      fd_accdb_shmem_new( accdb_shmem, max_accounts, max_live_slots,
                          writes_per_slot, partition_cnt,
                          partition_sz, cache_footprint, acquire_acct_max, 1, 42UL, 1UL, 0UL ) );
  if( FD_UNLIKELY( !shmem ) ) goto bail1;
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( accdb_join, shmem, accdb_fd, 0UL, NULL, NULL, 0UL, 0 ) );
  if( FD_UNLIKELY( !accdb ) ) goto bail1;
  runner->accdb_shmem = shmem;
  runner->accdb       = accdb;

  /* Create root fork (sentinel parent) */
  runner->root_fork_id = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val=USHORT_MAX } );

  void * shpcache = fd_progcache_shmem_new( pcache_mem, wksp_tag, 1UL, txn_max, progcache_sz );
  if( FD_UNLIKELY( !shpcache ) ) goto bail2;
  if( FD_UNLIKELY( !fd_progcache_join( runner->progcache, pcache_mem, scratch, FD_PROGCACHE_SCRATCH_FOOTPRINT ) ) ) goto bail2;

  runner->runtime = fd_wksp_alloc_laddr( wksp, alignof(fd_runtime_t), sizeof(fd_runtime_t), wksp_tag );
  if( FD_UNLIKELY( !runner->runtime ) ) goto bail2;
  runner->bundle_overlay_buf = fd_wksp_alloc_laddr( wksp, 64UL, FD_BUNDLE_OVERLAY_BUF_SZ, wksp_tag );
  if( FD_UNLIKELY( !runner->bundle_overlay_buf ) ) goto bail2;
  runner->runtime->accounts.executable_cnt = 0UL;
  runner->runtime->accounts.account_cnt    = 0UL;
  runner->runtime->sysvar_bank_seq         = 0UL;
  fd_memset( &runner->runtime->bundle, 0, sizeof(runner->runtime->bundle) );
  fd_runtime_set_bundle_overlay( runner->runtime, runner->bundle_overlay_buf, FD_BUNDLE_OVERLAY_BUF_SZ );
  runner->runtime_stack = fd_wksp_alloc_laddr( wksp, fd_runtime_stack_align(), fd_runtime_stack_footprint( 2048UL, 2048UL, 2048UL ), wksp_tag );
  if( FD_UNLIKELY( !runner->runtime_stack ) ) goto bail2;
  if( FD_UNLIKELY( !fd_runtime_stack_join( fd_runtime_stack_new( runner->runtime_stack, 2048UL, 2048UL, 2048UL, 999UL ) ) ) ) goto bail2;

  runner->spad = fd_spad_join( fd_spad_new( spad_mem, spad_max ) );
  if( FD_UNLIKELY( !runner->spad ) ) goto bail2;
  /* Use 2048 for max_vote_accounts to match fd_banks_footprint above (avoids buffer overrun) */
  runner->banks = fd_banks_join( fd_banks_new( banks_mem, stake_delegations_fd, bank_max, 8UL, 2048UL, 32768UL, 2048UL, 0, 8888UL ) );
  if( FD_UNLIKELY( !runner->banks ) ) goto bail2;
  FD_TEST( fd_stake_delegations_join( fd_banks_stake_delegations_root_query( runner->banks ), stake_delegations_fd ) );

  /* Runtime block execution requires every non-genesis bank to have a
     parent.  Keep the root bank as that parent and run harnesses against
     its child. */
  fd_bank_t * root_bank = fd_banks_init_bank( runner->banks );
  if( FD_UNLIKELY( !root_bank ) ) goto bail2;
  runner->bank = fd_banks_new_bank( runner->banks, root_bank->idx, 0L, 0 );
  if( FD_UNLIKELY( !runner->bank ) ) goto bail2;
  runner->bank = fd_banks_clone_from_parent( runner->banks, runner->bank->idx );
  if( FD_UNLIKELY( !runner->bank ) ) goto bail2;
  runner->bank->f.slot = 0UL;

  runner->enable_vm_tracing = options->enable_vm_tracing;
  FD_TEST( runner->progcache->join->shmem );

  ulong tags[1] = { wksp_tag };
  fd_wksp_usage_t usage[1];
  fd_wksp_usage( wksp, tags, 1UL, usage );
  runner->wksp_baseline_used_sz = usage->used_sz;

  return runner;

bail2:
  fd_wksp_free_laddr( runner->runtime_stack );
  fd_wksp_free_laddr( runner->bundle_overlay_buf );
  fd_wksp_free_laddr( runner->runtime );
  if( runner->spad ) fd_spad_delete( fd_spad_leave( runner->spad ) );
  if( shpcache     ) fd_progcache_shmem_delete( shpcache );
bail1:
  if( accdb_fd>=0 ) close( accdb_fd );
  if( stake_delegations_fd>=0 ) close( stake_delegations_fd );
  fd_wksp_free_laddr( scratch      );
  fd_wksp_free_laddr( pcache_mem   );
  fd_wksp_free_laddr( accdb_join   );
  fd_wksp_free_laddr( accdb_shmem  );
  fd_wksp_free_laddr( spad_mem     );
  fd_wksp_free_laddr( banks_mem    );
  fd_wksp_free_laddr( runner       );
  FD_LOG_WARNING(( "fd_solfuzz_runner_new failed" ));
  return NULL;
}

void
fd_solfuzz_runner_delete( fd_solfuzz_runner_t * runner ) {

  /* accdb cleanup is handled by the memfd close */

  uchar * scratch = runner->progcache->scratch;
  fd_progcache_shmem_t * shpcache = NULL;
  fd_progcache_leave( runner->progcache, &shpcache );

  fd_wksp_free_laddr( scratch );
  fd_wksp_free_laddr( fd_progcache_shmem_delete( shpcache ) );
  fd_wksp_free_laddr( runner->runtime_stack );
  fd_wksp_free_laddr( runner->runtime );
  fd_wksp_free_laddr( runner->accdb );
  fd_wksp_free_laddr( runner->accdb_shmem );
  FD_TEST( !close( runner->accdb_fd ) );
  fd_wksp_free_laddr( fd_spad_delete( fd_spad_leave( runner->spad ) ) );
  FD_TEST( !close( runner->stake_delegations_fd ) );
  if( runner->bundle_overlay_buf ) fd_wksp_free_laddr( runner->bundle_overlay_buf );
  fd_wksp_free_laddr( runner->banks );
  fd_wksp_free_laddr( runner );
}

void
fd_solfuzz_runner_leak_check( fd_solfuzz_runner_t * runner ) {
  if( FD_UNLIKELY( fd_spad_frame_used( runner->spad ) ) ) {
    FD_LOG_CRIT(( "leaked spad frame" ));
  }

  if( FD_UNLIKELY( runner->progcache->join->shmem->txn.child_head_idx != UINT_MAX ) ) {
    FD_LOG_CRIT(( "leaked a txn in progcache" ));
  }

  ulong tags[1] = { runner->wksp_tag };
  fd_wksp_usage_t usage[1];
  fd_wksp_usage( runner->wksp, tags, 1UL, usage );
  if( FD_UNLIKELY( usage->used_sz != runner->wksp_baseline_used_sz ) ) {
    FD_LOG_CRIT(( "leaked wksp allocations: %lu bytes with tag %lu (baseline %lu bytes, delta %+ld)",
                  usage->used_sz, runner->wksp_tag,
                  runner->wksp_baseline_used_sz,
                  (long)usage->used_sz - (long)runner->wksp_baseline_used_sz ));
  }
}
