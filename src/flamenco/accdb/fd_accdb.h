#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_h

#include "fd_accdb_base.h"
#include "fd_accdb_shmem.h"

/* The accdb is a fork aware database that can be queried to get the
   current state of any accounts as-of a given fork, and update them. */

#define FD_ACCDB_ALIGN (128UL)

/* Well-known file descriptor numbers for the accounts database backing
   file.  Tiles inherit these from the parent process which dups the
   accounts file to these fds before fork+exec, so seccomp filters can
   pin syscalls to a fixed fd.  fd 123462 is reserved by XDP. */

#define FD_ACCDB_FD_RW (123461)
#define FD_ACCDB_FD_RO (123460)

/* Well-known fd for the scratch spill file (T2 spill tiers).  Opened,
   fallocated and unlinked at boot; only the joiner running
   fd_accdb_background (T2) uses it. */

#define FD_ACCDB_SCRATCH_FD (123450)

/* Well-known fds for the accounts index file (index mode).  Opened
   O_TRUNC, unlinked and fallocated at boot; explicit I/O only. */

#define FD_ACCDB_IDX_FD_RW (123447)
#define FD_ACCDB_IDX_FD_RO (123446)

/* Well-known fd for the snapshot stage file (index mode): opened
   O_DIRECT, O_TRUNC and unlinked at boot; snapin and the accdb tile. */

#define FD_ACCDB_STAGE_FD (123441)

struct fd_accdb_entry {
  uchar   pubkey[ 32UL ];
  uchar   owner[ 32UL ];
  ulong   lamports;
  int     executable;

  ulong   data_len;
  uchar * data;

  uchar   prior_owner[ 32UL ];
  ulong   prior_lamports;
  int     prior_executable;
  ulong   prior_data_len;
  uchar * prior_data;

  int     commit;
  int     pd_write;

  int     _writable;
  int     _overwrite;

  ushort  _fork_id;
  uint    _generation;
  uint    _acc_map_idx;

  /* _acc is the version acquired (UINT_MAX if none), _cidx the line
     held for it, and _staging (writable only) the 10 MiB line the
     account is written in.  Lines are packed cidx (class, index). */
  uint    _acc;
  uint    _cidx;
  uint    _staging;
};

typedef struct fd_accdb_entry fd_acc_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_accdb_align( void );

FD_FN_CONST ulong
fd_accdb_footprint( ulong max_live_slots,
                    int   compaction );

/* fd_accdb_new constructs the local joiner state for an accdb writer
   (or compaction tile).  fd is an O_RDWR fd of the on-disk file.

   external_epoch_cnt and external_epoch_slots provide a list of
   additional epoch publish slots to scan during compaction's
   deferred-free reclamation.  These point at memory owned by other
   processes (typically the per-tile fseq of read-only consumers like
   the rpc tile), mapped read-only into this joiner's address space.
   Each *external_epoch_slots[i] is updated by the owning RO joiner
   on each epoch-protected operation (and reset to ULONG_MAX when
   idle), and is used by this joiner's compaction scan to determine
   when on-disk partitions can be safely reclaimed.

   For joiners that do not need to track external RO consumers (i.e.
   any joiner that is not the compaction tile, or a writer-only
   topology), pass external_epoch_cnt=0 and external_epoch_slots=NULL.
   The pointer array is borrowed and must remain valid for the
   lifetime of the join.

   sleep, if non-NULL, is the sleep object the accdb tile parks on and
   sleep_tile_id its tile id there.  The join rings it whenever it hands
   the tile work (a command, or a size class running out of free line
   hints for this join).  NULL when the accdb tile spins.

   scratch_fd is an O_RDWR fd of the scratch spill file
   (fd_accdb_scratch_sz bytes, fallocated), required on the joiner
   that runs fd_accdb_background; -1 on every other joiner.

   compaction must match the value given to fd_accdb_footprint.

   idx_fd is the index file fd (FD_ACCDB_IDX_FD_RW) for joiners that do
   index I/O in index mode (the accdb tile, snapin), else -1.  stage_fd
   is the snapshot stage file (FD_ACCDB_STAGE_FD, O_DIRECT), or -1 to
   stage in the index file; every joiner of a shmem passes the same.

   place_window is FD_ACCDB_PLACE_WINDOW bytes of 4 KiB aligned scratch
   shared by all snapshot writers of this shmem (index-mode staging and
   placement), else NULL. */

struct fd_sleep_private;

void *
fd_accdb_new( void *                    ljoin,
              fd_accdb_shmem_t *        shmem,
              int                       fd,
              int                       scratch_fd,
              ulong                     external_epoch_cnt,
              ulong const **            external_epoch_slots,
              struct fd_sleep_private * sleep,
              ulong                     sleep_tile_id,
              int                       compaction,
              int                       idx_fd,
              int                       stage_fd,
              void *                    place_window );

fd_accdb_t *
fd_accdb_join( void * shaccdb );

/* fd_accdb_join_readonly is the read-only counterpart of fd_accdb_new +
   fd_accdb_join.  shmem_ro may point into a read-only mapping of the
   shmem region; the function will not write to it.  my_epoch_slot_rw
   must point at a ulong owned by this joiner that it can write to
   (typically a private per-tile fseq that the accdb tile maps read-only
   and passes through external_epoch_slots[] in fd_accdb_new).  fd_ro
   must be opened O_RDONLY on the same file the writer joiner opened RW.

   The joiner publishes its current epoch into *my_epoch_slot_rw on
   entry to each epoch-protected operation (and resets to ULONG_MAX on
   exit).  The accdb tile's compaction scan observes this slot via its
   external_epoch_slots[] pointer and defers partition reclamation
   accordingly, the same way it does for in-shmem joiner_epochs[].

   Only fd_accdb_read_one_nocache, fd_accdb_read_one_meta, fd_accdb_exists,
   fd_accdb_lamports, fd_accdb_data_len, and fd_accdb_metrics are supported
   on a readonly join; any other API is undefined behavior. */

fd_accdb_t *
fd_accdb_join_readonly( void *             ljoin,
                        fd_accdb_shmem_t * shmem_ro,
                        ulong *            my_epoch_slot_rw,
                        int                fd_ro,
                        int                idx_fd_ro );

/* fd_accdb_snapshot_load_{begin,end} suspend compaction while snapshot
   writers build the index.  New layer-0 partitions are tagged Cold;
   load_end waits for any pending root / purge requests to complete and
   opens a fresh Hot partition for runtime writes.  Call begin before
   any writer starts and end after all writers stop. */

void
fd_accdb_snapshot_load_begin( fd_accdb_t * accdb );

void
fd_accdb_snapshot_load_end( fd_accdb_t * accdb );

/* fd_accdb_snapshot_recover_delta appends into the accdb delta set the
   accounts modified at fork_id.

   This is intended to be used after booting off an incremental snapshot
   and allows the validator to create additional incremental snaps.

   Not thread safe: assumes no one but the calling thread is accessing
   accdb deltas.  Returns 0 on success, -1 if the delta map is too small. */

int
fd_accdb_snapshot_recover_delta( fd_accdb_t *       accdb,
                                 fd_accdb_fork_id_t fork_id );

/* fd_accdb_for_each_modified calls fn( ctx, pubkey ) once for every
   account committed on fork_id, in no particular order.  Overwrites on
   the same fork do not add calls.  Nothing may commit to fork_id
   during the call.  fn may read accounts. */

typedef void (*fd_accdb_modified_fn_t)( void * ctx, uchar const pubkey[ 32 ] );

void
fd_accdb_for_each_modified( fd_accdb_t *           accdb,
                            fd_accdb_fork_id_t     fork_id,
                            fd_accdb_modified_fn_t fn,
                            void *                 ctx );

/* fd_accdb_snapshot_recovery_t captures layer-0 write head metadata.
   Used by fd_accdb_snapshot_{save,revert}_whead to save and restore
   accdb state across an incremental snapshot attempt. */

struct fd_accdb_snapshot_recovery {
  ulong whead_val;             /* whead[0].val */
  int   has_partition;         /* has_partition[0] */
  ulong partition_max;         /* partition_max */
  ulong disk_current_bytes;    /* disk_current_bytes metric */
  ulong savepoint_bytes_freed; /* bytes_freed of the save-point partition */
};

typedef struct fd_accdb_snapshot_recovery fd_accdb_snapshot_recovery_t;

/* fd_accdb_snapshot_save_whead captures the current layer-0 write head,
   partition state, and disk_current_bytes metric into the provided
   recovery struct.  Also captures the save-point partition's
   bytes_freed. */

void
fd_accdb_snapshot_save_whead( fd_accdb_t *                   accdb,
                              fd_accdb_snapshot_recovery_t * out );

/* fd_accdb_snapshot_revert_whead restores the layer-0 write head to a
   previously saved position.

   It waits for the accdb tile to apply pending root / purge requests
   (including the purge of the incremental fork) and release what they
   retired before releasing partitions.

   Previously allocated partitions (with indices in the range
   [saved_partition_max, current partition_max)) are released back
   to the partition pool.  disk_current_bytes is restored to the saved
   value rather than computed per-partition, and the save-point
   partition's bytes_freed and write_offset are reset. */

void
fd_accdb_snapshot_revert_whead( fd_accdb_t *                         accdb,
                                fd_accdb_snapshot_recovery_t const * recover );

/* fd_accdb_attach_child allocates a new fork as a child of
   parent_fork_id and returns the new fork's id.  This must be done
   any time a new fork is being inserted into the accounts database,
   so that the accounts database can maintain ancestry information
   in order to support queries correctly.

   To create the initial root fork, pass a sentinel value with
   val==USHORT_MAX as parent_fork_id.  This must be done exactly
   once, before any other fork operations.

   For non-root forks, parent_fork_id must refer to a fork that has
   already been attached.  The ancestry must form a tree and it is
   undefined behavior to create cycles.

   Forks removed by advance_root or purge hold their pool slot until
   the accdb tile has applied the request and concurrent readers have
   drained.  If the pool is full, this call blocks until the accdb tile
   has applied all pending requests and released retired slots (which
   waits on concurrent readers).  It is a fatal error if the pool is
   still full afterwards. */

fd_accdb_fork_id_t
fd_accdb_attach_child( fd_accdb_t *       accdb,
                       fd_accdb_fork_id_t parent_fork_id );

/* fd_accdb_advance_root advances the root of the accounts database to
   the given fork_id.  fork_id must be a direct child of the root most
   recently passed to advance_root (or the initial root).

   Any competing sibling forks (and their entire subtrees) are removed.
   For accounts updated on the newly rooted fork, any older versions on
   ancestor forks are tombstoned for later compaction.

   Does not block.  The fork tree is updated immediately (fork_id may
   be advanced past right away); the index work is done asynchronously
   by the accdb tile.  Reads on fork_id and its descendants are correct
   before that work completes.  The old root fork slot is recycled
   after the accdb tile applies the request and reader epochs drain.

   IMPORTANT: The caller must guarantee that all outstanding
   acquire/release pairs on every sibling of fork_id (and their entire
   subtrees) have completed before calling advance_root.  advance_root
   implicitly purges those sibling subtrees, which frees their fork pool
   slots for recycling.  Acquires on any ancestor of fork_id must also
   have completed: rooting fork_id unlinks the ancestor versions it
   replaces from the index.  Read-only acquires on fork_id and its
   descendants may continue.

   Once a fork is rooted, its generation becomes the new
   root_generation.  Concurrent acquires that observe the new root will
   use the generation fast path (generation <= root_generation) for all
   accounts from that fork and its ancestors, bypassing descends_set
   entirely.  This is what makes fork pool slot recycling safe: by the
   time a slot is freed and reusable, no reader will ever consult
   descends_set for the old fork_id. */

void
fd_accdb_advance_root( fd_accdb_t *       accdb,
                       fd_accdb_fork_id_t fork_id );

/* fd_accdb_requests_pending returns 1 if the accdb tile has not yet
   applied every advance_root / purge request and released the
   accounts and fork slots they retired, 0 otherwise. */

int
fd_accdb_requests_pending( fd_accdb_t const * accdb );

/* fd_accdb_purge removes the provided fork and all of its descendants
   from the accounts database.

   All accounts written on the purged fork and any child or
   grandchild forks are removed from the index, and their disk
   space is freed for compaction.  The ancestry information for all
   purged forks is also removed.

   Does not block; like advance_root, the index work is done
   asynchronously by the accdb tile.  fork_id must not be the root or
   one of its ancestors, and no fork may be attached under a purged
   fork afterwards.

   IMPORTANT: The caller must guarantee that all outstanding
   acquire/release pairs on the purged fork and every descendant
   have completed before calling purge.  The same fork pool slot
   recycling hazard described for advance_root applies here. */

void
fd_accdb_purge( fd_accdb_t *       accdb,
                fd_accdb_fork_id_t fork_id );

/* fd_accdb_acquire brings all of the requested accounts as-of the given
   fork_idx into the cache, and holds their cache lines (in this join's
   hazard list) so they cannot be evicted until later released.

   fork_idx is the fork index from replay to query as-of.  The caller
   must keep the fork live until every acquired account is released.
   Holds prevent eviction; they do not prevent fork recycling.
   advance_root(fork_idx) may run concurrently with read-only acquires
   on that fork, but advancing past it or purging it is forbidden while
   any acquire on it is outstanding.

   pubkeys_cnt is the number of accounts to acquire, and pubkeys is an
   array of pointers to the 32-byte pubkeys of the accounts to acquire.
   writable is an array of flags indicating whether each corresponding
   account in pubkeys is being acquired for read (0) or write (1).
   Writes provide a temporary buffer of 10MiB in all cases, which the
   caller can use for staging changes to the data, and this allows
   account resizing, or cancelling of any data written (for example if a
   transaction fails) without needing to restore it.  If an account is
   acquired for write, the caller must set the commit bit on the acc
   to non-zero to have the changes written back to the database on
   release, or leave it at zero to discard the changes.  The commit bit
   must be set even if only the metadata has changed.

   IMPORTANT: The caller must guarantee that for any given (pubkey,
   fork) pair, there is no concurrent acquire that holds a writable
   acc while another acquire for the same account on the same fork is
   outstanding (whether readable or writable).  Specifically:

     - Multiple concurrent read-only acquires of the same account on the
       same fork are permitted.
     - A writable acquire of an account on a given fork must not overlap
       with any other acquire (read or write) of that same account on
       that same fork.
     - Acquires of the same account on _different_ forks are always safe
       and may overlap freely, provided that all releases on an ancestor
       fork have completed before any acquire on a descendant fork
       begins.  In particular, a fork must finish all of its transaction
       execution (including committing or cancelling every writable
       account) before a child fork is attached and begins acquiring.
       This is naturally guaranteed by the replay scheduler, which does
       not activate a child block until the parent block is fully done.
       Concurrent acquires across unrelated sibling forks have no
       ordering requirement.
     - A read-only acquire on a frozen ancestor fork may begin after
       descendant-fork acquires (read or write) have already begun.  The
       executor relies on this: while a child bank executes (writably
       acquiring its own-fork accounts), it also read-only acquires the
       program's implicit programdata on the frozen parent fork.  This
       is safe because the parent is frozen, no writer ever commits to
       it so the read-only acquire cannot overlap any same-fork write,
       and read-only acquires do not change account contents or fork state
       (they may bind a cache line in the account metadata).

   Violating this contract is undefined behavior: readers may see torn
   account state.  In practice, these constraints are naturally
   satisfied by the Solana execution model: each transaction has
   exclusive write locks on its
   writable accounts within a slot, the scheduler ensures no two
   concurrent transactions write to the same account on the same fork,
   and the replay scheduler serializes parent block completion before
   child block activation on the same fork chain.

   When a writable account is committed as an "overwrite" (same
   fork), the acc pool element's metadata fields (size, lamports,
   offset) are mutated in place, and the cache line's owner field is
   updated.  This is safe because these mutations
   only happen on the acc element whose generation matches the
   committing fork.  A concurrent acquire on a different fork cannot
   observe an in-place mutation of the same acc element for a child fork
   to even exist, the parent must be frozen and no longer undergoing
   modifications.  All acc pool fields are effectively immutable from
   the perspective of any concurrent cross-fork reader.

   out_accs is an array of pubkeys_cnt cache accs to be filled in
   with the acquired accounts.  The cache will fill the owner, lamports,
   data_len, executable, and data fields of each acc.  A missing or
   zero-lamport account is returned as the default account.  data is
   NULL for a read-only acquire of a missing account. */

void
fd_accdb_acquire( fd_accdb_t *          accdb,
                  fd_accdb_fork_id_t    fork_id,
                  ulong                 pubkeys_cnt,
                  uchar const * const * pubkeys,
                  int *                 writable,
                  fd_acc_t *            out_accs );

void
fd_accdb_acquire_a( fd_accdb_t *          accdb,
                    fd_accdb_fork_id_t    fork_id,
                    ulong                 pubkeys_cnt,
                    uchar const * const * pubkeys,
                    int *                 writable,
                    fd_acc_t *            out_accs );

void
fd_accdb_acquire_b( fd_accdb_t *          accdb,
                    fd_accdb_fork_id_t    fork_id,
                    ulong                 reserved_cnt,
                    ulong                 pubkeys_cnt,
                    uchar const * const * pubkeys,
                    fd_acc_t *            out_accs );

/* fd_accdb_release releases previously acquired accounts back to the
   cache, and if any of the released writable accounts have their commit
   bit set, the cache will write the changes back to the database.  The
   caller must guarantee that the accs being released were previously
   acquired and not yet released, and that the pubkeys in the accs
   match the pubkeys of the acquired accounts.  Release the complete set
   from one acquire on the same joiner; do not split or combine sets.
   Use fd_accdb_release_ab for a two-phase acquire.  The fork that each
   acc refers to must still exist (not yet purged or advanced past) at
   the time of release.  This
   includes forks that would be implicitly purged by a concurrent
   advance_root on a sibling — the caller must ensure advance_root
   is not called until all releases on affected forks have completed.
   Releasing accounts for a fork that has been purged or recycled is
   undefined behavior. */

void
fd_accdb_release( fd_accdb_t * accdb,
                  ulong        accs_cnt,
                  fd_acc_t *   accs );

void
fd_accdb_release_ab( fd_accdb_t * accdb,
                     ulong        accs_cnt,
                     fd_acc_t *   accs,
                     ulong        execs_cnt,
                     fd_acc_t *   execs );

fd_acc_t
fd_accdb_read_one( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey );

fd_acc_t
fd_accdb_write_one( fd_accdb_t *       accdb,
                    fd_accdb_fork_id_t fork_id,
                    uchar const *      pubkey );

void
fd_accdb_unwrite_one( fd_accdb_t * accdb,
                      fd_acc_t *   acc );

void
fd_accdb_unread_one( fd_accdb_t * accdb,
                     fd_acc_t *   acc );

int
fd_accdb_exists( fd_accdb_t *       accdb,
                 fd_accdb_fork_id_t fork_id,
                 uchar const *      pubkey );

/* fd_accdb_probe_pd_this_fork checks whether the newest version of
   pubkey visible on fork_id was committed on fork_id itself.  If so,
   returns 1 and sets *out_pd_write to that version's pd_write flag,
   *out_data_len to its data length, and *out_lamports to its lamport
   balance.  Otherwise returns 0, sets *out_pd_write to 0, and leaves
   *out_data_len and *out_lamports untouched.

   Reads only metadata, not account data.  out_pd_write deliberately
   ignores lamports: a programdata closed this slot is a lamports==0
   tombstone that must still report pd_write=1 so the loader's
   DelayVisibility gate fires.  out_lamports is reported separately so
   that callers doing account deadness checks have the current fork's
   deadness.

   Note that out_lamports and out_data_len are not read atomically.
   Caller is responsible for ensuring ordering if racing is not
   acceptable.

   Full join only. */

int
fd_accdb_probe_pd_this_fork( fd_accdb_t *       accdb,
                             fd_accdb_fork_id_t fork_id,
                             uchar const *      pubkey,
                             int *              out_pd_write,
                             ulong *            out_data_len,
                             ulong *            out_lamports );

/* fd_accdb_read_one_nocache reads one account at fork_id into
   caller-provided output buffers.  Suitable for processes that mmap the
   accdb data region read-only: it never mutates any cache line, index
   entry, or record.  It publishes this joiner's epoch to hold off
   compaction for the duration of the read.  Read-only joiners publish
   to a separate writable fseq supplied at join time and scanned via
   external_epoch_slots.

   out_owner must point at a 32-byte buffer.  If non-NULL, out_data must
   point at a buffer of at least FD_RUNTIME_ACC_SZ_MAX (10 MiB) bytes,
   the maximum account data size; the function does not bound-check
   against the account's actual length.  On a cache hit the bytes are
   memcpy'd from the cache line without holding it, and the copy is
   kept only if the account stayed bound to the line and the line's seq
   was even and unchanged across it; otherwise the owner and data are
   preadv2'd from the disk fd passed at join time (looping on short
   reads).  A version whose only copy is in the cache (not yet written
   back) and whose copy failed is retried until one of the two works.

   If out_data is NULL, only account metadata is read: no account data
   is copied or read from disk.  out_data_len still reports the full
   account data length.  This permits bounded owner checks on accounts
   that are too large to load.

   If the account does not exist, *out_lamports is set to zero and the
   other outputs are undefined; otherwise *out_lamports is non-zero and
   out_executable, out_owner, out_data, and out_data_len are all filled
   in.

   Returns FD_ACCDB_READ_ONE_NOCACHE_MISS when the account does not
   exist, FD_ACCDB_READ_ONE_NOCACHE_CACHE when read from cache, or
   FD_ACCDB_READ_ONE_NOCACHE_DISK when read from disk.

   The function takes no reference; nothing needs to be released. */

#define FD_ACCDB_READ_ONE_NOCACHE_MISS  (0)
#define FD_ACCDB_READ_ONE_NOCACHE_CACHE (1)
#define FD_ACCDB_READ_ONE_NOCACHE_DISK  (2)

int
fd_accdb_read_one_nocache( fd_accdb_t *       accdb,
                           fd_accdb_fork_id_t fork_id,
                           uchar const *      pubkey,
                           ulong *            out_lamports,
                           int *              out_executable,
                           uchar *            out_owner,
                           uchar *            out_data,
                           ulong *            out_data_len );

/* Reads owner (32 bytes) and data length without acquiring account data.
   Uses cache when available, otherwise reads only the owner from disk.
   Returns FD_ACCDB_READ_ONE_NOCACHE_*; outputs are undefined on MISS. */

int
fd_accdb_read_one_meta( fd_accdb_t *       accdb,
                        fd_accdb_fork_id_t fork_id,
                        uchar const *      pubkey,
                        uchar *            out_owner,
                        ulong *            out_data_len );

/* fd_accdb_lamports returns the lamports of the account at fork_id, or
   zero if the account does not exist. */

ulong
fd_accdb_lamports( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey );

/* fd_accdb_data_len returns the data length of the account at fork_id,
   or zero if the account does not exist.  Reads only metadata, not
   account data. */

ulong
fd_accdb_data_len( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey );

/* fd_accdb_reset clears in-memory index state and re-establishes pool
   joins.  Generation and request/completion counters are preserved.
   The on-disk file is not truncated.

   Waits for the accdb tile to apply pending root / purge requests and
   release what they retired.  The caller must guarantee that no other
   thread is concurrently accessing the accdb (no outstanding
   acquires).  It is a fatal error to reset while partitions are
   queued for compaction; they are only queued once a snapshot load
   has ended. */

void
fd_accdb_reset( fd_accdb_t * accdb );

/* Reserves one contiguous range of sz bytes in the layer-0 account
   log.  The last dead_tail_sz bytes are padding with no live record
   and are counted as freed. */

ulong
fd_accdb_snapshot_reserve_write( fd_accdb_t * accdb,
                                 ulong        sz,
                                 ulong        dead_tail_sz );

/* Maximum number of accounts passed to a single
   fd_accdb_snapshot_write_batch call. */
#define FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX (32UL)

/* fd_accdb_snapshot_write_batch processes up to
   FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX accounts at once, using software
   prefetching to overlap hash chain memory latency with useful work.
   It is thread safe across distinct joins and locks each
   pubkey's hash chain across lookup and commit.  Snapshot loading
   excludes non-snapshot accdb operations while these locks are held.
   Each pubkey[i] points to a 32-byte public key.
   *out_replaced_lamports is set to the sum of the lamports of all
   accounts replaced by this batch (i.e. the previous lamports value
   of each account whose acc was overwritten).  *out_ignored_lamports
   is set to the sum of the lamports of all accounts ignored by this
   batch (i.e. the lamports of each input account whose write was
   dropped because an acc with a higher slot already exists).
   Returns 0 on success, -1 if a pubkey appears more than once at the
   same slot, either in this batch or an earlier one (a corrupt-snapshot
   signal — the caller should flag the snapshot malformed).  Output
   counters are not meaningful when -1 is returned.

   Each slots[i] must be <= UINT_MAX.  Slots are held in a 32-bit
   scratch field during snapshot loading; the accdb format must be
   widened before Solana reaches slot 2^32.  Passing a larger slot
   crashes the process.

   file_offsets[i] is the pre-reserved on-disk location for pubkeys[i].

   results receives one FD_ACCDB_SNAPSHOT_WRITE_* code per account.
   Not meaningful when -1 is returned.

   fork_id controls recovery behavior:

     USHORT_MAX, full-snapshot mode.  Existing entries with the same
                 pubkey are replaced in-place.  No fork list entries
                 are created.

     other,      incremental-snapshot mode.  Cross-snapshot overrides
                 insert a new acc_pool entry alongside the old one and
                 add it to fork_id's list, so fd_accdb_purge can
                 revert the incremental writes on failure.  Intra-fork
                 duplicates are replaced in-place. */

#define FD_ACCDB_SNAPSHOT_WRITE_IGNORED        (0) /* a newer version existed, write dropped */
#define FD_ACCDB_SNAPSHOT_WRITE_LOADED         (1) /* no prior funded version */
#define FD_ACCDB_SNAPSHOT_WRITE_REPLACED       (2) /* superseded a funded version from this load */
#define FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS (3) /* superseded a funded version from an earlier snapshot */

int
fd_accdb_snapshot_write_batch( fd_accdb_t *        accdb,
                               fd_accdb_fork_id_t  fork_id,
                               ulong               cnt,
                               uchar const * const pubkeys[],
                               ulong  const        slots[],
                               ulong  const        lamports[],
                               ulong  const        data_lens[],
                               int    const        executables[],
                               ulong const         file_offsets[],
                               ulong *             accounts_ignored,
                               ulong *             accounts_replaced,
                               ulong *             accounts_loaded,
                               ulong *             out_replaced_lamports,
                               ulong *             out_ignored_lamports,
                               uchar *             results,
                               uint const *        stage_flags );

/* fd_accdb_prefetch asks the accdb tile to bring keys that may live
   only in the on-disk index into RAM ahead of an acquire (index mode;
   no-op otherwise).  Never blocks; requests are dropped when the queue
   is full.  warm also loads the account data into the cache when a
   free line is available. */

void
fd_accdb_prefetch( fd_accdb_t *          accdb,
                   fd_accdb_fork_id_t    fork_id,
                   ulong                 cnt,
                   uchar const * const * pubkeys,
                   int                   warm );

/* fd_accdb_fetch brings every key of pubkeys that lives only in the
   on-disk index into RAM with a single wait on the accdb tile, for a
   joiner about to read them one by one (index mode, joiners without
   an index fd; no-op otherwise).  Purely a hint: later reads resolve
   every key again.  Call outside any acquire. */

void
fd_accdb_fetch( fd_accdb_t *          accdb,
                fd_accdb_fork_id_t    fork_id,
                ulong                 cnt,
                uchar const * const * pubkeys );

/* fd_accdb_fetch_enabled returns 1 if fd_accdb_fetch can wait, so a
   caller can skip gathering keys. */

int
fd_accdb_fetch_enabled( fd_accdb_t const * accdb );

/* fd_accdb_fork_freeze parks fork: the caller promises no release
   targets it until fd_accdb_fork_thaw (block complete, or nothing in
   flight).  In index mode a parked fork may move to the on-disk
   overflow tier under memory pressure.  fd_accdb_fork_thaw unparks it
   and, if it was moved, waits for the accdb tile to bring it back.
   Single caller (replay).  No-ops in RAM-only mode. */

void
fd_accdb_fork_freeze( fd_accdb_t *       accdb,
                      fd_accdb_fork_id_t fork_id );

void
fd_accdb_fork_thaw( fd_accdb_t *       accdb,
                    fd_accdb_fork_id_t fork_id );

/* fd_accdb_park_init makes residual index waits park instead of spin
   (efficient mode).  A joiner that waits on the accdb tile passes its
   own tile id: after a short spin it sleeps on its sleep word until
   the accdb tile serves it, so the accdb tile can run on a shared CPU.
   The accdb tile passes ULONG_MAX: it rings parked waiters.  Without
   it (performance mode) waits spin.  Never for a tile with an eventfd
   doorbell (tile->sleep_eventfd). */

void
fd_accdb_park_init( fd_accdb_t *              accdb,
                    struct fd_sleep_private * sleep,
                    ulong                     tile_id );

/* fd_accdb_idx_busy returns non-zero while the accdb tile has index
   requests or pool pressure to serve. */

int
fd_accdb_idx_busy( fd_accdb_t const * accdb );

/* Index-mode snapshot loading.  fd_accdb_snapshot_write_batch stages
   records instead of indexing them (every result is LOADED).  Each
   writer calls fd_accdb_snapshot_stage_flush before acking FINI.  The
   lead then calls fd_accdb_snapshot_place once:

     FULL        dedup + build the bucket from the full stage
     INCR_CHECK  dedup the incremental against the bucket, compute
                 capitalization inputs, no mutation; watched keys
                 become readable via read_one_nocache
     INCR_APPLY  apply the checked incremental

   A failed check calls fd_accdb_snapshot_stage_discard.  tomb_fn is
   called for each winner that is not a stake delegation and supersedes
   one (cross: it replaces a full-snapshot version).  All are no-ops in
   RAM-only mode. */

#define FD_ACCDB_PLACE_FULL       (0)
#define FD_ACCDB_PLACE_INCR_CHECK (1)
#define FD_ACCDB_PLACE_INCR_APPLY (2)

#define FD_ACCDB_PEND_MAX (16UL)

/* fd_accdb_snapshot_placement_t: fd_accdb_base.h */

typedef void (* fd_accdb_place_tomb_fn_t)( void * ctx, uchar const pubkey[ 32 ], ulong slot, int cross );

#define FD_ACCDB_PLACE_STAGE_COUNT   (1UL) /* unused: placement no longer counts/scatters */
#define FD_ACCDB_PLACE_STAGE_SCATTER (2UL) /* unused */
#define FD_ACCDB_PLACE_STAGE_BUILD   (3UL)
#define FD_ACCDB_PLACE_STAGE_CLEANUP (4UL)
#define FD_ACCDB_PLACE_STAGE_DONE    (5UL)

/* Optional synchronous progress callback, called on the lead only.
   completed/total counts placement ranges (done by the lead or by
   helpers in fd_accdb_snapshot_place_help) plus one unit for final
   cleanup; it is work, not elapsed time.  Stages run BUILD (0..R),
   CLEANUP (R), DONE (R+1).  No callbacks in RAM-only mode. */
typedef void (* fd_accdb_place_progress_fn_t)( void * ctx, ulong stage, ulong completed, ulong total );

void
fd_accdb_snapshot_stage_flush( fd_accdb_t * accdb );

int
fd_accdb_snapshot_place( fd_accdb_t *                    accdb,
                         int                             phase,
                         fd_accdb_place_tomb_fn_t        tomb_fn,
                         void *                          tomb_ctx,
                         fd_accdb_place_progress_fn_t    progress_fn,
                         void *                          progress_ctx,
                         fd_accdb_snapshot_placement_t * out );

void
fd_accdb_snapshot_stage_discard( fd_accdb_t * accdb );

/* fd_accdb_snapshot_place_help: non-lead snapin tiles call it while
   idle.  It places ranges of a full placement the lead has opened, with
   tomb_fn for its own superseded delegations.  Returns 1 if it did
   work. */

int
fd_accdb_snapshot_place_help( fd_accdb_t *             accdb,
                              fd_accdb_place_tomb_fn_t tomb_fn,
                              void *                   tomb_ctx );

/* fd_accdb_snapshot_stage_drop discards this joiner's staged records
   not yet flushed.  Every writer calls it when a load attempt ends
   without FINI (fail) or a new one starts. */

void
fd_accdb_snapshot_stage_drop( fd_accdb_t * accdb );

void
fd_accdb_snapshot_pending_watch( fd_accdb_t *          accdb,
                                 ulong                 cnt,
                                 uchar const * const * pubkeys );

/* fd_accdb_index_mode returns non-zero if the on-disk index is on. */

int
fd_accdb_index_mode( fd_accdb_t const * accdb );

/* fd_accdb_background performs one unit of background work.

   THREADING MODEL

   The accdb API is split across three thread roles:

     T1 (replay): calls attach_child, advance_root, purge, acquire, and
         release.  T1 alone updates the fork tree.  advance_root and
         purge update it, publish a request and return immediately; the
         index work is deferred to T2.

     T2 (accdb tile / background): calls fd_accdb_background repeatedly.
         This is the only function T2 should call.

     T3 (executor tiles, 1..N): call acquire and release.

   acquire and release may be called concurrently from T1 and any number
   of T3 threads.

   Read-only acquire/release on a fork F or its descendants may run
   concurrently with advance_root(F) and with T2 applying it, but not
   acquires on an ancestor of F.

   fd_accdb_background must be called from exactly one thread (T2). It
   must not be called concurrently with itself.

   BEHAVIOR

   Applies pending root / purge requests and snapshot state changes
   first.  During
   snapshot production, pre-evicts cache lines without compacting.  Otherwise
   pre-evicts, grows the file if needed, and attempts compaction at each
   layer.  Sets *charge_busy when work is done. */

void
fd_accdb_background( fd_accdb_t * accdb,
                     int *        charge_busy );

/* fd_accdb_shmetrics returns a pointer to the shared metrics counters
   for the given accdb instance.  The returned pointer remains valid
   for the lifetime of the underlying shmem. */

fd_accdb_shmem_metrics_t const *
fd_accdb_shmetrics( fd_accdb_t * accdb );

/* fd_accdb_metrics returns a pointer to the per-thread metrics counters
   for the given accdb instance.  The returned pointer remains valid
   for the lifetime of the underlying shmem. */

fd_accdb_metrics_t const *
fd_accdb_metrics( fd_accdb_t * accdb );

/* fd_accdb_flush_metrics publishes this joiner's pending layer-0 write
   metrics.  Normal layer-0 writes defer these metrics by default.

   NOTE: A flush delayed past partition reuse can credit old counters
   to the new partition.  The impact on metrics accuracy is expected
   to be rare and small because partitions are rarely reused and
   metrics flush often. */

void
fd_accdb_flush_metrics( fd_accdb_t * accdb );

/* fd_accdb_cache_class_occupancy snapshots the current per-size-class
   cache occupancy and capacity into the caller-provided arrays, each
   of which must have FD_ACCDB_CACHE_CLASS_CNT entries.  used[c] is the
   number of lazily allocated slots minus known free slots in class c,
   an upper bound on the number holding cached accounts.  max[c] is the
   total slot capacity of class c.
   reserved[c] is the slots reserved by in-flight acquires, ULONG_MAX
   when reservation tracking is disabled for the class.  Reads
   are done with relaxed (volatile) loads and may be momentarily
   inconsistent with each other under contention. */

void
fd_accdb_cache_class_occupancy( fd_accdb_t * accdb,
                                ulong *      used,
                                ulong *      max,
                                ulong *      reserved );

/* fd_accdb_cache_class_thresholds returns the per-size-class preeviction
   thresholds as free-slot counts.  Each output array must have
   FD_ACCDB_CACHE_CLASS_CNT entries.  free_target[c] is the free count
   the background preevict pass tries to restore.  free_low_water[c] is
   the free count below which the preevict pass starts.  Both are set
   once at init and are stable for the lifetime of the cache. */

void
fd_accdb_cache_class_thresholds( fd_accdb_t * accdb,
                                 ulong *      free_target,
                                 ulong *      free_low_water );

/* FD_ACCDB_METRICS_WRITE publishes the per-joiner accdb runtime metrics
   for tile prefix TILE.  TILE must be a tile that declares the
   AccdbAccountReadonlyAcquired/... counters in metrics.xml (e.g. EXECLE,
   EXECRP, REPLAY).  m must be a fd_accdb_metrics_t const *
   for the joiner whose counters should be published. */

#define FD_ACCDB_METRICS_WRITE( TILE, m ) do {                                              \
    fd_accdb_metrics_t const * _m = (m);                                                    \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_READONLY_ACQUIRED, _m->accounts_acquired_per_class          ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_WRITABLE_ACQUIRED, _m->writable_accounts_acquired_per_class ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_EVICTED,             _m->accounts_evicted_per_class             ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_NEW_COMMITTED,       _m->accounts_committed_new_per_class       ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_OVERWRITE_COMMITTED, _m->accounts_committed_overwrite_per_class ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_CACHE_MISSED,        _m->accounts_not_found_per_class           ); \
    FD_MCNT_SET      ( TILE, ACCDB_ACCOUNT_WAITED,              _m->accounts_waited                        ); \
    FD_MCNT_SET      ( TILE, ACCDB_BATCH_ACQUIRED,              _m->acquire_calls                          ); \
    FD_MCNT_SET      ( TILE, ACCDB_CACHE_RESERVE_RETRIED,       _m->acquire_failed                         ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_READ_BYTES,             _m->bytes_read                             ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_READ,                   _m->read_ops                               ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_WRITTEN_BYTES,          _m->bytes_written                          ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_WRITTEN,                _m->write_ops                              ); \
    FD_MCNT_SET      ( TILE, ACCDB_COPIED_BYTES,                _m->bytes_copied                           ); \
    FD_MCNT_SET      ( TILE, ACCDB_INDEX_RESIDUAL_WAITED,       _m->residual_waits                         ); \
    FD_MCNT_SET      ( TILE, ACCDB_INDEX_RESIDUAL_WAIT_DURATION_NANOS, _m->residual_wait_ticks                  ); \
    FD_MCNT_SET      ( TILE, ACCDB_INDEX_PREFETCHED,            _m->prefetch_pushed                        ); \
    FD_MCNT_SET      ( TILE, ACCDB_INDEX_PREFETCH_DROPPED,      _m->prefetch_dropped                       ); \
    FD_MCNT_SET      ( TILE, ACCDB_INDEX_POOL_WAITED,           _m->acquire_pool_waits                     ); \
  } while(0)

/* FD_ACCDB_METRICS_WRITE_RO is the read-only joiner subset of
   FD_ACCDB_METRICS_WRITE.  It only emits the counters that
   fd_accdb_read_one_nocache touches; tiles that join readonly
   (e.g. RPC) declare only this subset of counters in metrics.xml. */

#define FD_ACCDB_METRICS_WRITE_RO( TILE, m ) do {                                                 \
    fd_accdb_metrics_t const * _m = (m);                                                          \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_READONLY_ACQUIRED, _m->accounts_acquired_per_class  ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_CACHE_MISSED,      _m->accounts_not_found_per_class ); \
    FD_MCNT_SET      ( TILE, ACCDB_ACCOUNT_WAITED,            _m->accounts_waited              ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_READ_BYTES,           _m->bytes_read                   ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_READ,                 _m->read_ops                     ); \
    FD_MCNT_SET      ( TILE, ACCDB_COPIED_BYTES,              _m->bytes_copied                 ); \
  } while(0)

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_h */
