#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_cache_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_cache_h

#include "../../util/fd_util_base.h"
#include "../../ballet/txn/fd_txn.h"

/* fd_accdb_cache.h provides a static algorithm for determining, given a
   fixed size cache_footprint specified by an operator, how to allocate
   that footprint into various account size classes to maximize expected
   cache hit while executing.

   The cache has 8 size classes (to fit in a single cache line) with a
   x4 geometric progression:

     Class 0: 0-128 B      (slot: 192 B)
     Class 1: 129-512 B    (slot: 576 B)
     Class 2: 513-2 KiB    (slot: 2,112 B)
     Class 3: 2K-8 KiB     (slot: 8,256 B)
     Class 4: 8K-32 KiB    (slot: 32,832 B)
     Class 5: 32K-128 KiB  (slot: 131,136 B)
     Class 6: 128K-1 MiB   (slot: 1,048,640 B)
     Class 7: 1M-10 MiB    (slot: 10,485,824 B)

   Each slot has 64 bytes of fixed metadata overhead
   (sizeof(fd_accdb_cache_line_t)) on top of the max data capacity
   for its class.  Slot sizes are 8-byte aligned.

   The allocation algorithm maximizes expected cache hit rate by
   distributing budget proportional to access density (observed accesses
   per byte of cache consumed), derived from empirical mainnet replay.
   Classes are capped at estimated population maximums to avoid
   over-provisioning. */

#define FD_ACCDB_CACHE_CLASS_CNT    (8UL)
#define FD_ACCDB_CACHE_META_SZ     (64UL)

/* Per-class line count ceiling.  The acc cache index packs (class, line)
   into 32 bits as 3 bits of class and FD_ACCDB_CACHE_LINE_BITS bits of
   line index (see FD_ACCDB_ACC_CIDX_* in fd_accdb_private.h).  A class
   may not be sized larger than FD_ACCDB_CACHE_LINE_MAX slots, or two
   distinct lines would pack to the same cidx and reads would alias. */

#define FD_ACCDB_CACHE_LINE_BITS    (29)
#define FD_ACCDB_CACHE_LINE_MAX     (1UL<<FD_ACCDB_CACHE_LINE_BITS)

/* Maximum accounts a single acquire may request.
   FD_ACCDB_MAX_TX_ACCOUNT_LOCKS mirrors the mainnet per-transaction
   account-lock limit.  FD_ACCDB_MAX_TXN_PER_ACQUIRE mirrors
   FD_PACK_MAX_TXN_PER_BUNDLE, a bundle coalesces up to that many
   transactions into one acquire. */
#define FD_ACCDB_MAX_TX_ACCOUNT_LOCKS (MAX_TX_ACCOUNT_LOCKS)
#define FD_ACCDB_MAX_TXN_PER_ACQUIRE  (5UL)
#define FD_ACCDB_MAX_ACQUIRE_CNT      (FD_ACCDB_MAX_TXN_PER_ACQUIRE*FD_ACCDB_MAX_TX_ACCOUNT_LOCKS)

/* acquire_acct_max is the number of accounts per acquire that the
   cache is sized for.  It determines the minimum number of slots
   reserved per class so a worst-case batch of transactions can always
   execute fully in-memory.

   The floor is driven by the per-class peak that fd_accdb_acquire_a can
   atomically increment for the simultaneously live transactions (a
   bundle of up to 5).  Per pubkey, per class, the acquire reservation
   can add up to:
     +1 for the existing account's own size class (cache read line)
     +1 for the writable staging buffer (added to the largest class)
     +1 for the unknown-programdata placeholder (added to EVERY class,
        unconditionally per pubkey under MAYBE_PROGRAMDATA, regardless
        of writable/existence, refunded later by acquire_b)
   = 3 slots in the largest class for a writable account that already
   exists there, and 2 slots in any other class.

   So worst case (all 128 writable + existing in the same class) gives
   128 * (1+1+1) = 384 slots in the largest class and 128 * (1+1) = 256
   slots in any other class per transaction.

   A read-only pubkey contributes at most (1)+(3) = 2 in any class (no
   writable +1 in the largest class).  Unfortunately
   - The bundle path acquires every deduped pubkey writable.
   - We do NOT subtract for a read-only program.  A transaction is free
     to declare a program as writable.  The writability is demoted
     unless BPFUpgradeableLoader is present.  That said,
     BPFUpgradeableLoader is one of the ones that gets demoted.  So if
     demotion logic happens before acquire (which it is for the
     non-bundle path), we'd have at least one read-only account.
     Nonetheless, a transaction with zero instructions is valid, so
     there need not be an invoked program at all.
   - We do NOT subtract for the fee payer cannot-be-programdata
     constraint: the fee payer is still writable and still receives the
     placeholder reservation at (3) — only an acquire_a code change
     could exploit that.  Likewise, the read-only program likely lives
     in a BPF size class (class 3+), but we do not assume which class:
     we just deduct the writable (2) contribution that any read-only
     pubkey can never provide.)

   With bundles, the largest class needs fewer than that, because a
   bundle transaction can load at most 64 MiB of account data.  See
   fd_accdb_cache_largest_class_acct_max.

   To summarize:

   Bundles disabled: 2 * 128 =  256 slots/class, 384 in the largest (worst case single transaction)
   Bundles enabled:  5 * 256 = 1280 slots/class, 955 in the largest (worst case 5-transaction bundle)

   The above works out to ~4.04 GiB minimum cache budget for bundles
   disabled, and ~10.79 GiB minimum cache budget for bundles enabled. */

FD_FN_CONST static inline ulong
fd_accdb_cache_acquire_acct_max( int bundle_enabled ) {
  return bundle_enabled ? FD_ACCDB_MAX_ACQUIRE_CNT : FD_ACCDB_MAX_TX_ACCOUNT_LOCKS;
}

static const ulong fd_accdb_cache_slot_sz[ FD_ACCDB_CACHE_CLASS_CNT ] = {
  128UL+FD_ACCDB_CACHE_META_SZ,      /* class 0: 0-128 B     */
  512UL+FD_ACCDB_CACHE_META_SZ,      /* class 1: 129-512 B   */
  2048UL+FD_ACCDB_CACHE_META_SZ,     /* class 2: 513-2 KiB   */
  8192UL+FD_ACCDB_CACHE_META_SZ,     /* class 3: 2K-8 KiB    */
  32768UL+FD_ACCDB_CACHE_META_SZ,    /* class 4: 8K-32 KiB   */
  131072UL+FD_ACCDB_CACHE_META_SZ,   /* class 5: 32K-128 KiB */
  1048576UL+FD_ACCDB_CACHE_META_SZ,  /* class 6: 128K-1 MiB  */
  10485760UL+FD_ACCDB_CACHE_META_SZ, /* class 7: 1M-10 MiB   */
};

#define FD_ACCDB_CACHE_LOADED_ACCOUNT_DATA_SIZE_LIMIT (64UL<<20)

/* fd_accdb_cache_largest_class_acct_max returns the most read lines and
   programdata placeholders one acquire can need in the largest class,
   given acquire_acct_max.  A bundle transaction can load at most
   FD_ACCDB_CACHE_LOADED_ACCOUNT_DATA_SIZE_LIMIT bytes of account data,
   programdata included, which is 63 accounts of over 1 MiB (315 for a
   bundle of 5 transactions).  We don't check this limit before the
   accounts-db cache acquires for normal, non-bundle transactions, to
   keep the executor code paths simple. */

FD_FN_CONST static inline ulong
fd_accdb_cache_largest_class_acct_max( ulong acquire_acct_max ) {
  /* Calculate the size of the smallest account in the largest cache
     class. This is the smallest account size that is allocated to the
     largest cache class (so 1MiB + 1) - excluding the meta header. */
  ulong large_sz_min    = fd_accdb_cache_slot_sz[ FD_ACCDB_CACHE_CLASS_CNT-2UL ]-FD_ACCDB_CACHE_META_SZ+1UL;
  /* The account loaded data size limit is per transaction, and a
     bundle has up to FD_ACCDB_MAX_TXN_PER_ACQUIRE transactions. */
  ulong bundle_max      = FD_ACCDB_MAX_TXN_PER_ACQUIRE*(FD_ACCDB_CACHE_LOADED_ACCOUNT_DATA_SIZE_LIMIT/large_sz_min);
  /* We only limit bundle transactions to the account loaded data size
     limit, to keep the executor code simple. */
  ulong txn_max         = 2UL*FD_ACCDB_MAX_TX_ACCOUNT_LOCKS;
  /* Work out what the limiting factor is: the account lock limit, or
     the loaded account data size limit. */
  return fd_ulong_min( 2UL*acquire_acct_max, fd_ulong_max( bundle_max, txn_max ) );
}

/* fd_accdb_cache_class_min_reserved returns the minimum number of
   slots reserved for class c, given acquire_acct_max. All classes apart
   from the largest class need to have at least 2 slots per account.
   The largest class needs fd_accdb_cache_largest_class_acct_max
   slots, and also a staging slot per account. */

FD_FN_CONST static inline ulong
fd_accdb_cache_class_min_reserved( ulong acquire_acct_max,
                                   ulong c ) {
  ulong staging_slots = fd_ulong_if( c==FD_ACCDB_CACHE_CLASS_CNT-1UL, acquire_acct_max, 0UL );
  ulong load_slots    = fd_ulong_if( c==FD_ACCDB_CACHE_CLASS_CNT-1UL,
                                     fd_accdb_cache_largest_class_acct_max( acquire_acct_max ),
                                     2UL*acquire_acct_max );
  return load_slots + staging_slots;
}

/* fd_accdb_cache_class_cnt computes the number of slots to allocate for
   each of the 8 size classes, given a total cache memory budget.

   The cache and staging pools are unified: class 7 slots serve double
   duty as both cache entries for large accounts and as 10 MiB staging
   buffers for writable accounts.  On commit, data is copied into a
   smaller cache slot when it fits, releasing the staging slot; large
   accounts retain the class 7 staging slot as their cache entry.

   cache_footprint is the total memory budget in bytes.

   class_cnt is populated with the slot count for each class on return.
   The sum of class_cnt[c]*slot_sz[c] will not exceed cache_footprint.

   Every class gets at least fd_accdb_cache_class_min_reserved
   entries, guaranteeing a worst-case batch can execute fully in memory
   regardless of account size mix.  See the acquire_acct_max comment
   block above for the derivation.
   Returns 0 if the budget is too small for these minimums, or 1 on
   success.

   The algorithm:
   1) Reserves each class's minimum off the top.
   2) Tops up classes toward working-set targets, subject to the
      remaining budget and estimated population maximums.
   3) Iteratively allocates remaining budget proportional to access
      density weights derived from mainnet replay data, redistributing
      surplus when a class reaches its population maximum.
   4) Distributes excess beyond the population maximums by density,
      capped at FD_ACCDB_CACHE_LINE_MAX slots per class.
   5) Spends integer-division slack on additional slots that fit. */

int
fd_accdb_cache_class_cnt( ulong   cache_footprint,
                          ulong   acquire_acct_max,
                          ulong * class_cnt );

ulong
fd_accdb_cache_class( ulong data_sz );

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_cache_h */
