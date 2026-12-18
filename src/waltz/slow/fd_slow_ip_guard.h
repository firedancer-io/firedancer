#ifndef HEADER_fd_src_waltz_slow_fd_slow_ip_guard_h
#define HEADER_fd_src_waltz_slow_fd_slow_ip_guard_h

/* fd_slow_ip_guard.h -- Per-IPv4 and /24 handshake slot admission guard

   Enforces per-IPv4 and per-/24 handshake quotas using keyed
   SipHash-1-3 tables.  An IP exceeding its cap can only self-evict its
   own oldest slot, and an unverified Initial can never evict a verified
   handshake slot. */

#include "fd_slow_base.h"
#include "../../util/bits/fd_bits.h"

/* Constants **********************************************************/

#define FD_SLOW_IP_GUARD_IDX_NULL             (UINT_MAX)
#define FD_SLOW_IP_GUARD_MAX_HS_LIMIT         (1U << 24) /* 16M slots max */

#define FD_SLOW_IP_GUARD_DEFAULT_PER_IP       (4U)
#define FD_SLOW_IP_GUARD_DEFAULT_PER_SLASH24  (32U)
#define FD_SLOW_IP_GUARD_DEFAULT_IP_EVICT_NS  (100000000L)  /* 100 ms */
#define FD_SLOW_IP_GUARD_DEFAULT_UNVAL_TTL_NS (500000000L)  /* 500 ms */
#define FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS    (3000000000L) /* 3 s */

/* Return codes for evict_victim / admit / mark_verified / release */
#define FD_SLOW_IP_GUARD_OK                   ( 0)
#define FD_SLOW_IP_GUARD_EVICT_SAME_IP        ( 1)
#define FD_SLOW_IP_GUARD_EVICT_GLOBAL         ( 2)
#define FD_SLOW_IP_GUARD_ERR_INVAL            (-1)
#define FD_SLOW_IP_GUARD_ERR_IP_LIMIT         (-2)
#define FD_SLOW_IP_GUARD_ERR_SUBNET_LIMIT     (-3)
#define FD_SLOW_IP_GUARD_ERR_POOL_FULL        (-4)

#define FD_SLOW_IP_GUARD_ALIGN                (64UL)

/* Configuration ******************************************************/

struct fd_slow_ip_guard_cfg {
  uint max_hs;                    /* total handshake slots [1, MAX_HS_LIMIT] */
  uint max_hs_per_ip;             /* per-IPv4 cap (0 => default 4) */
  uint max_hs_per_slash24;        /* per-/24 cap (0 => disabled) */
  long per_ip_evict_min_age_ns;   /* min age before same-IP oldest slot can self-evict */
  long unverified_ttl_ns;         /* min age before unverified slot evicted by unverified Initial */
  long hs_ttl_ns;                 /* min age before verified slot evicted under full pool */
};

typedef struct fd_slow_ip_guard_cfg fd_slow_ip_guard_cfg_t;

/* Internal structures (exposed for static layout checks & workspace) */

struct __attribute__((aligned(32))) fd_slow_ip_guard_entry {
  uint key;        /* ip4 or /24 prefix (net byte order) */
  uint bucket;     /* bucket index in [0, chain_cnt) */
  uint chain_prev; /* doubly-linked hash chain prev */
  uint chain_next; /* doubly-linked hash chain next */
  uint hs_head;    /* oldest hs_idx for this key */
  uint hs_tail;    /* newest hs_idx for this key */
  uint hs_cnt;     /* active handshakes for this key */
  uint free_next;  /* free-list next when unallocated */
};

typedef struct fd_slow_ip_guard_entry fd_slow_ip_guard_entry_t;

FD_STATIC_ASSERT( sizeof(fd_slow_ip_guard_entry_t) == 32UL, fengshui );

struct __attribute__((aligned(64))) fd_slow_ip_guard_slot {
  uint  ip4;
  uint  ip_entry_idx;
  uint  s24_entry_idx;
  uint  ip_prev;
  uint  ip_next;
  uint  s24_prev;
  uint  s24_next;
  uint  glob_prev;
  uint  glob_next;
  uint  free_next;
  long  birthtime;
  long  verified_ts;
  uint  active   : 1;
  uint  verified : 1;
};

typedef struct fd_slow_ip_guard_slot fd_slow_ip_guard_slot_t;

FD_STATIC_ASSERT( sizeof(fd_slow_ip_guard_slot_t) == 64UL, fengshui );

struct __attribute__((aligned(64))) fd_slow_ip_guard {
  /* 128-bit CSPRNG SipHash-1-3 boot key (zeroized on delete) */
  ulong sip_k0;
  ulong sip_k1;

  /* Configuration */
  uint  max_hs;
  uint  chain_cnt;          /* power of 2 >= 2 * max_hs (load factor <= 0.5) */
  uint  max_hs_per_ip;
  uint  max_hs_per_slash24; /* 0 = disabled */
  long  per_ip_evict_min_age_ns;
  long  unverified_ttl_ns;
  long  hs_ttl_ns;

  /* Occupancy & FIFO queues */
  uint  active_cnt;
  uint  unverified_cnt;
  uint  verified_cnt;
  uint  free_head;
  uint  unverified_head;
  uint  unverified_tail;
  uint  verified_head;
  uint  verified_tail;

  /* Entry pools */
  uint  ip_free_head;
  uint  ip_used_cnt;
  uint  s24_free_head;
  uint  s24_used_cnt;

  /* Position-independent offsets from (uchar *)guard */
  ulong slots_off;
  ulong ip_entries_off;
  ulong ip_buckets_off;
  ulong s24_entries_off;
  ulong s24_buckets_off;

  /* Metrics */
  ulong admit_ok_cnt;
  ulong same_ip_evict_cnt;
  ulong global_evict_cnt;
  ulong reject_ip_limit_cnt;
  ulong reject_subnet_limit_cnt;
  ulong reject_pool_full_cnt;
};

typedef struct fd_slow_ip_guard fd_slow_ip_guard_t;

FD_STATIC_ASSERT( alignof(fd_slow_ip_guard_t) == FD_SLOW_IP_GUARD_ALIGN, fengshui );

FD_PROTOTYPES_BEGIN

/* Helpers ************************************************************/

/* fd_slow_ip4_slash24 masks a network-byte-order IPv4 address to its
   /24 prefix. */

FD_FN_CONST static inline uint
fd_slow_ip4_slash24( uint ip4_net ) {
  return ip4_net & fd_uint_bswap( 0xffffff00U );
}

/* fd_slow_ip_guard_cfg_default returns the default handshake guard
   configuration for max_hs slots. */

static inline fd_slow_ip_guard_cfg_t
fd_slow_ip_guard_cfg_default( uint max_hs ) {
  fd_slow_ip_guard_cfg_t cfg;
  cfg.max_hs                  = max_hs;
  cfg.max_hs_per_ip           = FD_SLOW_IP_GUARD_DEFAULT_PER_IP;
  cfg.max_hs_per_slash24      = FD_SLOW_IP_GUARD_DEFAULT_PER_SLASH24;
  cfg.per_ip_evict_min_age_ns = FD_SLOW_IP_GUARD_DEFAULT_IP_EVICT_NS;
  cfg.unverified_ttl_ns       = FD_SLOW_IP_GUARD_DEFAULT_UNVAL_TTL_NS;
  cfg.hs_ttl_ns               = FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS;
  return cfg;
}

/* Lifecycle **********************************************************/

/* fd_slow_ip_guard_align returns the required memory alignment in bytes
   for an fd_slow_ip_guard_t workspace. */

FD_FN_CONST ulong
fd_slow_ip_guard_align( void );

/* fd_slow_ip_guard_footprint returns the workspace size in bytes for
   max_hs handshake slots, or 0UL if max_hs is out of range. */

FD_FN_CONST ulong
fd_slow_ip_guard_footprint( uint max_hs );

/* fd_slow_ip_guard_new formats shmem as an fd_slow_ip_guard_t using cfg
   and CSPRNG SipHash-1-3 key (sip_k0, sip_k1).  Returns the guard
   pointer on success, or NULL on invalid arguments. */

fd_slow_ip_guard_t *
fd_slow_ip_guard_new( void *                         shmem,
                      fd_slow_ip_guard_cfg_t const * cfg,
                      ulong                          sip_k0,
                      ulong                          sip_k1 );

/* fd_slow_ip_guard_delete unformats guard, explicitly zeroizes its
   SipHash-1-3 keys, and returns the underlying memory pointer. */

void *
fd_slow_ip_guard_delete( fd_slow_ip_guard_t * guard );

/* Core Operations ****************************************************/

/* fd_slow_ip_guard_evict_victim performs a read-only admission and
   victim check before Initial decryption.  Returns FD_SLOW_IP_GUARD_OK,
   FD_SLOW_IP_GUARD_EVICT_* (setting *out_victim_idx), or
   FD_SLOW_IP_GUARD_ERR_*. */

int
fd_slow_ip_guard_evict_victim( fd_slow_ip_guard_t const * guard,
                               uint                       ip4,
                               int                        verified,
                               long                       now,
                               uint *                     out_victim_idx );

/* fd_slow_ip_guard_admit admits a handshake slot for ip4, writing the
   assigned index to *out_hs_idx and any evicted index to
   *out_evicted_idx (which may equal *out_hs_idx; callers must tear down
   the evicted state first).  Leaves state unchanged on error. */

int
fd_slow_ip_guard_admit( fd_slow_ip_guard_t * guard,
                        uint                 ip4,
                        int                  verified,
                        long                 now,
                        uint *               out_hs_idx,
                        uint *               out_evicted_idx );

/* fd_slow_ip_guard_mark_verified promotes an active unverified slot to
   the global verified FIFO queue at timestamp now (idempotent). */

int
fd_slow_ip_guard_mark_verified( fd_slow_ip_guard_t * guard,
                                uint                 hs_idx,
                                long                 now );

/* fd_slow_ip_guard_release releases an active handshake slot and frees
   any emptied IPv4 or /24 table entries. */

int
fd_slow_ip_guard_release( fd_slow_ip_guard_t * guard,
                          uint                 hs_idx );

/* Queries & Diagnostics **********************************************/

/* fd_slow_ip_guard_ip_cnt returns the number of active handshake slots
   held by ip4. */

FD_FN_PURE uint
fd_slow_ip_guard_ip_cnt( fd_slow_ip_guard_t const * guard,
                         uint                       ip4 );

/* fd_slow_ip_guard_slash24_cnt returns the number of active handshake
   slots held by the /24 subnet containing ip4. */

FD_FN_PURE uint
fd_slow_ip_guard_slash24_cnt( fd_slow_ip_guard_t const * guard,
                              uint                       ip4 );

/* fd_slow_ip_guard_active_cnt returns the total number of active
   handshake slots tracked by guard. */

FD_FN_PURE static inline uint
fd_slow_ip_guard_active_cnt( fd_slow_ip_guard_t const * guard ) {
  return guard ? guard->active_cnt : 0U;
}

/* fd_slow_ip_guard_verify validates all internal lists, hash chains,
   and counts of guard.  Returns 0 if valid, non-zero otherwise. */

int
fd_slow_ip_guard_verify( fd_slow_ip_guard_t const * guard );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_ip_guard_h */
