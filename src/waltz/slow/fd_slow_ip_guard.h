#ifndef HEADER_fd_src_waltz_slow_fd_slow_ip_guard_h
#define HEADER_fd_src_waltz_slow_fd_slow_ip_guard_h

/* fd_slow_ip_guard.h -- Per-IPv4 and /24 handshake slot admission guard

   Enforces per-IPv4 and per-/24 handshake quotas using a table keyed by
   SipHash-1-3.  An IP exceeding its cap can only self-evict its own
   oldest slot, and an unverified Initial can never evict a verified
   handshake slot. */

#include "fd_slow_base.h"
#include "../../util/log/fd_log.h"

/* Constants **********************************************************/

#define FD_SLOW_IP_GUARD_IDX_NULL             (UINT_MAX)
#define FD_SLOW_IP_GUARD_MAX_HS_LIMIT         (1U << 24) /* 16M slots max */

#define FD_SLOW_IP_GUARD_DEFAULT_PER_IP       (4U)
#define FD_SLOW_IP_GUARD_DEFAULT_PER_SLASH24  (32U)
#define FD_SLOW_IP_GUARD_DEFAULT_IP_EVICT_NS  (100000000L)  /* 100 ms */
#define FD_SLOW_IP_GUARD_DEFAULT_UNVAL_TTL_NS (500000000L)  /* 500 ms */
#define FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS    (3000000000L) /* 3 s */

/* Return codes */
#define FD_SLOW_IP_GUARD_OK                   ( 0)
#define FD_SLOW_IP_GUARD_EVICT_SAME_IP        ( 1)
#define FD_SLOW_IP_GUARD_EVICT_GLOBAL         ( 2)
#define FD_SLOW_IP_GUARD_ERR_INVAL            (-1)
#define FD_SLOW_IP_GUARD_ERR_IP_LIMIT         (-2)
#define FD_SLOW_IP_GUARD_ERR_SUBNET_LIMIT     (-3)
#define FD_SLOW_IP_GUARD_ERR_POOL_FULL        (-4)

#define FD_SLOW_IP_GUARD_ALIGN                (128UL)

/* Configuration ******************************************************/

struct fd_slow_ip_guard_cfg {
  uint max_hs;                    /* total handshake slot capacity */
  uint max_hs_per_ip;             /* per-IPv4 cap; 0 uses default */
  uint max_hs_per_slash24;        /* per-/24 cap; 0 disables subnet limit */
  long per_ip_evict_min_age_ns;   /* min age before same-IP self-eviction */
  long unverified_ttl_ns;         /* min age before unverified global eviction */
  long hs_ttl_ns;                 /* min age before verified global eviction */
};

typedef struct fd_slow_ip_guard_cfg fd_slow_ip_guard_cfg_t;

/* Internal structures ************************************************/

/* fd_slow_ip_guard_slot_t tracks one handshake.  An active slot is in
   the FIFO of its source IP and in the global FIFO of its verified
   state. */

struct __attribute__((aligned(64))) fd_slow_ip_guard_slot {
  uint  next;      /* global FIFO, or slot pool free list */
  uint  prev;
  uint  ip_next;   /* per-IP FIFO */
  uint  ip_prev;
  uint  ip_entry;  /* source counter indices */
  uint  s24_entry;
  long  birth_ts;  /* admission time */
  long  fifo_ts;   /* time added to the current global FIFO */
  uchar active;
  uchar verified;
};

typedef struct fd_slow_ip_guard_slot fd_slow_ip_guard_slot_t;

#define DLIST_NAME  fd_slow_ip_guard_fifo
#define DLIST_ELE_T fd_slow_ip_guard_slot_t
#define DLIST_IDX_T uint
#include "../../util/tmpl/fd_dlist.c"

#define DLIST_NAME  fd_slow_ip_guard_ip_fifo
#define DLIST_ELE_T fd_slow_ip_guard_slot_t
#define DLIST_IDX_T uint
#define DLIST_NEXT  ip_next
#define DLIST_PREV  ip_prev
#include "../../util/tmpl/fd_dlist.c"

#define POOL_NAME  fd_slow_ip_guard_slot_pool
#define POOL_T     fd_slow_ip_guard_slot_t
#define POOL_IDX_T uint
#include "../../util/tmpl/fd_pool.c"

/* fd_slow_ip_guard_key_t identifies the source of a handshake, either an
   IPv4 address or a /24.  Carrying the SipHash of src lets one hash
   serve lookup, insert and remove. */

struct fd_slow_ip_guard_key {
  ulong src;  /* IPv4 address, or fd_slow_ip_guard_s24_src */
  ulong hash;
};

typedef struct fd_slow_ip_guard_key fd_slow_ip_guard_key_t;

/* fd_slow_ip_guard_entry_t counts the active slots of one source.  It
   exists while cnt>0. */

struct fd_slow_ip_guard_entry {
  fd_slow_ip_guard_key_t     key;
  uint                       next;  /* hash chain, or entry pool free list */
  uint                       prev;
  uint                       cnt;
  fd_slow_ip_guard_ip_fifo_t hs[1]; /* slots of an IPv4 address, oldest first (unused for /24) */
};

typedef struct fd_slow_ip_guard_entry fd_slow_ip_guard_entry_t;

#define POOL_NAME  fd_slow_ip_guard_entry_pool
#define POOL_T     fd_slow_ip_guard_entry_t
#define POOL_IDX_T uint
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME             fd_slow_ip_guard_map
#define MAP_ELE_T            fd_slow_ip_guard_entry_t
#define MAP_KEY_T            fd_slow_ip_guard_key_t
#define MAP_IDX_T            uint
#define MAP_KEY_EQ(a,b)      ((a)->src==(b)->src)
#define MAP_KEY_HASH(k,seed) ((void)(seed), (k)->hash)
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

struct __attribute__((aligned(FD_SLOW_IP_GUARD_ALIGN))) fd_slow_ip_guard {
  ulong                      sip_k0;     /* SipHash-1-3 key (zeroized on delete) */
  ulong                      sip_k1;
  fd_slow_ip_guard_cfg_t     cfg;        /* with defaults resolved */

  fd_slow_ip_guard_fifo_t    fifo[2];    /* active slots, oldest first, indexed by verified */

  fd_slow_ip_guard_slot_t *  slots;      /* pool of max_hs, all acquired slots are active */
  fd_slow_ip_guard_entry_t * entries;    /* pool of one per IP and one per /24 for each slot */
  fd_slow_ip_guard_map_t *   map;        /* key -> entry */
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

/* fd_slow_ip_guard_s24_src returns the source id of the /24 containing
   ip4.  Bit 32 keeps it distinct from any IPv4 address. */

FD_FN_CONST static inline ulong
fd_slow_ip_guard_s24_src( uint ip4 ) {
  return (1UL<<32) | (ulong)fd_slow_ip4_slash24( ip4 );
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
   max_hs handshake slots, or 0 if max_hs is out of range. */

FD_FN_CONST ulong
fd_slow_ip_guard_footprint( uint max_hs );

/* fd_slow_ip_guard_new formats shmem as a guard using cfg and the
   SipHash-1-3 key.  Returns a guard that is ready to use without a join,
   or NULL on error. */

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

/* fd_slow_ip_guard_evict_victim checks whether a handshake from ip4
   would be admitted.  Sets *out_victim_idx, which is required, to the
   slot that admission would evict, or IDX_NULL if none.  Returns OK or
   EVICT_* if admission would succeed, and ERR_* otherwise. */

int
fd_slow_ip_guard_evict_victim( fd_slow_ip_guard_t const * guard,
                               uint                       ip4,
                               int                        verified,
                               long                       now,
                               uint *                     out_victim_idx );

/* fd_slow_ip_guard_admit admits a slot for ip4, reporting any evicted
   slot for caller teardown (out_evicted_idx may be NULL).  Returns
   status; no-op on error. */

int
fd_slow_ip_guard_admit( fd_slow_ip_guard_t * guard,
                        uint                 ip4,
                        int                  verified,
                        long                 now,
                        uint *               out_hs_idx,
                        uint *               out_evicted_idx );

/* fd_slow_ip_guard_mark_verified promotes an active unverified slot to
   the global verified FIFO queue at timestamp now (idempotent).
   Returns OK, or ERR_INVAL if hs_idx is not an active slot. */

int
fd_slow_ip_guard_mark_verified( fd_slow_ip_guard_t * guard,
                                uint                 hs_idx,
                                long                 now );

/* fd_slow_ip_guard_release releases an active handshake slot and frees
   any emptied IPv4 or /24 table entries.  Returns OK, or ERR_INVAL if
   hs_idx is not an active slot. */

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
  return (uint)fd_slow_ip_guard_slot_pool_used( guard->slots );
}

/* fd_slow_ip_guard_verify validates all internal lists, hash chains,
   and counts of guard.  Returns 0 if valid, -1 otherwise (logs
   details). */

int
fd_slow_ip_guard_verify( fd_slow_ip_guard_t const * guard );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_ip_guard_h */
