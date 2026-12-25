#ifndef HEADER_fd_src_waltz_slow_fd_slow_conn_h
#define HEADER_fd_src_waltz_slow_fd_slow_conn_h

/* fd_slow_conn.h -- QUIC v1 and RFC 9221 connection and handshake state

   Splits per-connection state into caller-owned 1-RTT state
   (fd_slow_conn_t) and temporary handshake state (fd_slow_hs_t), which
   is explicitly zeroized and released once the handshake is confirmed.
   Local CIDs are indexed by a direct-mapped keyed PRF table, and
   in-progress server handshakes are indexed by a SipHash-1-3 ODCID slot
   map. */

#include "fd_slow_base.h"
#include "fd_slow_key.h"
#include "fd_slow_pkt.h"
#include "fd_slow_frame.h"
#include "fd_slow_ack.h"
#include "fd_slow_inflight.h"
#include "fd_slow_loss.h"
#include "fd_slow_tls.h"
#include "fd_slow_retry.h"

#include "../../ballet/siphash13/fd_siphash13.h"
#if FD_HAS_AESNI
#include <wmmintrin.h>
#endif

#define FD_SLOW_IDX_NULL             (UINT_MAX)

#define FD_SLOW_CONN_STATE_INVALID     (0U)
#define FD_SLOW_CONN_STATE_HANDSHAKING (1U)
#define FD_SLOW_CONN_STATE_ACTIVE      (2U)
#define FD_SLOW_CONN_STATE_CLOSING     (3U)
#define FD_SLOW_CONN_STATE_DRAINING    (4U)
#define FD_SLOW_CONN_STATE_DEAD        (5U)

/* Timer slot kinds per connection (for callers using fd_wheel) */
#define FD_SLOW_TIMER_PTO_LOSS (0U)
#define FD_SLOW_TIMER_ACK      (1U)
#define FD_SLOW_TIMER_IDLE     (2U)
#define FD_SLOW_TIMER_PER_CONN (3U)

#define FD_SLOW_RETRY_TOKEN_CAP    (256UL)
#define FD_SLOW_HS_AMP_MIN_PKT_SZ  ( 80UL) /* minimum server pre-validation HS/Initial TX budget */

#define FD_SLOW_KEYLOG_FMT_MAX     (632UL) /* 4 TLS 1.3 NSS SSLKEYLOGFILE lines */

#define FD_SLOW_MIN_DRAIN_NS           (  10000000L) /* 10 ms */
#define FD_SLOW_MAX_DRAIN_NS           (3000000000L) /* 3 s */
#define FD_SLOW_DRAIN_MAX_ACK_DELAY_NS ( 250000000L) /* 250 ms peer max_ack_delay cap for drain */
#define FD_SLOW_MIN_KEEPALIVE_NS       (  50000000L) /* 50 ms floor */
#define FD_SLOW_STATIC_STREAMS_MAX     (1UL << 60)   /* RFC 9000 §4.6 static max streams ceiling */

/* Return codes for fd_slow_conn_rx_1rtt / fd_slow_hs_rx_{initial,handshake} */
#define FD_SLOW_RX_OK             ( 0) /* packet authenticated (and frames processed for HS) */
#define FD_SLOW_RX_OK_KEY_UPDATE  ( 1) /* 1-RTT authenticated + peer Key Update committed */
#define FD_SLOW_RX_CLOSED         ( 2) /* peer sent CONNECTION_CLOSE (conn entered DRAINING) */
#define FD_SLOW_RX_DROP_STATE     (-1) /* conn closing/draining/dead or no keys */
#define FD_SLOW_RX_DROP_HDR       (-2) /* invalid header, size, or changed Initial SCID */
#define FD_SLOW_RX_DROP_DUP       (-3) /* anti-replay duplicate PN */
#define FD_SLOW_RX_DROP_DECRYPT   (-4) /* HP/PN/AEAD auth failure */
#define FD_SLOW_RX_ERR_PROTOCOL   (-5) /* fatal protocol/frame/TLS error (emit CONN_CLOSE) */
#define FD_SLOW_RX_ERR_KEY_UPDATE (-6) /* RFC 9001 §6.2 illegal consecutive peer key update */
#define FD_SLOW_RX_ERR_AEAD_LIMIT (-7) /* RFC 9001 §6.6 conn rx_aead_fail_cnt >= 2^52 */

/* Separate bounded handshake state (freed & zeroized on HS confirm) */

struct __attribute__((aligned(64))) fd_slow_hs {
  fd_slow_tls_hs_t        tls; /* MUST BE FIRST */

  uint                    conn_idx;
  uint                    hs_idx;
  uint                    free_next;

  /* Raw Initial & Handshake keys (56B each) */
  fd_slow_key_t           init_rx;
  fd_slow_key_t           init_tx;
  fd_slow_key_t           hs_rx;
  fd_slow_key_t           hs_tx;

  ulong                   tx_pn[ 2 ];             /* 0=Initial, 1=Handshake */
  ulong                   largest_acked_pn[ 2 ];  /* 0=Initial, 1=Handshake */
  long                    last_ae_tx_ts[ 2 ];     /* 0=Initial, 1=Handshake (-1L if none) */
  fd_slow_ack_t           ack_rx[ 2 ];            /* 0=Initial, 1=Handshake */
  fd_slow_inflight_list_t inflight[ 2 ];          /* 0=Initial, 1=Handshake */
  uint                    inflight_page_cnt[ 2 ];
  ulong                   inflight_bytes[ 2 ];    /* bytes added to cc.bytes_in_flight */

  /* RFC 9000 §8.1 3x pre-validation amplification accounting */
  ulong                   rx_bytes_unval;
  ulong                   tx_bytes_unval;

  fd_slow_cid_t           odcid;                  /* Original DCID */
  fd_slow_cid_t           rscid;                  /* Retry SCID (if retried) */
  uchar                   retry_token[ FD_SLOW_RETRY_TOKEN_CAP ];

  /* Packed bitfields (single 32-bit word) */
  uint                    retry_token_len  : 10;   /* 0..256 */
  uint                    has_rscid        :  1;
  uint                    active           :  1;
  uint                    has_init_keys    :  1;
  uint                    has_hs_keys      :  1;
  uint                    init_discarded   :  1;
  uint                    hs_discarded     :  1;
  uint                    addr_validated   :  1;
  uint                    retry_received   :  1;
  uint                    has_peer_scid    :  1;
  uint                    peer_tp_applied  :  1;
  uint                    send_init_ping   :  1;
  uint                    send_hs_ping     :  1;
  uint                    keylog_hs_ready  :  1;
  uint                    keylog_app_ready :  1;

  long                    birthtime;
};

typedef struct fd_slow_hs fd_slow_hs_t;

/* 1-RTT connection state (hot/cold cache-line partitioned) */

struct __attribute__((aligned(64))) fd_slow_conn {
  /* CL0 (0..63): 1-RTT RX key + local CID */
  fd_slow_key_t           rx_key;
  ulong                   our_cid;      /* 8-byte CSPRNG local CID */

  /* CL1 (64..127): 64B-aligned 1-RTT RX ACK & anti-replay state */
  fd_slow_ack_t           ack_rx;

  /* CL2 (128..191): 4-tuple, IDs, flags, RX timestamps & hot deadlines */
  uint                    peer_ip4;     /* network byte order */
  uint                    self_ip4;     /* network byte order */
  ushort                  peer_port;    /* host byte order */
  ushort                  self_port;    /* host byte order */

  uint                    conn_idx;
  uint                    conn_gen;     /* incremented on every teardown */
  uint                    hs_idx;       /* FD_SLOW_IDX_NULL once HS freed */

  /* Connection state and flags (single 32-bit word) */
  uint state                         : 3; /* FD_SLOW_CONN_STATE_* */
  uint is_server                     : 1;

  uint in_cid_map                    : 1;
  uint hs_confirmed                  : 1;
  uint hs_done_queued                : 1;
  uint hs_done_acked                 : 1;
  uint has_peer_pubkey               : 1;

  uint close_is_app                  : 1;

  uint established_notified          : 1;

  uint has_app_keys                  : 1;
  uint has_rx_prev                   : 1;
  uint key_phase                     : 1;
  uint key_update_in_flight          : 1;
  uint key_phase_updated             : 1;
  uint key_phase_ack_sent            : 1;

  uint send_retire_cid               : 1;
  uint send_path_response            : 1;
  uint send_ping                     : 1;
  uint ctrl_has_hs_done              : 1;

  uint timer_pto_armed               : 1;
  uint timer_ack_armed               : 1;
  uint timer_idle_armed              : 1;

  uint peer_cid_cur_off              : 3; /* offset 0..7 of installed peer_cid from peer_cid_base */
  uint peer_cid_rpt_off              : 3; /* offset 0..7 of highest retire_prior_to from peer_cid_base */
  uint pto_probe_budget              : 2; /* remaining cwnd-exempt PTO probes (0..2 per RFC 9002) */

  uint                    inflight_page_cnt;
  long                    last_rx_ts;
  ulong                   ctrl_pn;            /* last HANDSHAKE_DONE / RETIRE_CONNECTION_ID PN, or FD_SLOW_PN_NONE */
  long                    idle_deadline;
  long                    keepalive_deadline;

  /* CL3 (192..255): 1-RTT RX flow control, idle timeout, app ctx & largest ACKed */
  ulong                   rx_max_data;
  ulong                   ctrl_bytes;         /* cc bytes in flight held by ctrl_pn (0 if none) */
  ulong                   rx_init_max_stream_data_uni;
  ulong                   rx_max_streams_uni;
  ulong                   rx_max_dgram_sz;
  long                    idle_timeout_ns;    /* local idle timeout (0 = disabled; peer TP ignored to avoid timer churn) */
  void *                  app_ctx;
  ulong                   largest_acked_pn;

  /* CL4 (256..319): 1-RTT TX hot key + PN */
  fd_slow_key_t           tx_key;
  ulong                   tx_pktnum;

  /* CL5 (320..383): 1-RTT TX metadata, CID masks, inflight & dgram limit */
  fd_slow_cid_t           peer_cid;           /* variable 0..20B remote CID */
  uchar                   cid_active_mask;    /* bits 0..7: active unretired peer CIDs at peer_cid_base + i (popcnt <= 2) */
  uchar                   cid_retire_mask;    /* bits 0..7: peer CIDs at peer_cid_base + i pending RETIRE_CONNECTION_ID */
  uchar                   cid_ctrl_mask;      /* bits 0..7: subset of cid_retire_mask written into ctrl_pn */
  ulong                   peer_max_udp_payload;
  long                    last_ae_tx_ts;      /* last 1-RTT ack-eliciting TX timestamp (-1L if none) */
  fd_slow_inflight_list_t inflight;
  ulong                   tx_max_dgram_sz;

  /* CL6-CL7 (384..511): RFC 9002 RTT & congestion control */
  fd_slow_rtt_t           rtt;
  fd_slow_cc_t            cc;
  long                    peer_max_ack_delay_ns;

  /* CL8-CL13 (512..895): Cold Key-Update, control, TX stream FC, close/drain & identity */
  uint                    peer_ack_delay_exp;
  uint                    free_next;          /* free-list next when unallocated */
  long                    ctrl_sent_ts;       /* TX timestamp of ctrl_pn (-1L if none) */
  ulong                   peer_cid_base;      /* lowest tracked 62-bit peer CID sequence number */
  uchar                   path_response_data[ 8 ];
  ulong                   close_err_code;

  /* RFC 9001 §6 1-RTT key rotation */
  uchar tx_secret     [ FD_SLOW_SECRET_SZ ];
  uchar rx_secret     [ FD_SLOW_SECRET_SZ ];
  uchar rx_secret_next[ FD_SLOW_SECRET_SZ ];
  uchar rx_prev_pkt   [ FD_SLOW_KEY_SZ    ];
  uchar rx_prev_iv    [ FD_SLOW_IV_SZ     ];
  uchar rx_next_pkt   [ FD_SLOW_KEY_SZ    ];
  uchar rx_next_iv    [ FD_SLOW_IV_SZ     ];

  ulong                   key_phase_first_tx_pn;
  ulong                   key_phase_first_rx_pn;
  long                    rx_prev_discard_ts;
  ulong                   rx_aead_fail_cnt;   /* connection-wide RFC 9001 §6.6 counter */

  /* TX stream flow control */
  ulong                   tx_max_data;
  ulong                   tx_data_sent;
  ulong                   tx_max_streams_uni;
  ulong                   tx_next_uni_stream_id;
  ulong                   tx_init_max_stream_data_uni;

  /* Cold timers */
  long                    peer_idle_timeout_ns; /* peer max_idle_timeout TP (0 = disabled) */
  long                    keepalive_ns;         /* optional client keepalive interval (0 = auto) */
  long                    drain_deadline;

  /* Post-handshake 1-RTT CRYPTO validator state (RFC 9001 §6) */
  fd_slow_post_hs_t       post_hs;

  /* Peer Ed25519 identity */
  uchar                   peer_pubkey[ 32 ];
};

typedef struct fd_slow_conn fd_slow_conn_t;

FD_STATIC_ASSERT( sizeof  (fd_slow_conn_t        ) == 896UL, layout );
FD_STATIC_ASSERT( offsetof(fd_slow_conn_t, ack_rx) ==  64UL, layout );
FD_STATIC_ASSERT( offsetof(fd_slow_conn_t, tx_key) == 256UL, layout );

/* Direct-Mapped Keyed DCID Table & SipHash-1-3 ODCID Map *************/

/* Each 8-byte entry maps a single bucket to at most one connection
   index plus a 32-bit hash tag (upper 32 bits of the keyed 64-bit PRF).
   Table size must be a power of two >= 2 * max_conns (max load <= 50%,
   expected rejection-sampling draws <= 2); there are no collision
   chains, linear probes, or tombstones. */

struct fd_slow_cid_entry {
  uint idx; /* connection pool index, or FD_SLOW_IDX_NULL if empty */
  uint tag; /* upper 32 bits of fd_slow_cid_hash() */
};

typedef struct fd_slow_cid_entry fd_slow_cid_entry_t;

FD_STATIC_ASSERT( sizeof(fd_slow_cid_entry_t) == 8UL, layout );

#define FD_SLOW_CID_ALLOC_MAX_TRIES (1024U)

struct __attribute__((aligned(16))) fd_slow_cid_map {
  fd_slow_cid_entry_t * tbl;
  uint                  tbl_cnt;  /* power of 2 */
  uint                  tbl_mask; /* tbl_cnt - 1 */
#if FD_HAS_AESNI
  ulong                 aes_k[ 5 ][ 2 ] __attribute__((aligned(16)));
#else
  ulong                 sip_k0;
  ulong                 sip_k1;
#endif
};

typedef struct fd_slow_cid_map fd_slow_cid_map_t;

/* SipHash-1-3 ODCID Map (fd_map_slot) ********************************/

/* Flat linear-probing slot map keyed on (peer_ip4, peer_port, Initial
   DCID zero-extended to 20 bytes) for correlating server handshake
   Initial retransmissions and multi-packet ClientHellos before the
   client latches our_cid.  occupied == 0 marks a free slot so
   fd_slow_odcid_map_new(..., reset=1) leaves all slots free and
   all-zero client ODCIDs remain valid keys. */

struct fd_slow_odcid_key {
  uint   peer_ip4;
  ushort peer_port;
  uchar  cid[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_odcid_key fd_slow_odcid_key_t;

#define FD_SLOW_ODCID_KEY_SZ (6UL + FD_SLOW_CID_SZ_MAX)

FD_STATIC_ASSERT( offsetof(fd_slow_odcid_key_t, cid) == 6UL, layout );
FD_STATIC_ASSERT( FD_SLOW_ODCID_KEY_SZ <= sizeof(fd_slow_odcid_key_t), layout );

struct fd_slow_odcid_ele {
  fd_slow_odcid_key_t key;
  uint                conn_idx : 31;
  uint                occupied :  1;
  ulong               memo;
};

typedef struct fd_slow_odcid_ele fd_slow_odcid_ele_t;

FD_STATIC_ASSERT( sizeof(fd_slow_odcid_ele_t) == 40UL, layout );

#define MAP_NAME              fd_slow_odcid_map
#define MAP_ELE_T             fd_slow_odcid_ele_t
#define MAP_KEY_T             fd_slow_odcid_key_t
#define MAP_KEY               key
#define MAP_KEY_EQ(k0,k1)     (memcmp( (k0), (k1), FD_SLOW_ODCID_KEY_SZ ) == 0)
#define MAP_KEY_HASH(k,s)     fd_siphash13_hash( (k), FD_SLOW_ODCID_KEY_SZ, (s), (s) ^ 0x9e3779b97f4a7c15UL )
#define MAP_MEMOIZE           1
#define MAP_MEMO              memo
#define MAP_KEY_EQ_IS_SLOW    1
#define MAP_ELE_IS_FREE(e)    (!(e)->occupied)
#define MAP_ELE_FREE(c,e)     do { (e)->occupied = 0U; } while(0)
#define MAP_ELE_MOVE(c,d,s)   do { *(d) = *(s); (s)->occupied = 0U; } while(0)
#define MAP_CTX_MAX           (8UL)
#define MAP_IMPL_STYLE        1
#include "../../util/tmpl/fd_map_slot.c"

#define FD_SLOW_ODCID_MAP_PROBE_MAX (16UL)

FD_PROTOTYPES_BEGIN

/* Direct-Mapped Keyed DCID Table *************************************/

/* fd_slow_cid_hash evaluates the secret-keyed 64-bit PRF on an 8-byte
   local CID.  Uses 4-round AES-NI when FD_HAS_AESNI is enabled, and
   SipHash-1-3 otherwise. */

FD_FN_PURE static inline ulong
fd_slow_cid_hash( fd_slow_cid_map_t const * map,
                  ulong                     dcid ) {
#if FD_HAS_AESNI
  __m128i s = _mm_xor_si128( _mm_cvtsi64_si128( (long)dcid ),
                             _mm_load_si128( (__m128i const *)map->aes_k[ 0 ] ) );
  s = _mm_aesenc_si128( s, _mm_load_si128( (__m128i const *)map->aes_k[ 1 ] ) );
  s = _mm_aesenc_si128( s, _mm_load_si128( (__m128i const *)map->aes_k[ 2 ] ) );
  s = _mm_aesenc_si128( s, _mm_load_si128( (__m128i const *)map->aes_k[ 3 ] ) );
  s = _mm_aesenc_si128( s, _mm_load_si128( (__m128i const *)map->aes_k[ 4 ] ) );
  return (ulong)_mm_cvtsi128_si64( s );
#else
  return fd_siphash13_hash( (uchar const *)&dcid, sizeof(ulong), map->sip_k0, map->sip_k1 );
#endif
}

/* fd_slow_cid_map_query_idx looks up dcid in map and returns the pool
   index, or FD_SLOW_IDX_NULL if absent.  Callers should still confirm
   our_cid matches. */

FD_FN_PURE static inline uint
fd_slow_cid_map_query_idx( fd_slow_cid_map_t const * map,
                           ulong                     dcid ) {
  ulong               h = fd_slow_cid_hash( map, dcid );
  fd_slow_cid_entry_t e = map->tbl[ h & (ulong)map->tbl_mask ];
  if( FD_UNLIKELY( e.idx == FD_SLOW_IDX_NULL || e.tag != (uint)( h >> 32 ) ) ) {
    return FD_SLOW_IDX_NULL;
  }
  return e.idx;
}

/* fd_slow_cid_map_query looks up dcid in map and returns the matching
   connection from pool if its our_cid matches, or NULL otherwise. */

FD_FN_PURE static inline fd_slow_conn_t *
fd_slow_cid_map_query( fd_slow_cid_map_t const * map,
                       fd_slow_conn_t *          pool,
                       ulong                     dcid ) {
  uint idx = fd_slow_cid_map_query_idx( map, dcid );
  if( FD_UNLIKELY( idx == FD_SLOW_IDX_NULL ) ) return NULL;
  fd_slow_conn_t * c = &pool[ idx ];
  return FD_LIKELY( c->our_cid == dcid ) ? c : NULL;
}

/* fd_slow_cid_map_init initializes map over a power-of-two table and
   draws fresh PRF keys from rng. */

void
fd_slow_cid_map_init( fd_slow_cid_map_t *   map,
                      fd_slow_cid_entry_t * tbl,
                      uint                  tbl_cnt,
                      fd_chacha_rng_t *     rng );

/* fd_slow_cid_map_fini explicitly zeroizes the PRF keys in map. */

void
fd_slow_cid_map_fini( fd_slow_cid_map_t * map );

/* fd_slow_cid_map_alloc rejection-samples a nonzero local CID into an
   empty map slot and writes it to out_cid.  Returns 0 or -1 on error. */

int
fd_slow_cid_map_alloc( fd_slow_cid_map_t * map,
                       fd_chacha_rng_t *   rng,
                       uint                conn_idx,
                       ulong *             out_cid );

/* fd_slow_cid_map_remove clears the direct-mapped slot for cid if and
   only if it is currently owned by conn_idx with matching hash tag. */

void
fd_slow_cid_map_remove( fd_slow_cid_map_t * map,
                        uint                conn_idx,
                        ulong               cid );

/* SipHash-1-3 ODCID Map helpers for active server handshakes *********/

/* fd_slow_odcid_key builds a zero-padded ODCID map lookup key from the
   peer address and connection ID. */

static inline fd_slow_odcid_key_t
fd_slow_odcid_key( uint          peer_ip4,
                   ushort        peer_port,
                   uchar const * cid,
                   ulong         cid_len ) {
  fd_slow_odcid_key_t k;
  fd_memset( &k, 0, sizeof(k) );
  k.peer_ip4  = peer_ip4;
  k.peer_port = peer_port;
  if( cid_len ) fd_memcpy( k.cid, cid, cid_len );
  return k;
}

/* fd_slow_odcid_map_ele_max_est returns the recommended power-of-two
   slot count for hs_cnt handshakes, or 0 on overflow. */

FD_FN_CONST static inline ulong
fd_slow_odcid_map_ele_max_est( uint hs_cnt ) {
  ulong min_slots = fd_ulong_max( (ulong)hs_cnt * 4UL, 8UL );
  if( FD_UNLIKELY( min_slots > (1UL << 28) ) ) return 0UL;
  return fd_ulong_pow2_up( min_slots );
}

/* fd_slow_odcid_map_probe_max_default returns the default linear-probe
   bound for an ODCID map of ele_max slots. */

FD_FN_CONST static inline ulong
fd_slow_odcid_map_probe_max_default( ulong ele_max ) {
  return fd_ulong_min( ele_max, FD_SLOW_ODCID_MAP_PROBE_MAX );
}

/* fd_slow_hs_init_dcid returns the Initial DCID used to key odcid_map
   for server handshakes (the Retry SCID when verified, else ODCID). */

FD_FN_PURE static inline fd_slow_cid_t const *
fd_slow_hs_init_dcid( fd_slow_hs_t const * hs ) {
  return hs->has_rscid ? &hs->rscid : &hs->odcid;
}

/* fd_slow_odcid_map_init formats shmem as an empty ODCID map and joins
   it with probe_max and seed.  Returns map on success, or NULL. */

fd_slow_odcid_map_t *
fd_slow_odcid_map_init( fd_slow_odcid_map_t * map,
                        void *                shmem,
                        ulong                 ele_max,
                        ulong                 probe_max,
                        ulong                 seed );

/* fd_slow_odcid_map_fini leaves and unformats map, and zeroizes its
   hash seed. */

void
fd_slow_odcid_map_fini( fd_slow_odcid_map_t * map );

/* fd_slow_odcid_map_insert_hs indexes an active server handshake by
   peer address and Initial DCID.  Returns 0 on success, -1 on error. */

static inline int
fd_slow_odcid_map_insert_hs( fd_slow_odcid_map_t *  map,
                             fd_slow_conn_t const * conn,
                             fd_slow_hs_t const *   hs ) {
  if( FD_UNLIKELY( !map || !conn || !hs || conn->conn_idx >= (1U << 31) ) ) return -1;
  fd_slow_cid_t const * kcid = fd_slow_hs_init_dcid( hs );
  if( FD_UNLIKELY( (ulong)kcid->len > FD_SLOW_CID_SZ_MAX ) ) return -1;
  fd_slow_odcid_key_t   k   = fd_slow_odcid_key( conn->peer_ip4, conn->peer_port, kcid->buf, kcid->len );
  fd_slow_odcid_ele_t * ele = fd_slow_odcid_map_insert( map, &k );
  if( FD_UNLIKELY( !ele ) ) return -1;
  ele->conn_idx = conn->conn_idx & 0x7fffffffU;
  ele->occupied = 1U;
  return 0;
}

/* fd_slow_odcid_map_query_idx looks up (peer_ip4, peer_port, dcid) and
   returns the matching connection pool index, or FD_SLOW_IDX_NULL. */

FD_FN_PURE static inline uint
fd_slow_odcid_map_query_idx( fd_slow_odcid_map_t const * map,
                             uint                        peer_ip4,
                             ushort                      peer_port,
                             uchar const *               dcid,
                             ulong                       dcid_len ) {
  if( FD_UNLIKELY( !map || dcid_len > FD_SLOW_CID_SZ_MAX ) ) return FD_SLOW_IDX_NULL;
  fd_slow_odcid_key_t         k   = fd_slow_odcid_key( peer_ip4, peer_port, dcid, dcid_len );
  fd_slow_odcid_ele_t const * ele = fd_slow_odcid_map_query( map, &k );
  return FD_LIKELY( ele ) ? ele->conn_idx : FD_SLOW_IDX_NULL;
}

/* fd_slow_odcid_map_remove_hs removes the ODCID entry for (conn, hs)
   if present and still owned by conn->conn_idx. */

static inline void
fd_slow_odcid_map_remove_hs( fd_slow_odcid_map_t *  map,
                             fd_slow_conn_t const * conn,
                             fd_slow_hs_t const *   hs ) {
  if( FD_UNLIKELY( !map || !conn || !hs ) ) return;
  fd_slow_cid_t const * kcid = fd_slow_hs_init_dcid( hs );
  if( FD_UNLIKELY( (ulong)kcid->len > FD_SLOW_CID_SZ_MAX ) ) return;
  fd_slow_odcid_key_t   k   = fd_slow_odcid_key( conn->peer_ip4, conn->peer_port, kcid->buf, kcid->len );
  fd_slow_odcid_ele_t * ele = fd_slow_odcid_map_update( map, &k );
  if( FD_LIKELY( ele && ele->conn_idx == conn->conn_idx ) ) {
    fd_slow_odcid_map_remove( map, ele );
  }
}

/* Handshake lifecycle, key management, and caller-driven RX **********/

/* fd_slow_hs_init initializes *hs with odcid, address-validation state,
   and birthtime now. */

void
fd_slow_hs_init( fd_slow_hs_t * hs,
                 uint           hs_idx,
                 uint           conn_idx,
                 uchar const *  odcid,
                 ulong          odcid_len,
                 int            addr_validated,
                 long           now );

/* fd_slow_hs_derive_init_keys derives Initial RX/TX keys on hs from
   dcid[0..dcid_len) for client or server role. */

void
fd_slow_hs_derive_init_keys( fd_slow_hs_t * hs,
                             uchar const *  dcid,
                             ulong          dcid_len,
                             int            is_server );

/* fd_slow_hs_set_hs_keys installs Handshake RX and TX keys on hs from
   their 32-byte traffic secrets. */

void
fd_slow_hs_set_hs_keys( fd_slow_hs_t * hs,
                        uchar const    rx_secret[ FD_SLOW_SECRET_SZ ],
                        uchar const    tx_secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_hs_discard_init_keys zeroizes Initial keys and drops Initial
   in-flight frames, crediting cc->bytes_in_flight. */

void
fd_slow_hs_discard_init_keys( fd_slow_hs_t *            hs,
                              fd_slow_inflight_page_t * inflight_pool,
                              fd_slow_cc_t *            cc );

/* fd_slow_hs_discard_hs_keys zeroizes Handshake keys and drops
   Handshake in-flight frames, crediting cc->bytes_in_flight. */

void
fd_slow_hs_discard_hs_keys( fd_slow_hs_t *            hs,
                            fd_slow_inflight_page_t * inflight_pool,
                            fd_slow_cc_t *            cc );

/* fd_slow_hs_fini releases all handshake in-flight pages and explicitly
   zeroizes all keys, TLS state, and secrets in hs. */

void
fd_slow_hs_fini( fd_slow_hs_t *            hs,
                 fd_slow_inflight_page_t * inflight_pool,
                 fd_slow_cc_t *            cc );

/* fd_slow_tp_build populates local QUIC transport parameters from conn
   (and hs for server orig_dcid / retry_scid). */

void
fd_slow_tp_build( fd_slow_tp_t *         tp,
                  fd_slow_conn_t const * conn,
                  fd_slow_hs_t const *   hs,
                  long                   ack_delay_ns );

/* fd_slow_hs_client_init initializes a client handshake on (conn, hs,
   tls) and generates ClientHello into hs->tls.tx[FD_SLOW_ENC_INITIAL].
   Returns 0 on success, -1 on failure. */

int
fd_slow_hs_client_init( fd_slow_conn_t *      conn,
                        fd_slow_hs_t *        hs,
                        fd_slow_tls_t const * tls,
                        uint                  hs_idx,
                        uchar const           odcid[ FD_SLOW_CID_SZ ],
                        uchar const *         opt_pin_pubkey,
                        long                  ack_delay_ns,
                        long                  now );

/* fd_slow_hs_server_trial_initial trial-decrypts a new client Initial
   in-place in work before slot allocation.  Returns 1 on success
   (populating out_pn, out_payload, out_payload_sz), 0 on failure. */

int
fd_slow_hs_server_trial_initial( fd_slow_initial_pkt_t const * ipkt,
                                 uchar *                       work,
                                 ulong                         pkt_sz,
                                 ulong *                       out_pn,
                                 uchar const **                out_payload,
                                 ulong *                       out_payload_sz );

/* fd_slow_hs_server_init initializes a newly-admitted server handshake
   after fd_slow_hs_server_trial_initial succeeds.  Pass the decrypted
   Initial payload to fd_slow_hs_rx_frames next; returns 0 or -1. */

int
fd_slow_hs_server_init( fd_slow_conn_t *              conn,
                        fd_slow_hs_t *                hs,
                        fd_slow_tls_t const *         tls,
                        uint                          hs_idx,
                        fd_slow_initial_pkt_t const * ipkt,
                        uchar const *                 odcid,
                        ulong                         odcid_len,
                        ulong                         opt_rscid,
                        int                           addr_validated,
                        ulong                         dgram_sz,
                        long                          ack_delay_ns,
                        long                          now );

/* fd_slow_hs_keylog_drain writes ready TLS traffic secrets in NSS
   SSLKEYLOGFILE format into dst and clears the staging copies.  Returns
   bytes written, or 0 if none are ready or dst_max is too small. */

ulong
fd_slow_hs_keylog_drain( fd_slow_conn_t const * conn,
                         fd_slow_hs_t *         hs,
                         char *                 dst,
                         ulong                  dst_max );

/* fd_slow_hs_rx_frames processes decrypted Initial or Handshake frames,
   applies peer transport parameters and new keys, and records the ACK.
   Returns FD_SLOW_RX_OK, FD_SLOW_RX_CLOSED, or FD_SLOW_RX_ERR_PROTOCOL. */

int
fd_slow_hs_rx_frames( fd_slow_conn_t *          conn,
                      fd_slow_hs_t *            hs,
                      uint                      enc_level,
                      ulong                     pn,
                      uchar const *             payload,
                      ulong                     payload_sz,
                      fd_slow_inflight_page_t * inflight_pool,
                      long                      now,
                      ulong *                   out_err_code,
                      ulong *                   out_frame_type );

/* fd_slow_hs_rx_initial decrypts in-place and processes an Initial
   packet for an existing connection, enforcing SCID latching and AEAD
   integrity limits.  Returns an FD_SLOW_RX_* status code. */

int
fd_slow_hs_rx_initial( fd_slow_conn_t *              conn,
                       fd_slow_hs_t *                hs,
                       fd_slow_initial_pkt_t const * ipkt,
                       uchar *                       work,
                       ulong                         pkt_sz,
                       ulong                         dgram_sz,
                       int *                         inout_counted_dgram_rx,
                       fd_slow_inflight_page_t *     inflight_pool,
                       long                          now,
                       ulong *                       out_err_code,
                       ulong *                       out_frame_type );

/* fd_slow_hs_rx_handshake decrypts and processes a Handshake packet in
   place, validating peer address and discarding server Initial keys. */

int
fd_slow_hs_rx_handshake( fd_slow_conn_t *                conn,
                         fd_slow_hs_t *                  hs,
                         fd_slow_handshake_pkt_t const * hpkt,
                         uchar *                         work,
                         ulong                           pkt_sz,
                         fd_slow_inflight_page_t *       inflight_pool,
                         long                            now,
                         ulong *                         out_err_code,
                         ulong *                         out_frame_type );

/* fd_slow_hs_rx_client_retry validates a client Retry packet, updates
   peer CID, token, and Initial keys, and resets ClientHello TX.
   Returns 0 if applied, 1 if ignored as duplicate or late, or -1 on
   validation failure. */

int
fd_slow_hs_rx_client_retry( fd_slow_conn_t *          conn,
                            fd_slow_hs_t *            hs,
                            uchar const *             pkt_buf,
                            ulong                     pkt_sz,
                            fd_slow_inflight_page_t * inflight_pool );

/* fd_slow_hs_tx_budget returns the remaining RFC 9000 Section 8.1
   3x pre-validation TX byte budget on hs, or ULONG_MAX if validated. */

FD_FN_PURE static inline ulong
fd_slow_hs_tx_budget( fd_slow_hs_t const * hs ) {
  if( !hs || hs->addr_validated ) return ULONG_MAX;
  ulong max_tx = ( hs->rx_bytes_unval <= ULONG_MAX / 3UL )
                 ? ( 3UL * hs->rx_bytes_unval )
                 : ULONG_MAX;
  return ( max_tx > hs->tx_bytes_unval ) ? ( max_tx - hs->tx_bytes_unval ) : 0UL;
}

/* Connection lifecycle, 1-RTT RX, Key Update, ACK/Loss/PTO ***********/

/* fd_slow_conn_init initializes *conn in HANDSHAKING state with the
   given 4-tuple, local CID, flow-control limits, and idle timeout. */

void
fd_slow_conn_init( fd_slow_conn_t * conn,
                   uint             conn_idx,
                   ulong            our_cid,
                   uint             peer_ip4,
                   ushort           peer_port,
                   uint             self_ip4,
                   ushort           self_port,
                   int              is_server,
                   ulong            rx_max_data,
                   ulong            rx_max_stream_data_uni,
                   ulong            rx_max_streams_uni,
                   ulong            rx_max_dgram_sz,
                   long             idle_timeout_ns,
                   long             now );

/* fd_slow_conn_fini releases 1-RTT in-flight pages, increments
   conn->conn_gen, and explicitly zeroizes all 1-RTT keys and secrets. */

void
fd_slow_conn_fini( fd_slow_conn_t *          conn,
                   fd_slow_inflight_page_t * inflight_pool );

/* fd_slow_conn_set_app_keys installs initial 1-RTT RX/TX keys and
   pre-derives the next RX key phase from rx_secret and tx_secret. */

void
fd_slow_conn_set_app_keys( fd_slow_conn_t * conn,
                           uchar const      rx_secret[ FD_SLOW_SECRET_SZ ],
                           uchar const      tx_secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_conn_initiate_key_update initiates an RFC 9001 Section 6
   local 1-RTT Key Update at timestamp now.  Returns 0 on success, -1 if
   a key update is already in flight, keys are unavailable, or the
   handshake is not confirmed. */

int
fd_slow_conn_initiate_key_update( fd_slow_conn_t * conn,
                                  long             now );

/* fd_slow_conn_commit_peer_key_update commits a peer-initiated 1-RTT
   Key Update triggered by triggering_rx_pn at timestamp now. */

void
fd_slow_conn_commit_peer_key_update( fd_slow_conn_t * conn,
                                     ulong            triggering_rx_pn,
                                     long             now );

/* fd_slow_conn_discard_prev_rx_key zeroizes and clears the retained
   previous 1-RTT RX key after the key-update grace period expires. */

void
fd_slow_conn_discard_prev_rx_key( fd_slow_conn_t * conn );

/* fd_slow_conn_rx_1rtt authenticates and decrypts a 1-RTT packet in
   place with key-phase trial decryption and replay checks. */

int
fd_slow_conn_rx_1rtt( fd_slow_conn_t * conn,
                      uchar *          buf,
                      ulong            sz,
                      long             now,
                      ulong *          out_pn,
                      uchar const **   out_payload,
                      ulong *          out_payload_sz );

/* fd_slow_conn_rx_ctrl_frame validates and applies a standard 1-RTT
   control frame other than STREAM, DATAGRAM, or ACK.  Returns
   FD_SLOW_ERR_NO_ERROR on success or a QUIC error code on violation. */

uint
fd_slow_conn_rx_ctrl_frame( fd_slow_conn_t *        conn,
                            fd_slow_frame_t const * f,
                            long                    now,
                            int *                   out_skip_ack );

/* Client keepalive helpers (RFC 9000 §10.1) ***************************/

/* fd_slow_conn_keepalive_interval_ns returns the client 1-RTT PING
   keepalive interval bounded by peer idle timeout, or 0 if disabled. */

FD_FN_PURE static inline long
fd_slow_conn_keepalive_interval_ns( fd_slow_conn_t const * conn ) {
  if( FD_UNLIKELY( !conn || conn->is_server ) ) return 0L;
  long peer_half = (conn->peer_idle_timeout_ns > 0L) ? (conn->peer_idle_timeout_ns >> 1) : 0L;
  long ka        = 0L;
  if( conn->keepalive_ns > 0L && peer_half > 0L ) {
    ka = (conn->keepalive_ns < peer_half) ? conn->keepalive_ns : peer_half;
  } else if( conn->keepalive_ns > 0L ) {
    ka = conn->keepalive_ns;
  } else if( peer_half > 0L ) {
    ka = peer_half;
  } else {
    return 0L;
  }
  if( ka < FD_SLOW_MIN_KEEPALIVE_NS ) ka = FD_SLOW_MIN_KEEPALIVE_NS;
  return ka;
}

/* fd_slow_conn_refresh_keepalive recomputes conn->keepalive_deadline
   from now for active client connections, or sets LONG_MAX otherwise. */

static inline void
fd_slow_conn_refresh_keepalive( fd_slow_conn_t * conn,
                                long             now ) {
  if( FD_UNLIKELY( !conn || conn->is_server || conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) {
    if( conn ) conn->keepalive_deadline = LONG_MAX;
    return;
  }
  long ka = fd_slow_conn_keepalive_interval_ns( conn );
  if( ka <= 0L ) {
    conn->keepalive_deadline = LONG_MAX;
    return;
  }
  conn->keepalive_deadline = ( now <= LONG_MAX - ka ) ? ( now + ka ) : LONG_MAX;
}

/* fd_slow_conn_set_keepalive configures the client keepalive interval
   in nanoseconds (0 for auto) and refreshes the deadline from now. */

static inline void
fd_slow_conn_set_keepalive( fd_slow_conn_t * conn,
                            long             keepalive_ns,
                            long             now ) {
  if( FD_UNLIKELY( !conn ) ) return;
  conn->keepalive_ns = (keepalive_ns > 0L) ? keepalive_ns : 0L;
  fd_slow_conn_refresh_keepalive( conn, now );
}

/* fd_slow_conn_on_1rtt_tx records 1-RTT transmit activity and pushes
   out any armed client keepalive deadline. */

static inline void
fd_slow_conn_on_1rtt_tx( fd_slow_conn_t * conn,
                         long             now ) {
  if( FD_UNLIKELY( !conn ) ) return;
  if( !conn->is_server && conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    fd_slow_conn_refresh_keepalive( conn, now );
  }
}

/* fd_slow_conn_on_keepalive queues a client keepalive PING and advances
   the deadline if due at now.  Returns 1 if queued, 0 otherwise. */

static inline int
fd_slow_conn_on_keepalive( fd_slow_conn_t * conn,
                           long             now ) {
  if( FD_UNLIKELY( !conn || conn->is_server || conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) return 0;
  if( conn->keepalive_deadline == LONG_MAX || now < conn->keepalive_deadline ) return 0;
  conn->send_ping = 1U;
  fd_slow_conn_refresh_keepalive( conn, now );
  return 1;
}

/* fd_slow_conn_next_idle_deadline returns the earliest drain, handshake
   TTL, idle, or keepalive deadline to arm on FD_SLOW_TIMER_IDLE. */

FD_FN_PURE static inline long
fd_slow_conn_next_idle_deadline( fd_slow_conn_t const * conn,
                                 fd_slow_hs_t const *   hs,
                                 long                   hs_ttl_ns ) {
  if( FD_UNLIKELY( !conn || conn->state == FD_SLOW_CONN_STATE_INVALID ||
                   conn->state == FD_SLOW_CONN_STATE_DEAD ) ) {
    return LONG_MAX;
  }
  if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    return conn->drain_deadline;
  }
  long idl = conn->idle_deadline;
  if( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) {
    if( hs && hs_ttl_ns > 0L ) {
      long hs_dl = (hs->birthtime <= LONG_MAX - hs_ttl_ns) ? (hs->birthtime + hs_ttl_ns) : LONG_MAX;
      if( hs_dl < idl ) idl = hs_dl;
    }
  } else if( conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    if( conn->keepalive_deadline < idl ) idl = conn->keepalive_deadline;
  }
  return idl;
}

/* fd_slow_conn_refresh_idle recomputes conn->idle_deadline from now
   if an idle timeout is in effect. */

static inline void
fd_slow_conn_refresh_idle( fd_slow_conn_t * conn,
                           long             now ) {
  if( conn->idle_timeout_ns > 0L ) {
    conn->idle_deadline = ( now <= LONG_MAX - conn->idle_timeout_ns )
                          ? ( now + conn->idle_timeout_ns )
                          : LONG_MAX;
  }
}

/* fd_slow_conn_ctrl_pending returns 1 if conn has an ACK or control
   frames that fd_slow_tx_1rtt_ctrl should send right away. */

FD_FN_PURE static inline int
fd_slow_conn_ctrl_pending( fd_slow_conn_t const * conn ) {
  return conn->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE ||
         conn->hs_done_queued || conn->send_retire_cid ||
         conn->send_path_response || conn->send_ping;
}

/* fd_slow_conn_rx_ack_record records an authenticated 1-RTT packet
   number in conn->ack_rx and refreshes conn->last_rx_ts, idle_deadline,
   and client keepalive_deadline (call AFTER frame decoding succeeds). */

static inline void
fd_slow_conn_rx_ack_record( fd_slow_conn_t * conn,
                            ulong            pn,
                            long             now,
                            int              ack_eliciting,
                            long             ack_delay_ns ) {
  fd_slow_ack_recv( &conn->ack_rx, pn, now, ack_eliciting, ack_delay_ns );
  conn->last_rx_ts = now;
  fd_slow_conn_refresh_idle( conn, now );
  if( !conn->is_server && conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    fd_slow_conn_refresh_keepalive( conn, now );
  }
}

/* 1-RTT ACK, Loss, and PTO helpers */

/* fd_slow_conn_ack_finish applies RTT, CC, key-update completion, and
   client handshake-confirmation state transitions after the caller has
   popped newly-ACKed inflight frames into *res. */

void
fd_slow_conn_ack_finish( fd_slow_conn_t *             conn,
                         fd_slow_frame_ack_t const *  ack,
                         fd_slow_inflight_ack_res_t * res,
                         long                         now );

/* fd_slow_conn_on_ack validates the largest acknowledged packet number,
   pops newly acknowledged 1-RTT inflight and control frames, and
   updates recovery state.  Returns 0 on success or -1 on violation. */

int
fd_slow_conn_on_ack( fd_slow_conn_t *             conn,
                     fd_slow_frame_ack_t const *  ack,
                     fd_slow_inflight_page_t *    inflight_pool,
                     long                         now,
                     fd_slow_inflight_ack_res_t * out_res );

/* fd_slow_conn_loss_finish applies CC recovery & persistent congestion
   after popping lost 1-RTT frames into *lres. */

void
fd_slow_conn_loss_finish( fd_slow_conn_t *                    conn,
                          fd_slow_inflight_loss_res_t const * lres,
                          long                                now );

/* fd_slow_conn_detect_ctrl_loss re-queues HANDSHAKE_DONE and
   RETIRE_CONNECTION_ID if lost and releases conn->ctrl_bytes from
   congestion control.  Returns lost packet count. */

ulong
fd_slow_conn_detect_ctrl_loss( fd_slow_conn_t * conn,
                               long             now );

/* fd_slow_conn_detect_loss pops newly lost 1-RTT inflight frames,
   re-queues lost control frames, and updates congestion control.
   Returns the lost frame count. */

ulong
fd_slow_conn_detect_loss( fd_slow_conn_t *              conn,
                          fd_slow_inflight_page_t *     inflight_pool,
                          long                          now,
                          fd_slow_inflight_loss_res_t * out_res );

/* fd_slow_conn_on_pto_ex runs loss detection, PTO probes, and backoff,
   returning probes triggered and optional per-level counts. */

ulong
fd_slow_conn_on_pto_ex( fd_slow_conn_t *          conn,
                        fd_slow_hs_t *            hs,
                        fd_slow_inflight_page_t * inflight_pool,
                        long                      now,
                        ulong                     opt_retx_by_lvl[ FD_SLOW_ENC_CNT ] );

/* fd_slow_conn_on_pto runs loss detection and PTO probes without
   per-level counts. */

ulong
fd_slow_conn_on_pto( fd_slow_conn_t *          conn,
                     fd_slow_hs_t *            hs,
                     fd_slow_inflight_page_t * inflight_pool,
                     long                      now );

/* fd_slow_conn_next_pto_deadline returns the earliest PTO, time-loss,
   or previous-key discard deadline, or LONG_MAX if none. */

FD_FN_PURE long
fd_slow_conn_next_pto_deadline( fd_slow_conn_t const *          conn,
                                fd_slow_hs_t const *            hs,
                                fd_slow_inflight_page_t const * inflight_pool,
                                long                            now );

/* fd_slow_conn_drain_duration returns three times PTO clamped to the
   RFC 9000 Section 10.2 closing and draining bounds. */

FD_FN_PURE long
fd_slow_conn_drain_duration( fd_slow_conn_t const * conn );

/* fd_slow_conn_enter_closing transitions conn to CLOSING and computes
   conn->drain_deadline.  Call after emitting CONNECTION_CLOSE via
   fd_slow_tx_conn_close. */

void
fd_slow_conn_enter_closing( fd_slow_conn_t * conn,
                            ulong            err_code,
                            int              is_app,
                            long             now );

/* Connection UID helpers *********************************************/

/* fd_slow_conn_uid packs (conn_gen, conn_idx) into a 64-bit connection
   identifier for app-owned tables such as fd_tpu_reasm. */

FD_FN_PURE static inline ulong
fd_slow_conn_uid( fd_slow_conn_t const * conn ) {
  return ( ((ulong)conn->conn_gen) << 32 ) | (ulong)conn->conn_idx;
}

/* fd_slow_conn_uid_idx extracts the 32-bit pool index from a connection
   UID. */

FD_FN_CONST static inline uint
fd_slow_conn_uid_idx( ulong uid ) {
  return (uint)( uid & 0xffffffffUL );
}

/* fd_slow_conn_uid_gen extracts the 32-bit generation counter from a
   connection UID. */

FD_FN_CONST static inline uint
fd_slow_conn_uid_gen( ulong uid ) {
  return (uint)( uid >> 32 );
}

/* Flow-control helpers ***********************************************/

/* fd_slow_conn_rx_stream_id_check validates the stream ID of an
   incoming STREAM or RESET_STREAM frame against stream direction and
   the stream limit advertised at handshake. */

FD_FN_PURE static inline uint
fd_slow_conn_rx_stream_id_check( fd_slow_conn_t const * conn,
                                 ulong                  stream_id ) {
  uint is_srv_init = (uint)( stream_id & 1UL );
  uint is_uni      = (uint)( (stream_id >> 1) & 1UL );

  if( FD_UNLIKELY( is_uni && (is_srv_init == conn->is_server) ) ) {
    return FD_SLOW_ERR_STREAM_STATE_ERROR;
  }

  if( FD_UNLIKELY( !is_uni ) ) {
    return FD_SLOW_ERR_STREAM_LIMIT_ERROR;
  }

  if( FD_UNLIKELY( (stream_id >> 2) >= conn->rx_max_streams_uni ) ) {
    return FD_SLOW_ERR_STREAM_LIMIT_ERROR;
  }

  return FD_SLOW_ERR_NO_ERROR;
}

/* fd_slow_conn_rx_stream_check validates an incoming STREAM frame
   against the stream and flow-control limits advertised at handshake. */

static inline uint
fd_slow_conn_rx_stream_check( fd_slow_conn_t const * conn,
                              ulong                  stream_id,
                              ulong                  off,
                              ulong                  sz ) {
  uint err = fd_slow_conn_rx_stream_id_check( conn, stream_id );
  if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) return err;

  if( FD_UNLIKELY( off > conn->rx_init_max_stream_data_uni ||
                   sz  > conn->rx_init_max_stream_data_uni - off ) ) {
    return FD_SLOW_ERR_FLOW_CONTROL_ERROR;
  }

  return FD_SLOW_ERR_NO_ERROR;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_conn_h */
