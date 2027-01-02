#ifndef HEADER_fd_src_waltz_slow_fd_slow_conn_h
#define HEADER_fd_src_waltz_slow_fd_slow_conn_h

/* fd_slow_conn.h -- QUIC v1 and RFC 9221 connection and handshake state

   Splits per-connection state into caller-owned 1-RTT state
   (fd_slow_conn_t) and temporary handshake state (fd_slow_hs_t), which
   is explicitly zeroized and released once the handshake is confirmed.
   Local CIDs are indexed by a direct-mapped table, and in-progress
   server handshakes by a hash map from peer address and Initial DCID. */

#include "fd_slow_base.h"
#include "fd_slow_key.h"
#include "fd_slow_pkt.h"
#include "fd_slow_frame.h"
#include "fd_slow_ack.h"
#include "fd_slow_inflight.h"
#include "fd_slow_loss.h"
#include "fd_slow_tls.h"
#include "../../ballet/siphash13/fd_siphash13.h"

#define FD_SLOW_IDX_NULL             (UINT_MAX)

#define FD_SLOW_CONN_STATE_INVALID     (0U)
#define FD_SLOW_CONN_STATE_HANDSHAKING (1U)
#define FD_SLOW_CONN_STATE_ACTIVE      (2U)
#define FD_SLOW_CONN_STATE_CLOSING     (3U)
#define FD_SLOW_CONN_STATE_DRAINING    (4U)

/* Timer slot kinds per connection (for callers using fd_wheel) */
#define FD_SLOW_TIMER_PTO_LOSS (0U)
#define FD_SLOW_TIMER_ACK      (1U)
#define FD_SLOW_TIMER_EXPIRE   (2U)
#define FD_SLOW_TIMER_PER_CONN (3U)
#define FD_SLOW_TIMER_MASK     ((1U<<FD_SLOW_TIMER_PER_CONN)-1U)

#define FD_SLOW_RETRY_TOKEN_CAP    (256UL)
#define FD_SLOW_HS_AMP_MIN_PKT_SZ  ( 80UL) /* minimum server pre-validation HS/Initial TX budget */

#define FD_SLOW_KEYLOG_FMT_MAX     (632UL) /* 4 TLS 1.3 NSS SSLKEYLOGFILE lines */

#define FD_SLOW_MIN_DRAIN_NS           (  10000000L) /* 10 ms */
#define FD_SLOW_MAX_DRAIN_NS           (3000000000L) /* 3 s */
#define FD_SLOW_DRAIN_MAX_ACK_DELAY_NS ( 250000000L) /* 250 ms peer max_ack_delay cap for drain */
#define FD_SLOW_MIN_KEEPALIVE_NS       (  50000000L) /* 50 ms floor */

/* Return codes for connection and handshake packet RX */
#define FD_SLOW_RX_OK             ( 0) /* packet authenticated (and frames processed for HS) */
#define FD_SLOW_RX_OK_KEY_UPDATE  ( 1) /* 1-RTT authenticated and peer Key Update committed */
#define FD_SLOW_RX_CLOSED         ( 2) /* peer sent CONNECTION_CLOSE; entered draining */
#define FD_SLOW_RX_DROP_STATE     (-1) /* closing, draining, or missing keys */
#define FD_SLOW_RX_DROP_HDR       (-2) /* invalid header, size, or changed Initial SCID */
#define FD_SLOW_RX_DROP_DUP       (-3) /* anti-replay duplicate packet number */
#define FD_SLOW_RX_DROP_DECRYPT   (-4) /* header protection, PN, or AEAD auth failure */
#define FD_SLOW_RX_ERR_PROTOCOL   (-5) /* fatal protocol, frame, or TLS error */
#define FD_SLOW_RX_ERR_KEY_UPDATE (-6) /* RFC 9001 Section 6.2 consecutive peer key update */
#define FD_SLOW_RX_ERR_AEAD_LIMIT (-7) /* RFC 9001 Section 6.6 AEAD integrity failure limit */

/* fd_slow_rx_err_t is the transport error to close a connection with
   after a fatal FD_SLOW_RX_ERR code. */

struct fd_slow_rx_err {
  ulong code;       /* FD_SLOW_ERR_* */
  ulong frame_type; /* frame that caused the error, or 0 */
};

typedef struct fd_slow_rx_err fd_slow_rx_err_t;

/* fd_slow_rx_pkt_t is a decrypted packet. */

struct fd_slow_rx_pkt {
  ulong         pn;
  uchar const * payload;
  ulong         payload_sz;
};

typedef struct fd_slow_rx_pkt fd_slow_rx_pkt_t;

/* fd_slow_odcid_key_t identifies a server handshake by peer address and
   Initial DCID.  cid is zero-padded.  Matches Initial packets that the
   client sent before it adopted our local CID. */

struct fd_slow_odcid_key {
  uint   peer_ip4;
  ushort peer_port;
  uchar  cid[ FD_SLOW_CID_SZ_MAX ];
};

typedef struct fd_slow_odcid_key fd_slow_odcid_key_t;

#define FD_SLOW_ODCID_KEY_SZ (6UL + FD_SLOW_CID_SZ_MAX)

FD_STATIC_ASSERT( offsetof(fd_slow_odcid_key_t, cid) == 6UL, layout );
FD_STATIC_ASSERT( FD_SLOW_ODCID_KEY_SZ <= sizeof(fd_slow_odcid_key_t), layout );

/* Temporary handshake state, zeroized and released once confirmed.
   Arrays of 2 are indexed by FD_SLOW_ENC_{INITIAL,HANDSHAKE}.  In bit
   sets, bit i stands for encryption level i. */

struct __attribute__((aligned(64))) fd_slow_hs {
  fd_slow_tls_hs_t        tls;

  uint                    conn_idx;

  uint                    has_keys;               /* bit set: rx_key and tx_key are installed */
  uint                    send_ping;              /* bit set: PTO probe needs a PING */
  uint                    keylog_ready;           /* bit set: tls secrets await fd_slow_hs_keylog_drain */
  fd_slow_key_t           rx_key[ 2 ];
  fd_slow_key_t           tx_key[ 2 ];

  ulong                   tx_pn[ 2 ];
  ulong                   largest_acked_pn[ 2 ];
  long                    last_ae_tx_ts[ 2 ];     /* negative if none */
  fd_slow_ack_t           ack_rx[ 2 ];
  fd_slow_inflight_list_t inflight[ 2 ];
  uint                    inflight_page_cnt[ 2 ];

  /* RFC 9000 Section 8.1 pre-validation amplification accounting */
  ulong                   rx_bytes_unval;
  ulong                   tx_bytes_unval;

  fd_slow_cid_t           odcid;                  /* Original DCID */
  fd_slow_cid_t           rscid;                  /* Retry SCID (if retried) */
  uchar                   retry_token[ FD_SLOW_RETRY_TOKEN_CAP ];

  /* Server only, managed by fd_slow_odcid_map */
  fd_slow_odcid_key_t     odcid_key;
  uint                    map_next;

  uint                    retry_token_len  : 10;
  uint                    has_rscid        :  1;
  uint                    addr_validated   :  1;
  uint                    has_peer_scid    :  1;

  long                    birthtime;
};

typedef struct fd_slow_hs fd_slow_hs_t;

/* 1-RTT connection state (hot/cold cache-line partitioned) */

struct __attribute__((aligned(64))) fd_slow_conn {
  /* Cache line 0: 1-RTT RX key and local CID */
  fd_slow_key_t           rx_key;
  ulong                   our_cid;      /* 8-byte CSPRNG local CID */

  /* Cache line 1: 1-RTT RX ACK and anti-replay state */
  fd_slow_ack_t           ack_rx;

  /* Cache line 2: network tuple, IDs, flags, and hot deadlines */
  uint                    peer_ip4;     /* network byte order */
  uint                    self_ip4;     /* network byte order */
  ushort                  peer_port;    /* host byte order */
  ushort                  self_port;    /* host byte order */

  uint                    conn_idx;
  uint                    conn_gen;     /* incremented on every teardown */
  uint                    hs_idx;       /* FD_SLOW_IDX_NULL once HS freed */

  uint state                         : 3; /* FD_SLOW_CONN_STATE_* */
  uint is_server                     : 1;

  uint hs_confirmed                  : 1;
  uint hs_done_queued                : 1;
  uint hs_done_acked                 : 1;
  uint has_peer_pubkey               : 1;

  uint has_app_keys                  : 1;
  uint has_rx_prev                   : 1;
  uint key_phase                     : 1;
  uint key_update_in_flight          : 1;
  uint key_phase_ack_sent            : 1; /* sent an ACK in the current key phase */

  uint send_retire_cid               : 1;
  uint send_path_response            : 1;
  uint send_ping                     : 1;
  uint ctrl_has_hs_done              : 1;
  uint ctrl_retx_pending             : 1; /* queued control frame is a retransmission */

  uint timer_armed                   : FD_SLOW_TIMER_PER_CONN;
       /* bit i set if timer kind i is in the wheel */

  uint peer_cid_cur_off              : 3; /* installed peer CID offset from peer_cid_base */
  uint peer_cid_rpt_off              : 3; /* highest retire_prior_to offset from peer_cid_base */
  uint pto_probe_budget              : 2; /* remaining cwnd-exempt PTO probes */

  uint                    inflight_page_cnt;
  long                    last_rx_ts;
  ulong                   ctrl_pn;            /* last control packet number, or FD_SLOW_PN_NONE */
  long                    expire_deadline;    /* handshake TTL, idle timeout, or end of closing */
  long                    keepalive_deadline;

  /* Cache line 3: 1-RTT RX flow control, idle timeout, and largest ACKed */
  ulong                   rx_max_data;
  ulong                   ctrl_bytes;         /* congestion control bytes held by ctrl_pn */
  ulong                   rx_init_max_stream_data_uni;
  ulong                   rx_max_streams_uni;
  ulong                   rx_max_dgram_sz;
  long                    idle_timeout_ns;    /* local idle timeout; 0 disables */
  long                    keepalive_interval_ns; /* effective client keepalive interval; LONG_MAX disables */
  ulong                   largest_acked_pn;

  /* Cache line 4: 1-RTT TX key and packet number */
  fd_slow_key_t           tx_key;
  ulong                   tx_pktnum;

  /* Cache line 5: 1-RTT TX metadata, CID masks, and inflight list */
  fd_slow_cid_t           peer_cid;           /* variable-length remote CID */
  uchar                   cid_active_mask;    /* active unretired peer CIDs from peer_cid_base */
  uchar                   cid_retire_mask;    /* peer CIDs pending RETIRE_CONNECTION_ID */
  uchar                   cid_ctrl_mask;      /* subset of cid_retire_mask carried in ctrl_pn */
  ulong                   peer_max_udp_payload;
  long                    last_ae_tx_ts;      /* last 1-RTT ack-eliciting TX time; negative if none */
  fd_slow_inflight_list_t inflight;
  ulong                   tx_max_dgram_sz;

  /* Cache lines 6-7: RFC 9002 RTT and congestion control */
  fd_slow_rtt_t           rtt;
  fd_slow_cc_t            cc;
  long                    peer_max_ack_delay_ns;
  uint                    peer_ack_delay_exp;

  /* Cache lines 7-12: key rotation, control, TX flow control, and close state */
  long                    ctrl_sent_ts;       /* TX timestamp of ctrl_pn; negative if none */
  ulong                   peer_cid_base;      /* lowest tracked 62-bit peer CID sequence number */
  uchar                   path_response_data[ 8 ];
  ulong                   close_err_code;

  /* RFC 9001 Section 6 1-RTT key rotation */
  uchar tx_secret     [ FD_SLOW_SECRET_SZ ];
  uchar rx_secret_next[ FD_SLOW_SECRET_SZ ];
  uchar rx_prev_pkt   [ FD_SLOW_KEY_SZ    ];
  uchar rx_prev_iv    [ FD_SLOW_IV_SZ     ];
  uchar rx_next_pkt   [ FD_SLOW_KEY_SZ    ];
  uchar rx_next_iv    [ FD_SLOW_IV_SZ     ];

  ulong                   key_phase_first_tx_pn;
  ulong                   key_phase_first_rx_pn;
  long                    rx_prev_discard_ts;
  ulong                   rx_aead_fail_cnt;   /* connection-wide RFC 9001 Section 6.6 counter */

  /* TX stream flow control */
  ulong                   tx_max_data;
  ulong                   tx_data_sent;
  ulong                   tx_max_streams_uni;
  ulong                   tx_next_uni_stream_id;
  ulong                   tx_init_max_stream_data_uni;

  /* Cold timers */
  long                    peer_idle_timeout_ns; /* peer max_idle_timeout, or 0 if disabled */
  long                    keepalive_ns;         /* configured client keepalive interval, or 0 for auto */

  /* Post-handshake 1-RTT CRYPTO validator state */
  fd_slow_post_hs_t       post_hs;

  /* Peer Ed25519 identity */
  uchar                   peer_pubkey[ 32 ];
};

typedef struct fd_slow_conn fd_slow_conn_t;

FD_STATIC_ASSERT( sizeof  (fd_slow_conn_t        ) == 832UL, layout );
FD_STATIC_ASSERT( offsetof(fd_slow_conn_t, ack_rx) ==  64UL, layout );
FD_STATIC_ASSERT( offsetof(fd_slow_conn_t, tx_key) == 256UL, layout );

/* fd_slow_conn_cfg_t holds connection settings common to an endpoint. */

struct fd_slow_conn_cfg {
  int   is_server;
  ulong rx_max_data;            /* flow control limits to advertise */
  ulong rx_max_stream_data_uni;
  ulong rx_max_streams_uni;
  ulong rx_max_dgram_sz;        /* 0 disables DATAGRAM */
  long  idle_timeout_ns;        /* 0 disables */
  long  hs_ttl_ns;              /* max handshake duration */
};

typedef struct fd_slow_conn_cfg fd_slow_conn_cfg_t;

/* Direct-mapped local CID table **************************************/

/* The slot of a CID is given by its low bits.  Every CID in the table
   was drawn from a CSPRNG by fd_slow_cid_map_alloc, so slots are uniform
   without hashing, and peers can only cause lookups.  Size the table to
   a power of two at least twice the connection capacity so rejection
   sampling finds an empty slot quickly. */

struct fd_slow_cid_entry {
  uint idx; /* connection pool index, or FD_SLOW_IDX_NULL if empty */
  uint tag; /* upper 32 bits of the CID */
};

typedef struct fd_slow_cid_entry fd_slow_cid_entry_t;

FD_STATIC_ASSERT( sizeof(fd_slow_cid_entry_t) == 8UL, layout );

#define FD_SLOW_CID_ALLOC_MAX_TRIES (1024U)

struct fd_slow_cid_map {
  fd_slow_cid_entry_t * tbl;
  uint                  tbl_mask; /* slot count (a power of 2) minus 1 */
};

typedef struct fd_slow_cid_map fd_slow_cid_map_t;

/* fd_slow_odcid_map_t indexes the server handshakes in an hs pool by
   odcid_key.  The key is chosen by the client, so the hash is keyed. */

#define MAP_NAME          fd_slow_odcid_map
#define MAP_ELE_T         fd_slow_hs_t
#define MAP_KEY_T         fd_slow_odcid_key_t
#define MAP_KEY           odcid_key
#define MAP_IDX_T         uint
#define MAP_NEXT          map_next
#define MAP_KEY_EQ(k0,k1) (memcmp( (k0), (k1), FD_SLOW_ODCID_KEY_SZ ) == 0)
#define MAP_KEY_HASH(k,s) fd_siphash13_hash( (k), FD_SLOW_ODCID_KEY_SZ, (s), (s) ^ 0x9e3779b97f4a7c15UL )
#include "../../util/tmpl/fd_map_chain.c"

FD_PROTOTYPES_BEGIN

/* fd_slow_cid_map_query_idx returns the pool index for dcid, or
   FD_SLOW_IDX_NULL if absent.  Not all bits of dcid are compared, so
   callers must confirm that the connection's our_cid equals dcid. */

FD_FN_PURE static inline uint
fd_slow_cid_map_query_idx( fd_slow_cid_map_t const * map,
                           ulong                     dcid ) {
  fd_slow_cid_entry_t e = map->tbl[ dcid & (ulong)map->tbl_mask ];
  return FD_LIKELY( e.tag == (uint)( dcid >> 32 ) ) ? e.idx : FD_SLOW_IDX_NULL;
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

/* fd_slow_cid_map_init initializes map over an empty power-of-two
   table. */

void
fd_slow_cid_map_init( fd_slow_cid_map_t *   map,
                      fd_slow_cid_entry_t * tbl,
                      uint                  tbl_cnt );

/* fd_slow_cid_map_alloc rejection-samples a nonzero local CID into an
   empty map slot and writes it to out_cid.  Returns 0 or -1 on error. */

int
fd_slow_cid_map_alloc( fd_slow_cid_map_t * map,
                       fd_chacha_rng_t *   rng,
                       uint                conn_idx,
                       ulong *             out_cid );

/* fd_slow_cid_map_remove clears the direct-mapped slot for cid if and
   only if it is currently owned by conn_idx with matching tag. */

void
fd_slow_cid_map_remove( fd_slow_cid_map_t * map,
                        uint                conn_idx,
                        ulong               cid );

/* fd_slow_odcid_key builds an fd_slow_odcid_map key from the peer address
   and an Initial DCID of up to FD_SLOW_CID_SZ_MAX bytes. */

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

/* Handshake lifecycle, key management, and caller-driven RX **********/

/* fd_slow_hs_init initializes hs with the original DCID, address
   validation state, and birth timestamp.  The caller links hs to its
   connection by setting conn->hs_idx. */

void
fd_slow_hs_init( fd_slow_hs_t * hs,
                 uint           conn_idx,
                 uchar const *  odcid,
                 ulong          odcid_len,
                 int            addr_validated,
                 long           now );

/* fd_slow_hs_derive_init_keys derives Initial RX and TX keys on hs from
   the given destination CID for client or server role. */

void
fd_slow_hs_derive_init_keys( fd_slow_hs_t * hs,
                             uchar const *  dcid,
                             ulong          dcid_len,
                             int            is_server );

/* fd_slow_hs_set_keys installs the Initial or Handshake RX and TX keys
   derived from 32-byte traffic secrets. */

void
fd_slow_hs_set_keys( fd_slow_hs_t * hs,
                     uint           enc_level,
                     uchar const    rx_secret[ FD_SLOW_SECRET_SZ ],
                     uchar const    tx_secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_hs_discard_keys zeroizes the keys of enc_level and drops its
   in-flight frames, crediting congestion control.  No-op if the level
   has no keys, as nothing is in flight without them. */

void
fd_slow_hs_discard_keys( fd_slow_hs_t *            hs,
                         uint                      enc_level,
                         fd_slow_inflight_page_t * inflight_pool,
                         fd_slow_cc_t *            cc );

/* fd_slow_hs_fini releases all handshake in-flight pages and explicitly
   zeroizes all keys, TLS state, and secrets in hs.  Safe to call on a
   zeroed hs.  Server handshakes must have left the ODCID map.  The
   caller then sets conn->hs_idx to FD_SLOW_IDX_NULL, and passes NULL for
   hs from there on, as the inflight lists in hs are no longer valid. */

void
fd_slow_hs_fini( fd_slow_hs_t *            hs,
                 fd_slow_inflight_page_t * inflight_pool,
                 fd_slow_cc_t *            cc );

/* fd_slow_tp_build populates local QUIC transport parameters from conn,
   and the original DCID and Retry SCID of a server from hs.
   ack_delay_ns is the max ACK delay to advertise, up to 16383 ms.
   Values <=0 select 25 ms. */

void
fd_slow_tp_build( fd_slow_tp_t *         tp,
                  fd_slow_conn_t const * conn,
                  fd_slow_hs_t const *   hs,
                  long                   ack_delay_ns );

/* fd_slow_hs_client_init initializes a client handshake and queues the
   initial ClientHello.  Returns 0 on success, or -1 on failure.  In both
   cases, the caller releases hs with fd_slow_hs_fini. */

int
fd_slow_hs_client_init( fd_slow_conn_t *      conn,
                        fd_slow_hs_t *        hs,
                        fd_slow_tls_t const * tls,
                        uchar const           odcid[ FD_SLOW_CID_SZ ],
                        uchar const *         opt_pin_pubkey,
                        long                  ack_delay_ns,
                        long                  now );

/* fd_slow_hs_server_trial_initial trial-decrypts the first Initial of a
   client in place before allocating state.  work holds the packet that
   ipkt was parsed from.  Returns 1 on success, or 0. */

int
fd_slow_hs_server_trial_initial( fd_slow_long_pkt_t const * ipkt,
                                 uchar *                    work,
                                 fd_slow_rx_pkt_t *         out );

/* fd_slow_hs_server_init initializes an admitted server handshake after
   trial decryption succeeds.  opt_retry_odcid is the original DCID from
   a verified Retry token, or NULL if the client did not follow a Retry.
   Sets hs->odcid_key, but leaves insertion into the ODCID map to the
   caller.  Returns 0 on success, or -1 on error.  In both cases, the
   caller releases hs with fd_slow_hs_fini. */

int
fd_slow_hs_server_init( fd_slow_conn_t *           conn,
                        fd_slow_hs_t *             hs,
                        fd_slow_tls_t const *      tls,
                        fd_slow_long_pkt_t const * ipkt,
                        fd_slow_cid_t const *      opt_retry_odcid,
                        ulong                      dgram_sz,
                        long                       ack_delay_ns,
                        long                       now );

/* fd_slow_hs_keylog_drain formats ready TLS secrets in SSLKEYLOGFILE
   format into dst and clears them.  Returns bytes written, or 0 if none
   are ready or dst_max is below FD_SLOW_KEYLOG_FMT_MAX. */

ulong
fd_slow_hs_keylog_drain( fd_slow_hs_t * hs,
                         char *         dst,
                         ulong          dst_max );

/* fd_slow_hs_rx_frames processes decrypted Initial or Handshake frames,
   syncs TLS state, and records the ACK.  Returns an FD_SLOW_RX code.
   This, fd_slow_hs_rx_initial, fd_slow_hs_rx_handshake, and
   fd_slow_conn_rx_1rtt set err to a nonzero error code if they return a
   fatal FD_SLOW_RX_ERR code, and leave it unchanged otherwise. */

int
fd_slow_hs_rx_frames( fd_slow_conn_t *          conn,
                      fd_slow_hs_t *            hs,
                      uint                      enc_level,
                      fd_slow_rx_pkt_t const *  pkt,
                      fd_slow_inflight_page_t * inflight_pool,
                      long                      now,
                      fd_slow_rx_err_t *        err );

/* fd_slow_hs_rx_initial decrypts and processes an Initial packet for an
   existing connection.  work holds the packet that ipkt was parsed from
   and is decrypted in place.  *dgram_credit is the size of the enclosing
   datagram, or 0 once a packet in it raised the anti-amplification limit.
   Returns an FD_SLOW_RX code. */

int
fd_slow_hs_rx_initial( fd_slow_conn_t *           conn,
                       fd_slow_hs_t *             hs,
                       fd_slow_long_pkt_t const * ipkt,
                       uchar *                    work,
                       ulong *                    dgram_credit,
                       fd_slow_inflight_page_t *  inflight_pool,
                       long                       now,
                       fd_slow_rx_err_t *         err );

/* fd_slow_hs_rx_handshake decrypts and processes a Handshake packet in
   place, validating peer address and discarding server Initial keys. */

int
fd_slow_hs_rx_handshake( fd_slow_conn_t *           conn,
                         fd_slow_hs_t *             hs,
                         fd_slow_long_pkt_t const * hpkt,
                         uchar *                    work,
                         fd_slow_inflight_page_t *  inflight_pool,
                         long                       now,
                         fd_slow_rx_err_t *         err );

/* fd_slow_hs_rx_client_retry verifies a Retry packet and resets client
   Initial state.  Returns 0 if applied, 1 if ignored, or -1 on error. */

int
fd_slow_hs_rx_client_retry( fd_slow_conn_t *          conn,
                            fd_slow_hs_t *            hs,
                            uchar const *             pkt_buf,
                            ulong                     pkt_sz,
                            fd_slow_inflight_page_t * inflight_pool );

/* fd_slow_hs_is_done returns 1 once the handshake is confirmed and all
   handshake data was sent, so that hs can be released. */

FD_FN_PURE static inline int
fd_slow_hs_is_done( fd_slow_conn_t const * conn,
                    fd_slow_hs_t const *   hs ) {
  return conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed &&
         !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL   ) &&
         !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE );
}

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

/* fd_slow_conn_init initializes conn in handshaking state with the
   given network tuple, local CID, and settings.  conn_idx and conn_gen
   identify the pool slot of conn and are kept.  The owner of the pool
   sets conn_idx once when it creates the pool. */

void
fd_slow_conn_init( fd_slow_conn_t *           conn,
                   ulong                      our_cid,
                   uint                       peer_ip4,
                   ushort                     peer_port,
                   uint                       self_ip4,
                   ushort                     self_port,
                   fd_slow_conn_cfg_t const * cfg,
                   long                       now );

/* fd_slow_conn_fini releases 1-RTT in-flight pages, increments the
   connection generation, and explicitly zeroizes all 1-RTT secrets. */

void
fd_slow_conn_fini( fd_slow_conn_t *          conn,
                   fd_slow_inflight_page_t * inflight_pool );

/* fd_slow_conn_set_app_keys installs initial 1-RTT RX/TX keys and
   pre-derives the RX key of the next key phase. */

void
fd_slow_conn_set_app_keys( fd_slow_conn_t * conn,
                           uchar const      rx_secret[ FD_SLOW_SECRET_SZ ],
                           uchar const      tx_secret[ FD_SLOW_SECRET_SZ ] );

/* fd_slow_conn_initiate_key_update starts a local 1-RTT Key Update
   once confirmed.  Returns 0 on success, or -1 if unavailable or busy. */

int
fd_slow_conn_initiate_key_update( fd_slow_conn_t * conn );

/* fd_slow_conn_tx_exhausted returns 1 if the 1-RTT TX key is used up and
   can't be updated.  The caller must then close conn. */

FD_FN_PURE static inline int
fd_slow_conn_tx_exhausted( fd_slow_conn_t const * conn ) {
  if( FD_LIKELY( conn->tx_key.aead_cnt < FD_SLOW_AEAD_CONF_LIMIT - 1UL ) ) return 0;
  return conn->state == FD_SLOW_CONN_STATE_ACTIVE && ( conn->key_update_in_flight || !conn->hs_confirmed );
}

/* fd_slow_conn_discard_prev_rx_key zeroizes and clears the retained
   previous 1-RTT RX key after the key-update grace period expires. */

void
fd_slow_conn_discard_prev_rx_key( fd_slow_conn_t * conn );

/* fd_slow_conn_rx_1rtt authenticates and decrypts a 1-RTT packet in
   place with key-phase trial decryption and replay checks.  Returns an
   FD_SLOW_RX code, and sets out unless it is negative. */

int
fd_slow_conn_rx_1rtt( fd_slow_conn_t *   conn,
                      uchar *            buf,
                      ulong              sz,
                      long               now,
                      fd_slow_rx_pkt_t * out,
                      fd_slow_rx_err_t * err );

/* fd_slow_conn_rx_ctrl_frame handles a 1-RTT control frame other than
   STREAM, DATAGRAM, or ACK.  Sets out_skip_ack to 1 if the packet must
   not be acknowledged.  Returns 0 or a QUIC error code. */

uint
fd_slow_conn_rx_ctrl_frame( fd_slow_conn_t *        conn,
                            fd_slow_frame_t const * f,
                            long                    now,
                            int *                   out_skip_ack );

/* Client keepalive helpers (RFC 9000 Section 10.1) *******************/

/* fd_slow_conn_update_keepalive_interval recomputes the effective client
   keepalive interval.  It is the configured interval, bounded by half
   the peer idle timeout, but at least FD_SLOW_MIN_KEEPALIVE_NS.  It is
   LONG_MAX (disabled) for servers, or if neither is set. */

static inline void
fd_slow_conn_update_keepalive_interval( fd_slow_conn_t * conn ) {
  long peer_half = conn->peer_idle_timeout_ns >> 1;
  long ka        = conn->keepalive_ns;
  if( !ka || (peer_half && peer_half < ka) ) ka = peer_half;
  conn->keepalive_interval_ns = ( ka && !conn->is_server ) ? fd_long_max( ka, FD_SLOW_MIN_KEEPALIVE_NS ) : LONG_MAX;
}

/* fd_slow_conn_refresh_keepalive restarts the client keepalive timeout
   of an active conn from now. */

static inline void
fd_slow_conn_refresh_keepalive( fd_slow_conn_t * conn,
                                long             now ) {
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) return;
  conn->keepalive_deadline = fd_long_sat_add( now, conn->keepalive_interval_ns );
}

/* fd_slow_conn_set_keepalive configures the client keepalive interval
   in nanoseconds (0 for auto) and refreshes the deadline from now. */

static inline void
fd_slow_conn_set_keepalive( fd_slow_conn_t * conn,
                            long             keepalive_ns,
                            long             now ) {
  conn->keepalive_ns = fd_long_max( keepalive_ns, 0L );
  fd_slow_conn_update_keepalive_interval( conn );
  fd_slow_conn_refresh_keepalive( conn, now );
}

/* fd_slow_conn_on_keepalive queues a client keepalive PING and advances
   the deadline if due at now.  Returns 1 if queued, 0 otherwise. */

static inline int
fd_slow_conn_on_keepalive( fd_slow_conn_t * conn,
                           long             now ) {
  if( FD_LIKELY( now < conn->keepalive_deadline ) ) return 0;
  conn->send_ping = 1U;
  fd_slow_conn_refresh_keepalive( conn, now );
  return 1;
}

/* fd_slow_conn_refresh_idle restarts the idle timeout of an active conn
   from now.  An idle timeout of 0 never expires. */

static inline void
fd_slow_conn_refresh_idle( fd_slow_conn_t * conn,
                           long             now ) {
  if( FD_UNLIKELY( conn->state!=FD_SLOW_CONN_STATE_ACTIVE ) ) return;
  conn->expire_deadline = conn->idle_timeout_ns ? fd_long_sat_add( now, conn->idle_timeout_ns ) : LONG_MAX;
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
   number and refreshes timers; call after frame decoding succeeds. */

static inline void
fd_slow_conn_rx_ack_record( fd_slow_conn_t * conn,
                            ulong            pn,
                            long             now,
                            int              ack_eliciting,
                            long             ack_delay_ns ) {
  fd_slow_ack_recv( &conn->ack_rx, pn, now, ack_eliciting, ack_delay_ns );
  conn->last_rx_ts = now;
  fd_slow_conn_refresh_idle( conn, now );
  fd_slow_conn_refresh_keepalive( conn, now );
}

/* 1-RTT ACK, Loss, and PTO helpers */

/* fd_slow_conn_ack_finish updates RTT, congestion control, key update,
   and confirmation state after popping newly ACKed inflight frames. */

void
fd_slow_conn_ack_finish( fd_slow_conn_t *             conn,
                         fd_slow_frame_ack_t const *  ack,
                         fd_slow_inflight_ack_res_t * res,
                         long                         now );

/* fd_slow_conn_on_ack validates an ACK, pops acknowledged 1-RTT frames,
   and updates recovery state.  Returns 0 on success, or -1 on error. */

int
fd_slow_conn_on_ack( fd_slow_conn_t *            conn,
                     fd_slow_frame_ack_t const * ack,
                     fd_slow_inflight_page_t *   inflight_pool,
                     long                        now );

/* fd_slow_conn_loss_finish applies congestion recovery and persistent
   congestion checks after popping lost 1-RTT frames. */

void
fd_slow_conn_loss_finish( fd_slow_conn_t *                    conn,
                          fd_slow_inflight_loss_res_t const * lres,
                          long                                now );

/* fd_slow_conn_detect_ctrl_loss re-queues lost HANDSHAKE_DONE and
   RETIRE_CONNECTION_ID frames and updates CC.  Returns lost count. */

ulong
fd_slow_conn_detect_ctrl_loss( fd_slow_conn_t * conn,
                               long             now );

/* fd_slow_conn_detect_loss pops lost 1-RTT inflight and control frames
   and updates congestion control.  Returns the lost frame count. */

ulong
fd_slow_conn_detect_loss( fd_slow_conn_t *          conn,
                          fd_slow_inflight_page_t * inflight_pool,
                          long                      now );

/* fd_slow_conn_on_pto runs loss detection, PTO probes, and backoff,
   returning the number of loss detections or probes triggered. */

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
                                fd_slow_inflight_page_t const * inflight_pool );

/* fd_slow_conn_drain_duration returns three times PTO clamped to the
   RFC 9000 Section 10.2 closing and draining bounds. */

FD_FN_PURE long
fd_slow_conn_drain_duration( fd_slow_conn_t const * conn );

/* fd_slow_conn_enter_closing moves conn to closing state and arms the
   drain deadline; call after emitting CONNECTION_CLOSE. */

void
fd_slow_conn_enter_closing( fd_slow_conn_t * conn,
                            ulong            err_code,
                            long             now );

/* Connection UID helpers *********************************************/

/* fd_slow_conn_uid packs connection generation and pool index into a
   64-bit identifier for application-owned tables. */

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

/* Flow-control helpers ***********************************************/

/* fd_slow_conn_rx_stream_check validates an incoming STREAM or
   RESET_STREAM frame against the peer's direction and the stream and
   flow-control limits advertised at handshake.  Returns
   FD_SLOW_ERR_NO_ERROR or the error to close the connection with. */

FD_FN_PURE static inline uint
fd_slow_conn_rx_stream_check( fd_slow_conn_t const * conn,
                              ulong                  stream_id,
                              ulong                  off,
                              ulong                  sz ) {
  uint is_srv_init = (uint)( stream_id & 1UL );
  int  is_uni      = !!( stream_id & 2UL );
  if( FD_UNLIKELY( is_uni && is_srv_init == conn->is_server ) ) return FD_SLOW_ERR_STREAM_STATE_ERROR;
  if( FD_UNLIKELY( !is_uni || (stream_id >> 2) >= conn->rx_max_streams_uni ) ) return FD_SLOW_ERR_STREAM_LIMIT_ERROR;

  if( FD_UNLIKELY( off > conn->rx_init_max_stream_data_uni ||
                   sz  > conn->rx_init_max_stream_data_uni - off ) ) {
    return FD_SLOW_ERR_FLOW_CONTROL_ERROR;
  }

  return FD_SLOW_ERR_NO_ERROR;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_fd_slow_conn_h */
