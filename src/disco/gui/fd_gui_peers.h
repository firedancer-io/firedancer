#ifndef HEADER_fd_src_disco_gui_fd_gui_peers_h
#define HEADER_fd_src_disco_gui_fd_gui_peers_h

/* fd_gui_peers defines methods that maintain metrics and metadata about
   Solana cluster peers that are active on the Gossip network.

   Peer identifiers are added and removed by incoming update messages
   from the gossip tile. Additional information about the peer is
   obtained from other places and merged into the a large peers table
   with live updates.

   fd_gui_peers also defines methods for handling messages from a
   WebSocket client. These messages contain peer related information,
   including a live view of the peer table with the option to order the
   table a custom sort key. */

#include "fd_gui_config_parse.h"
#include "fd_gui_ema.h"
#include "fd_gui_gossip_bw.h"

#include "../../disco/metrics/generated/fd_metrics_enums.h"
#include "../../flamenco/gossip/fd_gossip_message.h"
#include "../../flamenco/leaders/fd_leaders_base.h"
#include "../../flamenco/alpenglow/fd_block_marker.h"

#include "../../waltz/http/fd_http_server.h"
#include "../topo/fd_topo.h"
#include "../../util/fd_hash32.h"

#define FD_GUI_GEOIP_ZSTD_COMPRESSION_LEVEL 19
#define FD_GUI_GEOIP_ZSTD_WINDOW_LOG 23
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>

#include <math.h>

/* Node in an IP geolocation binary trie.  The trie is built from a
   compressed binary file with the following format:

   GeoIp Binary layout
  | country_code_cnt (8 bytes) |
  | country_codes (2*country_code_cnt bytes) |
  | city_names_cnt (8 bytes) |
  | city_names (see below) |
  | zero pad to 4-byte alignment |
  | seg_cnt (8 bytes) |
  | seg_start (4*seg_cnt bytes) |
  | seg_country (1*seg_cnt bytes) |
  | zero pad to 4-byte alignment |
  | seg_city (4*seg_cnt bytes) |

  country_code_cnt: ulong count of country codes (little-endian)
  country_codes: Array of 2-byte ASCII country codes, not null-terminated.
  city_names_cnt: ulong count of city names (little-endian).
  city_names: Concatenation of variable-length, null-terminated city names
  seg_cnt: ulong count of segments

  The segments partition the entire IPv4 space into disjoint,
  contiguous ranges: segment i covers [seg_start[i], seg_start[i+1])
  (host byte order, little-endian on disk; seg_start[0]==0 and the
  last segment extends to 2^32).  The generator flattens the source
  database's (possibly nested) CIDR records into this form with
  longest-prefix-match semantics, so lookup is a binary search over
  seg_start rather than a bit trie walk.  seg_country[i] is an index into
  country_codes, or 255 for unmapped space; seg_city[i] is an index
  into city_names, or UINT_MAX.  Adjacent segments never share both.

  The image is embedded as two zstd frames: the head (through the zero
  pad) and the segment section (from seg_cnt).  The head stays in RAM.
  The segment section is streamed at boot into the FD_GUI_GEOIP_FD file
  and read with pread; RAM keeps only every FD_GUI_GEOIP_BLK_SEGS-th
  seg_start, so a lookup reads one block of seg_start plus the
  segment's country and city. */

#define FD_GUI_GEOIP_BIN_MAX          (64UL<<20) /* decompressed frame sanity cap */
#define FD_GUI_GEOIP_BLK_SEGS         (256UL)
#define FD_GUI_GEOIP_BOUNCE_SZ        (256UL<<10) /* segment section stream buffer, follows the DCtx in dctx_scratch */
#define FD_GUI_GEOIP_FD               (123445)
#define FD_GUI_GEOIP_MAX_CITY_NAME_SZ (80UL)
#define FD_GUI_GEOIP_MAX_CITY_CNT     (160000UL)
#define FD_GUI_GEOIP_MAX_COUNTRY_CNT  (254UL)

struct fd_gui_wfs_peer {
  fd_pubkey_t identity_key;
  ulong       stake;
  int         is_online;
  long        update_time_nanos;

  ulong       fresh_prev;
  ulong       fresh_next;
};
typedef struct fd_gui_wfs_peer fd_gui_wfs_peer_t;

#define DLIST_NAME  wfs_fresh_dlist
#define DLIST_ELE_T fd_gui_wfs_peer_t
#define DLIST_PREV  fresh_prev
#define DLIST_NEXT  fresh_next
#include "../../util/tmpl/fd_dlist.c"

#define FD_GUI_PEERS_NODE_ADD    (1)
#define FD_GUI_PEERS_NODE_UPDATE (2)
#define FD_GUI_PEERS_NODE_DELETE (3)

#define FD_GUI_PEERS_CI_TABLE_SORT_KEY_CNT                 (65UL)  /* maximum number of maintained active sort keys; >= default max ws conns + default key, excess evicts round-robin and rebuilds on next viewport read */
#define FD_GUI_PEERS_WS_VIEWPORT_MAX_SZ                    (200UL) /* the maximum number of rows a client can request for a table viewport */
#define FD_GUI_PEERS_WS_VIEWPORT_UPDATE_INTERVAL_MILLIS    ( 150L)
#define FD_GUI_PEERS_WS_SEND_CHUNK_CNT                     ( 200UL) /* ~1 ms of formatting and compression */
#define FD_GUI_PEERS_METRIC_RATE_UPDATE_INTERVAL_MILLIS    ( 150L)
#define FD_GUI_PEERS_GOSSIP_STATS_UPDATE_INTERVAL_MILLIS   ( 300L)

FD_STATIC_ASSERT( FD_CONTACT_INFO_TABLE_SIZE < USHORT_MAX, gui_peer_idx_fits_ushort );

#define FD_GUI_PEERS_GOSSIP_TOP_PEERS_CNT (64UL)

static inline void
fd_gui_peers_top_insert( ulong *  top,
                         double * val,
                         ulong *  cnt,
                         ulong    max,
                         ulong    idx,
                         double   v ) {
  ulong n = *cnt;
  if( FD_LIKELY( n==max ) ) {
    if( FD_LIKELY( !max || !(v>val[ n-1UL ]) ) ) return;
    n--; /* drop the smallest */
  }
  ulong i = n;
  while( i && v>val[ i-1UL ] ) { top[ i ] = top[ i-1UL ]; val[ i ] = val[ i-1UL ]; i--; }
  top[ i ] = idx;
  val[ i ] = v;
  *cnt = n+1UL;
}

/* Some table columns are rates of change, which require keeping a
   historical value / timestamp. */
struct fd_gui_peers_metric_rate {
  ulong        cur;
  ulong        ref;
  fd_gui_ema_t rate_ema; /* units per sec. live_table treaps use this field to sort table entries */
  long         update_timestamp_ns; /* time when cur was last copied over to ref */
};
typedef struct fd_gui_peers_metric_rate fd_gui_peers_metric_rate_t;

#define FD_GUI_PEERS_EMA_HALF_LIFE_NS (3000000000L)

/* Per-type rates are kept only for the displayed message types; every
   type still counts toward the *_sum rates. */
#define FD_GUI_PEERS_RATE_PULL_RESPONSE (0UL)
#define FD_GUI_PEERS_RATE_PUSH          (1UL)
#define FD_GUI_PEERS_RATE_CNT           (2UL)
FD_STATIC_ASSERT( FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_V_PUSH_IDX==FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_V_PULL_RESPONSE_IDX+1, gui_peers_rate_idx );

struct fd_gui_peers_voter {
  fd_vote_stake_weight_t weight;
};
typedef struct fd_gui_peers_voter fd_gui_peers_voter_t;

/* fd_gui_peers_row_t holds all of the per-peer state that is read when
   formatting websocket viewport messages snapshotted into a client's
   viewport. */
struct fd_gui_peers_row {
  int valid;
  long update_time_nanos;
  fd_pubkey_t pubkey;
  long wallclock_nanos;
  fd_gossip_contact_info_t contact_info;
  char name[ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_NAME_SZ + 1UL ];

  fd_gui_peers_metric_rate_t gossvf_rx[ FD_GUI_PEERS_RATE_CNT ]; /* indexed by FD_GUI_PEERS_RATE_* */
  fd_gui_peers_metric_rate_t gossip_tx[ FD_GUI_PEERS_RATE_CNT ];
  fd_gui_peers_metric_rate_t gossvf_rx_sum; /* all message types */
  fd_gui_peers_metric_rate_t gossip_tx_sum;

  int         has_vote_info;
  fd_pubkey_t vote_account;
  ulong       stake;
  int         delinquent;

  uchar       country_code_idx;
  uint        city_name_idx;
};
typedef struct fd_gui_peers_row fd_gui_peers_row_t;

struct fd_gui_peers_node {
  fd_gui_peers_row_t row;

  struct {
    ulong next;
    ulong prev;
  } pubkey_map;

  struct {
    ulong next;
    ulong prev;
  } sock_map;

  struct {
    ushort parent;
    ushort left;
    ushort right;
  } treaps_live_table[ FD_GUI_PEERS_CI_TABLE_SORT_KEY_CNT ];
  ushort prio_live_table;
  struct {
    ulong next;
    ulong prev;
  } dlist_live_table;
  ulong sort_keys_live_table;

  /* Peers that received or sent bytes since their rates last settled
     to zero.  Only these need their rate EMAs advanced. */
  int bw_dirty;
  struct {
    ulong next;
    ulong prev;
  } bw_dirty_dlist;
};
typedef struct fd_gui_peers_node fd_gui_peers_node_t;

#define DLIST_NAME  fd_gui_peers_bw_dirty_dlist
#define DLIST_ELE_T fd_gui_peers_node_t
#define DLIST_PREV  bw_dirty_dlist.prev
#define DLIST_NEXT  bw_dirty_dlist.next
#include "../../util/tmpl/fd_dlist.c"

struct fd_gui_peers_gossip_stats {
  long  sample_time;
  ulong network_health_pull_response_msg_rx_success;
  ulong network_health_pull_response_msg_rx_failure;
  ulong network_health_push_msg_rx_success;
  ulong network_health_push_msg_rx_failure;
  ulong network_health_push_crds_rx_duplicate;
  ulong network_health_pull_response_crds_rx_duplicate;
  ulong network_health_push_crds_rx_success;
  ulong network_health_push_crds_rx_failure;
  ulong network_health_pull_response_crds_rx_success;
  ulong network_health_pull_response_crds_rx_failure;
  ulong network_health_push_msg_tx;
  ulong network_health_pull_response_msg_tx;
  ulong network_health_total_stake; /* lamports */
  ulong network_health_total_peers;
  ulong network_health_connected_stake; /* lamports */
  ulong network_health_connected_staked_peers;
  ulong network_health_connected_unstaked_peers;
  ulong network_ingress_total_bytes;
  ulong network_ingress_peer_sz;
  long  network_ingress_peer_bytes_per_sec   [ FD_GUI_PEERS_GOSSIP_TOP_PEERS_CNT ];
  char  network_ingress_peer_names           [ FD_GUI_PEERS_GOSSIP_TOP_PEERS_CNT ][ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_NAME_SZ + 1UL ];
  fd_pubkey_t network_ingress_peer_identities[ FD_GUI_PEERS_GOSSIP_TOP_PEERS_CNT ];
  long  network_ingress_total_bytes_per_sec;
  ulong network_egress_total_bytes;
  ulong network_egress_peer_sz;
  long  network_egress_peer_bytes_per_sec   [ FD_GUI_PEERS_GOSSIP_TOP_PEERS_CNT ];
  char  network_egress_peer_names           [ FD_GUI_PEERS_GOSSIP_TOP_PEERS_CNT ][ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_NAME_SZ + 1UL ];
  fd_pubkey_t network_egress_peer_identities[ FD_GUI_PEERS_GOSSIP_TOP_PEERS_CNT ];
  long  network_egress_total_bytes_per_sec;
  ulong storage_capacity;
  ulong storage_expired_cnt;
  ulong storage_evicted_cnt;
  ulong storage_active_cnt[ FD_METRICS_ENUM_CRDS_VALUE_TYPE_CNT ];
  ulong storage_cnt_tx    [ FD_METRICS_ENUM_CRDS_VALUE_TYPE_CNT ];
  ulong storage_bytes_tx  [ FD_METRICS_ENUM_CRDS_VALUE_TYPE_CNT ];
  ulong messages_push_rx_cnt;
  ulong messages_push_tx_cnt;
  ulong messages_pull_response_rx_cnt;
  ulong messages_pull_response_tx_cnt;
  ulong messages_bytes_rx[ FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT ];
  ulong messages_count_rx[ FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT ];
  ulong messages_bytes_tx[ FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT ];
  ulong messages_count_tx[ FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT ];
};
typedef struct fd_gui_peers_gossip_stats fd_gui_peers_gossip_stats_t;

/* On-chain validator info.  The free text is read only to format
   peer JSON, so it lives in the FD_GUI_PEERS_INFO_FD file at
   pool idx*sizeof(fd_gui_peers_info_text_t). */
struct fd_gui_peers_node_info {
  fd_pubkey_t pubkey;
  ulong       slot;
  int         cleared;
  char        name[ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_NAME_SZ + 1UL ];

  struct { ulong prev, next; } map;
  struct { ulong next; } pool;
};
typedef struct fd_gui_peers_node_info fd_gui_peers_node_info_t;

struct fd_gui_peers_info_text {
  char details         [ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_DETAILS_SZ          + 1UL ];
  char website         [ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_WEBSITE_SZ          + 1UL ];
  char icon_uri        [ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_ICON_URI_SZ         + 1UL ];
  char keybase_username[ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_KEYBASE_USERNAME_SZ + 1UL ];
};
typedef struct fd_gui_peers_info_text fd_gui_peers_info_text_t;

#define FD_GUI_PEERS_INFO_FD      (123443)
#define FD_GUI_PEERS_INFO_FILE_SZ (FD_CONTACT_INFO_TABLE_SIZE*sizeof(fd_gui_peers_info_text_t))

#define POOL_NAME fd_gui_peers_node_info_pool
#define POOL_T    fd_gui_peers_node_info_t
#define POOL_NEXT pool.next
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME  fd_gui_peers_node_info_map
#define MAP_ELE_T fd_gui_peers_node_info_t
#define MAP_KEY_T fd_pubkey_t
#define MAP_KEY   pubkey
#define MAP_IDX_T ulong
#define MAP_NEXT  map.next
#define MAP_PREV  map.prev
#define MAP_KEY_HASH(k,s) (fd_hash32( (k)->uc, (s) ))
#define MAP_KEY_EQ(k0,k1) (!memcmp((k0)->uc, (k1)->uc, 32UL))
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

#define MAP_NAME  fd_gui_peers_node_pubkey_map
#define MAP_ELE_T fd_gui_peers_node_t
#define MAP_KEY_T fd_pubkey_t
#define MAP_KEY   row.pubkey
#define MAP_IDX_T ulong
#define MAP_NEXT  pubkey_map.next
#define MAP_PREV  pubkey_map.prev
#define MAP_KEY_HASH(k,s) (fd_hash32( (k)->uc, (s) ))
#define MAP_KEY_EQ(k0,k1) (!memcmp((k0)->uc, (k1)->uc, 32UL))
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

static inline ulong
fd_gui_peers_sock_key_hash( fd_gossip_socket_t const * key,
                            ulong                      seed ) {
  if( FD_LIKELY( !key->is_ipv6 ) ) return fd_ulong_hash( seed ^ ((ulong)key->ip4<<16) ^ (ulong)key->port );
  else                             return fd_ulong_hash( fd_hash( seed, key->ip6, 16UL ) ^ (ulong)key->port );
}

#define MAP_NAME  fd_gui_peers_node_sock_map
#define MAP_ELE_T fd_gui_peers_node_t
#define MAP_KEY_T fd_gossip_socket_t
#define MAP_KEY   row.contact_info.sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ]
#define MAP_IDX_T ulong
#define MAP_NEXT  sock_map.next
#define MAP_PREV  sock_map.prev
#define MAP_KEY_HASH(k,s) (fd_gui_peers_sock_key_hash( (k), (s) ))
#define MAP_KEY_EQ(k0,k1) ((k0)->is_ipv6==(k1)->is_ipv6 && (k0)->port==(k1)->port && (!((k0)->is_ipv6) ? (k0)->ip4==(k1)->ip4 : !memcmp((k0)->ip6,(k1)->ip6,16UL)) )
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#define MAP_MULTI 1
#include "../../util/tmpl/fd_map_chain.c"

static int live_table_col_pubkey_lt( void const * a, void const * b ) { return memcmp( ((fd_pubkey_t *)a)->uc, ((fd_pubkey_t *)b)->uc, 32UL ) < 0;   }

static int live_table_col_double_lt( void const * a, void const * b ) { return *(double *)a < *(double *)b;                                          }
static int live_table_col_uchar_lt ( void const * a, void const * b ) { return *(uchar *)a < *(uchar *)b;                                            }
static int live_table_col_ipv4_lt  ( void const * a, void const * b ) { return fd_uint_bswap(*(uint *)a) < fd_uint_bswap(*(uint *)b);                }
static int live_table_col_name_lt  ( void const * a, void const * b ) { return memcmp( (char *)a, (char *)b, FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_NAME_SZ + 1UL ) < 0; }
static int live_table_col_stake_lt ( void const * a, void const * b ) { return fd_long_if( *(ulong *)a>LONG_MAX, -1L, (long)*(ulong *)a ) < fd_long_if( *(ulong *)b>LONG_MAX, -1L, (long)*(ulong *)b ); }

#define LIVE_TABLE_NAME fd_gui_peers_live_table
#define LIVE_TABLE_TREAP treaps_live_table
#define LIVE_TABLE_PRIO prio_live_table
#define LIVE_TABLE_SORT_KEYS sort_keys_live_table
#define LIVE_TABLE_DLIST dlist_live_table
#define LIVE_TABLE_COLUMN_CNT (9UL)
#define LIVE_TABLE_IDX_T ushort
#define LIVE_TABLE_MAX_SORT_KEY_CNT FD_GUI_PEERS_CI_TABLE_SORT_KEY_CNT
#define LIVE_TABLE_ROW_T fd_gui_peers_node_t
#define LIVE_TABLE_COLUMNS LIVE_TABLE_COL_ARRAY( \
  LIVE_TABLE_COL_ENTRY( "Stake",        row.stake,                                                                    live_table_col_stake_lt  ), \
  LIVE_TABLE_COL_ENTRY( "Pubkey",       row.pubkey,                                                                   live_table_col_pubkey_lt ), \
  LIVE_TABLE_COL_ENTRY( "Name",         row.name,                                                                     live_table_col_name_lt   ), \
  LIVE_TABLE_COL_ENTRY( "Country",      row.country_code_idx,                                                         live_table_col_uchar_lt  ), \
  LIVE_TABLE_COL_ENTRY( "IP Addr",      row.contact_info.sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ].ip4,         live_table_col_ipv4_lt   ), \
  LIVE_TABLE_COL_ENTRY( "Ingress Push", row.gossvf_rx[ FD_GUI_PEERS_RATE_PUSH          ].rate_ema.value, live_table_col_double_lt ), \
  LIVE_TABLE_COL_ENTRY( "Ingress Pull", row.gossvf_rx[ FD_GUI_PEERS_RATE_PULL_RESPONSE ].rate_ema.value, live_table_col_double_lt ), \
  LIVE_TABLE_COL_ENTRY( "Egress Push",  row.gossip_tx[ FD_GUI_PEERS_RATE_PUSH          ].rate_ema.value, live_table_col_double_lt ), \
  LIVE_TABLE_COL_ENTRY( "Egress Pull",  row.gossip_tx[ FD_GUI_PEERS_RATE_PULL_RESPONSE ].rate_ema.value, live_table_col_double_lt ), )
#include "fd_gui_live_table_tmpl.c"

#define FD_GUI_PEERS_LIVE_TABLE_DEFAULT_SORT_KEY ((fd_gui_peers_live_table_sort_key_t){ .col = { 0, 1, 2, 3, 4, 5, 6, 7, 8 }, .dir = { -1, -1, -1, -1, -1, -1, -1, -1, -1 } })

/* fd_gui_peers_vrow_t is the part of a row a viewport shows and diffs.
   ip4 is 0 for ipv6, rates are bytes/sec indexed by FD_GUI_PEERS_RATE_*. */
struct fd_gui_peers_vrow {
  ulong       stake;
  long        rx[ FD_GUI_PEERS_RATE_CNT ];
  long        tx[ FD_GUI_PEERS_RATE_CNT ];
  fd_pubkey_t pubkey;
  uint        ip4;
  uchar       valid;
  uchar       country_code_idx;
  char        name[ FD_GUI_CONFIG_PARSE_VALIDATOR_INFO_NAME_SZ + 1UL ];
};
typedef struct fd_gui_peers_vrow fd_gui_peers_vrow_t;
FD_STATIC_ASSERT( sizeof(fd_gui_peers_vrow_t)==160UL, gui_peers_vrow_sz );

struct fd_gui_peers_ws_conn {
  int connected;
  long connected_time;

  /* Initial peers are deferred from open and sent to the client in
     chunks.  peer_send_idx is the next contact_info_table index
     to send from, FD_CONTACT_INFO_TABLE_SIZE once done. */
  ulong peer_send_idx;

  ulong start_row;
  ulong row_cnt;
  fd_gui_peers_vrow_t viewport[ FD_GUI_PEERS_WS_VIEWPORT_MAX_SZ ];
  fd_gui_peers_live_table_sort_key_t sort_key;
};

typedef struct fd_gui_peers_ws_conn fd_gui_peers_ws_conn_t;

struct fd_gui_ip_db {
  /* Segment section lives in the fd file at offset 0 (see format
     comment above); idx[b] is seg_start[b*FD_GUI_GEOIP_BLK_SEGS]. */
  int           fd;
  ulong         seg_cnt;
  ulong         idx_cnt;
  uint const *  idx;
  ulong         country_cnt;
  ulong         city_cnt;
  char const *  image;       /* head frame */
  char country_code[ FD_GUI_GEOIP_MAX_COUNTRY_CNT ][ 3 ]; /* ISO 3166-1 alpha-2 country codes as cstrings */
  uint city_name_off[ FD_GUI_GEOIP_MAX_CITY_CNT ]; /* image offset of each NUL-terminated city name */
};

typedef struct fd_gui_ip_db fd_gui_ip_db_t;

struct fd_gui_peers_ctx {
  long next_client_nanos; /* ns timestamp when we'll service the next ws client */
  long next_metric_rate_update_nanos; /* ns timestamp when we'll next update rate-of-change metrics */
  long next_gossip_stats_update_nanos; /* ns timestamp when we'll next broadcast out gossip stats message */

  fd_gui_peers_node_info_t * node_info_pool;
  int                        info_fd;
  fd_gui_peers_node_info_map_t * node_info_map;
  fd_gui_peers_node_pubkey_map_t * node_pubkey_map;
  fd_gui_peers_node_sock_map_t  * node_sock_map;
  fd_gui_peers_live_table_t * live_table;
  fd_gui_peers_bw_dirty_dlist_t bw_dirty_dlist[ 1 ];

  fd_http_server_t * http;
  fd_topo_t const * topo;

  ulong max_ws_conn_cnt;
  ulong open_ws_conn_cnt;
  ulong active_ws_conn_id;
  ulong pending_ws_conn_cnt; /* connected clients with peer_send_idx<FD_CONTACT_INFO_TABLE_SIZE */
  ulong pending_ws_conn_id;  /* round robin cursor for fd_gui_peers_ws_send_pending */
  fd_gui_peers_ws_conn_t * client_viewports; /* points to 2D array with max_ws_conn_cnt rows and FD_GUI_PEERS_WS_VIEWPORT_MAX_SZ columns */

  fd_gui_peers_gossip_stats_t gossip_stats  [ 1 ];
  fd_gui_peers_node_t contact_info_table[ FD_CONTACT_INFO_TABLE_SIZE ];

  /* stakes is sorted descending by identity pubkey. */
  struct {
    ulong epoch;
    ulong start_slot;

    ulong                    stakes_cnt;
    fd_gui_peers_voter_t     stakes  [ MAX_STAKE_WEIGHTS ];
  } epochs[ 2 ];

  struct {
    ulong epoch;        /* ULONG_MAX if none */
    ulong last_settled; /* highest reward slot seen */
    ulong stamp_since;  /* first stamped reward slot of epoch, ULONG_MAX if none */
    int   reconcile;    /* peers may hold vote info absent from epoch's stakes */
    ulong last_voted[ FD_BLS_SET_MAX ];
  } delinquency;

  union {
    struct {
      int   actions[ FD_CONTACT_INFO_TABLE_SIZE ];
      ulong idxs   [ FD_CONTACT_INFO_TABLE_SIZE ];
    };
    struct {
      ulong wfs_peers[ MAX_STAKE_WEIGHTS ];
    };
    struct {
      fd_gui_peers_vrow_t viewport    [ FD_GUI_PEERS_WS_VIEWPORT_MAX_SZ ]; /* new rows snapshotted from live_table */
      fd_gui_peers_vrow_t viewport_ref[ FD_GUI_PEERS_WS_VIEWPORT_MAX_SZ ]; /* old baseline, diff reference */
      ulong viewport_cnt;
    };
  } scratch;

  uchar * dbip_image;
  fd_gui_ip_db_t dbip;

  int               wfs_enabled;
  fd_gui_wfs_peer_t wfs_peers[ MAX_STAKE_WEIGHTS ];
  ulong             wfs_peers_cnt;
  int               wfs_peers_valid;
  int               wfs_stakes_sent;
  wfs_fresh_dlist_t wfs_fresh_dlist[ 1 ];
};

typedef struct fd_gui_peers_ctx fd_gui_peers_ctx_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_gui_peers_align( void );

FD_FN_PURE ulong
fd_gui_peers_footprint( ulong max_ws_conn_cnt );

void *
fd_gui_peers_new( void *             shmem,
                  fd_http_server_t * http,
                  fd_topo_t const *  topo,
                  void *             dctx_scratch, /* geoip DCtx + bounce, only used inside new; fd_gui_shared_scratch_footprint */
                  int                geoip_fd,     /* written here, read by lookups */
                  int                info_fd,      /* validator info text, FD_GUI_PEERS_INFO_FILE_SZ */
                  ulong              max_ws_conn_cnt,
                  char const *       wfs_expected_bank_hash_cstr,
                  ulong              seed,
                  long               now );

fd_gui_peers_ctx_t *
fd_gui_peers_join( void * shmem );

/* fd_gui_peers_info_text_read reads info's free text into text. */

void
fd_gui_peers_info_text_read( fd_gui_peers_ctx_t const *       peers,
                             fd_gui_peers_node_info_t const * info,
                             fd_gui_peers_info_text_t *       text );

/* fd_gui_peers_handle_gossip_bw adds rec_cnt per-socket gossip byte
   counts to the peers owning those gossip sockets.  is_rx is true for
   ingress records from the gossvf tiles and false for egress records
   from the gossip tile.  Records for sockets with no known peer are
   ignored. */

void
fd_gui_peers_handle_gossip_bw( fd_gui_peers_ctx_t *           peers,
                               fd_gui_gossip_bw_rec_t const * rec,
                               ulong                          rec_cnt,
                               int                            is_rx );

/* fd_gui_peers_handle_gossip_update parses frags on the gossip_ciseen
   link and uses the contact info update to build up the peer table. */

void
fd_gui_peers_handle_gossip_update( fd_gui_peers_ctx_t *               peers,
                                   fd_gossip_update_message_t const * update,
                                   long                               now );

/* fd_gui_peers_handle_epoch_info is called at the epoch boundary and
   publishes updates for peer stake information. */
void
fd_gui_peers_handle_epoch_info( fd_gui_peers_ctx_t *        peers,
                                fd_epoch_info_msg_t const * epoch_info,
                                long                        now );

/* fd_gui_peers_handle_slot_completed stamps the reward cert signers in
   footer (slot's block footer) and publishes peers whose delinquency
   changed.  epoch is slot's epoch. */
void
fd_gui_peers_handle_slot_completed( fd_gui_peers_ctx_t *      peers,
                                    ulong                     slot,
                                    ulong                     epoch,
                                    fd_block_footer_t const * footer );

void
fd_gui_peers_handle_config_account( fd_gui_peers_ctx_t *  peers,
                                    uchar const *         data,
                                    ulong                 sz,
                                    ulong                 slot );

void
fd_gui_peers_start_wfs( fd_gui_peers_ctx_t *        peers,
                        fd_epoch_info_msg_t const * epoch_info,
                        long                        now );

/* fd_gui_peers_ws_message handles incoming websocket request payloads
   requesting peer-related responses.  ws_conn_id is the connection id
   of the requester.  data is a pointer to the start of the
   json-formatted request payload.  data_len is the length of the
   request payload. */
int
fd_gui_peers_ws_message( fd_gui_peers_ctx_t * peers,
                         ulong                ws_conn_id,
                         uchar const *        data,
                         ulong                data_len );

/* fd_gui_peers_ws_open is a callback which should be triggered when a
   new client opens a WebSocket connection.  ws_conn_id is the
   connection id of the new client.  now is a UNIX nanosecond timestamp
   for the current time. */
void
fd_gui_peers_ws_open( fd_gui_peers_ctx_t *  peers,
                      ulong                 ws_conn_id,
                      long                  now );

/* fd_gui_peers_ws_close is a callback which should be triggered when an
   existing client closes their WebSocket connection.  ws_conn_id is the
   connection id of the client.*/
void
fd_gui_peers_ws_close( fd_gui_peers_ctx_t * peers,
                       ulong                ws_conn_id );

/* fd_gui_peers_poll should be called in a the tile's main spin loop to
   periodically update peers internal state as well as publish new
   Websocket messages to clients. now is a UNIX nanosecond timestamp for
   the current time. */
int
fd_gui_peers_poll( fd_gui_peers_ctx_t * peers,
                   long                 now  );

/* fd_gui_peers_ws_send_pending sends the next chunk of initial peers to
   one client (round robin) that has not received them all yet.  Returns
   1 if any work was done, 0 otherwise.

   Live peer updates are broadcast to all clients regardless. Clients
   insert unknown peers on update and ignore removes for unknown peers. */

int
fd_gui_peers_ws_send_pending( fd_gui_peers_ctx_t * peers );

/* fd_gui_peers_next_deadline returns the wallclock nanos at which the
   earliest of the periodic timers run by fd_gui_peers_poll (client
   viewport tick, rate update, gossip stats) is next due. */

long
fd_gui_peers_next_deadline( fd_gui_peers_ctx_t const * peers );

/* fd_gui_peers_rate_update advances the per-peer gossip bandwidth
   rate filters to now and re-keys the peers whose rates changed in the
   live table.  Called by fd_gui_peers_poll once per
   FD_GUI_PEERS_METRIC_RATE_UPDATE_INTERVAL_MILLIS; exposed for tests. */
void
fd_gui_peers_rate_update( fd_gui_peers_ctx_t * peers,
                          long                 now );

/* fd_gui_peers_geoip_lookup sets the country and city indices of
   ip_addr (network byte order), UCHAR_MAX/UINT_MAX if unknown.
   Exposed for tests. */
void
fd_gui_peers_geoip_lookup( fd_gui_ip_db_t const * ip_db,
                           uint                   ip_addr,
                           uchar *                country_idx,
                           uint *                 city_idx );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_gui_fd_gui_peers_h */
