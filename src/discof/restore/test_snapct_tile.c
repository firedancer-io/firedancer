#define _GNU_SOURCE
#include "../../disco/stem/fd_stem.h"
#include "utils/fd_ssctrl.h"

static ulong             test_publish_cnt;
static ulong             test_publish_sig;
static ulong             test_publish_sz;
static ulong             test_publish_chunk;
static void *            test_output;
static fd_ssctrl_start_t test_start;

static ulong
test_stem_publish( fd_stem_context_t * stem FD_PARAM_UNUSED,
                   ulong               out_idx FD_PARAM_UNUSED,
                   ulong               sig,
                   ulong               chunk,
                   ulong               sz,
                   ulong               ctl     FD_PARAM_UNUSED,
                   ulong               tsorig  FD_PARAM_UNUSED,
                   ulong               tspub   FD_PARAM_UNUSED ) {
  test_publish_cnt++;
  test_publish_sig   = sig;
  test_publish_sz    = sz;
  test_publish_chunk = chunk;
  if( sig==FD_SNAPSHOT_MSG_CTRL_START && sz ) {
    FD_TEST( sz==sizeof(test_start) );
    fd_memcpy( &test_start, fd_chunk_to_laddr_const( test_output, chunk ), sz );
  }
  return 0UL;
}

#define fd_stem_publish test_stem_publish
#define FD_TILE_TEST    1
#include "fd_snapct_tile.c"
#undef fd_stem_publish
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

/* after_credit reads the tile clock and the waker readiness word */
static ulong test_waker_fseq[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));

static void
test_ctx_wake_init( fd_snapct_tile_t * ctx ) {
  fd_clock_tile_init( ctx->clock );
  ctx->waker_fseq = fd_fseq_join( fd_fseq_new( test_waker_fseq, 0UL ) );
  FD_TEST( ctx->waker_fseq );
}

#define TEST_SSPING_SEED    (0x0123456789abcdefUL)
#define TEST_GOSSIP_CI_SEED (0x123456789abcdef0UL)
#define TEST_SELECTOR_SEED  (0x23456789abcdef01UL)
#define TEST_BLACKLIST_SEED (0x3456789abcdef012UL)

static void
send_contact_info( fd_snapct_tile_t *           ctx,
                   fd_gossip_update_message_t * msg,
                   ulong                        idx,
                   fd_pubkey_t const *          pubkey ) {
  fd_memset( msg, 0, sizeof(*msg) );
  msg->tag = FD_GOSSIP_UPDATE_TAG_CONTACT_INFO;
  fd_memcpy( msg->origin, pubkey->uc, sizeof(fd_pubkey_t) );
  msg->contact_info->idx = idx;
  gossip_frag( ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, FD_GOSSIP_UPDATE_SZ_CONTACT_INFO, 0UL );
}

static void
send_contact_info_with_rpc( fd_snapct_tile_t *           ctx,
                            fd_gossip_update_message_t * msg,
                            ulong                        idx,
                            fd_pubkey_t const *          pubkey,
                            fd_ip4_port_t                rpc_addr ) {
  fd_memset( msg, 0, sizeof(*msg) );
  msg->tag = FD_GOSSIP_UPDATE_TAG_CONTACT_INFO;
  fd_memcpy( msg->origin, pubkey->uc, sizeof(fd_pubkey_t) );
  msg->contact_info->idx = idx;
  msg->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_RPC ].is_ipv6 = 0;
  msg->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_RPC ].ip4     = rpc_addr.addr;
  msg->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_RPC ].port    = rpc_addr.port;
  gossip_frag( ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, FD_GOSSIP_UPDATE_SZ_CONTACT_INFO, 0UL );
}

static void
send_contact_info_remove( fd_snapct_tile_t *           ctx,
                          fd_gossip_update_message_t * msg,
                          ulong                        idx,
                          fd_pubkey_t const *          pubkey ) {
  fd_memset( msg, 0, sizeof(*msg) );
  msg->tag = FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE;
  fd_memcpy( msg->origin, pubkey->uc, sizeof(fd_pubkey_t) );
  msg->contact_info_remove->idx = idx;
  gossip_frag( ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE, FD_GOSSIP_UPDATE_SZ_CONTACT_INFO_REMOVE, 0UL );
}

static void
setup_gossip_only_snapct( void *                       scratch,
                          fd_snapct_tile_t **          ctx_out,
                          fd_gossip_update_message_t * msg ) {
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_snapct_tile_t * ctx  = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapct_tile_t),  sizeof(fd_snapct_tile_t)       );
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );
  test_ctx_wake_init( ctx );
  gossip_ci_entry_t * ci_table = FD_SCRATCH_ALLOC_APPEND( l, alignof(gossip_ci_entry_t), sizeof(gossip_ci_entry_t)*GOSSIP_PEERS_MAX );
  void *              ci_map   = FD_SCRATCH_ALLOC_APPEND( l, gossip_ci_map_align(),      gossip_ci_map_footprint( gossip_ci_map_chain_cnt_est( GOSSIP_PEERS_MAX ) ) );

  fd_memset( ci_table, 0, sizeof(gossip_ci_entry_t)*GOSSIP_PEERS_MAX );
  ctx->gossip.ci_table = ci_table;
  ctx->gossip.ci_map   = gossip_ci_map_join( gossip_ci_map_new( ci_map, gossip_ci_map_chain_cnt_est( GOSSIP_PEERS_MAX ), TEST_GOSSIP_CI_SEED ) );
  FD_TEST( ctx->gossip.ci_map );
  FD_TEST( gossip_ci_map_seed( ctx->gossip.ci_map )==TEST_GOSSIP_CI_SEED );

  ctx->gossip_in_mem = msg;

  ctx->gossip_enabled = 1;
  ctx->config.sources.gossip.allow_any      = 0;
  ctx->config.sources.gossip.allow_list_cnt = 0UL;
  ctx->config.sources.gossip.block_list_cnt = 0UL;

  *ctx_out = ctx;
}

static fd_pubkey_t
test_pubkey( uchar first_byte ) {
  fd_pubkey_t pubkey = {0};
  pubkey.uc[ 0 ] = first_byte;
  return pubkey;
}

static fd_sspeer_key_t
test_key( uchar first_byte ) {
  fd_sspeer_key_t key = {0};
  key.is_url = 0;
  key.pubkey->uc[ 0 ] = first_byte;
  return key;
}

/* Construct an fd_ip4_port_t from host-order values.  It converts to
   network byte order internally. */
static fd_ip4_port_t
test_addr( uint ip, ushort port ) {
  fd_ip4_port_t addr;
  addr.addr = fd_uint_bswap( ip );
  addr.port = fd_ushort_bswap( port );
  return addr;
}

/* test_server fills in a listed server with a full snapshot and, when
   incr_slot is known, an incremental on it.  The hashes are a
   repeated byte. */

static void
test_server( fd_sspeer_t * server,
             ulong         full_slot,
             uchar         full_hash,
             ulong         incr_slot,
             uchar         incr_hash ) {
  memset( server, 0, sizeof(fd_sspeer_t) );
  server->key.is_url = 1;
  strcpy( server->key.url.hostname, "server" );
  server->key.url.resolved_addr = test_addr( 0x0A000001U, 8899 );
  server->addr                  = test_addr( 0x0A000001U, 8899 );
  server->full_slot             = full_slot;
  server->incr_slot             = incr_slot;
  memset( server->full_hash, full_hash, FD_HASH_FOOTPRINT );
  memset( server->incr_hash, incr_hash, FD_HASH_FOOTPRINT );
}

static void
on_ping_stub( void * _ctx, fd_ip4_port_t addr, ulong latency ) {
  (void)_ctx; (void)addr; (void)latency;
}

static void
setup_blacklist_snapct( void *              scratch,
                        fd_ssping_t *       ssping,
                        ulong               bl_max,
                        fd_snapct_tile_t ** ctx_out ) {
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_snapct_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapct_tile_t), sizeof(fd_snapct_tile_t) );
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );
  test_ctx_wake_init( ctx );

  void * _selector = FD_SCRATCH_ALLOC_APPEND( l, fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX )                  );
  void * _bl_pool  = FD_SCRATCH_ALLOC_APPEND( l, blacklist_pool_align(),     blacklist_pool_footprint( bl_max )                               );
  void * _bl_map   = FD_SCRATCH_ALLOC_APPEND( l, blacklist_map_align(),      blacklist_map_footprint( blacklist_map_chain_cnt_est( bl_max ) ) );

  /* Shared ssping: fd_ssping_new opens real sockets and has no
     teardown, so it is created once in main() and passed in here. */
  ctx->ssping         = ssping;
  ctx->selector       = fd_sspeer_selector_join( fd_sspeer_selector_new( _selector, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  ctx->blacklist_pool = blacklist_pool_join( blacklist_pool_new( _bl_pool, bl_max ) );
  ctx->blacklist_map  = blacklist_map_join( blacklist_map_new( _bl_map, blacklist_map_chain_cnt_est( bl_max ), TEST_BLACKLIST_SEED ) );

  FD_TEST( ctx->ssping );
  FD_TEST( ctx->selector );
  FD_TEST( ctx->blacklist_pool );
  FD_TEST( ctx->blacklist_map );

  *ctx_out = ctx;
}

static void
setup_full_snapct( void *                       scratch,
                   fd_ssping_t *                ssping,
                   fd_snapct_tile_t **          ctx_out,
                   fd_gossip_update_message_t * msg ) {
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_snapct_tile_t *  ctx      = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapct_tile_t),  sizeof(fd_snapct_tile_t)                                                   );
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );
  test_ctx_wake_init( ctx );
  gossip_ci_entry_t * ci_table = FD_SCRATCH_ALLOC_APPEND( l, alignof(gossip_ci_entry_t), sizeof(gossip_ci_entry_t)*GOSSIP_PEERS_MAX                                 );
  void *              ci_map   = FD_SCRATCH_ALLOC_APPEND( l, gossip_ci_map_align(),      gossip_ci_map_footprint( gossip_ci_map_chain_cnt_est( GOSSIP_PEERS_MAX ) ) );
  void *              sel      = FD_SCRATCH_ALLOC_APPEND( l, fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX )                            );
  void *              bl_pool  = FD_SCRATCH_ALLOC_APPEND( l, blacklist_pool_align(),     blacklist_pool_footprint( TOTAL_PEERS_MAX )                                );
  void *              bl_map   = FD_SCRATCH_ALLOC_APPEND( l, blacklist_map_align(),      blacklist_map_footprint( blacklist_map_chain_cnt_est( TOTAL_PEERS_MAX ) )  );

  fd_memset( ci_table, 0, sizeof(gossip_ci_entry_t)*GOSSIP_PEERS_MAX );
  ctx->gossip.ci_table = ci_table;
  ctx->gossip.ci_map   = gossip_ci_map_join( gossip_ci_map_new( ci_map, gossip_ci_map_chain_cnt_est( GOSSIP_PEERS_MAX ), TEST_GOSSIP_CI_SEED ) );
  FD_TEST( ctx->gossip.ci_map );

  ctx->ssping         = ssping;
  ctx->selector       = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  ctx->blacklist_pool = blacklist_pool_join( blacklist_pool_new( bl_pool, TOTAL_PEERS_MAX ) );
  ctx->blacklist_map  = blacklist_map_join( blacklist_map_new( bl_map, blacklist_map_chain_cnt_est( TOTAL_PEERS_MAX ), TEST_BLACKLIST_SEED ) );
  FD_TEST( ctx->selector );
  FD_TEST( ctx->blacklist_pool );
  FD_TEST( ctx->blacklist_map );

  ctx->gossip_in_mem = msg;
  ctx->gossip_enabled = 1;
  ctx->config.sources.gossip.allow_any      = 1;
  ctx->config.sources.gossip.allow_list_cnt = 0UL;
  ctx->config.sources.gossip.block_list_cnt = 0UL;

  *ctx_out = ctx;
}

static void
test_allow_any_contact_info_insert_and_update( void ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_gossip_only_snapct( scratch, &ctx, msg );

  ulong const idx = 3UL;
  fd_pubkey_t peer = test_pubkey( 0x11 );

  ctx->config.sources.gossip.allow_any = 1;

  send_contact_info( ctx, msg, idx, &peer );
  FD_TEST( fd_pubkey_eq( &ctx->gossip.ci_table[ idx ].pubkey, &peer ) );
  FD_TEST( ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==1UL );
  FD_TEST( idx==gossip_ci_map_idx_query_const( ctx->gossip.ci_map, &peer, ULONG_MAX, ctx->gossip.ci_table ) );

  /* Updating the same peer at the same contact-info index should not
     create a second map entry or increment allowed_cnt again. */
  send_contact_info( ctx, msg, idx, &peer );
  FD_TEST( fd_pubkey_eq( &ctx->gossip.ci_table[ idx ].pubkey, &peer ) );
  FD_TEST( ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==1UL );
  FD_TEST( idx==gossip_ci_map_idx_query_const( ctx->gossip.ci_map, &peer, ULONG_MAX, ctx->gossip.ci_table ) );

  free( scratch );
}

static void
test_allow_any_contact_info_remove( void ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_gossip_only_snapct( scratch, &ctx, msg );

  ulong const idx = 4UL;
  fd_pubkey_t peer = test_pubkey( 0x22 );

  ctx->config.sources.gossip.allow_any = 1;

  send_contact_info( ctx, msg, idx, &peer );
  FD_TEST( ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==1UL );

  send_contact_info_remove( ctx, msg, idx, &peer );
  FD_TEST( fd_pubkey_check_zero( &ctx->gossip.ci_table[ idx ].pubkey ) );
  FD_TEST( !ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==0UL );
  FD_TEST( ULONG_MAX==gossip_ci_map_idx_query_const( ctx->gossip.ci_map, &peer, ULONG_MAX, ctx->gossip.ci_table ) );

  free( scratch );
}

static void
test_allow_list_contact_info_insert( void ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_gossip_only_snapct( scratch, &ctx, msg );

  ulong const idx = 5UL;
  fd_pubkey_t peer = test_pubkey( 0x33 );

  ctx->config.sources.gossip.allow_any = 0;
  ctx->config.sources.gossip.allow_list_cnt = 1UL;
  ctx->config.sources.gossip.allow_list[ 0 ] = peer;

  send_contact_info( ctx, msg, idx, &peer );
  FD_TEST( fd_pubkey_eq( &ctx->gossip.ci_table[ idx ].pubkey, &peer ) );
  FD_TEST( ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==1UL );
  FD_TEST( ctx->gossip.saturated );
  FD_TEST( idx==gossip_ci_map_idx_query_const( ctx->gossip.ci_map, &peer, ULONG_MAX, ctx->gossip.ci_table ) );

  free( scratch );
}

static void
test_block_list_contact_info_insert( void ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_gossip_only_snapct( scratch, &ctx, msg );

  ulong const idx = 6UL;
  fd_pubkey_t peer = test_pubkey( 0x44 );

  ctx->config.sources.gossip.allow_any = 1;
  ctx->config.sources.gossip.block_list_cnt = 1UL;
  ctx->config.sources.gossip.block_list[ 0 ] = peer;

  send_contact_info( ctx, msg, idx, &peer );
  FD_TEST( fd_pubkey_eq( &ctx->gossip.ci_table[ idx ].pubkey, &peer ) );
  FD_TEST( !ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==0UL );
  FD_TEST( ULONG_MAX==gossip_ci_map_idx_query_const( ctx->gossip.ci_map, &peer, ULONG_MAX, ctx->gossip.ci_table ) );

  free( scratch );
}

/* A fast boot stream has no size of its own: data beyond the size it
   was first served at is fine, caught up is just noted, and it ends
   when snapin says the snapshots behind it are in, never by a
   LOAD_COMPLETE from snapld. */
static void
test_stream_signals( void ) {
  fd_snapct_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );
  test_ctx_wake_init( ctx );

  ctx->config.fast_boot_stream  = 1;
  ctx->state                    = FD_SNAPCT_STATE_READING_STREAM;
  ctx->metrics.full.bytes_total = 100UL;
  ctx->metrics.full.bytes_read  = 100UL;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_DATA, 50UL, 0UL, NULL );
  FD_TEST( !ctx->malformed && ctx->metrics.full.bytes_read==150UL );

  snapld_frag( ctx, FD_SNAPSHOT_MSG_STREAM_CAUGHT_UP, 0UL, 0UL, NULL );
  FD_TEST( !ctx->malformed && !ctx->load_complete );

  pid_t pid = fork();
  FD_TEST( pid>=0 );
  if( !pid ) { snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL ); _exit( 0 ); }
  int status;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  FD_TEST( WIFEXITED( status ) && WEXITSTATUS( status )==1 );

  /* STOP from snapin ends the stream load and shuts snapld down. */
  ctx->in_kind[ 0 ] = IN_KIND_ACK;
  test_publish_cnt  = 0UL;
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_STREAM_STOP, 0UL, 0UL, 0UL, 0UL, 0UL, NULL ) );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_SHUTDOWN && test_publish_cnt==1UL && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_SHUTDOWN );
}

/* The snapct behind a fast boot loads the full the stream is on, then
   the incremental made at the stream's start, both by their exact
   names. */
static void
test_background_snapshot_instance( void ) {
  /* The output files sit at the fd numbers the snapshot pool uses. */
  struct rlimit nofile; FD_TEST( !getrlimit( RLIMIT_NOFILE, &nofile ) );
  if( FD_UNLIKELY( nofile.rlim_max<(rlim_t)FD_SNAP_FD( 2U ) ) ) { FD_LOG_WARNING(( "RLIMIT_NOFILE hard limit %lu below %d, skipping", (ulong)nofile.rlim_max, FD_SNAP_FD( 2U ) )); return; }
  if( nofile.rlim_cur<(rlim_t)FD_SNAP_FD( 2U ) ) { nofile.rlim_cur = (rlim_t)FD_SNAP_FD( 2U ); FD_TEST( !setrlimit( RLIMIT_NOFILE, &nofile ) ); }

  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static uchar input [ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );
  fd_memset( ctx, 0, sizeof(*ctx) );
  test_ctx_wake_init( ctx );
  ctx->selector                          = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  ctx->state                             = FD_SNAPCT_STATE_INIT;
  ctx->config.fast_boot                  = 1;
  ctx->config.incremental_snapshots      = 1;
  ctx->load_incremental                  = 1;
  ctx->resolved_servers_cnt              = 1UL;
  ctx->out_ld.mem                        = (fd_wksp_t *)output;
  ctx->out_ld.wmark                      = 128UL;
  ctx->snapld_in_mem                     = input;
  test_output                            = output;

  /* Downloads land in real files: a partial file per snapshot in a
     scratch directory, at the fd numbers the pool expects. */
  char dir[] = "/tmp/test_snapct_XXXXXX"; FD_TEST( mkdtemp( dir ) );
  ctx->local_out.dir_fd = open( dir, O_RDONLY|O_DIRECTORY ); FD_TEST( ctx->local_out.dir_fd!=-1 );
  fd_snap_pool_partial_name( ctx->local_out.full_snapshot_name,        0U );
  fd_snap_pool_partial_name( ctx->local_out.incremental_snapshot_name, 1U );
  int full_fd = openat( ctx->local_out.dir_fd, ctx->local_out.full_snapshot_name,        O_CREAT|O_RDWR, 0600 ); FD_TEST( full_fd!=-1 );
  int incr_fd = openat( ctx->local_out.dir_fd, ctx->local_out.incremental_snapshot_name, O_CREAT|O_RDWR, 0600 ); FD_TEST( incr_fd!=-1 );
  FD_TEST( dup2( full_fd, FD_SNAP_FD( 0U ) )==FD_SNAP_FD( 0U ) ); close( full_fd );
  FD_TEST( dup2( incr_fd, FD_SNAP_FD( 1U ) )==FD_SNAP_FD( 1U ) ); close( incr_fd );
  ctx->local_out.full_snapshot_fd        = FD_SNAP_FD( 0U );
  ctx->local_out.incremental_snapshot_fd = FD_SNAP_FD( 1U );

  /* Nothing moves until replay has caught up on the stream. */
  static fd_wait_info_box_t box[ 1 ];
  ctx->wait_info = fd_wait_info_box_join( fd_wait_info_box_new( box ) );
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT );

  /* Replay holds at an epoch boundary, but nothing moves until the
     stream's snapct names its server and the snapshots it has, on
     the snapct_ct link. */
  fd_wait_info_write_begin( ctx->wait_info );
  ctx->wait_info->info.epoch_boundary_hold = 1;
  fd_wait_info_write_end( ctx->wait_info );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT );

  fd_ssctrl_stream_init_t * stream = (fd_ssctrl_stream_init_t *)input;
  ctx->in_kind[ 0 ]  = IN_KIND_STREAM;
  ctx->stream_in_mem = input;
  test_server( &stream->server, 100UL, 0x22, 150UL, 0x11 );
  /* The name and scheme are looked up among the resolved servers, as
     for any snapshot download. */
  ctx->resolved_servers[ 0 ].addr     = test_addr( 0x0A000001U, 8899 );
  ctx->resolved_servers[ 0 ].is_https = 1;
  strcpy( ctx->resolved_servers[ 0 ].hostname, "server" );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_STREAM_INIT, 0UL, sizeof(*stream), 0UL, 0UL, 0UL, NULL ) );
  FD_TEST( ctx->peer.incr_slot==150UL && ctx->peer.incr_hash[ 0 ]==0x11 && ctx->peer.incr_hash[ 31 ]==0x11 );
  FD_TEST( ctx->peer.full_slot==100UL && ctx->peer.full_hash[ 0 ]==0x22 && ctx->peer.full_hash[ 31 ]==0x22 );
  FD_TEST( ctx->predicted_incremental.full_slot==100UL && ctx->predicted_incremental.slot==150UL && ctx->predicted_incremental.committed );
  FD_TEST( ctx->load_incremental );

  /* The stream is named once, before its full. */
  pid_t pid; int status;
  pid = fork(); FD_TEST( pid>=0 );
  if( !pid ) { returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_STREAM_INIT, 0UL, sizeof(*stream), 0UL, 0UL, 0UL, NULL ); _exit( 0 ); }
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  FD_TEST( WIFEXITED( status ) && WEXITSTATUS( status )==1 );

  /* Replay neither caught up nor holding: the load waits while
     replay completes slots, and starts once it has completed none
     for a while. */
  fd_wait_info_write_begin( ctx->wait_info );
  ctx->wait_info->info.epoch_boundary_hold = 0;
  ctx->wait_info->info.reset_slot          = 7UL;
  fd_wait_info_write_end( ctx->wait_info );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT && ctx->fast_boot.replay_slot==7UL );
  ctx->fast_boot.replay_nanos -= 2L*FD_SNAPCT_REPLAY_STALL_NS;
  fd_wait_info_write_begin( ctx->wait_info );
  ctx->wait_info->info.reset_slot = 8UL;
  fd_wait_info_write_end( ctx->wait_info );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT && ctx->fast_boot.replay_slot==8UL );
  ctx->fast_boot.replay_nanos -= 2L*FD_SNAPCT_REPLAY_STALL_NS;

  /* The full is asked for by its exact name, no redirect, with its
     slot and hash. */
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_FULL_HTTP );
  fd_ssctrl_init_t const * init = fd_chunk_to_laddr_const( output, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL && init->slot==100UL && init->snapshot_hash[ 0 ]==0x22 && !init->fast_boot_stream && !init->is_redirect );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START && !strcmp( test_start.path, "/snapshot-100-3JF3sEqM796hk5WFqA6EtmEwJQ9quALszsfJyvXNQKy3.tar.zst" ) );
  FD_TEST( !strcmp( ctx->http_full_snapshot_name, "snapshot-100-3JF3sEqM796hk5WFqA6EtmEwJQ9quALszsfJyvXNQKy3.tar.zst" ) );
  FD_TEST( test_start.addr.l==test_addr( 0x0A000001U, 8899 ).l && !strcmp( test_start.hostname, "server" ) && test_start.is_https );

  /* Its META carries no resolved name: the request name is kept. */
  fd_ssctrl_meta_t * meta = (fd_ssctrl_meta_t *)input;
  memset( meta, 0, sizeof(*meta) );
  meta->total_sz      = 1000UL;
  meta->resolved_slot = ULONG_MAX;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( !strcmp( ctx->http_full_snapshot_name, "snapshot-100-3JF3sEqM796hk5WFqA6EtmEwJQ9quALszsfJyvXNQKy3.tar.zst" ) );

  /* Then the incremental is asked for by its exact name: the full,
     the stream's slot, the stream's hash.  No redirect. */
  ctx->state     = FD_SNAPCT_STATE_FLUSHING_FULL_HTTP_DONE;
  ctx->flush_ack = ctx->flush_ack_cnt;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_INCREMENTAL_HTTP );
  init = fd_chunk_to_laddr_const( output, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_INCR && init->slot==150UL && init->snapshot_hash[ 0 ]==0x11 && !init->fast_boot_stream && !init->is_redirect );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START && !strcmp( test_start.path, "/incremental-snapshot-100-150-29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2.tar.zst" ) );
  FD_TEST( !strcmp( ctx->http_incr_snapshot_name, "incremental-snapshot-100-150-29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2.tar.zst" ) );

  /* Its META carries no resolved name; the request name is kept. */
  meta->resolved_slot = ULONG_MAX;
  meta->resolved_name[ 0 ] = '\0';
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( !strcmp( ctx->http_incr_snapshot_name, "incremental-snapshot-100-150-29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2.tar.zst" ) );

  /* A stream starting at its full: the full alone, by name, then
     done without an incremental. */
  ctx->state       = FD_SNAPCT_STATE_INIT;
  ctx->peer.addr.l = 0UL;
  test_server( &stream->server, 200UL, 0x33, FD_SSPEER_SLOT_UNKNOWN, 0x00 );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_STREAM_INIT, 0UL, sizeof(*stream), 0UL, 0UL, 0UL, NULL ) );
  FD_TEST( !ctx->load_incremental );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_FULL_HTTP );
  init = fd_chunk_to_laddr_const( output, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL && init->slot==200UL && init->snapshot_hash[ 0 ]==0x33 && !init->is_redirect );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START && !strcmp( test_start.path, "/snapshot-200-4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4.tar.zst" ) );
  memset( meta, 0, sizeof(*meta) );
  meta->total_sz      = 1000UL;
  meta->resolved_slot = ULONG_MAX;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  ctx->state     = FD_SNAPCT_STATE_FLUSHING_FULL_HTTP_FINI;
  ctx->flush_ack = ctx->flush_ack_cnt;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_FLUSHING_FULL_HTTP_DONE && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_DONE );
  ctx->flush_ack = ctx->flush_ack_cnt;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_SHUTDOWN && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_SHUTDOWN );

  /* Any malformed load is fatal. */
  pid = fork(); FD_TEST( pid>=0 );
  if( !pid ) { ctx->malformed = 1; after_credit( ctx, NULL, NULL, &busy ); _exit( 0 ); }
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  FD_TEST( WIFEXITED( status ) && WEXITSTATUS( status )==1 );

  close( FD_SNAP_FD( 0U ) );
  close( FD_SNAP_FD( 1U ) );
  unlinkat( ctx->local_out.dir_fd, ctx->http_full_snapshot_name,            0 );
  unlinkat( ctx->local_out.dir_fd, ctx->local_out.incremental_snapshot_name, 0 );
  close( ctx->local_out.dir_fd );
  rmdir( dir );
  free( sel );
  free( scratch );
}


/* The full behind a stream that is already on disk is read from
   there: the stream's META names the full it is on, and the file load
   starts with the file's slot.  A stream starting at its full has no
   incremental behind it. */
static void
test_background_snapshot_full_on_disk( void ) {
  struct rlimit nofile; FD_TEST( !getrlimit( RLIMIT_NOFILE, &nofile ) );
  if( FD_UNLIKELY( nofile.rlim_max<(rlim_t)FD_SNAP_FD( 2U ) ) ) { FD_LOG_WARNING(( "RLIMIT_NOFILE hard limit %lu below %d, skipping", (ulong)nofile.rlim_max, FD_SNAP_FD( 2U ) )); return; }
  if( nofile.rlim_cur<(rlim_t)FD_SNAP_FD( 2U ) ) { nofile.rlim_cur = (rlim_t)FD_SNAP_FD( 2U ); FD_TEST( !setrlimit( RLIMIT_NOFILE, &nofile ) ); }

  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static uchar input [ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );
  fd_memset( ctx, 0, sizeof(*ctx) );
  test_ctx_wake_init( ctx );
  ctx->selector                     = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  ctx->state                        = FD_SNAPCT_STATE_INIT;
  ctx->config.fast_boot             = 1;
  ctx->config.incremental_snapshots = 1;
  ctx->load_incremental             = 1;
  ctx->resolved_servers_cnt         = 1UL;
  ctx->out_ld.mem                   = (fd_wksp_t *)output;
  ctx->out_ld.wmark                 = 128UL;
  ctx->snapld_in_mem                = input;
  test_output                       = output;
  ctx->local_in.full_snapshot_slot  = 100UL;
  ctx->local_in.full_snapshot_size  = 1000UL;
  ctx->local_in.full_snapshot_zstd  = 1;
  memset( ctx->local_in.full_snapshot_hash, 0x22, FD_HASH_FOOTPRINT );
  strcpy( ctx->local_in.full_snapshot_path, "/tmp/snapshot-100-x.tar.zst" );

  /* A download's partial file sits at the pool's fd number. */
  char dir[] = "/tmp/test_snapct_XXXXXX"; FD_TEST( mkdtemp( dir ) );
  ctx->local_out.dir_fd = open( dir, O_RDONLY|O_DIRECTORY ); FD_TEST( ctx->local_out.dir_fd!=-1 );
  fd_snap_pool_partial_name( ctx->local_out.full_snapshot_name,        0U );
  fd_snap_pool_partial_name( ctx->local_out.incremental_snapshot_name, 1U );
  int full_fd = openat( ctx->local_out.dir_fd, ctx->local_out.full_snapshot_name,        O_CREAT|O_RDWR, 0600 ); FD_TEST( full_fd!=-1 );
  int incr_fd = openat( ctx->local_out.dir_fd, ctx->local_out.incremental_snapshot_name, O_CREAT|O_RDWR, 0600 ); FD_TEST( incr_fd!=-1 );
  FD_TEST( dup2( full_fd, FD_SNAP_FD( 0U ) )==FD_SNAP_FD( 0U ) ); close( full_fd );
  FD_TEST( dup2( incr_fd, FD_SNAP_FD( 1U ) )==FD_SNAP_FD( 1U ) ); close( incr_fd );
  ctx->local_out.full_snapshot_fd        = FD_SNAP_FD( 0U );
  ctx->local_out.incremental_snapshot_fd = FD_SNAP_FD( 1U );

  static fd_wait_info_box_t box[ 1 ];
  ctx->wait_info = fd_wait_info_box_join( fd_wait_info_box_new( box ) );
  fd_wait_info_write_begin( ctx->wait_info );
  ctx->wait_info->info.caught_up = 1;
  fd_wait_info_write_end( ctx->wait_info );

  /* No stream yet: wait, however long. */
  int busy = 0;
  ctx->deadline_nanos = 0L;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT );

  /* A stream on another full: download it by name. */
  fd_ssctrl_stream_init_t * stream = (fd_ssctrl_stream_init_t *)input;
  ctx->in_kind[ 0 ]  = IN_KIND_STREAM;
  ctx->stream_in_mem = input;
  test_server( &stream->server, 90UL, 0x22, 150UL, 0x11 );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_STREAM_INIT, 0UL, sizeof(*stream), 0UL, 0UL, 0UL, NULL ) );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_FULL_HTTP && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START && !strcmp( test_start.path, "/snapshot-90-3JF3sEqM796hk5WFqA6EtmEwJQ9quALszsfJyvXNQKy3.tar.zst" ) );

  /* The same slot with another hash: download. */
  ctx->state       = FD_SNAPCT_STATE_INIT;
  ctx->peer.addr.l = 0UL;
  test_server( &stream->server, 100UL, 0x33, 150UL, 0x11 );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_STREAM_INIT, 0UL, sizeof(*stream), 0UL, 0UL, 0UL, NULL ) );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_FULL_HTTP );

  /* The same full: read it from disk, with its slot. */
  ctx->state       = FD_SNAPCT_STATE_INIT;
  ctx->peer.addr.l = 0UL;
  test_server( &stream->server, 100UL, 0x22, 150UL, 0x11 );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_STREAM_INIT, 0UL, sizeof(*stream), 0UL, 0UL, 0UL, NULL ) );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_FULL_FILE );
  fd_ssctrl_init_t const * init = fd_chunk_to_laddr_const( output, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL && init->file && init->slot==100UL && init->file_sz==1000UL && init->zstd );

  /* Done with the file: the incremental by name. */
  ctx->state     = FD_SNAPCT_STATE_FLUSHING_FULL_FILE_DONE;
  ctx->flush_ack = ctx->flush_ack_cnt;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_INCREMENTAL_HTTP );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START && !strcmp( test_start.path, "/incremental-snapshot-100-150-29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2.tar.zst" ) );

  /* A stream starting at the full on disk: the full alone, then
     done. */
  ctx->state       = FD_SNAPCT_STATE_INIT;
  ctx->peer.addr.l = 0UL;
  test_server( &stream->server, 100UL, 0x22, FD_SSPEER_SLOT_UNKNOWN, 0x00 );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_STREAM_INIT, 0UL, sizeof(*stream), 0UL, 0UL, 0UL, NULL ) );
  FD_TEST( !ctx->load_incremental );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_FULL_FILE );
  ctx->state     = FD_SNAPCT_STATE_FLUSHING_FULL_FILE_FINI;
  ctx->flush_ack = ctx->flush_ack_cnt;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_FLUSHING_FULL_FILE_DONE && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_DONE );
  ctx->flush_ack = ctx->flush_ack_cnt;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_SHUTDOWN && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_SHUTDOWN );

  close( FD_SNAP_FD( 0U ) ); close( FD_SNAP_FD( 1U ) );
  unlinkat( ctx->local_out.dir_fd, ctx->local_out.full_snapshot_name, 0 ); unlinkat( ctx->local_out.dir_fd, ctx->local_out.incremental_snapshot_name, 0 );
  close( ctx->local_out.dir_fd ); rmdir( dir );
  free( sel ); free( scratch );
}

/* The snapct reading the stream picks the configured server's full
   and incremental snapshots, asks for the stream at the incremental
   by its exact name with its slot and hash, and names both snapshots
   to the snapct behind the stream.  A server without an incremental
   on its full streams from the full.  A stream the server has not
   opened after a while is picked again at its newest snapshots. */
static void
test_stream_instance_init( void ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static uchar ct_out[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static uchar input [ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );
  fd_memset( ctx, 0, sizeof(*ctx) );
  test_ctx_wake_init( ctx );
  ctx->selector                     = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  ctx->state                        = FD_SNAPCT_STATE_INIT;
  ctx->config.fast_boot             = 1;
  ctx->config.fast_boot_stream      = 1;
  ctx->config.incremental_snapshots = 1;
  ctx->load_incremental             = 1;
  ctx->deadline_nanos               = LONG_MAX;
  ctx->flush_ack_cnt                = 1;
  ctx->resolved_servers_cnt         = 1UL;
  ctx->resolved_servers[ 0 ].addr   = test_addr( 0x0A000001U, 8899 );
  strcpy( ctx->resolved_servers[ 0 ].hostname, "server" );
  strcpy( ctx->dns_servers[ 0 ].hostname,      "server" );
  ctx->out_ld.mem                   = (fd_wksp_t *)output;
  ctx->out_ld.wmark                 = 128UL;
  ctx->out_ct.mem                   = (fd_wksp_t *)ct_out;
  ctx->out_ct.wmark                 = 128UL;
  ctx->snapld_in_mem                = input;
  test_output                       = output;

  /* Nothing moves until a server has said what it has: wait, however
     long, saying so now and then. */
  int   busy      = 0;
  ulong published = test_publish_cnt;
  ctx->deadline_nanos = 0L;
  after_credit( ctx, NULL, NULL, &busy );
  long now = fd_clock_tile_now( ctx->clock );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT && ctx->deadline_nanos>now && test_publish_cnt==published );

  /* The resolver lists the server before it knows its snapshots:
     keep waiting. */
  fd_sspeer_key_t key = { .is_url = 1 };
  strcpy( key.url.hostname, "server" );
  key.url.resolved_addr = ctx->resolved_servers[ 0 ].addr;
  fd_sspeer_selector_add( ctx->selector, &key, ctx->resolved_servers[ 0 ].addr, FD_SSPEER_LATENCY_UNKNOWN, FD_SSPEER_SLOT_UNKNOWN, FD_SSPEER_SLOT_UNKNOWN, NULL, NULL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT && test_publish_cnt==published );
  ctx->deadline_nanos = 0L;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT && ctx->deadline_nanos>now && test_publish_cnt==published );

  uchar full_hash[ FD_HASH_FOOTPRINT ]; memset( full_hash, 0x22, FD_HASH_FOOTPRINT );
  uchar incr_hash[ FD_HASH_FOOTPRINT ]; memset( incr_hash, 0x11, FD_HASH_FOOTPRINT );

  /* The server has a full at slot 100 with an incremental at slot
     150 on it: the stream at 150 is asked for by name, with its slot
     and hash. */
  fd_sspeer_selector_add( ctx->selector, &key, ctx->resolved_servers[ 0 ].addr, 5000UL, 100UL, 150UL, full_hash, incr_hash );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );

  /* As for a snapshot download, the pick waits for gossip to settle,
     so the best server is taken and not the first one heard of. */
  after_credit( ctx, NULL, NULL, &busy );
  now = fd_clock_tile_now( ctx->clock );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_COLLECTING_PEERS && test_publish_cnt==published );
  FD_TEST( ctx->deadline_nanos>now && ctx->deadline_nanos<=now+FD_SNAPCT_COLLECTING_PEERS_TIMEOUT );
  ctx->gossip.saturated = 1;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM );
  FD_TEST( ctx->fast_boot.stream_slot==150UL && ctx->fast_boot.stream_hash[ 0 ]==0x11 && ctx->peer.full_slot==100UL && ctx->peer.full_hash[ 0 ]==0x22 );
  fd_ssctrl_init_t const * init = fd_chunk_to_laddr_const( output, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL && init->fast_boot_stream && !init->is_redirect && !init->file );
  FD_TEST( init->slot==150UL && init->snapshot_hash[ 0 ]==0x11 && init->snapshot_hash[ 31 ]==0x11 );
  FD_TEST( !strcmp( ctx->http_full_snapshot_name, "fast-boot-stream-150-29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2.tar.zst" ) );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, 0UL, NULL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->start_sent && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START );
  FD_TEST( !strcmp( test_start.path, "/fast-boot-stream-150-29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2.tar.zst" ) );

  /* No META yet: once the wait is up the server's snapshots are
     looked at again.  The same ones, or the server gone from the
     selector: the wait starts over. */
  published = test_publish_cnt;
  now       = fd_clock_tile_now( ctx->clock );
  FD_TEST( ctx->deadline_nanos>now && ctx->deadline_nanos<=now+FD_SNAPCT_STREAM_ABSENT_NS );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM && test_publish_cnt==published );
  ctx->deadline_nanos = 0L;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM && ctx->deadline_nanos>now && test_publish_cnt==published );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM && test_publish_cnt==published );
  fd_sspeer_selector_remove( ctx->selector, &key );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  ctx->deadline_nanos = 0L;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM && ctx->deadline_nanos>now && test_publish_cnt==published );

  /* The server now has an incremental at slot 160: the stream load
     is failed and, once snapld has acked, started again at 160.
     While the reset is acked, data, an error and a stale INIT ack
     are ignored; only the FAIL acks count, one per path. */
  uchar incr_hash2[ FD_HASH_FOOTPRINT ]; memset( incr_hash2, 0x44, FD_HASH_FOOTPRINT );
  fd_sspeer_selector_add( ctx->selector, &key, ctx->resolved_servers[ 0 ].addr, 5000UL, 100UL, 160UL, full_hash, incr_hash2 );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  ctx->deadline_nanos = 0L;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_FLUSHING_STREAM_RESET && test_publish_cnt==published+1UL && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_FAIL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_FLUSHING_STREAM_RESET && test_publish_cnt==published+1UL );
  ctx->flush_ack_cnt = 2;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_DATA, 50UL, 0UL, NULL );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_CTRL_ERROR, 0UL, 0UL, NULL );
  stream_ack_frag( ctx, FD_SNAPSHOT_MSG_CTRL_ERROR, NULL );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, 0UL, NULL );
  stream_ack_frag( ctx, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, NULL );
  FD_TEST( !ctx->malformed && !ctx->flush_ack && !ctx->metrics.full.bytes_read );
  stream_ack_frag( ctx, FD_SNAPSHOT_MSG_CTRL_FAIL, NULL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_FLUSHING_STREAM_RESET && ctx->flush_ack==1 );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_CTRL_FAIL, 0UL, 0UL, NULL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_INIT && test_publish_cnt==published+1UL );
  ctx->flush_ack_cnt = 1;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_COLLECTING_PEERS && test_publish_cnt==published+1UL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM && ctx->deadline_nanos>now && test_publish_cnt==published+2UL );
  FD_TEST( ctx->fast_boot.stream_slot==160UL && ctx->fast_boot.stream_hash[ 0 ]==0x44 && ctx->peer.full_slot==100UL && ctx->peer.full_hash[ 0 ]==0x22 );
  init = fd_chunk_to_laddr_const( output, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL && init->fast_boot_stream && init->slot==160UL && init->snapshot_hash[ 0 ]==0x44 );
  char hash_b58[ FD_BASE58_ENCODED_32_SZ ];
  fd_base58_encode_32( incr_hash2, NULL, hash_b58 );
  char name[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( name, PATH_MAX, NULL, "fast-boot-stream-160-%s.tar.zst", hash_b58 ) );
  FD_TEST( !strcmp( ctx->http_full_snapshot_name, name ) );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, 0UL, NULL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->start_sent && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START );
  FD_TEST( test_start.path[ 0 ]=='/' && !strcmp( test_start.path+1, name ) );

  /* On the stream's META the snapct behind the stream is told the
     stream's slot and hash and the full it is on.  Once it is in,
     the wait is over: the server moving on changes nothing. */
  fd_ssctrl_meta_t * meta = (fd_ssctrl_meta_t *)input;
  memset( meta, 0, sizeof(*meta) );
  meta->total_sz      = 1000UL;
  meta->resolved_slot = ULONG_MAX;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  fd_ssctrl_stream_init_t const * fwd = fd_chunk_to_laddr_const( ct_out, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_STREAM_INIT && test_publish_sz==sizeof(*fwd) );
  FD_TEST( fwd->server.incr_slot==160UL && fwd->server.incr_hash[ 0 ]==0x44 && fwd->server.full_slot==100UL && fwd->server.full_hash[ 0 ]==0x22 );
  FD_TEST( fwd->server.addr.l==ctx->resolved_servers[ 0 ].addr.l && fwd->server.key.is_url && !strcmp( fwd->server.key.url.hostname, "server" ) );
  FD_TEST( ctx->deadline_nanos==LONG_MAX );
  published = test_publish_cnt;
  memset( full_hash, 0x33, FD_HASH_FOOTPRINT );
  fd_sspeer_selector_add( ctx->selector, &key, ctx->resolved_servers[ 0 ].addr, 5000UL, 200UL, FD_SSPEER_SLOT_UNKNOWN, full_hash, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM && test_publish_cnt==published );

  /* A newer full with no incremental on it yet: the stream at the
     full. */
  ctx->state = FD_SNAPCT_STATE_INIT;
  after_credit( ctx, NULL, NULL, &busy );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM );
  FD_TEST( ctx->fast_boot.stream_slot==200UL && ctx->fast_boot.stream_hash[ 0 ]==0x33 && ctx->peer.full_slot==200UL && ctx->peer.full_hash[ 0 ]==0x33 );
  init = fd_chunk_to_laddr_const( output, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL && init->slot==200UL && init->snapshot_hash[ 0 ]==0x33 );
  FD_TEST( !strcmp( ctx->http_full_snapshot_name, "fast-boot-stream-200-4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4.tar.zst" ) );

  /* The server moves on again before the stream answered, and the
     answer arrives while the reset is being acked: the fail was too
     late.  The stream is kept, the snapct behind it is told the
     stream that answered and the wait is over. */
  snapld_frag( ctx, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, 0UL, NULL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->start_sent && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START );
  memset( incr_hash, 0x55, FD_HASH_FOOTPRINT );
  fd_sspeer_selector_add( ctx->selector, &key, ctx->resolved_servers[ 0 ].addr, 5000UL, 200UL, 250UL, full_hash, incr_hash );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  ctx->deadline_nanos = 0L;
  published = test_publish_cnt;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_FLUSHING_STREAM_RESET && test_publish_cnt==published+1UL && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_FAIL );
  FD_TEST( ctx->fast_boot.stream_slot==200UL && ctx->fast_boot.stream_hash[ 0 ]==0x33 );
  meta->total_sz = 2000UL;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM && ctx->metrics.full.bytes_total==2000UL && ctx->deadline_nanos==LONG_MAX );
  fwd = fd_chunk_to_laddr_const( ct_out, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_STREAM_INIT && test_publish_cnt==published+2UL );
  FD_TEST( fwd->server.full_slot==200UL && fwd->server.full_hash[ 0 ]==0x33 && fwd->server.incr_slot==FD_SSPEER_SLOT_UNKNOWN );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM && test_publish_cnt==published+2UL );

  free( sel );
  free( scratch );
}

/* With no server in the config a fast boot finds its server on
   gossip: the peer's fast boot socket and its snapshot hashes.  The
   snapct reading the stream picks it and names it to the snapct
   loading the snapshots. */
static void
test_fast_boot_gossip_server( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_full_snapct( scratch, ssping, &ctx, msg );
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static uchar ct_out[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static uchar input [ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  ctx->state                   = FD_SNAPCT_STATE_INIT;
  ctx->config.fast_boot        = 1;
  ctx->config.fast_boot_stream = 1;
  ctx->deadline_nanos          = LONG_MAX;
  ctx->flush_ack_cnt           = 1;
  ctx->config.sources.gossip.allow_any        = 0;
  ctx->config.sources.gossip.allow_list_cnt   = 1UL;
  ctx->config.sources.gossip.allow_list[ 0 ]  = test_pubkey( 0x66 );
  ctx->out_ld.mem              = (fd_wksp_t *)output;
  ctx->out_ld.wmark            = 128UL;
  ctx->out_ct.mem              = (fd_wksp_t *)ct_out;
  ctx->out_ct.wmark            = 128UL;
  ctx->snapld_in_mem           = input;
  test_output                  = output;

  /* The rpc socket is not the server: only the fast boot socket is. */
  ulong const   idx       = 3UL;
  fd_pubkey_t   peer      = test_pubkey( 0x66 );
  fd_ip4_port_t rpc       = test_addr( 0x08080808 /* 8.8.8.8 */, 8899 );
  fd_ip4_port_t fast_boot = test_addr( 0x08080808 /* 8.8.8.8 */, 8902 );
  send_contact_info_with_rpc( ctx, msg, idx, &peer, rpc );
  FD_TEST( !ctx->gossip.ci_table[ idx ].addr.l );
  FD_TEST( 0UL==fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector ) );
  int busy = 0;

  fd_memset( msg, 0, sizeof(*msg) );
  msg->tag = FD_GOSSIP_UPDATE_TAG_CONTACT_INFO;
  fd_memcpy( msg->origin, peer.uc, sizeof(fd_pubkey_t) );
  msg->contact_info->idx = idx;
  msg->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_FAST_BOOT ].ip4  = fast_boot.addr;
  msg->contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_FAST_BOOT ].port = fast_boot.port;
  gossip_frag( ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, FD_GOSSIP_UPDATE_SZ_CONTACT_INFO, 0UL );
  FD_TEST( ctx->gossip.ci_table[ idx ].addr.l==fast_boot.l );

  /* Its snapshot hashes name the stream. */
  fd_memset( msg, 0, sizeof(*msg) );
  msg->tag = FD_GOSSIP_UPDATE_TAG_SNAPSHOT_HASHES;
  fd_memcpy( msg->origin, peer.uc, sizeof(fd_pubkey_t) );
  msg->snapshot_hashes->full_slot             = 100UL;
  msg->snapshot_hashes->incremental_len       = 1UL;
  msg->snapshot_hashes->incremental[ 0 ].slot = 150UL;
  memset( msg->snapshot_hashes->full_hash,             0x22, FD_HASH_FOOTPRINT );
  memset( msg->snapshot_hashes->incremental[ 0 ].hash, 0x11, FD_HASH_FOOTPRINT );
  gossip_frag( ctx, FD_GOSSIP_UPDATE_TAG_SNAPSHOT_HASHES, 0UL, 0UL );
  ctx->ssping = NULL; after_credit( ctx, NULL, NULL, &busy ); ctx->ssping = ssping; /* no ping goes out */
  FD_TEST( ctx->state==FD_SNAPCT_STATE_COLLECTING_PEERS && ctx->gossip.saturated );
  ctx->ssping = NULL; after_credit( ctx, NULL, NULL, &busy ); ctx->ssping = ssping;
  FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_STREAM );
  FD_TEST( ctx->peer.addr.l==fast_boot.l && !ctx->peer.key.is_url && fd_pubkey_eq( ctx->peer.key.pubkey, &peer ) );
  FD_TEST( ctx->fast_boot.stream_slot==150UL && ctx->fast_boot.stream_hash[ 0 ]==0x11 && ctx->peer.full_slot==100UL && ctx->peer.full_hash[ 0 ]==0x22 );

  /* The stream is asked for over plain HTTP by address. */
  snapld_frag( ctx, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, 0UL, NULL );
  ctx->ssping = NULL; after_credit( ctx, NULL, NULL, &busy ); ctx->ssping = ssping; /* no ping goes out */
  FD_TEST( ctx->start_sent && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START );
  FD_TEST( test_start.addr.l==fast_boot.l && !test_start.is_https && !test_start.hostname[ 0 ] );
  FD_TEST( !strcmp( test_start.path, "/fast-boot-stream-150-29d2S7vB453rNYFdR5Ycwt7y9haRT5fwVwL9zTmBhfV2.tar.zst" ) );

  /* The stream opened: the other snapct is told the server. */
  fd_ssctrl_meta_t meta = { .total_sz = 1000UL };
  stream_meta( ctx, NULL, &meta );
  fd_ssctrl_stream_init_t const * stream = fd_chunk_to_laddr_const( ct_out, test_publish_chunk );
  FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_STREAM_INIT && stream->server.incr_slot==150UL && stream->server.full_slot==100UL );
  FD_TEST( stream->server.addr.l==fast_boot.l && !stream->server.key.is_url && fd_pubkey_eq( stream->server.key.pubkey, &peer ) );

  fd_ssping_remove( ctx->ssping, fast_boot );
  free( scratch );
}

/* A stream server that never answers is set aside and the pick
   starts over.  Once the stream answered, an error ends the boot. */
static void
test_stream_unanswered( void ) {
  fd_snapct_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );
  test_ctx_wake_init( ctx );
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );
  ctx->selector                = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  ctx->config.fast_boot        = 1;
  ctx->config.fast_boot_stream = 1;
  ctx->flush_ack_cnt           = 1;
  ctx->out_ld.mem              = (fd_wksp_t *)output;
  ctx->out_ld.wmark            = 128UL;
  test_output                  = output;

  test_server( &ctx->peer, 100UL, 0x22, 150UL, 0x11 );
  fd_sspeer_selector_add( ctx->selector, &ctx->peer.key, ctx->peer.addr, 5000UL, 100UL, 150UL, ctx->peer.full_hash, ctx->peer.incr_hash );
  ctx->state          = FD_SNAPCT_STATE_READING_STREAM;
  ctx->start_sent     = 1;
  ctx->deadline_nanos = LONG_MAX-1L;
  ctrl_ack_frag( ctx, FD_SNAPSHOT_MSG_CTRL_ERROR );
  FD_TEST( ctx->malformed );
  int   busy      = 0;
  ulong published = test_publish_cnt;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_FLUSHING_STREAM_RESET && !ctx->malformed );
  FD_TEST( test_publish_cnt==published+1UL && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_FAIL );
  FD_TEST( 0UL==fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector ) );

  ctx->state          = FD_SNAPCT_STATE_READING_STREAM;
  ctx->deadline_nanos = LONG_MAX;
  ctx->malformed      = 1;
  pid_t pid = fork(); FD_TEST( pid>=0 );
  if( !pid ) { after_credit( ctx, NULL, NULL, &busy ); _exit( 0 ); }
  int status; FD_TEST( waitpid( pid, &status, 0 )==pid );
  FD_TEST( WIFEXITED( status ) && WEXITSTATUS( status )==1 );
  free( sel );
}

static void
test_load_complete_signal( void ) {
  fd_snapct_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );
  test_ctx_wake_init( ctx );

  /* snapld_frag never dereferences stem in the paths below. */

  /* READING_FULL_FILE with matching bytes sets load_complete */
  ctx->state                    = FD_SNAPCT_STATE_READING_FULL_FILE;
  ctx->metrics.full.bytes_read  = 1000UL;
  ctx->metrics.full.bytes_total = 1000UL;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
  FD_TEST( ctx->load_complete==1 );
  ctx->load_complete = 0;

  /* READING_INCREMENTAL_HTTP with matching bytes sets load_complete */
  ctx->state                           = FD_SNAPCT_STATE_READING_INCREMENTAL_HTTP;
  ctx->metrics.incremental.bytes_read  = 500UL;
  ctx->metrics.incremental.bytes_total = 500UL;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
  FD_TEST( ctx->load_complete==1 );
  ctx->load_complete = 0;

  /* Ignored during reset states */
  ctx->state = FD_SNAPCT_STATE_FLUSHING_FULL_FILE_RESET;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
  FD_TEST( ctx->load_complete==0 );

  ctx->state = FD_SNAPCT_STATE_FLUSHING_INCREMENTAL_HTTP_RESET;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
  FD_TEST( ctx->load_complete==0 );

  /* Ignored when already malformed */
  ctx->state                    = FD_SNAPCT_STATE_READING_FULL_HTTP;
  ctx->malformed                = 1;
  ctx->metrics.full.bytes_read  = 1000UL;
  ctx->metrics.full.bytes_total = 1000UL;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
  FD_TEST( ctx->load_complete==0 );
  ctx->malformed = 0;
}

static void
test_snapld_ctrl_frag_matches_ack( void ) {
  fd_snapct_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );
  test_ctx_wake_init( ctx );
  ctx->in_kind[ 0 ]  = IN_KIND_SNAPLD;
  ctx->in_kind[ 1 ]  = IN_KIND_ACK;
  ctx->flush_ack_cnt = 2;

  for( ulong in_idx=0UL; in_idx<2UL; in_idx++ ) {
    ulong publish_cnt = test_publish_cnt;

    ctx->state     = FD_SNAPCT_STATE_SHUTDOWN;
    ctx->flush_ack = 0;
    ctx->malformed = 0;
    returnable_frag( ctx, in_idx, 0UL, FD_SNAPSHOT_MSG_CTRL_SHUTDOWN, 0UL, 0UL, 0UL, 0UL, 0UL, NULL );
    FD_TEST( ctx->state==FD_SNAPCT_STATE_SHUTDOWN && !ctx->flush_ack && !ctx->malformed );

    ctx->state = FD_SNAPCT_STATE_FLUSHING_FULL_HTTP_RESET;
    returnable_frag( ctx, in_idx, 0UL, FD_SNAPSHOT_MSG_CTRL_FAIL, 0UL, 0UL, 0UL, 0UL, 0UL, NULL );
    FD_TEST( ctx->flush_ack==1 && !ctx->malformed );

    returnable_frag( ctx, in_idx, 0UL, FD_SNAPSHOT_MSG_CTRL_ERROR, 0UL, 0UL, 0UL, 0UL, 0UL, NULL );
    FD_TEST( !ctx->malformed );

    ctx->state = FD_SNAPCT_STATE_READING_FULL_HTTP;
    returnable_frag( ctx, in_idx, 0UL, FD_SNAPSHOT_MSG_CTRL_ERROR, 0UL, 0UL, 0UL, 0UL, 0UL, NULL );
    FD_TEST( ctx->malformed && ctx->flush_ack==1 );

    FD_TEST( test_publish_cnt==publish_cnt );

    ulong const fatal_sigs[ 2 ] = { FD_SNAPSHOT_MSG_CTRL_FAIL, FD_SNAPSHOT_MSG_CTRL_DONE };
    for( ulong i=0UL; i<2UL; i++ ) {
      ctx->state = FD_SNAPCT_STATE_SHUTDOWN;
      pid_t pid = fork();
      FD_TEST( pid>=0 );
      if( !pid ) {
        returnable_frag( ctx, in_idx, 0UL, fatal_sigs[ i ], 0UL, 0UL, 0UL, 0UL, 0UL, NULL );
        _exit( 0 );
      }
      int status;
      FD_TEST( waitpid( pid, &status, 0 )==pid );
      FD_TEST( WIFEXITED( status ) && WEXITSTATUS( status )==1 );
    }
  }
}

static void
test_contact_info_slot_reuse_after_unallowed_peer_expires( void ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_gossip_only_snapct( scratch, &ctx, msg );

  ulong const idx = 7UL;
  fd_pubkey_t peer_x = test_pubkey( 0xbb );
  fd_pubkey_t peer_y = test_pubkey( 0xcc );

  /* Peer X is not allowed, so snapct tracks the table slot but does not
     add X to the allowed-peer map. */
  send_contact_info( ctx, msg, idx, &peer_x );
  FD_TEST( fd_pubkey_eq( &ctx->gossip.ci_table[ idx ].pubkey, &peer_x ) );
  FD_TEST( !ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==0UL );
  FD_TEST( ULONG_MAX==gossip_ci_map_idx_query_const( ctx->gossip.ci_map, &peer_x, ULONG_MAX, ctx->gossip.ci_table ) );

  /* Removing X must clear the table slot even though X was not in the
     allowed-peer map.  Otherwise the next peer reusing idx would trip
     the "new slot must be zero" FD_TEST in gossip_frag. */
  send_contact_info_remove( ctx, msg, idx, &peer_x );
  FD_TEST( fd_pubkey_check_zero( &ctx->gossip.ci_table[ idx ].pubkey ) );
  FD_TEST( !ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==0UL );

  /* The same CRDS contact-info index can now be reused for peer Y
     without aborting. */
  send_contact_info( ctx, msg, idx, &peer_y );
  FD_TEST( fd_pubkey_eq( &ctx->gossip.ci_table[ idx ].pubkey, &peer_y ) );
  FD_TEST( !ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.allowed_cnt==0UL );

  free( scratch );
}

static void
test_blacklist_peer_basic( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_snapct_tile_t * ctx;
  setup_blacklist_snapct( scratch, ssping, TOTAL_PEERS_MAX, &ctx );

  fd_sspeer_key_t key  = test_key( 0xAA );
  fd_ip4_port_t   addr = test_addr( 0x01020304, 8899 );

  fd_ssping_add( ctx->ssping, addr );
  ulong score = fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL,
                                        100UL, 200UL, NULL, NULL );
  FD_TEST( score!=FD_SSPEER_SCORE_INVALID );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );

  fd_sspeer_t best = fd_sspeer_selector_best( ctx->selector, 0, FD_SSPEER_SLOT_UNKNOWN, 0UL );
  FD_TEST( best.addr.l==addr.l );

  ctx->peer.addr = addr;
  ctx->peer.key  = key;
  blacklist_peer( ctx );

  /* Removed from selector, added to blacklist, invalidated in ssping. */
  best = fd_sspeer_selector_best( ctx->selector, 0, FD_SSPEER_SLOT_UNKNOWN, 0UL );
  FD_TEST( best.score==FD_SSPEER_SCORE_INVALID );
  FD_TEST( fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector )==0UL );
  FD_TEST( blacklist_pool_used( ctx->blacklist_pool )==1UL );
  FD_TEST( blacklist_map_ele_query( ctx->blacklist_map, &key, NULL, ctx->blacklist_pool ) );
  FD_TEST( fd_ssping_is_invalidated( ctx->ssping, addr ) );

  fd_ssping_remove( ctx->ssping, addr );

  free( scratch );
}

/* A banned peer is not kept as the incremental fallback, whether it is
   matched by address or, after it moved, by identity.  Banning a
   different peer leaves it alone. */

static void
test_blacklist_forgets_remembered_peer( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_snapct_tile_t * ctx;
  setup_blacklist_snapct( scratch, ssping, TOTAL_PEERS_MAX, &ctx );

  fd_ip4_port_t remembered = test_addr( 0x01020304, 8899 );
  fd_ip4_port_t other      = test_addr( 0x01020305, 8899 );
  ctx->predicted_incremental.peer.addr = remembered;

  ctx->peer.addr = other;
  ctx->peer.key  = test_key( 0xAB );
  blacklist_peer( ctx );
  FD_TEST( ctx->predicted_incremental.peer.addr.l==remembered.l );

  ctx->peer.addr = remembered;
  ctx->peer.key  = test_key( 0xAC );
  blacklist_peer( ctx );
  FD_TEST( !ctx->predicted_incremental.peer.addr.l );

  /* Same identity, new address: still forgotten. */
  fd_ip4_port_t moved = test_addr( 0x01020306, 8899 );
  ctx->predicted_incremental.peer.addr = remembered;
  ctx->predicted_incremental.peer.key  = test_key( 0xAD );
  ctx->peer.addr = moved;
  ctx->peer.key  = test_key( 0xAD );
  blacklist_peer( ctx );
  FD_TEST( !ctx->predicted_incremental.peer.addr.l );

  fd_ssping_remove( ctx->ssping, other );
  fd_ssping_remove( ctx->ssping, remembered );
  fd_ssping_remove( ctx->ssping, moved );

  free( scratch );
}

static void
test_blacklist_peer_dedup( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_snapct_tile_t * ctx;
  setup_blacklist_snapct( scratch, ssping, TOTAL_PEERS_MAX, &ctx );

  fd_sspeer_key_t key  = test_key( 0xBB );
  fd_ip4_port_t   addr = test_addr( 0x05060708, 9900 );

  fd_ssping_add( ctx->ssping, addr );
  fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL, 100UL, 200UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );

  ctx->peer.addr = addr;
  ctx->peer.key  = key;
  blacklist_peer( ctx );
  FD_TEST( blacklist_pool_used( ctx->blacklist_pool )==1UL );

  /* Second blacklist of same identity must not double-insert. */
  blacklist_peer( ctx );
  FD_TEST( blacklist_pool_used( ctx->blacklist_pool )==1UL );

  fd_ssping_remove( ctx->ssping, addr );

  free( scratch );
}

static void
test_blacklist_peer_cluster_slot_regression( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_snapct_tile_t * ctx;
  setup_blacklist_snapct( scratch, ssping, TOTAL_PEERS_MAX, &ctx );

  fd_sspeer_key_t key_honest     = test_key( 0xCC );
  fd_ip4_port_t   addr_honest    = test_addr( 0x0A0B0C0D, 1111 );
  fd_sspeer_key_t key_malicious  = test_key( 0xDD );
  fd_ip4_port_t   addr_malicious = test_addr( 0x0E0F1011, 2222 );

  fd_ssping_add( ctx->ssping, addr_honest );
  fd_sspeer_selector_add( ctx->selector, &key_honest, addr_honest, 3000UL,
                          500UL, 600UL, NULL, NULL );

  /* Malicious peer poisons the cluster slot. */
  fd_ssping_add( ctx->ssping, addr_malicious );
  fd_sspeer_selector_add( ctx->selector, &key_malicious, addr_malicious, 3000UL,
                          9999UL, 9999UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  FD_TEST( fd_sspeer_selector_cluster_slot( ctx->selector ).full==9999UL );

  /* Blacklisting the malicious peer should regress the cluster slot. */
  ctx->peer.addr = addr_malicious;
  ctx->peer.key  = key_malicious;
  blacklist_peer( ctx );

  fd_sscluster_slot_t cluster = fd_sspeer_selector_cluster_slot( ctx->selector );
  FD_TEST( cluster.full==500UL );
  FD_TEST( cluster.incremental==600UL );

  fd_sspeer_t best = fd_sspeer_selector_best( ctx->selector, 0, FD_SSPEER_SLOT_UNKNOWN, 0UL );
  FD_TEST( best.addr.l==addr_honest.l );
  FD_TEST( best.score!=FD_SSPEER_SCORE_INVALID );

  FD_TEST(  blacklist_map_ele_query( ctx->blacklist_map, &key_malicious, NULL, ctx->blacklist_pool ) );
  FD_TEST( !blacklist_map_ele_query( ctx->blacklist_map, &key_honest,    NULL, ctx->blacklist_pool ) );

  fd_ssping_remove( ctx->ssping, addr_honest );
  fd_ssping_remove( ctx->ssping, addr_malicious );

  free( scratch );
}

static void
test_blacklist_peer_readd_blocked( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_snapct_tile_t * ctx;
  setup_blacklist_snapct( scratch, ssping, TOTAL_PEERS_MAX, &ctx );

  fd_sspeer_key_t key  = test_key( 0xEE );
  fd_ip4_port_t   addr = test_addr( 0x12131415, 3333 );

  fd_ssping_add( ctx->ssping, addr );
  fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL, 100UL, 200UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );

  ctx->peer.addr = addr;
  ctx->peer.key  = key;
  blacklist_peer( ctx );
  FD_TEST( fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector )==0UL );

  /* Both blacklist map and ssping should block re-addition. */
  FD_TEST( blacklist_map_ele_query( ctx->blacklist_map, &key, NULL, ctx->blacklist_pool ) );
  FD_TEST( fd_ssping_is_invalidated( ctx->ssping, addr ) );

  /* The selector itself has no blacklist knowledge (external gate). */
  ulong score = fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL,
                                        100UL, 200UL, NULL, NULL );
  FD_TEST( score!=FD_SSPEER_SCORE_INVALID );

  fd_sspeer_selector_remove( ctx->selector, &key );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  fd_ssping_remove( ctx->ssping, addr );

  free( scratch );
}

/* A server the operator listed is removed from the selector when a
   download from it fails, but it is not blacklisted and not banned in
   ssping, so the resolver can offer it again. */

static void
test_blacklist_server_not_banned( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_snapct_tile_t * ctx;
  setup_blacklist_snapct( scratch, ssping, TOTAL_PEERS_MAX, &ctx );

  fd_ip4_port_t   addr = test_addr( 0x16171819, 8899 );
  fd_sspeer_key_t key  = { .is_url = 1 };
  strncpy( key.url.hostname, "snapshots.example.org", sizeof(key.url.hostname)-1UL );
  key.url.resolved_addr = addr;

  fd_ssping_add( ctx->ssping, addr );
  fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL, 100UL, 200UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );

  ctx->peer.addr = addr;
  ctx->peer.key  = key;
  blacklist_peer( ctx );

  /* Removed from the selector, but not blacklisted and not banned. */
  FD_TEST( fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector )==0UL );
  FD_TEST( blacklist_pool_used( ctx->blacklist_pool )==0UL );
  FD_TEST( !fd_ssping_is_invalidated( ctx->ssping, addr ) );

  /* The resolver's next check adds it back. */
  on_resolve( ctx, &key, addr, 100UL, 200UL, NULL, NULL );
  FD_TEST( fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector )==1UL );
  fd_sspeer_t best = fd_sspeer_selector_best( ctx->selector, 0, FD_SSPEER_SLOT_UNKNOWN, 0UL );
  FD_TEST( best.addr.l==addr.l );

  fd_sspeer_selector_remove( ctx->selector, &key );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  fd_ssping_remove( ctx->ssping, addr );

  free( scratch );
}

static void
test_blacklist_pool_exhaustion( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_snapct_tile_t * ctx;
  /* Create a blacklist pool with capacity 2. */
  setup_blacklist_snapct( scratch, ssping, 2UL, &ctx );

  fd_sspeer_key_t key_a  = test_key( 0x01 );
  fd_ip4_port_t   addr_a = test_addr( 0x01010101, 1111 );
  fd_sspeer_key_t key_b  = test_key( 0x02 );
  fd_ip4_port_t   addr_b = test_addr( 0x02020202, 2222 );
  fd_sspeer_key_t key_c  = test_key( 0x03 );
  fd_ip4_port_t   addr_c = test_addr( 0x03030303, 3333 );

  /* Add and blacklist two peers, filling the pool. */
  fd_ssping_add( ctx->ssping, addr_a );
  fd_sspeer_selector_add( ctx->selector, &key_a, addr_a, 5000UL, 100UL, 200UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  ctx->peer.addr = addr_a;
  ctx->peer.key  = key_a;
  blacklist_peer( ctx );

  fd_ssping_add( ctx->ssping, addr_b );
  fd_sspeer_selector_add( ctx->selector, &key_b, addr_b, 5000UL, 100UL, 200UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  ctx->peer.addr = addr_b;
  ctx->peer.key  = key_b;
  blacklist_peer( ctx );

  FD_TEST( blacklist_pool_free( ctx->blacklist_pool )==0UL );
  FD_TEST( blacklist_pool_used( ctx->blacklist_pool )==2UL );

  /* Third blacklist: pool is full, falls back to ssping-only ban. */
  fd_ssping_add( ctx->ssping, addr_c );
  fd_sspeer_selector_add( ctx->selector, &key_c, addr_c, 5000UL, 100UL, 200UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );
  ctx->peer.addr = addr_c;
  ctx->peer.key  = key_c;
  blacklist_peer( ctx );

  /* Peer C should NOT be in the blacklist map (pool was full). */
  FD_TEST( !blacklist_map_ele_query( ctx->blacklist_map, &key_c, NULL, ctx->blacklist_pool ) );
  /* But peer C should still be invalidated in ssping. */
  FD_TEST( fd_ssping_is_invalidated( ctx->ssping, addr_c ) );
  /* And removed from the selector. */
  FD_TEST( fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector )==0UL );

  /* Peers A and B should still be in the blacklist map. */
  FD_TEST( blacklist_map_ele_query( ctx->blacklist_map, &key_a, NULL, ctx->blacklist_pool ) );
  FD_TEST( blacklist_map_ele_query( ctx->blacklist_map, &key_b, NULL, ctx->blacklist_pool ) );

  fd_ssping_remove( ctx->ssping, addr_a );
  fd_ssping_remove( ctx->ssping, addr_b );
  fd_ssping_remove( ctx->ssping, addr_c );

  free( scratch );
}

static void
test_contact_info_public_rpc_address( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_full_snapct( scratch, ssping, &ctx, msg );

  ulong const idx = 3UL;
  fd_pubkey_t  peer = test_pubkey( 0x55 );
  fd_ip4_port_t pub = test_addr( 0x08080808 /* 8.8.8.8 */, 8899 );

  send_contact_info_with_rpc( ctx, msg, idx, &peer, pub );

  FD_TEST( ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.ci_table[ idx ].addr.l==pub.l );
  FD_TEST( 1UL==fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector ) );

  /* Clean up ssping state so the shared instance can be reused. */
  fd_ssping_remove( ctx->ssping, pub );

  free( scratch );
}

static void
test_contact_info_invalid_rpc_address_cleared( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_full_snapct( scratch, ssping, &ctx, msg );

  ulong const idx = 4UL;
  fd_pubkey_t   peer    = test_pubkey( 0x66 );
  fd_ip4_port_t private = test_addr( 0x0A000001 /* 10.0.0.1 */, 8899 );

  send_contact_info_with_rpc( ctx, msg, idx, &peer, private );

  /* The peer is allowed, but its address should have been normalized
     to zero by the sanitizer. */
  FD_TEST( ctx->gossip.ci_table[ idx ].allowed );
  FD_TEST( ctx->gossip.ci_table[ idx ].addr.l==0UL );
  FD_TEST( 0UL==fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector ) );

  free( scratch );
}

static void
test_rpc_flap_to_invalidated_addr_evicts_selector( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_full_snapct( scratch, ssping, &ctx, msg );

  ulong const idx = 8UL;
  fd_pubkey_t   peer   = test_pubkey( 0x88 );
  fd_ip4_port_t addr_a = test_addr( 0x08080404 /* 8.8.4.4 */,  8899 );
  fd_ip4_port_t addr_b = test_addr( 0x08080808 /* 8.8.8.8 */, 18899 );

  /* Peer arrives with a valid public RPC address.  It should be in both
     the CI table and the selector. */
  send_contact_info_with_rpc( ctx, msg, idx, &peer, addr_a );
  FD_TEST( ctx->gossip.ci_table[ idx ].addr.l==addr_a.l );
  FD_TEST( 1UL==fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector ) );

  /* Simulate addr_b being invalidated by ssping (e.g. another peer at
     that address failed pings). */
  fd_ssping_add( ctx->ssping, addr_b );
  fd_ssping_invalidate( ctx->ssping, addr_b, fd_log_wallclock() );
  FD_TEST( fd_ssping_is_invalidated( ctx->ssping, addr_b ) );

  /* Gossip flap: the peer now advertises addr_b (the invalidated
     address).  The selector must evict the stale addr_a entry so the
     peer cannot be selected at an address it no longer advertises. */
  send_contact_info_with_rpc( ctx, msg, idx, &peer, addr_b );

  /* The CI table must reflect the new address. */
  FD_TEST( ctx->gossip.ci_table[ idx ].addr.l==addr_b.l );

  /* The selector must have evicted the peer so that
     fd_sspeer_selector_best cannot return a stale addr_a entry. */
  FD_TEST( 0UL==fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector ) );
  fd_sspeer_t best = fd_sspeer_selector_best( ctx->selector, 0, FD_SSPEER_SLOT_UNKNOWN, 0UL );
  FD_TEST( best.score==FD_SSPEER_SCORE_INVALID );

  /* Clean up ssping state so the shared instance can be reused.
     Two references exist: one from the test setup and one from the
     production code (refcnt balance for the CI table entry). */
  FD_TEST( !fd_ssping_remove( ctx->ssping, addr_b ) );
  FD_TEST( fd_ssping_is_invalidated( ctx->ssping, addr_b ) );
  FD_TEST( fd_ssping_remove( ctx->ssping, addr_b ) );

  free( scratch );
}

static void
test_contact_info_public_to_invalid_update( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_snapct_tile_t * ctx;
  setup_full_snapct( scratch, ssping, &ctx, msg );

  ulong const idx = 5UL;
  fd_pubkey_t   peer = test_pubkey( 0x77 );
  fd_ip4_port_t pub  = test_addr( 0x01020304 /* 1.2.3.4 */, 8899 );

  /* First gossip refresh: public address is accepted. */
  send_contact_info_with_rpc( ctx, msg, idx, &peer, pub );
  FD_TEST( ctx->gossip.ci_table[ idx ].addr.l==pub.l );
  FD_TEST( 1UL==fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector ) );

  /* Second gossip refresh: peer now advertises a private address. */
  fd_ip4_port_t private = test_addr( 0xC0A80001 /* 192.168.0.1 */, 8899 );
  send_contact_info_with_rpc( ctx, msg, idx, &peer, private );

  /* The address should be zeroed and the peer removed from the
     selector.  ssping should have removed the old public address. */
  FD_TEST( ctx->gossip.ci_table[ idx ].addr.l==0UL );
  FD_TEST( 0UL==fd_sspeer_selector_peer_map_by_key_ele_cnt( ctx->selector ) );

  free( scratch );
}

static void
test_start_after_init_acks( void ) {
  void *            scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx     = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );
  gossip_ci_entry_t * ci_table = aligned_alloc( alignof(gossip_ci_entry_t), sizeof(gossip_ci_entry_t)*GOSSIP_PEERS_MAX ); FD_TEST( ci_table );
  void * ci_map = aligned_alloc( gossip_ci_map_align(), gossip_ci_map_footprint( gossip_ci_map_chain_cnt_est( GOSSIP_PEERS_MAX ) ) ); FD_TEST( ci_map );
  for( int source=0; source<3; source++ ) for( int file=0; file<2; file++ ) {
    for( int full=0; full<2; full++ ) {
      fd_memset( ctx, 0, sizeof(*ctx) );
      test_ctx_wake_init( ctx );
      ctx->selector      = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
      fd_memset( ci_table, 0, sizeof(gossip_ci_entry_t)*GOSSIP_PEERS_MAX );
      ctx->gossip.ci_table = ci_table;
      ctx->gossip.ci_map   = gossip_ci_map_join( gossip_ci_map_new( ci_map, gossip_ci_map_chain_cnt_est( GOSSIP_PEERS_MAX ), TEST_GOSSIP_CI_SEED ) );
      ctx->state         = file ? (full ? FD_SNAPCT_STATE_READING_FULL_FILE : FD_SNAPCT_STATE_READING_INCREMENTAL_FILE)
                                : (full ? FD_SNAPCT_STATE_READING_FULL_HTTP : FD_SNAPCT_STATE_READING_INCREMENTAL_HTTP);
      ctx->flush_ack_cnt = 9;
      ctx->out_ld.mem    = (fd_wksp_t *)output;
      ctx->out_ld.wmark  = 128UL;

      test_output      = output;
      test_publish_cnt = 0UL;

      /* Exercise INIT serialization without creating a download output
         file. */
      init_load( ctx, NULL, full, 1 );
      FD_TEST( test_publish_cnt==1UL && test_publish_sz==sizeof(fd_ssctrl_init_t) );
      ulong           init_chunk = test_publish_chunk;
      fd_ssctrl_init_t saved_init = *(fd_ssctrl_init_t *)output;
      /* Committing an incremental source also queues an expected slot,
         drained by the first after_credit. */
      ulong pre_start_cnt = full ? 1UL : 2UL;
      ctx->peer.addr                    = test_addr( 0x7f000001U, 8899 );
      ctx->peer.incr_hash[ 0 ]             = 1;
      ctx->predicted_incremental.full_slot = 100UL;
      ctx->predicted_incremental.slot      = 200UL;
      ctx->resolved_servers_cnt          = 2UL;
      ctx->resolved_servers[ 0 ].addr     = ctx->peer.addr;
      ctx->resolved_servers[ 0 ].is_https = 0;
      fd_cstr_ncpy( ctx->resolved_servers[ 0 ].hostname, "alpha.example", FD_FQDN_BUF_MAX );
      ctx->resolved_servers[ 1 ].addr     = ctx->peer.addr;
      ctx->resolved_servers[ 1 ].is_https = 1;
      fd_cstr_ncpy( ctx->resolved_servers[ 1 ].hostname, "beta.example", FD_FQDN_BUF_MAX );
      ctx->peer.key.is_url = source!=0;
      if( source ) {
        ctx->peer.key.url.resolved_addr = ctx->peer.addr;
        fd_cstr_ncpy( ctx->peer.key.url.hostname, source==1 ? "alpha.example" : "beta.example", FD_FQDN_BUF_MAX );
      }
      /* The file init_load above cleared the name an HTTP one sets. */
      if( !file && full ) strcpy( ctx->http_full_snapshot_name, "snapshot.tar.bz2" );
      ulong sig  = full ? FD_SNAPSHOT_MSG_CTRL_INIT_FULL : FD_SNAPSHOT_MSG_CTRL_INIT_INCR;
      int   busy = 0;
      for( int ack=0; ack<ctx->flush_ack_cnt; ack++ ) {
        after_credit( ctx, NULL, NULL, &busy );
        FD_TEST( !ctx->start_sent && test_publish_cnt==pre_start_cnt );
        if( !ack ) snapld_frag( ctx, sig, 0UL, 0UL, NULL );
        else       ctrl_ack_frag( ctx, sig );
      }
      after_credit( ctx, NULL, NULL, &busy );
      FD_TEST( ctx->start_sent && test_publish_cnt==pre_start_cnt+1UL );
      FD_TEST( test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START );
      FD_TEST( test_publish_sz==(file ? 0UL : sizeof(fd_ssctrl_start_t)) );
      FD_TEST( test_publish_chunk!=init_chunk );
      FD_TEST( !memcmp( output, &saved_init, sizeof(saved_init) ) );
      if( !file ) {
        FD_TEST( test_start.addr.l==ctx->peer.addr.l && test_start.is_https==(source==2) );
        FD_TEST( !strcmp( test_start.hostname, source==0 ? "" : source==1 ? "alpha.example" : "beta.example" ) );
        if( full ) {
          FD_TEST( !strcmp( test_start.path, "/snapshot.tar.bz2" ) );
        } else {
          /* The incremental is asked for by name, which is also the
             name the downloaded file gets. */
          char hash_b58[ FD_BASE58_ENCODED_32_SZ ];
          fd_base58_encode_32( ctx->peer.incr_hash, NULL, hash_b58 );
          char expected[ PATH_MAX ];
          FD_TEST( fd_cstr_printf_check( expected, PATH_MAX, NULL, "/incremental-snapshot-100-200-%s.tar.zst", hash_b58 ) );
          FD_TEST( !strcmp( test_start.path, expected ) );
          FD_TEST( !strcmp( ctx->http_incr_snapshot_name, expected+1 ) );
        }
        FD_TEST( test_start.path_len==strlen( test_start.path ) );
      }
      after_credit( ctx, NULL, NULL, &busy );
      FD_TEST( test_publish_cnt==pre_start_cnt+1UL );
    }
  }
  free( ci_map );
  free( ci_table );
  free( sel );
  free( scratch );
}

/* Once no peer offers an incremental on our full any more, the newest
   one seen on it is still used.  One remembered on a different full
   is not. */

static void
test_best_incremental_peer( fd_ssping_t * ssping ) {
  static struct {
    char const * name;
    int          live;            /* a peer offers (100, 200) now */
    ulong        remembered_full; /* full slot of the remembered peer */
    ulong        expect_incr;     /* incremental slot picked, or none */
  } const cases[] = {
    { "live peer wins",             1, 100UL,     200UL     },
    { "remembered on our full",     0, 100UL,     150UL     },
    { "remembered on another full", 0, 50UL,      ULONG_MAX },
    { "nothing remembered",         0, ULONG_MAX, ULONG_MAX },
  };

  fd_snapct_tile_t ctx[1];
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );
  fd_ip4_port_t remembered_addr = test_addr( 0x0A000001U, 8899 );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    fd_memset( ctx, 0, sizeof(*ctx) );
    test_ctx_wake_init( ctx );
    ctx->ssping   = ssping;
    ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
    FD_TEST( ctx->selector );

    if( cases[ i ].live ) {
      fd_sspeer_key_t key  = test_key( 0xC0 );
      fd_ip4_port_t   addr = test_addr( 0x0C0D0E0FU, 9900 );
      fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL, 100UL, 200UL, NULL, NULL );
      fd_sspeer_selector_process_cluster_slot( ctx->selector );
    }

    ctx->predicted_incremental.full_slot = 100UL;
    if( cases[ i ].remembered_full!=ULONG_MAX ) {
      ctx->predicted_incremental.peer.addr      = remembered_addr;
      ctx->predicted_incremental.peer.full_slot = cases[ i ].remembered_full;
      ctx->predicted_incremental.peer.incr_slot = 150UL;
    }

    fd_sspeer_t best = best_incremental_peer( ctx );
    ulong       incr = best.addr.l ? best.incr_slot : ULONG_MAX;
    if( FD_UNLIKELY( incr!=cases[ i ].expect_incr ) ) {
      FD_LOG_ERR(( "case `%s`: picked incremental slot %lu, expected %lu", cases[ i ].name, incr, cases[ i ].expect_incr ));
    }
    if( incr==150UL ) FD_TEST( best.addr.l==remembered_addr.l );
  }

  /* While waiting for peers, a remembered server on our full ends the
     wait once it is usable again. */
  fd_memset( ctx, 0, sizeof(*ctx) );
  test_ctx_wake_init( ctx );
  ctx->ssping   = ssping;
  ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  ctx->state                                = FD_SNAPCT_STATE_WAITING_FOR_PEERS_INCREMENTAL;
  ctx->deadline_nanos                       = LONG_MAX;
  ctx->download_enabled                     = 1;
  ctx->load_incremental                     = 1;
  ctx->predicted_incremental.full_slot      = 100UL;
  ctx->predicted_incremental.peer.addr      = remembered_addr;
  ctx->predicted_incremental.peer.full_slot = 100UL;
  ctx->predicted_incremental.peer.incr_slot = 150UL;
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL );

  /* A remembered server whose ping timed out is not asked either. */
  fd_memset( ctx, 0, sizeof(*ctx) );
  test_ctx_wake_init( ctx );
  ctx->ssping   = ssping;
  ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  ctx->predicted_incremental.full_slot      = 100UL;
  ctx->predicted_incremental.peer.addr      = remembered_addr;
  ctx->predicted_incremental.peer.full_slot = 100UL;
  ctx->predicted_incremental.peer.incr_slot = 150UL;
  fd_ssping_add( ssping, remembered_addr );
  fd_ssping_invalidate( ssping, remembered_addr, fd_clock_tile_now( ctx->clock ) );
  FD_TEST( !best_incremental_peer( ctx ).addr.l );
  fd_ssping_remove( ssping, remembered_addr );

  free( sel );
  FD_LOG_NOTICE(( "pass: test_best_incremental_peer" ));
}

/* A full that resolves to a newer slot than the one picked moves the
   incremental onto that full.  An incremental keeps the name it was
   requested by. */

static void
test_meta_repins_full( void ) {
  fd_snapct_tile_t ctx[1];
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );
  static uchar meta_mem[ sizeof(fd_ssctrl_meta_t) ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_ssctrl_meta_t * meta = (fd_ssctrl_meta_t *)meta_mem;

  fd_memset( ctx, 0, sizeof(*ctx) );
  test_ctx_wake_init( ctx );
  ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  FD_TEST( ctx->selector );
  ctx->snapld_in_mem = meta_mem;

  /* The server has moved on: it offers (300, 400) now. */
  fd_sspeer_key_t key  = test_key( 0xD0 );
  fd_ip4_port_t   addr = test_addr( 0x0D0E0F10U, 9900 );
  fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL, 300UL, 400UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );

  ctx->state            = FD_SNAPCT_STATE_READING_FULL_HTTP;
  ctx->load_incremental = 1;
  ctx->predicted_incremental.full_slot      = 100UL;
  ctx->predicted_incremental.slot           = 200UL;
  ctx->predicted_incremental.peer.addr      = test_addr( 0x0A000001U, 8899 );
  ctx->predicted_incremental.peer.full_slot = 100UL;
  ctx->predicted_incremental.peer.incr_slot = 200UL;

  /* The full we picked: nothing changes. */
  fd_memset( meta, 0, sizeof(*meta) );
  meta->total_sz      = 1UL;
  meta->resolved_slot = 100UL;
  fd_cstr_ncpy( meta->resolved_name, "snapshot-100-a.tar.zst", PATH_MAX );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( ctx->predicted_incremental.full_slot==100UL );
  FD_TEST( ctx->predicted_incremental.slot==200UL );
  FD_TEST( ctx->predicted_incremental.peer.full_slot==100UL );
  FD_TEST( !strcmp( ctx->http_full_snapshot_name, "snapshot-100-a.tar.zst" ) );

  /* A newer full: the incremental follows it. */
  meta->resolved_slot = 300UL;
  fd_cstr_ncpy( meta->resolved_name, "snapshot-300-b.tar.zst", PATH_MAX );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( ctx->predicted_incremental.full_slot==300UL );
  FD_TEST( ctx->predicted_incremental.slot==400UL );
  FD_TEST( ctx->predicted_incremental.pending==1 );
  FD_TEST( ctx->predicted_incremental.peer.full_slot==300UL && ctx->predicted_incremental.peer.incr_slot==400UL );
  FD_TEST( !strcmp( ctx->http_full_snapshot_name, "snapshot-300-b.tar.zst" ) );

  /* A full nobody offers an incremental on yet: no stale prediction
     is kept, the remembered peer no longer qualifies, and the full's
     own slot is sent as the one to expect. */
  ctx->predicted_incremental.pending = 0;
  test_publish_cnt = 0UL;
  meta->resolved_slot = 500UL;
  fd_cstr_ncpy( meta->resolved_name, "snapshot-500-e.tar.zst", PATH_MAX );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( ctx->predicted_incremental.full_slot==500UL );
  FD_TEST( ctx->predicted_incremental.slot==FD_SSPEER_SLOT_UNKNOWN );
  FD_TEST( ctx->predicted_incremental.pending==0 );
  FD_TEST( !best_incremental_peer( ctx ).addr.l );
  FD_TEST( test_publish_cnt==1UL && test_publish_sig==FD_SSMSG_EXPECTED_SLOT );

  /* The incremental was asked for by name; META does not rename it. */
  ctx->state = FD_SNAPCT_STATE_READING_INCREMENTAL_HTTP;
  fd_cstr_ncpy( ctx->http_incr_snapshot_name, "incremental-snapshot-300-400-c.tar.zst", PATH_MAX );
  meta->resolved_slot = ULONG_MAX;
  fd_cstr_ncpy( meta->resolved_name, "incremental-snapshot-300-500-d.tar.zst", PATH_MAX );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( !strcmp( ctx->http_incr_snapshot_name, "incremental-snapshot-300-400-c.tar.zst" ) );

  free( sel );
  FD_LOG_NOTICE(( "pass: test_meta_repins_full" ));
}

/* When the full finishes and no configured server offers an incremental
   on it any more, the load ends with the full alone.  A remembered
   server, gossip, a WFS target still out of reach, or an incremental on
   disk keep the incremental load. */

static void
test_full_fini_full_only( void ) {
  static struct {
    char const * name;
    int          http;        /* HTTP full, else local file */
    int          live;        /* a server offers (100, 200) now */
    int          remembered;  /* the saved server has (100, 150) */
    int          gossip;
    ulong        wfs_slot;    /* 0: no target */
    ulong        local_incr;  /* incremental on disk, ULONG_MAX: none */
    int          fast_boot;   /* the stream names the incremental */
    int          expect_load_incremental;
  } const cases[] = {
    { "http, nobody offers one",      1, 0, 0, 0, 0UL,   ULONG_MAX, 0, 0 },
    { "file, nobody offers one",      0, 0, 0, 0, 0UL,   ULONG_MAX, 0, 0 },
    { "http, live server",            1, 1, 0, 0, 0UL,   ULONG_MAX, 0, 1 },
    { "http, remembered server",      1, 0, 1, 0, 0UL,   ULONG_MAX, 0, 1 },
    { "http, gossip may still bring", 1, 0, 0, 1, 0UL,   ULONG_MAX, 0, 1 },
    { "http, full short of WFS",      1, 0, 0, 0, 300UL, ULONG_MAX, 0, 1 },
    { "file, incremental on disk",    0, 0, 0, 0, 0UL,   120UL,     0, 1 },
    { "http, fast boot, nobody offers one", 1, 0, 0, 0, 0UL, ULONG_MAX, 1, 1 },
    { "file, fast boot, nobody offers one", 0, 0, 0, 0, 0UL, ULONG_MAX, 1, 1 },
  };

  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    fd_memset( ctx, 0, sizeof(*ctx) );
    test_ctx_wake_init( ctx );
    ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
    FD_TEST( ctx->selector );
    if( cases[ i ].live ) {
      fd_sspeer_key_t key  = test_key( (uchar)(0xF0+i) );
      fd_ip4_port_t   addr = test_addr( 0x0F0E0D00U+(uint)i, 9900 );
      fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL, 100UL, 200UL, NULL, NULL );
      fd_sspeer_selector_process_cluster_slot( ctx->selector );
    }
    if( cases[ i ].remembered ) {
      ctx->predicted_incremental.peer.addr      = test_addr( 0x0A000001U, 8899 );
      ctx->predicted_incremental.peer.full_slot = 100UL;
      ctx->predicted_incremental.peer.incr_slot = 150UL;
    }

    ctx->state             = cases[ i ].http ? FD_SNAPCT_STATE_FLUSHING_FULL_HTTP_FINI : FD_SNAPCT_STATE_FLUSHING_FULL_FILE_FINI;
    ctx->gossip_enabled    = cases[ i ].gossip;
    ctx->download_enabled  = 1;
    ctx->load_incremental  = 1;
    ctx->wfs_is_configured = cases[ i ].wfs_slot!=0UL;
    ctx->config.wfs_slot   = cases[ i ].wfs_slot;
    ctx->config.fast_boot  = cases[ i ].fast_boot;
    ctx->predicted_incremental.full_slot    = cases[ i ].fast_boot ? FD_SSPEER_SLOT_UNKNOWN : 100UL;
    ctx->predicted_incremental.slot         = FD_SSPEER_SLOT_UNKNOWN;
    ctx->local_in.full_snapshot_slot        = cases[ i ].http ? ULONG_MAX : 100UL;
    ctx->local_in.incremental_snapshot_slot = cases[ i ].local_incr;
    ctx->out_ld.mem   = (fd_wksp_t *)output;
    ctx->out_ld.wmark = 128UL;
    test_output       = output;
    test_publish_cnt  = 0UL;

    int busy = 0;
    after_credit( ctx, NULL, NULL, &busy );

    if( FD_UNLIKELY( ctx->load_incremental!=cases[ i ].expect_load_incremental ) ) {
      FD_LOG_ERR(( "case `%s`: load_incremental %i, expected %i", cases[ i ].name, ctx->load_incremental, cases[ i ].expect_load_incremental ));
    }
    FD_TEST( test_publish_sig==(ctx->load_incremental ? FD_SNAPSHOT_MSG_CTRL_NEXT : FD_SNAPSHOT_MSG_CTRL_DONE) );
    FD_TEST( ctx->state==(cases[ i ].http ? FD_SNAPCT_STATE_FLUSHING_FULL_HTTP_DONE : FD_SNAPCT_STATE_FLUSHING_FULL_FILE_DONE) );
  }

  free( sel );
  free( scratch );
  FD_LOG_NOTICE(( "pass: test_full_fini_full_only" ));
}

static void
test_incr_use_local( void ) {
  static struct {
    char const * name;
    int          wfs_is_configured;
    ulong        wfs_slot;
    uint         age;
    ulong        local_slot;
    ulong        fetch_slot;
    int          expected;
  } const cases[] = {
    /* the local incremental has to exist */
    { "no local",                 0, 0UL,    100U,  ULONG_MAX, 1000UL,    0 },
    { "no local and no fetch",    0, 0UL,    100U,  ULONG_MAX, ULONG_MAX, 0 },

    /* nothing to download: whatever is on disk wins, at any age */
    { "no fetch",                 0, 0UL,    100U,  1000UL,    ULONG_MAX, 1 },
    { "no fetch, ancient local",  0, 0UL,    0U,    1UL,       ULONG_MAX, 1 },

    /* age budget */
    { "local ahead of fetch",     0, 0UL,    100U,  1200UL,    1000UL,    1 },
    { "local level with fetch",   0, 0UL,    100U,  1000UL,    1000UL,    1 },
    { "local on the age limit",   0, 0UL,    100U,  900UL,     1000UL,    1 },
    { "local past the age limit", 0, 0UL,    100U,  899UL,     1000UL,    0 },
    { "age budget saturates",     0, 0UL,    5000U, 10UL,      1000UL,    1 },

    /* A local incremental below the floor is never a candidate: it
       cannot be the boot, so it loses even when nothing can replace
       it. */
    { "wfs both reach",           1, 1200UL, 1000U, 1250UL,    1300UL,    1 },
    { "wfs neither reaches",      1, 1200UL, 1000U, 1000UL,    1100UL,    0 },
    { "wfs local on the target",  1, 1200UL, 1000U, 1200UL,    1300UL,    1 },
    { "wfs local short",          1, 1200UL, 1000U, 1000UL,    1300UL,    0 },
    { "wfs short, nothing to get",1, 1200UL, 1000U, 1000UL,    ULONG_MAX, 0 },
    { "wfs off, same as short",   0, 1200UL, 1000U, 1000UL,    1300UL,    1 },
    { "wfs short and too old",    1, 1200UL, 100U,  1000UL,    1300UL,    0 },
  };

  fd_snapct_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    ctx->wfs_is_configured                        = cases[ i ].wfs_is_configured;
    ctx->config.wfs_slot                          = cases[ i ].wfs_slot;
    ctx->config.sources.max_local_incremental_age = cases[ i ].age;

    int actual = incr_use_local( ctx, cases[ i ].local_slot, cases[ i ].fetch_slot );
    if( FD_UNLIKELY( actual!=cases[ i ].expected ) ) {
      FD_LOG_ERR(( "incr_use_local case `%s` (local %lu fetch %lu) returned %i, expected %i",
                   cases[ i ].name, cases[ i ].local_slot, cases[ i ].fetch_slot, actual, cases[ i ].expected ));
    }
  }
}

static void
test_wfs_short_of_target( void ) {
  static struct {
    char const * name;
    int          wfs_is_configured;
    ulong        wfs_slot;
    ulong        full_slot;
    int          expected;
  } const cases[] = {
    /* WFS off: no candidate ever needs an incremental to reach a
       target that does not exist */
    { "wfs off, full behind",   0, 1200UL, 1000UL,    0 },
    { "wfs off, no full",       0, 1200UL, ULONG_MAX, 0 },

    /* a candidate short of the target needs the incremental */
    { "full short",             1, 1200UL, 1000UL,    1 },
    { "full one short",         1, 1200UL, 1199UL,    1 },

    /* on or past the target it does not */
    { "full on the target",     1, 1200UL, 1200UL,    0 },
    { "full past the target",   1, 1200UL, 1300UL,    0 },

    /* a candidate that does not exist is never short: ULONG_MAX must
       not read as slot zero */
    { "no full",                1, 1200UL, ULONG_MAX, 0 },
  };

  fd_snapct_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_snapct_tile_t) );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    ctx->wfs_is_configured = cases[ i ].wfs_is_configured;
    ctx->config.wfs_slot   = cases[ i ].wfs_slot;

    int actual = wfs_short_of_target( ctx, cases[ i ].full_slot );
    if( FD_UNLIKELY( actual!=cases[ i ].expected ) ) {
      FD_LOG_ERR(( "wfs_short_of_target case `%s` (full %lu target %lu) returned %i, expected %i",
                   cases[ i ].name, cases[ i ].full_slot, cases[ i ].wfs_slot, actual, cases[ i ].expected ));
    }
  }
}

static void
test_snapct_needs_incr( void ) {
  fd_topo_tile_t tile[1];
  memset( tile, 0, sizeof(fd_topo_tile_t) );

  /* incremental_snapshots=0, WFS disabled (all zeros) -> returns 0 */
  tile->snapct.incremental_snapshots = 0;
  tile->snapct.wfs_slot              = 0UL;
  tile->snapct.wfs_hash_is_zero      = 1;
  tile->snapct.wfs_shred_version     = 0;
  FD_TEST( snapct_needs_incr( tile )==0 );

  /* incremental_snapshots=1, WFS disabled -> returns 1 */
  tile->snapct.incremental_snapshots = 1;
  tile->snapct.wfs_slot              = 0UL;
  tile->snapct.wfs_hash_is_zero      = 1;
  tile->snapct.wfs_shred_version     = 0;
  FD_TEST( snapct_needs_incr( tile )==1 );

  /* incremental_snapshots=0, WFS fully configured -> returns 1 */
  tile->snapct.incremental_snapshots = 0;
  tile->snapct.wfs_slot              = 100UL;
  tile->snapct.wfs_hash_is_zero      = 0;
  tile->snapct.wfs_shred_version     = 1234;
  FD_TEST( snapct_needs_incr( tile )==1 );

  /* incremental_snapshots=1, WFS fully configured -> returns 1 */
  tile->snapct.incremental_snapshots = 1;
  tile->snapct.wfs_slot              = 100UL;
  tile->snapct.wfs_hash_is_zero      = 0;
  tile->snapct.wfs_shred_version     = 1234;
  FD_TEST( snapct_needs_incr( tile )==1 );

  /* WFS partially configured: slot missing -> returns 0 */
  tile->snapct.incremental_snapshots = 0;
  tile->snapct.wfs_slot              = 0UL;
  tile->snapct.wfs_hash_is_zero      = 0;
  tile->snapct.wfs_shred_version     = 1234;
  FD_TEST( snapct_needs_incr( tile )==0 );

  /* WFS partially configured: hash missing -> returns 0 */
  tile->snapct.incremental_snapshots = 0;
  tile->snapct.wfs_slot              = 100UL;
  tile->snapct.wfs_hash_is_zero      = 1;
  tile->snapct.wfs_shred_version     = 1234;
  FD_TEST( snapct_needs_incr( tile )==0 );

  /* WFS partially configured: shred_version missing -> returns 0 */
  tile->snapct.incremental_snapshots = 0;
  tile->snapct.wfs_slot              = 100UL;
  tile->snapct.wfs_hash_is_zero      = 0;
  tile->snapct.wfs_shred_version     = 0;
  FD_TEST( snapct_needs_incr( tile )==0 );
}

static void
test_wfs_init_no_download( void ) {
  static struct {
    char const * name;
    int          wfs_is_configured;
    ulong        wfs_slot;
    int          cfg_incremental;
    ulong        full_slot;
    ulong        incr_slot;
    int          expected_load_incremental;
    int          expect_abort;
  } const cases[] = {
    /* the full falls short, the incremental on disk lifts it */
    { "wfs auto-enables for a short full", 1, 200UL, 0, 100UL,     200UL,     1, 0 },
    /* the full already reaches the target, so the config flag stands */
    { "wfs leaves a sufficient full",      1, 200UL, 0, 200UL,     ULONG_MAX, 0, 0 },
    /* without WFS a short full is not WFS's business */
    { "no wfs, no auto-enable",            0, 200UL, 0, 100UL,     200UL,     0, 0 },
    /* asked for an incremental, none on disk, nothing to download */
    { "disabled when none on disk",        0, 0UL,   1, 100UL,     ULONG_MAX, 0, 0 },
    /* nothing on disk reaches the target and nothing can be fetched:
       fail now rather than after loading the full */
    { "short with no way to lift it",      1, 200UL, 0, 100UL,     ULONG_MAX, 0, 1 },
  };

  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    fd_memset( ctx, 0, sizeof(*ctx) );
    test_ctx_wake_init( ctx );
    ctx->selector          = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
    ctx->state             = FD_SNAPCT_STATE_INIT;
    ctx->download_enabled  = 0;
    ctx->wfs_is_configured = cases[ i ].wfs_is_configured;
    ctx->config.wfs_slot   = cases[ i ].wfs_slot;
    ctx->load_incremental  = cases[ i ].cfg_incremental;
    ctx->local_in.full_snapshot_slot        = cases[ i ].full_slot;
    ctx->local_in.incremental_snapshot_slot = cases[ i ].incr_slot;
    ctx->out_ld.mem   = (fd_wksp_t *)output;
    ctx->out_ld.wmark = 128UL;
    test_output       = output;

    int busy = 0;
    if( cases[ i ].expect_abort ) {
      pid_t pid = fork();
      FD_TEST( pid>=0 );
      if( !pid ) {
        after_credit( ctx, NULL, NULL, &busy );
        _exit( 0 );
      }
      int status;
      FD_TEST( waitpid( pid, &status, 0 )==pid );
      if( FD_UNLIKELY( !WIFEXITED( status ) || WEXITSTATUS( status )!=1 ) ) {
        FD_LOG_ERR(( "case `%s`: expected a fatal exit", cases[ i ].name ));
      }
      continue;
    }
    after_credit( ctx, NULL, NULL, &busy );

    if( FD_UNLIKELY( ctx->load_incremental!=cases[ i ].expected_load_incremental ) ) {
      FD_LOG_ERR(( "case `%s`: load_incremental %i, expected %i",
                   cases[ i ].name, ctx->load_incremental, cases[ i ].expected_load_incremental ));
    }
    /* Whatever the verdict, INIT hands off to the full file read. */
    FD_TEST( ctx->state==FD_SNAPCT_STATE_READING_FULL_FILE );
    FD_TEST( ctx->predicted_incremental.full_slot==cases[ i ].full_slot );
  }

  free( sel );
  free( scratch );
  FD_LOG_NOTICE(( "pass: test_wfs_init_no_download" ));
}

static void
test_flushing_full_file_done_incremental_source( void ) {
  static struct {
    char const * name;
    int          download_enabled;
    ulong        peer_incr_slot; /* ULONG_MAX: no peer offers one   */
    ulong        local_incr_slot;/* ULONG_MAX: none on disk         */
    uint         age;
    int          expected_state;
  } const cases[] = {
    /* nothing can replace it, so whatever is on disk wins */
    { "no download, local on disk",   0, ULONG_MAX, 200UL,     50U, FD_SNAPCT_STATE_READING_INCREMENTAL_FILE      },
    /* a peer to weigh against, and the local one is recent enough */
    { "peer offers, local fresh",     1, 210UL,     200UL,     50U, FD_SNAPCT_STATE_READING_INCREMENTAL_FILE      },
    { "peer offers, local too old",   1, 400UL,     200UL,     50U, FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL  },
    /* no peer offers one on this full yet: use what is on disk
       rather than wait out the peer timeout and abort */
    { "no peer yet, use local",       1, ULONG_MAX, 200UL,     50U, FD_SNAPCT_STATE_READING_INCREMENTAL_FILE      },
    { "no local on disk",             1, 210UL,     ULONG_MAX, 50U, FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL  },
  };

  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    fd_memset( ctx, 0, sizeof(*ctx) );
    test_ctx_wake_init( ctx );
    ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
    FD_TEST( ctx->selector );

    if( cases[ i ].peer_incr_slot!=ULONG_MAX ) {
      fd_sspeer_key_t key  = test_key( (uchar)(0xC0+i) );
      fd_ip4_port_t   addr = test_addr( 0x0A0B0C00U+(uint)i, 9900 );
      fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL, 100UL, cases[ i ].peer_incr_slot, NULL, NULL );
      fd_sspeer_selector_process_cluster_slot( ctx->selector );
    }

    ctx->state            = FD_SNAPCT_STATE_FLUSHING_FULL_FILE_DONE;
    ctx->load_incremental = 1;
    ctx->download_enabled = cases[ i ].download_enabled;
    ctx->config.sources.max_local_incremental_age = cases[ i ].age;
    ctx->predicted_incremental.full_slot    = 100UL;
    ctx->local_in.full_snapshot_slot        = 100UL;
    ctx->local_in.incremental_snapshot_slot = cases[ i ].local_incr_slot;
    ctx->out_ld.mem   = (fd_wksp_t *)output;
    ctx->out_ld.wmark = 128UL;
    test_output       = output;

    int busy = 0;
    after_credit( ctx, NULL, NULL, &busy );

    if( FD_UNLIKELY( ctx->state!=cases[ i ].expected_state ) ) {
      FD_LOG_ERR(( "case `%s`: state %i, expected %i",
                   cases[ i ].name, ctx->state, cases[ i ].expected_state ));
    }
  }

  free( sel );
  free( scratch );
  FD_LOG_NOTICE(( "pass: test_flushing_full_file_done_incremental_source" ));
}

static void
test_incremental_failure_no_peer( void ) {
  static struct {
    char const * name;
    int          state;
    int          download_enabled;
    uint         num_retries;
    long         deadline_nanos;
    int          expected_state; /* -1: fatal exit */
  } const cases[] = {
    { "file reset retries",              FD_SNAPCT_STATE_FLUSHING_INCREMENTAL_FILE_RESET, 1, 0U, 0L,       FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL  },
    { "http reset retries",              FD_SNAPCT_STATE_FLUSHING_INCREMENTAL_HTTP_RESET, 1, 0U, 0L,       FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL  },
    { "file reset without download",     FD_SNAPCT_STATE_FLUSHING_INCREMENTAL_FILE_RESET, 0, 0U, 0L,       -1                                            },
    { "reset at the retry limit",        FD_SNAPCT_STATE_FLUSHING_INCREMENTAL_HTTP_RESET, 1, 5U, 0L,       -1                                            },
    { "no peer waits",                   FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL,    1, 0U, 0L,       FD_SNAPCT_STATE_WAITING_FOR_PEERS_INCREMENTAL },
    { "no peer without download",        FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL,    0, 0U, 0L,       -1                                            },
    { "waiting before the deadline",     FD_SNAPCT_STATE_WAITING_FOR_PEERS_INCREMENTAL,   1, 0U, LONG_MAX, FD_SNAPCT_STATE_WAITING_FOR_PEERS_INCREMENTAL },
    { "waiting past the deadline",       FD_SNAPCT_STATE_WAITING_FOR_PEERS_INCREMENTAL,   1, 0U, 0L,       -1                                            },
  };

  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    fd_memset( ctx, 0, sizeof(*ctx) );
    test_ctx_wake_init( ctx );
    ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
    FD_TEST( ctx->selector );

    ctx->state                               = cases[ i ].state;
    ctx->download_enabled                    = cases[ i ].download_enabled;
    ctx->load_incremental                    = 1;
    ctx->deadline_nanos                      = cases[ i ].deadline_nanos;
    ctx->config.max_retry_abort              = 5U;
    ctx->config.wait_for_peers_timeout_nanos = 30L*1000L*1000L*1000L;
    ctx->metrics.incremental.num_retries     = cases[ i ].num_retries;
    ctx->predicted_incremental.full_slot     = 100UL;
    ctx->predicted_incremental.committed     = 1;
    ctx->local_in.full_snapshot_slot         = 100UL;
    ctx->local_in.incremental_snapshot_slot  = 200UL;
    fd_cstr_ncpy( ctx->local_in.incremental_snapshot_path, "/snapshots/incremental-snapshot-100-200.tar.zst", PATH_MAX );

    int busy = 0;
    if( cases[ i ].expected_state==-1 ) {
      pid_t pid = fork();
      FD_TEST( pid>=0 );
      if( !pid ) {
        after_credit( ctx, NULL, NULL, &busy );
        _exit( 0 );
      }
      int status;
      FD_TEST( waitpid( pid, &status, 0 )==pid );
      if( FD_UNLIKELY( !WIFEXITED( status ) || WEXITSTATUS( status )!=1 ) ) {
        FD_LOG_ERR(( "case `%s`: expected a fatal exit", cases[ i ].name ));
      }
      continue;
    }

    long now = fd_clock_tile_now( ctx->clock );
    after_credit( ctx, NULL, NULL, &busy );

    if( FD_UNLIKELY( ctx->state!=cases[ i ].expected_state ) ) {
      FD_LOG_ERR(( "case `%s`: state %i, expected %i", cases[ i ].name, ctx->state, cases[ i ].expected_state ));
    }
    switch( cases[ i ].state ) {
    case FD_SNAPCT_STATE_FLUSHING_INCREMENTAL_FILE_RESET:
    case FD_SNAPCT_STATE_FLUSHING_INCREMENTAL_HTTP_RESET: {
      int file = cases[ i ].state==FD_SNAPCT_STATE_FLUSHING_INCREMENTAL_FILE_RESET;
      FD_TEST( ctx->metrics.incremental.num_retries==cases[ i ].num_retries+1U );
      FD_TEST( !ctx->predicted_incremental.committed );
      /* Only a failed local file stops being a candidate. */
      FD_TEST( ctx->local_in.incremental_snapshot_slot==( file ? ULONG_MAX : 200UL ) );
      break;
    }
    case FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL:
      FD_TEST( ctx->deadline_nanos>=now+ctx->config.wait_for_peers_timeout_nanos );
      break;
    default:
      break;
    }
  }

  free( sel );
  free( scratch );
  FD_LOG_NOTICE(( "pass: test_incremental_failure_no_peer" ));
}

static void
test_flushing_full_file_done_wfs_floor( void ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );

  fd_memset( ctx, 0, sizeof(*ctx) );
  test_ctx_wake_init( ctx );
  ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
  FD_TEST( ctx->selector );

  fd_sspeer_key_t fast_short_key   = test_key( 0xA0 );
  fd_sspeer_key_t slow_bridge_key  = test_key( 0xA1 );
  fd_ip4_port_t   fast_short_addr  = test_addr( 0x0E0F0A01U, 9900 );
  fd_ip4_port_t   slow_bridge_addr = test_addr( 0x0E0F0A02U, 9901 );

  fd_sspeer_selector_add( ctx->selector, &fast_short_key,  fast_short_addr,   1UL*1000UL*1000UL, 100UL, 290UL, NULL, NULL );
  fd_sspeer_selector_add( ctx->selector, &slow_bridge_key, slow_bridge_addr, 10UL*1000UL*1000UL, 100UL, 400UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );

  FD_TEST( fd_sspeer_selector_best( ctx->selector, 1, 100UL, 0UL ).addr.l==fast_short_addr.l );

  ctx->state            = FD_SNAPCT_STATE_FLUSHING_FULL_FILE_DONE;
  ctx->load_incremental = 1;
  ctx->download_enabled = 1;
  ctx->gossip_enabled   = 1;
  ctx->wfs_is_configured = 1;
  ctx->config.wfs_slot   = 300UL;
  ctx->config.sources.max_local_incremental_age = 50U;
  ctx->predicted_incremental.full_slot    = 100UL;
  ctx->local_in.full_snapshot_slot        = 100UL;
  ctx->local_in.incremental_snapshot_slot = 300UL;
  ctx->out_ld.mem   = (fd_wksp_t *)output;
  ctx->out_ld.wmark = 128UL;
  test_output       = output;

  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );

  FD_TEST( ctx->state==FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL );

  free( sel );
  free( scratch );
  FD_LOG_NOTICE(( "pass: test_flushing_full_file_done_wfs_floor" ));
}

static void
test_incremental_selection_wfs_floor( void ) {
  static struct {
    char const * name;
    int          state;
    long         deadline_nanos;
    int          expected_state;
  } const cases[] = {
    { "collecting refuses a short incr", FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL,  0L,       FD_SNAPCT_STATE_WAITING_FOR_PEERS_INCREMENTAL },
    { "waiting refuses a short incr",    FD_SNAPCT_STATE_WAITING_FOR_PEERS_INCREMENTAL, LONG_MAX, FD_SNAPCT_STATE_WAITING_FOR_PEERS_INCREMENTAL },
    { "http done refuses a short incr",  FD_SNAPCT_STATE_FLUSHING_FULL_HTTP_DONE,       0L,       FD_SNAPCT_STATE_COLLECTING_PEERS_INCREMENTAL  },
  };

  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    fd_memset( ctx, 0, sizeof(*ctx) );
    test_ctx_wake_init( ctx );
    ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
    FD_TEST( ctx->selector );

    fd_sspeer_key_t key  = test_key( (uchar)(0xB0+i) );
    fd_ip4_port_t   addr = test_addr( 0x0D0E0F00U+(uint)i, 9900 );
    fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL, 100UL, 200UL, NULL, NULL );
    fd_sspeer_selector_process_cluster_slot( ctx->selector );

    ctx->state             = cases[ i ].state;
    ctx->deadline_nanos    = cases[ i ].deadline_nanos;
    ctx->gossip_enabled    = 0; /* servers only: must wait, not abort */
    ctx->download_enabled  = 1;
    ctx->load_incremental  = 1;
    ctx->wfs_is_configured = 1;
    ctx->config.wfs_slot   = 300UL;
    ctx->config.wait_for_peers_timeout_nanos = 30L*1000L*1000L*1000L;
    ctx->predicted_incremental.full_slot     = 100UL;
    ctx->predicted_incremental.slot          = FD_SSPEER_SLOT_UNKNOWN;
    ctx->local_in.full_snapshot_slot         = ULONG_MAX;
    ctx->local_in.incremental_snapshot_slot  = ULONG_MAX;
    ctx->local_out.full_snapshot_fd          = -1;
    ctx->out_ld.mem   = (fd_wksp_t *)output;
    ctx->out_ld.wmark = 128UL;
    test_output       = output;

    int busy = 0;
    after_credit( ctx, NULL, NULL, &busy );

    if( FD_UNLIKELY( ctx->state!=cases[ i ].expected_state ) ) {
      FD_LOG_ERR(( "case `%s`: state %i, expected %i",
                   cases[ i ].name, ctx->state, cases[ i ].expected_state ));
    }
    FD_TEST( ctx->predicted_incremental.slot==FD_SSPEER_SLOT_UNKNOWN );
  }

  free( sel );
  free( scratch );
  FD_LOG_NOTICE(( "pass: test_incremental_selection_wfs_floor" ));
}

static void
test_collecting_peers_wfs_selection( void ) {
  static struct {
    char const * name;
    int          wfs_is_configured;
    ulong        wfs_slot;
    ulong        local_full_slot;
    ulong        peer_full_slot;
    ulong        peer_incr_slot;      /* ULONG_MAX: peer serves no incremental   */
    ulong        slow_peer_full_slot; /* higher latency peer; ULONG_MAX: absent  */
    ulong        slow_peer_incr_slot;
    uint         age;
    int          expected_load_incremental;
    int          expected_state;
    ulong        expected_predicted_slot; /* UNKNOWN: no incremental was picked */
  } const cases[] = {
    /* both fulls fall short, so an incremental is mandatory and the
       load stays armed waiting for a peer that bridges the gap */
    { "wfs arms incremental for short fulls", 1, 300UL, 100UL, 150UL, ULONG_MAX, ULONG_MAX, ULONG_MAX, 1000U, 1, FD_SNAPCT_STATE_READING_FULL_FILE, FD_SSPEER_SLOT_UNKNOWN },
    /* a peer whose incremental bridges the short full is usable */
    { "wfs takes a peer that bridges",        1, 300UL, 100UL, 100UL, 350UL,     ULONG_MAX, ULONG_MAX, 1000U, 1, FD_SNAPCT_STATE_READING_FULL_FILE, 350UL                  },
    /* an incremental that pairs with the local full but lands short of
       S is no better than the full alone: it must not be predicted */
    { "wfs ignores a short incremental",      1, 300UL, 100UL, 100UL, 200UL,     ULONG_MAX, ULONG_MAX, 1000U, 1, FD_SNAPCT_STATE_READING_FULL_FILE, FD_SSPEER_SLOT_UNKNOWN },
    /* likewise on the downloadable full: counting a short incremental
       would inflate its effective slot and evict a usable local full */
    { "wfs ignores a short incr on download", 1, 300UL, 200UL, 240UL, 280UL,     ULONG_MAX, ULONG_MAX,   50U, 1, FD_SNAPCT_STATE_READING_FULL_FILE, FD_SSPEER_SLOT_UNKNOWN },
    /* a local exactly at S reaches it, so nothing is auto-enabled and
       the local snapshot is not discarded as short */
    { "wfs keeps a local exactly at S",       1, 300UL, 300UL, 310UL, ULONG_MAX, ULONG_MAX, ULONG_MAX, 1000U, 0, FD_SNAPCT_STATE_READING_FULL_FILE, FD_SSPEER_SLOT_UNKNOWN },
    /* without wfs the age budget alone decides */
    { "no wfs, local within budget",          0, 0UL,   400UL, 410UL, ULONG_MAX, ULONG_MAX, ULONG_MAX, 1000U, 0, FD_SNAPCT_STATE_READING_FULL_FILE, FD_SSPEER_SLOT_UNKNOWN },
 /* the faster peer falls short of S and the slower one reaches it:
       the floor, not the score, must decide which full is weighed */
    { "wfs prefers a reaching peer",          1, 300UL, 300UL, 290UL, ULONG_MAX, 300UL,     400UL,       20U, 0, FD_SNAPCT_STATE_READING_FULL_FILE, FD_SSPEER_SLOT_UNKNOWN },
  };

  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  fd_snapct_tile_t * ctx = scratch;
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  void * sel = aligned_alloc( fd_sspeer_selector_align(), fd_sspeer_selector_footprint( TOTAL_PEERS_MAX ) ); FD_TEST( sel );

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    fd_memset( ctx, 0, sizeof(*ctx) );
    test_ctx_wake_init( ctx );
    ctx->selector = fd_sspeer_selector_join( fd_sspeer_selector_new( sel, TOTAL_PEERS_MAX, TEST_SELECTOR_SEED ) );
    FD_TEST( ctx->selector );

    fd_sspeer_key_t key  = test_key( (uchar)(0xD0+i) );
    fd_ip4_port_t   addr = test_addr( 0x0B0C0D00U+(uint)i, 9900 );
    fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL,
                            cases[ i ].peer_full_slot, cases[ i ].peer_incr_slot, NULL, NULL );
    if( cases[ i ].slow_peer_full_slot!=ULONG_MAX ) {
      fd_sspeer_key_t slow_key  = test_key( (uchar)(0xE0+i) );
      fd_ip4_port_t   slow_addr = test_addr( 0x0B0C0E00U+(uint)i, 9901 );
      fd_sspeer_selector_add( ctx->selector, &slow_key, slow_addr, 1000UL*1000UL,
                              cases[ i ].slow_peer_full_slot, cases[ i ].slow_peer_incr_slot, NULL, NULL );
    }
    fd_sspeer_selector_process_cluster_slot( ctx->selector );

    ctx->state             = FD_SNAPCT_STATE_COLLECTING_PEERS;
    ctx->gossip.saturated  = 1;
    ctx->gossip_enabled    = 1;
    ctx->download_enabled  = 1;
    ctx->wfs_is_configured = cases[ i ].wfs_is_configured;
    ctx->config.wfs_slot   = cases[ i ].wfs_slot;
    ctx->config.incremental_snapshots = 0;
    ctx->config.sources.max_local_full_effective_age = cases[ i ].age;
    ctx->local_in.full_snapshot_slot        = cases[ i ].local_full_slot;
    ctx->local_in.incremental_snapshot_slot = ULONG_MAX;
    ctx->predicted_incremental.slot         = FD_SSPEER_SLOT_UNKNOWN;
    ctx->out_ld.mem   = (fd_wksp_t *)output;
    ctx->out_ld.wmark = 128UL;
    test_output       = output;

    int busy = 0;
    after_credit( ctx, NULL, NULL, &busy );

    if( FD_UNLIKELY( ctx->state!=cases[ i ].expected_state ) ) {
      FD_LOG_ERR(( "case `%s`: state %i, expected %i",
                   cases[ i ].name, ctx->state, cases[ i ].expected_state ));
    }
    if( FD_UNLIKELY( ctx->load_incremental!=cases[ i ].expected_load_incremental ) ) {
      FD_LOG_ERR(( "case `%s`: load_incremental %i, expected %i",
                   cases[ i ].name, ctx->load_incremental, cases[ i ].expected_load_incremental ));
    }
    if( FD_UNLIKELY( ctx->predicted_incremental.slot!=cases[ i ].expected_predicted_slot ) ) {
      FD_LOG_ERR(( "case `%s`: predicted incremental slot %lu, expected %lu",
                   cases[ i ].name, ctx->predicted_incremental.slot, cases[ i ].expected_predicted_slot ));
    }
    /* A predicted incremental comes with the peer that offers it,
       remembered for the pinned full. */
    int picked = cases[ i ].expected_predicted_slot!=FD_SSPEER_SLOT_UNKNOWN;
    FD_TEST( !!ctx->predicted_incremental.peer.addr.l==picked );
    if( picked ) {
      FD_TEST( ctx->predicted_incremental.peer.full_slot==ctx->predicted_incremental.full_slot );
      FD_TEST( ctx->predicted_incremental.peer.incr_slot==cases[ i ].expected_predicted_slot );
    }
  }

  free( sel );
  free( scratch );
  FD_LOG_NOTICE(( "pass: test_collecting_peers_wfs_selection" ));
}

static void
test_predict_incremental_wfs_gate( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );

  fd_snapct_tile_t * ctx;
  setup_blacklist_snapct( scratch, ssping, TOTAL_PEERS_MAX, &ctx );

  /* Add a peer with an incremental slot so the selector has something
     to return from fd_sspeer_selector_best(). */
  fd_sspeer_key_t key  = test_key( 0xF1 );
  fd_ip4_port_t   addr = test_addr( 0x10203040, 5555 );

  fd_ssping_add( ctx->ssping, addr );
  fd_sspeer_selector_add( ctx->selector, &key, addr, 5000UL,
                          500UL, 600UL, NULL, NULL );
  fd_sspeer_selector_process_cluster_slot( ctx->selector );

  /* No incremental is being loaded, so there is nothing to predict.
     WFS does not change that: an incremental it would have required is
     already reflected in load_incremental. */
  ctx->load_incremental                 = 0;
  ctx->predicted_incremental.committed  = 0;
  ctx->predicted_incremental.full_slot  = 500UL;
  ctx->predicted_incremental.slot       = FD_SSPEER_SLOT_UNKNOWN;
  ctx->predicted_incremental.pending    = 0;
  for( int wfs=0; wfs<2; wfs++ ) {
    ctx->wfs_is_configured = wfs;
    predict_incremental( ctx );
    FD_TEST( ctx->predicted_incremental.slot==FD_SSPEER_SLOT_UNKNOWN );
    FD_TEST( ctx->predicted_incremental.pending==0 );
  }

  /* Loading an incremental whose source is still open: predict. */
  ctx->load_incremental                 = 1;
  ctx->wfs_is_configured                = 0;
  ctx->predicted_incremental.committed  = 0;
  ctx->predicted_incremental.full_slot  = 500UL;
  ctx->predicted_incremental.slot       = FD_SSPEER_SLOT_UNKNOWN;
  ctx->predicted_incremental.pending    = 0;
  predict_incremental( ctx );
  FD_TEST( ctx->predicted_incremental.slot==600UL );
  FD_TEST( ctx->predicted_incremental.pending==1 );

  /* The only incremental on offer is short of the WFS target, so it
     can never be the boot: predict nothing. */
  ctx->load_incremental                 = 1;
  ctx->wfs_is_configured                = 1;
  ctx->config.wfs_slot                  = 700UL;
  ctx->predicted_incremental.committed  = 0;
  ctx->predicted_incremental.full_slot  = 500UL;
  ctx->predicted_incremental.slot       = FD_SSPEER_SLOT_UNKNOWN;
  ctx->predicted_incremental.pending    = 0;
  predict_incremental( ctx );
  FD_TEST( ctx->predicted_incremental.slot==FD_SSPEER_SLOT_UNKNOWN );
  FD_TEST( ctx->predicted_incremental.pending==0 );

  /* Drop the target under the offer and the same peer predicts. */
  ctx->config.wfs_slot = 550UL;
  predict_incremental( ctx );
  FD_TEST( ctx->predicted_incremental.slot==600UL );
  FD_TEST( ctx->predicted_incremental.pending==1 );

  /* Source committed: the slot is a decision and must not move. */
  ctx->load_incremental                 = 1;
  ctx->predicted_incremental.committed  = 1;
  ctx->predicted_incremental.full_slot  = 500UL;
  ctx->predicted_incremental.slot       = 550UL;
  ctx->predicted_incremental.pending    = 0;
  predict_incremental( ctx );
  FD_TEST( ctx->predicted_incremental.slot==550UL );
  FD_TEST( ctx->predicted_incremental.pending==0 );

  fd_ssping_remove( ctx->ssping, addr );

  free( scratch );
}

static void
test_log_download_peer_churn( fd_ssping_t * ssping ) {
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  static uchar output[ 16384UL ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_gossip_update_message_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  for( int remove=0; remove<2; remove++ ) {
    fd_snapct_tile_t * ctx;
    setup_full_snapct( scratch, ssping, &ctx, msg );
    test_output      = output;
    test_publish_cnt = 0UL;

    ulong const   idx    = 3UL;
    fd_pubkey_t   peer   = test_pubkey( 0x33 );
    fd_ip4_port_t addr_a = test_addr( 0x08080404U, 8899 );
    fd_ip4_port_t addr_b = test_addr( 0x08080808U, 8899 );
    send_contact_info_with_rpc( ctx, msg, idx, &peer, addr_a );

    ctx->peer.addr        = addr_a;
    *ctx->peer.key.pubkey = peer;
    ctx->peer.key.is_url  = 0;
    ctx->predicted_incremental.full_slot = 100UL;
    ctx->state            = FD_SNAPCT_STATE_READING_FULL_HTTP;
    ctx->flush_ack_cnt    = 1;
    ctx->out_ld.mem       = (fd_wksp_t *)output;
    ctx->out_ld.wmark     = 128UL;
    ctx->download_enabled = 1;
    init_load( ctx, NULL, 1, 1 );
    FD_TEST( test_publish_cnt==1UL && !ctx->start_sent );

    if( remove ) send_contact_info_remove( ctx, msg, idx, &peer );
    else         send_contact_info_with_rpc( ctx, msg, idx, &peer, addr_b );

    snapld_frag( ctx, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, 0UL, NULL );
    ctx->ssping = NULL;
    int busy = 0;
    after_credit( ctx, NULL, NULL, &busy );
    FD_TEST( ctx->start_sent && test_publish_sig==FD_SNAPSHOT_MSG_CTRL_START );
    FD_TEST( test_start.addr.l==addr_a.l );
  }
  free( scratch );
}

static void
test_keep_zero_skips_archive_writes( void ) {
  fd_snap_pool_layout_t l00 = fd_snap_pool_layout( 0UL, 0UL );
  FD_TEST( l00.full_max==0UL && l00.incr_max==0UL && l00.max==0UL );
  fd_snap_pool_layout_t l01 = fd_snap_pool_layout( 0UL, 1UL );
  FD_TEST( l01.full_max==0UL && l01.incr_max==1UL && l01.max==1UL );
  fd_snap_pool_layout_t l10 = fd_snap_pool_layout( 1UL, 0UL );
  FD_TEST( l10.full_max==1UL && l10.incr_max==0UL && l10.max==1UL );
  fd_snap_pool_layout_t l22 = fd_snap_pool_layout( 2UL, 2UL );
  FD_TEST( l22.full_max==2UL && l22.incr_max==2UL && l22.max==4UL );

  fd_topo_tile_t tile = {0};
  tile.snapct.sources.servers_cnt = 1UL;
  tile.snapct.incremental_snapshots = 1;
  tile.snapct.max_full_snapshots_to_keep = 0U;
  tile.snapct.max_incremental_snapshots_to_keep = 0U;
  ulong rlim_zero = rlimit_file_cnt( NULL, &tile );
  tile.snapct.max_full_snapshots_to_keep = 1U;
  tile.snapct.max_incremental_snapshots_to_keep = 0U;
  FD_TEST( rlimit_file_cnt( NULL, &tile )==rlim_zero+2UL );
  tile.snapct.max_full_snapshots_to_keep = 0U;
  tile.snapct.max_incremental_snapshots_to_keep = 1U;
  FD_TEST( rlimit_file_cnt( NULL, &tile )==rlim_zero+2UL );
  tile.snapct.max_full_snapshots_to_keep = 1U;
  tile.snapct.max_incremental_snapshots_to_keep = 1U;
  ulong rlim_keep = rlimit_file_cnt( NULL, &tile );
  FD_TEST( rlim_keep==rlim_zero+3UL );
  void * scratch = aligned_alloc( scratch_align(), scratch_footprint( NULL ) ); FD_TEST( scratch );
  uchar  output [ 4096 ]                     __attribute__((aligned(FD_CHUNK_ALIGN)));
  uchar  in_buf [ sizeof(fd_ssctrl_meta_t) ] __attribute__((aligned(FD_CHUNK_ALIGN)));

  fd_snapct_tile_t * ctx = (fd_snapct_tile_t *)scratch;
  fd_memset( ctx, 0, sizeof(*ctx) );
  test_ctx_wake_init( ctx );
  ctx->download_enabled                  = 1;
  ctx->load_incremental                  = 1;
  ctx->local_out.dir_fd                  = -1;
  ctx->local_out.full_snapshot_fd        = -1;
  ctx->local_out.incremental_snapshot_fd = -1;
  ctx->out_ld.mem                        = (fd_wksp_t *)output;
  ctx->out_ld.wmark                      = 128UL;
  ctx->snapld_in_mem                     = in_buf;
  test_output                            = output;

  /* Full HTTP download with keep=0 skips snapshot_output_prepare,
     data writes, and rename_full_snapshot without touching disk. */
  ctx->predicted_incremental.full_slot = 100UL;
  ctx->state = FD_SNAPCT_STATE_READING_FULL_HTTP;
  init_load( ctx, NULL, 1, 0 );

  fd_ssctrl_meta_t * meta = (fd_ssctrl_meta_t *)in_buf;
  fd_memset( meta, 0, sizeof(*meta) );
  meta->total_sz      = 64UL;
  meta->resolved_slot = 100UL;
  fd_cstr_ncpy( meta->resolved_name, "snapshot-100-abc.tar.zst", sizeof(meta->resolved_name) );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( ctx->metrics.full.bytes_total==64UL );

  fd_memset( in_buf, 0xAB, 64UL );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_DATA, 64UL, 0UL, NULL );
  FD_TEST( ctx->metrics.full.bytes_read   ==64UL );
  FD_TEST( ctx->metrics.full.bytes_written== 0UL );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
  FD_TEST( ctx->load_complete==1 && !ctx->malformed );
  rename_full_snapshot( ctx );

  /* Incremental HTTP download with keep=0 likewise writes nothing. */
  ctx->predicted_incremental.slot = 200UL;
  ctx->state = FD_SNAPCT_STATE_READING_INCREMENTAL_HTTP;
  init_load( ctx, NULL, 0, 0 );
  fd_cstr_ncpy( ctx->http_incr_snapshot_name, "incremental-snapshot-100-200-def.tar.zst", sizeof(ctx->http_incr_snapshot_name) );

  fd_memset( meta, 0, sizeof(*meta) );
  meta->total_sz = 32UL;
  snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
  FD_TEST( ctx->metrics.incremental.bytes_total==32UL );

  fd_memset( in_buf, 0xCD, 32UL );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_DATA, 32UL, 0UL, NULL );
  FD_TEST( ctx->metrics.incremental.bytes_read   ==32UL );
  FD_TEST( ctx->metrics.incremental.bytes_written== 0UL );
  snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
  FD_TEST( ctx->load_complete==1 && !ctx->malformed );
  rename_incr_snapshot( ctx );

  /* Mixed retention with an open snapshot directory (dir_fd >= 0):
     the disabled class (fd == -1) must write nothing and create no
     file, while the retained class writes and renames its archive. */
  char const * full_name = "snapshot-100-abc.tar.zst";
  char const * incr_name = "incremental-snapshot-100-200-def.tar.zst";
  uchar expected_full[ 64 ]; fd_memset( expected_full, 0xAB, sizeof(expected_full) );
  uchar expected_incr[ 32 ]; fd_memset( expected_incr, 0xCD, sizeof(expected_incr) );

  for( int retain_full=0; retain_full<2; retain_full++ ) {
    int retain_incr = !retain_full;

    char dir_path[] = "/tmp/fd-test-snapct-XXXXXX";
    FD_TEST( mkdtemp( dir_path ) );
    int dir_fd = open( dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC );
    FD_TEST( dir_fd>=0 );

    char partial_name[ FD_SNAP_NAME_MAX ];
    fd_snap_pool_partial_name( partial_name, 0U );
    int raw_fd = openat( dir_fd, partial_name, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600 );
    FD_TEST( raw_fd>=0 );

    /* Move the retained file onto FD_SNAP_FD( 0U ) when RLIMIT_NOFILE
       permits so snapshot_output_prepare runs end-to-end too. */
    int out_fd      = raw_fd;
    int has_snap_fd = 0;
    if( FD_LIKELY( dup2( raw_fd, FD_SNAP_FD( 0U ) )==FD_SNAP_FD( 0U ) ) ) {
      FD_TEST( !close( raw_fd ) );
      out_fd      = FD_SNAP_FD( 0U );
      has_snap_fd = 1;
    }

    fd_memset( ctx, 0, sizeof(*ctx) );
    test_ctx_wake_init( ctx );
    ctx->download_enabled                  = 1;
    ctx->load_incremental                  = 1;
    ctx->local_out.dir_fd                  = dir_fd;
    ctx->local_out.full_snapshot_fd        = retain_full ? out_fd : -1;
    ctx->local_out.incremental_snapshot_fd = retain_incr ? out_fd : -1;
    if( retain_full ) fd_cstr_ncpy( ctx->local_out.full_snapshot_name,        partial_name, FD_SNAP_NAME_MAX );
    else              fd_cstr_ncpy( ctx->local_out.incremental_snapshot_name, partial_name, FD_SNAP_NAME_MAX );
    ctx->out_ld.mem                        = (fd_wksp_t *)output;
    ctx->out_ld.wmark                      = 128UL;
    ctx->snapld_in_mem                     = in_buf;

    /* Full HTTP download. */
    ctx->predicted_incremental.full_slot = 100UL;
    ctx->state = FD_SNAPCT_STATE_READING_FULL_HTTP;
    if( !retain_full || has_snap_fd ) {
      init_load( ctx, NULL, 1, 0 );
    } else {
      ctx->load_complete = 0;
      FD_TEST( fd_cstr_printf_check( ctx->http_full_snapshot_name, PATH_MAX, NULL, "snapshot.tar.bz2" ) );
    }

    fd_memset( meta, 0, sizeof(*meta) );
    meta->total_sz      = sizeof(expected_full);
    meta->resolved_slot = 100UL;
    fd_cstr_ncpy( meta->resolved_name, full_name, sizeof(meta->resolved_name) );
    snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
    FD_TEST( ctx->metrics.full.bytes_total==sizeof(expected_full) );

    fd_memcpy( in_buf, expected_full, sizeof(expected_full) );
    snapld_frag( ctx, FD_SNAPSHOT_MSG_DATA, sizeof(expected_full), 0UL, NULL );
    FD_TEST( ctx->metrics.full.bytes_read   ==sizeof(expected_full) );
    FD_TEST( ctx->metrics.full.bytes_written==(retain_full ? sizeof(expected_full) : 0UL) );
    snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
    FD_TEST( ctx->load_complete==1 && !ctx->malformed );
    rename_full_snapshot( ctx );

    struct stat st;
    if( retain_full ) {
      FD_TEST( !fstatat( dir_fd, full_name, &st, 0 ) && (ulong)st.st_size==sizeof(expected_full) );
      FD_TEST( -1==fstatat( dir_fd, partial_name, &st, 0 ) && errno==ENOENT );
      uchar got[ sizeof(expected_full) ];
      FD_TEST( pread( out_fd, got, sizeof(got), 0L )==(long)sizeof(got) );
      FD_TEST( !memcmp( got, expected_full, sizeof(expected_full) ) );
    } else {
      FD_TEST( -1==fstatat( dir_fd, full_name, &st, 0 ) && errno==ENOENT );
      FD_TEST( !fstatat( dir_fd, partial_name, &st, 0 ) && st.st_size==0L );
    }

    /* Incremental HTTP download. */
    ctx->predicted_incremental.slot = 200UL;
    ctx->state = FD_SNAPCT_STATE_READING_INCREMENTAL_HTTP;
    if( !retain_incr || has_snap_fd ) {
      init_load( ctx, NULL, 0, 0 );
    } else {
      ctx->load_complete = 0;
    }
    fd_cstr_ncpy( ctx->http_incr_snapshot_name, incr_name, sizeof(ctx->http_incr_snapshot_name) );

    fd_memset( meta, 0, sizeof(*meta) );
    meta->total_sz = sizeof(expected_incr);
    snapld_frag( ctx, FD_SNAPSHOT_MSG_META, sizeof(*meta), 0UL, NULL );
    FD_TEST( ctx->metrics.incremental.bytes_total==sizeof(expected_incr) );

    fd_memcpy( in_buf, expected_incr, sizeof(expected_incr) );
    snapld_frag( ctx, FD_SNAPSHOT_MSG_DATA, sizeof(expected_incr), 0UL, NULL );
    FD_TEST( ctx->metrics.incremental.bytes_read   ==sizeof(expected_incr) );
    FD_TEST( ctx->metrics.incremental.bytes_written==(retain_incr ? sizeof(expected_incr) : 0UL) );
    snapld_frag( ctx, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, NULL );
    FD_TEST( ctx->load_complete==1 && !ctx->malformed );
    rename_incr_snapshot( ctx );

    if( retain_incr ) {
      FD_TEST( !fstatat( dir_fd, incr_name, &st, 0 ) && (ulong)st.st_size==sizeof(expected_incr) );
      FD_TEST( -1==fstatat( dir_fd, partial_name, &st, 0 ) && errno==ENOENT );
      uchar got[ sizeof(expected_incr) ];
      FD_TEST( pread( out_fd, got, sizeof(got), 0L )==(long)sizeof(got) );
      FD_TEST( !memcmp( got, expected_incr, sizeof(expected_incr) ) );
    } else {
      FD_TEST( -1==fstatat( dir_fd, incr_name, &st, 0 ) && errno==ENOENT );
      FD_TEST( !fstatat( dir_fd, full_name, &st, 0 ) && (ulong)st.st_size==sizeof(expected_full) );
    }

    FD_TEST( !unlinkat( dir_fd, retain_full ? full_name : incr_name, 0 ) );
    FD_TEST( !close( out_fd ) );
    FD_TEST( !close( dir_fd ) );
    FD_TEST( !rmdir( dir_path ) );
  }

  free( scratch );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  static uchar metrics_scratch[ FD_METRICS_FOOTPRINT( 0UL ) ] __attribute__((aligned(FD_METRICS_ALIGN)));
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) ); /* set_state runs metrics_write */

  (void)privileged_init;
  (void)unprivileged_init;
  (void)populate_allowed_fds;
  (void)populate_allowed_seccomp;
  (void)rlimit_file_cnt;

  test_allow_any_contact_info_insert_and_update();
  test_allow_any_contact_info_remove();
  test_allow_list_contact_info_insert();
  test_block_list_contact_info_insert();
  test_contact_info_slot_reuse_after_unallowed_peer_expires();
  test_load_complete_signal();
  test_snapld_ctrl_frag_matches_ack();
  test_stream_signals();
  test_stream_instance_init();
  test_stream_unanswered();
  test_background_snapshot_instance();
  test_background_snapshot_full_on_disk();
  test_start_after_init_acks();
  test_full_fini_full_only();
  test_meta_repins_full();
  test_snapct_needs_incr();
  test_incr_use_local();
  test_wfs_short_of_target();

  /* Shared ssping: can only be created once (opens real sockets). */
  ulong ssping_max = 16UL;
  void * _ssping_mem = aligned_alloc( fd_ssping_align(), fd_ssping_footprint( ssping_max ) );
  FD_TEST( _ssping_mem );
  int epoll_fd = epoll_create1( 0 );
  FD_TEST( epoll_fd!=-1 );
  fd_ssping_t * ssping = fd_ssping_join( fd_ssping_new( _ssping_mem, ssping_max, TEST_SSPING_SEED, on_ping_stub, NULL, epoll_fd ) );
  FD_TEST( ssping );

  test_contact_info_public_rpc_address( ssping );
  test_contact_info_invalid_rpc_address_cleared( ssping );
  test_contact_info_public_to_invalid_update( ssping );
  test_rpc_flap_to_invalidated_addr_evicts_selector( ssping );

  test_blacklist_peer_basic( ssping );
  test_blacklist_forgets_remembered_peer( ssping );
  test_best_incremental_peer( ssping );
  test_blacklist_peer_dedup( ssping );
  test_blacklist_peer_cluster_slot_regression( ssping );
  test_blacklist_peer_readd_blocked( ssping );
  test_blacklist_server_not_banned( ssping );
  test_blacklist_pool_exhaustion( ssping );
  test_predict_incremental_wfs_gate( ssping );
  test_log_download_peer_churn( ssping );
  test_fast_boot_gossip_server( ssping );
  test_wfs_init_no_download();
  test_flushing_full_file_done_incremental_source();
  test_incremental_failure_no_peer();
  test_flushing_full_file_done_wfs_floor();
  test_incremental_selection_wfs_floor();
  test_collecting_peers_wfs_selection();
  test_keep_zero_skips_archive_writes();

  fd_ssping_delete( fd_ssping_leave( ssping ) );
  free( _ssping_mem );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
