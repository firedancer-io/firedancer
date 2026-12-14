#include "fd_gossip_tile.c"
#include "../../flamenco/gossip/fd_gossip_txbuild.h"

#include <stdlib.h>

static fd_gossip_tile_ctx_t ctx;
static ulong                sign_cnt;
static uchar                sign_data[ FD_GOSSIP_VALUE_MAX_SZ ];
static ulong                sign_sz;

static void
test_sign_fn( void *        sign_ctx  FD_PARAM_UNUSED,
              uchar const * data,
              ulong         sz,
              int           sign_type FD_PARAM_UNUSED ) {
  FD_TEST( sz<=sizeof(sign_data) );
  fd_memcpy( sign_data, data, sz );
  sign_sz = sz;
  sign_cnt++;
}

/* Joins a gossip object whose signing requests land in test_sign_fn.
   The caller frees the returned memory. */

static void *
join_gossip( void ) {
  ulong  max_values = 256UL;
  void * mem        = aligned_alloc( fd_gossip_align(), fd_gossip_footprint( max_values, 1UL ) );
  FD_TEST( mem );

  uchar         ping_seed[ 32 ] = {0};
  fd_ip4_port_t entrypoint[1]   = {0};
  ctx.gossip = fd_gossip_join( fd_gossip_new( mem, fd_rng_join( fd_rng_new( ctx.rng, 0U, 0UL ) ), ping_seed, max_values, 1UL, entrypoint,
                                              ctx.identity_key->uc, ctx.my_contact_info, fd_clock_tile_now( ctx.clock ),
                                              gossip_send_fn,                &ctx,
                                              test_sign_fn,                  NULL,
                                              gossip_ping_tracker_change_fn, &ctx,
                                              gossip_activity_update_fn,     &ctx,
                                              ctx.update_out, ctx.net_out ) );
  FD_TEST( ctx.gossip );
  return mem;
}

static uchar * manifest_mem;

/* Drives snapin_manif: the manifest carries the boot slot, the
   FD_SSMSG_DONE that follows classifies it (see fd_wfs.h). */

static void
wfs_manifest( ulong slot ) {
  fd_snapshot_manifest_t * manifest = (fd_snapshot_manifest_t *)manifest_mem;
  manifest->slot = slot;
  FD_TEST( !returnable_frag( &ctx, 1UL, 0UL, fd_ssmsg_sig( FD_SSMSG_MANIFEST_FULL ), 0UL,
                             sizeof(fd_snapshot_manifest_t), 0UL, 0UL, 0UL, NULL ) );
}

static void
wfs_done( void ) {
  FD_TEST( !returnable_frag( &ctx, 1UL, 0UL, fd_ssmsg_sig( FD_SSMSG_DONE ), 0UL, 0UL, 0UL, 0UL, 0UL, NULL ) );
}

/* Boots with the given WFS config, feeds a manifest at boot_slot and
   the DONE after it, and returns the state gossip settles in. */

static void
wfs_boot( ulong  wfs_slot,
          int    hash_is_zero,
          ushort shred_version ) {
  ctx.wfs_slot          = wfs_slot;
  ctx.wfs_hash_is_zero  = hash_is_zero;
  ctx.wfs_shred_version = shred_version;
  ctx.wfs_boot_slot     = ULONG_MAX;
  ctx.wfs_state         = fd_int_if( fd_wfs_configured( wfs_slot, hash_is_zero, (ulong)shred_version ),
                                     FD_GOSSIP_WFS_STATE_INIT, FD_GOSSIP_WFS_STATE_DONE );
  ctx.wfs_stakes_cnt    = 0UL;
  ctx.wfs_stake.online  = 0UL;
  ctx.wfs_stake.total   = 0UL;
  ctx.wfs_peers.online  = 0UL;
  ctx.wfs_peers.total   = 0UL;
  memset( ctx.wfs_active, 0, sizeof(ctx.wfs_active) );
  ctx.in[ 1 ] = (fd_gossip_in_ctx_t){ .kind  = IN_KIND_SNAPIN_MANIF,
                                      .mem   = (fd_wksp_t *)manifest_mem,
                                      .mtu   = sizeof(fd_snapshot_manifest_t) };
}

static int
wfs_state_for( ulong  wfs_slot,
               int    hash_is_zero,
               ushort shred_version,
               ulong  boot_slot ) {
  wfs_boot( wfs_slot, hash_is_zero, shred_version );
  wfs_manifest( boot_slot );
  wfs_done();
  return ctx.wfs_state;
}

/* Gossip is the only tile that signals the wait is over, so a
   misclassification here leaves replay waiting forever. */

static void
test_wfs_state_transitions( void ) {
  static ulong metrics[ FD_METRICS_TOTAL_SZ/sizeof(ulong) ];
  fd_metrics_tl = metrics;

  /* aligned_alloc requires a size that is a multiple of the alignment. */
  manifest_mem = aligned_alloc( FD_CHUNK_ALIGN, fd_ulong_align_up( sizeof(fd_snapshot_manifest_t), FD_CHUNK_ALIGN ) );
  FD_TEST( manifest_mem );

  /* MATCH waits for the supermajority. */
  FD_TEST( wfs_state_for( 100UL, 0, 1234, 100UL )==FD_GOSSIP_WFS_STATE_WAIT );

  /* NOOP and DISABLED are finished at boot and never signal. */
  FD_TEST( wfs_state_for( 100UL, 0, 1234, 101UL )==FD_GOSSIP_WFS_STATE_DONE );
  FD_TEST( wfs_state_for(   0UL, 1,    0, 100UL )==FD_GOSSIP_WFS_STATE_DONE );

  /* ERROR holds at INIT.  Only WAIT can become PUBLISH, so completion
     is unreachable without ever testing after_credit. */
  FD_TEST( wfs_state_for( 100UL, 0, 1234, 99UL )==FD_GOSSIP_WFS_STATE_INIT );

  free( manifest_mem );
}

/* Drives replay_epoch with identity weights.  Identities are pubkeys
   filled with one byte so the sorted order is easy to check. */

static uchar epoch_mem[ FD_EPOCH_OUT_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));

static void
wfs_epoch( ulong         epoch,
           uchar const * ids,
           ulong const * stakes,
           ulong         cnt ) {
  fd_epoch_info_msg_t * msg = (fd_epoch_info_msg_t *)epoch_mem;
  memset( msg, 0, sizeof(fd_epoch_info_msg_t) );
  msg->epoch         = epoch;
  msg->staked_id_cnt = cnt;
  fd_stake_weight_t * weights = fd_epoch_info_msg_id_weights( msg );
  for( ulong i=0UL; i<cnt; i++ ) {
    memset( weights[ i ].key.uc, ids[ i ], sizeof(fd_pubkey_t) );
    weights[ i ].stake = stakes[ i ];
  }
  FD_TEST( !returnable_frag( &ctx, 2UL, 0UL, 4UL, 0UL,
                             fd_epoch_info_msg_sz( 0UL, cnt ), 0UL, 0UL, 0UL, NULL ) );
}

/* Reports a contact info change for the identity with our shred
   version and a TVU socket, as gossvf would deliver it. */

static void
wfs_activity( uchar id,
              int   change_type ) {
  fd_pubkey_t identity;
  memset( identity.uc, id, sizeof(fd_pubkey_t) );
  fd_gossip_contact_info_t ci;
  memset( &ci, 0, sizeof(ci) );
  ci.shred_version = ctx.my_contact_info->shred_version;
  ci.sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TVU ].ip4  = 1U;
  ci.sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TVU ].port = 1;
  gossip_activity_update_fn( &ctx, &identity, &ci, change_type );
}

/* The first epoch message fixes the stake list the wait for
   supermajority is measured against; completion is 80% of it. */

static void
test_wfs_stake_list( void ) {
  static ulong metrics[ FD_METRICS_TOTAL_SZ/sizeof(ulong) ];
  fd_metrics_tl = metrics;

  manifest_mem = aligned_alloc( FD_CHUNK_ALIGN, fd_ulong_align_up( sizeof(fd_snapshot_manifest_t), FD_CHUNK_ALIGN ) );
  FD_TEST( manifest_mem );

  void * mem = join_gossip();

  ctx.in[ 2 ] = (fd_gossip_in_ctx_t){ .kind = IN_KIND_EPOCH, .mem = (fd_wksp_t *)epoch_mem, .mtu = FD_EPOCH_OUT_MTU };
  ctx.my_contact_info->shred_version = 1234;

  /* Stakes sum to 100, and 40+39 is one short of the threshold while
     40+39+1 is exactly on it, so the comparison cannot be off by one.
     Identity order and stake order disagree, so the key sort the
     lookup depends on is not a no-op. */
  uchar ids_cur    [ 4 ] = { 0xC3, 0xA1, 0xE5, 0xB2 };
  ulong stakes_cur [ 4 ] = {  40UL, 39UL,  1UL, 20UL };
  uchar ids_next   [ 2 ] = { 0xD4, 0xF6 };
  ulong stakes_next[ 2 ] = { 90UL, 11UL };

  /* MATCH, epoch messages after DONE: the first list is kept, sorted
     by identity, and the next epoch's list is ignored. */
  wfs_boot( 100UL, 0, 1234 );
  wfs_manifest( 100UL );
  wfs_done();
  FD_TEST( ctx.wfs_state==FD_GOSSIP_WFS_STATE_WAIT );
  FD_TEST( !ctx.wfs_stakes_cnt );
  wfs_epoch( 7UL, ids_cur, stakes_cur, 4UL );
  FD_TEST( ctx.wfs_stakes_cnt==4UL );
  FD_TEST( ctx.wfs_stake.total==100UL );
  FD_TEST( ctx.wfs_peers.total==4UL );
  FD_TEST( ctx.wfs_stakes[ 0 ].key.uc[ 0 ]==0xA1 && ctx.wfs_stakes[ 0 ].stake==39UL );
  FD_TEST( ctx.wfs_stakes[ 1 ].key.uc[ 0 ]==0xB2 && ctx.wfs_stakes[ 1 ].stake==20UL );
  FD_TEST( ctx.wfs_stakes[ 2 ].key.uc[ 0 ]==0xC3 && ctx.wfs_stakes[ 2 ].stake==40UL );
  FD_TEST( ctx.wfs_stakes[ 3 ].key.uc[ 0 ]==0xE5 && ctx.wfs_stakes[ 3 ].stake== 1UL );
  wfs_epoch( 8UL, ids_next, stakes_next, 2UL );
  FD_TEST( ctx.wfs_stakes_cnt==4UL );
  FD_TEST( ctx.wfs_stake.total==100UL );

  /* Only listed identities count, once each, and leaving gives the
     stake back. */
  wfs_activity( 0xC3, FD_GOSSIP_ACTIVITY_CHANGE_TYPE_ACTIVE );
  FD_TEST( ctx.wfs_stake.online==40UL && ctx.wfs_peers.online==1UL );
  wfs_activity( 0xC3, FD_GOSSIP_ACTIVITY_CHANGE_TYPE_ACTIVE );
  FD_TEST( ctx.wfs_stake.online==40UL && ctx.wfs_peers.online==1UL );
  wfs_activity( 0xFF, FD_GOSSIP_ACTIVITY_CHANGE_TYPE_ACTIVE );
  FD_TEST( ctx.wfs_stake.online==40UL && ctx.wfs_peers.online==1UL );
  wfs_activity( 0xB2, FD_GOSSIP_ACTIVITY_CHANGE_TYPE_ACTIVE );
  FD_TEST( ctx.wfs_stake.online==60UL && ctx.wfs_peers.online==2UL );
  wfs_activity( 0xB2, FD_GOSSIP_ACTIVITY_CHANGE_TYPE_INACTIVE );
  FD_TEST( ctx.wfs_stake.online==40UL && ctx.wfs_peers.online==1UL );

  /* One short of the threshold still waits. */
  wfs_activity( 0xA1, FD_GOSSIP_ACTIVITY_CHANGE_TYPE_ACTIVE );
  FD_TEST( ctx.wfs_stake.online==79UL && ctx.wfs_peers.online==2UL );
  FD_TEST( ctx.wfs_state==FD_GOSSIP_WFS_STATE_WAIT );

  /* Exactly the threshold publishes. */
  wfs_activity( 0xE5, FD_GOSSIP_ACTIVITY_CHANGE_TYPE_ACTIVE );
  FD_TEST( ctx.wfs_stake.online==80UL && ctx.wfs_peers.online==3UL );
  FD_TEST( ctx.wfs_state==FD_GOSSIP_WFS_STATE_PUBLISH );

  /* MATCH, epoch message before DONE: the list is filled in INIT and
     DONE still decides the state. */
  wfs_boot( 100UL, 0, 1234 );
  wfs_epoch( 7UL, ids_cur, stakes_cur, 4UL );
  FD_TEST( ctx.wfs_state==FD_GOSSIP_WFS_STATE_INIT );
  FD_TEST( ctx.wfs_stakes_cnt==4UL );
  wfs_manifest( 100UL );
  wfs_done();
  FD_TEST( ctx.wfs_state==FD_GOSSIP_WFS_STATE_WAIT );
  FD_TEST( ctx.wfs_stakes_cnt==4UL && ctx.wfs_stake.total==100UL );

  /* NOOP: nothing is tracked. */
  wfs_boot( 100UL, 0, 1234 );
  wfs_manifest( 101UL );
  wfs_done();
  FD_TEST( ctx.wfs_state==FD_GOSSIP_WFS_STATE_DONE );
  wfs_epoch( 7UL, ids_cur, stakes_cur, 4UL );
  FD_TEST( !ctx.wfs_stakes_cnt );

  free( mem );
  free( manifest_mem );
}

/* Drives snapmk_out as snapmk reports snapshots on disk.  The hash
   in each name decodes to 31 zero bytes and one last byte. */

static uchar snapmk_mem[ sizeof(fd_snapmk_msg_t) ] __attribute__((aligned(FD_CHUNK_ALIGN)));

static void
snapmk_msg( ulong        kind,
            ulong        slot,
            ulong        base_slot,
            char const * name ) {
  fd_snapmk_msg_created_t * msg = (fd_snapmk_msg_created_t *)snapmk_mem;
  memset( msg, 0, sizeof(fd_snapmk_msg_t) );
  msg->slot      = slot;
  msg->base_slot = base_slot;
  fd_cstr_ncpy( msg->name, name, sizeof(msg->name) );
  FD_TEST( !returnable_frag( &ctx, 3UL, 0UL, kind, 0UL, sizeof(fd_snapmk_msg_t), 0UL, 0UL, 0UL, NULL ) );
  if( ctx.snap_publish ) publish_snap( &ctx, fd_clock_tile_now( ctx.clock ) );
  FD_TEST( !ctx.snap_publish );
}

/* Checks the last signing request is a snapshot hashes value for the
   given slots.  incr_slot 0 means no incremental.  The signed bytes
   are tag, origin, full slot, full hash, incremental count, one slot
   and hash per incremental, wallclock.  Hashes are checked by their
   last byte.  Peers keep the value with the newest wallclock, so each
   push must be newer than the one before even within a millisecond. */

static ulong last_wallclock;

static void
check_pushed( ulong full_slot,
              uchar full_last,
              ulong incr_slot,
              uchar incr_last ) {
  ulong wallclock = FD_LOAD( ulong, sign_data+sign_sz-8UL );
  FD_TEST( wallclock>last_wallclock );
  last_wallclock = wallclock;

  FD_TEST( FD_LOAD( uint,  sign_data    )==FD_GOSSIP_VALUE_SNAPSHOT_HASHES );
  FD_TEST( FD_LOAD( ulong, sign_data+36 )==full_slot );
  FD_TEST( sign_data[ 44+31 ]==full_last );
  if( !incr_slot ) {
    FD_TEST( FD_LOAD( ulong, sign_data+76 )==0UL );
    FD_TEST( sign_sz==92UL );
  } else {
    FD_TEST( FD_LOAD( ulong, sign_data+76 )==1UL );
    FD_TEST( FD_LOAD( ulong, sign_data+84 )==incr_slot );
    FD_TEST( sign_data[ 92+31 ]==incr_last );
    FD_TEST( sign_sz==132UL );
  }
}

/* Agave advertises its newest full snapshot and, when one exists on
   that full, its newest incremental.  snapmk reports fulls before
   incrementals. */

static void
test_snapshot_hashes( void ) {
  static ulong metrics[ FD_METRICS_TOTAL_SZ/sizeof(ulong) ];
  fd_metrics_tl = metrics;

  void * mem = join_gossip();
  ctx.in[ 3 ] = (fd_gossip_in_ctx_t){ .kind = IN_KIND_SNAPMK, .mem = (fd_wksp_t *)snapmk_mem, .mtu = sizeof(fd_snapmk_msg_t) };
  sign_cnt = 0UL;

  /* An incremental with no full snapshot is ignored. */
  snapmk_msg( FD_SNAPMK_MSG_FOUND, 110UL, 100UL, "incremental-snapshot-100-110-11111111111111111111111111111112.tar.zst" );
  FD_TEST( sign_cnt==0UL );

  /* A full snapshot is advertised alone. */
  snapmk_msg( FD_SNAPMK_MSG_FOUND, 100UL, ULONG_MAX, "snapshot-100-11111111111111111111111111111113.tar.zst" );
  FD_TEST( sign_cnt==1UL );
  check_pushed( 100UL, 2, 0UL, 0 );

  /* An incremental on it is advertised with it. */
  snapmk_msg( FD_SNAPMK_MSG_FOUND, 110UL, 100UL, "incremental-snapshot-100-110-11111111111111111111111111111112.tar.zst" );
  FD_TEST( sign_cnt==2UL );
  check_pushed( 100UL, 2, 110UL, 1 );

  /* An older full or incremental snapshot changes nothing. */
  snapmk_msg( FD_SNAPMK_MSG_FOUND, 90UL, ULONG_MAX, "snapshot-90-11111111111111111111111111111114.tar.zst" );
  snapmk_msg( FD_SNAPMK_MSG_FOUND, 105UL, 100UL, "incremental-snapshot-100-105-11111111111111111111111111111115.tar.zst" );
  FD_TEST( sign_cnt==2UL );

  /* A newer incremental replaces the old one. */
  snapmk_msg( FD_SNAPMK_MSG_CREATED, 120UL, 100UL, "incremental-snapshot-100-120-11111111111111111111111111111116.tar.zst" );
  FD_TEST( sign_cnt==3UL );
  check_pushed( 100UL, 2, 120UL, 5 );

  /* An incremental on another full snapshot is ignored.  So is the
     delete of an incremental we do not advertise. */
  snapmk_msg( FD_SNAPMK_MSG_FOUND,   310UL, 300UL, "incremental-snapshot-300-310-11111111111111111111111111111118.tar.zst" );
  snapmk_msg( FD_SNAPMK_MSG_DELETED, 110UL, 100UL, "incremental-snapshot-100-110-11111111111111111111111111111112.tar.zst" );
  FD_TEST( sign_cnt==3UL );

  /* The advertised incremental is deleted.  The full snapshot is
     advertised alone until the next incremental on it. */
  snapmk_msg( FD_SNAPMK_MSG_DELETED, 120UL, 100UL, "incremental-snapshot-100-120-11111111111111111111111111111116.tar.zst" );
  FD_TEST( sign_cnt==4UL );
  check_pushed( 100UL, 2, 0UL, 0 );
  snapmk_msg( FD_SNAPMK_MSG_CREATED, 130UL, 100UL, "incremental-snapshot-100-130-11111111111111111111111111111119.tar.zst" );
  FD_TEST( sign_cnt==5UL );
  check_pushed( 100UL, 2, 130UL, 8 );

  /* A new full snapshot is advertised alone. */
  snapmk_msg( FD_SNAPMK_MSG_CREATED, 200UL, ULONG_MAX, "snapshot-200-11111111111111111111111111111117.tar.zst" );
  FD_TEST( sign_cnt==6UL );
  check_pushed( 200UL, 6, 0UL, 0 );

  /* Publish the full, but leave the next incremental awaiting a signature. */
  fd_stem_context_t stem[1] = {0};
  ctx.update_out[ fd_gossip_update_link( FD_GOSSIP_UPDATE_TAG_SNAPSHOT_HASHES ) ].idx = ULONG_MAX;
  fd_crds_metrics_t const * crds = fd_gossip_crds_metrics( ctx.gossip );
  uchar signature[64] = {0};
  while( fd_gossip_sign_pend_cnt( ctx.gossip ) ) {
    signature[0]++;
    fd_gossip_sign_response( ctx.gossip, signature, stem, fd_clock_tile_now( ctx.clock ) );
  }
  FD_TEST( crds->count[ FD_GOSSIP_VALUE_SNAPSHOT_HASHES ]==1UL );

  /* Save a peer's copy of our signed full for a later pull response. */
  uchar peer[32] = {1};
  uchar signed_hashes[ FD_GOSSIP_VALUE_MAX_SZ ];
  fd_memcpy( signed_hashes,      signature, 64UL );
  fd_memcpy( signed_hashes+64UL, sign_data, sign_sz );
  fd_gossip_txbuild_t response[1];
  fd_gossip_txbuild_init( response, peer, FD_GOSSIP_MESSAGE_PULL_RESPONSE );
  fd_gossip_txbuild_append( response, 64UL+sign_sz, signed_hashes );

  /* Losing the advertised full also invalidates its incrementals. */
  snapmk_msg( FD_SNAPMK_MSG_CREATED, 210UL, 200UL, "incremental-snapshot-200-210-11111111111111111111111111111118.tar.zst" );
  check_pushed( 200UL, 6, 210UL, 7 );
  snapmk_msg( FD_SNAPMK_MSG_DELETED, 200UL, ULONG_MAX, "snapshot-200-11111111111111111111111111111117.tar.zst" );
  FD_TEST( !ctx.snap->full_slot && !ctx.snap->incremental_len );
  FD_TEST( !crds->count[ FD_GOSSIP_VALUE_SNAPSHOT_HASHES ] );

  /* Neither the late signature for 210 nor the peer's copy can restore it. */
  FD_TEST( fd_gossip_sign_pend_cnt( ctx.gossip )==1UL );
  signature[0]++;
  fd_gossip_sign_response( ctx.gossip, signature, stem, fd_clock_tile_now( ctx.clock ) );
  FD_TEST( !crds->count[ FD_GOSSIP_VALUE_SNAPSHOT_HASHES ] );
  fd_gossip_message_t * echo = (fd_gossip_message_t *)ctx.gossvf_staged;
  FD_TEST( fd_gossip_message_deserialize( echo, response->bytes, response->bytes_len ) );
  ulong msg_sz = fd_gossip_message_used_sz( echo );
  fd_memset( ctx.gossvf_staged+msg_sz, 0, FD_GOSSIP_MESSAGE_MAX_CRDS );
  ulong payload_off = msg_sz+FD_GOSSIP_MESSAGE_MAX_CRDS;
  fd_memcpy( ctx.gossvf_staged+payload_off, response->bytes, response->bytes_len );
  fd_gossip_rx( ctx.gossip, (fd_ip4_port_t){0}, ctx.gossvf_staged, payload_off+response->bytes_len, fd_clock_tile_now( ctx.clock ), stem );
  FD_TEST( !crds->count[ FD_GOSSIP_VALUE_SNAPSHOT_HASHES ] );

  snapmk_msg( FD_SNAPMK_MSG_CREATED, 220UL, 200UL, "incremental-snapshot-200-220-11111111111111111111111111111119.tar.zst" );
  snapmk_msg( FD_SNAPMK_MSG_DELETED, 105UL, 100UL,     "incremental-snapshot-100-105-11111111111111111111111111111115.tar.zst" );
  snapmk_msg( FD_SNAPMK_MSG_CREATED, 300UL, ULONG_MAX, "garbage" );
  snapmk_msg( FD_SNAPMK_MSG_FOUND,   300UL, ULONG_MAX, "snapshot-300-11111111111111111111111111111117.tar" );
  FD_TEST( sign_cnt==7UL );

  /* A retained full can be announced again after a failed recycle. */
  snapmk_msg( FD_SNAPMK_MSG_FOUND, 200UL, ULONG_MAX, "snapshot-200-11111111111111111111111111111117.tar.zst" );
  FD_TEST( sign_cnt==8UL );
  check_pushed( 200UL, 6, 0UL, 0 );

  FD_TEST( fd_gossip_sign_pend_cnt( ctx.gossip )==1UL );
  signature[0]++;
  fd_gossip_sign_response( ctx.gossip, signature, stem, fd_clock_tile_now( ctx.clock ) );
  FD_TEST( crds->count[ FD_GOSSIP_VALUE_SNAPSHOT_HASHES ]==1UL );

  free( mem );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_tempo_set_tick_per_ns( 1.0, 0.0 );
  fd_clock_tile_init( ctx.clock );

  test_wfs_state_transitions();
  test_wfs_stake_list();
  test_snapshot_hashes();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
