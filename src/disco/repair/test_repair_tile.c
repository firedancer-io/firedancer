#define _GNU_SOURCE

/* Stem-level integration and chaos tests for fd_repair_tile.c. */

#include <stdlib.h>

#include "../../disco/topo/fd_topo.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/keyguard/fd_keyguard.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/bmtree/fd_bmtree.h"

enum {
  OUT_REPAIR_OUT    = 0,
  OUT_REPAIR_RSERVE = 1,
  OUT_REPAIR_NET    = 2,
  OUT_SIGN_0        = 3,
  OUT_SIGN_1        = 4,
  OUT_CNT           = 5
};

enum {
  IN_SHRED_OUT     = 0,
  IN_SHRED_REPAIR  = 1,
  IN_VOTOR         = 2,
  IN_REPLAY_SLOT   = 3,
  IN_REPLAY_REPAIR = 4,
  IN_REPLAY_EPOCH  = 5,
  IN_GOSSIP        = 6,
  IN_GENESI        = 7,
  IN_SNAPIN        = 8,
  IN_SIGN_0        = 9,
  IN_SIGN_1        = 10,
  IN_CNT           = 11
};

#define PUB_CAP      (4096UL)
#define PUB_DATA_MAX (12288UL)
#define EV_DEPTH     (128UL)
#define TEST_T0_NS   (1000000000000L)

typedef struct {
  ulong out_idx;
  ulong sig;
  ulong sz;
  ulong tsorig;
  ulong tspub;
  uchar data[ PUB_DATA_MAX ];
} test_pub_t;

static uchar *    test_out_mems[ OUT_CNT ];
static test_pub_t test_pubs[ PUB_CAP ];
static ulong      test_pub_head;
static ulong      test_pub_tail;

static void
test_capture_publish( ulong out_idx,
                      ulong sig,
                      ulong chunk,
                      ulong sz,
                      ulong tsorig,
                      ulong tspub ) {
  FD_TEST( out_idx < OUT_CNT );
  FD_TEST( sz <= PUB_DATA_MAX );
  FD_TEST( test_pub_tail - test_pub_head < PUB_CAP );

  test_pub_t * p = &test_pubs[ test_pub_tail++ % PUB_CAP ];
  p->out_idx = out_idx;
  p->sig     = sig;
  p->sz      = sz;
  p->tsorig  = tsorig;
  p->tspub   = tspub;
  if( sz ) {
    fd_memcpy( p->data, fd_chunk_to_laddr_const( (fd_wksp_t const *)test_out_mems[ out_idx ], chunk ), sz );
  }
}

#define fd_stem_publish( stem, out_idx, sig, chunk, sz, ctl, tsorig, tspub )      \
  do {                                                                            \
    (void)(stem);                                                                 \
    (void)(ctl);                                                                  \
    test_capture_publish( (out_idx), (sig), (chunk), (sz), (tsorig), (tspub) );   \
  } while(0)

#include "fd_repair_tile.c"
#include "fd_rserve.h"

static uchar out_dcache_mem[ OUT_CNT ][ 1UL << 16 ]                 __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar in_dcache_mem [ sizeof(fd_snapshot_manifest_t) + 4096 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static ulong test_metrics_mem[ FD_METRICS_TOTAL_SZ/sizeof(ulong) + 256 ] __attribute__((aligned(128)));
static uchar ev_mcache_mem[ FD_MCACHE_FOOTPRINT( EV_DEPTH, 0UL ) ]   __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar ev_dcache_mem[ 1UL << 23 ]                              __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar rserve_mem   [ 1UL << 16 ]                              __attribute__((aligned(128)));
static uchar blockdb_mem  [ 1UL << 20 ]                              __attribute__((aligned(FD_BLOCKDB_ALIGN)));
static uchar ks_mem       [ FD_KEYSWITCH_FOOTPRINT ]                 __attribute__((aligned(FD_KEYSWITCH_ALIGN)));

static fd_event_reporter_t ev_reporter[ 1 ];
static fd_stem_context_t   dummy_stem [ 1 ];
static fd_sha512_t         test_sha   [ 1 ];
static fd_rserve_t *       test_rserve;
static fd_blockdb_t *      test_blockdb;
static fd_keyswitch_t *    test_ks;
static uchar *             test_scratch_mem;
static ulong               test_scratch_sz;
static long                test_sim_now_ns;

static uchar       self_priv [ 32 ];
static uchar       self_priv2[ 32 ];
static uchar       peer_priv [ 32 ];
static uchar       peer2_priv[ 32 ];
static fd_pubkey_t self_pub;
static fd_pubkey_t self_pub2;
static fd_pubkey_t peer_pub;
static fd_pubkey_t peer2_pub;

static uint   const SELF_IP    = 0x0A000001U;
static uint   const PEER_IP    = 0x0A000002U;
static uint   const PEER2_IP   = 0x0A000003U;
static ushort const PEER_PORT  = 0x2329U;
static ushort const PEER2_PORT = 0x232AU;

static inline void
reset_pubs( void ) {
  test_pub_head = 0UL;
  test_pub_tail = 0UL;
}

static inline void
set_sim_clock( fd_repair_tile_t * ctx,
               long               now_ns ) {
  test_sim_now_ns = now_ns;
  fd_clock_tile_set( ctx->clock, now_ns );
}

static inline void
advance_sim_clock( fd_repair_tile_t * ctx,
                   long               delta_ns ) {
  set_sim_clock( ctx, test_sim_now_ns + delta_ns );
}

static ulong
count_events( ulong type ) {
  ulong cnt   = 0UL;
  ulong limit = fd_ulong_min( ev_reporter->seq, EV_DEPTH );
  ulong start = ev_reporter->seq - limit;
  for( ulong s=start; s<ev_reporter->seq; s++ ) {
    if( FD_EVENT_SIG_TYPE( ev_reporter->mcache[ fd_mcache_line_idx( s, EV_DEPTH ) ].sig ) == type ) {
      cnt++;
    }
  }
  return cnt;
}

static ulong
collect_out_fecs( ulong                 slot,
                  fd_repair_out_fec_t * out,
                  ulong                 max_out ) {
  ulong cnt = 0UL;
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t const * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_OUT ) continue;
    fd_repair_out_fec_t const * f = (fd_repair_out_fec_t const *)fd_type_pun_const( p->data );
    if( slot == ULONG_MAX || f->slot == slot ) {
      if( out && cnt < max_out ) out[ cnt ] = *f;
      cnt++;
    }
  }
  return cnt;
}

static int
find_out_fec( ulong                 slot,
              fd_repair_out_fec_t * out ) {
  return collect_out_fecs( slot, out, 1UL ) > 0UL;
}

static fd_repair_tile_t *
setup_tile( int allow_private,
            int report_reqs,
            int with_snapin ) {
  reset_pubs();
  fd_memset( test_metrics_mem, 0, sizeof(test_metrics_mem) );
  fd_metrics_tl = test_metrics_mem;

  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( ev_mcache_mem, EV_DEPTH, 0UL, 0UL ) );
  FD_TEST( mcache );

  fd_memset( ev_reporter, 0, sizeof(ev_reporter) );
  ev_reporter->mcache    = mcache;
  ev_reporter->depth     = EV_DEPTH;
  ev_reporter->seq_store = fd_mcache_seq_laddr( mcache );
  ev_reporter->mem       = (fd_wksp_t *)ev_dcache_mem;
  ev_reporter->mtu       = max_event_sz( NULL );
  ev_reporter->wmark     = (sizeof(ev_dcache_mem) >> FD_CHUNK_LG_SZ)
                         - ((ev_reporter->mtu + FD_CHUNK_SZ - 1UL) >> FD_CHUNK_LG_SZ)
                         - 2UL;
  fd_event_tl            = ev_reporter;

  repair_tile_cfg_t const cfg = {
    .slot_max       = 64UL,
    .fec_max        = 2048UL,
    .fec_blk_max    = 64UL,
    .peer_max       = 256UL,
    .sign_cnt       = 2UL,
    .sign_depth     = 128UL,
    .timer_per_role = 512UL,
    .pend_max       = 1024UL,
  };
  ulong need = repair_tile_layout( NULL, &cfg, NULL );

  if( test_scratch_sz < need ) {
    free( test_scratch_mem );
    test_scratch_mem = aligned_alloc( 128UL, need );
    FD_TEST( test_scratch_mem );
    test_scratch_sz = need;
  }
  fd_memset( test_scratch_mem, 0, need );

  repair_tile_ptrs_t ptrs = {0};
  FD_TEST( repair_tile_layout( test_scratch_mem, &cfg, &ptrs ) == need );

  fd_repair_tile_t * ctx      = ptrs.ctx;
  void *             repair_mem   = ptrs.repair_mem;
  void *             strat_mem    = ptrs.strat_mem;
  void *             sched_mem    = ptrs.sched_mem;
  void *             mleaders_mem = ptrs.mleaders_mem;
  ctx->event_blk_buf          = ptrs.event_blk_buf;
  ctx->report_buf             = ptrs.report_buf;

  ulong const slot_max       = cfg.slot_max;
  ulong const fec_max        = cfg.fec_max;
  ulong const fec_blk_max    = cfg.fec_blk_max;
  ulong const peer_max       = cfg.peer_max;
  ulong const timer_per_role = cfg.timer_per_role;
  ulong const pend_max       = cfg.pend_max;
  ulong const sign_cnt       = cfg.sign_cnt;
  ulong const sign_depth     = cfg.sign_depth;

  ctx->seed                   = 0xCAFEBABE12345678UL;
  ctx->timer_per_role         = timer_per_role;
  ctx->identity_pubkey        = self_pub;
  ctx->allow_private_address  = allow_private;
  ctx->report_repair_requests = report_reqs;
  ctx->has_snapin_link        = with_snapin;

  fd_clock_tile_init( ctx->clock );
  set_sim_clock( ctx, TEST_T0_NS );
  FD_TEST( fd_rng_join( fd_rng_new( ctx->rng, 1U, 42UL ) ) );
  FD_TEST( fd_sha512_join( fd_sha512_new( ctx->sha512 ) ) );

  for( ulong i=0UL; i<sizeof(ctx->rnonce_ss->bytes); i++ ) {
    ctx->rnonce_ss->bytes[ i ] = (uchar)(0x30U + i);
  }

  test_ks        = fd_keyswitch_join( fd_keyswitch_new( ks_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  ctx->keyswitch = test_ks;
  FD_TEST( test_ks );

  repair_out_ctx_t * outs[ OUT_CNT ] = {
    &ctx->repair_out,
    &ctx->repair_rserve,
    &ctx->repair_net,
    &ctx->sign_out[ 0 ],
    &ctx->sign_out[ 1 ],
  };
  ulong const omtus[ OUT_CNT ] = {
    sizeof(fd_repair_out_fec_t),
    sizeof(fd_repair_out_blk_t),
    FD_NET_MTU,
    FD_REPAIR_SIG_SER_MAX,
    FD_REPAIR_SIG_SER_MAX,
  };
  ctx->sign_out_cnt = sign_cnt;

  for( ulong i=0UL; i<OUT_CNT; i++ ) {
    test_out_mems[ i ] = out_dcache_mem[ i ];
    *outs[ i ] = (repair_out_ctx_t){
      .idx   = i,
      .mem   = (fd_wksp_t *)out_dcache_mem[ i ],
      .mtu   = omtus[ i ],
      .wmark = (sizeof(out_dcache_mem[ i ]) >> FD_CHUNK_LG_SZ)
             - ((omtus[ i ] + FD_CHUNK_SZ - 1UL) >> FD_CHUNK_LG_SZ)
             - 2UL,
    };
  }

  uint const kinds[ IN_CNT ] = {
    IN_KIND_SHRED_OUT,
    IN_KIND_SHRED_REPAIR,
    IN_KIND_VOTOR,
    IN_KIND_REPLAY_SLOT,
    IN_KIND_REPLAY_REPAIR,
    IN_KIND_REPLAY_EPOCH,
    IN_KIND_GOSSIP,
    IN_KIND_GENESI,
    IN_KIND_SNAPIN,
    IN_KIND_SIGN,
    IN_KIND_SIGN,
  };
  ulong const imtus[ IN_CNT ] = {
    sizeof(fd_shred_message_t),
    FD_REPAIR_NET_FRAME_MAX,
    sizeof(fd_votor_msg_t),
    sizeof(fd_replay_message_t),
    sizeof(fd_replay_message_t),
    FD_EPOCH_OUT_MTU,
    sizeof(fd_gossip_update_message_t),
    sizeof(fd_genesis_meta_t) + 64UL,
    sizeof(fd_snapshot_manifest_t),
    FD_ED25519_SIG_SZ,
    FD_ED25519_SIG_SZ,
  };

  for( ulong i=0UL; i<IN_CNT; i++ ) {
    ctx->in_kind[ i ]  = kinds[ i ];
    ctx->in_links[ i ] = (repair_in_ctx_t){
      .mem      = (fd_wksp_t *)in_dcache_mem,
      .wmark    = (sizeof(in_dcache_mem) >> FD_CHUNK_LG_SZ) - 1UL,
      .mtu      = imtus[ i ],
      .sign_idx = (i == IN_SIGN_0) ? 0UL : ((i == IN_SIGN_1) ? 1UL : ULONG_MAX),
    };
  }

  ctx->repair   = fd_repair_join      ( fd_repair_new      ( repair_mem, slot_max, fec_max, fec_blk_max, 0x1111UL ) );
  ctx->strat    = fd_repair_strat_join( fd_repair_strat_new( strat_mem,  peer_max, 0x2222UL, &self_pub, allow_private ) );
  ctx->sched    = fd_repair_sched_join( fd_repair_sched_new( sched_mem,  timer_per_role, pend_max, sign_cnt, sign_depth, &self_pub, 8701U, 0x3333UL ) );
  ctx->mleaders = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  FD_TEST( ctx->repair   );
  FD_TEST( ctx->strat    );
  FD_TEST( ctx->sched    );
  FD_TEST( ctx->mleaders );

  fd_repair_sched_set_report_events( ctx->sched, report_reqs );

  uchar sec[ 32 ] = { 0x42 };
  test_rserve  = fd_rserve_join ( fd_rserve_new ( rserve_mem,  64UL, 7UL, sec ) );
  test_blockdb = fd_blockdb_join( fd_blockdb_new( blockdb_mem, 16UL, 8UL ) );
  FD_TEST( test_rserve  );
  FD_TEST( test_blockdb );
  return ctx;
}

static int
feed_frag_rx_ns( fd_repair_tile_t * ctx,
                 ulong              in_idx,
                 ulong              sig,
                 void const *       payload,
                 ulong              sz,
                 long               rx_ns ) {
  int bf = before_frag( ctx, in_idx, 0UL, sig );
  if( bf != 0 ) return bf;

  if( payload ) {
    ulong copy_sz = sz;
    if( !copy_sz && in_idx == IN_GENESI ) {
      copy_sz = sizeof(fd_genesis_meta_t);
    } else if( !copy_sz && in_idx == IN_REPLAY_EPOCH ) {
      fd_epoch_info_msg_t const * em = (fd_epoch_info_msg_t const *)payload;
      copy_sz = fd_epoch_info_msg_sz( em->staked_vote_cnt, em->staked_id_cnt );
    } else if( !copy_sz && in_idx == IN_SNAPIN && fd_ssmsg_sig_message( sig ) != FD_SSMSG_DONE ) {
      copy_sz = sizeof(fd_snapshot_manifest_t);
    }
    if( copy_sz ) {
      FD_TEST( copy_sz <= sizeof(in_dcache_mem) );
      fd_memcpy( in_dcache_mem, payload, copy_sz );
    }
  }

  long  rx_tick = fd_clock_tile_wallclock_to_tickcount( ctx->clock, rx_ns );
  ulong tscomp  = fd_frag_meta_ts_comp( rx_tick );
  during_frag( ctx, in_idx, 0UL, sig, 0UL, sz, 0UL );
  after_frag ( ctx, in_idx, 0UL, sig, sz, tscomp, tscomp, dummy_stem );
  return 0;
}

static int
feed_frag( fd_repair_tile_t * ctx,
           ulong              in_idx,
           ulong              sig,
           void const *       payload,
           ulong              sz ) {
  return feed_frag_rx_ns( ctx, in_idx, sig, payload, sz, fd_clock_tile_now( ctx->clock ) );
}

static int
tick_tile( fd_repair_tile_t * ctx ) {
  int poll_in = 1;
  int busy    = 0;
  after_credit( ctx, dummy_stem, &poll_in, &busy );
  return poll_in;
}

/* Mock sign tiles enforcing real fd_keyguard_payload_authorize & link affinity. */
static ulong
drain_sign( fd_repair_tile_t *  ctx,
            fd_pubkey_t const * pub,
            uchar const         priv[ 32 ] ) {
  fd_keyguard_authority_t auth[ 1 ];
  fd_memset( auth, 0, sizeof(auth) );
  fd_memcpy( auth->identity_pubkey, pub->uc, 32UL );

  ulong cnt = 0UL;
  ulong end = test_pub_tail;
  for( ulong i=test_pub_head; i<end; i++ ) {
    test_pub_t * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_SIGN_0 && p->out_idx != OUT_SIGN_1 ) continue;

    int stype = (int)(uint)(p->sig & 0xFFFFFFFFUL);
    FD_TEST( fd_keyguard_payload_authorize( auth, p->data, p->sz, FD_KEYGUARD_ROLE_REPAIR, stype ) );

    uchar sig64[ FD_ED25519_SIG_SZ ];
    uchar h    [ 32 ];
    if( stype == FD_KEYGUARD_SIGN_TYPE_ED25519 ) {
      fd_ed25519_sign( sig64, p->data, p->sz, pub->uc, priv, test_sha );
    } else {
      FD_TEST( stype == FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519 );
      fd_sha256_hash( p->data, p->sz, h );
      fd_ed25519_sign( sig64, h, 32UL, pub->uc, priv, test_sha );
    }

    ulong sign_in = (p->out_idx == OUT_SIGN_0) ? IN_SIGN_0 : IN_SIGN_1;
    p->out_idx    = ULONG_MAX;
    FD_TEST( feed_frag( ctx, sign_in, p->sig, sig64, FD_ED25519_SIG_SZ ) == 0 );
    cnt++;
  }
  return cnt;
}

static ulong
wrap_udp( uchar *       out,
          uint          sip,
          ushort        spt_net,
          uchar const * pl,
          ulong         pl_sz ) {
  fd_ip4_udp_hdrs_t * h = (fd_ip4_udp_hdrs_t *)out;
  fd_ip4_udp_hdr_init( h, pl_sz, sip, fd_ushort_bswap( spt_net ) );
  h->ip4->daddr       = SELF_IP;
  h->ip4->net_tot_len = fd_ushort_bswap( (ushort)(pl_sz + sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t)) );
  h->ip4->check       = 0U;
  h->ip4->check       = fd_ip4_hdr_check_fast( h->ip4 );
  h->udp->net_sport   = spt_net;
  h->udp->net_dport   = fd_ushort_bswap( 8701U );
  h->udp->net_len     = fd_ushort_bswap( (ushort)(pl_sz + sizeof(fd_udp_hdr_t)) );
  h->udp->check       = 0U;
  if( pl_sz ) fd_memcpy( out + sizeof(fd_ip4_udp_hdrs_t), pl, pl_sz );
  return sizeof(fd_ip4_udp_hdrs_t) + pl_sz;
}

static inline ulong
repair_netmux_sig( uint   sip,
                   ushort spt_net ) {
  return fd_disco_netmux_sig( sip, spt_net, SELF_IP, DST_PROTO_REPAIR, sizeof(fd_ip4_udp_hdrs_t) );
}

static fd_hash_t
compute_dmr( ulong             pslot,
             fd_hash_t const * pbid,
             uint              cnt,
             uchar             roots[][ FD_SHRED_MERKLE_NODE_SZ ] ) {
  static uchar tmem[ FD_BMTREE_COMMIT_FOOTPRINT( 11UL ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  fd_bmtree_commit_t * t = fd_bmtree_commit_init( tmem, FD_SHRED_MERKLE_NODE_SZ, FD_BMTREE_LONG_PREFIX_SZ, 11UL );
  fd_bmtree_node_t leaf[ 1 ];
  for( uint k=0U; k<cnt; k++ ) {
    fd_memset( leaf->hash, 0, 32UL );
    fd_memcpy( leaf->hash, roots[ k ], FD_SHRED_MERKLE_NODE_SZ );
    fd_bmtree_commit_append( t, leaf, 1UL );
  }

  fd_sha256_t sha[ 1 ];
  fd_sha256_init  ( sha );
  fd_sha256_append( sha, &pslot,   8UL  );
  fd_sha256_append( sha, pbid->uc, 32UL );
  fd_sha256_append( sha, &cnt,     4UL  );
  fd_sha256_fini  ( sha, leaf->hash );
  fd_bmtree_commit_append( t, leaf, 1UL );

  fd_hash_t bid;
  fd_memcpy( bid.uc, fd_bmtree_commit_fini( t ), 32UL );
  return bid;
}

static void
send_peer( fd_repair_tile_t *  ctx,
           fd_pubkey_t const * pk,
           uint                ip4,
           ushort              pt_net,
           ushort              sv ) {
  fd_gossip_update_message_t m = { .tag = FD_GOSSIP_UPDATE_TAG_CONTACT_INFO };
  fd_memcpy( m.origin, pk->uc, 32UL );
  m.contact_info->value->shred_version = sv;
  m.contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_SERVE_REPAIR ] = (fd_gossip_socket_t){
    .port = pt_net,
    .ip4  = ip4,
  };
  FD_TEST( feed_frag( ctx, IN_GOSSIP, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &m, FD_GOSSIP_UPDATE_SZ_CONTACT_INFO ) == 0 );
}

static void
send_epoch_ranked( fd_repair_tile_t *             ctx,
                   ulong                          epoch,
                   ulong                          start_slot,
                   ulong                          slot_cnt,
                   fd_vote_stake_weight_t const * vote_weights,
                   ulong                          vote_cnt,
                   fd_stake_weight_t const *      id_weights,
                   ulong                          id_cnt ) {
  static uchar buf[ FD_EPOCH_OUT_MTU ];
  fd_epoch_info_msg_t * em = (fd_epoch_info_msg_t *)buf;
  fd_memset( em, 0, sizeof(*em) );
  em->epoch                          = epoch;
  em->start_slot                     = start_slot;
  em->slot_cnt                       = slot_cnt;
  em->staked_vote_cnt                = vote_cnt;
  em->staked_id_cnt                  = id_cnt;
  em->epoch_schedule.slots_per_epoch        = slot_cnt;
  em->features.geo_aware_leader_schedule    = FD_FEATURE_DISABLED;
  em->ns_per_slot                           = 400000000UL;

  fd_vote_stake_weight_t * vw = fd_epoch_info_msg_stake_weights( em );
  fd_stake_weight_t *      iw = fd_epoch_info_msg_id_weights( em );
  if( vote_cnt ) fd_memcpy( vw, vote_weights, vote_cnt * sizeof(fd_vote_stake_weight_t) );
  if( id_cnt   ) fd_memcpy( iw, id_weights,   id_cnt   * sizeof(fd_stake_weight_t)      );
  FD_TEST( feed_frag( ctx, IN_REPLAY_EPOCH, 4UL, em, 0UL ) == 0 );
}

static void
send_stakes( fd_repair_tile_t *  ctx,
             ulong               slot_cnt,
             fd_pubkey_t const * pks,
             ulong const *       stakes,
             ulong               cnt ) {
  static fd_vote_stake_weight_t vw[ 256 ];
  static fd_stake_weight_t      iw[ 256 ];
  FD_TEST( cnt <= 256UL );
  for( ulong i=0UL; i<cnt; i++ ) {
    vw[ i ] = (fd_vote_stake_weight_t){
      .vote_key = pks[ i ],
      .id_key   = pks[ i ],
      .stake    = stakes[ i ],
      .rank     = (ushort)i,
    };
    iw[ i ] = (fd_stake_weight_t){
      .key   = pks[ i ],
      .stake = stakes[ i ],
    };
  }
  send_epoch_ranked( ctx, 0UL, 0UL, slot_cnt, vw, cnt, iw, cnt );
}

static void
send_root( fd_repair_tile_t * ctx,
           ulong              slot,
           fd_hash_t const *  bid ) {
  fd_replay_message_t m = {
    .root_advanced = {
      .slot     = slot,
      .block_id = *bid,
    },
  };
  FD_TEST( feed_frag( ctx, IN_REPLAY_SLOT, REPLAY_SIG_ROOT_ADVANCED, &m, sizeof(fd_replay_root_advanced_t) ) == 0 );
}

static int
send_cert_agg( fd_repair_tile_t *   ctx,
               uint                 kind,
               ulong                slot,
               fd_hash_t const *    bid,
               fd_bls_set_t const * agg_set,
               fd_bls_set_t const * agg2_set ) {
  fd_votor_msg_t m;
  fd_memset( &m, 0, sizeof(m) );
  m.certed.kind     = kind;
  m.certed.slot     = slot;
  m.certed.block_id = *bid;
  if( agg_set  ) fd_bls_set_copy( m.certed.agg.set,  agg_set  );
  if( agg2_set ) fd_bls_set_copy( m.certed.agg2.set, agg2_set );
  return feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_CERTED, &m, sizeof(fd_votor_certed_t) );
}

static int
send_cert( fd_repair_tile_t * ctx,
           uint               kind,
           ulong              slot,
           fd_hash_t const *  bid ) {
  return send_cert_agg( ctx, kind, slot, bid, NULL, NULL );
}

static int
send_quorum( fd_repair_tile_t * ctx,
             uint               kind,
             ulong              slot,
             fd_hash_t const *  bid ) {
  fd_votor_msg_t m = {
    .quorum = {
      .kind     = kind,
      .slot     = slot,
      .block_id = *bid,
    },
  };
  return feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_QUORUM, &m, sizeof(fd_votor_quorum_t) );
}

static void
send_ping( fd_repair_tile_t *  ctx,
           fd_pubkey_t const * pk,
           uchar const         priv[ 32 ],
           uint                sip,
           ushort              spt_net,
           fd_hash_t const *   tok,
           int                 is_bid,
           int                 bad_sig,
           ulong               pad ) {
  uchar psig [ 64 ];
  uchar wire [ FD_REPAIR_PING_DE_SZ ];
  uchar frame[ FD_REPAIR_NET_FRAME_MAX ];

  fd_ed25519_sign( psig, tok->uc, 32UL, pk->uc, priv, test_sha );
  if( bad_sig ) psig[ 0 ] ^= 0xFFU;

  ulong psz = is_bid ? fd_repair_block_id_ping_ser( pk, tok, psig, wire )
                     : fd_repair_ping_ser         ( pk, tok, psig, wire );
  ulong fsz = wrap_udp( frame, sip, spt_net, wire, psz );
  if( pad ) fd_memset( frame + fsz, 0xEE, pad );
  FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( sip, spt_net ), frame, fsz + pad ) == 0 );
}

static int
send_fec_rx( fd_repair_tile_t * ctx,
             ulong              slot,
             uint               fec_idx,
             ushort             poff,
             fd_hash_t const *  mr,
             fd_hash_t const *  cmr,
             int                dcomp,
             int                scomp,
             int                is_hdr,
             ulong              hps,
             fd_hash_t const *  hpbid,
             int                is_upd,
             ulong              ups,
             fd_hash_t const *  upbid,
             ulong              sig,
             long               rx_ns ) {
  fd_fec_complete_t m;
  fd_memset( &m, 0, sizeof(m) );
  m.merkle_root                    = *mr;
  m.chained_merkle_root            = *cmr;
  m.data_shred_rcvd                = 0xFFFFFFFFU;
  m.turbine_shred_cnt              = (sig == SHRED_SIG_FEC_COMPLETE) ? 32UL : 0UL;
  m.last_shred_hdr.variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 0 );
  m.last_shred_hdr.slot            = slot;
  m.last_shred_hdr.idx             = fec_idx + (uint)FD_FEC_SHRED_CNT - 1U;
  m.last_shred_hdr.fec_set_idx     = fec_idx;
  m.last_shred_hdr.data.parent_off = poff;
  m.last_shred_hdr.data.flags      = (uchar)((dcomp ? FD_SHRED_DATA_FLAG_DATA_COMPLETE : 0) |
                                             (scomp ? FD_SHRED_DATA_FLAG_SLOT_COMPLETE : 0));

  if( is_hdr ) {
    m.is_block_header           = 1U;
    m.block_marker.block_header = (fd_block_header_t){
      .parent_slot     = hps,
      .parent_block_id = *hpbid,
    };
  }
  if( is_upd ) {
    m.is_update_parent           = 1U;
    m.block_marker.update_parent = (fd_update_parent_t){
      .new_parent_slot     = ups,
      .new_parent_block_id = *upbid,
    };
  }
  return feed_frag_rx_ns( ctx, IN_SHRED_OUT, sig, &m, sizeof(m), rx_ns );
}

static int
send_fec( fd_repair_tile_t * ctx,
          ulong              slot,
          uint               fec_idx,
          ushort             poff,
          fd_hash_t const *  mr,
          fd_hash_t const *  cmr,
          int                dcomp,
          int                scomp,
          int                is_hdr,
          ulong              hps,
          fd_hash_t const *  hpbid,
          int                is_upd,
          ulong              ups,
          fd_hash_t const *  upbid,
          ulong              sig ) {
  return send_fec_rx( ctx, slot, fec_idx, poff, mr, cmr, dcomp, scomp,
                      is_hdr, hps, hpbid, is_upd, ups, upbid, sig, fd_clock_tile_now( ctx->clock ) );
}

static int
send_shred_ex( fd_repair_tile_t * ctx,
               ulong              slot,
               uint               idx,
               ushort             poff,
               fd_hash_t const *  mr,
               uint               rnonce,
               int                scomp,
               uint               src_tag,
               int                res_code,
               long               rx_ns ) {
  fd_shred_base_t m;
  fd_memset( &m, 0, sizeof(m) );
  m.merkle_root           = *mr;
  m.rnonce                = rnonce;
  m.shred.variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 0 );
  m.shred.slot            = slot;
  m.shred.idx             = idx;
  m.shred.fec_set_idx     = (idx / (uint)FD_FEC_SHRED_CNT) * (uint)FD_FEC_SHRED_CNT;
  m.shred.data.parent_off = poff;
  m.shred.data.flags      = (uchar)(scomp ? FD_SHRED_DATA_FLAG_SLOT_COMPLETE : 0);
  m.shred.data.size       = FD_SHRED_DATA_HEADER_SZ;

  ulong sig = ((ulong)(uint)res_code << 32) | (ulong)src_tag;
  return feed_frag_rx_ns( ctx, IN_SHRED_OUT, sig, &m, sizeof(m), rx_ns );
}

static int
send_shred( fd_repair_tile_t * ctx,
            ulong              slot,
            uint               idx,
            ushort             poff,
            fd_hash_t const *  mr,
            uint               rnonce,
            int                scomp ) {
  return send_shred_ex( ctx, slot, idx, poff, mr, rnonce, scomp,
                        SHRED_SIG_SRC_REPAIR, SHRED_SIG_RESULT_OKAY, fd_clock_tile_now( ctx->clock ) );
}

/* Reliable boot backpressure, deferred shred_version, and ping probes. */
static void
test_boot_backpressure_and_shred_version( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 1, 1 );
  fd_hash_t gh   = {{ 0x12, 0x34, 0x56, 0x78 }};
  fd_hash_t mr11 = {{ 0x11 }};
  fd_hash_t cmr0 = {0};
  ushort    sv   = compute_shred_version( gh.uc, NULL, 0UL );

  /* Pre-root shreds and relevant votor certs backpressure with -1; irrelevant sigs filter with +1. */
  FD_TEST( send_shred( ctx, 11UL, 1U, 1U, &mr11, 0U, 0 ) == -1 );
  FD_TEST( send_cert ( ctx, FD_CERT_KIND_NOTAR, 11UL, &mr11 ) == -1 );
  FD_TEST( feed_frag ( ctx, IN_VOTOR, FD_VOTOR_SIG_SKIP_TIMEOUT, &mr11, 8UL ) == 1 );
  FD_TEST( feed_frag ( ctx, IN_SHRED_REPAIR, 0UL, &mr11, 8UL ) == 1 );

  send_peer( ctx, &peer_pub,  PEER_IP,  PEER_PORT,  sv );
  send_peer( ctx, &peer2_pub, PEER2_IP, PEER2_PORT, (ushort)(sv ^ 1U) );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer_pub  )->ip4 == PEER_IP  );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer2_pub )->ip4 == PEER2_IP );

  /* genesi_out arrives before manifest -> shred_version waits for DONE. */
  fd_genesis_meta_t gmeta = { .genesis_hash = gh };
  FD_TEST( feed_frag( ctx, IN_GENESI, sizeof(gmeta), &gmeta, 0UL ) == 0 );
  FD_TEST( ctx->repair->root == ULONG_MAX );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer2_pub ) != NULL );

  static fd_snapshot_manifest_t manif;
  fd_memset( &manif, 0, sizeof(manif) );
  manif.slot         = 10UL;
  manif.has_block_id = 1;
  manif.block_id[0]  = 0xAAU;

  /* A full manifest with other hard forks than the incremental must not drop current peers. */
  manif.hard_fork_cnt = 1UL;
  manif.hard_forks[0] = (fd_hard_fork_t){ .slot = 5UL, .cnt = 1UL };
  FD_TEST( compute_shred_version( gh.uc, manif.hard_forks, 1UL ) != sv );
  FD_TEST( feed_frag( ctx, IN_SNAPIN, fd_ssmsg_sig( FD_SSMSG_MANIFEST_FULL ), &manif, 0UL ) == 0 );
  FD_TEST( ctx->repair->root == ULONG_MAX );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer_pub  ) );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer2_pub ) );
  manif.hard_fork_cnt = 0UL;
  FD_TEST( feed_frag( ctx, IN_SNAPIN, fd_ssmsg_sig( FD_SSMSG_MANIFEST_INCREMENTAL ), &manif, 0UL ) == 0 );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer2_pub ) );

  /* FD_SSMSG_DONE initializes root authoritatively and unblocks shred_out! */
  FD_TEST( feed_frag( ctx, IN_SNAPIN, fd_ssmsg_sig( FD_SSMSG_DONE ), NULL, 0UL ) == 0 );
  FD_TEST( ctx->repair->root == 10UL );
  FD_TEST(  fd_repair_strat_query( ctx->strat, &peer_pub  ) );
  FD_TEST( !fd_repair_strat_query( ctx->strat, &peer2_pub ) );

  fd_hash_t root_bid = {{ 0xAA }};
  FD_TEST( send_fec( ctx, 11UL, 0U, 1U, &mr11, &cmr0, 1, 1, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  fd_repair_out_fec_t out_f;
  FD_TEST( find_out_fec( 11UL, &out_f ) );
  FD_TEST( out_f.parent_slot == 10UL );

  /* Staked peer address change queues a proactive ping probe drained in after_credit. */
  ulong st = 500000000000UL;
  send_stakes( ctx, 1000UL, &peer_pub, &st, 1UL );
  reset_pubs();
  ulong probes_before = fd_repair_sched_metrics( ctx->sched )->ping_probe_tx;
  send_peer( ctx, &peer_pub, PEER_IP, (ushort)(PEER_PORT + 1U), sv );
  tick_tile( ctx );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->ping_probe_tx == probes_before + 1UL );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );

  FD_LOG_NOTICE(( "pass: test_boot_backpressure_and_shred_version" ));
}

/* Legacy !snap_has_block_id wildcard boot, root_dmr remapping, and catchup. */
static void
test_legacy_snapshot_boot_wildcard_and_root_remapping( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 1 );
  static fd_snapshot_manifest_t manif;
  fd_memset( &manif, 0, sizeof(manif) );
  manif.slot         = 100UL;
  manif.has_block_id = 0;

  FD_TEST( feed_frag( ctx, IN_SNAPIN, fd_ssmsg_sig( FD_SSMSG_MANIFEST_FULL ), &manif, 0UL ) == 0 );
  FD_TEST( feed_frag( ctx, IN_SNAPIN, fd_ssmsg_sig( FD_SSMSG_DONE ), NULL, 0UL ) == 0 );
  FD_TEST( ctx->repair->root == ULONG_MAX );

  /* Replay announces initial_block_id rand_root at slot 100 via ROOT_ADVANCED. */
  fd_hash_t rand_root = {{ 0xDE, 0xAD, 0xBE, 0xEF }};
  fd_hash_t real_snap = {{ 0x11, 0x22, 0x33, 0x44 }};
  fd_hash_t mr101     = {{ 0xA1 }};
  fd_hash_t cmr0      = {0};
  FD_TEST( send_shred( ctx, 101UL, 1U, 1U, &mr101, 0U, 0 ) == -1 );
  send_root( ctx, 100UL, &rand_root );
  FD_TEST( ctx->repair->root == 100UL );
  FD_TEST( !ctx->repair->snap_has_block_id );

  /* Unstaked node updates catchup_slot on Votor repair AND SHRED_SIG_FUTURE. */
  fd_votor_msg_t vm = { .repair = { .slot = 150UL } };
  FD_TEST( feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_REPAIR, &vm, sizeof(fd_votor_repair_t) ) == 0 );
  FD_TEST( feed_frag( ctx, IN_SHRED_OUT, fd_shred_sig_future( 160UL ), NULL, 0UL ) == 0 );
  FD_TEST( ctx->catchup_slot == 160UL );

  /* Once self becomes staked, untrusted SHRED_SIG_FUTURE is ignored while Votor repair still advances. */
  ulong st = 1000000000000UL;
  send_stakes( ctx, 1000UL, &self_pub, &st, 1UL );
  FD_TEST( fd_repair_strat_self_staked( ctx->strat ) );
  FD_TEST( feed_frag( ctx, IN_SHRED_OUT, fd_shred_sig_future( 180UL ), NULL, 0UL ) == 0 );
  FD_TEST( ctx->catchup_slot == 160UL );

  /* Direct child 101 naming real_snap matches root wildcard and remaps parent_block_id -> rand_root. */
  uchar r101[ 1 ][ 20 ];
  fd_memcpy( r101[ 0 ], mr101.uc, 20UL );
  fd_hash_t exp_bid = compute_dmr( 100UL, &real_snap, 1U, r101 );

  reset_pubs();
  FD_TEST( send_fec( ctx, 101UL, 0U, 1U, &mr101, &cmr0, 1, 1, 1, 100UL, &real_snap, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );

  fd_repair_out_fec_t f;
  FD_TEST( find_out_fec( 101UL, &f ) );
  FD_TEST( f.parent_slot == 100UL );
  FD_TEST( fd_hash_eq( &f.parent_block_id, &rand_root ) );
  FD_TEST( fd_hash_eq( &f.block_id, &exp_bid ) );

  FD_LOG_NOTICE(( "pass: test_legacy_snapshot_boot_wildcard_and_root_remapping" ));
}

/* Genesis bootstrap and non-bootstrap joiners (parent_slot == 0). */
static void
test_genesis_bootstrap_and_non_bootstrap_join( void ) {
  /* Bootstrap node initializes root 0 and caught_up == 1 immediately. */
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 1 );
  fd_hash_t gh       = {{ 0x99, 0x88, 0x77, 0x66 }};
  fd_hash_t zero_bid = {0};
  fd_hash_t mr1      = {{ 0x01 }};
  fd_hash_t cmr0     = {0};

  fd_genesis_meta_t gboot = { .genesis_hash = gh, .bootstrap = 1UL };
  FD_TEST( feed_frag( ctx, IN_GENESI, sizeof(gboot), &gboot, 0UL ) == 0 );
  FD_TEST( ctx->repair->root == 0UL );
  FD_TEST( ctx->caught_up == 1 );
  FD_TEST( send_fec( ctx, 1UL, 0U, 1U, &mr1, &cmr0, 1, 1, 1, 0UL, &zero_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  fd_repair_out_fec_t f;
  FD_TEST( find_out_fec( 1UL, &f ) );
  FD_TEST( f.parent_slot == 0UL );
  FD_TEST( fd_hash_check_zero( &f.parent_block_id ) );

  /* Non-bootstrap joiner without snapshot link initializes root 0 on genesi_out. */
  ctx = setup_tile( 1, 0, 0 );
  fd_genesis_meta_t gjoin = { .genesis_hash = gh, .bootstrap = 0UL };
  FD_TEST( feed_frag( ctx, IN_GENESI, sizeof(gjoin), &gjoin, 0UL ) == 0 );
  FD_TEST( ctx->repair->root == 0UL );
  reset_pubs();
  FD_TEST( send_fec( ctx, 1UL, 0U, 1U, &mr1, &cmr0, 1, 1, 1, 0UL, &zero_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  FD_TEST( find_out_fec( 1UL, &f ) );
  FD_TEST( f.slot == 1UL );

  FD_LOG_NOTICE(( "pass: test_genesis_bootstrap_and_non_bootstrap_join" ));
}

/* Real rserve/blockdb roundtrip, 0ms FecSetRoot -> WindowIndexForBlockId,
   and ancestor recursion. */
static void
test_rserve_roundtrip_zero_stall_by_id_and_ancestor_recursion( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 1, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  send_root( ctx, 10UL, &root_bid );
  send_peer( ctx, &peer_pub, PEER_IP, PEER_PORT, 0U );

  ulong st = 1000000000000UL;
  send_stakes( ctx, 1000UL, &peer_pub, &st, 1UL );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  uchar r11[ 2 ][ FD_SHRED_MERKLE_NODE_SZ ];
  uchar r12[ 1 ][ FD_SHRED_MERKLE_NODE_SZ ];
  fd_memset( r11[ 0 ], 0xA1, 20UL );
  fd_memset( r11[ 1 ], 0xA2, 20UL );
  fd_memset( r12[ 0 ], 0xB1, 20UL );

  fd_hash_t bid11 = compute_dmr( 10UL, &root_bid, 2U, r11 );
  fd_hash_t bid12 = compute_dmr( 11UL, &bid11,    1U, r12 );
  FD_TEST( fd_blockdb_insert( test_blockdb, 11UL, &bid11, 10UL, &root_bid, 2U, (uchar const *)r11 ) );
  FD_TEST( fd_blockdb_insert( test_blockdb, 12UL, &bid12, 11UL, &bid11,    1U, (uchar const *)r12 ) );

  /* FINAL cert for slot 12 -> recursively discovers slot 11 without propagating is_finalized. */
  FD_TEST( send_cert( ctx, FD_CERT_KIND_FINAL, 12UL, &bid12 ) == 0 );
  FD_TEST( ctx->first_cert_slot == 12UL );

  static uchar vbdb_mem[ 1UL << 20 ] __attribute__((aligned(FD_BLOCKDB_ALIGN)));
  fd_blockdb_t * vbdb = fd_blockdb_join( fd_blockdb_new( vbdb_mem, 16UL, 99UL ) );
  FD_TEST( vbdb );

  int   pinged           = 0;
  int   pong_ok          = 0;
  int   saw_zero_stall   = 0;
  ulong dslots[ 8 ];
  uint  dfecs [ 8 ];
  ulong dcnt             = 0UL;
  ulong rblks            = 0UL;

  /* Do NOT advance clock inside loop: proves 0ms FecSetRoot -> WindowIndexForBlockId transition! */
  for( ulong iter=0UL; iter<80UL && dcnt < 3UL; iter++ ) {
    tick_tile( ctx );
    drain_sign( ctx, &self_pub, self_priv );
    FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

    while( test_pub_head < test_pub_tail ) {
      test_pub_t p = test_pubs[ test_pub_head++ % PUB_CAP ];
      if( p.out_idx == ULONG_MAX ) continue;

      if( p.out_idx == OUT_REPAIR_OUT ) {
        fd_repair_out_fec_t const * f = (fd_repair_out_fec_t const *)fd_type_pun_const( p.data );
        FD_TEST( p.sig == REPAIR_SIG_FEC );
        FD_TEST( p.sz  == sizeof(*f) );
        FD_TEST( f->is_known == 1U );
        FD_TEST( f->votor_repaired == 1U );
        FD_TEST( f->is_finalized == (uchar)(f->slot == 12UL ? 1U : 0U) );
        FD_TEST( !fd_hash_check_zero( &f->block_id ) );
        dslots[ dcnt ] = f->slot;
        dfecs [ dcnt ] = f->fec_set_idx;
        dcnt++;
      } else if( p.out_idx == OUT_REPAIR_RSERVE ) {
        fd_repair_out_blk_t const * b = (fd_repair_out_blk_t const *)fd_type_pun_const( p.data );
        FD_TEST( p.sig == REPAIR_SIG_BLK );
        FD_TEST( p.sz  == offsetof(fd_repair_out_blk_t, merkle_roots) + (ulong)b->fec_set_cnt * 20UL );
        FD_TEST( fd_blockdb_insert( vbdb, b->slot, &b->block_id, b->parent_slot, &b->parent_block_id, b->fec_set_cnt, (uchar const *)b->merkle_roots ) );
        rblks++;
      } else if( p.out_idx == OUT_REPAIR_NET ) {
        uchar *        pl;
        ulong          psz;
        fd_ip4_hdr_t * ip4;
        fd_udp_hdr_t * udp;
        FD_TEST( fd_ip4_udp_hdr_strip( p.data, p.sz, &pl, &psz, NULL, &ip4, &udp ) );

        uint tag = FD_LOAD( uint, pl );
        if( tag == FD_REPAIR_SERDE_TAG_PONG ) {
          fd_repair_pong_t pong;
          fd_ed25519_sig_t psig;
          fd_pubkey_t      from;
          FD_TEST( fd_repair_pong_de( pl, psz, &pong, psig, &from ) == psz );
          FD_TEST( fd_pubkey_eq( &from, &self_pub ) );
          FD_TEST( fd_ed25519_verify( pong.hash.uc, 32UL, psig, from.uc, test_sha ) == FD_ED25519_SUCCESS );
          FD_TEST( fd_rserve_pong_token_verify( test_rserve, pong.hash.uc, &from, SELF_IP, udp->net_sport ) );
          pong_ok = 1;
          continue;
        }

        uchar signable[ FD_REPAIR_SIG_SER_MAX ];
        ulong ssz = fd_repair_req_sig_ser( pl, psz, signable );
        FD_TEST( fd_ed25519_verify( signable, ssz, pl + 4, self_pub.uc, test_sha ) == FD_ED25519_SUCCESS );

        if( !pinged ) {
          pinged = 1;
          fd_hash_t tok;
          fd_rserve_ping_token( test_rserve, tok.uc, &self_pub, SELF_IP, udp->net_sport );
          send_ping( ctx, &peer_pub, peer_priv, PEER_IP, PEER_PORT, &tok, 1, 0, 0UL );
          drain_sign( ctx, &self_pub, self_priv );
        }

        uchar            proof[ FD_BLOCKDB_PROOF_NODE_MAX * 20UL ];
        uchar            res  [ FD_REPAIR_RES_DE_MAX ];
        uchar            frame[ FD_REPAIR_NET_FRAME_MAX ];
        fd_ed25519_sig_t rsig;
        fd_pubkey_t      s;
        fd_pubkey_t      r;
        ulong            ts;
        uint             nonce;

        if( tag == FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ) {
          fd_repair_parent_fec_set_count_t rq;
          FD_TEST( fd_repair_req_parent_and_fec_set_count_de( pl, psz, &rq, rsig, &s, &r, &ts, &nonce ) == psz );
          fd_blockdb_blk_t const * b = fd_blockdb_query( test_blockdb, rq.slot, &rq.block_id );
          FD_TEST( b );
          int plen = fd_blockdb_proof( test_blockdb, b, b->fec_set_cnt, proof );
          FD_TEST( plen >= 0 );
          ulong rsz  = fd_repair_res_parent_fec_set_count_ser( b->fec_set_cnt, b->parent_slot, &b->parent_block_id,
                                                               proof, (ulong)plen * 20UL, nonce, res, sizeof(res) );
          ulong fsz  = wrap_udp( frame, PEER_IP, PEER_PORT, res, rsz );
          FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( PEER_IP, PEER_PORT ), frame, fsz ) == 0 );
        } else if( tag == FD_REPAIR_SERDE_TAG_FEC_SET_ROOT ) {
          fd_repair_fec_set_root_t rq;
          FD_TEST( fd_repair_req_fec_set_root_de( pl, psz, &rq, rsig, &s, &r, &ts, &nonce ) == psz );
          fd_blockdb_blk_t const * b = fd_blockdb_query( test_blockdb, rq.slot, &rq.block_id );
          FD_TEST( b );
          ulong leaf = rq.fec_set_idx / FD_FEC_SHRED_CNT;
          int   plen = fd_blockdb_proof( test_blockdb, b, leaf, proof );
          FD_TEST( plen >= 0 );
          ulong rsz  = fd_repair_res_fec_set_root_ser( b->merkle_roots[ leaf ], proof, (ulong)plen * 20UL,
                                                       nonce, res, sizeof(res) );
          ulong fsz  = wrap_udp( frame, PEER_IP, PEER_PORT, res, rsz );
          ulong tx_before = fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_FOR_BLOCK_ID_IDX ];
          FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( PEER_IP, PEER_PORT ), frame, fsz ) == 0 );
          tick_tile( ctx );
          ulong tx_after = fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_FOR_BLOCK_ID_IDX ];
          if( tx_after >= tx_before + 32UL ) saw_zero_stall = 1;
          drain_sign( ctx, &self_pub, self_priv );
        } else if( tag == FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID ) {
          fd_repair_shred_for_block_id_t rq;
          FD_TEST( fd_repair_req_window_index_for_block_id_de( pl, psz, &rq, rsig, &s, &r, &ts, &nonce ) == psz );
          FD_TEST( fd_rnonce_ss_verify( ctx->rnonce_ss, nonce, rq.slot, rq.shred_idx, 0, fd_clock_tile_now( ctx->clock ) ) );
          fd_blockdb_blk_t const * b = fd_blockdb_query( test_blockdb, rq.slot, &rq.block_id );
          FD_TEST( b );

          uint      k           = rq.shred_idx / (uint)FD_FEC_SHRED_CNT;
          fd_hash_t mr          = {0};
          fd_hash_t cmr         = {0};
          ushort    poff        = (ushort)(rq.slot - b->parent_slot);
          int       last_in_fec = (rq.shred_idx % (uint)FD_FEC_SHRED_CNT) == (uint)FD_FEC_SHRED_CNT - 1U;
          fd_memcpy( mr.uc, b->merkle_roots[ k ], 20UL );
          if( k > 0U ) fd_memcpy( cmr.uc, b->merkle_roots[ k - 1U ], 20UL );

          FD_TEST( send_shred( ctx, rq.slot, rq.shred_idx, poff, &mr, nonce, (k == b->fec_set_cnt - 1U) && last_in_fec ) == 0 );
          if( last_in_fec ) {
            FD_TEST( send_fec( ctx, rq.slot, k * 32U, poff, &mr, &cmr, 1, k == b->fec_set_cnt - 1U,
                               k == 0U, b->parent_slot, &b->parent_block_id, 0, 0UL, &cmr, SHRED_SIG_FEC_COMPLETE ) == 0 );
          }
        }
      }
    }
  }

  FD_TEST( pong_ok );
  FD_TEST( saw_zero_stall );
  FD_TEST( dcnt == 3UL );
  FD_TEST( rblks == 2UL );
  FD_TEST( dslots[ 0 ] == 11UL && dfecs[ 0 ] == 0U  );
  FD_TEST( dslots[ 1 ] == 11UL && dfecs[ 1 ] == 32U );
  FD_TEST( dslots[ 2 ] == 12UL && dfecs[ 2 ] == 0U  );
  FD_TEST( fd_blockdb_query( vbdb, 11UL, &bid11 ) );
  FD_TEST( fd_blockdb_query( vbdb, 12UL, &bid12 ) );
  FD_TEST( count_events( 21UL ) == 2UL );
  FD_TEST( count_events( 63UL ) >= 5UL );

  metrics_write( ctx );
  FD_TEST( FD_MGAUGE_GET( REPAIR, HIGHEST_DELIVERED_SLOT        ) == 12UL );
  FD_TEST( FD_MCNT_GET  ( REPAIR, FEC_DELIVERED                 ) == 3UL  );
  FD_TEST( FD_MCNT_GET  ( REPAIR, PARENT_FEC_SET_COUNT_ACCEPTED ) == 2UL  );
  FD_TEST( FD_MCNT_GET  ( REPAIR, FEC_SET_ROOT_ACCEPTED         ) == 3UL  );
  FD_TEST( FD_MCNT_GET  ( REPAIR, REQUEST_HEDGED                ) == 0UL  );

  FD_LOG_NOTICE(( "pass: test_rserve_roundtrip_zero_stall_by_id_and_ancestor_recursion" ));
}

/* Honest Turbine and cert coexistence and bidirectional dedup. */
static void
test_turbine_cert_coexistence_and_bidirectional_dedup( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t cmr0     = {0};
  send_root( ctx, 10UL, &root_bid );

  /* Sub-case A: Turbine delivers FEC 0 ({11, 0}, is_known == 0), then NOTAR / NOTAR_FALLBACK /
     SAFE_TO_NOTAR / VOTOR_REPAIR arrive -> Turbine is NOT cancelled and keeps is_known == 0! */
  uchar r11[ 2 ][ 20 ];
  fd_memset( r11[ 0 ], 0x31, 20UL );
  fd_memset( r11[ 1 ], 0x32, 20UL );
  fd_hash_t bid11  = compute_dmr( 10UL, &root_bid, 2U, r11 );
  fd_hash_t mr11_0 = {0};
  fd_hash_t mr11_1 = {0};
  fd_memcpy( mr11_0.uc, r11[ 0 ], 20UL );
  fd_memcpy( mr11_1.uc, r11[ 1 ], 20UL );

  FD_TEST( send_fec( ctx, 11UL, 0U, 1U, &mr11_0, &cmr0, 0, 0, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  fd_repair_out_fec_t f;
  FD_TEST( find_out_fec( 11UL, &f ) );
  FD_TEST( f.fec_set_idx == 0U && f.is_known == 0U && f.votor_repaired == 0U );

  FD_TEST( send_cert  ( ctx, FD_CERT_KIND_NOTAR,                  11UL, &bid11 ) == 0 );
  FD_TEST( send_cert  ( ctx, FD_CERT_KIND_NOTAR_FALLBACK,         11UL, &bid11 ) == 0 );
  FD_TEST( send_quorum( ctx, FD_VOTOR_QUORUM_KIND_SAFE_TO_NOTAR,  11UL, &bid11 ) == 0 );
  fd_votor_msg_t vrep = { .repair = { .slot = 11UL, .block_id = bid11 } };
  FD_TEST( feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_REPAIR, &vrep, sizeof(fd_votor_repair_t) ) == 0 );

  fd_repair_blk_t const * e11 = fd_repair_blk_query_eager( ctx->repair, 11UL );
  FD_TEST( e11 && e11->telemetry.cancelled_reason == 0U );

  reset_pubs();
  FD_TEST( send_fec( ctx, 11UL, 32U, 1U, &mr11_1, &mr11_0, 1, 1, 0, 0UL, &cmr0, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  fd_repair_out_fec_t f11_all[ 4 ];
  FD_TEST( collect_out_fecs( 11UL, f11_all, 4UL ) == 1UL );
  FD_TEST( f11_all[ 0 ].fec_set_idx == 32U );
  FD_TEST( f11_all[ 0 ].is_known == 0U && f11_all[ 0 ].votor_repaired == 0U );
  FD_TEST( fd_hash_eq( &f11_all[ 0 ].block_id, &bid11 ) );

  /* Sub-case B: Window-start slot 12 where eager's prefix stalls on SLOT_DEAD before popping,
     so By-ID opens {12, bid12} (is_known == 1); when Turbine finishes FEC 32, dedup preserves
     Replay's {12, bid12} stream (is_known == 1), donates FEC 32, and never emits {12, 0}! */
  uchar r12[ 2 ][ 20 ];
  fd_memset( r12[ 0 ], 0x41, 20UL );
  fd_memset( r12[ 1 ], 0x42, 20UL );
  fd_hash_t bid12  = compute_dmr( 11UL, &bid11, 2U, r12 );
  fd_hash_t mr12_0 = {0};
  fd_hash_t mr12_1 = {0};
  fd_memcpy( mr12_0.uc, r12[ 0 ], 20UL );
  fd_memcpy( mr12_1.uc, r12[ 1 ], 20UL );

  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 12UL, &bid12 ) == 0 );
  long now_ns = fd_clock_tile_now( ctx->clock );
  fd_mr_t root0 = {{{0}}};
  fd_memcpy( root0.mr20.uc, r12[ 0 ], 20UL );
  (void)fd_repair_blk_parented ( ctx->repair, 12UL, (fd_mr32_t const *)fd_type_pun_const( &bid12 ), 11UL, (fd_mr32_t const *)fd_type_pun_const( &bid11 ), 2U, now_ns );
  (void)fd_repair_fec_notarized( ctx->repair, 12UL, (fd_mr32_t const *)fd_type_pun_const( &bid12 ), 0U, &root0, now_ns );

  reset_pubs();
  FD_TEST( send_fec( ctx, 12UL, 0U, 1U, &mr12_0, &cmr0, 0, 0, 1, 11UL, &bid11, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  fd_replay_message_t dm12 = { .slot_dead = { .slot = 12UL, .latest_fec_idx = 0U } };
  FD_TEST( feed_frag( ctx, IN_REPLAY_SLOT, REPLAY_SIG_SLOT_DEAD, &dm12, sizeof(fd_replay_slot_dead_t) ) == 0 );
  tick_tile( ctx );
  fd_repair_out_fec_t f12_0[ 4 ];
  FD_TEST( collect_out_fecs( 12UL, f12_0, 4UL ) == 1UL );
  FD_TEST( f12_0[ 0 ].fec_set_idx == 0U && f12_0[ 0 ].is_known == 1U && f12_0[ 0 ].votor_repaired == 1U );

  reset_pubs();
  FD_TEST( send_fec( ctx, 12UL, 32U, 1U, &mr12_1, &mr12_0, 1, 1, 0, 0UL, &cmr0, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  fd_repair_out_fec_t f12_1[ 4 ];
  FD_TEST( collect_out_fecs( 12UL, f12_1, 4UL ) == 1UL );
  FD_TEST( f12_1[ 0 ].fec_set_idx == 32U && f12_1[ 0 ].slot_complete == 1U );
  FD_TEST( f12_1[ 0 ].is_known == 1U && f12_1[ 0 ].votor_repaired == 1U );
  FD_TEST( fd_hash_eq( &f12_1[ 0 ].block_id, &bid12 ) );

  /* Sub-case C: Both eager and notar have delivered_any == 0 while parent 13 is unheld ->
     dedup keeps notar (is_known == 1) and transfers eager's children! */
  uchar r13[ 1 ][ 20 ];
  uchar r14[ 1 ][ 20 ];
  fd_memset( r13[ 0 ], 0x51, 20UL );
  fd_memset( r14[ 0 ], 0x52, 20UL );
  fd_hash_t bid13 = compute_dmr( 12UL, &bid12, 1U, r13 );
  fd_hash_t bid14 = compute_dmr( 13UL, &bid13, 1U, r14 );
  fd_hash_t mr13  = {0};
  fd_hash_t mr14  = {0};
  fd_memcpy( mr13.uc, r13[ 0 ], 20UL );
  fd_memcpy( mr14.uc, r14[ 0 ], 20UL );

  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 14UL, &bid14 ) == 0 );
  FD_TEST( send_fec ( ctx, 14UL, 0U, 1U, &mr14, &cmr0, 1, 1, 1, 13UL, &bid13, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  reset_pubs();
  FD_TEST( send_fec ( ctx, 13UL, 0U, 1U, &mr13, &cmr0, 1, 1, 1, 12UL, &bid12, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  tick_tile( ctx );
  fd_repair_out_fec_t f14;
  FD_TEST( find_out_fec( 14UL, &f14 ) );
  FD_TEST( f14.is_known == 1U && f14.votor_repaired == 1U && fd_hash_eq( &f14.block_id, &bid14 ) );

  FD_LOG_NOTICE(( "pass: test_turbine_cert_coexistence_and_bidirectional_dedup" ));
}

/* Parent finality order independence and 1-FEC post-delivery is_finalized redelivery. */
static void
test_parent_finality_order_independence_and_final_redelivery( void ) {
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t bid11    = {{ 0x11 }};
  fd_hash_t bid12    = {{ 0x12 }};

  /* Order 1: FINAL(12) BEFORE ParentAndFecSetCount(12 -> 11) */
  fd_repair_tile_t * ctx1 = setup_tile( 1, 0, 0 );
  send_root( ctx1, 10UL, &root_bid );
  FD_TEST( send_cert( ctx1, FD_CERT_KIND_FINAL, 12UL, &bid12 ) == 0 );
  fd_repair_blk_t * p1 = fd_repair_blk_parented( ctx1->repair, 12UL,
                                                 (fd_mr32_t const *)fd_type_pun_const( &bid12 ),
                                                 11UL, (fd_mr32_t const *)fd_type_pun_const( &bid11 ),
                                                 1U, fd_clock_tile_now( ctx1->clock ) );
  FD_TEST( p1 );
  fd_repair_blk_t * b11_a = fd_repair_blk_query( ctx1->repair, 11UL, (fd_mr32_t const *)fd_type_pun_const( &bid11 ) );
  FD_TEST( b11_a && b11_a->role == FD_REPAIR_ROLE_FINAL && b11_a->is_notarized == 1U && b11_a->is_finalized == 0U );
  uchar role_a = b11_a->role;
  uchar fin_a  = b11_a->is_finalized;

  /* Order 2: NOTAR(12) -> ParentAndFecSetCount(12 -> 11) -> FAST_FINAL(12) */
  fd_repair_tile_t * ctx2 = setup_tile( 1, 0, 0 );
  send_root( ctx2, 10UL, &root_bid );
  FD_TEST( send_cert( ctx2, FD_CERT_KIND_NOTAR, 12UL, &bid12 ) == 0 );
  (void)fd_repair_blk_parented( ctx2->repair, 12UL,
                                (fd_mr32_t const *)fd_type_pun_const( &bid12 ),
                                11UL, (fd_mr32_t const *)fd_type_pun_const( &bid11 ),
                                1U, fd_clock_tile_now( ctx2->clock ) );
  FD_TEST( send_cert( ctx2, FD_CERT_KIND_FAST_FINAL, 12UL, &bid12 ) == 0 );
  fd_repair_blk_t * b11_b = fd_repair_blk_query( ctx2->repair, 11UL, (fd_mr32_t const *)fd_type_pun_const( &bid11 ) );
  FD_TEST( b11_b && b11_b->role == role_a && b11_b->is_finalized == fin_a && b11_b->is_finalized == 0U );

  /* Post-delivery finalization redelivery: 2-FEC block delivers completely, then IMPLICITLY_FINALIZED
     re-emits ONLY the final FEC once with is_finalized == 1! */
  uchar r15[ 2 ][ 20 ];
  fd_memset( r15[ 0 ], 0x51, 20UL );
  fd_memset( r15[ 1 ], 0x52, 20UL );
  fd_hash_t bid15  = compute_dmr( 10UL, &root_bid, 2U, r15 );
  fd_hash_t mr15_0 = {0};
  fd_hash_t mr15_1 = {0};
  fd_hash_t cmr0   = {0};
  fd_memcpy( mr15_0.uc, r15[ 0 ], 20UL );
  fd_memcpy( mr15_1.uc, r15[ 1 ], 20UL );

  reset_pubs();
  FD_TEST( send_fec( ctx2, 15UL, 0U,  5U, &mr15_0, &cmr0,   0, 0, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  FD_TEST( send_fec( ctx2, 15UL, 32U, 5U, &mr15_1, &mr15_0, 1, 1, 0, 0UL,  &cmr0,     0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx2 );
  tick_tile( ctx2 );
  fd_repair_out_fec_t f15[ 4 ];
  FD_TEST( collect_out_fecs( 15UL, f15, 4UL ) == 2UL );
  FD_TEST( f15[ 1 ].slot_complete == 1U && f15[ 1 ].is_finalized == 0U );

  reset_pubs();
  FD_TEST( send_quorum( ctx2, FD_VOTOR_QUORUM_KIND_IMPLICITLY_FINALIZED, 15UL, &bid15 ) == 0 );
  tick_tile( ctx2 );
  tick_tile( ctx2 );
  FD_TEST( collect_out_fecs( 15UL, f15, 4UL ) == 1UL );
  FD_TEST( f15[ 0 ].fec_set_idx == 32U && f15[ 0 ].slot_complete == 1U && f15[ 0 ].is_finalized == 1U );

  FD_LOG_NOTICE(( "pass: test_parent_finality_order_independence_and_final_redelivery" ));
}

/* Prune mid-delivery (IMPLICITLY_SKIPPED, competing FINAL, ROOT_ADVANCED). */
static void
test_prune_mid_delivery_and_implicitly_skipped_no_uaf( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t cmr0     = {0};
  send_root( ctx, 10UL, &root_bid );

  /* Queue 3 FECs of slot 11 in deliver_q, pop FEC 0, then IMPLICITLY_SKIPPED prunes 11 mid-delivery. */
  fd_hash_t mr0 = {{ 0x61 }};
  fd_hash_t mr1 = {{ 0x62 }};
  fd_hash_t mr2 = {{ 0x63 }};
  FD_TEST( send_fec( ctx, 11UL, 0U,  1U, &mr0, &cmr0, 0, 0, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  FD_TEST( send_fec( ctx, 11UL, 32U, 1U, &mr1, &mr0,  0, 0, 0, 0UL,  &cmr0,     0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  FD_TEST( send_fec( ctx, 11UL, 64U, 1U, &mr2, &mr1,  1, 1, 0, 0UL,  &cmr0,     0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );

  tick_tile( ctx );
  FD_TEST( collect_out_fecs( 11UL, NULL, 0UL ) == 1UL );
  reset_pubs();

  FD_TEST( send_quorum( ctx, FD_VOTOR_QUORUM_KIND_IMPLICITLY_SKIPPED, 11UL, &cmr0 ) == 0 );
  for( ulong t=0UL; t<5UL; t++ ) tick_tile( ctx );
  FD_TEST( collect_out_fecs( 11UL, NULL, 0UL ) == 0UL );

  /* Queue 2 FECs of slot 12, pop FEC 0, then FINAL for competing bid_alt prunes eager 12 mid-delivery. */
  fd_hash_t mr12_0  = {{ 0x71 }};
  fd_hash_t mr12_1  = {{ 0x72 }};
  fd_hash_t bid_alt = {{ 0x99 }};
  FD_TEST( send_fec( ctx, 12UL, 0U,  2U, &mr12_0, &cmr0,   0, 0, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  FD_TEST( send_fec( ctx, 12UL, 32U, 2U, &mr12_1, &mr12_0, 1, 1, 0, 0UL,  &cmr0,     0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  reset_pubs();

  FD_TEST( send_cert( ctx, FD_CERT_KIND_FINAL, 12UL, &bid_alt ) == 0 );
  for( ulong t=0UL; t<5UL; t++ ) tick_tile( ctx );
  FD_TEST( collect_out_fecs( 12UL, NULL, 0UL ) == 0UL );

  /* Queue 2 FECs of slot 13, pop FEC 0, then ROOT_ADVANCED(14) prunes 13 mid-delivery. */
  fd_hash_t mr13_0 = {{ 0x81 }};
  fd_hash_t mr13_1 = {{ 0x82 }};
  fd_hash_t bid14  = {{ 0x84 }};
  FD_TEST( send_fec( ctx, 13UL, 0U,  3U, &mr13_0, &cmr0,   0, 0, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  FD_TEST( send_fec( ctx, 13UL, 32U, 3U, &mr13_1, &mr13_0, 1, 1, 0, 0UL,  &cmr0,     0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  reset_pubs();

  send_root( ctx, 14UL, &bid14 );
  for( ulong t=0UL; t<5UL; t++ ) tick_tile( ctx );
  FD_TEST( collect_out_fecs( 13UL, NULL, 0UL ) == 0UL );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_prune_mid_delivery_and_implicitly_skipped_no_uaf" ));
}

/* FLH Turbine SLOT_DEAD prefix rescue and By-ID UpdateParent prefix-skip. */
static void
test_flh_turbine_slot_dead_rescue_and_by_id_prefix_skip( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x10 }};
  fd_hash_t cmr0     = {0};
  fd_hash_t mr15     = {{ 0x15 }};
  fd_hash_t mr16_0   = {{ 0x16, 0 }};
  fd_hash_t mr16_1   = {{ 0x16, 1 }};

  send_root( ctx, 10UL, &root_bid );
  FD_TEST( send_fec( ctx, 15UL, 0U, 5U, &mr15, &cmr0, 1, 1, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  fd_hash_t bid15;
  fd_memcpy( bid15.uc, fd_repair_blk_query_eager( ctx->repair, 15UL )->dmr.uc, 32UL );
  reset_pubs();

  /* Turbine FLH: slot 16 starts on 15, Replay sends SLOT_DEAD(latest_fec_idx=0), FEC 32 rescues -> 10. */
  FD_TEST( send_fec( ctx, 16UL, 0U, 1U, &mr16_0, &cmr0, 1, 0, 1, 15UL, &bid15, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  fd_repair_out_fec_t f;
  FD_TEST( find_out_fec( 16UL, &f ) );
  FD_TEST( f.fec_set_idx == 0U && f.parent_slot == 15UL && f.update_parent_fec_idx == 0U );
  reset_pubs();

  fd_replay_message_t dm = { .slot_dead = { .slot = 16UL, .latest_fec_idx = 0U } };
  FD_TEST( feed_frag( ctx, IN_REPLAY_SLOT, REPLAY_SIG_SLOT_DEAD, &dm, sizeof(fd_replay_slot_dead_t) ) == 0 );
  FD_TEST( send_fec( ctx, 16UL, 32U, 1U, &mr16_1, &mr16_0, 1, 1, 0, 0UL, &cmr0, 1, 10UL, &root_bid, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  FD_TEST( find_out_fec( 16UL, &f ) );
  FD_TEST( f.fec_set_idx == 32U && f.update_parent_fec_idx == 32U && f.parent_slot == 10UL );
  FD_TEST( fd_hash_eq( &f.parent_block_id, &root_bid ) && f.slot_complete == 1U );

  /* By-ID FLH prefix-skip: slot 20 verified parent=10, FEC 0 header=18 (unheld) -> holds until UpdateParent at 32. */
  uchar r20[ 2 ][ 20 ];
  fd_memset( r20[ 0 ], 0x20, 20UL );
  fd_memset( r20[ 1 ], 0x21, 20UL );
  fd_hash_t bid20        = compute_dmr( 10UL, &root_bid, 2U, r20 );
  fd_hash_t unheld_bid18 = {{ 0x18 }};
  fd_hash_t mr20_0       = {0};
  fd_hash_t mr20_1       = {0};
  fd_memcpy( mr20_0.uc, r20[ 0 ], 20UL );
  fd_memcpy( mr20_1.uc, r20[ 1 ], 20UL );

  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 20UL, &bid20 ) == 0 );
  long now_ns = fd_clock_tile_now( ctx->clock );
  fd_mr_t k0 = {{{0}}};
  fd_mr_t k1 = {{{0}}};
  fd_memcpy( k0.mr20.uc, r20[ 0 ], 20UL );
  fd_memcpy( k1.mr20.uc, r20[ 1 ], 20UL );
  (void)fd_repair_blk_parented ( ctx->repair, 20UL, (fd_mr32_t const *)fd_type_pun_const( &bid20 ), 10UL, (fd_mr32_t const *)fd_type_pun_const( &root_bid ), 2U, now_ns );
  (void)fd_repair_fec_notarized( ctx->repair, 20UL, (fd_mr32_t const *)fd_type_pun_const( &bid20 ), 0U,  &k0, now_ns );
  (void)fd_repair_fec_notarized( ctx->repair, 20UL, (fd_mr32_t const *)fd_type_pun_const( &bid20 ), 32U, &k1, now_ns );

  reset_pubs();
  FD_TEST( send_fec( ctx, 20UL, 0U, 2U, &mr20_0, &cmr0, 1, 0, 1, 18UL, &unheld_bid18, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  FD_TEST( !find_out_fec( 20UL, NULL ) );

  FD_TEST( send_fec( ctx, 20UL, 32U, 2U, &mr20_1, &mr20_0, 1, 1, 0, 0UL, &cmr0, 1, 10UL, &root_bid, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  FD_TEST( find_out_fec( 20UL, &f ) );
  FD_TEST( f.fec_set_idx == 32U && f.update_parent_fec_idx == 32U && f.parent_slot == 10UL );
  FD_TEST( f.is_known == 1U && f.slot_complete == 1U );

  FD_LOG_NOTICE(( "pass: test_flh_turbine_slot_dead_rescue_and_by_id_prefix_skip" ));
}

/* Parent-independent leader fast-path, FEC_COMPLETE_AGAIN is never leader output. */
static void
test_leader_fast_path_unlinked_parent_and_complete_again( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t rb      = {{ 0x01 }};
  fd_hash_t unkn_pb = {{ 0xEE }};
  fd_hash_t cmr0    = {0};
  fd_hash_t mr20_0  = {{ 0x20, 0 }};
  fd_hash_t mr20_1  = {{ 0x20, 1 }};

  send_root( ctx, 10UL, &rb );
  ulong st = 1000000000000UL;
  send_stakes( ctx, 1000UL, &self_pub, &st, 1UL );
  FD_TEST( is_own_leader_slot( ctx, 20UL ) );

  /* Parent 19 is completely unknown/unlinked. */
  reset_pubs();
  FD_TEST( send_fec( ctx, 20UL, 0U,  1U, &mr20_0, &cmr0,   0, 0, 1, 19UL, &unkn_pb, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE_LEADER ) == 0 );
  tick_tile( ctx );
  fd_repair_out_fec_t f;
  FD_TEST( find_out_fec( 20UL, &f ) );
  FD_TEST( f.is_leader == 1U && f.fec_set_idx == 0U && f.slot_complete == 0U );
  FD_TEST( ctx->repair->highest_fec_complete_slot == 0UL );

  reset_pubs();
  FD_TEST( send_fec( ctx, 20UL, 32U, 1U, &mr20_1, &mr20_0, 1, 1, 0, 0UL,  &cmr0,    0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE_LEADER ) == 0 );
  tick_tile( ctx );
  FD_TEST( find_out_fec( 20UL, &f ) );
  FD_TEST( f.is_leader == 1U && f.fec_set_idx == 32U && f.slot_complete == 1U );
  FD_TEST( !fd_hash_check_zero( &f.block_id ) );
  FD_TEST( ctx->repair->highest_fec_complete_slot == 0UL );

  /* Our block from before a restart comes off the network, Replay must not skip it as leader output. */
  fd_hash_t mr11 = {{ 0x11 }};
  FD_TEST( is_own_leader_slot( ctx, 11UL ) );
  reset_pubs();
  FD_TEST( send_fec( ctx, 11UL, 0U, 1U, &mr11, &cmr0, 1, 1, 1, 10UL, &rb, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE       ) == 0 );
  FD_TEST( send_fec( ctx, 11UL, 0U, 1U, &mr11, &cmr0, 1, 1, 1, 10UL, &rb, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE_AGAIN ) == 0 );
  tick_tile( ctx );
  FD_TEST( find_out_fec( 11UL, &f ) );
  FD_TEST( f.is_leader == 0U && f.slot_complete == 1U );

  FD_LOG_NOTICE(( "pass: test_leader_fast_path_unlinked_parent_and_complete_again" ));
}

/* MISSING_FEC LCRS ancestry cascade and bounded delivery burst. */
static void
test_missing_fec_lcrs_ancestry_cascade_and_deliver_streak( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t cmr0     = {0};
  fd_hash_t mr11     = {{ 0x11 }};
  fd_hash_t mr12     = {{ 0x12 }};
  fd_hash_t mr13     = {{ 0x13 }};
  fd_hash_t mr14     = {{ 0x14 }};

  send_root( ctx, 10UL, &root_bid );
  FD_TEST( send_fec( ctx, 11UL, 0U, 1U, &mr11, &cmr0, 1, 1, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  fd_hash_t bid11;
  fd_memcpy( bid11.uc, fd_repair_blk_query_eager( ctx->repair, 11UL )->dmr.uc, 32UL );

  FD_TEST( send_fec( ctx, 12UL, 0U, 1U, &mr12, &cmr0, 1, 1, 1, 11UL, &bid11,    0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  FD_TEST( send_fec( ctx, 13UL, 0U, 3U, &mr13, &cmr0, 1, 1, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  tick_tile( ctx );
  tick_tile( ctx );
  fd_hash_t bid12;
  fd_memcpy( bid12.uc, fd_repair_blk_query_eager( ctx->repair, 12UL )->dmr.uc, 32UL );

  /* MISSING_FEC followed by new child 14 on fork 11->12 re-delivers ONLY 11->12->14 (NOT sibling fork 13!). */
  reset_pubs();
  FD_TEST( feed_frag( ctx, IN_REPLAY_REPAIR, REPLAY_SIG_MISSING_FEC, NULL, 0UL ) == 0 );
  FD_TEST( ctx->metrics.replay_missing_fec_rx == 1UL );
  FD_TEST( send_fec( ctx, 14UL, 0U, 2U, &mr14, &cmr0, 1, 1, 1, 12UL, &bid12, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );

  int saw_poll_zero = 0;
  for( ulong t=0UL; t<6UL; t++ ) {
    if( !tick_tile( ctx ) ) saw_poll_zero = 1;
  }
  FD_TEST( saw_poll_zero );

  fd_repair_out_fec_t out_all[ 8 ];
  ulong n = collect_out_fecs( ULONG_MAX, out_all, 8UL );
  FD_TEST( n == 3UL );
  FD_TEST( out_all[ 0 ].slot == 11UL );
  FD_TEST( out_all[ 1 ].slot == 12UL );
  FD_TEST( out_all[ 2 ].slot == 14UL );
  FD_TEST( collect_out_fecs( 13UL, NULL, 0UL ) == 0UL );

  /* 20-FEC block exercises FD_REPAIR_DELIVER_STREAK_MAX bounded burst & next_deadline == 0L. */
  reset_pubs();
  fd_hash_t prev_cmr = {0};
  for( uint k=0U; k<20U; k++ ) {
    fd_hash_t mr = {0};
    mr.uc[ 0 ] = 0xD0U;
    mr.uc[ 1 ] = (uchar)k;
    FD_TEST( send_fec( ctx, 15UL, k * 32U, 5U, &mr, &prev_cmr, k == 19U, k == 19U,
                       k == 0U, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
    prev_cmr = mr;
  }
  FD_TEST( next_deadline( ctx ) == 0L );
  int saw_poll_one = 0;
  for( uint k=0U; k<20U; k++ ) {
    if( tick_tile( ctx ) == 1 && k < 19U ) saw_poll_one = 1;
  }
  FD_TEST( saw_poll_one );
  FD_TEST( collect_out_fecs( 15UL, NULL, 0UL ) == 20UL );

  FD_LOG_NOTICE(( "pass: test_missing_fec_lcrs_ancestry_cascade_and_deliver_streak" ));
}

/* Two-phase keyswitch drain, per-sign-tile credit balancing, failback, and ping re-warm. */
static void
test_keyswitch_two_phase_drain_failback_and_ping_rewarm( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t bid15    = {{ 0xAA }};
  fd_hash_t bid16    = {{ 0xBB }};
  fd_hash_t tok      = {{ 0x77 }};

  send_root( ctx, 10UL, &root_bid );
  fd_pubkey_t staked_pks[ 2 ] = { self_pub, peer_pub };
  ulong       stakes    [ 2 ] = { 800000000000UL, 500000000000UL };
  send_stakes( ctx, 1000UL, staked_pks, stakes, 2UL );
  FD_TEST( fd_repair_strat_self_staked( ctx->strat ) );

  send_peer( ctx, &peer_pub,  PEER_IP,  PEER_PORT,  0U );
  send_peer( ctx, &self_pub2, PEER2_IP, PEER2_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  /* Trigger 2 requests so both sign_out[0] and sign_out[1] carry in-flight work.
     Slot 11 == root + 1 avoids seeding empty catchup slots before 11. */
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 11UL, &bid15 ) == 0 );
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 12UL, &bid16 ) == 0 );
  tick_tile( ctx );
  FD_TEST( fd_repair_sched_sign_used( ctx->sched ) == 2UL );
  FD_TEST( fd_repair_sched_sign_free_tile( ctx->sched, 0UL ) == 127UL );
  FD_TEST( fd_repair_sched_sign_free_tile( ctx->sched, 1UL ) == 127UL );

  int busy    = 0;
  int blocked = 1;
  int poll_in = 1;
  check_credit( ctx, dummy_stem, &busy, &blocked );
  FD_TEST( blocked );

  /* Phase 1: SWITCH_PENDING halts signing, bypasses output backpressure
     while draining in-flight sign requests, and blocks non-sign inputs. */
  fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( ctx );
  FD_TEST( fd_repair_sched_is_halted( ctx->sched ) );
  FD_TEST( fd_keyswitch_state_query( test_ks ) == FD_KEYSWITCH_STATE_SWITCH_PENDING );
  FD_TEST( next_deadline( ctx ) > fd_tickcount() );

  check_credit( ctx, dummy_stem, &busy, &blocked );
  FD_TEST( !blocked );
  ulong pubs_before = test_pub_tail;
  after_credit( ctx, dummy_stem, &poll_in, &busy );
  FD_TEST( poll_in && !busy && test_pub_tail == pubs_before );
  FD_TEST( before_frag( ctx, IN_SHRED_REPAIR, 0UL, 0UL ) == -1 );
  FD_TEST( before_frag( ctx, IN_SIGN_0,       0UL, 0UL ) ==  0 );

  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) == 2UL );
  FD_TEST( fd_repair_sched_sign_used( ctx->sched ) == 0UL );

  blocked = 1;
  check_credit( ctx, dummy_stem, &busy, &blocked );
  FD_TEST( blocked );

  /* Once signs drain, non-sign inputs resume while signing remains halted. */
  send_ping( ctx, &peer_pub, peer_priv, PEER_IP, PEER_PORT, &tok, 0, 0, 0UL );
  FD_TEST( ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_SIGN_UNAVAILABLE_IDX ] == 1UL );

  during_housekeeping( ctx );
  FD_TEST( fd_keyswitch_state_query( test_ks ) == FD_KEYSWITCH_STATE_COMPLETED );

  /* Phase 2: UNHALT_PENDING switches to self_pub2 (unstaked spare),
     excludes self_pub2, and re-warms pings. */
  ulong probes_before = fd_repair_sched_metrics( ctx->sched )->ping_probe_tx;
  fd_memcpy( test_ks->bytes, self_pub2.uc, 32UL );
  fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( ctx );
  FD_TEST( fd_keyswitch_state_query( test_ks ) == FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( !fd_repair_sched_is_halted( ctx->sched ) );
  FD_TEST( !fd_repair_strat_self_staked( ctx->strat ) );
  FD_TEST( !fd_repair_strat_query( ctx->strat, &self_pub2 ) );

  reset_pubs();
  tick_tile( ctx );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->ping_probe_tx > probes_before );
  FD_TEST( drain_sign( ctx, &self_pub2, self_priv2 ) >= 1UL );

  /* Failback: switch back from self_pub2 -> self_pub and verify self_staked == 1 is restored! */
  fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( ctx );
  FD_TEST( fd_keyswitch_state_query( test_ks ) == FD_KEYSWITCH_STATE_COMPLETED );
  fd_memcpy( test_ks->bytes, self_pub.uc, 32UL );
  fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( ctx );
  FD_TEST( fd_repair_strat_self_staked( ctx->strat ) );

  FD_LOG_NOTICE(( "pass: test_keyswitch_two_phase_drain_failback_and_ping_rewarm" ));
}

/* RDTSC clock RTT, per-leader Turbine dispersion, and epoch slot_remap. */
static void
test_epoch_rotation_slot_remap_and_rdtsc_clock_rtt( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t cmr0     = {0};
  send_root( ctx, 10UL, &root_bid );

  fd_pubkey_t pks   [ 2 ] = { peer_pub, peer2_pub };
  ulong       stakes[ 2 ] = { 900000000000UL, 400000000000UL };
  send_stakes( ctx, 1000UL, pks, stakes, 2UL );
  send_peer( ctx, &peer_pub,  PEER_IP,  PEER_PORT,  0U );
  send_peer( ctx, &peer2_pub, PEER2_IP, PEER2_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );

  /* Feed 8 pure Turbine FEC completions with 30ms first_ts -> rx_ts dispersion:
     EAGER_DELAY_NANOS must adapt from 250ms down toward ~30ms! */
  FD_TEST( fd_repair_strat_eager_ns( ctx->strat, NULL ) == FD_REPAIR_STRAT_EAGER_MAX_NS );
  for( ulong s=11UL; s<19UL; s++ ) {
    fd_hash_t mr = {0};
    mr.uc[ 0 ] = (uchar)s;
    set_sim_clock( ctx, test_sim_now_ns );
    long t_first = test_sim_now_ns;
    FD_TEST( send_shred_ex( ctx, s, 0U, (ushort)(s - 10UL), &mr, 0U, 0,
                            SHRED_SIG_SRC_TURBINE, SHRED_SIG_RESULT_OKAY, t_first ) == 0 );
    advance_sim_clock( ctx, 30000000L );
    long t_done = test_sim_now_ns;
    FD_TEST( send_fec_rx( ctx, s, 0U, (ushort)(s - 10UL), &mr, &cmr0, 1, 1, 1, 10UL, &root_bid,
                          0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE, t_done ) == 0 );
  }
  long eager_after = fd_repair_strat_eager_ns( ctx->strat, NULL );
  FD_TEST( eager_after >= FD_REPAIR_STRAT_EAGER_MIN_NS && eager_after < 100000000L );

  /* Enqueue a By-ID request, fire attempt 0, then rotate epoch stakes (swapping peer_pub & peer2_pub)
     and verify fd_repair_sched_on_epoch_advanced remaps live timer & pending cleanly! */
  fd_hash_t bid30 = {{ 0x30 }};
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 30UL, &bid30 ) == 0 );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );

  fd_pubkey_t pks_swapped[ 2 ] = { peer2_pub, peer_pub };
  send_stakes( ctx, 1000UL, pks_swapped, stakes, 2UL );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  advance_sim_clock( ctx, 120000000L );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->request_hedged >= 1UL );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_epoch_rotation_slot_remap_and_rdtsc_clock_rtt" ));
}

/* Adversarial RX: malformed, ping rate-limiting, spoofed vs multi-homed proof, root20. */
static void
test_adversarial_rx_ping_dos_spoof_and_by_id_root20( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 1, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t tok      = {{ 0x33 }};
  fd_hash_t tok2     = {{ 0x44 }};
  fd_hash_t bid25    = {{ 0xCC }};
  send_root( ctx, 10UL, &root_bid );
  send_peer( ctx, &peer_pub, PEER_IP, PEER_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  ctx->strat->cur.peers[ 0 ].ping_armed = 0U;

  uchar frame   [ FD_REPAIR_NET_FRAME_MAX ];
  uchar bad_udp [ 8 ]  = { 0xFF };
  uchar bad_ping[ 16 ] = { 2 };
  FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( PEER_IP, PEER_PORT ),
                      frame, wrap_udp( frame, PEER_IP, PEER_PORT, bad_udp, sizeof(bad_udp) ) ) == 0 );
  FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( PEER_IP, PEER_PORT ),
                      frame, wrap_udp( frame, PEER_IP, PEER_PORT, bad_ping, sizeof(bad_ping) ) ) == 0 );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->meta_malformed_rejected == 1UL );
  FD_TEST( ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_MALFORMED_IDX ] == 1UL );

  /* Unknown peer, address mismatch, unsolicited ping rejects. */
  send_ping( ctx, &peer2_pub, peer2_priv, PEER2_IP, PEER2_PORT, &tok, 0, 0, 0UL );
  send_ping( ctx, &peer_pub,  peer_priv,  PEER2_IP, PEER2_PORT, &tok, 0, 0, 0UL );
  send_ping( ctx, &peer_pub,  peer_priv,  PEER_IP,  PEER_PORT,  &tok, 0, 0, 0UL );
  FD_TEST( ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_UNKNOWN_PEER_IDX     ] == 1UL );
  FD_TEST( ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_ADDRESS_MISMATCH_IDX ] == 1UL );
  FD_TEST( ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_UNSOLICITED_IDX      ] == 1UL );

  /* Solicit peer_pub; 1st ping (with 12B L2 padding) verifies -> 2nd immediate ping is UNSOLICITED (1-verify anti-DoS)!
     Slot 11 == root + 1 keeps catchup empty so this test isolates the single NOTAR request. */
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 11UL, &bid25 ) == 0 );
  reset_pubs();
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) == 1UL );

  uint live_nonce = 0U;
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_NET ) continue;
    uchar *                          pl;
    ulong                            psz;
    fd_repair_parent_fec_set_count_t rq;
    fd_ed25519_sig_t                 rs;
    fd_pubkey_t                      s;
    fd_pubkey_t                      r;
    ulong                            ts;
    FD_TEST( fd_ip4_udp_hdr_strip( p->data, p->sz, &pl, &psz, NULL, NULL, NULL ) );
    if( fd_repair_req_parent_and_fec_set_count_de( pl, psz, &rq, rs, &s, &r, &ts, &live_nonce ) == psz ) break;
  }

  ulong pongs_before = fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PONG_IDX ];
  send_ping( ctx, &peer_pub, peer_priv, PEER_IP, PEER_PORT, &tok,  0, 0, 12UL );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PONG_IDX ] == pongs_before + 1UL );
  drain_sign( ctx, &self_pub, self_priv );

  send_ping( ctx, &peer_pub, peer_priv, PEER_IP, PEER_PORT, &tok2, 0, 0, 0UL );
  FD_TEST( ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_UNSOLICITED_IDX ] == 2UL );

  /* Off-path spoofed bad proof from PEER2_IP must NOT ban peer_pub or consume pending! */
  uchar bogus  [ 20 ] = { 0x99 };
  uchar bad_res[ FD_REPAIR_RES_DE_MAX ];
  ulong brsz = fd_repair_res_parent_fec_set_count_ser( 1U, 10UL, &root_bid, bogus, 20UL,
                                                       live_nonce, bad_res, sizeof(bad_res) );
  FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( PEER2_IP, PEER2_PORT ),
                      frame, wrap_udp( frame, PEER2_IP, PEER2_PORT, bad_res, brsz ) ) == 0 );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer_pub )->ban_ts == 0L );
  FD_TEST( fd_repair_sched_request_in_flight( ctx->sched ) == 1UL );

  /* Authentic-source bad proof from PEER_IP MUST ban peer_pub for 10s! */
  FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( PEER_IP, PEER_PORT ),
                      frame, wrap_udp( frame, PEER_IP, PEER_PORT, bad_res, brsz ) ) == 0 );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer_pub )->ban_ts > fd_clock_tile_now( ctx->clock ) );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->parent_fec_set_count_failed == 2UL );

  /* Multi-homed VALID proof from PEER2_IP & By-ID expected_root20 equivocating shred rejection! */
  send_peer( ctx, &peer2_pub, PEER2_IP, PEER2_PORT, 0U );
  uchar r26[ 1 ][ 20 ];
  fd_memset( r26[ 0 ], 0x77, 20UL );
  fd_hash_t bid26 = compute_dmr( 10UL, &root_bid, 1U, r26 );
  FD_TEST( fd_blockdb_insert( test_blockdb, 26UL, &bid26, 10UL, &root_bid, 1U, (uchar const *)r26 ) );
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 26UL, &bid26 ) == 0 );

  advance_sim_clock( ctx, 20000000L );
  reset_pubs();
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );

  uint nonce_pf = 0U;
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_NET ) continue;
    uchar *                          pl;
    ulong                            psz;
    fd_repair_parent_fec_set_count_t rq;
    fd_ed25519_sig_t                 rs;
    fd_pubkey_t                      s;
    fd_pubkey_t                      r;
    ulong                            ts;
    FD_TEST( fd_ip4_udp_hdr_strip( p->data, p->sz, &pl, &psz, NULL, NULL, NULL ) );
    if( fd_repair_req_parent_and_fec_set_count_de( pl, psz, &rq, rs, &s, &r, &ts, &nonce_pf ) == psz && rq.slot == 26UL ) break;
  }

  /* Send cryptographically valid ParentFecSetCount proof from a DIFFERENT IP (0x0A090909) -> accepted! */
  fd_blockdb_blk_t const * b26 = fd_blockdb_query( test_blockdb, 26UL, &bid26 );
  uchar proof[ FD_BLOCKDB_PROOF_NODE_MAX * 20UL ];
  uchar res  [ FD_REPAIR_RES_DE_MAX ];
  int   plen = fd_blockdb_proof( test_blockdb, b26, 1U, proof );
  ulong rsz  = fd_repair_res_parent_fec_set_count_ser( 1U, 10UL, &root_bid, proof, (ulong)plen * 20UL, nonce_pf, res, sizeof(res) );
  FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( 0x0A090909U, 0x4444U ),
                      frame, wrap_udp( frame, 0x0A090909U, 0x4444U, res, rsz ) ) == 0 );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->parent_fec_set_count_accepted == 1UL );

  reset_pubs();
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  uint nonce_fr = 0U;
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_NET ) continue;
    uchar *                  pl;
    ulong                    psz;
    fd_repair_fec_set_root_t rq;
    fd_ed25519_sig_t         rs;
    fd_pubkey_t              s;
    fd_pubkey_t              r;
    ulong                    ts;
    FD_TEST( fd_ip4_udp_hdr_strip( p->data, p->sz, &pl, &psz, NULL, NULL, NULL ) );
    if( fd_repair_req_fec_set_root_de( pl, psz, &rq, rs, &s, &r, &ts, &nonce_fr ) == psz && rq.slot == 26UL ) break;
  }

  plen = fd_blockdb_proof( test_blockdb, b26, 0UL, proof );
  rsz  = fd_repair_res_fec_set_root_ser( b26->merkle_roots[ 0 ], proof, (ulong)plen * 20UL, nonce_fr, res, sizeof(res) );
  FD_TEST( feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( PEER2_IP, PEER2_PORT ),
                      frame, wrap_udp( frame, PEER2_IP, PEER2_PORT, res, rsz ) ) == 0 );

  reset_pubs();
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  uint shred0_nonce = 0U;
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_NET ) continue;
    uchar *                        pl;
    ulong                          psz;
    fd_repair_shred_for_block_id_t rq;
    fd_ed25519_sig_t               rs;
    fd_pubkey_t                    s;
    fd_pubkey_t                    r;
    ulong                          ts;
    uint                           nn;
    FD_TEST( fd_ip4_udp_hdr_strip( p->data, p->sz, &pl, &psz, NULL, NULL, NULL ) );
    if( fd_repair_req_window_index_for_block_id_de( pl, psz, &rq, rs, &s, &r, &ts, &nn ) == psz && rq.shred_idx == 0U ) {
      shred0_nonce = nn;
      break;
    }
  }

  /* Wrong 20B Merkle root with valid rnonce is rejected as EQVOC, bogus rnonce is UNMATCHED, proven root20 matches FOR_BLOCK_ID! */
  fd_hash_t wrong_mr = {{ 0xEE }};
  fd_hash_t right_mr = {0};
  fd_memcpy( right_mr.uc, r26[ 0 ], 20UL );
  FD_TEST( send_shred( ctx, 26UL, 0U, 16U, &wrong_mr, shred0_nonce,        0 ) == 0 );
  FD_TEST( send_shred( ctx, 26UL, 1U, 16U, &right_mr, shred0_nonce ^ 0xFFU, 0 ) == 0 );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->shred_rx[ FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_EQVOC_IDX     ] == 1UL );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->shred_rx[ FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_UNMATCHED_IDX ] == 1UL );
  FD_TEST( send_shred( ctx, 26UL, 0U, 16U, &right_mr, shred0_nonce,        0 ) == 0 );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->shred_rx[ FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_FOR_BLOCK_ID_IDX ] == 1UL );

  /* Out-of-window Byzantine slots gracefully ignored without FD_TEST aborts. */
  FD_TEST( send_cert( ctx, FD_CERT_KIND_FINAL, 0UL,       &bid26 ) == 0 );
  FD_TEST( send_cert( ctx, FD_CERT_KIND_FINAL, 999999UL,  &bid26 ) == 0 );
  FD_TEST( send_cert( ctx, FD_CERT_KIND_FINAL, ULONG_MAX, &bid26 ) == 0 );

  metrics_write( ctx );
  FD_TEST( FD_MCNT_GET( REPAIR, META_RX ) == 5UL );
  FD_TEST( FD_MCNT_GET( REPAIR, META_MALFORMED_REJECTED ) == 1UL );

  FD_LOG_NOTICE(( "pass: test_adversarial_rx_ping_dos_spoof_and_by_id_root20" ));
}

/* Randomized 3,000-step chaos simulation with per-step invariant checks. */
static void
test_byzantine_chaos_simulation( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 1, 0 );
  fd_rng_t   rmem[ 1 ];
  fd_rng_t * crng = fd_rng_join( fd_rng_new( rmem, 0xC4A05U, 1337UL ) );

  ulong     root_slot = 100UL;
  fd_hash_t root_bid  = {{ 0x64 }};
  send_root( ctx, root_slot, &root_bid );

  fd_pubkey_t pks   [ 64 ];
  ulong       stakes[ 16 ];
  for( ulong i=0UL; i<64UL; i++ ) {
    fd_memset( pks[ i ].uc, 0, 32UL );
    FD_STORE( ulong, pks[ i ].uc, 0x10000UL + i );
    if( i < 16UL ) stakes[ i ] = (16UL - i) * 100000000000UL;
  }
  send_stakes( ctx, 10000UL, pks, stakes, 16UL );
  for( ulong i=0UL; i<32UL; i++ ) {
    send_peer( ctx, &pks[ i ], (uint)(0x0A010001U + i), (ushort)(0x2400U + i), 0U );
  }

  fd_pubkey_t const * cpub     = &self_pub;
  uchar const *       cpriv    = self_priv;
  int                 ks_phase = 0;

  ulong const STEPS = 3000UL;
  for( ulong step=0UL; step<STEPS; step++ ) {
    advance_sim_clock( ctx, 4000000L );
    uint op = fd_rng_uint( crng ) % 100U;

    if( op < 14U ) {
      ulong idx = fd_rng_uint( crng ) % 64U;
      if( (fd_rng_uint( crng ) & 3U) == 0U ) {
        fd_gossip_update_message_t rm = { .tag = FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE };
        fd_memcpy( rm.origin, pks[ idx ].uc, 32UL );
        (void)feed_frag( ctx, IN_GOSSIP, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE, &rm, FD_GOSSIP_UPDATE_SZ_CONTACT_INFO_REMOVE );
      } else {
        uint   ip4 = 0x0A020001U + (fd_rng_uint( crng ) % 250U);
        ushort pt  = (ushort)(0x3000U + (fd_rng_uint( crng ) % 500U));
        send_peer( ctx, &pks[ idx ], ip4, pt, 0U );
      }
    } else if( op < 36U ) {
      ulong     sl  = root_slot + 1UL + (fd_rng_uint( crng ) % 16U);
      uint      ver = fd_rng_uint( crng ) % 5U;
      fd_hash_t h   = {0};
      FD_STORE( ulong, h.uc, sl );
      if( ver == 0U ) {
        h.uc[ 16 ] = (uchar)(fd_rng_uint( crng ) % 4U);
        uint src = (fd_rng_uint( crng ) & 1U) ? SHRED_SIG_SRC_TURBINE : SHRED_SIG_SRC_REPAIR;
        int  res = ((fd_rng_uint( crng ) & 7U) == 0U) ? SHRED_SIG_RESULT_EQVOC : SHRED_SIG_RESULT_OKAY;
        (void)send_shred_ex( ctx, sl, fd_rng_uint( crng ) % 64U, 1U, &h,
                             fd_rng_uint( crng ), 0, src, res, fd_clock_tile_now( ctx->clock ) );
      } else if( ver == 1U ) {
        h.uc[ 16 ] = (uchar)(fd_rng_uint( crng ) % 4U);
        (void)send_cert( ctx, FD_CERT_KIND_NOTAR, sl, &h );
      } else if( ver == 2U ) {
        h.uc[ 16 ] = (uchar)(fd_rng_uint( crng ) % 4U);
        (void)send_cert( ctx, FD_CERT_KIND_NOTAR_FALLBACK, sl, &h );
      } else if( ver == 3U ) {
        /* Canonical finalized block_id at sl matches send_root(sl). */
        (void)send_cert( ctx, FD_CERT_KIND_FINAL, sl, &h );
      } else {
        (void)send_quorum( ctx, FD_VOTOR_QUORUM_KIND_IMPLICITLY_SKIPPED, sl, &h );
      }
    } else if( op < 56U ) {
      ulong     sl  = root_slot + 1UL + (fd_rng_uint( crng ) % 12U);
      uint      k   = fd_rng_uint( crng ) % 2U;
      fd_hash_t mr  = {0};
      fd_hash_t cmr = {0};
      FD_STORE( ulong, mr.uc, sl );
      mr.uc[ 10 ] = (uchar)k;
      if( k == 1U ) {
        FD_STORE( ulong, cmr.uc, sl );
        cmr.uc[ 10 ] = 0U;
      }
      if( (fd_rng_uint( crng ) & 7U) == 0U ) {
        fd_fec_evicted_t ev = { .slot = sl, .fec_set_idx = k * 32U, .merkle_root = mr };
        (void)feed_frag( ctx, IN_SHRED_OUT, SHRED_SIG_FEC_EVICTED, &ev, sizeof(ev) );
      } else {
        int   upd  = (k == 1U && fd_is_start_of_window( sl ) && (fd_rng_uint( crng ) & 1U));
        ulong psig = ((fd_rng_uint( crng ) & 3U) == 0U) ? SHRED_SIG_FEC_COMPLETE_AGAIN : SHRED_SIG_FEC_COMPLETE;
        (void)send_fec( ctx, sl, k * 32U, (ushort)(sl - root_slot), &mr, &cmr, 1, k == 1U, k == 0U,
                        root_slot, &root_bid, upd, root_slot, &root_bid, psig );
      }
    } else if( op < 65U ) {
      fd_replay_message_t dm = {
        .slot_dead = {
          .slot           = root_slot + 1UL + (fd_rng_uint( crng ) % 12U),
          .latest_fec_idx = (fd_rng_uint( crng ) & 1U) ? 0U : UINT_MAX,
        },
      };
      (void)feed_frag( ctx, IN_REPLAY_SLOT, REPLAY_SIG_SLOT_DEAD, &dm, sizeof(fd_replay_slot_dead_t) );
    } else if( op < 72U ) {
      (void)feed_frag( ctx, IN_REPLAY_REPAIR, REPLAY_SIG_MISSING_FEC, NULL, 0UL );
    } else if( op < 80U ) {
      uchar junk [ 160 ];
      uchar frame[ FD_REPAIR_NET_FRAME_MAX ];
      ulong jsz = fd_rng_uint( crng ) % sizeof(junk);
      for( ulong b=0UL; b<jsz; b++ ) junk[ b ] = (uchar)fd_rng_uint( crng );
      (void)feed_frag( ctx, IN_SHRED_REPAIR, repair_netmux_sig( 0x0A020005U, 0x3005U ),
                       frame, wrap_udp( frame, 0x0A020005U, 0x3005U, junk, jsz ) );
    } else if( op < 84U && (step % 50UL == 0UL) ) {
      /* Rotate epoch stakes with shuffled weights to stress slot_remap. */
      ulong tmp = stakes[ 0 ];
      stakes[ 0 ] = stakes[ 5 ];
      stakes[ 5 ] = tmp;
      send_stakes( ctx, 10000UL, pks, stakes, 16UL );
    } else if( op < 90U && (step % 40UL == 0UL) ) {
      root_slot += 1UL + (fd_rng_uint( crng ) % 3U);
      FD_STORE( ulong, root_bid.uc, root_slot );
      send_root( ctx, root_slot, &root_bid );
    } else if( op < 96U ) {
      if( !ks_phase && fd_keyswitch_state_query( test_ks ) != FD_KEYSWITCH_STATE_SWITCH_PENDING ) {
        fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_SWITCH_PENDING );
        ks_phase = 1;
      }
      during_housekeeping( ctx );
      if( ks_phase && fd_keyswitch_state_query( test_ks ) == FD_KEYSWITCH_STATE_COMPLETED ) {
        cpub  = (cpub == &self_pub) ? &self_pub2 : &self_pub;
        cpriv = (cpub == &self_pub) ? self_priv  : self_priv2;
        fd_memcpy( test_ks->bytes, cpub->uc, 32UL );
        fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_UNHALT_PENDING );
        during_housekeeping( ctx );
        FD_TEST( fd_keyswitch_state_query( test_ks ) == FD_KEYSWITCH_STATE_COMPLETED );
        ks_phase = 0;
      }
    }

    tick_tile( ctx );
    drain_sign( ctx, cpub, cpriv );
    (void)next_deadline( ctx );
    FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );
    if( test_pub_tail - test_pub_head > PUB_CAP / 2UL ) reset_pubs();
  }

  drain_sign( ctx, cpub, cpriv );
  if( ks_phase ) {
    during_housekeeping( ctx );
    FD_TEST( fd_keyswitch_state_query( test_ks ) == FD_KEYSWITCH_STATE_COMPLETED );
    fd_memcpy( test_ks->bytes, cpub->uc, 32UL );
    fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_UNHALT_PENDING );
    during_housekeeping( ctx );
  }
  FD_TEST( fd_repair_sched_sign_used( ctx->sched ) == 0UL );

  advance_sim_clock( ctx, FD_REPAIR_SCHED_PENDING_TTL_NS + 2000000000L );
  long future_ns = fd_clock_tile_now( ctx->clock );
  while( fd_repair_sched_expire_pending( ctx->sched, ctx->repair, ctx->strat, future_ns, 256UL ) > 0UL ) {
  }
  drain_sched_events( ctx );

  FD_TEST( fd_repair_sched_request_in_flight( ctx->sched ) == 0UL );
  for( ulong i=0UL; i<ctx->strat->peer_max; i++ ) {
    FD_TEST( ctx->strat->cur.peers[ i ].out_cnt == 0U );
  }
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );
  metrics_write( ctx );

  FD_LOG_NOTICE(( "pass: test_byzantine_chaos_simulation (%lu steps)", STEPS ));
}

/* Own-leader non-self-repair, ULONG_MAX overflow, SAFE_TO_NOTAR catchup,
   and odd-aligned ping handling. */
static void
test_leader_self_repair_overflow_catchup_and_odd_align( void ) {
  /* (a) Own-leader SHRED_SIG_SRC_LEADER & echoed TURBINE shreds must NEVER self-repair or advance highest_received_slot. */
  fd_repair_tile_t * ctx = setup_tile( 1, 1, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t mr20     = {{ 0x20 }};
  fd_hash_t cmr0     = {0};
  send_root( ctx, 10UL, &root_bid );

  ulong st_self = 1000000000000UL;
  send_stakes( ctx, 1000UL, &self_pub, &st_self, 1UL );
  send_peer( ctx, &peer_pub, PEER_IP, PEER_PORT, 0U );
  FD_TEST( is_own_leader_slot( ctx, 20UL ) );

  ulong req_ev_before = count_events( 63UL );
  ulong pkt_tx_before = fd_repair_sched_metrics( ctx->sched )->pkt_tx;

  FD_TEST( send_shred_ex( ctx, 20UL, 0U, 10U, &mr20, 0U, 0,
                          SHRED_SIG_SRC_LEADER, SHRED_SIG_RESULT_OKAY, fd_clock_tile_now( ctx->clock ) ) == 0 );
  FD_TEST( send_shred_ex( ctx, 20UL, 1U, 10U, &mr20, 0U, 0,
                          SHRED_SIG_SRC_TURBINE, SHRED_SIG_RESULT_OKAY, fd_clock_tile_now( ctx->clock ) ) == 0 );
  advance_sim_clock( ctx, 50000000L );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );

  FD_TEST( ctx->highest_received_slot == 0UL );
  FD_TEST( ctx->first_turbine_slot == 0UL );
  FD_TEST( !fd_repair_blk_query_eager( ctx->repair, 20UL ) );
  FD_TEST( fd_repair_treap_pending_cnt( ctx->repair ) == 0UL );
  FD_TEST( fd_repair_sched_timeout_pending( ctx->sched ) == 0UL );
  FD_TEST( fd_repair_sched_request_in_flight( ctx->sched ) == 0UL );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->pkt_tx == pkt_tx_before );
  FD_TEST( count_events( 63UL ) == req_ev_before );

  FD_TEST( send_fec( ctx, 20UL, 0U, 10U, &mr20, &cmr0, 1, 1, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE_LEADER ) == 0 );
  tick_tile( ctx );
  FD_TEST( ctx->highest_received_slot == 0UL );
  FD_TEST( ctx->highest_delivered_slot == 20UL );

  /* (b) FD_VOTOR_SIG_REPAIR(ULONG_MAX) & near-ULONG_MAX ROOT_ADVANCED overflow safety. */
  ctx = setup_tile( 1, 0, 0 );
  ulong near_max = ULONG_MAX - 10UL;
  send_root( ctx, near_max, &root_bid );
  FD_TEST( repair_win_end( ctx->repair ) == ULONG_MAX );
  FD_TEST( !fd_repair_blk_query_eager( ctx->repair, near_max + 2UL ) );

  fd_votor_msg_t vm_max = { .repair = { .slot = ULONG_MAX } };
  FD_TEST( feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_REPAIR, &vm_max, sizeof(fd_votor_repair_t) ) == 0 );
  FD_TEST( ctx->catchup_slot == ULONG_MAX );
  FD_TEST( ctx->repair->catchup_slot == ULONG_MAX );
  FD_TEST( fd_repair_blk_query_eager( ctx->repair, near_max + 2UL ) != NULL );

  ctx = setup_tile( 1, 0, 0 );
  send_root( ctx, 100UL, &root_bid );
  FD_TEST( feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_REPAIR, &vm_max, sizeof(fd_votor_repair_t) ) == 0 );
  send_root( ctx, near_max, &root_bid );
  FD_TEST( ctx->repair->catchup_slot == ULONG_MAX );
  FD_TEST( fd_repair_blk_query_eager( ctx->repair, near_max + 3UL ) != NULL );

  /* (c) Unknown certed.kind ignored, SAFE_TO_NOTAR before CERTED seeds fd_repair_slot_catchup on staked node. */
  ctx = setup_tile( 1, 0, 0 );
  send_root( ctx, 100UL, &root_bid );
  fd_pubkey_t pks_c[ 2 ]    = { self_pub, peer_pub };
  ulong       stakes_c[ 2 ] = { 500000000000UL, 500000000000UL };
  send_stakes( ctx, 1000UL, pks_c, stakes_c, 2UL );
  FD_TEST( fd_repair_strat_self_staked( ctx->strat ) );

  fd_hash_t bid120 = {{ 0xB4 }};
  FD_TEST( send_cert( ctx, 0xFFU, 110UL, &bid120 ) == 0 );
  FD_TEST( ctx->first_cert_slot == 0UL );
  FD_TEST( ctx->repair->catchup_slot == 100UL );
  FD_TEST( !fd_repair_blk_query_eager( ctx->repair, 105UL ) );

  FD_TEST( send_quorum( ctx, FD_VOTOR_QUORUM_KIND_SAFE_TO_NOTAR, 120UL, &bid120 ) == 0 );
  FD_TEST( ctx->first_cert_slot == 120UL );
  FD_TEST( ctx->repair->catchup_slot == 120UL );
  FD_TEST( fd_repair_blk_query_eager( ctx->repair, 105UL ) != NULL );

  /* (d) Odd-aligned PING frame passed directly to handle_shred_repair under UBSan. */
  send_peer( ctx, &peer_pub, PEER_IP, PEER_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  FD_TEST( fd_repair_strat_query( ctx->strat, &peer_pub )->ping_armed == 1U );

  fd_hash_t tok_odd = {{ 0x5A }};
  uchar     psig [ 64 ];
  uchar     wire [ FD_REPAIR_PING_DE_SZ ];
  uchar     frame[ FD_REPAIR_NET_FRAME_MAX ];
  uchar     odd_buf[ FD_REPAIR_NET_FRAME_MAX + 8UL ] __attribute__((aligned(8)));

  fd_ed25519_sign( psig, tok_odd.uc, 32UL, peer_pub.uc, peer_priv, test_sha );
  ulong psz = fd_repair_ping_ser( &peer_pub, &tok_odd, psig, wire );
  ulong fsz = wrap_udp( frame, PEER_IP, PEER_PORT, wire, psz );
  fd_memcpy( odd_buf + 1UL, frame, fsz );
  FD_TEST( ((ulong)(odd_buf + 1UL) & 1UL) == 1UL );

  ulong pongs_before = fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PONG_IDX ];
  long  now_ns       = fd_clock_tile_now( ctx->clock );
  handle_shred_repair( ctx, dummy_stem, odd_buf + 1UL, fsz, now_ns, now_ns );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PONG_IDX ] == pongs_before + 1UL );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) == 1UL );

  /* (e) Cross-CCX positive TSC skew (+50 ticks) in decomp_rx_ts does NOT wrap backward by 2^32 ticks. */
  fd_clock_tile_init( ctx->clock );
  long base_ns = fd_clock_tile_now( ctx->clock );
  long skew_ns = decomp_rx_ts( ctx->clock, fd_frag_meta_ts_comp( fd_tickcount() + 50L ) );
  FD_TEST( skew_ns >= base_ns - 1000000L && skew_ns <= base_ns + 50000000L );

  FD_LOG_NOTICE(( "pass: test_leader_self_repair_overflow_catchup_and_odd_align" ));
}

static uint
first_net_tx_dst_ip( uint expected_tag ) {
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t const * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_NET ) continue;
    uchar *        pl;
    ulong          psz;
    fd_ip4_hdr_t * ip4;
    if( !fd_ip4_udp_hdr_strip( p->data, p->sz, &pl, &psz, NULL, &ip4, NULL ) ) continue;
    if( psz < 4UL ) continue;
    uint tag = FD_LOAD( uint, pl );
    if( expected_tag == UINT_MAX || tag == expected_tag ) return ip4->daddr;
  }
  return 0U;
}

/* SLOT_DEAD with zero block_id after eager DMR completion and report_q drain. */
static void
test_slot_dead_after_eager_dmr_and_report_drain( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t mr11     = {{ 0x11 }};
  fd_hash_t cmr0     = {0};
  send_root( ctx, 10UL, &root_bid );

  ulong ev_before = count_events( 21UL );
  FD_TEST( send_fec( ctx, 11UL, 0U, 1U, &mr11, &cmr0, 1, 1, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  /* report_q is drained in after_frag. */
  FD_TEST( count_events( 21UL ) == ev_before + 1UL );
  FD_TEST( ctx->repair->report_cnt == 0UL );

  fd_repair_blk_t const * e11 = fd_repair_blk_query_eager( ctx->repair, 11UL );
  FD_TEST( e11 && !e11->is_by_id && e11->has_dmr && !e11->dead );

  /* Replay sends SLOT_DEAD with {slot=11, block_id=0} after eager already computed DMR. */
  fd_replay_message_t dm = {
    .slot_dead = {
      .slot           = 11UL,
      .block_id       = {{ 0 }},
      .latest_fec_idx = UINT_MAX,
    },
  };
  FD_TEST( feed_frag( ctx, IN_REPLAY_SLOT, REPLAY_SIG_SLOT_DEAD, &dm, sizeof(fd_replay_slot_dead_t) ) == 0 );

  e11 = fd_repair_blk_query_eager( ctx->repair, 11UL );
  FD_TEST( e11 && e11->dead == 1U );
  fd_repair_slot_meta_t const * sm11 = fd_repair_slot_meta_query( ctx->repair, 11UL );
  FD_TEST( sm11 && sm11->invalidated == 1U );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_slot_dead_after_eager_dmr_and_report_drain" ));
}

/* Dead-fork subtree above new root pruned recursively on ROOT_ADVANCED. */
static void
test_dead_fork_subtree_pruned_on_root_advanced( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t cmr0     = {0};
  fd_hash_t mr11     = {{ 0x11 }};
  fd_hash_t mr12     = {{ 0x12 }};
  fd_hash_t mr13     = {{ 0x13 }};
  fd_hash_t mr16     = {{ 0x16 }};
  fd_hash_t bid14    = {{ 0x14 }};
  fd_hash_t bid15    = {{ 0x15 }};

  send_root( ctx, 10UL, &root_bid );

  /* Canonical fork: 10 -> 11 -> 13 */
  FD_TEST( send_fec( ctx, 11UL, 0U, 1U, &mr11, &cmr0, 1, 1, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  fd_hash_t bid11;
  fd_memcpy( bid11.uc, fd_repair_blk_query_eager( ctx->repair, 11UL )->dmr.uc, 32UL );
  FD_TEST( send_fec( ctx, 13UL, 0U, 2U, &mr13, &cmr0, 1, 1, 1, 11UL, &bid11,    0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  fd_hash_t bid13;
  fd_memcpy( bid13.uc, fd_repair_blk_query_eager( ctx->repair, 13UL )->dmr.uc, 32UL );

  /* Canonical child above new root: 13 -> 16 */
  FD_TEST( send_fec( ctx, 16UL, 0U, 3U, &mr16, &cmr0, 1, 1, 1, 13UL, &bid13,    0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );

  /* Competing dead fork: 10 -> 12 (<= new_root 13) -> 14 (NOTAR By-ID) -> 15 (NOTAR By-ID) */
  FD_TEST( send_fec( ctx, 12UL, 0U, 2U, &mr12, &cmr0, 1, 1, 1, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
  fd_hash_t bid12;
  fd_memcpy( bid12.uc, fd_repair_blk_query_eager( ctx->repair, 12UL )->dmr.uc, 32UL );

  long now_ns = fd_clock_tile_now( ctx->clock );
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 14UL, &bid14 ) == 0 );
  (void)fd_repair_blk_parented( ctx->repair, 14UL, (fd_mr32_t const *)fd_type_pun_const( &bid14 ),
                                12UL, (fd_mr32_t const *)fd_type_pun_const( &bid12 ), 1U, now_ns );
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 15UL, &bid15 ) == 0 );
  (void)fd_repair_blk_parented( ctx->repair, 15UL, (fd_mr32_t const *)fd_type_pun_const( &bid15 ),
                                14UL, (fd_mr32_t const *)fd_type_pun_const( &bid14 ), 1U, now_ns );

  fd_repair_blk_t const * b14 = fd_repair_blk_query( ctx->repair, 14UL, (fd_mr32_t const *)fd_type_pun_const( &bid14 ) );
  fd_repair_blk_t const * b15 = fd_repair_blk_query( ctx->repair, 15UL, (fd_mr32_t const *)fd_type_pun_const( &bid15 ) );
  FD_TEST( b14 && b14->parent != UINT_MAX );
  FD_TEST( b15 && b15->parent != UINT_MAX );

  /* Advance root to 13: dead fork 12 and its above-root subtree (14, 15) must be pruned. */
  send_root( ctx, 13UL, &bid13 );

  FD_TEST( !fd_repair_blk_query( ctx->repair, 14UL, (fd_mr32_t const *)fd_type_pun_const( &bid14 ) ) );
  FD_TEST( !fd_repair_blk_query( ctx->repair, 15UL, (fd_mr32_t const *)fd_type_pun_const( &bid15 ) ) );
  FD_TEST(  fd_repair_blk_query_eager( ctx->repair, 16UL ) != NULL );
  FD_TEST(  fd_repair_treap_pending_cnt( ctx->repair ) == 0UL );
  FD_TEST(  ctx->repair->report_cnt == 0UL );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_dead_fork_subtree_pruned_on_root_advanced" ));
}

/* Catchup blocks fire at 0ms without paying Turbine eager_ns grace. */
static void
test_catchup_zero_ms_fire( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  send_root( ctx, 10UL, &root_bid );
  send_peer( ctx, &peer_pub, PEER_IP, PEER_PORT, 0U );

  ulong st = 1000000000000UL;
  send_stakes( ctx, 1000UL, &peer_pub, &st, 1UL );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  /* Default eager_ns is 250ms; catchup blocks must not pay that grace. */
  FD_TEST( fd_repair_strat_eager_ns( ctx->strat, NULL ) == FD_REPAIR_STRAT_EAGER_MAX_NS );

  fd_votor_msg_t vm = { .repair = { .slot = 15UL } };
  FD_TEST( feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_REPAIR, &vm, sizeof(fd_votor_repair_t) ) == 0 );

  fd_repair_blk_t const * c11 = fd_repair_blk_query_eager( ctx->repair, 11UL );
  FD_TEST( c11 && c11->is_catchup == 1U );

  /* Do not advance clock: 0ms elapsed. */
  ulong tx_before = fd_repair_sched_metrics( ctx->sched )->pkt_tx;
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->pkt_tx > tx_before );

  /* Repair reply shred on catchup block 11 preserves is_catchup == 1 and
     eager_ts == 0; a Turbine shred on catchup block 12 clears is_catchup
     and stamps eager_ts > 0. */
  fd_hash_t mr11 = {{ 0x11 }};
  fd_hash_t mr12 = {{ 0x12 }};
  FD_TEST( send_shred_ex( ctx, 11UL, 1U, 1U, &mr11, 0U, 0,
                          SHRED_SIG_SRC_REPAIR, SHRED_SIG_RESULT_OKAY, fd_clock_tile_now( ctx->clock ) ) == 0 );
  c11 = fd_repair_blk_query_eager( ctx->repair, 11UL );
  FD_TEST( c11 && c11->is_catchup == 1U && c11->eager_ts == 0L );

  FD_TEST( send_shred_ex( ctx, 12UL, 1U, 2U, &mr12, 0U, 0,
                          SHRED_SIG_SRC_TURBINE, SHRED_SIG_RESULT_OKAY, fd_clock_tile_now( ctx->clock ) ) == 0 );
  fd_repair_blk_t const * c12 = fd_repair_blk_query_eager( ctx->repair, 12UL );
  FD_TEST( c12 && c12->is_catchup == 0U && c12->eager_ts > 0L );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_catchup_zero_ms_fire" ));
}

/* Leader-first on recent short-term loss after grace, hedge and ban fallback. */
static void
test_leader_first_recent_loss_and_fallback( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  send_root( ctx, 10UL, &root_bid );

  fd_pubkey_t pks   [ 2 ] = { peer_pub, peer2_pub };
  ulong       stakes[ 2 ] = { 800000000000UL, 400000000000UL };
  send_stakes( ctx, 1000UL, pks, stakes, 2UL );
  send_peer( ctx, &peer_pub,  PEER_IP,  PEER_PORT,  0U );
  send_peer( ctx, &peer2_pub, PEER2_IP, PEER2_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );

  /* Make peer2_pub MUCH faster (5ms) than peer_pub (180ms) so normal PICK_FIRST
     strongly prefers peer2_pub over peer_pub! */
  fd_repair_strat_request_done( ctx->strat, &peer2_pub,   5000000L, 0 );
  fd_repair_strat_request_done( ctx->strat, &peer_pub,  180000000L, 0 );

  /* Find two slots in [12, 60) led by peer_pub. */
  ulong s1 = 0UL;
  ulong s2 = 0UL;
  for( ulong s=12UL; s<60UL; s++ ) {
    fd_pubkey_t const * ldr = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, s );
    if( ldr && fd_pubkey_eq( ldr, &peer_pub ) ) {
      if( !s1 ) {
        s1 = s;
      } else {
        s2 = s;
        break;
      }
    }
  }
  FD_TEST( s1 && s2 );

  /* Recent Turbine loss on s1: shred 1 arrives (shred 0 missing), !is_catchup && eager_ts > 0. */
  fd_hash_t mr1 = {{ 0x51 }};
  FD_TEST( send_shred_ex( ctx, s1, 1U, 1U, &mr1, 0U, 0,
                          SHRED_SIG_SRC_TURBINE, SHRED_SIG_RESULT_OKAY, fd_clock_tile_now( ctx->clock ) ) == 0 );
  fd_repair_blk_t const * b1 = fd_repair_blk_query_eager( ctx->repair, s1 );
  FD_TEST( b1 && !b1->is_catchup && b1->eager_ts > 0L );

  /* Advance past Turbine eager grace -> attempt 0 MUST try slot leader (PEER_IP)! */
  advance_sim_clock( ctx, FD_REPAIR_STRAT_EAGER_MAX_NS + 5000000L );
  reset_pubs();
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_WINDOW_INDEX ) == PEER_IP );

  /* Advance past hedge delay -> attempt 1 MUST hedge away from leader to PEER2_IP! */
  advance_sim_clock( ctx, FD_REPAIR_STRAT_HEDGE_MAX_NS + 5000000L );
  reset_pubs();
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_WINDOW_INDEX ) == PEER2_IP );

  /* Clear s1, expire its in-flight requests so peer2_pub has out_cnt == 0, then bad-proof ban
     leader peer_pub and verify a new recent loss on s2 falls back cleanly to PEER2_IP on attempt 0. */
  FD_TEST( send_quorum( ctx, FD_VOTOR_QUORUM_KIND_IMPLICITLY_SKIPPED, s1, &root_bid ) == 0 );
  advance_sim_clock( ctx, FD_REPAIR_SCHED_PENDING_TTL_NS + 100000000L );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  fd_repair_strat_peer_t * lp = fd_repair_strat_query( ctx->strat, &peer_pub );
  FD_TEST( lp != NULL );
  lp->ban_ts           = fd_clock_tile_now( ctx->clock ) + FD_REPAIR_STRAT_BAN_NS;
  lp->bad_proof_ban_ts = lp->ban_ts;

  fd_hash_t mr2 = {{ 0x52 }};
  FD_TEST( send_shred_ex( ctx, s2, 1U, 1U, &mr2, 0U, 0,
                          SHRED_SIG_SRC_TURBINE, SHRED_SIG_RESULT_OKAY, fd_clock_tile_now( ctx->clock ) ) == 0 );
  advance_sim_clock( ctx, FD_REPAIR_STRAT_EAGER_MAX_NS + 5000000L );
  reset_pubs();
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_WINDOW_INDEX ) == PEER2_IP );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_leader_first_recent_loss_and_fallback" ));
}

/* Votor cert hints in cert's epoch (NOTAR/FAST_FINAL agg, FINAL agg2,
   NOTAR_FALLBACK ordinary agg only, missing-epoch fallback, >8 sampling). */
static void
test_votor_cert_hints_epoch_and_bitmap_contract( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  send_root( ctx, 990UL, &root_bid );

  /* Create 12 distinct peers (0..11) + 1 unranked vote account. */
  fd_pubkey_t pks[ 13 ];
  uint        ips[ 12 ];
  for( ulong i=0UL; i<13UL; i++ ) {
    fd_memset( pks[ i ].uc, 0, 32UL );
    FD_STORE( ulong, pks[ i ].uc, 0xD40000UL + i );
    if( i < 12UL ) {
      ips[ i ] = 0x0A0A0001U + (uint)i;
      send_peer( ctx, &pks[ i ], ips[ i ], (ushort)(0x4000U + i), 0U );
    }
  }

  /* Epoch 0 [0, 1000): rank 0 = pks[0] (A), rank 1 = pks[1] (B), rank 2 = pks[2] (C),
     rank 3 = pks[3] (D), ..., rank 11 = pks[11], plus unranked pks[12]. */
  fd_vote_stake_weight_t vw0[ 13 ];
  fd_stake_weight_t      iw0[ 12 ];
  for( ulong i=0UL; i<12UL; i++ ) {
    vw0[ i ] = (fd_vote_stake_weight_t){
      .vote_key = pks[ i ],
      .id_key   = pks[ i ],
      .stake    = (20UL - i) * 100000000000UL,
      .rank     = (ushort)i,
    };
    iw0[ i ] = (fd_stake_weight_t){
      .key   = pks[ i ],
      .stake = (20UL - i) * 100000000000UL,
    };
  }
  vw0[ 12 ] = (fd_vote_stake_weight_t){
    .vote_key = pks[ 12 ],
    .id_key   = pks[ 12 ],
    .stake    = 50000000000UL,
    .rank     = FD_VOTE_STAKES_ALPENGLOW_RANK_NULL,
  };
  send_epoch_ranked( ctx, 0UL, 0UL, 1000UL, vw0, 13UL, iw0, 12UL );

  /* Epoch 1 [1000, 2000): swapped ranks 0 and 1 (rank 0 = pks[1],
     rank 1 = pks[0]); pks[0..9] remain staked, pks[10..11] become unstaked. */
  fd_vote_stake_weight_t vw1[ 10 ];
  fd_stake_weight_t      iw1[ 10 ];
  ulong const perm1[ 10 ] = { 1UL, 0UL, 2UL, 3UL, 4UL, 5UL, 6UL, 7UL, 8UL, 9UL };
  for( ulong i=0UL; i<10UL; i++ ) {
    ulong idx = perm1[ i ];
    vw1[ i ] = (fd_vote_stake_weight_t){
      .vote_key = pks[ idx ],
      .id_key   = pks[ idx ],
      .stake    = (20UL - i) * 100000000000UL,
      .rank     = (ushort)i,
    };
    iw1[ i ] = (fd_stake_weight_t){
      .key   = pks[ idx ],
      .stake = (20UL - i) * 100000000000UL,
    };
  }
  send_epoch_ranked( ctx, 1UL, 1000UL, 1000UL, vw1, 10UL, iw1, 10UL );
  for( ulong p=0UL; p<4UL; p++ ) {
    tick_tile( ctx );
    drain_sign( ctx, &self_pub, self_priv );
  }

  /* Make Peer D (pks[3]) super fast (2ms) and Peers A/B/C slow (180ms) so normal
     PICK_FIRST always picks Peer D unless a valid cert hint overrides it! */
  for( ulong i=0UL; i<12UL; i++ ) {
    fd_repair_strat_request_done( ctx->strat, &pks[ i ], (i == 3UL) ? 2000000L : 180000000L, 0 );
  }

  uint slot_a = fd_repair_strat_find_peer( ctx->strat, &pks[ 0 ] );
  uint slot_b = fd_repair_strat_find_peer( ctx->strat, &pks[ 1 ] );
  FD_TEST( slot_a != UINT_MAX && slot_b != UINT_MAX );

  fd_bls_set_t set_agg [ fd_bls_set_word_cnt ];
  fd_bls_set_t set_agg2[ fd_bls_set_word_cnt ];

  /* (a) NOTAR in epoch 0 (slot 991 == root + 1): agg = {rank 0 -> Peer A}. Must hint Peer A & send to ips[0]! */
  fd_bls_set_null( set_agg );
  fd_bls_set_insert( set_agg, 0UL );
  fd_hash_t bid_a = {{ 0xA1 }};
  reset_pubs();
  FD_TEST( send_cert_agg( ctx, FD_CERT_KIND_NOTAR, 991UL, &bid_a, set_agg, NULL ) == 0 );
  fd_repair_blk_t const * ba = fd_repair_blk_query( ctx->repair, 991UL, (fd_mr32_t const *)fd_type_pun_const( &bid_a ) );
  FD_TEST( ba && ba->hint_cnt == 1U && ba->hint_peers[ 0 ] == slot_a );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ) == ips[ 0 ] );

  /* (b) FAST_FINAL in epoch 1 (slot 1005): agg = {rank 0 -> Peer B in epoch 1!}. */
  fd_bls_set_null( set_agg );
  fd_bls_set_insert( set_agg, 0UL );
  fd_hash_t bid_b = {{ 0xB2 }};
  reset_pubs();
  FD_TEST( send_cert_agg( ctx, FD_CERT_KIND_FAST_FINAL, 1005UL, &bid_b, set_agg, NULL ) == 0 );
  fd_repair_blk_t const * bb = fd_repair_blk_query( ctx->repair, 1005UL, (fd_mr32_t const *)fd_type_pun_const( &bid_b ) );
  FD_TEST( bb && bb->hint_cnt == 1U && bb->hint_peers[ 0 ] == slot_b );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ) == ips[ 1 ] );

  /* (c) FINAL in epoch 0 (slot 994): agg (final votes) = {rank 2 -> C}, agg2 (notar votes) = {rank 1 -> B}.
         MUST use agg2 (Peer B) and ignore agg (Peer C)! */
  fd_bls_set_null( set_agg );
  fd_bls_set_null( set_agg2 );
  fd_bls_set_insert( set_agg,  2UL );
  fd_bls_set_insert( set_agg2, 1UL );
  fd_hash_t bid_c = {{ 0xC3 }};
  reset_pubs();
  FD_TEST( send_cert_agg( ctx, FD_CERT_KIND_FINAL, 994UL, &bid_c, set_agg, set_agg2 ) == 0 );
  fd_repair_blk_t const * bc = fd_repair_blk_query( ctx->repair, 994UL, (fd_mr32_t const *)fd_type_pun_const( &bid_c ) );
  FD_TEST( bc && bc->hint_cnt == 1U && bc->hint_peers[ 0 ] == slot_b );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ) == ips[ 1 ] );

  /* (d1) NOTAR_FALLBACK in epoch 0 (slot 995): agg (ordinary notar) = {rank 0 -> A},
          agg2 (fallback voters) = {rank 2 -> C}. MUST use agg ONLY (Peer A), NEVER agg2! */
  fd_bls_set_null( set_agg );
  fd_bls_set_null( set_agg2 );
  fd_bls_set_insert( set_agg,  0UL );
  fd_bls_set_insert( set_agg2, 2UL );
  fd_hash_t bid_d1 = {{ 0xD1 }};
  reset_pubs();
  FD_TEST( send_cert_agg( ctx, FD_CERT_KIND_NOTAR_FALLBACK, 995UL, &bid_d1, set_agg, set_agg2 ) == 0 );
  fd_repair_blk_t const * bd1 = fd_repair_blk_query( ctx->repair, 995UL, (fd_mr32_t const *)fd_type_pun_const( &bid_d1 ) );
  FD_TEST( bd1 && bd1->hint_cnt == 1U && bd1->hint_peers[ 0 ] == slot_a );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ) == ips[ 0 ] );

  /* (d2) NOTAR_FALLBACK with EMPTY ordinary agg and non-empty fallback agg2 = {rank 2 -> C}:
          MUST attach 0 hints and gracefully fall back to normal fast picker (Peer D)! */
  fd_bls_set_null( set_agg );
  fd_bls_set_null( set_agg2 );
  fd_bls_set_insert( set_agg2, 2UL );
  fd_hash_t bid_d2 = {{ 0xD2 }};
  reset_pubs();
  FD_TEST( send_cert_agg( ctx, FD_CERT_KIND_NOTAR_FALLBACK, 996UL, &bid_d2, set_agg, set_agg2 ) == 0 );
  fd_repair_blk_t const * bd2 = fd_repair_blk_query( ctx->repair, 996UL, (fd_mr32_t const *)fd_type_pun_const( &bid_d2 ) );
  FD_TEST( bd2 && bd2->hint_cnt == 0U );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ) == ips[ 3 ] );

  /* (e) Sampling > FD_REPAIR_HINT_MAX (12 notarizers in epoch 0, slot 997):
         skips unstaked peers and caps at 8 distinct staked hints. */
  fd_bls_set_null( set_agg );
  for( ulong r=0UL; r<12UL; r++ ) fd_bls_set_insert( set_agg, r );
  fd_hash_t bid_e = {{ 0xE5 }};
  FD_TEST( send_cert_agg( ctx, FD_CERT_KIND_NOTAR, 997UL, &bid_e, set_agg, NULL ) == 0 );
  fd_repair_blk_t const * be = fd_repair_blk_query( ctx->repair, 997UL, (fd_mr32_t const *)fd_type_pun_const( &bid_e ) );
  FD_TEST( be && be->hint_cnt == FD_REPAIR_HINT_MAX );
  for( ulong i=0UL; i<be->hint_cnt; i++ ) {
    FD_TEST( be->hint_peers[ i ] < ctx->strat->staked_cnt );
    for( ulong j=i+1UL; j<be->hint_cnt; j++ ) {
      FD_TEST( be->hint_peers[ i ] != be->hint_peers[ j ] );
    }
  }

  /* (e2) Pre-existing By-ID block (e.g. from SAFE_TO_NOTAR before NOTAR cert arrives):
          fd_repair_blk_notarized returns NULL, so handle_votor queries existing block and still attaches hints! */
  fd_hash_t bid_pre = {{ 0xE6 }};
  FD_TEST( send_quorum( ctx, FD_VOTOR_QUORUM_KIND_SAFE_TO_NOTAR, 998UL, &bid_pre ) == 0 );
  fd_repair_blk_t const * bpre = fd_repair_blk_query( ctx->repair, 998UL, (fd_mr32_t const *)fd_type_pun_const( &bid_pre ) );
  FD_TEST( bpre && bpre->is_by_id && bpre->hint_cnt == 0U );
  fd_bls_set_null( set_agg );
  fd_bls_set_insert( set_agg, 0UL );
  FD_TEST( send_cert_agg( ctx, FD_CERT_KIND_NOTAR, 998UL, &bid_pre, set_agg, NULL ) == 0 );
  bpre = fd_repair_blk_query( ctx->repair, 998UL, (fd_mr32_t const *)fd_type_pun_const( &bid_pre ) );
  FD_TEST( bpre && bpre->hint_cnt == 1U && bpre->hint_peers[ 0 ] == slot_a );

  /* (f) Missing epoch graceful fallback: advance root to 2000 (epoch 2, NOT registered in votor_epochs!). */
  fd_hash_t root2000 = {{ 0x20 }};
  send_root( ctx, 2000UL, &root2000 );
  fd_bls_set_null( set_agg );
  fd_bls_set_insert( set_agg, 0UL );
  fd_hash_t bid_miss = {{ 0xF6 }};
  reset_pubs();
  FD_TEST( send_cert_agg( ctx, FD_CERT_KIND_NOTAR, 2005UL, &bid_miss, set_agg, NULL ) == 0 );
  fd_repair_blk_t const * bmiss = fd_repair_blk_query( ctx->repair, 2005UL, (fd_mr32_t const *)fd_type_pun_const( &bid_miss ) );
  FD_TEST( bmiss && bmiss->hint_cnt == 0U );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( first_net_tx_dst_ip( FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ) == ips[ 3 ] );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_votor_cert_hints_epoch_and_bitmap_contract" ));
}

/* after_credit() shred_out starvation guards: bounded discover, no_peer cooldown,
   !has_sign_reserve gating, and deliver_streak fast-path. */
static void
test_after_credit_starvation_guards( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  fd_hash_t cmr0     = {0};
  send_root( ctx, 10UL, &root_bid );
  send_peer( ctx, &peer_pub, PEER_IP, PEER_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  /* (a) Bounded per-tick discovery: with 40 catchup blocks in EAGER treap and
         sign_free == 256 >> FD_REPAIR_DISCOVER_PER_TICK (16), a single tick
         discovers at most FD_REPAIR_DISCOVER_PER_TICK blocks. */
  fd_votor_msg_t vm = { .repair = { .slot = 50UL } };
  FD_TEST( feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_REPAIR, &vm, sizeof(fd_votor_repair_t) ) == 0 );
  ulong eager_before = fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_EAGER ] );
  FD_TEST( eager_before == 40UL );
  FD_TEST( fd_repair_sched_sign_free( ctx->sched ) > FD_REPAIR_DISCOVER_PER_TICK );
  FD_TEST( next_deadline( ctx ) == 0L );

  tick_tile( ctx );
  ulong eager_after = fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_EAGER ] );
  FD_TEST( eager_after == eager_before - FD_REPAIR_DISCOVER_PER_TICK );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  /* (b) no_peer cooldown skips both discover & fire_due in O(1), and next_deadline
         does not busy-spin even while blocks sit in treaps. */
  fd_gossip_update_message_t rm = { .tag = FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE };
  fd_memcpy( rm.origin, peer_pub.uc, 32UL );
  FD_TEST( feed_frag( ctx, IN_GOSSIP, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE,
                      &rm, FD_GOSSIP_UPDATE_SZ_CONTACT_INFO_REMOVE ) == 0 );

  tick_tile( ctx );
  long no_peer_until = fd_repair_sched_no_peer_until( ctx->sched );
  FD_TEST( no_peer_until > fd_clock_tile_now( ctx->clock ) );

  fd_hash_t bid55 = {{ 0x55 }};
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 55UL, &bid55 ) == 0 );
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 1UL );
  FD_TEST( next_deadline( ctx ) > fd_tickcount() );

  ulong deferred_before = fd_repair_sched_metrics( ctx->sched )->timeout_no_peer_deferred;
  for( ulong i=0UL; i<50UL; i++ ) {
    advance_sim_clock( ctx, 10000L ); /* +10us (stays inside 2ms cooldown) */
    tick_tile( ctx );
  }
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 1UL );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->timeout_no_peer_deferred == deferred_before );

  /* Re-add peer and advance past cooldown: next_deadline wakes immediately & discovers slot 55. */
  send_peer( ctx, &peer_pub, PEER_IP, PEER_PORT, 0U );
  set_sim_clock( ctx, no_peer_until );
  FD_TEST( next_deadline( ctx ) == 0L );
  reset_pubs();
  tick_tile( ctx );
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 0UL );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  reset_pubs();

  /* (c) Halted signing (!has_sign_reserve) skips discover & fire_due without busy-spinning. */
  fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( ctx );
  FD_TEST( !fd_repair_sched_has_sign_reserve( ctx->sched ) );

  fd_hash_t bid56 = {{ 0x56 }};
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 56UL, &bid56 ) == 0 );
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 1UL );
  FD_TEST( next_deadline( ctx ) > fd_tickcount() );
  tick_tile( ctx );
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 1UL );

  fd_memcpy( test_ks->bytes, self_pub.uc, 32UL );
  fd_keyswitch_state( test_ks, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( ctx );
  FD_TEST( fd_repair_sched_has_sign_reserve( ctx->sched ) );
  FD_TEST( next_deadline( ctx ) == 0L );
  tick_tile( ctx );
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 0UL );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  reset_pubs();

  /* (d) Active deliver_streak (*opt_poll_in == 0) runs discover on the initial tick
         (deliver_streak == 0 on entry), skips redundant discover on continuation ticks
         (deliver_streak > 0 on entry), and resumes discover once the streak resets. */
  ctx = setup_tile( 1, 0, 0 );
  send_root( ctx, 10UL, &root_bid );
  send_peer( ctx, &peer_pub, PEER_IP, PEER_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  fd_hash_t prev_cmr = {0};
  for( uint k=0U; k<3U; k++ ) {
    fd_hash_t mr = {0};
    mr.uc[ 0 ] = 0xE1U;
    mr.uc[ 1 ] = (uchar)k;
    FD_TEST( send_fec( ctx, 11UL, k * 32U, 1U, &mr, &prev_cmr, k == 2U, k == 2U,
                       k == 0U, 10UL, &root_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
    prev_cmr = mr;
  }
  /* Tick 1 (deliver_streak == 0 on entry): delivers FEC 0, sets deliver_streak = 1, *opt_poll_in = 0. */
  FD_TEST( tick_tile( ctx ) == 0 );
  FD_TEST( ctx->deliver_streak == 1UL );

  /* Queue a NOTAR cert mid-streak: continuation ticks (deliver_streak > 0 on entry) skip discover. */
  fd_hash_t bid57 = {{ 0x57 }};
  FD_TEST( send_cert( ctx, FD_CERT_KIND_NOTAR, 57UL, &bid57 ) == 0 );
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 1UL );
  FD_TEST( tick_tile( ctx ) == 0 );
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 1UL );
  /* Tick 3: delivers final FEC 2 and resets deliver_streak to 0 (*opt_poll_in == 1). */
  FD_TEST( tick_tile( ctx ) == 1 );
  FD_TEST( ctx->deliver_streak == 0UL );
  FD_TEST( collect_out_fecs( 11UL, NULL, 0UL ) == 3UL );
  /* Next tick (deliver_streak == 0 on entry) discovers and dispatches slot 57 cleanly. */
  FD_TEST( next_deadline( ctx ) == 0L );
  FD_TEST( tick_tile( ctx ) == 1 );
  FD_TEST( fd_repair_treap_ele_cnt( ctx->repair->treaps[ FD_REPAIR_ROLE_NOTAR ] ) == 0UL );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 1UL );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_after_credit_starvation_guards" ));
}

static int
send_parent_ready( fd_repair_tile_t * ctx,
                   ulong              slot ) {
  fd_votor_msg_t m = {
    .parent_ready = {
      .slot = slot,
    },
  };
  return feed_frag( ctx, IN_VOTOR, FD_VOTOR_SIG_PARENT_READY, &m, sizeof(fd_votor_parent_ready_t) );
}

/* Silent-window probe: suppressed by healthy Turbine (0 probes sent). */
static void
test_silent_probe_suppressed_by_healthy_turbine( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  send_root( ctx, 10UL, &root_bid );

  fd_pubkey_t pks   [ 2 ] = { peer_pub, peer2_pub };
  ulong       stakes[ 2 ] = { 600000000000UL, 600000000000UL };
  send_stakes( ctx, 1000UL, pks, stakes, 2UL );
  send_peer( ctx, &peer_pub,  PEER_IP,  PEER_PORT,  0U );
  send_peer( ctx, &peer2_pub, PEER2_IP, PEER2_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  ulong const w        = 12UL;
  long const  t0       = fd_clock_tile_now( ctx->clock );
  long const  slot_ns  = 400000000L;
  ulong const tx_start = fd_repair_sched_metrics( ctx->sched )->pkt_tx;
  ulong const h_start  = fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_HIGHEST_WINDOW_INDEX_IDX ];

  FD_TEST( send_parent_ready( ctx, w ) == 0 );
  FD_TEST( ctx->silent_probe_cnt == FD_VOTOR_SLOTS_PER_WINDOW );
  FD_TEST( next_deadline( ctx ) != LONG_MAX );

  /* Deliver normal complete Turbine blocks before each slot's probe deadline. */
  fd_hash_t cmr0       = {0};
  fd_hash_t parent_bid = root_bid;
  ulong     parent_s   = 10UL;
  for( ulong k=0UL; k<FD_VOTOR_SLOTS_PER_WINDOW; k++ ) {
    ulong     slot = w + k;
    fd_hash_t mr   = {0};
    mr.uc[ 0 ]     = (uchar)(0x90U + k);
    set_sim_clock( ctx, t0 + (long)(k + 1UL) * slot_ns + 40000000L );
    FD_TEST( send_fec( ctx, slot, 0U, (ushort)(slot - parent_s), &mr, &cmr0, 1, 1,
                       1, parent_s, &parent_bid, 0, 0UL, &cmr0, SHRED_SIG_FEC_COMPLETE ) == 0 );
    tick_tile( ctx );
    fd_repair_out_fec_t out_f;
    FD_TEST( find_out_fec( slot, &out_f ) );
    parent_s = slot;
    fd_memcpy( parent_bid.uc, out_f.block_id.uc, 32UL );
  }

  FD_TEST( ctx->silent_probe_cnt == 0UL );
  FD_TEST( next_deadline( ctx ) == LONG_MAX );

  /* Advance well past all skip deadlines: 0 probes ever sent! */
  set_sim_clock( ctx, t0 + 5L * slot_ns + FD_VOTOR_DELTA_TIMEOUT_NS );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) == 0UL );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->pkt_tx == tx_start );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_HIGHEST_WINDOW_INDEX_IDX ] == h_start );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_silent_probe_suppressed_by_healthy_turbine" ));
}

/* Silent-window probe: blackout targets leader, skips own slots, offline creates no block. */
static void
test_silent_probe_blackout_targets_leader_skips_own_and_offline_no_block( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  send_root( ctx, 10UL, &root_bid );

  fd_pubkey_t pks   [ 3 ] = { self_pub, peer_pub, peer2_pub };
  ulong       stakes[ 3 ] = { 400000000000UL, 400000000000UL, 400000000000UL };
  send_stakes( ctx, 1000UL, pks, stakes, 3UL );
  send_peer( ctx, &peer_pub,  PEER_IP,  PEER_PORT,  0U );
  send_peer( ctx, &peer2_pub, PEER2_IP, PEER2_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  /* Make peer2_pub much faster (5ms) than peer_pub (180ms) so PICK_FIRST prefers peer2_pub. */
  fd_repair_strat_request_done( ctx->strat, &peer2_pub,   5000000L, 0 );
  fd_repair_strat_request_done( ctx->strat, &peer_pub,  180000000L, 0 );

  ulong w_self = 0UL;
  ulong w_peer = 0UL;
  for( ulong w=12UL; w<60UL; w+=FD_VOTOR_SLOTS_PER_WINDOW ) {
    fd_pubkey_t const * ldr = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, w );
    if( !ldr ) continue;
    if( !w_self && fd_pubkey_eq( ldr, &self_pub ) ) w_self = w;
    if( !w_peer && fd_pubkey_eq( ldr, &peer_pub ) ) w_peer = w;
  }
  FD_TEST( w_self != 0UL );
  FD_TEST( w_peer != 0UL );

  /* Part A: Own-leader window is never scheduled or probed. */
  FD_TEST( send_parent_ready( ctx, w_self ) == 0 );
  FD_TEST( ctx->silent_probe_cnt == 0UL );
  FD_TEST( next_deadline( ctx ) == LONG_MAX );

  /* Part B: Silent peer window schedules 4 probes before Votor skip timeout. */
  long const  t0_pre  = fd_clock_tile_now( ctx->clock );
  long const  slot_ns = 400000000L;
  ulong const ev_pre  = count_events( 21UL );

  FD_TEST( send_parent_ready( ctx, w_peer ) == 0 );
  long const  t0      = fd_clock_tile_now( ctx->clock );
  FD_TEST( ctx->silent_probe_cnt == FD_VOTOR_SLOTS_PER_WINDOW );
  FD_TEST( next_deadline( ctx ) != LONG_MAX );

  /* 1ms before Probe #1 deadline (T0 + 400ms + 160ms): 0 probes sent. */
  set_sim_clock( ctx, t0_pre + slot_ns + FD_REPAIR_SILENT_PROBE_DELAY_NS - 1000000L );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) == 0UL );

  /* At Probe #1 deadline (T0 + 560ms < skip T0 + 800ms): fires 1 HIGHEST_WINDOW_INDEX to slow leader peer_pub! */
  set_sim_clock( ctx, t0 + slot_ns + FD_REPAIR_SILENT_PROBE_DELAY_NS );
  tick_tile( ctx );
  long const  t_probe1 = fd_clock_tile_now( ctx->clock );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) == 1UL );

  ulong net_cnt = 0UL;
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t const * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_NET ) continue;
    fd_ip4_hdr_t const * ip4 = (fd_ip4_hdr_t const *)(p->data + sizeof(fd_eth_hdr_t));
    FD_TEST( FD_LOAD( uint, ip4->daddr_c ) == PEER_IP );
    uchar const *             pl   = p->data + sizeof(fd_ip4_udp_hdrs_t);
    ulong                     plsz = p->sz - sizeof(fd_ip4_udp_hdrs_t);
    fd_repair_highest_shred_t hr   = {0};
    fd_ed25519_sig_t          hs   = {0};
    fd_pubkey_t               snd  = {0};
    fd_pubkey_t               rcp  = {0};
    ulong                     ts   = 0UL;
    uint                      nc   = 0U;
    FD_TEST( fd_repair_req_highest_window_index_de( pl, plsz, &hr, hs, &snd, &rcp, &ts, &nc ) == plsz );
    FD_TEST( hr.slot == w_peer );
    FD_TEST( hr.shred_idx == 0UL );
    FD_TEST( fd_pubkey_eq( &rcp, &peer_pub ) );
    net_cnt++;
  }
  FD_TEST( net_cnt == 1UL );
  reset_pubs();

  /* At Probe #2 retry (T0 + 680ms < skip T0 + 800ms): fires retry #2 for w_peer, then retires w_peer. */
  set_sim_clock( ctx, t_probe1 + FD_REPAIR_SILENT_PROBE_RETRY_NS );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) == 1UL );
  reset_pubs();

  /* Offline leader: advance through remaining 3 slots of the window + pending TTL. */
  for( ulong step=1UL; step<=80UL; step++ ) {
    advance_sim_clock( ctx, 40000000L );
    tick_tile( ctx );
    (void)drain_sign( ctx, &self_pub, self_priv );
    reset_pubs();
  }
  FD_TEST( ctx->silent_probe_cnt == 0UL );
  FD_TEST( fd_repair_sched_request_in_flight( ctx->sched ) == 0UL );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->request_tx[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_HIGHEST_WINDOW_INDEX_IDX ] == 2UL * FD_VOTOR_SLOTS_PER_WINDOW );
  for( ulong k=0UL; k<FD_VOTOR_SLOTS_PER_WINDOW; k++ ) {
    FD_TEST( fd_repair_blk_query_eager( ctx->repair, w_peer + k ) == NULL );
  }
  FD_TEST( count_events( 21UL ) == ev_pre );

  fd_repair_strat_peer_t const * lp = fd_repair_strat_query_const( ctx->strat, &peer_pub );
  FD_TEST( lp != NULL );
  FD_TEST( lp->ban_ts == 0L );
  FD_TEST( lp->expired_cnt == 0U );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_silent_probe_blackout_targets_leader_skips_own_and_offline_no_block" ));
}

/* Silent-window probe reply triggers 0ms-grace leader-first block repair. */
static void
test_silent_probe_reply_triggers_zero_grace_leader_first_repair( void ) {
  fd_repair_tile_t * ctx = setup_tile( 1, 0, 0 );
  fd_hash_t root_bid = {{ 0x01 }};
  send_root( ctx, 10UL, &root_bid );

  fd_pubkey_t pks   [ 2 ] = { peer_pub, peer2_pub };
  ulong       stakes[ 2 ] = { 600000000000UL, 600000000000UL };
  send_stakes( ctx, 1000UL, pks, stakes, 2UL );
  send_peer( ctx, &peer_pub,  PEER_IP,  PEER_PORT,  0U );
  send_peer( ctx, &peer2_pub, PEER2_IP, PEER2_PORT, 0U );
  tick_tile( ctx );
  drain_sign( ctx, &self_pub, self_priv );
  reset_pubs();

  /* Make peer2_pub much faster (5ms) than peer_pub (180ms). */
  fd_repair_strat_request_done( ctx->strat, &peer2_pub,   5000000L, 0 );
  fd_repair_strat_request_done( ctx->strat, &peer_pub,  180000000L, 0 );

  ulong w_peer = 0UL;
  for( ulong w=12UL; w<60UL; w+=FD_VOTOR_SLOTS_PER_WINDOW ) {
    fd_pubkey_t const * ldr = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, w );
    if( ldr && fd_pubkey_eq( ldr, &peer_pub ) ) {
      w_peer = w;
      break;
    }
  }
  FD_TEST( w_peer != 0UL );

  long const slot_ns = 400000000L;
  FD_TEST( send_parent_ready( ctx, w_peer ) == 0 );
  long const t0      = fd_clock_tile_now( ctx->clock );

  /* Fire Probe #1 for w_peer and extract its rnonce. */
  set_sim_clock( ctx, t0 + slot_ns + FD_REPAIR_SILENT_PROBE_DELAY_NS );
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) == 1UL );

  uint probe_rnonce = 0U;
  int  found_probe  = 0;
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t const * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_NET ) continue;
    uchar const *             pl   = p->data + sizeof(fd_ip4_udp_hdrs_t);
    ulong                     plsz = p->sz - sizeof(fd_ip4_udp_hdrs_t);
    fd_repair_highest_shred_t hr   = {0};
    fd_ed25519_sig_t          hs   = {0};
    fd_pubkey_t               snd  = {0};
    fd_pubkey_t               rcp  = {0};
    ulong                     ts   = 0UL;
    FD_TEST( fd_repair_req_highest_window_index_de( pl, plsz, &hr, hs, &snd, &rcp, &ts, &probe_rnonce ) == plsz );
    FD_TEST( hr.slot == w_peer );
    found_probe = 1;
  }
  FD_TEST( found_probe == 1 );
  reset_pubs();

  /* Leader replies 5ms later with shred 31 (SLOT_COMPLETE). */
  advance_sim_clock( ctx, 5000000L );
  long rx_ns = fd_clock_tile_now( ctx->clock );
  fd_hash_t mr = {{ 0xD1 }};
  FD_TEST( send_shred_ex( ctx, w_peer, 31U, (ushort)(w_peer - 10UL), &mr, probe_rnonce, 1,
                          SHRED_SIG_SRC_REPAIR, SHRED_SIG_RESULT_OKAY, rx_ns ) == 0 );

  /* Probe for w_peer cancelled; positional block created with !is_catchup && eager_ts == 0L. */
  FD_TEST( ctx->silent_probe_cnt == FD_VOTOR_SLOTS_PER_WINDOW - 1UL );
  fd_repair_blk_t const * blk = fd_repair_blk_query_eager( ctx->repair, w_peer );
  FD_TEST( blk != NULL );
  FD_TEST( blk->is_catchup == 0U );
  FD_TEST( blk->eager_ts == 0L );
  FD_TEST( blk->rcvd_fec_cnt == 1U );
  FD_TEST( blk->cmpl_fec_cnt == 1U );

  /* 0ms elapsed: immediately discovers and fires all 31 WINDOW_INDEX shreds to leader peer_pub! */
  tick_tile( ctx );
  FD_TEST( drain_sign( ctx, &self_pub, self_priv ) >= 31UL );
  FD_TEST( fd_repair_sched_metrics( ctx->sched )->timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_TURBINE_ACTIVE_IDX ] == 0UL );

  ulong win_to_leader = 0UL;
  for( ulong i=test_pub_head; i<test_pub_tail; i++ ) {
    test_pub_t const * p = &test_pubs[ i % PUB_CAP ];
    if( p->out_idx != OUT_REPAIR_NET ) continue;
    fd_ip4_hdr_t const * ip4 = (fd_ip4_hdr_t const *)(p->data + sizeof(fd_eth_hdr_t));
    uchar const *        pl  = p->data + sizeof(fd_ip4_udp_hdrs_t);
    uint                 tag = FD_LOAD( uint, pl );
    if( tag == FD_REPAIR_SERDE_TAG_WINDOW_INDEX ) {
      FD_TEST( FD_LOAD( uint, ip4->daddr_c ) == PEER_IP );
      win_to_leader++;
    }
  }
  FD_TEST( win_to_leader == 31UL );
  FD_TEST( !fd_repair_sched_verify( ctx->sched, ctx->repair ) );

  FD_LOG_NOTICE(( "pass: test_silent_probe_reply_triggers_zero_grace_leader_first_repair" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  FD_TEST( fd_sha512_join( fd_sha512_new( test_sha ) ) );

  for( ulong i=0UL; i<32UL; i++ ) {
    self_priv [ i ] = (uchar)(0x10U + i);
    self_priv2[ i ] = (uchar)(0x40U + i);
    peer_priv [ i ] = (uchar)(0x80U + i);
    peer2_priv[ i ] = (uchar)(0xC0U + i);
  }
  fd_ed25519_public_from_private( self_pub.uc,  self_priv,  test_sha );
  fd_ed25519_public_from_private( self_pub2.uc, self_priv2, test_sha );
  fd_ed25519_public_from_private( peer_pub.uc,  peer_priv,  test_sha );
  fd_ed25519_public_from_private( peer2_pub.uc, peer2_priv, test_sha );

  test_boot_backpressure_and_shred_version();
  test_legacy_snapshot_boot_wildcard_and_root_remapping();
  test_genesis_bootstrap_and_non_bootstrap_join();
  test_rserve_roundtrip_zero_stall_by_id_and_ancestor_recursion();
  test_turbine_cert_coexistence_and_bidirectional_dedup();
  test_parent_finality_order_independence_and_final_redelivery();
  test_prune_mid_delivery_and_implicitly_skipped_no_uaf();
  test_flh_turbine_slot_dead_rescue_and_by_id_prefix_skip();
  test_leader_fast_path_unlinked_parent_and_complete_again();
  test_missing_fec_lcrs_ancestry_cascade_and_deliver_streak();
  test_keyswitch_two_phase_drain_failback_and_ping_rewarm();
  test_epoch_rotation_slot_remap_and_rdtsc_clock_rtt();
  test_adversarial_rx_ping_dos_spoof_and_by_id_root20();
  test_byzantine_chaos_simulation();
  test_leader_self_repair_overflow_catchup_and_odd_align();
  test_slot_dead_after_eager_dmr_and_report_drain();
  test_dead_fork_subtree_pruned_on_root_advanced();
  test_catchup_zero_ms_fire();
  test_leader_first_recent_loss_and_fallback();
  test_votor_cert_hints_epoch_and_bitmap_contract();
  test_after_credit_starvation_guards();
  test_silent_probe_suppressed_by_healthy_turbine();
  test_silent_probe_blackout_targets_leader_skips_own_and_offline_no_block();
  test_silent_probe_reply_triggers_zero_grace_leader_first_repair();

  free( test_scratch_mem );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
