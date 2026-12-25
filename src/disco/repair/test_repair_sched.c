#include "fd_repair_sched.h"
#include "../metrics/generated/fd_metrics_repair.h"
#include "../../ballet/bmtree/fd_bmtree.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/sha512/fd_sha512.h"
#include "../../flamenco/alpenglow/fd_block_marker_serde.h"
#include "../../util/fd_util.h"
#include <stdlib.h>

#define TEST_SPORT_HOST     (8701U)
#define TEST_DST_IP4        FD_IP4_ADDR( 10, 20, 30, 40 )
#define MAX_CAPTURED_REQS   (512UL)
#define MAX_CAPTURED_EVENTS (1024UL)

static uchar g_ks_mem[ FD_KEYSWITCH_FOOTPRINT ] __attribute__((aligned(FD_KEYSWITCH_ALIGN)));

typedef struct {
  ulong  sign_tile_idx;
  int    sign_type;
  uint   tag;
  ulong  slot;
  uint   shred_idx;
  uint   nonce;
  uint   dst_ip4;
  ushort dst_port_net;
  uchar  req_type_metric;
  uchar  wire[ FD_REPAIR_SER_MAX ];
  ulong  wire_sz;
} captured_tx_t;

typedef struct {
  void *                    repair_mem;
  void *                    strat_mem;
  void *                    sched_mem;
  fd_repair_t *             repair;
  fd_repair_strat_t *       strat;
  fd_repair_sched_t *       sched;
  fd_rnonce_ss_t            rnonce_ss;
  fd_rng_t                  rng[ 1 ];
  fd_sha512_t               sha512[ 1 ];
  uchar                     self_priv[ 32 ];
  fd_pubkey_t               self_pub;
  fd_keyguard_authority_t   auth;
  captured_tx_t             txs[ MAX_CAPTURED_REQS ];
  ulong                     tx_cnt;
  fd_event_repair_request_t events[ MAX_CAPTURED_EVENTS ];
  ulong                     event_cnt;
} test_env_t;

static fd_pubkey_t
make_pubkey( uchar tag ) {
  fd_pubkey_t pk = {{0}};
  pk.uc[ 0 ]  = tag;
  pk.uc[ 15 ] = (uchar)(tag ^ 0x3CU);
  pk.uc[ 31 ] = (uchar)(tag ^ 0xA5U);
  return pk;
}

static fd_hash_t
make_hash( uchar tag ) {
  fd_hash_t h = {{0}};
  h.uc[ 0 ]  = tag;
  h.uc[ 19 ] = (uchar)(tag + 7U);
  h.uc[ 31 ] = (uchar)(tag ^ 0x5AU);
  return h;
}

static fd_mr32_t
hash_to_mr32( fd_hash_t const * h ) {
  fd_mr32_t m;
  fd_memcpy( m.uc, h->uc, 32UL );
  return m;
}

static uint
make_ip4( uchar oct3 ) {
  return FD_IP4_ADDR( 8, 8, 8, oct3 );
}

static void
make_keypair( uchar                     seed,
              uchar                     priv[ 32 ],
              fd_pubkey_t *             pub,
              fd_keyguard_authority_t * auth,
              fd_sha512_t *             sha512 ) {
  for( ulong i=0UL; i<32UL; i++ ) {
    priv[ i ] = (uchar)(seed + i);
  }
  fd_ed25519_public_from_private( pub->uc, priv, sha512 );
  if( auth ) {
    fd_memset( auth, 0, sizeof(*auth) );
    fd_memcpy( auth->identity_pubkey, pub->uc, 32UL );
  }
}

static void
mock_sign_tile( fd_keyguard_authority_t const *   auth,
                uchar const                       priv[ 32 ],
                uchar const                       pub[ 32 ],
                fd_repair_sign_dispatch_t const * d,
                fd_sha512_t *                     sha512,
                fd_ed25519_sig_t                  out_sig ) {
  FD_TEST( fd_keyguard_payload_authorize( auth, d->preimage, d->preimage_sz,
                                          FD_KEYGUARD_ROLE_REPAIR, d->sign_type ) == 1 );
  ulong mask = fd_keyguard_payload_match( d->preimage, d->preimage_sz, d->sign_type );
  FD_TEST( !(mask & FD_KEYGUARD_PAYLOAD_TXN) );

  if( d->sign_type == FD_KEYGUARD_SIGN_TYPE_ED25519 ) {
    FD_TEST( !!(mask & FD_KEYGUARD_PAYLOAD_REPAIR) );
    fd_ed25519_sign( out_sig, d->preimage, d->preimage_sz, pub, priv, sha512 );
  } else {
    FD_TEST( d->sign_type == FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519 );
    FD_TEST( mask == FD_KEYGUARD_PAYLOAD_PONG );
    uchar hash[ 32 ];
    fd_sha256_hash( d->preimage, d->preimage_sz, hash );
    fd_ed25519_sign( out_sig, hash, 32UL, pub, priv, sha512 );
  }
}

static void
verify_tx_frame( uchar const *               pkt,
                 fd_repair_sign_tx_t const * tx,
                 ushort                      sport_host,
                 uint                        expect_saddr,
                 uint                        dst_ip4,
                 ushort                      dst_port_net,
                 uchar const **              out_payload,
                 ulong *                     out_payload_sz ) {
  FD_TEST( tx->pkt_sz == sizeof(fd_ip4_udp_hdrs_t) + tx->payload_sz );
  FD_TEST( tx->src_ip4 == expect_saddr );
  FD_TEST( tx->dst_ip4 == dst_ip4 );
  FD_TEST( tx->dst_port_net == dst_port_net );
  FD_TEST( tx->netmux_sig == fd_disco_netmux_sig( dst_ip4, dst_port_net, dst_ip4,
                                                  DST_PROTO_OUTGOING, sizeof(fd_ip4_udp_hdrs_t) ) );

  uchar *        payload    = NULL;
  ulong          payload_sz = 0UL;
  fd_eth_hdr_t * eth        = NULL;
  fd_ip4_hdr_t * ip4        = NULL;
  fd_udp_hdr_t * udp        = NULL;
  FD_TEST( fd_ip4_udp_hdr_strip( pkt, tx->pkt_sz, &payload, &payload_sz, &eth, &ip4, &udp ) == 1 );
  FD_TEST( payload_sz == tx->payload_sz );

  FD_TEST( eth->net_type == fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );
  FD_TEST( ip4->verihl == FD_IP4_VERIHL( 4U, 5U ) );
  FD_TEST( ip4->protocol == FD_IP4_HDR_PROTOCOL_UDP );
  FD_TEST( ip4->saddr == expect_saddr );
  FD_TEST( ip4->daddr == dst_ip4 );
  FD_TEST( ip4->net_tot_len == fd_ushort_bswap( (ushort)(payload_sz + 28UL) ) );

  fd_ip4_hdr_t ip4_copy;
  fd_memcpy( &ip4_copy, ip4, sizeof(fd_ip4_hdr_t) );
  ushort got_check = ip4_copy.check;
  ip4_copy.check   = 0U;
  FD_TEST( got_check == fd_ip4_hdr_check_fast( &ip4_copy ) );

  FD_TEST( udp->net_sport == fd_ushort_bswap( sport_host ) );
  FD_TEST( udp->net_dport == dst_port_net );
  FD_TEST( udp->net_len == fd_ushort_bswap( (ushort)(payload_sz + 8UL) ) );
  FD_TEST( udp->check == 0U );

  *out_payload    = payload;
  *out_payload_sz = payload_sz;
}

static ulong
build_rx_frame( uchar *       out,
                ulong         out_max,
                uint          sip,
                ushort        sport,
                uint          dip,
                ushort        dport,
                ulong         ip_opts,
                ulong         l2_pad,
                uchar const * payload,
                ulong         psz ) {
  ulong hdr_sz = sizeof(fd_eth_hdr_t) + sizeof(fd_ip4_hdr_t) + ip_opts + sizeof(fd_udp_hdr_t);
  ulong total  = hdr_sz + psz + l2_pad;
  FD_TEST( ip_opts % 4UL == 0UL );
  FD_TEST( ip_opts <= 40UL );
  FD_TEST( total <= out_max );

  uchar tmp[ FD_REPAIR_NET_FRAME_MAX + 128UL ] __attribute__((aligned(8)));
  FD_TEST( total <= sizeof(tmp) );
  fd_memset( tmp, 0, total );
  ((fd_eth_hdr_t *)tmp)->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );

  fd_ip4_hdr_t * ip4 = (fd_ip4_hdr_t *)(tmp + sizeof(fd_eth_hdr_t));
  ip4->verihl      = FD_IP4_VERIHL( 4U, (uint)(5UL + ip_opts / 4UL) );
  ip4->protocol    = FD_IP4_HDR_PROTOCOL_UDP;
  ip4->saddr       = sip;
  ip4->daddr       = dip;
  ip4->net_tot_len = fd_ushort_bswap( (ushort)(sizeof(fd_ip4_hdr_t) + ip_opts + sizeof(fd_udp_hdr_t) + psz) );

  fd_udp_hdr_t * udp = (fd_udp_hdr_t *)(tmp + sizeof(fd_eth_hdr_t) + sizeof(fd_ip4_hdr_t) + ip_opts);
  udp->net_sport = sport;
  udp->net_dport = dport;
  udp->net_len   = fd_ushort_bswap( (ushort)(sizeof(fd_udp_hdr_t) + psz) );

  if( psz ) {
    fd_memcpy( tmp + hdr_sz, payload, psz );
  }
  fd_memcpy( out, tmp, total );
  return total;
}

static void
build_dmr_block( uint              fec_set_cnt,
                 uchar             roots[][ FD_SHRED_MERKLE_NODE_SZ ],
                 ulong             parent_slot,
                 fd_hash_t const * parent_bid,
                 fd_hash_t *       out_bid,
                 uchar             out_pproof[ FD_REPAIR_PROOF_MAX ],
                 ulong *           out_pproof_sz,
                 uchar             out_fproofs[][ FD_REPAIR_PROOF_MAX ],
                 ulong *           out_fproof_sz ) {
  static uchar tree_mem[ FD_BMTREE_COMMIT_FOOTPRINT( 16UL ) ]
      __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));

  fd_bmtree_commit_t * tree = fd_bmtree_commit_init( tree_mem, FD_SHRED_MERKLE_NODE_SZ,
                                                     FD_BMTREE_LONG_PREFIX_SZ, 16UL );
  fd_bmtree_node_t leaf[ 1 ];
  for( uint k=0U; k<fec_set_cnt; k++ ) {
    fd_memset( leaf->hash, 0, 32UL );
    fd_memcpy( leaf->hash, roots[ k ], FD_SHRED_MERKLE_NODE_SZ );
    fd_bmtree_commit_append( tree, leaf, 1UL );
  }

  fd_sha256_t sha[ 1 ];
  fd_sha256_init  ( sha );
  fd_sha256_append( sha, &parent_slot,   sizeof(ulong)     );
  fd_sha256_append( sha, parent_bid->uc, sizeof(fd_hash_t) );
  fd_sha256_append( sha, &fec_set_cnt,   sizeof(uint)      );
  fd_sha256_fini  ( sha, leaf->hash );
  fd_bmtree_commit_append( tree, leaf, 1UL );
  fd_memcpy( out_bid->uc, fd_bmtree_commit_fini( tree ), sizeof(fd_hash_t) );

  int d = fd_bmtree_get_proof( tree, out_pproof, (ulong)fec_set_cnt );
  FD_TEST( d >= 0 );
  *out_pproof_sz = (ulong)d * FD_SHRED_MERKLE_NODE_SZ;

  if( out_fproofs ) {
    for( uint k=0U; k<fec_set_cnt; k++ ) {
      int fd = fd_bmtree_get_proof( tree, out_fproofs[ k ], (ulong)k );
      FD_TEST( fd >= 0 );
      if( out_fproof_sz ) *out_fproof_sz = (ulong)fd * FD_SHRED_MERKLE_NODE_SZ;
    }
  }
}

static void
env_init( test_env_t * e,
          ulong        slot_max,
          ulong        fec_max,
          ulong        fec_blk_max,
          ulong        peer_max,
          ulong        timer_per_role,
          ulong        pend_max,
          ulong        sign_tile_cnt,
          ulong        sign_tile_depth ) {
  fd_memset( e, 0, sizeof(*e) );
  FD_TEST( fd_sha512_join( fd_sha512_new( e->sha512 ) ) );
  fd_rng_join( fd_rng_new( e->rng, 0x12345678UL, 0UL ) );
  for( ulong i=0UL; i<sizeof(e->rnonce_ss.bytes); i++ ) {
    e->rnonce_ss.bytes[ i ] = fd_rng_uchar( e->rng );
  }
  make_keypair( 0xE0U, e->self_priv, &e->self_pub, &e->auth, e->sha512 );

  ulong rfp = fd_repair_footprint      ( slot_max, fec_max, fec_blk_max );
  ulong pfp = fd_repair_strat_footprint( peer_max );
  ulong sfp = fd_repair_sched_footprint( timer_per_role, pend_max, sign_tile_cnt, sign_tile_depth );
  FD_TEST( rfp > 0UL );
  FD_TEST( pfp > 0UL );
  FD_TEST( sfp > 0UL );

  e->repair_mem = aligned_alloc( fd_repair_align(),       fd_ulong_align_up( rfp, fd_repair_align()       ) );
  e->strat_mem  = aligned_alloc( fd_repair_strat_align(), fd_ulong_align_up( pfp, fd_repair_strat_align() ) );
  e->sched_mem  = aligned_alloc( fd_repair_sched_align(), fd_ulong_align_up( sfp, fd_repair_sched_align() ) );
  FD_TEST( e->repair_mem != NULL );
  FD_TEST( e->strat_mem  != NULL );
  FD_TEST( e->sched_mem  != NULL );

  e->repair = fd_repair_join      ( fd_repair_new      ( e->repair_mem, slot_max, fec_max, fec_blk_max, 0x1111UL ) );
  e->strat  = fd_repair_strat_join( fd_repair_strat_new( e->strat_mem,  peer_max, 0x2222UL, &e->self_pub, 1 ) );
  e->sched  = fd_repair_sched_join( fd_repair_sched_new( e->sched_mem,  timer_per_role, pend_max,
                                                         sign_tile_cnt, sign_tile_depth,
                                                         &e->self_pub, TEST_SPORT_HOST, 0x3333UL ) );
  FD_TEST( e->repair != NULL );
  FD_TEST( e->strat  != NULL );
  FD_TEST( e->sched  != NULL );

  fd_repair_sched_set_report_events( e->sched, 1 );
  fd_repair_strat_set_shred_version( e->strat, 42U );

  fd_mr32_t root_mr = hash_to_mr32( &(fd_hash_t){{ 0x01 }} );
  fd_repair_init( e->repair, 100UL, &root_mr, 1 );
}

static void
env_fini( test_env_t * e ) {
  FD_TEST( fd_repair_sched_delete( fd_repair_sched_leave( e->sched  ) ) == e->sched_mem  );
  FD_TEST( fd_repair_strat_delete( fd_repair_strat_leave( e->strat  ) ) == e->strat_mem  );
  fd_repair_fini( e->repair );
  FD_TEST( fd_repair_delete      ( fd_repair_leave      ( e->repair ) ) == e->repair_mem );
  free( e->sched_mem  );
  free( e->strat_mem  );
  free( e->repair_mem );
}

static fd_repair_strat_peer_t *
add_staked_peers( test_env_t * e,
                  uchar        first_tag,
                  uchar        cnt,
                  ushort       port_base ) {
  fd_stake_weight_t sw[ 16 ] = {0};
  FD_TEST( cnt >= 1U && cnt <= 16U );
  for( uchar i=0U; i<cnt; i++ ) {
    uchar tag = (uchar)(first_tag + i);
    sw[ i ].key   = make_pubkey( tag );
    sw[ i ].stake = (ulong)(cnt - i) * 1000000UL;
  }
  fd_repair_strat_epoch_advanced( e->strat, sw, (ulong)cnt );

  fd_repair_strat_peer_t * first = NULL;
  for( uchar i=0U; i<cnt; i++ ) {
    uchar                    tag = (uchar)(first_tag + i);
    fd_pubkey_t              pk  = make_pubkey( tag );
    fd_repair_strat_peer_t * p   = fd_repair_strat_contact_info_set( e->strat, &pk, make_ip4( tag ),
                                                                     fd_ushort_bswap( (ushort)(port_base + i) ), 42U );
    FD_TEST( p != NULL );
    if( i == 0U ) first = p;
  }
  return first;
}

static void
decode_req_wire( uchar const *   wire,
                 ulong           wire_sz,
                 captured_tx_t * out ) {
  out->tag       = FD_LOAD( uint, wire );
  out->slot      = 0UL;
  out->shred_idx = 0U;
  out->nonce     = FD_LOAD( uint, wire + wire_sz - sizeof(uint) );

  fd_ed25519_sig_t sig;
  fd_pubkey_t      s;
  fd_pubkey_t      r;
  ulong            ts = 0UL;
  uint             n  = 0U;

  switch( out->tag ) {
  case FD_REPAIR_SERDE_TAG_WINDOW_INDEX: {
    fd_repair_shred_t q;
    FD_TEST( fd_repair_req_window_index_de( wire, wire_sz, &q, sig, &s, &r, &ts, &n ) == wire_sz );
    out->slot      = q.slot;
    out->shred_idx = (uint)q.shred_idx;
    out->nonce     = n;
    break;
  }
  case FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX: {
    fd_repair_highest_shred_t q;
    FD_TEST( fd_repair_req_highest_window_index_de( wire, wire_sz, &q, sig, &s, &r, &ts, &n ) == wire_sz );
    out->slot      = q.slot;
    out->shred_idx = (uint)q.shred_idx;
    out->nonce     = n;
    break;
  }
  case FD_REPAIR_SERDE_TAG_ORPHAN: {
    fd_repair_orphan_t q;
    FD_TEST( fd_repair_req_orphan_de( wire, wire_sz, &q, sig, &s, &r, &ts, &n ) == wire_sz );
    out->slot  = q.slot;
    out->nonce = n;
    break;
  }
  case FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT: {
    fd_repair_parent_fec_set_count_t q;
    FD_TEST( fd_repair_req_parent_and_fec_set_count_de( wire, wire_sz, &q, sig, &s, &r, &ts, &n ) == wire_sz );
    out->slot  = q.slot;
    out->nonce = n;
    break;
  }
  case FD_REPAIR_SERDE_TAG_FEC_SET_ROOT: {
    fd_repair_fec_set_root_t q;
    FD_TEST( fd_repair_req_fec_set_root_de( wire, wire_sz, &q, sig, &s, &r, &ts, &n ) == wire_sz );
    out->slot      = q.slot;
    out->shred_idx = q.fec_set_idx;
    out->nonce     = n;
    break;
  }
  case FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID: {
    fd_repair_shred_for_block_id_t q;
    FD_TEST( fd_repair_req_window_index_for_block_id_de( wire, wire_sz, &q, sig, &s, &r, &ts, &n ) == wire_sz );
    out->slot      = q.slot;
    out->shred_idx = q.shred_idx;
    out->nonce     = n;
    break;
  }
  default:
    break;
  }
}

static ulong
drain_signs_and_events( test_env_t * e ) {
  ulong                     n = 0UL;
  fd_repair_sign_dispatch_t d;
  while( fd_repair_sched_pop_sign( e->sched, &d ) ) {
    fd_ed25519_sig_t sig;
    mock_sign_tile( &e->auth, e->self_priv, e->self_pub.uc, &d, e->sha512, sig );

    uchar               pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
    fd_repair_sign_tx_t tx;
    FD_TEST( fd_repair_sched_complete_sign( e->sched, d.sign_tile_idx, d.frag_sig,
                                            sig, FD_ED25519_SIG_SZ, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );

    uchar const * payload    = NULL;
    ulong         payload_sz = 0UL;
    verify_tx_frame( pkt, &tx, TEST_SPORT_HOST, tx.src_ip4, tx.dst_ip4, tx.dst_port_net, &payload, &payload_sz );

    if( e->tx_cnt < MAX_CAPTURED_REQS ) {
      captured_tx_t * c = &e->txs[ e->tx_cnt ];
      fd_memset( c, 0, sizeof(*c) );
      c->sign_tile_idx   = d.sign_tile_idx;
      c->sign_type       = d.sign_type;
      c->dst_ip4         = tx.dst_ip4;
      c->dst_port_net    = tx.dst_port_net;
      c->req_type_metric = tx.req_type_metric;
      c->wire_sz         = payload_sz;
      fd_memcpy( c->wire, payload, payload_sz );
      if( !tx.is_pong ) decode_req_wire( payload, payload_sz, c );
      else              c->tag = FD_REPAIR_SERDE_TAG_PONG;
    }
    e->tx_cnt++;
    n++;
  }

  fd_event_repair_request_t ev;
  while( fd_repair_sched_pop_event( e->sched, &ev ) ) {
    if( e->event_cnt < MAX_CAPTURED_EVENTS ) {
      e->events[ e->event_cnt ] = ev;
    }
    e->event_cnt++;
  }
  return n;
}

static void
clear_captures( test_env_t * e ) {
  e->tx_cnt    = 0UL;
  e->event_cnt = 0UL;
}

static ulong
histf_sample_cnt( fd_histf_t const * hist ) {
  ulong tot = 0UL;
  for( ulong b=0UL; b<FD_HISTF_BUCKET_CNT; b++ ) {
    tot += fd_histf_cnt( hist, b );
  }
  return tot;
}

static void
make_data_shred( uchar               buf[ 1200 ],
                 ulong               slot,
                 uint                idx,
                 uint                fec_set_idx,
                 ushort              parent_off,
                 uchar               flags,
                 fd_hash_t const *   opt_hdr_parent_bid,
                 ulong               opt_hdr_parent_slot,
                 fd_hash_t const *   opt_upd_parent_bid,
                 ulong               opt_upd_parent_slot ) {
  fd_memset( buf, 0, 1200UL );
  fd_shred_t * s     = (fd_shred_t *)buf;
  s->variant         = fd_shred_variant( FD_SHRED_TYPE_MERKLE_DATA_CHAINED, 2 );
  s->slot            = slot;
  s->idx             = idx;
  s->version         = 42U;
  s->fec_set_idx     = fec_set_idx;
  s->data.parent_off = parent_off;
  s->data.flags      = flags;

  uchar * payload = buf + FD_SHRED_DATA_HEADER_SZ;
  uchar   ser_tmp[ FD_BLOCK_MARKER_SER_MAX ];
  if( opt_hdr_parent_bid ) {
    fd_block_marker_t m = {0};
    m.kind                   = FD_BLOCK_MARKER_KIND_HEADER;
    m.header.parent_slot     = opt_hdr_parent_slot;
    m.header.parent_block_id = *opt_hdr_parent_bid;
    ulong msz = fd_block_marker_ser( &m, ser_tmp );
    FD_TEST( msz > 0UL && msz <= 512UL );
    fd_memcpy( payload, ser_tmp, msz );
    s->data.size = (ushort)(FD_SHRED_DATA_HEADER_SZ + msz);
  } else if( opt_upd_parent_bid ) {
    fd_block_marker_t m = {0};
    m.kind                              = FD_BLOCK_MARKER_KIND_UPDATE_PARENT;
    m.update_parent.new_parent_slot     = opt_upd_parent_slot;
    m.update_parent.new_parent_block_id = *opt_upd_parent_bid;
    ulong msz = fd_block_marker_ser( &m, ser_tmp );
    FD_TEST( msz > 0UL && msz <= 512UL );
    fd_memcpy( payload, ser_tmp, msz );
    s->data.size = (ushort)(FD_SHRED_DATA_HEADER_SZ + msz);
  } else {
    s->data.size = (ushort)(FD_SHRED_DATA_HEADER_SZ + 16UL);
  }
}

static fd_repair_rx_msg_t
make_parent_fec_rx( uint              src_ip4,
                    ushort            src_port_net,
                    uint              fec_set_cnt,
                    ulong             parent_slot,
                    fd_hash_t const * parent_block_id,
                    uchar const *     proof,
                    ulong             proof_sz,
                    uint              nonce ) {
  fd_repair_rx_msg_t rx = {0};
  rx.kind                       = FD_REPAIR_RX_KIND_PARENT_FEC_SET_COUNT;
  rx.src_ip4                    = src_ip4;
  rx.src_port_net               = src_port_net;
  rx.parent_fec.fec_set_cnt     = fec_set_cnt;
  rx.parent_fec.parent_slot     = parent_slot;
  rx.parent_fec.parent_block_id = *parent_block_id;
  rx.parent_fec.proof_sz        = proof_sz;
  rx.parent_fec.nonce           = nonce;
  if( proof && proof_sz ) {
    FD_TEST( proof_sz <= FD_REPAIR_PROOF_MAX );
    fd_memcpy( rx.parent_fec.proof, proof, proof_sz );
  }
  return rx;
}

static fd_repair_rx_msg_t
make_fec_root_rx( uint          src_ip4,
                  ushort        src_port_net,
                  uchar const * fec_set_root,
                  uchar const * proof,
                  ulong         proof_sz,
                  uint          nonce ) {
  fd_repair_rx_msg_t rx = {0};
  rx.kind              = FD_REPAIR_RX_KIND_FEC_SET_ROOT;
  rx.src_ip4           = src_ip4;
  rx.src_port_net      = src_port_net;
  rx.fec_root.proof_sz = proof_sz;
  rx.fec_root.nonce    = nonce;
  fd_memcpy( rx.fec_root.fec_set_root, fec_set_root, FD_SHRED_MERKLE_NODE_SZ );
  if( proof && proof_sz ) {
    FD_TEST( proof_sz <= FD_REPAIR_PROOF_MAX );
    fd_memcpy( rx.fec_root.proof, proof, proof_sz );
  }
  return rx;
}

static void
test_lifecycle_and_next_deadline( void ) {
  FD_LOG_NOTICE(( "test_lifecycle_and_next_deadline" ));

  FD_TEST( fd_repair_sched_align() == 128UL );
  FD_TEST( fd_repair_sched_footprint( 0UL, 64UL, 1UL, 64UL ) == 0UL );
  FD_TEST( fd_repair_sched_footprint( 64UL, 0UL, 1UL, 64UL ) == 0UL );
  FD_TEST( fd_repair_sched_footprint( 64UL, 64UL, 0UL, 64UL ) == 0UL );
  FD_TEST( fd_repair_sched_footprint( 64UL, 64UL, 1UL, 0UL ) == 0UL );
  FD_TEST( fd_repair_sched_footprint( 64UL, 64UL, FD_REPAIR_SIGN_TILE_MAX + 1UL, 16UL ) == 0UL );
  FD_TEST( fd_repair_sched_footprint( 64UL, 64UL, 4UL, 20000UL ) == 0UL ); /* > 65536 total slots */

  ulong fp = fd_repair_sched_footprint( 64UL, 64UL, 2UL, 32UL );
  FD_TEST( fp > 0UL && fd_ulong_is_aligned( fp, 128UL ) );

  uchar * mem = aligned_alloc( 128UL, fp + 128UL );
  FD_TEST( mem != NULL );

  fd_pubkey_t pk = make_pubkey( 0x11U );
  FD_TEST( fd_repair_sched_new( NULL,    64UL, 64UL, 2UL, 32UL, &pk,  8701U, 1UL ) == NULL );
  FD_TEST( fd_repair_sched_new( mem + 1, 64UL, 64UL, 2UL, 32UL, &pk,  8701U, 1UL ) == NULL );
  FD_TEST( fd_repair_sched_new( mem,     64UL, 64UL, 2UL, 32UL, NULL, 8701U, 1UL ) == NULL );
  FD_TEST( fd_repair_sched_new( mem,     0UL,  64UL, 2UL, 32UL, &pk,  8701U, 1UL ) == NULL );

  void * sh = fd_repair_sched_new( mem, 64UL, 64UL, 2UL, 32UL, &pk, 8701U, 1UL );
  FD_TEST( sh == mem );
  FD_TEST( fd_repair_sched_join( NULL    ) == NULL );
  FD_TEST( fd_repair_sched_join( mem + 1 ) == NULL );

  fd_repair_sched_t * sched = fd_repair_sched_join( sh );
  FD_TEST( sched != NULL );
  FD_TEST( fd_repair_sched_sign_max( sched ) == 64UL );
  FD_TEST( fd_repair_sched_sign_used( sched ) == 0UL );
  FD_TEST( fd_repair_sched_sign_free( sched ) == 64UL );
  FD_TEST( fd_repair_sched_sign_free_tile( sched, 0UL ) == 32UL );
  FD_TEST( fd_repair_sched_sign_free_tile( sched, 1UL ) == 32UL );
  FD_TEST( fd_repair_sched_sign_free_tile( sched, 2UL ) == 0UL );
  FD_TEST( fd_repair_sched_has_sign_reserve( sched ) == 1 );
  FD_TEST( fd_repair_sched_next_deadline( sched ) == LONG_MAX );
  FD_TEST( fd_repair_sched_timeout_overdue_nanos( sched, 1000L ) == 0UL );
  FD_TEST( fd_pubkey_eq( fd_repair_sched_identity_pubkey( sched ), &pk ) );

  FD_TEST( fd_repair_sched_leave( NULL ) == NULL );
  FD_TEST( fd_repair_sched_leave( sched ) == sh );
  FD_TEST( fd_repair_sched_delete( sh ) == sh );
  FD_TEST( fd_repair_sched_join( sh ) == NULL );
  FD_TEST( fd_repair_sched_delete( sh ) == NULL );
  free( mem );

  /* Check timer and pending deadlines near LONG_MAX. */
  test_env_t e;
  env_init( &e, 32UL, 64UL, 8UL, 16UL, 16UL, 32UL, 2UL, 32UL );
  add_staked_peers( &e, 1U, 1U, 9000U );

  long const near_max = LONG_MAX - 5000000L;
  fd_mr32_t  bid_mr   = hash_to_mr32( &(fd_hash_t){{ 0xAA }} );
  FD_TEST( fd_repair_blk_notarized( e.repair, 101UL, &bid_mr ) != NULL );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, near_max, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) == near_max );

  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, near_max, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) == LONG_MAX );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  env_fini( &e );
}

static void
test_all_seven_wire_types_keyguard_and_ed25519( void ) {
  FD_LOG_NOTICE(( "test_all_seven_wire_types_keyguard_and_ed25519" ));

  test_env_t e;
  env_init( &e, 32UL, 64UL, 8UL, 16UL, 16UL, 32UL, 3UL, 32UL );

  fd_pubkey_t      recip = make_pubkey( 0x33U );
  fd_hash_t        bid   = make_hash( 0x77U );
  fd_ed25519_sig_t z     = {0};
  ulong const      ts    = 1700000000123UL;
  uint  const      n     = 0xDEADBEEFU;
  ushort const     dport = fd_ushort_bswap( 8900U );
  uchar            wire[ FD_REPAIR_SER_MAX ];
  uchar            pkt [ FD_REPAIR_SIGN_TX_PKT_MAX ];

  struct {
    uint  tag;
    uchar expect_metric;
    ulong wire_sz;
  } cases[ 6 ];

  fd_repair_shred_t                r8  = { 123456UL, 17UL };
  fd_repair_highest_shred_t        r9  = { 222222UL, 64UL };
  fd_repair_orphan_t               r10 = { 333333UL };
  fd_repair_parent_fec_set_count_t r12 = { 444444UL, bid };
  fd_repair_fec_set_root_t         r13 = { 555555UL, bid, 96U };
  fd_repair_shred_for_block_id_t   r14 = { 666666UL, 31U, bid };

  uchar wires[ 6 ][ FD_REPAIR_SER_MAX ];
  cases[ 0 ].tag           = FD_REPAIR_SERDE_TAG_WINDOW_INDEX;
  cases[ 0 ].expect_metric = FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_IDX;
  cases[ 0 ].wire_sz       = fd_repair_req_window_index_ser( &r8, z, &e.self_pub, &recip, ts, n, wires[ 0 ] );

  cases[ 1 ].tag           = FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX;
  cases[ 1 ].expect_metric = FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_HIGHEST_WINDOW_INDEX_IDX;
  cases[ 1 ].wire_sz       = fd_repair_req_highest_window_index_ser( &r9, z, &e.self_pub, &recip, ts + 1UL, n + 1U, wires[ 1 ] );

  cases[ 2 ].tag           = FD_REPAIR_SERDE_TAG_ORPHAN;
  cases[ 2 ].expect_metric = FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_ORPHAN_IDX;
  cases[ 2 ].wire_sz       = fd_repair_req_orphan_ser( &r10, z, &e.self_pub, &recip, ts + 2UL, n + 2U, wires[ 2 ] );

  cases[ 3 ].tag           = FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT;
  cases[ 3 ].expect_metric = FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PARENT_FEC_SET_COUNT_IDX;
  cases[ 3 ].wire_sz       = fd_repair_req_parent_and_fec_set_count_ser( &r12, z, &e.self_pub, &recip, ts + 3UL, n + 3U, wires[ 3 ] );

  cases[ 4 ].tag           = FD_REPAIR_SERDE_TAG_FEC_SET_ROOT;
  cases[ 4 ].expect_metric = FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_FEC_SET_ROOT_IDX;
  cases[ 4 ].wire_sz       = fd_repair_req_fec_set_root_ser( &r13, z, &e.self_pub, &recip, ts + 4UL, n + 4U, wires[ 4 ] );

  cases[ 5 ].tag           = FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID;
  cases[ 5 ].expect_metric = FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_FOR_BLOCK_ID_IDX;
  cases[ 5 ].wire_sz       = fd_repair_req_window_index_for_block_id_ser( &r14, z, &e.self_pub, &recip, ts + 5UL, n + 5U, wires[ 5 ] );

  for( ulong i=0UL; i<6UL; i++ ) {
    fd_repair_sign_dispatch_t d;
    FD_TEST( fd_repair_sched_submit_req( e.sched, wires[ i ], cases[ i ].wire_sz,
                                         TEST_DST_IP4, dport, 1000L, &d ) == FD_REPAIR_SIGN_OK );
    FD_TEST( d.sign_type == FD_KEYGUARD_SIGN_TYPE_ED25519 );
    FD_TEST( d.preimage_sz == cases[ i ].wire_sz - FD_ED25519_SIG_SZ );
    FD_TEST( d.preimage_sz >= FD_REPAIR_SIGN_PREIMAGE_MIN_SZ && d.preimage_sz <= FD_REPAIR_SIGN_PREIMAGE_MAX_SZ );

    fd_ed25519_sig_t sig;
    mock_sign_tile( &e.auth, e.self_priv, e.self_pub.uc, &d, e.sha512, sig );

    /* A reply from the wrong tile leaves the slot occupied. */
    fd_repair_sign_tx_t tx;
    ulong wrong_tile = (d.sign_tile_idx + 1UL) % 3UL;
    FD_TEST( fd_repair_sched_complete_sign( e.sched, wrong_tile, d.frag_sig,
                                            sig, FD_ED25519_SIG_SZ, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_ERR_STALE );

    FD_TEST( fd_repair_sched_complete_sign( e.sched, d.sign_tile_idx, d.frag_sig,
                                            sig, FD_ED25519_SIG_SZ, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );
    FD_TEST( tx.is_pong == 0U );
    FD_TEST( tx.req_type_metric == cases[ i ].expect_metric );

    uchar const * p   = NULL;
    ulong         psz = 0UL;
    verify_tx_frame( pkt, &tx, TEST_SPORT_HOST, 0U, TEST_DST_IP4, dport, &p, &psz );

    uchar signable[ FD_REPAIR_SIG_SER_MAX ];
    ulong signable_sz = fd_repair_req_sig_ser( p, psz, signable );
    FD_TEST( fd_ed25519_verify( signable, signable_sz, p + FD_REPAIR_SIGN_REQ_SIG_OFF,
                                e.self_pub.uc, e.sha512 ) == FD_ED25519_SUCCESS );
  }

  /* Pongs sign the 48-byte prefix and token and retain the source
     address. */
  fd_hash_t const           tok   = make_hash( 0x99U );
  uint const                saddr = FD_IP4_ADDR( 192, 0, 2, 77 );
  fd_repair_sign_dispatch_t pd;
  FD_TEST( fd_repair_sched_submit_pong( e.sched, &tok, saddr, TEST_DST_IP4, dport, 2000L, &pd ) == FD_REPAIR_SIGN_OK );
  FD_TEST( pd.sign_type == FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519 );
  FD_TEST( pd.preimage_sz == 48UL );
  FD_TEST( fd_memeq( pd.preimage, "SOLANA_PING_PONG", 16UL ) );
  FD_TEST( fd_memeq( pd.preimage + 16UL, tok.uc, 32UL ) );

  fd_ed25519_sig_t psig;
  mock_sign_tile( &e.auth, e.self_priv, e.self_pub.uc, &pd, e.sha512, psig );

  fd_repair_sign_tx_t ptx;
  FD_TEST( fd_repair_sched_complete_sign( e.sched, pd.sign_tile_idx, pd.frag_sig,
                                          psig, FD_ED25519_SIG_SZ, pkt, sizeof(pkt), &ptx ) == FD_REPAIR_SIGN_OK );
  FD_TEST( ptx.is_pong == 1U );
  FD_TEST( ptx.req_type_metric == FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PONG_IDX );

  uchar const * pp   = NULL;
  ulong         ppsz = 0UL;
  verify_tx_frame( pkt, &ptx, TEST_SPORT_HOST, saddr, TEST_DST_IP4, dport, &pp, &ppsz );
  FD_TEST( ppsz == FD_REPAIR_PONG_SER_SZ );

  fd_repair_pong_t pong_dec;
  fd_pubkey_t      pong_from;
  fd_ed25519_sig_t pong_sig;
  FD_TEST( fd_repair_pong_de( pp, ppsz, &pong_dec, pong_sig, &pong_from ) == ppsz );
  FD_TEST( fd_pubkey_eq( &pong_from, &e.self_pub ) );

  uchar expect_hash[ 32 ];
  fd_sha256_hash( pd.preimage, pd.preimage_sz, expect_hash );
  FD_TEST( fd_memeq( pong_dec.hash.uc, expect_hash, 32UL ) );
  FD_TEST( fd_ed25519_verify( pong_dec.hash.uc, 32UL, pong_sig, e.self_pub.uc, e.sha512 ) == FD_ED25519_SUCCESS );

  /* Duplicate / ABA complete_sign rejection. */
  FD_TEST( fd_repair_sched_complete_sign( e.sched, pd.sign_tile_idx, pd.frag_sig,
                                          psig, FD_ED25519_SIG_SZ, pkt, sizeof(pkt), &ptx ) == FD_REPAIR_SIGN_ERR_STALE );

  /* Reject unsupported tags, wrong sizes and a mismatched sender. */
  uint bad_tags[] = { 0U, 1U, 7U, 11U, 15U, 999U };
  for( ulong i=0UL; i<sizeof(bad_tags)/sizeof(bad_tags[ 0 ]); i++ ) {
    fd_memcpy( wire, wires[ 2 ], cases[ 2 ].wire_sz );
    FD_STORE( uint, wire, bad_tags[ i ] );
    FD_TEST( fd_repair_sched_submit_req( e.sched, wire, cases[ 2 ].wire_sz, TEST_DST_IP4, dport, 3000L, NULL ) == FD_REPAIR_SIGN_ERR_INVALID );
  }
  FD_TEST( fd_repair_sched_submit_req( e.sched, wires[ 2 ], cases[ 2 ].wire_sz - 1UL, TEST_DST_IP4, dport, 3000L, NULL ) == FD_REPAIR_SIGN_ERR_INVALID );
  FD_TEST( fd_repair_sched_submit_req( e.sched, wires[ 2 ], cases[ 2 ].wire_sz + 1UL, TEST_DST_IP4, dport, 3000L, NULL ) == FD_REPAIR_SIGN_ERR_INVALID );

  fd_pubkey_t wrong_sender = make_pubkey( 0x9FU );
  ulong bad_sz = fd_repair_req_orphan_ser( &r10, z, &wrong_sender, &recip, ts, n, wire );
  FD_TEST( fd_repair_sched_submit_req( e.sched, wire, bad_sz, TEST_DST_IP4, dport, 3000L, NULL ) == FD_REPAIR_SIGN_ERR_INVALID );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_per_sign_tile_credit_routing_and_pong_reserve( void ) {
  FD_LOG_NOTICE(( "test_per_sign_tile_credit_routing_and_pong_reserve" ));

  /* Three tiles provide 40 request slots and eight reserved pongs. */
  test_env_t e;
  env_init( &e, 32UL, 64UL, 8UL, 16UL, 16UL, 32UL, 3UL, 16UL );

  fd_pubkey_t        recip = make_pubkey( 0x44U );
  fd_ed25519_sig_t   z     = {0};
  fd_repair_orphan_t r10   = { 500UL };
  uchar              wire[ FD_REPAIR_SER_MAX ];
  ulong              wsz   = fd_repair_req_orphan_ser( &r10, z, &e.self_pub, &recip, 100UL, 1U, wire );
  ushort const       dport = fd_ushort_bswap( 8900U );

  fd_repair_sign_dispatch_t disps[ 48 ];
  for( ulong i=0UL; i<40UL; i++ ) {
    int expect_res = (fd_repair_sched_sign_free( e.sched ) >= FD_REPAIR_SIGN_RESERVE);
    FD_TEST( fd_repair_sched_has_sign_reserve( e.sched ) == expect_res );
    FD_TEST( fd_repair_sched_submit_req( e.sched, wire, wsz, TEST_DST_IP4, dport, 1000L, &disps[ i ] ) == FD_REPAIR_SIGN_OK );

    for( ulong s=0UL; s<3UL; s++ ) {
      FD_TEST( fd_repair_sched_sign_free_tile( e.sched, s ) <= 16UL );
    }
    FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  }

  /* The remaining credits are split 2, 3, 3 across tiles. */
  FD_TEST( fd_repair_sched_sign_free( e.sched ) == FD_REPAIR_SIGN_PONG_RESERVE );
  FD_TEST( fd_repair_sched_has_sign_reserve( e.sched ) == 0 );
  for( ulong s=0UL; s<3UL; s++ ) {
    ulong f = fd_repair_sched_sign_free_tile( e.sched, s );
    FD_TEST( f == 2UL || f == 3UL );
  }

  /* Only pongs can use the remaining credits. */
  FD_TEST( fd_repair_sched_submit_req( e.sched, wire, wsz, TEST_DST_IP4, dport, 1000L, NULL ) == FD_REPAIR_SIGN_ERR_FULL );

  fd_hash_t tok = make_hash( 0x55U );
  for( ulong i=40UL; i<48UL; i++ ) {
    FD_TEST( fd_repair_sched_submit_pong( e.sched, &tok, 0U, TEST_DST_IP4, dport, 1000L, &disps[ i ] ) == FD_REPAIR_SIGN_OK );
    FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  }
  FD_TEST( fd_repair_sched_sign_free( e.sched ) == 0UL );
  for( ulong s=0UL; s<3UL; s++ ) {
    FD_TEST( fd_repair_sched_sign_free_tile( e.sched, s ) == 0UL );
  }
  FD_TEST( fd_repair_sched_submit_pong( e.sched, &tok, 0U, TEST_DST_IP4, dport, 1000L, NULL ) == FD_REPAIR_SIGN_ERR_FULL );

  /* Free ten slots on tile 2 so the next request goes there. */
  ulong freed_t2 = 0UL;
  uchar pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
  for( ulong i=0UL; i<48UL && freed_t2 < 10UL; i++ ) {
    if( disps[ i ].sign_tile_idx != 2UL ) continue;
    fd_ed25519_sig_t    sig = {0};
    fd_repair_sign_tx_t tx;
    FD_TEST( fd_repair_sched_complete_sign( e.sched, 2UL, disps[ i ].frag_sig,
                                            sig, FD_ED25519_SIG_SZ, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );
    disps[ i ].frag_sig = 0UL;
    freed_t2++;
  }
  FD_TEST( freed_t2 == 10UL );
  FD_TEST( fd_repair_sched_sign_free_tile( e.sched, 0UL ) == 0UL );
  FD_TEST( fd_repair_sched_sign_free_tile( e.sched, 1UL ) == 0UL );
  FD_TEST( fd_repair_sched_sign_free_tile( e.sched, 2UL ) == 10UL );

  fd_repair_sign_dispatch_t d2;
  FD_TEST( fd_repair_sched_submit_req( e.sched, wire, wsz, TEST_DST_IP4, dport, 1000L, &d2 ) == FD_REPAIR_SIGN_OK );
  FD_TEST( d2.sign_tile_idx == 2UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_two_phase_keyswitch_drain_and_strat_rewarm( void ) {
  FD_LOG_NOTICE(( "test_two_phase_keyswitch_drain_and_strat_rewarm" ));

  test_env_t e;
  env_init( &e, 32UL, 64UL, 8UL, 16UL, 16UL, 32UL, 3UL, 16UL );
  fd_repair_strat_peer_t * p0 = add_staked_peers( &e, 1U, 2U, 9100U );
  FD_TEST( p0 != NULL );

  /* Drain initial pings before keyswitch. */
  FD_TEST( fd_repair_sched_drain_pings( e.sched, e.strat, e.rng, 1000000L, 8UL ) == 2UL );
  FD_TEST( drain_signs_and_events( &e ) == 2UL );
  FD_TEST( e.txs[ 0 ].tag == FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT );
  FD_TEST( e.txs[ 0 ].slot == 0UL );
  clear_captures( &e );

  fd_keyswitch_t * ks = fd_keyswitch_join( fd_keyswitch_new( g_ks_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ks != NULL );
  FD_TEST( fd_repair_sched_poll_keyswitch( e.sched, ks, e.strat ) == FD_REPAIR_KEYSWITCH_NONE );

  /* Put 2 requests in flight across sign tiles 0 and 1. */
  fd_ed25519_sig_t   z   = {0};
  fd_repair_orphan_t r10 = { 777UL };
  uchar              wire[ FD_REPAIR_SER_MAX ];
  ulong              wsz = fd_repair_req_orphan_ser( &r10, z, &e.self_pub, &p0->id_key, 100UL, 1U, wire );
  fd_repair_sign_dispatch_t d0;
  fd_repair_sign_dispatch_t d1;
  FD_TEST( fd_repair_sched_submit_req( e.sched, wire, wsz, TEST_DST_IP4, p0->port_net, 2000L, &d0 ) == FD_REPAIR_SIGN_OK );
  FD_TEST( fd_repair_sched_submit_req( e.sched, wire, wsz, TEST_DST_IP4, p0->port_net, 2000L, &d1 ) == FD_REPAIR_SIGN_OK );
  FD_TEST( fd_repair_sched_sign_used( e.sched ) == 2UL );

  /* Drain outstanding signatures before completing the halt. */
  fd_keyswitch_state( ks, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  FD_TEST( fd_repair_sched_poll_keyswitch( e.sched, ks, e.strat ) == FD_REPAIR_KEYSWITCH_HALTED );
  FD_TEST( fd_repair_sched_is_halted( e.sched ) == 1 );
  FD_TEST( fd_repair_sched_has_sign_reserve( e.sched ) == 0 );
  FD_TEST( fd_keyswitch_state_query( ks ) == FD_KEYSWITCH_STATE_SWITCH_PENDING );

  fd_hash_t tok = make_hash( 0x22U );
  FD_TEST( fd_repair_sched_submit_req ( e.sched, wire, wsz, TEST_DST_IP4, p0->port_net, 2000L, NULL ) == FD_REPAIR_SIGN_ERR_HALTED );
  FD_TEST( fd_repair_sched_submit_pong( e.sched, &tok, 0U,  TEST_DST_IP4, p0->port_net, 2000L, NULL ) == FD_REPAIR_SIGN_ERR_HALTED );

  uchar               pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
  fd_ed25519_sig_t    sig = {0};
  fd_repair_sign_tx_t tx;
  FD_TEST( fd_repair_sched_complete_sign( e.sched, d0.sign_tile_idx, d0.frag_sig, sig, 64UL, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );
  FD_TEST( fd_repair_sched_poll_keyswitch( e.sched, ks, e.strat ) == FD_REPAIR_KEYSWITCH_HALTED );
  FD_TEST( fd_keyswitch_state_query( ks ) == FD_KEYSWITCH_STATE_SWITCH_PENDING );

  FD_TEST( fd_repair_sched_complete_sign( e.sched, d1.sign_tile_idx, d1.frag_sig, sig, 64UL, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );
  FD_TEST( fd_repair_sched_poll_keyswitch( e.sched, ks, e.strat ) == FD_REPAIR_KEYSWITCH_HALT_COMPLETED );
  FD_TEST( fd_keyswitch_state_query( ks ) == FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( fd_repair_sched_is_halted( e.sched ) == 1 );

  /* Install the new identity before resuming signing. */
  make_keypair( 0xB7U, e.self_priv, &e.self_pub, &e.auth, e.sha512 );
  fd_memcpy( ks->bytes, e.self_pub.uc, 32UL );
  fd_keyswitch_state( ks, FD_KEYSWITCH_STATE_UNHALT_PENDING );

  FD_TEST( fd_repair_sched_poll_keyswitch( e.sched, ks, e.strat ) == FD_REPAIR_KEYSWITCH_UNHALTED );
  FD_TEST( fd_keyswitch_state_query( ks ) == FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( fd_repair_sched_is_halted( e.sched ) == 0 );
  FD_TEST( fd_pubkey_eq( fd_repair_sched_identity_pubkey( e.sched ), &e.self_pub ) );
  FD_TEST( fd_pubkey_eq( &e.strat->identity_key, &e.self_pub ) );

  /* Check that probes use the new identity. */
  FD_TEST( fd_repair_sched_drain_pings( e.sched, e.strat, e.rng, 5000000L, 8UL ) == 2UL );
  FD_TEST( drain_signs_and_events( &e ) == 2UL );
  FD_TEST( fd_repair_sched_metrics( e.sched )->signing_halted == 1UL );

  fd_keyswitch_delete( fd_keyswitch_leave( ks ) );
  env_fini( &e );
}

static void
test_rx_parse_tag0_disambiguation_ip_opts_l2_pad_and_odd_align( void ) {
  FD_LOG_NOTICE(( "test_rx_parse_tag0_disambiguation_ip_opts_l2_pad_and_odd_align" ));

  uint   const sip   = FD_IP4_ADDR( 198, 51, 100, 7 );
  uint   const dip   = FD_IP4_ADDR( 203, 0, 113, 9 );
  ushort const sport = fd_ushort_bswap( 9001U );
  ushort const dport = fd_ushort_bswap( TEST_SPORT_HOST );

  uchar              payload[ FD_REPAIR_RES_DE_MAX + 64UL ];
  uchar              raw    [ FD_REPAIR_NET_FRAME_MAX + 128UL ] __attribute__((aligned(8)));
  fd_repair_rx_msg_t msg;

  /* Both ping variants are 132 bytes.  Include IPv4 options and
     link-layer padding. */
  fd_pubkey_t pk  = make_pubkey( 0x61U );
  fd_hash_t   tok = make_hash( 0x62U );
  for( uint is_bid=0U; is_bid<=1U; is_bid++ ) {
    fd_memset( payload, 0, FD_REPAIR_PING_DE_SZ );
    FD_STORE( uint, payload, is_bid ? FD_REPAIR_SERDE_TAG_BLOCK_ID_PING : FD_REPAIR_SERDE_TAG_PING );
    fd_memcpy( payload + 4UL,  pk.uc,  32UL );
    fd_memcpy( payload + 36UL, tok.uc, 32UL );
    payload[ 68 ] = 0xABU;

    uchar * odd_frame = raw + 1UL; /* intentionally odd-aligned */
    ulong   fsz       = build_rx_frame( odd_frame, FD_REPAIR_NET_FRAME_MAX, sip, sport, dip, dport, 8UL, 18UL, payload, FD_REPAIR_PING_DE_SZ );
    FD_TEST( fd_repair_rx_parse( odd_frame, fsz, &msg ) == FD_REPAIR_RX_OK );
    FD_TEST( msg.kind == (is_bid ? FD_REPAIR_RX_KIND_BLOCK_ID_PING : FD_REPAIR_RX_KIND_PING) );
    FD_TEST( msg.src_ip4 == sip && msg.dst_ip4 == dip );
    FD_TEST( msg.src_port_net == sport && msg.dst_port_net == dport );
    FD_TEST( msg.payload_sz == FD_REPAIR_PING_DE_SZ );
    FD_TEST( fd_pubkey_eq( &msg.ping.from, &pk ) );
    FD_TEST( fd_memeq( msg.ping.token.uc, tok.uc, 32UL ) );
  }

  /* Parent responses share tag zero with pings but differ in length. */
  uchar     proof_buf[ 200 ];
  fd_hash_t pbid = make_hash( 0x63U );
  for( ulong i=0UL; i<sizeof(proof_buf); i++ ) proof_buf[ i ] = (uchar)(i * 3UL + 1UL);

  ulong prfs[] = { 0UL, 20UL, 60UL, 80UL, 160UL };
  for( ulong i=0UL; i<sizeof(prfs)/sizeof(prfs[ 0 ]); i++ ) {
    ulong prf = prfs[ i ];
    ulong psz = fd_repair_res_parent_fec_set_count_ser( 12U, 9999UL, &pbid, proof_buf, prf, 0x12345678U, payload, sizeof(payload) );
    FD_TEST( psz != FD_REPAIR_PING_DE_SZ );
    ulong fsz = build_rx_frame( raw, FD_REPAIR_NET_FRAME_MAX, sip, sport, dip, dport, 0UL, 24UL, payload, psz );
    FD_TEST( fd_repair_rx_parse( raw, fsz, &msg ) == FD_REPAIR_RX_OK );
    FD_TEST( msg.kind == FD_REPAIR_RX_KIND_PARENT_FEC_SET_COUNT );
    FD_TEST( msg.parent_fec.fec_set_cnt == 12U );
    FD_TEST( msg.parent_fec.parent_slot == 9999UL );
    FD_TEST( msg.parent_fec.proof_sz == prf );
    FD_TEST( msg.parent_fec.nonce == 0x12345678U );

    ulong fsz_plus  = build_rx_frame( raw, FD_REPAIR_NET_FRAME_MAX, sip, sport, dip, dport, 0UL, 0UL, payload, psz + 1UL );
    ulong fsz_minus = build_rx_frame( raw, FD_REPAIR_NET_FRAME_MAX, sip, sport, dip, dport, 0UL, 0UL, payload, psz - 1UL );
    FD_TEST( fd_repair_rx_parse( raw, fsz_plus,  &msg ) == FD_REPAIR_RX_ERR_MALFORMED_META );
    FD_TEST( fd_repair_rx_parse( raw, fsz_minus, &msg ) == FD_REPAIR_RX_ERR_MALFORMED_META );
  }

  /* A root response can have the same length as a ping. */
  uchar root20[ FD_SHRED_MERKLE_NODE_SZ ] = { 0xB1, 0xB2, 0xB3 };
  ulong rpsz = fd_repair_res_fec_set_root_ser( root20, proof_buf, 96UL, 0xCAFEBABEU, payload, sizeof(payload) );
  FD_TEST( rpsz == FD_REPAIR_PING_DE_SZ );
  ulong rfsz = build_rx_frame( raw, FD_REPAIR_NET_FRAME_MAX, sip, sport, dip, dport, 4UL, 12UL, payload, rpsz );
  FD_TEST( fd_repair_rx_parse( raw, rfsz, &msg ) == FD_REPAIR_RX_OK );
  FD_TEST( msg.kind == FD_REPAIR_RX_KIND_FEC_SET_ROOT );
  FD_TEST( msg.fec_root.proof_sz == 96UL );
  FD_TEST( msg.fec_root.nonce == 0xCAFEBABEU );

  /* Malformed frames. */
  FD_TEST( fd_repair_rx_parse( NULL, 100UL, &msg ) == FD_REPAIR_RX_ERR_MALFORMED_FRAME );
  FD_TEST( fd_repair_rx_parse( raw,  0UL,   &msg ) == FD_REPAIR_RX_ERR_MALFORMED_FRAME );
  FD_TEST( fd_repair_rx_parse( raw,  41UL,  &msg ) == FD_REPAIR_RX_ERR_MALFORMED_FRAME );
  FD_TEST( fd_repair_rx_parse( raw,  FD_REPAIR_NET_FRAME_MAX + 1UL, &msg ) == FD_REPAIR_RX_ERR_MALFORMED_FRAME );
}

static void
test_role_priority_and_queue_pause( void ) {
  FD_LOG_NOTICE(( "test_role_priority_and_queue_pause" ));

  test_env_t e;
  env_init( &e, 64UL, 256UL, 8UL, 16UL, 3UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 2U, 9200U );

  long const now = 10000000000L;
  fd_hash_t  rbid = {{ 0x01 }};

  /* Two positional blocks need four timers but the eager queue holds
     three. */
  uchar shred_buf[ 1200 ];
  fd_mr32_t mr110 = hash_to_mr32( &(fd_hash_t){{ 0x10 }} );
  fd_mr32_t mr111 = hash_to_mr32( &(fd_hash_t){{ 0x11 }} );
  make_data_shred( shred_buf, 110UL, 0U, 0U, 10U, 0U, &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr110, 0, 0, now );
  make_data_shred( shred_buf, 111UL, 0U, 0U, 11U, 0U, &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr111, 0, 0, now );

  fd_mr32_t bid102 = hash_to_mr32( &(fd_hash_t){{ 0xA2 }} );
  fd_mr32_t bid101 = hash_to_mr32( &(fd_hash_t){{ 0xA1 }} );
  FD_TEST( fd_repair_blk_notarized( e.repair, 102UL, &bid102 ) != NULL );
  FD_TEST( fd_repair_blk_finalized( e.repair, 101UL, &bid101, now ) != NULL );

  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 16UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  /* A full eager queue leaves both higher priority queues available. */
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_queue_full_paused >= 1UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_FINAL ) == 1UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_NOTAR ) == 1UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_EAGER ) == 3UL );

  /* All three roles are due.  Serve finalized, notarized, then eager. */
  long const fire_ts = now + FD_REPAIR_STRAT_EAGER_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, fire_ts, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].slot == 101UL );
  clear_captures( &e );

  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, fire_ts, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].slot == 102UL );
  clear_captures( &e );

  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, fire_ts, 1UL ) >= 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt >= 1UL && (e.txs[ 0 ].slot == 110UL || e.txs[ 0 ].slot == 111UL) );
  clear_captures( &e );

  uchar     roots5[ 5 ][ FD_SHRED_MERKLE_NODE_SZ ] = { {1}, {2}, {3}, {4}, {5} };
  fd_hash_t bid105;
  uchar     pproof[ FD_REPAIR_PROOF_MAX ];
  ulong     ppsz = 0UL;
  build_dmr_block( 5U, roots5, 100UL, &rbid, &bid105, pproof, &ppsz, NULL, NULL );

  fd_mr32_t mr105 = hash_to_mr32( &bid105 );
  fd_mr32_t mr100 = hash_to_mr32( &rbid );
  fd_repair_blk_t * blk105 = fd_repair_blk_notarized( e.repair, 105UL, &mr105 );
  FD_TEST( blk105 != NULL );
  FD_TEST( fd_repair_blk_parented( e.repair, 105UL, &mr105, 100UL, &mr100, 5U, fire_ts ) == NULL );
  FD_TEST( blk105->cmpl_fec_cnt == 5U );

  /* Only two of the five root requests fit alongside slot 102. */
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, fire_ts, 8UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_NOTAR ) == 3UL );
  FD_TEST( blk105->in_treap == 1U );
  FD_TEST( fd_repair_blk_root_req_test( blk105, 0U ) == 1 );
  FD_TEST( fd_repair_blk_root_req_test( blk105, 1U ) == 1 );
  FD_TEST( fd_repair_blk_root_req_test( blk105, 2U ) == 0 );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_zero_ms_fec_set_root_to_window_index_for_block_id( void ) {
  FD_LOG_NOTICE(( "test_zero_ms_fec_set_root_to_window_index_for_block_id" ));

  test_env_t e;
  env_init( &e, 32UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  /* The peer that answered the root request remains eligible for
     shreds. */
  fd_repair_strat_peer_t * p0 = add_staked_peers( &e, 1U, 1U, 9300U );
  FD_TEST( p0 != NULL );

  uchar     roots2[ 2 ][ FD_SHRED_MERKLE_NODE_SZ ] = { { 0xC0, 0x01 }, { 0xC1, 0x02 } };
  fd_hash_t rbid = {{ 0x01 }};
  fd_hash_t bid101;
  uchar     pproof[ FD_REPAIR_PROOF_MAX ];
  ulong     ppsz = 0UL;
  uchar     fproofs[ 2 ][ FD_REPAIR_PROOF_MAX ];
  ulong     fpsz = 0UL;
  build_dmr_block( 2U, roots2, 100UL, &rbid, &bid101, pproof, &ppsz, fproofs, &fpsz );

  long now = 20000000000L;
  fd_mr32_t mr101 = hash_to_mr32( &bid101 );
  FD_TEST( fd_repair_blk_notarized( e.repair, 101UL, &mr101 ) != NULL );

  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].tag == FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT );
  uint p_nonce = e.txs[ 0 ].nonce;
  clear_captures( &e );

  /* Discover both FEC roots after learning the count. */
  now += 2000000L;
  fd_repair_rx_msg_t parent_rx = make_parent_fec_rx( p0->ip4, p0->port_net,
                                                     2U, 100UL, &rbid, pproof, ppsz, p_nonce );
  FD_TEST( fd_repair_sched_on_parent_fec_res( e.sched, e.repair, e.strat,
                                              &parent_rx, now, now ) == FD_REPAIR_SCHED_META_ACCEPTED );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 2UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 2UL );
  FD_TEST( e.txs[ 0 ].tag == FD_REPAIR_SERDE_TAG_FEC_SET_ROOT && e.txs[ 0 ].shred_idx == 0U );
  FD_TEST( e.txs[ 1 ].tag == FD_REPAIR_SERDE_TAG_FEC_SET_ROOT && e.txs[ 1 ].shred_idx == 32U );
  uint root0_nonce = e.txs[ 0 ].nonce;
  clear_captures( &e );

  /* The first root queues its shred request without another discovery
     pass. */
  now += 2000000L;
  fd_repair_rx_msg_t root0_rx = make_fec_root_rx( p0->ip4, p0->port_net,
                                                  roots2[ 0 ], fproofs[ 0 ], fpsz, root0_nonce );
  FD_TEST( fd_repair_sched_on_fec_root_res( e.sched, e.repair, e.strat,
                                            &root0_rx, now, now ) == FD_REPAIR_SCHED_META_ACCEPTED );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) <= now );

  /* Fire at the same timestamp as the root reply. */
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 32UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 32UL );
  for( uint b=0U; b<32U; b++ ) {
    FD_TEST( e.txs[ b ].tag == FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID );
    FD_TEST( e.txs[ b ].shred_idx == b );
    FD_TEST( e.txs[ b ].dst_ip4 == p0->ip4 );
  }
  /* The other root and the shred burst each occupy one pending entry. */
  FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == 2UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_timer_flag_bijection_across_cancel_upgrade_and_eviction( void ) {
  FD_LOG_NOTICE(( "test_timer_flag_bijection_across_cancel_upgrade_and_eviction" ));

  test_env_t e;
  env_init( &e, 32UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 2U, 9400U );

  long      now  = 30000000000L;
  fd_hash_t rbid = {{ 0x01 }};

  fd_mr32_t bid103 = hash_to_mr32( &(fd_hash_t){{ 0xB3 }} );
  fd_repair_blk_t * b103 = fd_repair_blk_notarized( e.repair, 103UL, &bid103 );
  FD_TEST( b103 != NULL && b103->role == FD_REPAIR_ROLE_NOTAR );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 1UL );
  drain_signs_and_events( &e );
  clear_captures( &e );

  /* Finalize slot 103 with a notarized retry still queued. */
  FD_TEST( fd_repair_blk_finalized( e.repair, 103UL, &bid103, now ) == b103 );
  FD_TEST( b103->role == FD_REPAIR_ROLE_FINAL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_FINAL ) == 1UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_NOTAR ) == 1UL ); /* ghost */

  /* Cancelling the old retry leaves the finalized timer intact. */
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_NOTAR ) == 0UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_FINAL ) == 1UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  clear_captures( &e );

  /* Slot 104 starts a leader window. */
  uchar     shred_buf[ 1200 ];
  fd_hash_t hdr_pbid = make_hash( 0xC1U );
  fd_hash_t upd_pbid = make_hash( 0xC2U );
  fd_mr32_t mr104_0  = hash_to_mr32( &(fd_hash_t){{ 0x40 }} );
  fd_mr32_t mr104_1  = hash_to_mr32( &(fd_hash_t){{ 0x41 }} );

  make_data_shred( shred_buf, 104UL, 0U, 0U, 2U, FD_SHRED_DATA_FLAG_DATA_COMPLETE, &hdr_pbid, 102UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr104_0, 0, 0, now );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  fd_mr_t fmr0 = {{{0}}};
  fd_memcpy( fmr0.mr32.uc, mr104_0.uc, 32UL );
  fd_repair_fec_evicted( e.repair, 104UL, 0U, &fmr0 );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  /* Change the parent while an orphan timer is pending. */
  make_data_shred( shred_buf, 104UL, 32U, 32U, 2U, 0U, NULL, 0UL, &upd_pbid, 101UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr104_1, 0, 0, now );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  /* Invalidation cancels timers when they next fire. */
  fd_repair_slot_invalidated( e.repair, 104UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  now += FD_REPAIR_STRAT_EAGER_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 16UL );
  drain_signs_and_events( &e );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  /* Advancing the root invalidates the remaining timers. */
  fd_mr32_t root110 = hash_to_mr32( &rbid );
  fd_repair_root_advanced( e.repair, 110UL, &root110 );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 16UL ) == 0UL );
  FD_TEST( fd_repair_sched_timeout_pending( e.sched ) == 0UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_fully_buffered_orphan( void ) {
  FD_LOG_NOTICE(( "test_fully_buffered_orphan" ));

  test_env_t e;
  env_init( &e, 32UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 2U, 9400U );

  /* Slot 105 is complete, but its parent at slot 104 is missing. */
  long  now = 30000000000L;
  uchar shred_buf[ 1200 ];
  uchar flags = (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE);
  make_data_shred( shred_buf, 105UL, 31U, 0U, 1U, flags, NULL, 0UL, NULL, 0UL );
  fd_fec_complete_t cmpl = {0};
  cmpl.merkle_root                               = make_hash( 0x55U );
  cmpl.last_shred_hdr                            = *(fd_shred_t const *)shred_buf;
  cmpl.turbine_shred_cnt                         = 32UL;
  cmpl.data_shred_rcvd                           = UINT_MAX;
  cmpl.is_block_header                           = 1U;
  cmpl.block_marker.block_header.parent_slot     = 104UL;
  cmpl.block_marker.block_header.parent_block_id = make_hash( 0x54U );
  FD_TEST( fd_repair_fec_complete( e.repair, &cmpl, 0, 0, now ) );
  fd_repair_blk_t const * blk = fd_repair_blk_query_eager( e.repair, 105UL );
  FD_TEST( blk && blk->cmpl_fec_cnt == 1U && blk->buff_fec_cnt == 1U );

  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  FD_TEST( blk->orphan_req );
  now += FD_REPAIR_STRAT_EAGER_MAX_NS;
  fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );
  drain_signs_and_events( &e );

  /* The missing parent can have requests of its own. */
  FD_TEST( e.tx_cnt <= MAX_CAPTURED_REQS );
  ulong orphan_cnt = 0UL;
  for( ulong i=0UL; i<e.tx_cnt; i++ ) {
    if( e.txs[ i ].slot != 105UL ) continue;
    FD_TEST( e.txs[ i ].tag == FD_REPAIR_SERDE_TAG_ORPHAN );
    orphan_cnt++;
  }
  FD_TEST( orphan_cnt == 1UL && blk->orphan_req );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  env_fini( &e );
}

static void
test_bitmasked_pending_equivocation_and_orphan_matching( void ) {
  FD_LOG_NOTICE(( "test_bitmasked_pending_equivocation_and_orphan_matching" ));

  test_env_t e;
  env_init( &e, 256UL, 256UL, 4UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  fd_repair_strat_peer_t * p0 = add_staked_peers( &e, 1U, 1U, 9500U );

  uchar     roots1[ 1 ][ FD_SHRED_MERKLE_NODE_SZ ] = { { 0xD1, 0xD2, 0xD3, 0xD4 } };
  uchar     evil_root20[ FD_SHRED_MERKLE_NODE_SZ ] = { 0xEE, 0xEE, 0xEE, 0xEE };
  fd_hash_t rbid = {{ 0x01 }};
  fd_hash_t bid101;
  uchar     pproof[ FD_REPAIR_PROOF_MAX ];
  ulong     ppsz = 0UL;
  uchar     fproofs[ 1 ][ FD_REPAIR_PROOF_MAX ];
  ulong     fpsz = 0UL;
  build_dmr_block( 1U, roots1, 100UL, &rbid, &bid101, pproof, &ppsz, fproofs, &fpsz );

  long      now   = 40000000000L;
  fd_mr32_t mr101 = hash_to_mr32( &bid101 );
  fd_mr32_t mr100 = hash_to_mr32( &rbid );
  fd_mr_t   fmr0  = {{{0}}};
  fd_memcpy( fmr0.mr20.uc, roots1[ 0 ], FD_SHRED_MERKLE_NODE_SZ );

  fd_repair_blk_t * blk101 = fd_repair_blk_notarized( e.repair, 101UL, &mr101 );
  FD_TEST( blk101 != NULL );
  FD_TEST( fd_repair_blk_parented ( e.repair, 101UL, &mr101, 100UL, &mr100, 1U, now ) == NULL );
  FD_TEST( blk101->cmpl_fec_cnt == 1U );
  FD_TEST( fd_repair_fec_notarized ( e.repair, 101UL, &mr101, 0U, &fmr0, now ) != NULL );

  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 32UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 32UL );

  /* A 32-shred burst counts as one outstanding request. */
  FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == 1UL );
  FD_TEST( p0->out_cnt == 1U );

  /* A matching nonce with the wrong Merkle root indicates equivocation. */
  uint rnonce0 = e.txs[ 0 ].nonce;
  FD_TEST( fd_repair_sched_on_shred_res( e.sched, e.repair, e.strat, &e.rnonce_ss,
                                         101UL, 0U, rnonce0, evil_root20, now + 500000L ) ==
           FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_EQVOC_IDX );
  FD_TEST( p0->out_cnt == 1U );
  FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == 1UL );

  /* The first reply settles RTT and peer load.  The last frees the
     entry. */
  for( uint b=0U; b<32U; b++ ) {
    int mres = fd_repair_sched_on_shred_res( e.sched, e.repair, e.strat, &e.rnonce_ss,
                                             101UL, b, e.txs[ b ].nonce, roots1[ 0 ], now + 1000000L );
    FD_TEST( mres == FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_FOR_BLOCK_ID_IDX );
    FD_TEST( p0->out_cnt == 0U );
    FD_TEST( histf_sample_cnt( &fd_repair_sched_metrics( e.sched )->response_latency_nanos ) == 1UL );
    FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == (b < 31U ? 1UL : 0UL) );
  }
  /* A second reply for a cleared bit no longer matches. */
  FD_TEST( fd_repair_sched_on_shred_res( e.sched, e.repair, e.strat, &e.rnonce_ss,
                                         101UL, 5U, e.txs[ 5 ].nonce, roots1[ 0 ], now + 1000000L ) ==
           FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_UNMATCHED_IDX );
  drain_signs_and_events( &e );
  FD_TEST( e.event_cnt == 32UL );
  clear_captures( &e );

  /* An orphan probe matches ancestors up to 128 slots back. */
  FD_TEST( fd_repair_sched_send_catchup_probe( e.sched, e.strat, &e.rnonce_ss,
                                               FD_REPAIR_TIMER_ORPHAN, 260UL, 0U, now ) == 1 );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].tag == FD_REPAIR_SERDE_TAG_ORPHAN );
  uint ononce = e.txs[ 0 ].nonce;
  clear_captures( &e );

  FD_TEST( fd_repair_sched_on_shred_res( e.sched, e.repair, e.strat, &e.rnonce_ss,
                                         131UL, 0U, ononce, NULL, now + 100000L ) ==
           FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_UNMATCHED_IDX );
  FD_TEST( fd_repair_sched_on_shred_res( e.sched, e.repair, e.strat, &e.rnonce_ss,
                                         150UL, 7U, ononce, NULL, now + 100000L ) ==
           FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_SLOT_INDEX_IDX );
  FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == 0UL );

  /* Clamp the highest shred index to the last shred in the block. */
  uchar     shred_buf[ 1200 ];
  fd_mr32_t mr_hi = hash_to_mr32( &(fd_hash_t){{ 0x7F }} );
  make_data_shred( shred_buf, 200UL, 127U, 96U, 50U, 0U, NULL, 0UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr_hi, 0, 0, now );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  now += FD_REPAIR_STRAT_EAGER_MAX_NS + 1000L;
  for( ulong iter=0UL; iter<16UL; iter++ ) {
    if( !fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) ) break;
    drain_signs_and_events( &e );
  }

  int saw_clamped_highest = 0;
  for( ulong i=0UL; i<e.tx_cnt; i++ ) {
    if( e.txs[ i ].tag == FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX && e.txs[ i ].slot == 200UL ) {
      FD_TEST( e.txs[ i ].shred_idx == 127U );
      saw_clamped_highest = 1;
    }
  }
  FD_TEST( saw_clamped_highest == 1 );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_multihomed_valid_proof_vs_off_path_spoof_non_ban( void ) {
  FD_LOG_NOTICE(( "test_multihomed_valid_proof_vs_off_path_spoof_non_ban" ));

  test_env_t e;
  env_init( &e, 32UL, 64UL, 8UL, 16UL, 16UL, 32UL, 2UL, 64UL );
  fd_repair_strat_peer_t * p0 = add_staked_peers( &e, 1U, 1U, 9600U );

  uchar     roots1[ 1 ][ FD_SHRED_MERKLE_NODE_SZ ] = { { 0xAB, 0xCD } };
  fd_hash_t rbid = {{ 0x01 }};
  fd_hash_t bid101;
  uchar     pproof[ FD_REPAIR_PROOF_MAX ];
  ulong     ppsz = 0UL;
  uchar     fproofs[ 1 ][ FD_REPAIR_PROOF_MAX ];
  ulong     fpsz = 0UL;
  build_dmr_block( 1U, roots1, 100UL, &rbid, &bid101, pproof, &ppsz, fproofs, &fpsz );

  long      now   = 50000000000L;
  fd_mr32_t mr101 = hash_to_mr32( &bid101 );
  FD_TEST( fd_repair_blk_notarized( e.repair, 101UL, &mr101 ) != NULL );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );
  drain_signs_and_events( &e );
  uint p_nonce = e.txs[ 0 ].nonce;
  clear_captures( &e );

  /* An invalid proof from another address leaves the request pending. */
  uchar bad_proof[ 20 ] = { 0xFF };
  uint  spoof_ip        = FD_IP4_ADDR( 203, 0, 113, 250 );
  fd_repair_rx_msg_t spoof_parent_rx = make_parent_fec_rx( spoof_ip, p0->port_net,
                                                           1U, 100UL, &rbid, bad_proof, 20UL, p_nonce );
  FD_TEST( fd_repair_sched_on_parent_fec_res( e.sched, e.repair, e.strat,
                                              NULL, now + 1000L, now + 1000L ) == FD_REPAIR_SCHED_META_UNSOLICITED );
  FD_TEST( fd_repair_sched_on_fec_root_res( e.sched, e.repair, e.strat,
                                            &spoof_parent_rx, now + 1000L, now + 1000L ) == FD_REPAIR_SCHED_META_UNSOLICITED );
  FD_TEST( fd_repair_sched_on_parent_fec_res( e.sched, e.repair, e.strat,
                                              &spoof_parent_rx, now + 1000L, now + 1000L ) == FD_REPAIR_SCHED_META_FAILED );
  FD_TEST( p0->ban_ts == 0L && p0->out_cnt == 1U );
  FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == 1UL );

  /* Accept a valid proof from a different address. */
  uint multihome_ip = FD_IP4_ADDR( 198, 51, 100, 42 );
  fd_repair_rx_msg_t valid_parent_rx = make_parent_fec_rx( multihome_ip, p0->port_net,
                                                           1U, 100UL, &rbid, pproof, ppsz, p_nonce );
  FD_TEST( fd_repair_sched_on_parent_fec_res( e.sched, e.repair, e.strat,
                                              &valid_parent_rx, now + 2000L, now + 2000L ) == FD_REPAIR_SCHED_META_ACCEPTED );
  FD_TEST( p0->ban_ts == 0L && p0->out_cnt == 0U );
  FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == 0UL );
  drain_signs_and_events( &e );
  clear_captures( &e );

  now += 5000000L;
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );
  drain_signs_and_events( &e );
  uint r_nonce = e.txs[ 0 ].nonce;
  clear_captures( &e );

  /* The port also has to match for the peer to be banned. */
  fd_repair_rx_msg_t spoof_root_rx = make_fec_root_rx( p0->ip4, (ushort)(p0->port_net ^ 0x0100U),
                                                       roots1[ 0 ], bad_proof, 20UL, r_nonce );
  FD_TEST( fd_repair_sched_on_fec_root_res( e.sched, e.repair, e.strat,
                                            &spoof_root_rx, now + 1000L, now + 1000L ) == FD_REPAIR_SCHED_META_FAILED );
  FD_TEST( p0->ban_ts == 0L && p0->out_cnt == 1U );

  /* A bad proof from the queried peer triggers a ban. */
  fd_repair_rx_msg_t bad_root_rx = make_fec_root_rx( p0->ip4, p0->port_net,
                                                     roots1[ 0 ], bad_proof, 20UL, r_nonce );
  FD_TEST( fd_repair_sched_on_fec_root_res( e.sched, e.repair, e.strat,
                                            &bad_root_rx, now + 2000L, now + 2000L ) == FD_REPAIR_SCHED_META_FAILED );
  FD_TEST( p0->ban_ts == now + 2000L + FD_REPAIR_STRAT_BAN_NS );
  FD_TEST( p0->out_cnt == 0U );
  drain_signs_and_events( &e );
  FD_TEST( e.event_cnt == 1UL );
  FD_TEST( e.events[ 0 ].outcome == FD_EVENT_REPAIR_REQUEST_OUTCOME_BAD );
  FD_TEST( e.events[ 0 ].ban     == FD_EVENT_REPAIR_REQUEST_BAN_BAD_PROOF );

  env_fini( &e );
}

static void
test_deferrals_escape_bans_expiry_and_pool_eviction( void ) {
  FD_LOG_NOTICE(( "test_deferrals_escape_bans_expiry_and_pool_eviction" ));

  test_env_t e;
  env_init( &e, 32UL, 64UL, 8UL, 16UL, 16UL, 64UL, 2UL, 64UL );
  fd_repair_strat_peer_t * p0 = add_staked_peers( &e, 1U, 2U, 9700U );
  fd_pubkey_t              pk1 = make_pubkey( 2U );
  fd_repair_strat_peer_t * p1  = fd_repair_strat_query( e.strat, &pk1 );
  FD_TEST( p0 && p1 );

  long      now  = 60000000000L;
  fd_hash_t rbid = {{ 0x01 }};
  uchar     roots1[ 1 ][ FD_SHRED_MERKLE_NODE_SZ ] = { { 0x71 } };
  fd_hash_t bid101;
  uchar     pproof[ FD_REPAIR_PROOF_MAX ];
  ulong     ppsz = 0UL;
  build_dmr_block( 1U, roots1, 100UL, &rbid, &bid101, pproof, &ppsz, NULL, NULL );

  fd_mr32_t mr101 = hash_to_mr32( &bid101 );
  fd_mr32_t mr100 = hash_to_mr32( &rbid );
  fd_mr_t   fmr0  = {{{0}}};
  fd_memcpy( fmr0.mr20.uc, roots1[ 0 ], FD_SHRED_MERKLE_NODE_SZ );

  fd_repair_blk_t * blk101 = fd_repair_blk_notarized( e.repair, 101UL, &mr101 );
  FD_TEST( blk101 != NULL );
  FD_TEST( fd_repair_blk_parented ( e.repair, 101UL, &mr101, 100UL, &mr100, 1U, now ) == NULL );
  FD_TEST( blk101->cmpl_fec_cnt == 1U );
  fd_repair_fec_t * fec0 = fd_repair_fec_notarized( e.repair, 101UL, &mr101, 0U, &fmr0, now );
  FD_TEST( fec0 != NULL );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );

  /* All data shreds arrived but the FEC set is still incomplete. */
  fec0->data_rcvd = UINT_MAX;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 0UL );
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_ALL_RECEIVED_IDX ] == 1UL );

  /* Three retries without progress trigger an escape pick. */
  fec0->data_rcvd = 0U;
  for( uint att=0U; att<=FD_REPAIR_SCHED_ESCAPE_THRESHOLD; att++ ) {
    now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
    FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 32UL );
    drain_signs_and_events( &e );
    clear_captures( &e );
  }
  FD_TEST( fd_repair_sched_metrics( e.sched )->request_stuck_escaped == 1UL );
  FD_TEST( fd_repair_sched_metrics( e.sched )->request_late_retried >= 1UL );

  /* Four expired block-ID bursts ban the remaining peer. */
  now += FD_REPAIR_SCHED_PENDING_TTL_NS + 1000L;
  (void)fd_repair_sched_expire_pending( e.sched, e.repair, e.strat, now, 64UL );
  drain_signs_and_events( &e );
  clear_captures( &e );
  p0->ban_ts           = 0L;
  p0->expired_cnt      = 0U;
  p0->byid_expired_cnt = 0U;
  p1->ban_ts           = now + 1000L * 1000000000L;

  for( uint i=0U; i<FD_REPAIR_STRAT_BYID_MAX; i++ ) {
    now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
    FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 32UL );
    drain_signs_and_events( &e );
    clear_captures( &e );
  }
  now += FD_REPAIR_SCHED_PENDING_TTL_NS + 1000L;
  FD_TEST( fd_repair_sched_expire_pending( e.sched, e.repair, e.strat, now, 64UL ) == FD_REPAIR_STRAT_BYID_MAX );
  drain_signs_and_events( &e );
  FD_TEST( fd_repair_sched_metrics( e.sched )->peer_by_id_banned == 1UL );
  FD_TEST( p0->ban_ts > now );
  env_fini( &e );

  /* Use a pending pool with room for two requests. */
  test_env_t e2;
  env_init( &e2, 32UL, 64UL, 8UL, 16UL, 16UL, 2UL, 2UL, 64UL );
  fd_repair_strat_peer_t * q0 = add_staked_peers( &e2, 1U, 1U, 9750U );
  long t2 = 70000000000L;

  for( ulong i=0UL; i<4UL; i++ ) {
    FD_TEST( fd_repair_sched_send_catchup_probe( e2.sched, e2.strat, &e2.rnonce_ss,
                                                 FD_REPAIR_TIMER_ORPHAN, 150UL + i, 0U, t2 + (long)i * 1000L ) == 1 );
    drain_signs_and_events( &e2 );
  }
  /* Eviction releases peer load without banning the peer. */
  FD_TEST( fd_repair_sched_request_in_flight( e2.sched ) == 2UL );
  FD_TEST( q0->out_cnt == 2U );
  FD_TEST( q0->ban_ts == 0L );
  FD_TEST( e2.event_cnt == 2UL );
  FD_TEST( e2.events[ 0 ].outcome == FD_EVENT_REPAIR_REQUEST_OUTCOME_EVICTED );
  FD_TEST( e2.events[ 0 ].ban     == FD_EVENT_REPAIR_REQUEST_BAN_NONE );
  env_fini( &e2 );
}

static void
test_epoch_advanced_slot_remap( void ) {
  FD_LOG_NOTICE(( "test_epoch_advanced_slot_remap" ));

  test_env_t e;
  env_init( &e, 32UL, 64UL, 8UL, 16UL, 16UL, 32UL, 2UL, 64UL );

  fd_pubkey_t pk_a = make_pubkey( 1U );
  fd_pubkey_t pk_b = make_pubkey( 2U );
  fd_pubkey_t pk_c = make_pubkey( 3U );

  fd_stake_weight_t sw1[ 2 ] = {
    { .key = pk_a, .stake = 2000000UL },
    { .key = pk_b, .stake = 1000000UL },
  };
  fd_repair_strat_epoch_advanced( e.strat, sw1, 2UL );
  fd_repair_strat_peer_t * pa = fd_repair_strat_contact_info_set( e.strat, &pk_a, make_ip4( 1U ), fd_ushort_bswap( 9801U ), 42U );
  fd_repair_strat_peer_t * pb = fd_repair_strat_contact_info_set( e.strat, &pk_b, make_ip4( 2U ), fd_ushort_bswap( 9802U ), 42U );
  FD_TEST( fd_repair_strat_peer_slot( e.strat, pa ) == 0UL );
  FD_TEST( fd_repair_strat_peer_slot( e.strat, pb ) == 1UL );

  /* Force the first request to peer A in slot 0. */
  long now = 80000000000L;
  pb->ban_ts = now + 1000000L;

  fd_mr32_t mr101 = hash_to_mr32( &(fd_hash_t){{ 0xE1 }} );
  FD_TEST( fd_repair_blk_notarized( e.repair, 101UL, &mr101 ) != NULL );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.txs[ 0 ].dst_ip4 == make_ip4( 1U ) );
  clear_captures( &e );

  /* Peer A moves from slot 0 to slot 2.  The retry should still avoid
     A. */
  fd_stake_weight_t sw2[ 3 ] = {
    { .key = pk_c, .stake = 5000000UL },
    { .key = pk_b, .stake = 3000000UL },
    { .key = pk_a, .stake = 1000000UL },
  };
  fd_repair_strat_epoch_advanced( e.strat, sw2, 3UL );
  fd_repair_sched_on_epoch_advanced( e.sched, e.strat );

  pa = fd_repair_strat_query( e.strat, &pk_a );
  pb = fd_repair_strat_query( e.strat, &pk_b );
  FD_TEST( fd_repair_strat_peer_slot( e.strat, pb ) == 1UL );
  FD_TEST( fd_repair_strat_peer_slot( e.strat, pa ) == 2UL );
  pb->ban_ts = 0L;

  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.txs[ 0 ].dst_ip4 == make_ip4( 2U ) );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_randomized_2500_steps_invariants( void ) {
  FD_LOG_NOTICE(( "test_randomized_2500_steps_invariants" ));

  test_env_t e;
  /* Small pools exercise queue limits and eviction during rotation. */
  env_init( &e, 32UL, 128UL, 8UL, 32UL, 8UL, 16UL, 3UL, 16UL );
  add_staked_peers( &e, 1U, 6U, 9900U );

  fd_keyswitch_t * ks = fd_keyswitch_join( fd_keyswitch_new( g_ks_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ks != NULL );

  fd_repair_sign_dispatch_t held_disps[ 48 ];
  ulong                     held_cnt = 0UL;
  uchar                     shred_buf[ 1200 ];
  long                      now = 100000000000L;

  for( ulong step=0UL; step<2500UL; step++ ) {
    now += (long)(fd_rng_ulong_roll( e.rng, 12000000UL ) + 50000UL);
    uint op = fd_rng_uint_roll( e.rng, 16U );

    /* Clear any expired peer bans periodically so traffic keeps flowing. */
    if( (step % 64UL) == 0UL ) {
      for( uchar i=0U; i<6U; i++ ) {
        fd_pubkey_t              pk = make_pubkey( (uchar)(1U + i) );
        fd_repair_strat_peer_t * p  = fd_repair_strat_query( e.strat, &pk );
        if( p ) p->ban_ts = 0L;
      }
    }

    switch( op ) {
    case 0U:
    case 1U: { /* Turbine shred insert */
      ulong     slot = e.repair->root + 1UL + fd_rng_ulong_roll( e.rng, 12UL );
      uint      fidx = fd_rng_uint_roll( e.rng, 4U );
      uint      sidx = fidx * 32U + fd_rng_uint_roll( e.rng, 32U );
      ushort    poff = (ushort)fd_ulong_min( slot - e.repair->root, 4UL );
      uchar     fl   = (fidx == 3U && (sidx % 32U) == 31U)
                     ? (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE)
                     : 0U;
      fd_hash_t pbid = make_hash( (uchar)((slot - poff) & 0x7FU) );
      fd_mr32_t fmr  = hash_to_mr32( &(fd_hash_t){{ (uchar)slot, (uchar)fidx, 0x55U }} );
      make_data_shred( shred_buf, slot, sidx, fidx * 32U, poff, fl,
                       (sidx == 0U) ? &pbid : NULL, slot - poff, NULL, 0UL );
      fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &fmr, 0, 0, now );
      break;
    }

    case 2U: { /* FEC complete */
      ulong             slot = e.repair->root + 1UL + fd_rng_ulong_roll( e.rng, 8UL );
      uint              fidx = fd_rng_uint_roll( e.rng, 3U );
      ushort            poff = (ushort)fd_ulong_min( slot - e.repair->root, 2UL );
      uchar             fl   = (fidx == 2U)
                             ? (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE)
                             : (uchar)FD_SHRED_DATA_FLAG_DATA_COMPLETE;
      fd_hash_t         pbid = (slot - poff == e.repair->root)
                             ? *(fd_hash_t const *)e.repair->root_dmr.uc
                             : make_hash( (uchar)((slot - poff) & 0x7FU) );
      make_data_shred( shred_buf, slot, fidx * 32U + 31U, fidx * 32U, poff, fl, NULL, 0UL, NULL, 0UL );
      fd_fec_complete_t cmpl = {0};
      cmpl.merkle_root             = (fd_hash_t){{ (uchar)slot, (uchar)fidx, 0x55U }};
      cmpl.last_shred_hdr          = *(fd_shred_t const *)shred_buf;
      cmpl.turbine_shred_cnt       = 16UL;
      cmpl.repair_shred_cnt        = 16UL;
      cmpl.reconstructed_shred_cnt = 0UL;
      cmpl.data_shred_rcvd         = UINT_MAX;
      cmpl.parity_shred_rcvd       = 0U;
      cmpl.repair_data_rcvd        = 0xFFFFU;
      if( fidx == 0U ) {
        cmpl.is_block_header                        = 1U;
        cmpl.block_marker.block_header.parent_slot  = slot - poff;
        cmpl.block_marker.block_header.parent_block_id = pbid;
      }
      (void)fd_repair_fec_complete( e.repair, &cmpl, 0, 0, now );
      break;
    }

    case 3U: { /* Notarize By-ID block */
      ulong     slot = e.repair->root + 1UL + fd_rng_ulong_roll( e.rng, 10UL );
      fd_mr32_t bid  = hash_to_mr32( &(fd_hash_t){{ 0x90U, (uchar)slot, (uchar)fd_rng_uint_roll( e.rng, 3U ) }} );
      (void)fd_repair_blk_notarized( e.repair, slot, &bid );
      break;
    }

    case 4U: { /* Finalize By-ID block */
      ulong     slot = e.repair->root + 1UL + fd_rng_ulong_roll( e.rng, 6UL );
      fd_mr32_t bid  = hash_to_mr32( &(fd_hash_t){{ 0x90U, (uchar)slot, 0U }} );
      (void)fd_repair_blk_finalized( e.repair, slot, &bid, now );
      break;
    }

    case 5U: { /* Parented + FecNotarized on By-ID block */
      ulong     slot  = e.repair->root + 1UL + fd_rng_ulong_roll( e.rng, 8UL );
      ulong     pslot = slot - 1UL;
      fd_mr32_t bid   = hash_to_mr32( &(fd_hash_t){{ 0x90U, (uchar)slot, 0U }} );
      fd_mr32_t pbid  = (pslot == e.repair->root)
                      ? e.repair->root_dmr
                      : hash_to_mr32( &(fd_hash_t){{ 0x90U, (uchar)pslot, 0U }} );
      (void)fd_repair_blk_parented( e.repair, slot, &bid, pslot, &pbid, 2U, now );
      fd_mr_t fmr = {{{ 0xC0U, (uchar)slot, 0U }}};
      (void)fd_repair_fec_notarized( e.repair, slot, &bid, 0U, &fmr, now );
      break;
    }

    case 6U: { /* Evict / invalidate / dead */
      ulong slot = e.repair->root + 1UL + fd_rng_ulong_roll( e.rng, 8UL );
      uint  sub  = fd_rng_uint_roll( e.rng, 3U );
      if( sub == 0U ) {
        fd_mr_t fmr = {{{ (uchar)slot, 0U, 0x55U }}};
        fd_repair_fec_evicted( e.repair, slot, 0U, &fmr );
      } else if( sub == 1U ) {
        fd_repair_slot_invalidated( e.repair, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
      } else {
        fd_mr32_t z = {{0}};
        fd_repair_blk_dead( e.repair, slot, &z, UINT_MAX );
      }
      break;
    }

    case 7U: { /* Advance root */
      if( fd_rng_uint_roll( e.rng, 4U ) == 0U ) {
        ulong     nroot = e.repair->root + 1UL + fd_rng_ulong_roll( e.rng, 3UL );
        fd_mr32_t rdmr  = hash_to_mr32( &(fd_hash_t){{ 0x90U, (uchar)nroot, 0U }} );
        fd_repair_root_advanced( e.repair, nroot, &rdmr );
      }
      break;
    }

    case 8U:
    case 9U: { /* Discover + Fire + Expire */
      (void)fd_repair_sched_expire_pending( e.sched, e.repair, e.strat, now, 8UL );
      (void)fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 4UL );
      (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 4UL );
      break;
    }

    case 10U: { /* PONG + Catchup probe + Drain pings */
      fd_hash_t tok = make_hash( (uchar)step );
      (void)fd_repair_sched_submit_pong( e.sched, &tok, 0U, TEST_DST_IP4, fd_ushort_bswap( 8900U ), now, NULL );
      (void)fd_repair_sched_send_catchup_probe( e.sched, e.strat, &e.rnonce_ss,
                                                (step & 1UL) ? FD_REPAIR_TIMER_HIGHEST_WINDOW_INDEX : FD_REPAIR_TIMER_ORPHAN,
                                                e.repair->root + 5UL, 0U, now );
      (void)fd_repair_sched_drain_pings( e.sched, e.strat, e.rng, now, 2UL );
      break;
    }

    case 11U:
    case 12U: { /* Complete signatures out of order. */
      fd_repair_sign_dispatch_t d;
      while( held_cnt < 48UL && fd_repair_sched_pop_sign( e.sched, &d ) ) {
        held_disps[ held_cnt++ ] = d;
      }
      ulong drain_n = held_cnt ? (1UL + fd_rng_ulong_roll( e.rng, held_cnt )) : 0UL;
      for( ulong k=0UL; k<drain_n && held_cnt > 0UL; k++ ) {
        ulong                     pick = fd_rng_ulong_roll( e.rng, held_cnt );
        fd_repair_sign_dispatch_t cur  = held_disps[ pick ];
        held_disps[ pick ]             = held_disps[ --held_cnt ];

        fd_ed25519_sig_t    sig = {0};
        uchar               pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
        fd_repair_sign_tx_t tx;
        FD_TEST( fd_repair_sched_complete_sign( e.sched, cur.sign_tile_idx, cur.frag_sig,
                                                sig, 64UL, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );
        if( !tx.is_pong ) {
          captured_tx_t c = {0};
          decode_req_wire( pkt + sizeof(fd_ip4_udp_hdrs_t), tx.payload_sz, &c );
          if( c.tag == FD_REPAIR_SERDE_TAG_WINDOW_INDEX ||
              c.tag == FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID ||
              c.tag == FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX ||
              c.tag == FD_REPAIR_SERDE_TAG_ORPHAN ) {
            uchar mr20[ 20 ] = { 0xC0U, (uchar)c.slot, 0U };
            if( fd_rng_uint_roll( e.rng, 4U ) == 0U ) mr20[ 0 ] ^= 0xFFU; /* occasional eqvoc */
            (void)fd_repair_sched_on_shred_res( e.sched, e.repair, e.strat, &e.rnonce_ss,
                                                c.slot, c.shred_idx, c.nonce, mr20, now );
          }
        }
      }
      break;
    }

    case 13U: { /* Epoch rotation + slot_remap */
      fd_stake_weight_t sw[ 6 ];
      for( uchar i=0U; i<6U; i++ ) {
        sw[ i ].key   = make_pubkey( (uchar)(1U + i) );
        sw[ i ].stake = 100000UL + fd_rng_ulong_roll( e.rng, 5000000UL );
      }
      fd_repair_strat_epoch_advanced( e.strat, sw, 6UL );
      fd_repair_sched_on_epoch_advanced( e.sched, e.strat );
      break;
    }

    case 14U: { /* 2-phase keyswitch state machine */
      ulong kst = fd_keyswitch_state_query( ks );
      if( kst == FD_KEYSWITCH_STATE_UNLOCKED || kst == FD_KEYSWITCH_STATE_COMPLETED ) {
        if( !fd_repair_sched_is_halted( e.sched ) ) {
          fd_keyswitch_state( ks, FD_KEYSWITCH_STATE_SWITCH_PENDING );
        } else {
          uchar seed = (uchar)(0xF0U + (step & 3UL));
          make_keypair( seed, e.self_priv, &e.self_pub, &e.auth, e.sha512 );
          fd_memcpy( ks->bytes, e.self_pub.uc, 32UL );
          fd_keyswitch_state( ks, FD_KEYSWITCH_STATE_UNHALT_PENDING );
        }
      }
      /* If halted, pop and drain one sign slot to guarantee forward progress. */
      if( fd_repair_sched_is_halted( e.sched ) ) {
        fd_repair_sign_dispatch_t d;
        while( held_cnt < 48UL && fd_repair_sched_pop_sign( e.sched, &d ) ) {
          held_disps[ held_cnt++ ] = d;
        }
        if( held_cnt > 0UL ) {
          fd_repair_sign_dispatch_t cur = held_disps[ --held_cnt ];
          fd_ed25519_sig_t          sig = {0};
          uchar                     pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
          fd_repair_sign_tx_t       tx;
          FD_TEST( fd_repair_sched_complete_sign( e.sched, cur.sign_tile_idx, cur.frag_sig,
                                                  sig, 64UL, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );
        }
      }
      (void)fd_repair_sched_poll_keyswitch( e.sched, ks, e.strat );
      break;
    }

    default: { /* Drain events & FEC deliveries */
      fd_event_repair_request_t ev;
      while( fd_repair_sched_pop_event( e.sched, &ev ) ) {}
      fd_repair_out_fec_t out_fec;
      while( fd_repair_deliver_pop( e.repair, &out_fec, NULL, NULL ) ) {}
      break;
    }
    }

    int vrc = fd_repair_sched_verify( e.sched, e.repair );
    if( FD_UNLIKELY( vrc != 0 ) ) {
      FD_LOG_ERR(( "fd_repair_sched_verify failed at step=%lu rc=%d", step, vrc ));
    }

    ulong out_sum = 0UL;
    for( uchar i=0U; i<6U; i++ ) {
      fd_pubkey_t              pk = make_pubkey( (uchar)(1U + i) );
      fd_repair_strat_peer_t * p  = fd_repair_strat_query( e.strat, &pk );
      if( p ) out_sum += (ulong)p->out_cnt;
    }
    FD_TEST( out_sum <= fd_repair_sched_request_in_flight( e.sched ) );
  }

  /* Drain the remaining requests and check peer load. */
  fd_repair_sign_dispatch_t d;
  while( held_cnt < 48UL && fd_repair_sched_pop_sign( e.sched, &d ) ) {
    held_disps[ held_cnt++ ] = d;
  }
  while( held_cnt > 0UL ) {
    fd_repair_sign_dispatch_t cur = held_disps[ --held_cnt ];
    fd_ed25519_sig_t          sig = {0};
    uchar                     pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
    fd_repair_sign_tx_t       tx;
    FD_TEST( fd_repair_sched_complete_sign( e.sched, cur.sign_tile_idx, cur.frag_sig,
                                            sig, 64UL, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );
  }
  now += FD_REPAIR_SCHED_PENDING_TTL_NS * 2L;
  (void)fd_repair_sched_expire_pending( e.sched, e.repair, e.strat, now, 64UL );
  FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == 0UL );
  FD_TEST( fd_repair_sched_sign_used( e.sched ) == 0UL );

  for( uchar i=0U; i<6U; i++ ) {
    fd_pubkey_t              pk = make_pubkey( (uchar)(1U + i) );
    fd_repair_strat_peer_t * p  = fd_repair_strat_query( e.strat, &pk );
    FD_TEST( p && p->out_cnt == 0U );
  }
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  fd_keyswitch_delete( fd_keyswitch_leave( ks ) );
  env_fini( &e );
}

static void
test_turbine_deferral_streak_ban_superseded_and_gen_wrap( void ) {
  FD_LOG_NOTICE(( "test_turbine_deferral_streak_ban_superseded_and_gen_wrap" ));

  test_env_t e;
  env_init( &e, 64UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  fd_repair_strat_peer_t * p0 = add_staked_peers( &e, 1U, 1U, 9950U );

  long      now  = 90000000000L;
  fd_hash_t rbid = {{ 0x01 }};
  uchar     shred_buf[ 1200 ];

  /* A second FEC set extends the grace period for the highest-index
     request. */
  fd_mr32_t mr0 = hash_to_mr32( &(fd_hash_t){{ 0x80 }} );
  fd_mr32_t mr1 = hash_to_mr32( &(fd_hash_t){{ 0x81 }} );
  make_data_shred( shred_buf, 105UL, 0U, 0U, 5U, 0U, &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr0, 0, 0, now );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );

  make_data_shred( shred_buf, 105UL, 32U, 32U, 5U, 0U, NULL, 0UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr1, 0, 0, now + 200000000L );

  now += FD_REPAIR_STRAT_EAGER_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );
  drain_signs_and_events( &e );
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_TURBINE_ACTIVE_IDX ] >= 1UL );

  /* One answer prevents a ban when the rest of the burst expires. */
  uint wi_nonce1 = 0U;
  int  found_wi  = 0;
  for( ulong i=0UL; i<e.tx_cnt; i++ ) {
    if( e.txs[ i ].tag == FD_REPAIR_SERDE_TAG_WINDOW_INDEX && e.txs[ i ].slot == 105UL && e.txs[ i ].shred_idx == 1U ) {
      wi_nonce1 = e.txs[ i ].nonce;
      found_wi  = 1;
      break;
    }
  }
  FD_TEST( found_wi == 1 );
  FD_TEST( fd_repair_sched_on_shred_res( e.sched, e.repair, e.strat, &e.rnonce_ss,
                                         105UL, 1U, wi_nonce1, NULL, now + 100000L ) ==
           FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_SLOT_INDEX_IDX );
  clear_captures( &e );

  /* The deferred highest-index request is now due. */
  now += 250000000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );
  drain_signs_and_events( &e );
  clear_captures( &e );

  /* Learning the final shred supersedes the highest-index request. */
  make_data_shred( shred_buf, 105UL, 63U, 32U, 5U,
                   (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE),
                   NULL, 0UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr1, 0, 0, now + 200000L );

  now += FD_REPAIR_SCHED_PENDING_TTL_NS + 1000L;
  (void)fd_repair_sched_expire_pending( e.sched, e.repair, e.strat, now, 64UL );
  drain_signs_and_events( &e );

  int saw_superseded = 0;
  for( ulong i=0UL; i<e.event_cnt; i++ ) {
    if( e.events[ i ].type == FD_EVENT_REPAIR_REQUEST_TYPE_HIGHEST_WINDOW_INDEX &&
        e.events[ i ].outcome == FD_EVENT_REPAIR_REQUEST_OUTCOME_SUPERSEDED ) {
      saw_superseded = 1;
    }
  }
  FD_TEST( saw_superseded == 1 );
  FD_TEST( p0->ban_ts == 0L );
  clear_captures( &e );

  /* Requests below the root expire without a ban. */
  FD_TEST( fd_repair_sched_send_catchup_probe( e.sched, e.strat, &e.rnonce_ss,
                                               FD_REPAIR_TIMER_ORPHAN, 108UL, 0U, now ) == 1 );
  drain_signs_and_events( &e );
  clear_captures( &e );
  fd_mr32_t mr110 = hash_to_mr32( &rbid );
  fd_repair_root_advanced( e.repair, 110UL, &mr110 );
  now += FD_REPAIR_SCHED_PENDING_TTL_NS + 1000L;
  FD_TEST( fd_repair_sched_expire_pending( e.sched, e.repair, e.strat, now, 64UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.event_cnt == 1UL && e.events[ 0 ].outcome == FD_EVENT_REPAIR_REQUEST_OUTCOME_UNANSWERABLE );
  FD_TEST( p0->ban_ts == 0L );
  clear_captures( &e );

  /* A streak of 32 unanswered bursts triggers a ban. */
  p0->expired_cnt      = 0U;
  p0->byid_expired_cnt = 0U;
  fd_mr32_t mr120 = hash_to_mr32( &(fd_hash_t){{ 0x88 }} );
  make_data_shred( shred_buf, 120UL, 0U, 0U, 10U,
                   (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE),
                   &rbid, 110UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr120, 0, 0, now );
  fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL );
  now += FD_REPAIR_STRAT_EAGER_MAX_NS + 1000L;

  int saw_streak_ban = 0;
  for( uint i=0U; i<FD_REPAIR_STRAT_EXPIRED_MAX; i++ ) {
    now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
    FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 31UL );
    drain_signs_and_events( &e );
    clear_captures( &e );
    /* Expire each burst before the peer reaches its limit. */
    now += FD_REPAIR_SCHED_PENDING_TTL_NS + 1000L;
    FD_TEST( fd_repair_sched_expire_pending( e.sched, e.repair, e.strat, now, 8UL ) == 1UL );
    drain_signs_and_events( &e );
    for( ulong j=0UL; j<e.event_cnt; j++ ) {
      if( e.events[ j ].ban == FD_EVENT_REPAIR_REQUEST_BAN_STREAK ) saw_streak_ban = 1;
    }
    clear_captures( &e );
  }
  FD_TEST( saw_streak_ban == 1 );
  FD_TEST( p0->ban_ts > now );

  /* req_id 16-bit generation wraparound (65535 -> 1, never 0) on a 1-slot sign pool. */
  ulong fp1   = fd_repair_sched_footprint( 4UL, 4UL, 1UL, 1UL );
  void * mem1 = aligned_alloc( 128UL, fp1 );
  FD_TEST( mem1 != NULL );
  fd_repair_sched_t * s1 = fd_repair_sched_join( fd_repair_sched_new( mem1, 4UL, 4UL, 1UL, 1UL, &e.self_pub, 8701U, 9UL ) );
  FD_TEST( s1 != NULL );

  fd_hash_t        tok = make_hash( 0x31U );
  fd_ed25519_sig_t z   = {0};
  uchar            pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
  for( ulong c=0UL; c<33000UL; c++ ) {
    fd_repair_sign_dispatch_t d;
    fd_repair_sign_tx_t       tx;
    FD_TEST( fd_repair_sched_has_sign_reserve( s1 ) );
    FD_TEST( fd_repair_sched_submit_pong( s1, &tok, 0U, TEST_DST_IP4, fd_ushort_bswap( 8900U ), 1000L, &d ) == FD_REPAIR_SIGN_OK );
    FD_TEST( !fd_repair_sched_has_sign_reserve( s1 ) );
    FD_TEST( (d.req_id >> 16) != 0U );
    FD_TEST( fd_repair_sched_complete_sign( s1, 0UL, d.frag_sig, z, 64UL, pkt, sizeof(pkt), &tx ) == FD_REPAIR_SIGN_OK );
  }
  fd_repair_sched_delete( fd_repair_sched_leave( s1 ) );
  free( mem1 );

  env_fini( &e );
}

static fd_multi_epoch_leaders_t *
create_single_leader_mleaders( void **             out_mem,
                               fd_pubkey_t const * leader_pk,
                               ulong               epoch,
                               ulong               start_slot,
                               ulong               slot_cnt ) {
  void * mem = aligned_alloc( fd_multi_epoch_leaders_align(),
                              fd_ulong_align_up( fd_multi_epoch_leaders_footprint(), fd_multi_epoch_leaders_align() ) );
  FD_TEST( mem != NULL );
  fd_multi_epoch_leaders_t * ml = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mem ) );
  FD_TEST( ml != NULL );

  uchar msg_buf[ FD_STAKE_CI_STAKE_MSG_HEADER_SZ + FD_STAKE_CI_STAKE_MSG_RECORD_SZ ] __attribute__((aligned(8)));
  fd_memset( msg_buf, 0, sizeof(msg_buf) );
  fd_stake_weight_msg_t * msg = fd_type_pun( msg_buf );
  msg->epoch           = epoch;
  msg->staked_vote_cnt = 1UL;
  msg->staked_id_cnt   = 0UL;
  msg->start_slot      = start_slot;
  msg->slot_cnt        = slot_cnt;
  fd_vote_stake_weight_t * vsw = fd_stake_weight_msg_stake_weights( msg );
  vsw[ 0 ].vote_key = *leader_pk;
  vsw[ 0 ].id_key   = *leader_pk;
  vsw[ 0 ].stake    = 1000000UL;

  fd_multi_epoch_leaders_stake_msg_init( ml, msg );
  fd_multi_epoch_leaders_stake_msg_fini( ml );
  FD_TEST( fd_pubkey_eq( fd_multi_epoch_leaders_get_leader_for_slot( ml, start_slot ), leader_pk ) );

  *out_mem = mem;
  return ml;
}

static void
destroy_mleaders( fd_multi_epoch_leaders_t * ml,
                  void *                     mem ) {
  FD_TEST( fd_multi_epoch_leaders_delete( fd_multi_epoch_leaders_leave( ml ) ) == mem );
  free( mem );
}

static void
measure_peer_rtt( fd_repair_strat_t * strat,
                  fd_pubkey_t const * pk,
                  long                rtt_ns ) {
  fd_repair_strat_request_done( strat, pk, rtt_ns, 0 );
}

static void
test_catchup_skips_grace_and_leader_hint( void ) {
  FD_LOG_NOTICE(( "test_catchup_skips_grace_and_leader_hint" ));

  test_env_t e;
  env_init( &e, 64UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 3U, 9960U );

  /* The leader is slower than the peer a normal pick would choose. */
  fd_pubkey_t              pk0 = make_pubkey( 1U );
  fd_pubkey_t              pk1 = make_pubkey( 2U );
  fd_pubkey_t              pk2 = make_pubkey( 3U );
  fd_repair_strat_peer_t * p0  = fd_repair_strat_query( e.strat, &pk0 );
  fd_repair_strat_peer_t * p2  = fd_repair_strat_query( e.strat, &pk2 );
  FD_TEST( p0 && p2 );
  measure_peer_rtt( e.strat, &pk0,  10000000L ); /*  10ms -> bucket 0 */
  measure_peer_rtt( e.strat, &pk1, 300000000L ); /* 300ms -> bucket 4 */
  measure_peer_rtt( e.strat, &pk2, 300000000L ); /* 300ms -> bucket 4 */

  void * ml_mem = NULL;
  fd_multi_epoch_leaders_t * ml = create_single_leader_mleaders( &ml_mem, &pk2, 0UL, 100UL, 200UL );

  long const now = 100000000000L;
  /* Only slot 101 is below the catchup target. */
  fd_repair_slot_catchup( e.repair, 102UL );
  fd_repair_blk_t * blk = fd_repair_blk_query_eager( e.repair, 101UL );
  FD_TEST( blk != NULL );
  FD_TEST( blk->is_catchup == 1U );
  FD_TEST( blk->eager_ts == 0L );

  /* Catchup timers are due immediately. */
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, ml, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) == now );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  /* A repair shred updates first_ts without ending catchup. */
  uchar     shred_buf[ 1200 ];
  fd_mr32_t mr0 = hash_to_mr32( &(fd_hash_t){{ 0x51 }} );
  make_data_shred( shred_buf, 101UL, 1U, 0U, 1U, 0U, NULL, 0UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr0, 0, 1, now );
  FD_TEST( blk->is_catchup == 1U && blk->eager_ts == 0L );

  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 8UL ) > 0UL );
  drain_signs_and_events( &e );
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_TURBINE_ACTIVE_IDX ] == 0UL );
  FD_TEST( e.tx_cnt > 0UL );
  /* Catchup uses the fastest peer rather than the leader. */
  for( ulong i=0UL; i<e.tx_cnt; i++ ) {
    FD_TEST( e.txs[ i ].dst_ip4 == p0->ip4 );
  }
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  clear_captures( &e );

  /* An unset eager timestamp also skips the grace period. */
  fd_repair_slot_invalidated( e.repair, 101UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
  fd_repair_slot_catchup( e.repair, 103UL );
  fd_repair_blk_t * blk102 = fd_repair_blk_query_eager( e.repair, 102UL );
  FD_TEST( blk102 != NULL );
  blk102->is_catchup = 0U;
  blk102->eager_ts   = 0L;
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, ml, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) == now );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 8UL ) > 0UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt > 0UL && e.txs[ 0 ].dst_ip4 == p0->ip4 );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  destroy_mleaders( ml, ml_mem );
  env_fini( &e );
}

static void
test_leader_hint_fallback_and_hedge( void ) {
  FD_LOG_NOTICE(( "test_leader_hint_fallback_and_hedge" ));

  test_env_t e;
  env_init( &e, 64UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 3U, 9970U );

  /* The leader is slower than the two other peers. */
  fd_pubkey_t              pk0 = make_pubkey( 1U );
  fd_pubkey_t              pk1 = make_pubkey( 2U );
  fd_pubkey_t              pk2 = make_pubkey( 3U );
  fd_repair_strat_peer_t * p0  = fd_repair_strat_query( e.strat, &pk0 );
  fd_repair_strat_peer_t * p1  = fd_repair_strat_query( e.strat, &pk1 );
  fd_repair_strat_peer_t * p2  = fd_repair_strat_query( e.strat, &pk2 );
  FD_TEST( p0 && p1 && p2 );
  measure_peer_rtt( e.strat, &pk0,  10000000L );
  measure_peer_rtt( e.strat, &pk1,  15000000L );
  measure_peer_rtt( e.strat, &pk2, 300000000L );

  void * ml_mem = NULL;
  fd_multi_epoch_leaders_t * ml = create_single_leader_mleaders( &ml_mem, &pk2, 0UL, 100UL, 200UL );

  long      now  = 110000000000L;
  fd_hash_t rbid = {{ 0x01 }};
  uchar     shred_buf[ 1200 ];

  /* The final shred leaves only a window request pending. */
  fd_mr32_t mr105 = hash_to_mr32( &(fd_hash_t){{ 0xA5 }} );
  make_data_shred( shred_buf, 105UL, 0U, 0U, 5U,
                   (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE),
                   &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr105, 0, 0, now );
  fd_repair_blk_t * blk105 = fd_repair_blk_query_eager( e.repair, 105UL );
  FD_TEST( blk105 != NULL && !blk105->is_catchup && blk105->eager_ts == now );

  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, ml, now, 8UL ) == 1UL );
  long eager_ns = fd_repair_strat_eager_ns( e.strat, &pk2 );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) == now + eager_ns );

  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now + eager_ns - 1L, 8UL ) == 0UL );

  /* The first request after the grace period goes to the leader. */
  now += eager_ns;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 1UL ) == 31UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 31UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 == p2->ip4 );
  FD_TEST( p2->out_cnt == 1U );
  clear_captures( &e );

  /* The hedge should avoid the leader. */
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 1UL ) == 31UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 31UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 != p2->ip4 );
  FD_TEST( e.txs[ 0 ].dst_ip4 == p0->ip4 || e.txs[ 0 ].dst_ip4 == p1->ip4 );
  clear_captures( &e );

  fd_repair_slot_invalidated( e.repair, 105UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 8UL ) == 0UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  /* Leader hints bypass streak bans but respect bad-proof bans. */
  p2->ban_ts = now + 10000000000L;
  fd_mr32_t mr106 = hash_to_mr32( &(fd_hash_t){{ 0xA6 }} );
  make_data_shred( shred_buf, 106UL, 0U, 0U, 6U,
                   (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE),
                   &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr106, 0, 0, now );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, ml, now, 8UL ) == 1UL );
  now += eager_ns;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 1UL ) == 31UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 31UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 == p2->ip4 );
  clear_captures( &e );
  fd_repair_slot_invalidated( e.repair, 106UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 8UL );
  p2->out_cnt = 0U;

  p2->bad_proof_ban_ts = now + 10000000000L;
  fd_mr32_t mr109 = hash_to_mr32( &(fd_hash_t){{ 0xA9 }} );
  make_data_shred( shred_buf, 109UL, 0U, 0U, 9U,
                   (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE),
                   &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr109, 0, 0, now );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, ml, now, 8UL ) == 1UL );
  now += eager_ns;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 1UL ) == 31UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 31UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 != p2->ip4 );
  clear_captures( &e );
  p2->ban_ts           = 0L;
  p2->bad_proof_ban_ts = 0L;
  fd_repair_slot_invalidated( e.repair, 109UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 8UL );

  /* A saturated leader falls back to a regular pick. */
  p2->out_cnt = FD_REPAIR_STRAT_INFLIGHT_MAX;
  fd_mr32_t mr107 = hash_to_mr32( &(fd_hash_t){{ 0xA7 }} );
  make_data_shred( shred_buf, 107UL, 0U, 0U, 7U,
                   (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE),
                   &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr107, 0, 0, now );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, ml, now, 8UL ) == 1UL );
  now += eager_ns;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 1UL ) == 31UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 31UL && e.txs[ 0 ].dst_ip4 != p2->ip4 );
  FD_TEST( p2->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX );
  clear_captures( &e );
  p2->out_cnt = 0U;

  /* Use a regular pick when we are the leader. */
  void * self_ml_mem = NULL;
  fd_multi_epoch_leaders_t * self_ml = create_single_leader_mleaders( &self_ml_mem, &e.self_pub, 0UL, 100UL, 200UL );
  fd_repair_slot_invalidated( e.repair, 107UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, self_ml, &e.rnonce_ss, e.rng, now, 8UL );

  fd_mr32_t mr108 = hash_to_mr32( &(fd_hash_t){{ 0xA8 }} );
  make_data_shred( shred_buf, 108UL, 0U, 0U, 8U,
                   (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE),
                   &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr108, 0, 0, now );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, self_ml, now, 8UL ) == 1UL );
  now += fd_repair_strat_eager_ns( e.strat, &e.self_pub );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, self_ml, &e.rnonce_ss, e.rng, now, 1UL ) == 31UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 31UL && (e.txs[ 0 ].dst_ip4 == p0->ip4 || e.txs[ 0 ].dst_ip4 == p1->ip4) );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  destroy_mleaders( self_ml, self_ml_mem );
  destroy_mleaders( ml, ml_mem );
  env_fini( &e );
}

static void
test_by_id_certificate_hints_and_fallback( void ) {
  FD_LOG_NOTICE(( "test_by_id_certificate_hints_and_fallback" ));

  test_env_t e;
  env_init( &e, 64UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 4U, 9980U );

  /* The certificate hints name slower peers than a regular pick would
     choose. */
  fd_pubkey_t              pk0 = make_pubkey( 1U );
  fd_pubkey_t              pk1 = make_pubkey( 2U );
  fd_pubkey_t              pk2 = make_pubkey( 3U );
  fd_pubkey_t              pk3 = make_pubkey( 4U );
  fd_repair_strat_peer_t * p0  = fd_repair_strat_query( e.strat, &pk0 );
  fd_repair_strat_peer_t * p1  = fd_repair_strat_query( e.strat, &pk1 );
  fd_repair_strat_peer_t * p2  = fd_repair_strat_query( e.strat, &pk2 );
  fd_repair_strat_peer_t * p3  = fd_repair_strat_query( e.strat, &pk3 );
  FD_TEST( p0 && p1 && p2 && p3 );
  measure_peer_rtt( e.strat, &pk0,  10000000L );
  measure_peer_rtt( e.strat, &pk1,  15000000L );
  measure_peer_rtt( e.strat, &pk2, 300000000L );
  measure_peer_rtt( e.strat, &pk3, 350000000L );

  uint s2     = fd_repair_strat_find_peer( e.strat, &pk2 );
  uint s3     = fd_repair_strat_find_peer( e.strat, &pk3 );
  uint epoch0 = fd_repair_strat_epoch_gen( e.strat );
  FD_TEST( s2 != UINT_MAX && s3 != UINT_MAX );

  long      now  = 120000000000L;
  fd_hash_t rbid = {{ 0x01 }};
  fd_mr32_t mr0  = hash_to_mr32( &rbid );

  /* Use hints for the first two attempts, then a regular staked hedge. */
  fd_mr32_t         bid101 = hash_to_mr32( &(fd_hash_t){{ 0xD1 }} );
  fd_repair_blk_t * blk101 = fd_repair_blk_notarized( e.repair, 101UL, &bid101 );
  FD_TEST( blk101 != NULL );
  uint hints2[ 2 ] = { s2, s3 };
  fd_repair_blk_set_hints( blk101, (ulong)epoch0, hints2, 2UL );

  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].dst_ip4 == p2->ip4 );
  clear_captures( &e );

  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].dst_ip4 == p3->ip4 );
  clear_captures( &e );

  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && (e.txs[ 0 ].dst_ip4 == p0->ip4 || e.txs[ 0 ].dst_ip4 == p1->ip4) );
  clear_captures( &e );
  fd_repair_blk_dead( e.repair, 101UL, &bid101, UINT_MAX );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );

  /* Spread FEC sets across hinted peers. */
  fd_mr32_t         bid102 = hash_to_mr32( &(fd_hash_t){{ 0xD2 }} );
  fd_repair_blk_t * blk102 = fd_repair_blk_notarized( e.repair, 102UL, &bid102 );
  FD_TEST( blk102 != NULL );
  FD_TEST( fd_repair_blk_parented( e.repair, 102UL, &bid102, 100UL, &mr0, 2U, now ) == NULL );
  fd_repair_blk_set_hints( blk102, (ulong)epoch0, hints2, 2UL );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL ) == 2UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 2UL );
  FD_TEST( e.txs[ 0 ].tag == FD_REPAIR_SERDE_TAG_FEC_SET_ROOT && e.txs[ 0 ].shred_idx == 0U  && e.txs[ 0 ].dst_ip4 == p2->ip4 );
  FD_TEST( e.txs[ 1 ].tag == FD_REPAIR_SERDE_TAG_FEC_SET_ROOT && e.txs[ 1 ].shred_idx == 32U && e.txs[ 1 ].dst_ip4 == p3->ip4 );
  clear_captures( &e );
  fd_repair_blk_dead( e.repair, 102UL, &bid102, UINT_MAX );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );

  /* Fall back when the hinted peers are banned or saturated. */
  p2->ban_ts  = now + 10000000000L;
  p3->out_cnt = FD_REPAIR_STRAT_INFLIGHT_MAX;
  fd_mr32_t         bid103 = hash_to_mr32( &(fd_hash_t){{ 0xD3 }} );
  fd_repair_blk_t * blk103 = fd_repair_blk_notarized( e.repair, 103UL, &bid103 );
  FD_TEST( blk103 != NULL );
  fd_repair_blk_set_hints( blk103, (ulong)epoch0, hints2, 2UL );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL ) == 1UL );

  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  uint first_ip = e.txs[ 0 ].dst_ip4;
  FD_TEST( e.tx_cnt == 1UL && (first_ip == p0->ip4 || first_ip == p1->ip4) );
  clear_captures( &e );

  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].dst_ip4 != first_ip && e.txs[ 0 ].dst_ip4 != p2->ip4 && e.txs[ 0 ].dst_ip4 != p3->ip4 );
  FD_TEST( p3->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX );
  clear_captures( &e );
  p2->ban_ts  = 0L;
  p3->out_cnt = 0U;
  fd_repair_blk_dead( e.repair, 103UL, &bid103, UINT_MAX );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );

  /* A single hint cannot override avoidance of the last peer. */
  fd_mr32_t         bid104 = hash_to_mr32( &(fd_hash_t){{ 0xD4 }} );
  fd_repair_blk_t * blk104 = fd_repair_blk_notarized( e.repair, 104UL, &bid104 );
  FD_TEST( blk104 != NULL );
  uint hint1[ 1 ] = { s2 };
  fd_repair_blk_set_hints( blk104, (ulong)epoch0, hint1, 1UL );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].dst_ip4 == p2->ip4 );
  clear_captures( &e );

  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && e.txs[ 0 ].dst_ip4 != p2->ip4 );
  clear_captures( &e );
  fd_repair_blk_dead( e.repair, 104UL, &bid104, UINT_MAX );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 8UL );

  /* Ignore hints from a previous epoch. */
  fd_mr32_t         bid105 = hash_to_mr32( &(fd_hash_t){{ 0xD5 }} );
  fd_repair_blk_t * blk105 = fd_repair_blk_notarized( e.repair, 105UL, &bid105 );
  FD_TEST( blk105 != NULL );
  fd_repair_blk_set_hints( blk105, (ulong)epoch0, hints2, 2UL );

  fd_stake_weight_t sw_next[ 4 ] = {
    { .key = pk0, .stake = 4000000UL },
    { .key = pk1, .stake = 3000000UL },
    { .key = pk2, .stake = 2000000UL },
    { .key = pk3, .stake = 1000000UL },
  };
  fd_repair_strat_epoch_advanced( e.strat, sw_next, 4UL );
  fd_repair_sched_on_epoch_advanced( e.sched, e.strat );
  FD_TEST( fd_repair_strat_epoch_gen( e.strat ) != epoch0 );

  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 1UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL && (e.txs[ 0 ].dst_ip4 == make_ip4( 1U ) || e.txs[ 0 ].dst_ip4 == make_ip4( 2U )) );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_no_peer_cooldown_prevents_heap_thrash( void ) {
  FD_LOG_NOTICE(( "test_no_peer_cooldown_prevents_heap_thrash" ));

  /* A reply can end the cooldown before its deadline. */
  test_env_t e;
  env_init( &e, 1024UL, 1024UL, 8UL, 16UL, 1024UL, 1024UL, 4UL, 128UL );
  fd_repair_strat_peer_t * p0 = add_staked_peers( &e, 1U, 2U, 10100U );
  fd_pubkey_t              pk1 = make_pubkey( 2U );
  fd_repair_strat_peer_t * p1  = fd_repair_strat_query( e.strat, &pk1 );
  FD_TEST( p0 && p1 );

  long const now    = 130000000000L;
  long const t_sent = now - 500000L;

  /* Keep a pending probe to answer during cooldown. */
  FD_TEST( fd_repair_sched_send_catchup_probe( e.sched, e.strat, &e.rnonce_ss,
                                               FD_REPAIR_TIMER_ORPHAN, 900UL, 0U, t_sent ) == 1 );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL );
  uint probe_nonce = e.txs[ 0 ].nonce;
  clear_captures( &e );

  /* Saturate all peers. */
  while( fd_repair_strat_pick_mode( e.strat, FD_REPAIR_STRAT_PICK_FIRST, now, ULONG_MAX, 0UL ) != NULL ) {}
  FD_TEST( p0->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX );
  FD_TEST( p1->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX );

  for( ulong s=0UL; s<500UL; s++ ) {
    fd_hash_t h = {{ 0xA0U, (uchar)(s & 0xFFU), (uchar)(s >> 8) }};
    fd_mr32_t m = hash_to_mr32( &h );
    FD_TEST( fd_repair_blk_notarized( e.repair, 101UL + s, &m ) != NULL );
  }
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 512UL ) == 500UL );
  FD_TEST( fd_repair_sched_timeout_pending( e.sched ) == 500UL );

  /* Call fire_due 1,000 times across [now, now + 1ms) with max_timers=8. */
  for( ulong i=0UL; i<1000UL; i++ ) {
    long ts = now + (long)i * 1000L;
    FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL,
                                       &e.rnonce_ss, e.rng, ts, 8UL ) == 0UL );
  }
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_no_peer_deferred == 1UL );
  FD_TEST( fd_repair_sched_no_peer_until( e.sched ) == now + FD_REPAIR_SCHED_NO_PEER_COOLDOWN_NS );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) == now + FD_REPAIR_SCHED_NO_PEER_COOLDOWN_NS );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  /* The reply frees a peer 100 us into the cooldown. */
  long const wake_ns = now + 100000L;
  FD_TEST( fd_repair_sched_on_shred_res( e.sched, e.repair, e.strat, &e.rnonce_ss,
                                         900UL, 0U, probe_nonce, NULL, wake_ns ) ==
           FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_SLOT_INDEX_IDX );
  FD_TEST( fd_repair_sched_no_peer_until( e.sched ) == 0L );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL,
                                     &e.rnonce_ss, e.rng, wake_ns, 8UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL );
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_no_peer_deferred == 2UL );
  FD_TEST( fd_repair_sched_no_peer_until( e.sched ) == wake_ns + FD_REPAIR_SCHED_NO_PEER_COOLDOWN_NS );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );
  clear_captures( &e );
  env_fini( &e );

  /* Repeat with retries that require a staked peer. */
  test_env_t e2;
  env_init( &e2, 256UL, 256UL, 8UL, 16UL, 256UL, 256UL, 2UL, 64UL );
  fd_repair_strat_peer_t * q0 = add_staked_peers( &e2, 1U, 1U, 10200U );
  FD_TEST( q0 != NULL );

  long const t0     = 140000000000L;
  long const t_exp  = t0 + FD_REPAIR_SCHED_PENDING_TTL_NS + 1000L;
  long const t_trig = t_exp - 100000L; /* 100us before expiry, inside 2ms cooldown */

  /* Fire each timer once so the next attempt requires a staked peer. */
  for( ulong s=0UL; s<20UL; s++ ) {
    fd_hash_t h = {{ 0xB0U, (uchar)s }};
    fd_mr32_t m = hash_to_mr32( &h );
    FD_TEST( fd_repair_blk_notarized( e2.repair, 101UL + s, &m ) != NULL );
  }
  FD_TEST( fd_repair_sched_discover( e2.sched, e2.repair, e2.strat, NULL, t0, 64UL ) == 20UL );
  FD_TEST( fd_repair_sched_fire_due( e2.sched, e2.repair, e2.strat, NULL,
                                     &e2.rnonce_ss, e2.rng, t0, 20UL ) == 20UL );
  drain_signs_and_events( &e2 );
  clear_captures( &e2 );

  while( fd_repair_strat_pick_mode( e2.strat, FD_REPAIR_STRAT_PICK_FIRST, t_trig, ULONG_MAX, 0UL ) != NULL ) {}
  FD_TEST( q0->out_cnt == FD_REPAIR_STRAT_INFLIGHT_MAX );

  /* All retries are due, but only one should be deferred during
     cooldown. */
  for( ulong i=0UL; i<1000UL; i++ ) {
    long ts = t_trig + (long)i * 50L;
    FD_TEST( fd_repair_sched_fire_due( e2.sched, e2.repair, e2.strat, NULL,
                                       &e2.rnonce_ss, e2.rng, ts, 8UL ) == 0UL );
  }
  FD_TEST( fd_repair_sched_metrics( e2.sched )->timeout_no_peer_deferred == 1UL );
  FD_TEST( fd_repair_sched_metrics( e2.sched )->timeout_no_staked_peer_deferred == 1UL );
  /* Pending expiry precedes the end of cooldown. */
  FD_TEST( fd_repair_sched_next_deadline( e2.sched ) == t0 + FD_REPAIR_SCHED_PENDING_TTL_NS );

  /* Expiring one request frees a staked peer. */
  FD_TEST( fd_repair_sched_expire_pending( e2.sched, e2.repair, e2.strat, t_exp, 1UL ) == 1UL );
  FD_TEST( fd_repair_sched_fire_due( e2.sched, e2.repair, e2.strat, NULL,
                                     &e2.rnonce_ss, e2.rng, t_exp, 8UL ) == 1UL );
  drain_signs_and_events( &e2 );
  FD_TEST( e2.tx_cnt == 1UL );
  clear_captures( &e2 );

  /* Without signing credits, leave timers and deferral counters intact. */
  ulong def_before = fd_repair_sched_metrics( e2.sched )->timeout_no_peer_deferred;
  fd_ed25519_sig_t   z   = {0};
  fd_repair_orphan_t r10 = { 500UL };
  uchar              wire[ FD_REPAIR_SER_MAX ];
  ulong              wsz = fd_repair_req_orphan_ser( &r10, z, &e2.self_pub, &q0->id_key, 100UL, 1U, wire );
  while( fd_repair_sched_has_sign_reserve( e2.sched ) ) {
    FD_TEST( fd_repair_sched_submit_req( e2.sched, wire, wsz, TEST_DST_IP4, q0->port_net, t_exp, NULL ) == FD_REPAIR_SIGN_OK );
  }
  FD_TEST( fd_repair_sched_fire_due( e2.sched, e2.repair, e2.strat, NULL,
                                     &e2.rnonce_ss, e2.rng, t_exp + FD_REPAIR_SCHED_NO_PEER_DELAY_NS + 1000L, 8UL ) == 0UL );
  FD_TEST( fd_repair_sched_metrics( e2.sched )->timeout_no_peer_deferred == def_before );
  FD_TEST( fd_repair_sched_verify( e2.sched, e2.repair ) == 0 );
  env_fini( &e2 );
}

static void
test_discover_skips_full_prq_in_o1( void ) {
  FD_LOG_NOTICE(( "test_discover_skips_full_prq_in_o1" ));

  test_env_t e;
  env_init( &e, 128UL, 256UL, 8UL, 16UL, 16UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 2U, 10300U );

  long      now  = 150000000000L;
  fd_hash_t rbid = {{ 0x01 }};
  uchar     shred_buf[ 1200 ];

  /* Each block needs two timers.  The queue holds sixteen. */
  for( ulong s=0UL; s<60UL; s++ ) {
    ulong     slot = 101UL + s;
    fd_hash_t h    = {{ 0xC0U, (uchar)s }};
    fd_mr32_t mr   = hash_to_mr32( &h );
    make_data_shred( shred_buf, slot, 0U, 0U, (ushort)(1UL + s), 0U, &rbid, 100UL, NULL, 0UL );
    fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr, 0, 0, now );
  }

  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 64UL ) > 0UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_EAGER ) == 16UL );
  ulong treap_cnt_before = fd_repair_treap_ele_cnt( e.repair->treaps[ FD_REPAIR_ROLE_EAGER ] );
  FD_TEST( treap_cnt_before >= 50UL );
  ulong paused_before = fd_repair_sched_metrics( e.sched )->timeout_queue_full_paused;
  FD_TEST( paused_before <= 1UL );

  /* A full queue leaves the treap and pause counter unchanged. */
  for( ulong i=0UL; i<1000UL; i++ ) {
    FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 64UL ) == 0UL );
  }
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_queue_full_paused == paused_before );
  FD_TEST( fd_repair_treap_ele_cnt( e.repair->treaps[ FD_REPAIR_ROLE_EAGER ] ) == treap_cnt_before );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  /* Notarized discovery is independent of eager capacity. */
  fd_mr32_t bid_notar = hash_to_mr32( &(fd_hash_t){{ 0xEE }} );
  FD_TEST( fd_repair_blk_notarized( e.repair, 170UL, &bid_notar ) != NULL );
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 64UL ) == 1UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_NOTAR ) == 1UL );
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_queue_full_paused == paused_before );

  /* Invalidate slot 101 to free two eager timers on the next poll. */
  fd_repair_slot_invalidated( e.repair, 101UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
  now += FD_REPAIR_STRAT_EAGER_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, NULL, &e.rnonce_ss, e.rng, now, 3UL );
  drain_signs_and_events( &e );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_EAGER ) == 14UL );

  /* Discovery can now queue the next block. */
  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, NULL, now, 64UL ) >= 1UL );
  FD_TEST( fd_repair_sched_timeout_pending_role( e.sched, FD_REPAIR_ROLE_EAGER ) == 16UL );
  FD_TEST( fd_repair_treap_ele_cnt( e.repair->treaps[ FD_REPAIR_ROLE_EAGER ] ) < treap_cnt_before );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  env_fini( &e );
}

static void
test_silent_probe_leader_first_fallback_and_unanswerable_expiry( void ) {
  FD_LOG_NOTICE(( "test_silent_probe_leader_first_fallback_and_unanswerable_expiry" ));

  test_env_t e;
  env_init( &e, 64UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 3U, 9980U );

  /* Peer 2 is the slow leader for slots 100 through 299. */
  fd_pubkey_t              pk0 = make_pubkey( 1U );
  fd_pubkey_t              pk1 = make_pubkey( 2U );
  fd_pubkey_t              pk2 = make_pubkey( 3U );
  fd_repair_strat_peer_t * p0  = fd_repair_strat_query( e.strat, &pk0 );
  fd_repair_strat_peer_t * p1  = fd_repair_strat_query( e.strat, &pk1 );
  fd_repair_strat_peer_t * p2  = fd_repair_strat_query( e.strat, &pk2 );
  FD_TEST( p0 != NULL );
  FD_TEST( p1 != NULL );
  FD_TEST( p2 != NULL );
  measure_peer_rtt( e.strat, &pk0,  10000000L );
  measure_peer_rtt( e.strat, &pk1,  15000000L );
  measure_peer_rtt( e.strat, &pk2, 300000000L );

  void * ml_mem = NULL;
  fd_multi_epoch_leaders_t * ml = create_single_leader_mleaders( &ml_mem, &pk2, 0UL, 100UL, 200UL );

  long now = 160000000000L;
  FD_TEST( fd_repair_sched_send_silent_probe( e.sched, e.strat, ml, &e.rnonce_ss, 105UL, 0U, now ) == 1 );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 == p2->ip4 );
  FD_TEST( e.txs[ 0 ].req_type_metric == FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_HIGHEST_WINDOW_INDEX_IDX );
  FD_TEST( p2->out_cnt == 1U );
  FD_TEST( fd_repair_blk_query_eager( e.repair, 105UL ) == NULL );
  FD_TEST( fd_repair_sched_request_in_flight( e.sched ) == 1UL );

  uchar const *             payload    = e.txs[ 0 ].wire;
  ulong                     payload_sz = e.txs[ 0 ].wire_sz;
  fd_repair_highest_shred_t hreq       = {0};
  fd_ed25519_sig_t          hsig       = {0};
  fd_pubkey_t               hsender    = {0};
  fd_pubkey_t               hrecip     = {0};
  ulong                     hts        = 0UL;
  uint                      hnonce     = 0U;
  FD_TEST( fd_repair_req_highest_window_index_de( payload, payload_sz, &hreq, hsig, &hsender, &hrecip, &hts, &hnonce ) == payload_sz );
  FD_TEST( hreq.slot == 105UL );
  FD_TEST( hreq.shred_idx == 0UL );
  FD_TEST( fd_pubkey_eq( &hrecip, &pk2 ) );

  /* An unanswered probe does not count against the leader. */
  clear_captures( &e );
  now += FD_REPAIR_SCHED_PENDING_TTL_NS + 1000L;
  FD_TEST( fd_repair_sched_expire_pending( e.sched, e.repair, e.strat, now, 8UL ) == 1UL );
  drain_signs_and_events( &e );
  FD_TEST( p2->out_cnt == 0U );
  FD_TEST( p2->expired_cnt == 0U );
  FD_TEST( p2->ban_ts == 0L );
  FD_TEST( e.event_cnt == 1UL );
  FD_TEST( e.events[ 0 ].outcome == FD_EVENT_REPAIR_REQUEST_OUTCOME_UNANSWERABLE );
  FD_TEST( e.events[ 0 ].ban == FD_EVENT_REPAIR_REQUEST_BAN_NONE );
  FD_TEST( fd_repair_blk_query_eager( e.repair, 105UL ) == NULL );

  /* Probes bypass a streak ban without clearing it. */
  clear_captures( &e );
  long streak_ban_ts = now + 10000000000L;
  p2->ban_ts = streak_ban_ts;
  FD_TEST( fd_repair_sched_send_silent_probe( e.sched, e.strat, ml, &e.rnonce_ss, 106UL, 0U, now ) == 1 );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 == p2->ip4 );
  FD_TEST( p2->ban_ts == streak_ban_ts );

  /* A bad-proof ban forces a regular pick. */
  clear_captures( &e );
  p2->bad_proof_ban_ts = now + 10000000000L;
  FD_TEST( fd_repair_sched_send_silent_probe( e.sched, e.strat, ml, &e.rnonce_ss, 107UL, 1U, now ) == 1 );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 1UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 != p2->ip4 );
  FD_TEST( e.txs[ 0 ].dst_ip4 == p0->ip4 || e.txs[ 0 ].dst_ip4 == p1->ip4 );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  destroy_mleaders( ml, ml_mem );
  env_fini( &e );
}

static void
test_silent_probe_reply_zero_grace_and_leader_first( void ) {
  FD_LOG_NOTICE(( "test_silent_probe_reply_zero_grace_and_leader_first" ));

  test_env_t e;
  env_init( &e, 64UL, 128UL, 8UL, 16UL, 32UL, 64UL, 2UL, 64UL );
  add_staked_peers( &e, 1U, 3U, 9990U );

  fd_pubkey_t              pk0 = make_pubkey( 1U );
  fd_pubkey_t              pk1 = make_pubkey( 2U );
  fd_pubkey_t              pk2 = make_pubkey( 3U );
  fd_repair_strat_peer_t * p0  = fd_repair_strat_query( e.strat, &pk0 );
  fd_repair_strat_peer_t * p1  = fd_repair_strat_query( e.strat, &pk1 );
  fd_repair_strat_peer_t * p2  = fd_repair_strat_query( e.strat, &pk2 );
  FD_TEST( p0 != NULL );
  FD_TEST( p1 != NULL );
  FD_TEST( p2 != NULL );
  measure_peer_rtt( e.strat, &pk0,  10000000L );
  measure_peer_rtt( e.strat, &pk1,  15000000L );
  measure_peer_rtt( e.strat, &pk2, 300000000L );

  void * ml_mem = NULL;
  fd_multi_epoch_leaders_t * ml = create_single_leader_mleaders( &ml_mem, &pk2, 0UL, 100UL, 200UL );

  long      now  = 170000000000L;
  fd_hash_t rbid = {{ 0x01 }};
  uchar     shred_buf[ 1200 ];

  /* The probe reply supplies the last shred of an unknown slot. */
  fd_mr32_t mr105 = hash_to_mr32( &(fd_hash_t){{ 0xB5 }} );
  make_data_shred( shred_buf, 105UL, 31U, 0U, 5U,
                   (uchar)(FD_SHRED_DATA_FLAG_DATA_COMPLETE | FD_SHRED_DATA_FLAG_SLOT_COMPLETE),
                   NULL, 0UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr105, 0, 1, now );

  fd_repair_blk_t * blk105 = fd_repair_blk_query_eager( e.repair, 105UL );
  FD_TEST( blk105 != NULL );
  FD_TEST( blk105->is_catchup == 0U );
  FD_TEST( blk105->eager_ts == 0L );
  FD_TEST( blk105->rcvd_fec_cnt == 1U );

  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, ml, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) == now );

  /* The first request goes to the leader without a grace period. */
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 1UL ) == 31UL );
  drain_signs_and_events( &e );
  FD_TEST( fd_repair_sched_metrics( e.sched )->timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_TURBINE_ACTIVE_IDX ] == 0UL );
  FD_TEST( e.tx_cnt == 31UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 == p2->ip4 );
  clear_captures( &e );

  /* Hedge away from the leader. */
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 1UL ) == 31UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 31UL );
  FD_TEST( e.txs[ 0 ].dst_ip4 != p2->ip4 );
  FD_TEST( e.txs[ 0 ].dst_ip4 == p0->ip4 || e.txs[ 0 ].dst_ip4 == p1->ip4 );
  clear_captures( &e );

  /* Without a final shred, request both the missing shreds and the next
     window from the leader. */
  fd_repair_slot_invalidated( e.repair, 105UL, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
  now += FD_REPAIR_STRAT_HEDGE_MAX_NS + 1000L;
  (void)fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 8UL );

  fd_mr32_t mr106 = hash_to_mr32( &(fd_hash_t){{ 0xB6 }} );
  make_data_shred( shred_buf, 106UL, 0U, 0U, 6U, 0U, &rbid, 100UL, NULL, 0UL );
  fd_repair_shred_insert( e.repair, (fd_shred_t const *)shred_buf, &mr106, 0, 1, now );

  FD_TEST( fd_repair_sched_discover( e.sched, e.repair, e.strat, ml, now, 8UL ) == 1UL );
  FD_TEST( fd_repair_sched_next_deadline( e.sched ) == now );
  FD_TEST( fd_repair_sched_fire_due( e.sched, e.repair, e.strat, ml, &e.rnonce_ss, e.rng, now, 8UL ) == 32UL );
  drain_signs_and_events( &e );
  FD_TEST( e.tx_cnt == 32UL );

  ulong highest_cnt = 0UL;
  ulong window_cnt  = 0UL;
  for( ulong i=0UL; i<e.tx_cnt; i++ ) {
    FD_TEST( e.txs[ i ].dst_ip4 == p2->ip4 );
    if( e.txs[ i ].req_type_metric == FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_HIGHEST_WINDOW_INDEX_IDX ) {
      highest_cnt++;
      uchar const *             pl   = e.txs[ i ].wire;
      ulong                     plsz = e.txs[ i ].wire_sz;
      fd_repair_highest_shred_t hr   = {0};
      fd_ed25519_sig_t          hs   = {0};
      fd_pubkey_t               snd  = {0};
      fd_pubkey_t               rcp  = {0};
      ulong                     ts   = 0UL;
      uint                      nc   = 0U;
      FD_TEST( fd_repair_req_highest_window_index_de( pl, plsz, &hr, hs, &snd, &rcp, &ts, &nc ) == plsz );
      FD_TEST( hr.slot == 106UL );
      FD_TEST( hr.shred_idx == 32UL );
    } else if( e.txs[ i ].req_type_metric == FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_IDX ) {
      window_cnt++;
    }
  }
  FD_TEST( highest_cnt == 1UL );
  FD_TEST( window_cnt == 31UL );
  FD_TEST( fd_repair_sched_verify( e.sched, e.repair ) == 0 );

  destroy_mleaders( ml, ml_mem );
  env_fini( &e );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_lifecycle_and_next_deadline();
  test_all_seven_wire_types_keyguard_and_ed25519();
  test_per_sign_tile_credit_routing_and_pong_reserve();
  test_two_phase_keyswitch_drain_and_strat_rewarm();
  test_rx_parse_tag0_disambiguation_ip_opts_l2_pad_and_odd_align();
  test_role_priority_and_queue_pause();
  test_zero_ms_fec_set_root_to_window_index_for_block_id();
  test_timer_flag_bijection_across_cancel_upgrade_and_eviction();
  test_fully_buffered_orphan();
  test_bitmasked_pending_equivocation_and_orphan_matching();
  test_multihomed_valid_proof_vs_off_path_spoof_non_ban();
  test_deferrals_escape_bans_expiry_and_pool_eviction();
  test_epoch_advanced_slot_remap();
  test_randomized_2500_steps_invariants();
  test_turbine_deferral_streak_ban_superseded_and_gen_wrap();
  test_catchup_skips_grace_and_leader_hint();
  test_leader_hint_fallback_and_hedge();
  test_by_id_certificate_hints_and_fallback();
  test_no_peer_cooldown_prevents_heap_thrash();
  test_discover_skips_full_prq_in_o1();
  test_silent_probe_leader_first_fallback_and_unanswerable_expiry();
  test_silent_probe_reply_zero_grace_and_leader_first();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
