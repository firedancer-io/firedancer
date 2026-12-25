#if !FD_HAS_HOSTED
#error "This target requires FD_HAS_HOSTED"
#endif

#include <assert.h>
#include <stdlib.h>

#include "../../util/fd_util.h"
#include "../../util/sanitize/fd_fuzz.h"
#include "../../util/net/fd_net_headers.h"
#include "fd_repair.h"
#include "fd_repair_strat.h"
#include "fd_repair_sched.h"
#include "fd_repair_serde.h"

#define FUZZ_PEER_MAX       (64UL)
#define FUZZ_SLOT_MAX       (32UL)
#define FUZZ_FEC_MAX        (256UL)
#define FUZZ_FEC_BLK_MAX    (16UL)
#define FUZZ_TIMER_PER_ROLE (64UL)
#define FUZZ_PEND_MAX       (64UL)
#define FUZZ_SIGN_TILES     (2UL)
#define FUZZ_SIGN_DEPTH     (32UL)

static uchar * fuzz_strat_mem;
static uchar * fuzz_repair_mem;
static uchar * fuzz_sched_mem;

static fd_repair_strat_t * fuzz_strat;
static fd_repair_t *       fuzz_repair;
static fd_repair_sched_t * fuzz_sched;
static fd_rnonce_ss_t      fuzz_rnonce_ss[1];
static fd_rng_t            fuzz_rng[1];
static fd_sha512_t         fuzz_sha512[1];

static fd_pubkey_t const fuzz_self_pk = {{ 0x11, 0x22, 0x33, 0x44 }};
static fd_pubkey_t const fuzz_peer_pk = {{ 0xAA, 0xBB, 0xCC, 0xDD }};
static fd_hash_t   const fuzz_bid     = {{ 0x55, 0x66, 0x77, 0x88 }};
static uint        const fuzz_peer_ip = 0x0A000002U;
static ushort      const fuzz_peer_pt = 0x2329U;

static void
fuzz_reset( void ) {
  fd_rng_join( fd_rng_new( fuzz_rng, 0xF022UL, 0UL ) );
  for( ulong i=0UL; i<sizeof(fuzz_rnonce_ss->bytes); i++ ) {
    fuzz_rnonce_ss->bytes[ i ] = fd_rng_uchar( fuzz_rng );
  }

  fuzz_strat  = fd_repair_strat_join( fd_repair_strat_new( fuzz_strat_mem, FUZZ_PEER_MAX, 1UL, &fuzz_self_pk, 1 ) );
  fuzz_repair = fd_repair_join( fd_repair_new( fuzz_repair_mem, FUZZ_SLOT_MAX, FUZZ_FEC_MAX, FUZZ_FEC_BLK_MAX, 2UL ) );
  fuzz_sched  = fd_repair_sched_join( fd_repair_sched_new( fuzz_sched_mem, FUZZ_TIMER_PER_ROLE, FUZZ_PEND_MAX,
                                                           FUZZ_SIGN_TILES, FUZZ_SIGN_DEPTH, &fuzz_self_pk, 8701, 3UL ) );
  assert( fuzz_strat  );
  assert( fuzz_repair );
  assert( fuzz_sched  );

  fd_stake_weight_t stakes[ 1 ];
  stakes[ 0 ].key   = fuzz_peer_pk;
  stakes[ 0 ].stake = 1000000UL;
  fd_repair_strat_epoch_advanced( fuzz_strat, stakes, 1UL );
  fd_repair_strat_set_shred_version( fuzz_strat, 1U );

  fd_repair_strat_peer_t * p = fd_repair_strat_contact_info_set( fuzz_strat, &fuzz_peer_pk, fuzz_peer_ip, fuzz_peer_pt, 1U );
  assert( p );
  fd_repair_strat_arm_ping( p, 1000000000L );

  fd_mr32_t root_mr = {{ 0x01 }};
  fd_repair_init( fuzz_repair, 10UL, &root_mr, 1 );
}

int
LLVMFuzzerInitialize( int *    argc,
                      char *** argv ) {
  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );
  fd_boot( argc, argv );
  atexit( fd_halt );
  fd_log_level_core_set( 3 ); /* crash on warning log */

  fd_sha512_new( fuzz_sha512 );

  ulong strat_fp  = fd_repair_strat_footprint( FUZZ_PEER_MAX );
  ulong repair_fp = fd_repair_footprint( FUZZ_SLOT_MAX, FUZZ_FEC_MAX, FUZZ_FEC_BLK_MAX );
  ulong sched_fp  = fd_repair_sched_footprint( FUZZ_TIMER_PER_ROLE, FUZZ_PEND_MAX, FUZZ_SIGN_TILES, FUZZ_SIGN_DEPTH );

  fuzz_strat_mem  = aligned_alloc( fd_repair_strat_align(),  fd_ulong_align_up( strat_fp,  fd_repair_strat_align()  ) );
  fuzz_repair_mem = aligned_alloc( fd_repair_align(),        fd_ulong_align_up( repair_fp, fd_repair_align()        ) );
  fuzz_sched_mem  = aligned_alloc( fd_repair_sched_align(),  fd_ulong_align_up( sched_fp,  fd_repair_sched_align()  ) );
  assert( fuzz_strat_mem  );
  assert( fuzz_repair_mem );
  assert( fuzz_sched_mem  );

  fuzz_reset();
  return 0;
}

static void
drain_sign_dispatches( void ) {
  fd_repair_sign_dispatch_t disp;
  uchar                     sig[ FD_ED25519_SIG_SZ ] = {0};
  uchar                     pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
  fd_repair_sign_tx_t       tx;
  while( fd_repair_sched_pop_sign( fuzz_sched, &disp ) ) {
    int rc = fd_repair_sched_complete_sign( fuzz_sched, disp.sign_tile_idx, disp.frag_sig,
                                            sig, sizeof(sig), pkt, sizeof(pkt), &tx );
    assert( rc == FD_REPAIR_SIGN_OK );
  }
}

static void
exercise_rx_msg( fd_repair_rx_msg_t const * rx,
                 uchar const *              payload,
                 long                       now_ns ) {
  fd_repair_strat_peer_t * peer = fd_repair_strat_query( fuzz_strat, &fuzz_peer_pk );
  if( peer ) {
    peer->ban_ts     = 0L;
    peer->ping_ts    = now_ns;
    peer->ping_armed = 1U;
  }

  switch( rx->kind ) {
  case FD_REPAIR_RX_KIND_PING:
  case FD_REPAIR_RX_KIND_BLOCK_ID_PING: {
    assert( rx->payload_sz == FD_REPAIR_PING_DE_SZ );
    fd_hash_t token;
    int vrc = fd_repair_strat_validate_ping( fuzz_strat, payload, rx->payload_sz,
                                             rx->src_ip4, rx->src_port_net,
                                             now_ns, 1, fuzz_sha512, &token );
    assert( vrc == FD_REPAIR_STRAT_PING_OK ||
            (vrc >= 0 && (ulong)vrc < FD_METRICS_ENUM_PING_REJECT_REASON_CNT) );
    FD_FUZZ_MUST_BE_COVERED;
    break;
  }

  case FD_REPAIR_RX_KIND_PARENT_FEC_SET_COUNT: {
    assert( rx->payload_sz != FD_REPAIR_PING_DE_SZ );
    assert( rx->parent_fec.proof_sz <= FD_REPAIR_PROOF_MAX );
    (void)fd_repair_res_parent_fec_set_count_verify( rx->parent_fec.fec_set_cnt,
                                                     rx->parent_fec.parent_slot,
                                                     &rx->parent_fec.parent_block_id,
                                                     rx->parent_fec.proof,
                                                     rx->parent_fec.proof_sz,
                                                     &fuzz_bid );
    (void)fd_repair_sched_on_parent_fec_res( fuzz_sched, fuzz_repair, fuzz_strat,
                                             rx, now_ns, now_ns );
    FD_FUZZ_MUST_BE_COVERED;
    break;
  }

  case FD_REPAIR_RX_KIND_FEC_SET_ROOT: {
    assert( rx->fec_root.proof_sz <= FD_REPAIR_PROOF_MAX );
    (void)fd_repair_res_fec_set_root_verify( rx->fec_root.fec_set_root,
                                             rx->fec_root.proof,
                                             rx->fec_root.proof_sz,
                                             &fuzz_bid,
                                             0U, 4U );
    (void)fd_repair_sched_on_fec_root_res( fuzz_sched, fuzz_repair, fuzz_strat,
                                           rx, now_ns, now_ns );
    FD_FUZZ_MUST_BE_COVERED;
    break;
  }

  default:
    assert( 0 );
  }
}

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         data_sz ) {
  if( !data_sz ) return 0;
  fuzz_reset();

  long const now_ns = 1000000000L;
  uint       mode   = data[ 0 ] & 3U;
  fd_repair_rx_msg_t rx[1];

  /* Mode 0 & 1: raw L2/L3/L4 frame (even-aligned vs odd-aligned pointer). */
  if( mode < 2U ) {
    uchar raw_buf[ FD_REPAIR_NET_FRAME_MAX + 8UL ] __attribute__((aligned(8)));
    uchar * frame_ptr = (mode == 1U) ? (raw_buf + 1UL) : raw_buf;
    ulong   frame_sz  = data_sz - 1UL;
    if( frame_sz > FD_REPAIR_NET_FRAME_MAX ) frame_sz = FD_REPAIR_NET_FRAME_MAX;
    if( frame_sz ) fd_memcpy( frame_ptr, data + 1UL, frame_sz );

    int rc = fd_repair_rx_parse( frame_ptr, frame_sz, rx );
    if( rc == FD_REPAIR_RX_OK ) {
      uchar aligned_copy[ FD_REPAIR_NET_FRAME_MAX ] __attribute__((aligned(8)));
      fd_memcpy( aligned_copy, frame_ptr, frame_sz );
      uchar * stripped_pl = NULL;
      ulong   stripped_sz = 0UL;
      assert( fd_ip4_udp_hdr_strip( aligned_copy, frame_sz, &stripped_pl, &stripped_sz, NULL, NULL, NULL ) );
      assert( stripped_sz == rx->payload_sz );
      exercise_rx_msg( rx, stripped_pl, now_ns );
    } else {
      FD_FUZZ_MUST_BE_COVERED;
    }
    return 0;
  }

  /* Mode 2 & 3: valid Eth+IPv4+UDP frame; Mode 3 seeds a live pending meta request. */
  uchar payload_buf[ FD_REPAIR_RES_DE_MAX ];
  ulong payload_sz = data_sz - 1UL;
  if( payload_sz > FD_REPAIR_RES_DE_MAX ) payload_sz = FD_REPAIR_RES_DE_MAX;
  if( payload_sz ) fd_memcpy( payload_buf, data + 1UL, payload_sz );

  uint   src_ip4 = fuzz_peer_ip;
  ushort src_pt  = fuzz_peer_pt;

  if( mode == 3U && payload_sz >= 8UL ) {
    fd_repair_strat_peer_t * peer = fd_repair_strat_query( fuzz_strat, &fuzz_peer_pk );
    if( peer ) peer->ban_ts = 0L;

    fd_mr32_t bid_mr;
    fd_memcpy( bid_mr.uc, fuzz_bid.uc, 32UL );
    (void)fd_repair_blk_notarized( fuzz_repair, 12UL, &bid_mr );
    if( data[ 0 ] & 8U ) { /* parent known, request FEC set roots */
      (void)fd_repair_blk_parented( fuzz_repair, 12UL, &bid_mr, 10UL, &fuzz_repair->root_dmr, 4U, now_ns );
    }
    (void)fd_repair_sched_discover( fuzz_sched, fuzz_repair, fuzz_strat, NULL, now_ns, 4UL );
    (void)fd_repair_sched_fire_due( fuzz_sched, fuzz_repair, fuzz_strat, NULL, fuzz_rnonce_ss, fuzz_rng, now_ns, 4UL );

    fd_repair_sign_dispatch_t disp;
    uint        live_nonce = 0U;
    int         have_nonce = 0;
    ulong const hdr_sz     = FD_REPAIR_HEADER_SER_SZ - FD_ED25519_SIG_SZ;
    while( fd_repair_sched_pop_sign( fuzz_sched, &disp ) ) {
      if( disp.sign_type == FD_KEYGUARD_SIGN_TYPE_ED25519 && disp.preimage_sz >= hdr_sz ) {
        live_nonce = FD_LOAD( uint, disp.preimage + hdr_sz - sizeof(uint) );
        have_nonce = 1;
      }
      uchar               sig[ FD_ED25519_SIG_SZ ] = {0};
      uchar               pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
      fd_repair_sign_tx_t tx;
      (void)fd_repair_sched_complete_sign( fuzz_sched, disp.sign_tile_idx, disp.frag_sig,
                                           sig, sizeof(sig), pkt, sizeof(pkt), &tx );
    }
    if( have_nonce ) {
      FD_STORE( uint, payload_buf + payload_sz - sizeof(uint), live_nonce );
    }
    if( data[ 0 ] & 4U ) src_ip4 ^= 0x01000000U; /* also fuzz off-path spoofed IP */
    assert( fd_repair_sched_verify( fuzz_sched, fuzz_repair ) == 0 );
  }

  uchar frame_buf[ sizeof(fd_ip4_udp_hdrs_t) + FD_REPAIR_RES_DE_MAX ];
  fd_ip4_udp_hdrs_t * hdr = (fd_ip4_udp_hdrs_t *)frame_buf;
  fd_ip4_udp_hdr_init( hdr, payload_sz, src_ip4, fd_ushort_bswap( src_pt ) );
  hdr->ip4->daddr       = 0x0A000001U;
  hdr->ip4->net_tot_len = fd_ushort_bswap( (ushort)(payload_sz + sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t)) );
  hdr->ip4->check       = 0U;
  hdr->ip4->check       = fd_ip4_hdr_check_fast( hdr->ip4 );
  hdr->udp->net_sport   = src_pt;
  hdr->udp->net_dport   = fd_ushort_bswap( 8701 );
  hdr->udp->net_len     = fd_ushort_bswap( (ushort)(payload_sz + sizeof(fd_udp_hdr_t)) );
  hdr->udp->check       = 0U;
  if( payload_sz ) fd_memcpy( frame_buf + sizeof(fd_ip4_udp_hdrs_t), payload_buf, payload_sz );

  ulong frame_sz = sizeof(fd_ip4_udp_hdrs_t) + payload_sz;
  int rc = fd_repair_rx_parse( frame_buf, frame_sz, rx );
  if( rc == FD_REPAIR_RX_OK ) {
    assert( rx->src_ip4      == src_ip4 );
    assert( rx->src_port_net == src_pt );
    assert( rx->payload_sz   == payload_sz );
    exercise_rx_msg( rx, payload_buf, now_ns );
    drain_sign_dispatches();
  } else {
    int prc = fd_repair_rx_parse_payload( payload_buf, payload_sz, rx );
    assert( prc == rc );
    FD_FUZZ_MUST_BE_COVERED;
  }

  return 0;
}
