#ifndef HEADER_fd_src_discof_failover_test_failover_tile_h
#define HEADER_fd_src_discof_failover_test_failover_tile_h

#include "fd_failover_channel.c"
#include "fd_failover_tile.c"
#include "test_failover_tls.h"
#include "../../ballet/ed25519/fd_ed25519.h"

#include <fcntl.h>

#define OWN_GOSSIP_ADDR FD_IP4_ADDR(10,0,0,1)
#define OWN_GOSSIP_PORT ((ushort)8001)

static fd_frag_meta_t    pub_mcache[ 8 ];
static ulong             pub_cr_avail;
static ulong             pub_min_cr_avail;
static int               pub_reliable;
static fd_stem_context_t stem[ 1 ];
static uchar             bus_mem[ 8192 ] __attribute__((aligned(128)));

static void
stem_init( void ) {
  static fd_frag_meta_t * mcaches[ 1 ];
  static ulong            seqs[ 1 ];
  static ulong            depths[ 1 ];
  mcaches[ 0 ]     = pub_mcache;
  seqs[ 0 ]        = 0UL;
  depths[ 0 ]      = 8UL;
  pub_cr_avail     = 64UL;
  pub_min_cr_avail = 64UL;
  pub_reliable     = 0;
  *stem = (fd_stem_context_t){
    .mcaches = mcaches, .seqs = seqs, .depths = depths,
    .cr_avail = &pub_cr_avail, .min_cr_avail = &pub_min_cr_avail,
    .cr_decrement_amount = 1UL, .out_reliable = &pub_reliable,
  };
}

static uchar                  ch_mem[ 32UL<<20 ] __attribute__((aligned(128)));
static fd_failover_tile_ctx_t ctl[ 1 ];

#define OUR_BOOT_ID (1000UL)

static fd_failover_tile_ctx_t *
controller_init( int holds ) {
  stem_init();
  fd_failover_tile_ctx_t * ctx = ctl;
  fd_memset( ctx, 0, sizeof(fd_failover_tile_ctx_t) );
  ctx->hello.version = FD_FAILOVER_VERSION_DEFAULT;
  ctx->hello.holds   = (uchar)holds;
  ctx->hello.mode    = (uchar)FD_FAILOVER_MODE_ALPENGLOW;
  ctx->hello.boot_id = OUR_BOOT_ID;
  fd_memset( ctx->spare_pubkey,        0x11, 32UL );
  fd_memset( ctx->hello.staked_pubkey, 0x5A, 32UL );
  fd_memcpy( ctx->installed, holds ? ctx->hello.staked_pubkey : ctx->spare_pubkey, 32UL );
  ctx->replay_slot           = 100UL;
  ctx->root_slot             = 90UL;
  ctx->last_vote_slot        = 99UL;
  ctx->id_switch.pending_key = FD_FAILOVER_SWITCH_KEY_CNT;
  ctx->deadline_slot         = FD_FAILOVER_SLOT_NULL;
  ctx->peer_floor            = FD_FAILOVER_SLOT_NULL;
  ctx->peer_leader_slot      = FD_FAILOVER_SLOT_NULL;
  ctx->peer_vote_bound       = FD_FAILOVER_SLOT_NULL;
  ctx->own_floor             = FD_FAILOVER_SLOT_NULL;
  ctx->adopt_anchor          = FD_FAILOVER_SLOT_NULL;
  ctx->empty_vote_after      = FD_FAILOVER_SLOT_NULL;
  ctx->hist_seen_seq         = ULONG_MAX;
  ctx->handoff_base          = 5000UL;
  ctx->gossip_in_idx         = ULONG_MAX;
  ctx->hist_in_idx           = ULONG_MAX;
  ctx->admin_in_idx          = ULONG_MAX;
  ctx->adopt_in_idx          = ULONG_MAX;
  ctx->admin_out_idx         = 0UL;
  ctx->admin_out_mem         = (fd_wksp_t *)bus_mem;
  ctx->adopt_out_idx         = 0UL;
  ctx->adopt_out_mem         = (fd_wksp_t *)bus_mem;
  ctx->own_gossip.addr       = OWN_GOSSIP_ADDR;
  ctx->own_gossip.port       = fd_ushort_bswap( OWN_GOSSIP_PORT );
  ctx->channel               = fd_failover_channel_join( fd_failover_channel_new( ch_mem ) );
  FD_TEST( ctx->channel );
  ctx->channel->self_hello = ctx->hello;
  ctx->session.state       = fd_failover_channel_state( ctx->channel );
  return ctx;
}

static void
make_history( fd_votor_hist_t * hist,
              ulong             tip ) {
  *hist = (fd_votor_hist_t){ .anchor=tip, .last_leader_slot=FD_FAILOVER_SLOT_NULL, .vote_bound=FD_FAILOVER_SLOT_NULL,
                             .rec_cnt=1UL, .rec={{ .slot=tip, .flags=FD_VOTOR_HIST_FLAG_VOTED }} };
}

static void
switch_ok( fd_failover_tile_ctx_t * ctx,
           ulong                    watermark ) {
  ctx->id_switch.result.result            = FD_FAILOVER_SWITCH_OK;
  ctx->id_switch.result.history_watermark = watermark;
  FD_TEST( on_switch_resp_msg( ctx, ctx->id_switch.request_id ) );
}

#endif
