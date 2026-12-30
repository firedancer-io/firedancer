#include "test_failover_tile.h"

static int fake_peer_fd = -1;

static void
controller_fini( fd_failover_tile_ctx_t * ctx ) {
  fd_failover_channel_fini( ctx->channel );
  if( fake_peer_fd!=-1 ) close( fake_peer_fd );
  fake_peer_fd = -1;
}

static void
pair_auth( fd_failover_tile_ctx_t * ctx,
           ulong                    boot_id,
           ulong                    peer_holds,
           ushort                   auth,
           long                     now ) {
  fd_failover_channel_t * ch = ctx->channel;
  struct candidate *      c  = &ch->candidates[ ADMITTED_IDX ];
  struct session *        s  = &ch->sessions[ ADMITTED_IDX ];
  if( c->fd==-1 ) {
    int sv[ 2 ];
    FD_TEST( !socketpair( AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, sv ) );
    fd_memset( c, 0, sizeof(*c) );
    c->fd      = sv[ 0 ];
    c->session = (int)ADMITTED_IDX;
    c->phase   = PHASE_READY;
    s->owner   = (int)ADMITTED_IDX;
    s->tls.fd  = sv[ 0 ];
    s->tls.conn.hs.base.state = FD_TLS_HS_CONNECTED;
    s->tls.paired = 1;
    c->local_hello = ctx->hello;
    ch->live++;
    fake_peer_fd = sv[ 1 ];
  }
  ch->paired_idx         = (int)ADMITTED_IDX;
  c->auth                = auth;
  ch->peer_hello.version = ctx->hello.version;
  ch->peer_hello.boot_id = boot_id;
  ch->peer_hello.holds   = (uchar)peer_holds;
  ch->generation++;
  fd_keepalive_init( ch->keepalive, ch->rng, FD_FAILOVER_CHANNEL_KEEPALIVE_NANOS, FD_FAILOVER_CHANNEL_IDLE_NANOS, now );
  fd_keepalive_rx( ch->keepalive, now );
  ch->paired_at = now;
  sync_session( ctx );
}

static void
pair( fd_failover_tile_ctx_t * ctx,
      ulong                    boot_id,
      ulong                    peer_holds,
      long                     now ) {
  pair_auth( ctx, boot_id, peer_holds, FD_FAILOVER_AUTH_ED25519, now );
}

/* Ends the paired session; the next pair() is a new session. */
static void
unpair_session( fd_failover_tile_ctx_t * ctx ) {
  fd_failover_channel_t * ch = ctx->channel;
  ch->paired_idx = -1;
  fd_memset( &ch->peer_hello, 0, sizeof(ch->peer_hello) );
  ch->generation++;
  sync_session( ctx );
}

/* A serialized history of rec_cnt notar votes ending at tip, as the
   machine running the identity hands it over. */
static void
make_peer_history( fd_failover_history_t * history,
                   ulong                   anchor,
                   ulong                   tip,
                   ulong                   rec_cnt ) {
  static fd_votor_hist_t hist;
  fd_memset( &hist, 0, sizeof(hist) );
  hist.anchor           = anchor;
  hist.last_leader_slot = tip-3UL;
  hist.rec_cnt          = rec_cnt;
  for( ulong i=0UL; i<rec_cnt; i++ ) {
    hist.rec[ i ].slot  = tip-rec_cnt+1UL+i;
    hist.rec[ i ].flags = FD_VOTOR_HIST_FLAG_VOTED|FD_VOTOR_HIST_FLAG_VOTED_NOTAR;
    fd_memset( &hist.rec[ i ].notar_hash, (int)(0x10UL+i), sizeof(fd_block_hash_t) );
  }
  FD_TEST( !fd_votor_hist_ser( &hist, history->state, sizeof(history->state), &history->sz ) );
  history->valid = 1;
  history->tip   = tip;
}

static void
deliver( fd_failover_tile_ctx_t * ctx,
         ushort                   type,
         void const *             payload,
         ulong                    payload_sz ) {
  fd_memcpy( ctx->rx, payload, payload_sz );
  handle_control( ctx, type, payload_sz, 1000L );
}

static void
deliver_ack( fd_failover_tile_ctx_t * ctx,
             ulong                    handoff_id ) {
  uchar payload[ sizeof(fd_failover_promote_ack_t) ];
  deliver( ctx, (ushort)FD_FAILOVER_MSG_PROMOTE_ACK, payload, fd_failover_promote_ack_encode( payload, handoff_id ) );
}

static fd_failover_demoted_t
pending_demoted( fd_failover_tile_ctx_t const * ctx ) {
  FD_TEST( ctx->tx.valid && ctx->tx.type==(ushort)FD_FAILOVER_MSG_DEMOTED );
  fd_failover_demoted_t demoted;
  FD_TEST( fd_failover_demoted_decode( &demoted, ctx->tx.payload, ctx->tx.sz ) );
  return demoted;
}

static ulong
operator_cmd( fd_failover_tile_ctx_t * ctx,
              ulong                    cmd,
              uint                     addr,
              ushort                   port );

static ulong
operator_promote( fd_failover_tile_ctx_t * ctx,
                  ulong                    flags,
                  long                     now );

static void
test_handoff( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  make_history( &ctx->current_history, 99UL );
  fd_failover_handoff_request_t req = { .handoff_id=42UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=99UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( holds_identity( ctx ) && ctx->action==FD_FAILOVER_ACTION_DEMOTE_SWITCH );
  FD_TEST( ctx->handoff.target.auth==FD_FAILOVER_AUTH_ED25519 );
  step_controller( ctx, stem );
  FD_TEST( ctx->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_JUNK && !ctx->tx.valid );
  switch_ok( ctx, 0UL );
  step_controller( ctx, stem );
  FD_TEST( !ctx->hello.holds && fd_memeq( ctx->installed, ctx->spare_pubkey, 32UL ) );
  fd_failover_demoted_t demoted = pending_demoted( ctx );
  FD_TEST( demoted.handoff_id==42UL && demoted.mode==FD_FAILOVER_MODE_ALPENGLOW && demoted.last_vote_slot==99UL );
  ctx->tx.valid         = 0;
  ctx->handoff.delivery = FD_FAILOVER_DELIVERY_SENT;
/* Until the taker responds, this machine has handed the identity off */
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_WAIT_ACK );
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CONTROL_RESULT_HANDED_OFF );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_WAIT_ACK && ctx->handoff.delivery==FD_FAILOVER_DELIVERY_SENT );
  ctx->holder_seen_at = 0L;
  unpair_session( ctx );
  pair( ctx, 77UL, 0, 1001L );
  ctx->handoff.target.auth = USHORT_MAX;
  deliver_ack( ctx, 42UL );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_WAIT_ACK && !ctx->holder_seen_at );
  ctx->handoff.target.auth = FD_FAILOVER_AUTH_ED25519;
  deliver_ack( ctx, 42UL );
  FD_TEST( ctx->handoff.result==FD_FAILOVER_HANDOFF_TAKEN );
  /* The taker's ACK is a sign of life: a takeover right after it is refused. */
  FD_TEST( ctx->holder_seen_at>0L );
  ctx->target_since = 0L;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, ctx->holder_seen_at+1L )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  controller_fini( ctx );

  ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  make_history( &ctx->current_history, 99UL );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  step_controller( ctx, stem );
  switch_ok( ctx, 0UL );
  step_controller( ctx, stem );
  ctx->tx.valid         = 0;
  ctx->handoff.delivery = FD_FAILOVER_DELIVERY_SENT;
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_WAIT_ACK && !holds_identity( ctx ) );
  /* The taker may be adopting still: a takeover is told we handed off, --force
     takes the identity back on the operator's word. */
  ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, 1000L+FD_FAILOVER_GOSSIP_FRESH_NANOS )==FD_FAILOVER_CONTROL_RESULT_HANDED_OFF );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_WAIT_ACK );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, 1000L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY && ctx->handoff.result==FD_FAILOVER_HANDOFF_CANCELLED && ctx->promotion.gave_up );
  /* The identity was already given up: a votor not ready now is a failed
     adoption with nobody running it, not a retry before anything changed. */
  ctx->cmd_nonce = 1UL;
  ctx->replay_slot = 100UL;
  step_promote_wait_replay( ctx, stem );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_ADOPT );
  ctx->adopt_in_idx = 0UL;
  ctx->adopt_result = (fd_votor_adopt_result_t){ .result=FD_VOTOR_ADOPT_ERR_UNREPLAYED, .root=ULONG_MAX, .vote_slot=ULONG_MAX, .vote_bound=ULONG_MAX };
  after_frag( ctx, 0UL, 0UL, ctx->promotion.adopt_id, sizeof(ctx->adopt_result), 0UL, 0UL, stem );
  step_promote_wait_adopt( ctx, stem );
  /* Like a handoff's promotion it asks again as replay moves, until the
     deadline, then fails with nobody running the identity. */
  FD_TEST( !ctx->cmd_done && ctx->promotion.retry && ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_ADOPT );
  ctx->deadline_at = fd_failover_clock()-1L;
  step_promote_wait_adopt( ctx, stem );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_ADOPTION_FAILED );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !holds_identity( ctx ) );
  controller_fini( ctx );
}

static void
test_no_final_state( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  ctx->last_vote_slot = FD_FAILOVER_SLOT_NULL;
  pair( ctx, 77UL, 0, 1000L );
  /* Before votor streams a history with a vote a request is refused. */
  fd_failover_handoff_request_t req = { .handoff_id=43UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=100UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  fd_failover_handoff_result_t result;
  FD_TEST( ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_HANDOFF_RESULT );
  FD_TEST( fd_failover_handoff_result_decode( &result, ctx->tx.payload, ctx->tx.sz ) );
  FD_TEST( result.handoff_id==43UL && result.result==FD_FAILOVER_CONTROL_RESULT_NO_FINAL_HISTORY );
  FD_TEST( holds_identity( ctx ) && ctx->action==FD_FAILOVER_ACTION_IDLE );
  FD_TEST( ctx->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_CNT && !ctx->id_switch.request_id && !ctx->promotion.adopt_id );
  ctx->tx.valid                 = 0;
  ctx->session.close_after_send = 0;
  /* A frame whose history is empty is not a final history. */
  static fd_votor_hist_msg_t hist;
  fd_memset( &hist, 0, sizeof(hist) );
  fd_memcpy( hist.identity.uc, ctx->hello.staked_pubkey, 32UL );
  hist.replay_slot            = 100UL;
  hist.root_slot              = 90UL;
  hist.vote_slot              = FD_FAILOVER_SLOT_NULL;
  hist.hist.last_leader_slot  = FD_FAILOVER_SLOT_NULL;
  hist.hist.vote_bound        = FD_FAILOVER_SLOT_NULL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( ctx->last_vote_slot==FD_FAILOVER_SLOT_NULL && !ctx->current_history.rec_cnt );
  /* The first frame with a vote in it comes from a completed slot, not
     a vote, and still becomes our final history. */
  hist.hist.anchor         = 99UL;
  hist.hist.rec_cnt        = 1UL;
  hist.hist.rec[ 0 ].slot  = 99UL;
  hist.hist.rec[ 0 ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  hist.vote_slot           = 99UL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( ctx->last_vote_slot==99UL && ctx->own_floor==99UL && fd_votor_hist_tip( &ctx->current_history )==99UL );
  req.handoff_id = 44UL;
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( !ctx->tx.valid && ctx->action==FD_FAILOVER_ACTION_DEMOTE_SWITCH && ctx->handoff.id==44UL );
  controller_fini( ctx );
}

static void
test_empty_vote_frame( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  make_history( &ctx->current_history, 99UL );
  static fd_votor_hist_msg_t hist;
  fd_memset( &hist, 0, sizeof(hist) );
  hist.replay_slot           = 100UL;
  hist.root_slot             = 90UL;
  hist.vote_slot             = FD_FAILOVER_SLOT_NULL;
  hist.hist.last_leader_slot = FD_FAILOVER_SLOT_NULL;
  hist.hist.vote_bound       = FD_FAILOVER_SLOT_NULL;
  hist.has_vote              = 1;
  fd_adminctl_failover_req_t pre = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_PREFLIGHT };
  fd_memcpy( pre.target, ctx->spare_pubkey, 32UL );
  fd_memcpy( hist.identity.uc, ctx->spare_pubkey, 32UL );
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( ctx->current_history.rec_cnt );
  fd_memcpy( hist.identity.uc, ctx->hello.staked_pubkey, 32UL );
  hist.has_vote = 0;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( ctx->current_history.rec_cnt );
  FD_TEST( apply_control( ctx, &pre, 1000L )==FD_ADMINCTL_RESULT_SUCCESS );
  hist.has_vote = 1;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( !ctx->current_history.rec_cnt && ctx->last_vote_slot==99UL );
  FD_TEST( apply_control( ctx, &pre, 1000L )==FD_FAILOVER_CONTROL_RESULT_HOLDS_OTHER );
  fd_failover_handoff_request_t req = { .handoff_id=45UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=100UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  fd_failover_handoff_result_t result;
  FD_TEST( ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_HANDOFF_RESULT );
  FD_TEST( fd_failover_handoff_result_decode( &result, ctx->tx.payload, ctx->tx.sz ) );
  FD_TEST( result.handoff_id==45UL && result.result==FD_FAILOVER_CONTROL_RESULT_NO_FINAL_HISTORY );
  FD_TEST( holds_identity( ctx ) && ctx->action==FD_FAILOVER_ACTION_IDLE );
  ctx->tx.valid                 = 0;
  ctx->session.close_after_send = 0;
  hist.hist.anchor         = 101UL;
  hist.hist.rec_cnt        = 1UL;
  hist.hist.rec[ 0 ].slot  = 101UL;
  hist.hist.rec[ 0 ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  hist.vote_slot           = 101UL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( fd_votor_hist_tip( &ctx->current_history )==101UL && ctx->last_vote_slot==101UL );
  req.handoff_id = 46UL;
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( !ctx->tx.valid && ctx->action==FD_FAILOVER_ACTION_DEMOTE_SWITCH && ctx->handoff.id==46UL );
  controller_fini( ctx );
}

static void
test_rejected_same_tip_history( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  fd_votor_hist_msg_t hist = { .replay_slot=100UL, .root_slot=90UL, .vote_slot=99UL, .has_vote=1,
    .hist={ .anchor=99UL, .last_leader_slot=FD_FAILOVER_SLOT_NULL, .vote_bound=FD_FAILOVER_SLOT_NULL, .rec_cnt=1UL } };
  fd_memcpy( hist.identity.uc, ctx->hello.staked_pubkey, 32UL );
  make_history( &ctx->current_history, 99UL );
  FD_TEST( check_handoff( ctx, 100UL )==FD_ADMINCTL_RESULT_SUCCESS );

  hist.hist.rec[ 0 ].slot  = 98UL; /* advertised tip is still 99 */
  hist.hist.rec[ 0 ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  on_votor_hist_msg( ctx, &hist );
  on_votor_hist_msg( ctx, &hist ); /* same failure, one warning */
  FD_TEST( ctx->hist_warned );
  FD_TEST( check_handoff( ctx, 100UL )==FD_FAILOVER_CONTROL_RESULT_NO_FINAL_HISTORY );
  hist.hist.rec[ 0 ].slot = 99UL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( !ctx->hist_warned );
  FD_TEST( check_handoff( ctx, 100UL )==FD_ADMINCTL_RESULT_SUCCESS );

  hist.hist.rec[ 0 ].flags = 0U; /* a record that cannot be encoded */
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( check_handoff( ctx, 100UL )==FD_FAILOVER_CONTROL_RESULT_NO_FINAL_HISTORY );
  hist.hist.rec[ 0 ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( check_handoff( ctx, 100UL )==FD_ADMINCTL_RESULT_SUCCESS );
  controller_fini( ctx );
}

static void
test_empty_frame_raises_bounds( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  static fd_votor_hist_msg_t hist;
  fd_memset( &hist, 0, sizeof(hist) );
  hist.replay_slot           = 100UL;
  hist.root_slot             = 90UL;
  fd_memcpy( hist.identity.uc, ctx->hello.staked_pubkey, 32UL );
  hist.vote_slot             = 99UL;
  hist.has_vote              = 1;
  hist.hist.anchor           = 99UL;
  hist.hist.last_leader_slot = FD_FAILOVER_SLOT_NULL;
  hist.hist.vote_bound       = FD_FAILOVER_SLOT_NULL;
  hist.hist.rec_cnt          = 1UL;
  hist.hist.rec[ 0 ].slot    = 99UL;
  hist.hist.rec[ 0 ].flags   = FD_VOTOR_HIST_FLAG_VOTED;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( fd_votor_hist_tip( &ctx->current_history )==99UL && ctx->last_vote_slot==99UL );

  fd_votor_hist_t const * saved = &ctx->current_history;
  hist.vote_slot             = FD_FAILOVER_SLOT_NULL;
  hist.has_vote              = 0;
  hist.hist.last_leader_slot = 50UL;
  hist.hist.vote_bound       = 60UL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( fd_votor_hist_tip( &ctx->current_history )==99UL );
  FD_TEST( saved->last_leader_slot==50UL && saved->vote_bound==60UL && fd_votor_hist_tip( saved )==99UL );

  hist.hist.last_leader_slot = 40UL;
  hist.hist.vote_bound       = 55UL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( saved->last_leader_slot==50UL && saved->vote_bound==60UL );

  hist.hist.last_leader_slot = FD_FAILOVER_SLOT_NULL;
  hist.hist.vote_bound       = 70UL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( saved->last_leader_slot==50UL && saved->vote_bound==70UL );

  fd_failover_handoff_request_t req = { .handoff_id=47UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=100UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_SWITCH && ctx->handoff.id==47UL );
  controller_fini( ctx );

  ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  fd_memset( &hist, 0, sizeof(hist) );
  hist.replay_slot           = 100UL;
  hist.root_slot             = 90UL;
  fd_memcpy( hist.identity.uc, ctx->hello.staked_pubkey, 32UL );
  hist.vote_slot             = FD_FAILOVER_SLOT_NULL;
  hist.has_vote              = 0;
  hist.hist.last_leader_slot = 50UL;
  hist.hist.vote_bound       = 60UL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( !ctx->current_history.rec_cnt && !ctx->hist_warned );
  make_history( &ctx->current_history, 99UL );
  ctx->current_history.rec[ 0 ].flags = 0U; /* invalid cached record */
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( check_handoff( ctx, 100UL )==FD_FAILOVER_CONTROL_RESULT_NO_FINAL_HISTORY );
  FD_TEST( ctx->hist_warned && !ctx->current_history.rec_cnt );
  controller_fini( ctx );
}

/* test_request_replay_behind: a peer more than 64 slots behind our last
   vote gets REPLAY_BEHIND. */
static void
test_request_replay_behind( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  ctx->last_vote_slot = 200UL;
  make_history( &ctx->current_history, 200UL );
  ulong behind[ 2 ] = { 200UL-FD_FAILOVER_DEADLINE_SLOTS-1UL, FD_FAILOVER_SLOT_NULL };
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_failover_handoff_request_t req = { .handoff_id=49UL+i, .target_boot_id=OUR_BOOT_ID, .replay_slot=behind[ i ] };
    deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
    fd_failover_handoff_result_t result;
    FD_TEST( ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_HANDOFF_RESULT );
    FD_TEST( fd_failover_handoff_result_decode( &result, ctx->tx.payload, ctx->tx.sz ) );
    FD_TEST( result.handoff_id==49UL+i && result.result==FD_FAILOVER_CONTROL_RESULT_REPLAY_BEHIND );
    FD_TEST( holds_identity( ctx ) && ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->handoff.id );
    FD_TEST( ctx->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_CNT && !ctx->id_switch.request_id );
    ctx->tx.valid                 = 0;
    ctx->session.close_after_send = 0;
  }
  fd_failover_handoff_request_t req = { .handoff_id=51UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=200UL-FD_FAILOVER_DEADLINE_SLOTS };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_SWITCH && ctx->handoff.id==51UL );
  controller_fini( ctx );
}

/* test_demote_drain: after the junk switch the drain is its own action,
   and an ACK or a repeated request during it is ignored. */
static void
test_demote_drain( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  make_history( &ctx->current_history, 99UL );
  fd_failover_handoff_request_t req = { .handoff_id=44UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=99UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  step_controller( ctx, stem );
  ctx->hist_seen_seq = 796UL;
  switch_ok( ctx, 800UL );
  step_controller( ctx, stem );
  FD_TEST( !holds_identity( ctx ) && !ctx->hello.holds && ctx->action==FD_FAILOVER_ACTION_DEMOTE_DRAIN );
  deliver_ack( ctx, 44UL );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_DRAIN && ctx->handoff.result!=FD_FAILOVER_HANDOFF_TAKEN && !ctx->tx.valid );
  /* The last staked-key frames reach the drain after their votes were pruned. */
  fd_votor_hist_msg_t hist = { .replay_slot=112UL, .root_slot=112UL, .vote_slot=FD_FAILOVER_SLOT_NULL,
                               .hist={ .anchor=112UL, .last_leader_slot=116UL, .vote_bound=FD_FAILOVER_SLOT_NULL } };
  fd_memcpy( hist.identity.uc, ctx->hello.staked_pubkey, 32UL );
  on_votor_hist_msg( ctx, &hist );
  hist.hist.last_leader_slot = FD_FAILOVER_SLOT_NULL;
  hist.hist.vote_bound       = 119UL;
  on_votor_hist_msg( ctx, &hist );
  /* A later frame with lower bounds must preserve both saved values. */
  hist.hist.last_leader_slot = 112UL;
  hist.hist.vote_bound       = 115UL;
  on_votor_hist_msg( ctx, &hist );
  ctx->hist_seen_seq = 799UL;
  step_controller( ctx, stem );
  fd_failover_demoted_t demoted = pending_demoted( ctx );
  FD_TEST( demoted.handoff_id==44UL && demoted.last_vote_slot==99UL );
  fd_votor_hist_t sent;
  FD_TEST( !fd_votor_hist_de( ctx->tx.payload+sizeof(demoted), demoted.state_len, &sent ) );
  FD_TEST( fd_votor_hist_tip( &sent )==99UL && sent.last_leader_slot==116UL && sent.vote_bound==119UL );
  controller_fini( ctx );
}

/* Deliver an OPERATOR frame from the admin tile. */
static uchar admin_in_mem[ 1024 ] __attribute__((aligned(128)));

static void
operator_frame( fd_failover_tile_ctx_t * ctx,
                ulong                    epoch,
                uchar                    key,
                uchar                    failover_key ) {
  ctx->admin_in_idx    = 1UL;
  ctx->admin_in_mem    = (fd_wksp_t *)admin_in_mem;
  ctx->admin_in_chunk0 = 0UL;
  ctx->admin_in_wmark  = 0UL;
  fd_failover_bus_msg_t * msg = (fd_failover_bus_msg_t *)admin_in_mem;
  fd_memset( msg, 0, sizeof(*msg) );
  fd_failover_operator_t operator = { .epoch=epoch };
  fd_memset( operator.identity,          key,          32UL );
  fd_memset( operator.failover_identity, failover_key, 32UL );
  fd_memcpy( msg->payload, &operator, sizeof(operator) );
  FD_TEST( !before_frag( ctx, 1UL, 0UL, FD_FAILOVER_BUS_OPERATOR_ACTION ) );
  during_frag( ctx, 1UL, 0UL, FD_FAILOVER_BUS_OPERATOR_ACTION, 0UL, sizeof(*msg), 0UL );
  after_frag( ctx, 1UL, 0UL, FD_FAILOVER_BUS_OPERATOR_ACTION, sizeof(*msg), 0UL, 0UL, stem );
}

/* test_operator_switch: set-identity during a demotion restarts us on
   the new key with a new boot and nothing in flight. */
static void
test_operator_switch( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  make_history( &ctx->current_history, 99UL );
  ctx->own_floor = 99UL;
  fd_failover_handoff_request_t req = { .handoff_id=47UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=99UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  step_controller( ctx, stem );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_SWITCH && ctx->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_JUNK );
  ulong nonce = ctx->id_switch.request_id;

  /* set-identity installs another key, the spare here. */
  operator_frame( ctx, 1UL, 0x11, 0x5A );
  FD_TEST( !ctx->hello.holds && fd_memeq( ctx->installed, ctx->spare_pubkey, 32UL ) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->stuck && !ctx->tx.valid && !ctx->handoff.id && !ctx->request.id );
  FD_TEST( ctx->hello.boot_id!=OUR_BOOT_ID && ctx->channel->self_hello.boot_id==ctx->hello.boot_id );
  FD_TEST( !ctx->current_history.rec_cnt && ctx->own_floor==99UL );
  FD_TEST( ctx->id_switch.epoch==1UL && ctx->id_switch.discard && ctx->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_JUNK );
  FD_TEST( fd_failover_channel_state( ctx->channel )!=FD_FAILOVER_SESSION_PAIRED );

  /* The late answer ends the old switch and is dropped. */
  ctx->id_switch.result.result = FD_FAILOVER_SWITCH_OK;
  FD_TEST( !on_switch_resp_msg( ctx, nonce ) );
  FD_TEST( ctx->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_CNT && !ctx->id_switch.fresh && !ctx->id_switch.discard );

  /* The same or an older frame changes nothing. */
  ulong boot_id = ctx->hello.boot_id;
  operator_frame( ctx, 1UL, 0x5A, 0x5A );
  FD_TEST( ctx->hello.boot_id==boot_id && !holds_identity( ctx ) );

  /* The next switch request has the new failover epoch. */
  FD_TEST( request_switch( ctx, stem, FD_FAILOVER_SWITCH_KEY_STAKED )!=ULONG_MAX );
  fd_failover_switch_req_t sent;
  fd_memcpy( &sent, ((fd_failover_bus_msg_t const *)bus_mem)->payload, sizeof(sent) );
  FD_TEST( sent.epoch==1UL );

  /* The request crossed another set-identity, with the staked key, whose
     OPERATOR frame has not arrived, and the STALE refusal catches us up. */
  ctx->admin_in_idx = 1UL;
  ctx->id_switch.response.result = FD_FAILOVER_SWITCH_ERR_STALE;
  ctx->id_switch.response.operator.epoch = 2UL;
  fd_memset( ctx->id_switch.response.operator.identity,          0x5A, 32UL );
  fd_memset( ctx->id_switch.response.operator.failover_identity, 0x5A, 32UL );
  ctx->id_switch.response_nonce = ctx->id_switch.request_id;
  after_frag( ctx, 1UL, 0UL, FD_FAILOVER_BUS_SWITCH_RESP, sizeof(fd_failover_bus_msg_t), 0UL, 0UL, stem );
  FD_TEST( ctx->hello.holds==1 && ctx->id_switch.epoch==2UL && ctx->hello.boot_id!=boot_id && fd_memeq( ctx->installed, ctx->hello.staked_pubkey, 32UL ) );
  FD_TEST( ctx->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_CNT && !ctx->id_switch.fresh && ctx->action==FD_FAILOVER_ACTION_IDLE );

  /* A request bound to our first boot is refused, one to this boot is
     served once we have a final history. */
  pair( ctx, 78UL, 0, 1000L );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE );
  ctx->tx.valid = 0;
  ctx->session.close_after_send = 0;
  ctx->last_vote_slot = 120UL;
  make_history( &ctx->current_history, 120UL );
  fd_failover_handoff_request_t fresh = { .handoff_id=48UL, .target_boot_id=ctx->hello.boot_id, .replay_slot=120UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &fresh, sizeof(fresh) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_SWITCH && ctx->handoff.id==48UL );
  controller_fini( ctx );
}

/* test_operator_failover_identity: HELLO has the failover identity
   OPERATOR gives. */
static void
test_operator_failover_identity( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->staked_addr      = FD_IP4_ADDR(10,0,0,2);
  ctx->staked_seen_at   = 900L;
  ctx->peer_floor       = 100UL;
  ctx->peer_leader_slot = 116UL;
  ctx->peer_vote_bound  = 119UL;
  operator_frame( ctx, 1UL, 0x77, 0x77 );
  uchar third[ 32 ]; fd_memset( third, 0x77, 32UL );
  FD_TEST( ctx->hello.holds==1 && fd_memeq( ctx->installed, third, 32UL ) );
  FD_TEST( fd_memeq( ctx->hello.staked_pubkey, third, 32UL ) && fd_memeq( ctx->channel->self_hello.staked_pubkey, third, 32UL ) );
  FD_TEST( !ctx->staked_addr && !ctx->staked_seen_at );
  FD_TEST( ctx->peer_floor==FD_FAILOVER_SLOT_NULL && ctx->peer_leader_slot==FD_FAILOVER_SLOT_NULL && ctx->peer_vote_bound==FD_FAILOVER_SLOT_NULL );

  /* The admin tile reports what failover hands off, the configured key
     does not come back on its own. */
  ctx->peer_floor       = 100UL;
  ctx->peer_leader_slot = 116UL;
  ctx->peer_vote_bound  = 119UL;
  operator_frame( ctx, 2UL, 0x11, 0x77 );
  FD_TEST( !ctx->hello.holds && fd_memeq( ctx->hello.staked_pubkey, third, 32UL ) );
  FD_TEST( ctx->peer_floor==100UL && ctx->peer_leader_slot==116UL && ctx->peer_vote_bound==119UL );

  /* Another installed key, as after failover promote <keypair> prepared
     the identity, means we do not run it. */
  operator_frame( ctx, 3UL, 0x5A, 0x77 );
  uchar other[ 32 ]; fd_memset( other, 0x5A, 32UL );
  FD_TEST( !ctx->hello.holds && fd_memeq( ctx->hello.staked_pubkey, third, 32UL ) && fd_memeq( ctx->installed, other, 32UL ) );

  /* A new target must be reflected in both admission and HELLO. */
  operator_frame( ctx, 4UL, 0x11, 0x77 );
  uchar public[ 32 ]; fd_memset( public, 0x5A, 32UL );
  fd_failover_hello_t peer = ctx->channel->self_hello;
  peer.holds   = 1;
  peer.boot_id = 77UL;
  FD_TEST( fd_failover_hello_check( &ctx->channel->self_hello, &peer )==FD_FAILOVER_HELLO_OK );
  fd_memcpy( peer.staked_pubkey, public, 32UL );
  FD_TEST( fd_failover_hello_check( &ctx->channel->self_hello, &peer )==FD_FAILOVER_HELLO_ERR_STAKED );
  controller_fini( ctx );
}

/* test_standby_vote_counts: a vote our history published counts toward
   the floor. */
static void
test_standby_vote_counts( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  fd_votor_hist_msg_t hist;
  fd_memset( &hist, 0, sizeof(hist) );
  fd_memcpy( hist.identity.uc, ctx->hello.staked_pubkey, 32UL );
  hist.replay_slot = 130UL;
  hist.root_slot   = FD_FAILOVER_SLOT_NULL;
  hist.has_vote    = 1;
  hist.vote_slot   = 129UL;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( ctx->own_floor==129UL && ctx->last_vote_slot==129UL );
  controller_fini( ctx );
}

/* A request of ours bound to peer boot 77.  A restarted peer pairs with
   another boot id, so the restart tests pair with boot 78. */
static void
open_request( fd_failover_tile_ctx_t * ctx,
              ulong                    action ) {
  ctx->request.id           = 900UL;
  ctx->request.addr         = FD_IP4_ADDR(10,0,0,2);
  ctx->request.until        = fd_long_sat_add( 1000L, FD_FAILOVER_CHANNEL_IDLE_NANOS );
  ctx->request.peer.boot_id = 77UL;
  ctx->request.peer.auth    = FD_FAILOVER_AUTH_ED25519;
  ctx->action               = action;
}

static void
test_reconnect_auth( void ) {
  int busy = 0;
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT );
  ctx->request.peer.auth = USHORT_MAX;
  ctx->peer_history.valid = 1;
  pair( ctx, 77UL, 1, 1000L );
  FD_TEST( ctx->peer_history.valid ); /* weaker-auth session is ignored until min_auth relaxes */
  ctx->channel->candidates[ ADMITTED_IDX ].address = FD_IP4_ADDR(10,0,0,9);
  remember_source( ctx->channel, FD_IP4_ADDR(10,0,0,9), FD_FAILOVER_AUTH_ED25519, 1000L );
  poll_peer( ctx, 1001L, &busy );
  FD_TEST( busy && ctx->channel->paired_idx<0 && !ctx->request.peer_restarted );
  FD_TEST( listen_slot( ctx->channel, FD_IP4_ADDR(10,0,0,9), 1001L )==UNAUTHENTICATED_IDX );
  FD_TEST( ctx->request.id==900UL && ctx->request.peer.auth==USHORT_MAX );
  pair( ctx, 77UL, 1, 1002L );
  ctx->request.peer.auth = FD_FAILOVER_AUTH_ED25519;
  sync_session( ctx );
  FD_TEST( !ctx->peer_history.valid );

  /* min_auth takes the max across active obligations and carries into takeover. */
  reset_controller( ctx );
  ctx->handoff.delivery    = FD_FAILOVER_DELIVERY_SENT;
  ctx->handoff.target.auth = 2U;
  FD_TEST( min_auth( ctx )==2U );
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, FD_IP4_ADDR(10,0,0,3), 0 )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( min_auth( ctx )==2U );
  pause_request( ctx, 1000L, FD_FAILOVER_CONTROL_RESULT_NO_PEER, "test" );
  FD_TEST( min_auth( ctx )==2U );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, 1001L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY && min_auth( ctx )==2U );

  /* Soft takeover preserves authenticated holder-liveness evidence below the
     exchange floor without accepting downgraded handoff messages. */
  reset_controller( ctx );
  ctx->cmd_nonce = 0UL;
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, FD_IP4_ADDR(10,0,0,3), 0 )==FD_FAILOVER_CMD_PENDING );
  pause_request( ctx, 1000L, FD_FAILOVER_CONTROL_RESULT_NO_PEER, "test" );
  ctx->cmd_nonce = 0UL;
  ctx->cmd_done  = 0;
  ctx->request.peer = (fd_failover_peer_t){ .boot_id=79UL, .auth=USHORT_MAX };
  ctx->peer_history.valid = 1;
  ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  ctx->holder_seen_at = 0L;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, 1000L+FD_FAILOVER_GOSSIP_FRESH_NANOS )==FD_FAILOVER_CMD_PENDING );
  ctx->cmd_nonce = 2UL;
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY && min_auth( ctx )==USHORT_MAX );
  pair( ctx, 79UL, 1, 2000L );
  FD_TEST( ctx->promotion.holder_seen && ctx->peer_history.valid && !is_session_usable( ctx ) );
  fd_failover_handoff_request_t soft_req = { .handoff_id=91UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=99UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &soft_req, sizeof(soft_req) );
  FD_TEST( !ctx->tx.valid );
  poll_peer( ctx, 2001L, &busy );
  FD_TEST( ctx->channel->paired_idx<0 && ctx->promotion.holder_seen && ctx->holder_seen_at==2000L && is_holder_live( ctx, 2001L ) );
  ctx->replay_slot = 100UL;
  step_promote_wait_replay( ctx, stem );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_ADOPT );
  ctx->adopt_in_idx = 0UL;
  ctx->adopt_result = (fd_votor_adopt_result_t){ .result=FD_VOTOR_ADOPT_SUCCESS, .root=ULONG_MAX, .vote_slot=FD_FAILOVER_SLOT_NULL, .vote_bound=100UL };
  after_frag( ctx, 0UL, 0UL, ctx->promotion.adopt_id, sizeof(ctx->adopt_result), 0UL, 0UL, stem );
  step_promote_wait_adopt( ctx, stem );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_PEER_HOLDS && ctx->action==FD_FAILOVER_ACTION_IDLE && !holds_identity( ctx ) );

  /* Operator takeover ratchets its auth floor across 1->2->1 reconnects even
     though promotion.peer.boot_id is zero. */
  reset_controller( ctx );
  ctx->cmd_nonce      = 0UL;
  ctx->cmd_done       = 0;
  ctx->target_since   = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  ctx->holder_seen_at = 0L;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, 1000L+FD_FAILOVER_GOSSIP_FRESH_NANOS )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( !ctx->promotion.peer.boot_id && !min_auth( ctx ) );
  pair_auth( ctx, 81UL, 0, FD_FAILOVER_AUTH_ED25519, 1000L );
  FD_TEST( is_session_usable( ctx ) && min_auth( ctx )==FD_FAILOVER_AUTH_ED25519 );
  pair_auth( ctx, 82UL, 0, 2U, 1001L );
  FD_TEST( is_session_usable( ctx ) && !ctx->promotion.peer.boot_id && min_auth( ctx )==2U );
  pair_auth( ctx, 81UL, 0, FD_FAILOVER_AUTH_ED25519, 1002L );
  FD_TEST( !is_session_usable( ctx ) && ctx->session.state==FD_FAILOVER_SESSION_WEAK );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &soft_req, sizeof(soft_req) );
  FD_TEST( !ctx->tx.valid );
  poll_peer( ctx, 1003L, &busy );
  FD_TEST( ctx->channel->paired_idx<0 );

  /* Graceful upgrade: ratchets upward on same-boot reconnect, rejects subsequent
     downgrades, ratchets promotion/reply/tx, and detects stronger-auth restart. */
  reset_controller( ctx );
  ctx->cmd_nonce = 0UL;
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  pair_auth( ctx, 77UL, 1, 2U, 1000L );
  poll_peer( ctx, 1001L, &busy );
  FD_TEST( ctx->channel->paired_idx>=0 && ctx->request.sent && ctx->request.peer.auth==2U && min_auth( ctx )==2U );
  pair( ctx, 77UL, 1, 1002L );
  poll_peer( ctx, 1003L, &busy );
  FD_TEST( ctx->channel->paired_idx<0 && !ctx->request.peer_restarted );

  reset_controller( ctx );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  make_peer_history( &ctx->peer_history, 90UL, 99UL, 6UL );
  start_promotion( ctx, FD_FAILOVER_SOURCE_PEER, &ctx->request.peer, 900UL, 0 );
  pair_auth( ctx, 77UL, 0, 2U, 1000L );
  FD_TEST( ctx->promotion.peer.auth==2U && min_auth( ctx )==2U );
  reject_promotion( ctx, FD_FAILOVER_REJECT_ADOPTION_FAILED, 0 );
  FD_TEST( ctx->reply.peer.auth==2U && ctx->tx.to.auth==2U );
  pair_auth( ctx, 77UL, 0, 3U, 1001L );
  FD_TEST( ctx->reply.peer.auth==3U && ctx->tx.to.auth==3U );

  reset_controller( ctx );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  pair_auth( ctx, 78UL, 1, 2U, 1000L );
  poll_peer( ctx, 1001L, &busy );
  FD_TEST( ctx->request.peer_restarted && is_request_paused( ctx ) );

  /* Unauthenticated session (auth==0) fails closed on request path. */
  reset_controller( ctx );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,2);
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING );
  pair_auth( ctx, 77UL, 1, 0U, 1000L );
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( !ctx->request.peer.boot_id && !ctx->request.sent && ctx->channel->paired_idx<0 );
  pair( ctx, 0UL, 1, 1001L ); /* a holder without a boot id */
  poll_peer( ctx, 1001L, &busy );
  FD_TEST( !ctx->request.peer.boot_id && !ctx->request.sent && ctx->channel->paired_idx<0 );
  controller_fini( ctx );

  /* Holder-side: close_after_send floor, WAIT_RESULT upgrade restart, auth==0 fail-closed,
     and abort_demotion when another peer replaced the requester. */
  ctx = controller_init( 1 );
  ctx->tx.to = (fd_failover_peer_t){ .boot_id=77UL, .auth=USHORT_MAX };
  ctx->session.close_after_send = 1;
  FD_TEST( min_auth( ctx )==USHORT_MAX );

  reset_controller( ctx );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT );
  pair_auth( ctx, 78UL, 0, 2U, 1000L );
  poll_peer( ctx, 1001L, &busy );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->request.id && !ctx->stuck );

  pair_auth( ctx, 77UL, 0, 0U, 1000L );
  ctx->last_vote_slot = 99UL;
  make_history( &ctx->current_history, 99UL );
  fd_failover_handoff_request_t req = { .handoff_id=42UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=99UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && ctx->channel->paired_idx<0 && holds_identity( ctx ) );

  pair( ctx, 77UL, 0, 1000L );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  step_controller( ctx, stem );
  pair( ctx, 78UL, 0, 1001L );
  ctx->id_switch.result.result = FD_FAILOVER_SWITCH_ERR_DISABLED;
  FD_TEST( on_switch_resp_msg( ctx, ctx->id_switch.request_id ) );
  step_controller( ctx, stem );
  FD_TEST( !ctx->tx.valid && !ctx->session.close_after_send );

  /* Disconnected abort_demotion releases min_auth, but a weaker reconnect from
     the cached boot_id cannot replay that handoff_id into a new demotion. */
  reset_controller( ctx );
  make_history( &ctx->current_history, 99UL );
  ctx->last_vote_slot = 99UL;
  pair( ctx, 77UL, 0, 1000L );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  pair_auth( ctx, 77UL, 0, 2U, 1001L ); /* a stronger reconnect ratchets the target */
  FD_TEST( ctx->handoff.target.auth==2U && min_auth( ctx )==2U );
  step_controller( ctx, stem );
  unpair_session( ctx );
  ctx->id_switch.result.result = FD_FAILOVER_SWITCH_ERR_DISABLED;
  FD_TEST( on_switch_resp_msg( ctx, ctx->id_switch.request_id ) );
  step_controller( ctx, stem );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && ctx->handoff.delivery==FD_FAILOVER_DELIVERY_NONE && !min_auth( ctx ) );
  pair( ctx, 77UL, 0, 1002L );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->tx.valid && ctx->handoff.target.auth==2U && holds_identity( ctx ) );
  pair_auth( ctx, 77UL, 0, 2U, 1003L );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  fd_failover_handoff_result_t abort_ans;
  FD_TEST( ctx->tx.valid && ctx->tx.type==(ushort)FD_FAILOVER_MSG_HANDOFF_RESULT );
  fd_memcpy( &abort_ans, ctx->tx.payload, sizeof(abort_ans) );
  FD_TEST( abort_ans.handoff_id==42UL && abort_ans.result==FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED );
  controller_fini( ctx );
}

/* test_result_wait_peer_restart: the peer restarts before it confirms
   our answer. */
static void
test_result_wait_peer_restart( void ) {
  for( int paused=0; paused<2; paused++ ) {
    for( int holds=0; holds<2; holds++ ) {
      fd_failover_tile_ctx_t * ctx = controller_init( holds );
      open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT );
      if( paused ) ctx->request.until = 0L;
      pair( ctx, 78UL, 0, 1000L );
      int busy = 0;
      poll_peer( ctx, 1000L, &busy );
      FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->request.id );
      FD_TEST( holds_identity( ctx )==holds );
      FD_TEST( ctx->stuck==!holds );
      controller_fini( ctx );
    }
  }

  /* A key switch in flight keeps the paused wait. */
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT );
  ctx->request.until         = 0L;
  ctx->id_switch.pending_key = FD_FAILOVER_SWITCH_KEY_STAKED;
  pair( ctx, 78UL, 0, 1000L );
  int busy = 0;
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT && ctx->request.id==900UL && !ctx->request.until );
  controller_fini( ctx );

  /* A paused request for final state keeps waiting for the operator. */
  ctx = controller_init( 0 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  ctx->request.until = 0L;
  pair( ctx, 78UL, 1, 1000L );
  busy = 0;
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER && ctx->request.id==900UL && !ctx->request.until && !ctx->request.peer_restarted );
  controller_fini( ctx );

  /* While we wait for final state a restart still pauses the request. */
  ctx = controller_init( 0 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  pair( ctx, 78UL, 1, 1000L );
  busy = 0;
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER && ctx->request.id && !ctx->request.until && ctx->stuck );
  controller_fini( ctx );

  /* `failover promote` that only ends a paused confirmation wait is
     answered at once, this machine runs the identity. */
  ctx = controller_init( 1 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT );
  ctx->request.until          = 0L;
  ctx->request.peer_restarted = 1;
  fd_adminctl_failover_req_t req = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_HANDOFF };
  ctx->bus_req.nonce = 8UL;
  fd_memcpy( ctx->bus_req.payload, &req, sizeof(req) );
  serve_bus_request( ctx, stem, 1000L );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->request.id && !ctx->cmd_nonce );
  fd_failover_bus_msg_t const * out = (fd_failover_bus_msg_t const *)bus_mem;
  FD_TEST( out->nonce==8UL && out->result==FD_ADMINCTL_RESULT_SUCCESS );
  controller_fini( ctx );
}

static void
test_result_wait_deadline( void ) {
  for( int holds=0; holds<2; holds++ ) {
    fd_failover_tile_ctx_t * ctx = controller_init( holds );
    open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT );
    int busy = 0;
    poll_peer( ctx, ctx->request.until-1L, &busy );
    FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT && ctx->request.id==900UL && ctx->request.until );
    poll_peer( ctx, ctx->request.until, &busy );
    if( holds ) FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->request.id && holds_identity( ctx ) && !ctx->stuck );
    else        FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT && ctx->request.id==900UL && !ctx->request.until && ctx->stuck );
    controller_fini( ctx );
  }

  /* A key switch in flight keeps the wait past its deadline. */
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT );
  ctx->id_switch.pending_key = FD_FAILOVER_SWITCH_KEY_STAKED;
  int busy = 0;
  poll_peer( ctx, ctx->request.until, &busy );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT && ctx->request.id==900UL && !ctx->request.until );
  controller_fini( ctx );
}

static void
test_demote_wait_ack_deadline( void ) {
  fd_failover_handoff_request_t req = { .handoff_id=42UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=99UL };
  for( int how=0; how<7; how++ ) {
    fd_failover_tile_ctx_t * ctx = controller_init( 1 );
    pair( ctx, 77UL, 0, 1000L );
    make_history( &ctx->current_history, 99UL );
    deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
    step_controller( ctx, stem );
    switch_ok( ctx, 0UL );
    step_controller( ctx, stem );
    FD_TEST( ctx->action==FD_FAILOVER_ACTION_DEMOTE_WAIT_ACK && ctx->tx.valid );
    unpair_session( ctx );
    ctx->deadline_at = fd_failover_clock()-1L;
    step_controller( ctx, stem );
    FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && ctx->stuck && !ctx->tx.valid && !holds_identity( ctx ) );
    FD_TEST( ctx->handoff.delivery!=FD_FAILOVER_DELIVERY_NONE && ctx->handoff.result==FD_FAILOVER_HANDOFF_PENDING );
    /* The taker may still be adopting. */
    ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
    long later = 1000L+FD_FAILOVER_GOSSIP_FRESH_NANOS;
    FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, later )==FD_FAILOVER_CONTROL_RESULT_HANDED_OFF );
    FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && ctx->handoff.delivery!=FD_FAILOVER_DELIVERY_NONE );
    if( how==0 ) {
      /* The taker resumes the handoff. */
      pair( ctx, 77UL, 0, 1000L );
      deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
      FD_TEST( pending_demoted( ctx ).handoff_id==42UL );
      unpair_session( ctx );
      FD_TEST( !ctx->tx.valid );
      pair( ctx, 77UL, 0, 1000L );
      deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
      FD_TEST( pending_demoted( ctx ).handoff_id==42UL );
      ctx->tx.valid = 0;
      deliver_ack( ctx, 42UL );
      FD_TEST( ctx->handoff.result==FD_FAILOVER_HANDOFF_TAKEN && ctx->handoff.delivery==FD_FAILOVER_DELIVERY_NONE );
      FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->stuck && !holds_identity( ctx ) );
    } else if( how==1 ) {
      FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, later )==FD_FAILOVER_CMD_PENDING );
      FD_TEST( ctx->promotion.gave_up && ctx->handoff.delivery==FD_FAILOVER_DELIVERY_NONE && ctx->handoff.result==FD_FAILOVER_HANDOFF_CANCELLED );
      pair( ctx, 77UL, 0, 1000L );
      deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
      FD_TEST( ctx->tx.valid && ctx->tx.type==(ushort)FD_FAILOVER_MSG_HANDOFF_RESULT );
      fd_failover_handoff_result_t answer;
      fd_memcpy( &answer, ctx->tx.payload, sizeof(answer) );
      FD_TEST( answer.handoff_id==42UL && answer.result==FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED );
    } else if( how==2 ) {
      FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, FD_IP4_ADDR(10,0,0,2), 0 )==FD_FAILOVER_CMD_PENDING );
      FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER && ctx->handoff.delivery!=FD_FAILOVER_DELIVERY_NONE );
    } else if( how==3 ) {
      /* A slow adoption's ACK after the deadline still settles it. */
      pair( ctx, 77UL, 0, 1000L );
      deliver_ack( ctx, 42UL );
      FD_TEST( ctx->handoff.result==FD_FAILOVER_HANDOFF_TAKEN && ctx->handoff.delivery==FD_FAILOVER_DELIVERY_NONE && !ctx->stuck );
      FD_TEST( ctx->tx.valid && ctx->tx.type==(ushort)FD_FAILOVER_MSG_HANDOFF_RESULT );
    } else if( how==4 ) {
      /* A late refusal settles it too. */
      pair( ctx, 77UL, 0, 1000L );
      uchar payload[ sizeof(fd_failover_promote_rejected_t) ];
      deliver( ctx, (ushort)FD_FAILOVER_MSG_PROMOTE_REJECTED, payload,
               fd_failover_promote_rejected_encode( payload, 42UL, (uchar)FD_FAILOVER_REJECT_REPLAY_BEHIND ) );
      FD_TEST( ctx->handoff.result==FD_FAILOVER_HANDOFF_DECLINED && ctx->handoff.delivery==FD_FAILOVER_DELIVERY_NONE && ctx->stuck );
      unpair_session( ctx );
      ctx->holder_seen_at = 0L;
      FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, later )==FD_FAILOVER_CMD_PENDING );
      FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY && !ctx->promotion.gave_up );
    } else if( how==5 ) {
      /* Another boot's request is in progress. */
      pair( ctx, 78UL, 0, 1000L );
      fd_failover_handoff_request_t again = { .handoff_id=43UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=99UL };
      deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &again, sizeof(again) );
      fd_failover_handoff_result_t answer;
      FD_TEST( ctx->tx.valid && ctx->tx.type==(ushort)FD_FAILOVER_MSG_HANDOFF_RESULT );
      fd_memcpy( &answer, ctx->tx.payload, sizeof(answer) );
      FD_TEST( answer.handoff_id==43UL && answer.result==FD_FAILOVER_CONTROL_RESULT_IN_PROGRESS );
      FD_TEST( ctx->handoff.delivery!=FD_FAILOVER_DELIVERY_NONE );
    } else {
      FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, FD_IP4_ADDR(10,0,0,3), 0 )==FD_FAILOVER_CMD_PENDING );
      pair( ctx, 79UL, 1, 1000L );
      int busy = 0;
      poll_peer( ctx, 1000L, &busy );
      FD_TEST( ctx->request.peer.boot_id==79UL );
      static uchar payload[ FD_FAILOVER_DEMOTED_PAYLOAD_MAX ];
      fd_failover_history_t history; make_peer_history( &history, 99UL, 99UL, 1UL );
      ulong sz = fd_failover_demoted_encode( payload, ctx->request.id, OUR_BOOT_ID, 99UL, history.state, history.sz );
      FD_TEST( sz );
      deliver( ctx, FD_FAILOVER_MSG_DEMOTED, payload, sz );
      FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY );
      FD_TEST( ctx->handoff.delivery==FD_FAILOVER_DELIVERY_NONE && ctx->handoff.result==FD_FAILOVER_HANDOFF_CANCELLED );
      pair( ctx, 77UL, 0, 1000L );
      deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
      fd_failover_handoff_result_t answer;
      FD_TEST( ctx->tx.valid && ctx->tx.type==(ushort)FD_FAILOVER_MSG_HANDOFF_RESULT );
      fd_memcpy( &answer, ctx->tx.payload, sizeof(answer) );
      FD_TEST( answer.handoff_id==42UL && answer.result==FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED );
    }
    controller_fini( ctx );
  }
}

/* test_session_change_drops_result: a new session drops a queued
   HANDOFF_RESULT but keeps a queued DEMOTED. */
static void
test_session_change_drops_result( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  fd_failover_handoff_request_t req = { .handoff_id=46UL, .target_boot_id=OUR_BOOT_ID+1UL, .replay_slot=99UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  FD_TEST( ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_HANDOFF_RESULT && ctx->session.close_after_send );
  ctx->channel->generation++;
  pair( ctx, 79UL, 0, 1000L );
  FD_TEST( !ctx->tx.valid && !ctx->session.close_after_send );
  controller_fini( ctx );

  ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  make_history( &ctx->current_history, 99UL );
  req.target_boot_id = OUR_BOOT_ID;
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  step_controller( ctx, stem );
  switch_ok( ctx, 0UL );
  step_controller( ctx, stem );
  FD_TEST( pending_demoted( ctx ).handoff_id==46UL );
  ctx->channel->generation++;
  pair( ctx, 80UL, 0, 1000L );
  FD_TEST( pending_demoted( ctx ).handoff_id==46UL );
  controller_fini( ctx );
}

static ulong
operator_cmd( fd_failover_tile_ctx_t * ctx,
              ulong                    cmd,
              uint                     addr,
              ushort                   port ) {
  fd_adminctl_failover_req_t req = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=cmd, .addr=addr, .port=port };
  return apply_control( ctx, &req, 1000L );
}

static ulong
operator_promote( fd_failover_tile_ctx_t * ctx,
                  ulong                    flags,
                  long                     now ) {
  fd_adminctl_failover_req_t req = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_PROMOTE, .flags=flags };
  return apply_control( ctx, &req, now );
}

/* test_request_address: a resume dials the address the command gives,
   otherwise gossip's current one. */
static void
test_request_address( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,2);
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,3);
  FD_TEST( ctx->request.addr==FD_IP4_ADDR(10,0,0,2) && !ctx->cmd_addr && get_dial_port( ctx )==8010 );

  pause_request( ctx, 1000L, FD_FAILOVER_CONTROL_RESULT_TIMEOUT, "test" );
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, FD_IP4_ADDR(10,0,0,4), 9001 )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->request.addr==FD_IP4_ADDR(10,0,0,4) && get_dial_port( ctx )==9001 );
  pause_request( ctx, 1000L, FD_FAILOVER_CONTROL_RESULT_TIMEOUT, "test" );
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, FD_IP4_ADDR(10,0,0,5), 0 )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->request.addr==FD_IP4_ADDR(10,0,0,5) && get_dial_port( ctx )==8010 );
  pause_request( ctx, 1000L, FD_FAILOVER_CONTROL_RESULT_TIMEOUT, "test" );
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 9002 )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->request.addr==FD_IP4_ADDR(10,0,0,3) && !ctx->cmd_addr && get_dial_port( ctx )==9002 );
  pause_request( ctx, 1000L, FD_FAILOVER_CONTROL_RESULT_TIMEOUT, "test" );
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->request.addr==FD_IP4_ADDR(10,0,0,3) && get_dial_port( ctx )==8010 );
  pause_request( ctx, 1000L, FD_FAILOVER_CONTROL_RESULT_TIMEOUT, "test" );
  ctx->staked_addr = 0U;
  ulong id = ctx->request.id;
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->request.id==id && !ctx->request.addr && ctx->request.until && !ctx->stuck && !ctx->channel->peer_addr );
  /* Gossip shows the identity: the waiting request dials it. */
  ctx->gossip_socket.addr = FD_IP4_ADDR(10,0,0,7);
  ctx->gossip_socket.port = (ushort)8001;
  fd_memcpy( ctx->gossip_origin, ctx->hello.staked_pubkey, 32UL );
  on_gossip_contact_info_msg( ctx, 1000L );
  FD_TEST( ctx->request.addr==FD_IP4_ADDR(10,0,0,7) && ctx->channel->peer_addr==FD_IP4_ADDR(10,0,0,7) && get_dial_port( ctx )==8010 );
  /* The deadline passes with no address at all: no address, not a timeout. */
  pause_request( ctx, 1000L, FD_FAILOVER_CONTROL_RESULT_TIMEOUT, "test" );
  ctx->staked_addr = 0U;
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING && !ctx->request.addr );
  ctx->cmd_nonce = 9UL;
  int busy = 0;
  poll_peer( ctx, ctx->request.until, &busy );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_NO_HOLDER_ADDRESS && is_request_paused( ctx ) && ctx->request.id==id );
  ctx->cmd_nonce = 0UL; ctx->cmd_done = 0;
  ctx->request.peer.boot_id = 77UL;
  ctx->request.peer.auth    = FD_FAILOVER_AUTH_ED25519;
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, FD_IP4_ADDR(10,0,0,6), 0 )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->request.addr==FD_IP4_ADDR(10,0,0,6) && ctx->request.peer.boot_id==77UL && ctx->request.id==id );

  end_request( ctx, 1000L, FD_FAILOVER_HANDOFF_DECLINED );
  controller_fini( ctx );
}

/* test_abort_answers_requester: a handoff demotion whose junk switch
   fails keeps the identity and tells the requester at once. */
static void
test_abort_answers_requester( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  pair( ctx, 77UL, 0, 1000L );
  make_history( &ctx->current_history, 99UL );
  fd_failover_handoff_request_t req = { .handoff_id=47UL, .target_boot_id=OUR_BOOT_ID, .replay_slot=99UL };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_REQUEST, &req, sizeof(req) );
  step_controller( ctx, stem );
  ctx->id_switch.result.result = FD_FAILOVER_SWITCH_ERR_DISABLED;
  FD_TEST( on_switch_resp_msg( ctx, ctx->id_switch.request_id ) );
  step_controller( ctx, stem );
  FD_TEST( holds_identity( ctx ) && ctx->action==FD_FAILOVER_ACTION_IDLE && ctx->stuck );
  fd_failover_handoff_result_t result;
  FD_TEST( ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_HANDOFF_RESULT && ctx->tx.to.boot_id==77UL && ctx->session.close_after_send );
  FD_TEST( fd_failover_handoff_result_decode( &result, ctx->tx.payload, ctx->tx.sz ) );
  FD_TEST( result.handoff_id==47UL && result.result==FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED );
  controller_fini( ctx );
}

/* test_wait_result_redials: a request that paused during its promotion
   dials again once the promotion ends. */
static void
test_wait_result_redials( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  open_request( ctx, FD_FAILOVER_ACTION_PROMOTE_SWITCH );
  ctx->request.until         = 0L;
  ctx->promotion.from_peer   = 1;
  ctx->promotion.peer        = ctx->request.peer;
  ctx->promotion.handoff_id  = 900UL;
  ctx->id_switch.pending_key = FD_FAILOVER_SWITCH_KEY_STAKED;
  ctx->id_switch.request_id  = 1UL;
  switch_ok( ctx, 0UL );
  step_controller( ctx, stem );
  FD_TEST( ctx->hello.holds==1 && ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT && fd_memeq( ctx->installed, ctx->hello.staked_pubkey, 32UL ) );
  FD_TEST( ctx->request.until && ctx->channel->peer_addr==FD_IP4_ADDR(10,0,0,2) );
  controller_fini( ctx );
}

/* test_refused_command_keeps_stuck: only an accepted command clears
   stuck. */
static void
test_refused_command_keeps_stuck( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  ctx->stuck = 1;
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CONTROL_RESULT_ALREADY_HOLDS && ctx->stuck );
  set_installed( ctx, ctx->spare_pubkey );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,2);
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING && !ctx->stuck );
  end_request( ctx, 1000L, FD_FAILOVER_HANDOFF_DECLINED );
  controller_fini( ctx );
}

/* test_dialed_non_holder: a request that pairs with a peer that does not
   run the identity ends. */
static void
test_dialed_non_holder( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,2);
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING );
  pair( ctx, 77UL, 0, 1000L );
  int busy = 0;
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->request.id );
  controller_fini( ctx );
}

/* test_restarted_peer_new_request: once the peer restarted,
   `failover promote` starts a new request. */
static void
test_restarted_peer_new_request( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,2);
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  pair( ctx, 78UL, 1, 1000L );
  int busy = 0;
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( ctx->request.id==900UL && ctx->request.peer_restarted && !ctx->request.until );

  fd_adminctl_failover_req_t req = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_HANDOFF };
  ctx->bus_req.nonce = 7UL;
  fd_memcpy( ctx->bus_req.payload, &req, sizeof(req) );
  serve_bus_request( ctx, stem, 1000L );
  FD_TEST( ctx->request.id && ctx->request.id!=900UL && !ctx->request.peer.boot_id && !ctx->request.peer_restarted );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER && ctx->cmd_nonce==7UL );
  controller_fini( ctx );
}

/* test_force_empty_bound: a forced promotion sets its vote bound at the
   replay slot or the coverage floor, whichever is higher. */
static void
test_force_empty_bound( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  fd_cstr_ncpy( ctx->promotion.label, "promotion 1", sizeof(ctx->promotion.label) );
  ctx->promotion.source = FD_FAILOVER_SOURCE_EMPTY;
  ctx->promotion.force  = 1;
  ulong const floors[ 3 ] = { FD_FAILOVER_SLOT_NULL, 120UL, 80UL };
  ulong const fences[ 3 ] = { 100UL,                 120UL, 100UL };
  for( ulong i=0UL; i<3UL; i++ ) {
    ctx->promotion.floor = floors[ i ];
    FD_TEST( is_replay_ready( ctx ) );
    FD_TEST( ctx->empty_vote_after==fences[ i ] );
    FD_TEST( ctx->promotion.adopt.sz==FD_VOTOR_ADOPT_EMPTY_SZ && FD_LOAD( ulong, ctx->promotion.adopt.state )==fences[ i ] );
  }
  controller_fini( ctx );
}

/* test_ranked_installed_refuses: a ranked installed key refuses a
   handoff and a forced promotion. */
static void
test_ranked_installed_refuses( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,2);
  fd_votor_hist_msg_t hist;
  fd_memset( &hist, 0, sizeof(hist) );
  fd_memset( hist.identity.uc, 0x11, 32UL ); /* the junk key's frame, ranked says what the votor runs */
  hist.replay_slot = 100UL;
  hist.root_slot   = 90UL;
  hist.vote_slot   = FD_FAILOVER_SLOT_NULL;
  hist.ranked      = 1;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( ctx->installed_ranked );
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CONTROL_RESULT_HOLDS_OTHER );
  fd_adminctl_failover_req_t force = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_PROMOTE, .flags=FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE };
  FD_TEST( apply_control( ctx, &force, 1000L )==FD_FAILOVER_CONTROL_RESULT_HOLDS_OTHER );
  fd_adminctl_failover_req_t pre = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_PREFLIGHT };
  fd_memset( pre.target, 0x77, 32UL );
  FD_TEST( apply_control( ctx, &pre, 1000L )==FD_ADMINCTL_RESULT_SUCCESS );
  fd_memcpy( pre.target, ctx->installed, 32UL );
  FD_TEST( apply_control( ctx, &pre, 1000L )==FD_ADMINCTL_RESULT_SUCCESS );
  fd_memset( pre.target, 0x77, 32UL );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->request.id );
  hist.ranked = 0;
  on_votor_hist_msg( ctx, &hist );
  FD_TEST( !ctx->installed_ranked );
  FD_TEST( apply_control( ctx, &pre, 1000L )==FD_ADMINCTL_RESULT_SUCCESS );
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING );
  end_request( ctx, 1000L, FD_FAILOVER_HANDOFF_DECLINED );
  controller_fini( ctx );
}

static void
test_promote_flags( void ) {
  long fresh = 1000L+FD_FAILOVER_GOSSIP_FRESH_NANOS-1L;
  long stale = 1000L+FD_FAILOVER_GOSSIP_FRESH_NANOS;

  /* The quick wait outlives a fresh target's grace, so a first takeover
     goes ahead once a dead holder's wait ends. */
  FD_STATIC_ASSERT( FD_FAILOVER_FORCE_WAIT_NANOS>=FD_FAILOVER_GOSSIP_FRESH_NANOS, quick_wait_outlives_grace );
  fd_failover_tile_ctx_t * fresh_target = controller_init( 0 );
  fresh_target->target_since = 1000L;
  fresh_target->staked_addr  = FD_IP4_ADDR(10,0,0,2); /* an address, nobody answers at it */
  fd_adminctl_failover_req_t adopt_req = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_HANDOFF, .flags=FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER };
  FD_TEST( apply_control( fresh_target, &adopt_req, 1000L )==FD_FAILOVER_CMD_PENDING );
  fresh_target->cmd_nonce = 1UL;
  int quick_busy = 0;
  poll_peer( fresh_target, fresh_target->request.until, &quick_busy );
  FD_TEST( fresh_target->cmd_done && fresh_target->cmd_result==FD_FAILOVER_CONTROL_RESULT_NO_PEER );
  fresh_target->cmd_nonce = 0UL; fresh_target->cmd_done = 0;
  FD_TEST( operator_promote( fresh_target, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, fresh_target->request.until ? fresh_target->request.until : 1000L+FD_FAILOVER_FORCE_WAIT_NANOS )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( fresh_target->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY );
  controller_fini( fresh_target );

  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  FD_TEST( operator_promote( ctx, 0UL, 1000L )==FD_ADMINCTL_RESULT_UNKNOWN_COMMAND );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_FORCE, 1000L )==FD_ADMINCTL_RESULT_UNKNOWN_COMMAND );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE );

  /* Fresh in gossip. */
  ctx->staked_addr    = FD_IP4_ADDR(10,0,0,2);
  ctx->staked_seen_at = 1000L;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, fresh )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->promotion.force );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, fresh )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY && ctx->promotion.force && ctx->promotion.source==FD_FAILOVER_SOURCE_EMPTY );
  controller_fini( ctx );

  /* Stale in gossip. */
  ctx = controller_init( 0 );
  ctx->staked_addr    = FD_IP4_ADDR(10,0,0,2);
  ctx->staked_seen_at = 1000L;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, stale )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY && ctx->promotion.force && ctx->promotion.source==FD_FAILOVER_SOURCE_EMPTY );
  controller_fini( ctx );

  /* Paired with the peer running the identity, our request to it paused. */
  ctx = controller_init( 0 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  ctx->request.until = 0L;
  pair( ctx, 77UL, 1, 1000L );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, 1000L )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  FD_TEST( ctx->request.id==900UL && ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, 1000L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( !ctx->request.id && ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY );
  controller_fini( ctx );

  /* Paired with a peer that does not run it. */
  ctx = controller_init( 0 );
  pair( ctx, 77UL, 0, 1000L );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, 1000L )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE );
  ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, 1000L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY );
  controller_fini( ctx );

  /* A holder that refused us on the channel was alive: a takeover respects
     it for the window, --force does not. */
  ctx = controller_init( 0 );
  ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  pair( ctx, 77UL, 1, 1000L );
  ctx->cmd_nonce = 1UL;
  fd_failover_handoff_result_t refused = { .handoff_id=900UL, .result=FD_FAILOVER_CONTROL_RESULT_REPLAY_BEHIND };
  int busy = 0;
  poll_peer( ctx, 1000L, &busy ); /* hears the holder: its pairing frame */
  FD_TEST( ctx->holder_seen_at==1000L );
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_RESULT, &refused, sizeof(refused) );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_REPLAY_BEHIND && !ctx->request.id );
  FD_TEST( fd_failover_channel_state( ctx->channel )!=FD_FAILOVER_SESSION_PAIRED && ctx->holder_seen_at==1000L );
  ctx->cmd_nonce = 0UL; ctx->cmd_done = 0;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, fresh )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, stale )==FD_FAILOVER_CMD_PENDING ); /* a channel sighting lasts as long as a gossip one */
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY );
  controller_fini( ctx );
  ctx = controller_init( 0 );
  ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  ctx->holder_seen_at = 1000L;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, fresh )==FD_FAILOVER_CMD_PENDING );
  controller_fini( ctx );

  /* An operator promotion the votor is not ready for is a retry, not a
     failed adoption. */
  ctx = controller_init( 0 );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, 1000L )==FD_FAILOVER_CMD_PENDING );
  ctx->cmd_nonce = 1UL;
  ctx->replay_slot = 100UL;
  step_promote_wait_replay( ctx, stem );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_ADOPT );
  ctx->adopt_in_idx        = 0UL;
  ctx->adopt_result        = (fd_votor_adopt_result_t){ .result=FD_VOTOR_ADOPT_ERR_UNREPLAYED, .root=ULONG_MAX, .vote_slot=ULONG_MAX, .vote_bound=ULONG_MAX };
  after_frag( ctx, 0UL, 0UL, ctx->promotion.adopt_id, sizeof(ctx->adopt_result), 0UL, 0UL, stem );
  step_promote_wait_adopt( ctx, stem );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_REPLAY_BEHIND );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !holds_identity( ctx ) && !ctx->tx.valid );
  controller_fini( ctx );

  /* The promotion names the identity its handoff was for: another
     identity is refused, no target means the current one. */
  ctx = controller_init( 0 );
  fd_adminctl_failover_req_t named = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_PROMOTE, .flags=FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE };
  fd_memset( named.target, 0x77, 32UL );
  FD_TEST( apply_control( ctx, &named, 1000L )==FD_FAILOVER_CONTROL_RESULT_IDENTITY_CHANGED );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE );
  fd_memcpy( named.target, ctx->hello.staked_pubkey, 32UL );
  FD_TEST( apply_control( ctx, &named, 1000L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY );
  controller_fini( ctx );
}

static void
test_adopt_capacity_retry( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->id_switch.epoch = 17UL;
  ctx->own_floor = 99UL;
  make_peer_history( &ctx->peer_history, 90UL, 99UL, 6UL );
  fd_failover_peer_t peer = { .boot_id=77UL, .auth=FD_FAILOVER_AUTH_ED25519 };
  start_promotion( ctx, FD_FAILOVER_SOURCE_PEER, &peer, 42UL, 0 );
  uchar encoded[ FD_VOTOR_HIST_SER_MAX ];
  ulong encoded_sz;
  FD_TEST( !fd_votor_hist_ser( &ctx->current_history, encoded, sizeof(encoded), &encoded_sz ) );
  FD_TEST( encoded_sz==ctx->peer_history.sz && fd_memeq( encoded, ctx->peer_history.state, encoded_sz ) );
  step_promote_wait_replay( ctx, stem );
  ulong id = ctx->promotion.adopt_id;
  fd_failover_history_t saved = ctx->promotion.adopt;
  ctx->adopt_in_idx        = 0UL;
  ctx->adopt_result.result = FD_VOTOR_ADOPT_ERR_CAPACITY;
  after_frag( ctx, 0UL, 0UL, id, sizeof(ctx->adopt_result), 0UL, 0UL, stem );
  step_promote_wait_adopt( ctx, stem );
  FD_TEST( ctx->promotion.retry && ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_ADOPT );
  FD_TEST( !holds_identity( ctx ) && !ctx->stuck && !ctx->tx.valid );
  FD_TEST( ctx->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_CNT );
  FD_TEST( ctx->peer_history.valid && fd_memeq( &saved, &ctx->promotion.adopt, sizeof(saved) ) );
  step_promote_wait_adopt( ctx, stem );
  FD_TEST( ctx->promotion.adopt_id==id );

  ctx->replay_slot++;
  step_promote_wait_adopt( ctx, stem );
  FD_TEST( !ctx->promotion.retry && ctx->promotion.adopt_id!=id );
  FD_TEST( fd_memeq( bus_mem, ctx->hello.staked_pubkey, sizeof(fd_pubkey_t) ) && fd_memeq( bus_mem+FD_VOTOR_ADOPT_REQ_HDR_SZ, saved.state, saved.sz ) );
  FD_TEST( FD_LOAD( ulong, bus_mem+sizeof(fd_pubkey_t) )==17UL );
  ctx->adopt_result = (fd_votor_adopt_result_t){ .result=FD_VOTOR_ADOPT_SUCCESS, .root=90UL, .vote_slot=99UL, .vote_bound=103UL };
  after_frag( ctx, 0UL, 1UL, ctx->promotion.adopt_id, sizeof(ctx->adopt_result), 0UL, 0UL, stem );
  step_promote_wait_adopt( ctx, stem );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_SWITCH );
  FD_TEST( ctx->current_history.vote_bound==103UL );
  controller_fini( ctx );
}

static void
test_reject_peer_history( ulong advertised_tip, ulong rec_cnt, ulong trim, uchar reason ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  pair( ctx, 77UL, 1, 1000L );
  ctx->peer_floor = 100UL;
  ctx->cmd_nonce  = 1UL;
  make_history( &ctx->current_history, 100UL );
  ctx->last_vote_slot = 100UL;

  fd_failover_history_t history;
  make_peer_history( &history, 90UL, 99UL, rec_cnt );
  uchar payload[ FD_FAILOVER_DEMOTED_PAYLOAD_MAX ];
  ulong sz = fd_failover_demoted_encode( payload, ctx->request.id, OUR_BOOT_ID, advertised_tip, history.state, history.sz-trim );
  FD_TEST( sz );
  deliver( ctx, FD_FAILOVER_MSG_DEMOTED, payload, sz );
  FD_TEST( !ctx->adopt_request_id && !stem->seqs[ ctx->adopt_out_idx ] );
  ulong expected_floor = fd_ulong_max( 100UL, advertised_tip );
  FD_TEST( ctx->peer_floor==expected_floor );
  FD_TEST( ctx->last_vote_slot==100UL && fd_votor_hist_tip( &ctx->current_history )==100UL );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_ADOPTION_FAILED );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT && !holds_identity( ctx ) && !is_switch_pending( ctx ) );
  FD_TEST( ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_PROMOTE_REJECTED );
  fd_failover_promote_rejected_t reply;
  FD_TEST( fd_failover_promote_rejected_decode( &reply, ctx->tx.payload, ctx->tx.sz ) );
  FD_TEST( reply.handoff_id==ctx->request.id && reply.reason==reason );

  /* The peer can resend DEMOTED before it confirms our rejection. */
  ctx->tx.valid = 0;
  deliver( ctx, FD_FAILOVER_MSG_DEMOTED, payload, sz );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_HANDOFF_WAIT_RESULT && ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_PROMOTE_REJECTED );
  fd_failover_handoff_result_t result = { .handoff_id=reply.handoff_id, .result=FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_RESULT, &result, sizeof(result) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE && !ctx->request.id && !holds_identity( ctx ) );
  FD_TEST( ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_ADOPTION_FAILED );

  /* A later empty-history takeover must still cover the peer's reported votes. */
  publish_cmd_answer( ctx, stem );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, 1000L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( is_replay_ready( ctx ) && FD_LOAD( ulong, ctx->promotion.adopt.state )==expected_floor );
  controller_fini( ctx );
}

static void
test_rejected_history_bounds( ulong initial_floor, ulong advertised_tip, ulong tip, ulong last_leader_slot, ulong vote_bound, uchar reason, ulong expected_floor, ulong expected ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  pair( ctx, 77UL, 1, 1000L );
  ctx->peer_floor = initial_floor;
  ctx->cmd_nonce  = 1UL;
  static fd_votor_hist_t hist;
  fd_memset( &hist, 0, sizeof(hist) );
  hist.anchor           = 90UL;
  hist.last_leader_slot = last_leader_slot;
  hist.vote_bound       = vote_bound;
  hist.rec_cnt          = 1UL;
  hist.rec[ 0 ].slot    = tip;
  hist.rec[ 0 ].flags   = FD_VOTOR_HIST_FLAG_VOTED;
  fd_failover_history_t history;
  FD_TEST( !fd_votor_hist_ser( &hist, history.state, sizeof(history.state), &history.sz ) );
  uchar payload[ FD_FAILOVER_DEMOTED_PAYLOAD_MAX ];
  ulong sz = fd_failover_demoted_encode( payload, ctx->request.id, OUR_BOOT_ID, advertised_tip, history.state, history.sz );
  FD_TEST( sz );
  deliver( ctx, FD_FAILOVER_MSG_DEMOTED, payload, sz );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_ADOPTION_FAILED && !ctx->adopt_request_id );
  FD_TEST( ctx->peer_floor==expected_floor );
  fd_failover_promote_rejected_t reply;
  FD_TEST( ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_PROMOTE_REJECTED && fd_failover_promote_rejected_decode( &reply, ctx->tx.payload, ctx->tx.sz ) );
  FD_TEST( reply.handoff_id==ctx->request.id && reply.reason==reason );
  fd_failover_handoff_result_t result = { .handoff_id=ctx->request.id, .result=FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED };
  deliver( ctx, FD_FAILOVER_MSG_HANDOFF_RESULT, &result, sizeof(result) );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE );
  if( expected_floor>120UL ) {
    open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
    ctx->request.id = 901UL;
    pair( ctx, 77UL, 1, 1000L );
    make_history( &hist, 120UL );
    hist.anchor = 90UL;
    FD_TEST( !fd_votor_hist_ser( &hist, history.state, sizeof(history.state), &history.sz ) );
    sz = fd_failover_demoted_encode( payload, ctx->request.id, OUR_BOOT_ID, 120UL, history.state, history.sz );
    FD_TEST( sz );
    deliver( ctx, FD_FAILOVER_MSG_DEMOTED, payload, sz );
    FD_TEST( !ctx->adopt_request_id && ctx->tx.valid && ctx->tx.type==FD_FAILOVER_MSG_PROMOTE_REJECTED );
    FD_TEST( fd_failover_promote_rejected_decode( &reply, ctx->tx.payload, ctx->tx.sz ) && reply.reason==FD_FAILOVER_REJECT_ADOPTION_FAILED );
    result = (fd_failover_handoff_result_t){ .handoff_id=ctx->request.id, .result=FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED };
    deliver( ctx, FD_FAILOVER_MSG_HANDOFF_RESULT, &result, sizeof(result) );
    FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE );
  }
  publish_cmd_answer( ctx, stem );
  if( last_leader_slot!=FD_FAILOVER_SLOT_NULL || vote_bound!=FD_FAILOVER_SLOT_NULL ) {
    open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
    ctx->request.id = 902UL;
    pair( ctx, 77UL, 1, 1000L );
    make_history( &hist, 105UL );
    hist.anchor = 90UL;
    FD_TEST( !fd_votor_hist_ser( &hist, history.state, sizeof(history.state), &history.sz ) );
    sz = fd_failover_demoted_encode( payload, ctx->request.id, OUR_BOOT_ID, 105UL, history.state, history.sz );
    FD_TEST( sz );
    deliver( ctx, FD_FAILOVER_MSG_DEMOTED, payload, sz );
    FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY );
    step_promote_wait_replay( ctx, stem );
    FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_ADOPT );
    fd_votor_hist_t adopted;
    FD_TEST( !fd_votor_hist_de( bus_mem+FD_VOTOR_ADOPT_REQ_HDR_SZ, ctx->promotion.adopt.sz, &adopted ) );
    FD_TEST( fd_votor_hist_tip( &adopted )==105UL && adopted.last_leader_slot==last_leader_slot && adopted.vote_bound==vote_bound );
    FD_TEST( ctx->current_history.last_leader_slot==last_leader_slot && ctx->current_history.vote_bound==vote_bound );
    reject_promotion( ctx, FD_FAILOVER_REJECT_ADOPTION_FAILED, 0 );
    result = (fd_failover_handoff_result_t){ .handoff_id=ctx->request.id, .result=FD_FAILOVER_CONTROL_RESULT_HANDOFF_ABORTED };
    deliver( ctx, FD_FAILOVER_MSG_HANDOFF_RESULT, &result, sizeof(result) );
    FD_TEST( ctx->action==FD_FAILOVER_ACTION_IDLE );
    publish_cmd_answer( ctx, stem );
  }
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, 1000L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( is_replay_ready( ctx ) && FD_LOAD( ulong, ctx->promotion.adopt.state )==expected );
  controller_fini( ctx );
}

/* A full pool refuses new candidates. */
static void
fill( fd_failover_channel_t * ch,
      ulong                   idx,
      uint                    address,
      long                    deadline ) {
  struct candidate * c = &ch->candidates[ idx ];
  if( c->fd!=-1 ) close( c->fd );
  fd_memset( c, 0, sizeof(*c) );
  c->fd       = open( "/dev/null", O_RDONLY|O_CLOEXEC );
  FD_TEST( c->fd!=-1 );
  c->session  = -1;
  c->phase    = PHASE_TLS;
  c->address  = address;
  c->deadline = deadline;
}

/* Session OUTBOUND_IDX is reserved for our own dial, inbound peers
   share the rest.  The fixture fakes session ownership like pair(). */
static void
test_session_wait( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  fd_failover_channel_t  * ch  = ctx->channel;
  long now = FD_FAILOVER_ADMISSION_START_NANOS;

  /* Reserve the dial session, then fill every shared session with a
     verified inbound candidate. */
  start( ch, OUTBOUND_IDX, open( "/dev/null", O_RDONLY|O_CLOEXEC ), FD_IP4_ADDR(10,9,0,1), now, PHASE_TLS );
  ch->candidates[ OUTBOUND_IDX ].session = (int)OUTBOUND_IDX;
  ch->sessions[ OUTBOUND_IDX ].owner     = (int)OUTBOUND_IDX;
  for( ulong i=OUTBOUND_IDX+1UL; i<FD_FAILOVER_CHANNEL_SESSION_MAX; i++ ) {
    ulong idx = UNAUTHENTICATED_IDX+i;
    start( ch, idx, open( "/dev/null", O_RDONLY|O_CLOEXEC ), FD_IP4_ADDR(10,3,0,(uint)i), now, PHASE_TLS_START );
    ch->candidates[ idx ].session = (int)i;
    ch->sessions[ i ].owner       = (int)idx;
  }

  /* A further verified inbound candidate finds no shared session free, so
     acquire_session returns 0: it keeps its slot and is not dropped. */
  ulong waiter = UNAUTHENTICATED_IDX+FD_FAILOVER_CHANNEL_SESSION_MAX;
  start( ch, waiter, open( "/dev/null", O_RDONLY|O_CLOEXEC ), FD_IP4_ADDR(10,3,0,250), now, PHASE_TLS_START );
  FD_TEST( acquire_session( ch, waiter, 0 )==0 );
  FD_TEST( ch->candidates[ waiter ].fd!=-1 && ch->candidates[ waiter ].session==-1 );

  /* Freeing the reserved dial session does not help an inbound waiter:
     it is reserved for OUTBOUND_IDX only. */
  ch->sessions[ OUTBOUND_IDX ].owner       = -1;
  ch->candidates[ OUTBOUND_IDX ].session   = -1;
  FD_TEST( acquire_session( ch, waiter, 0 )==0 );
  FD_TEST( ch->candidates[ waiter ].session==-1 );

  /* Freeing a shared session lets the waiter claim it. */
  ulong freed = UNAUTHENTICATED_IDX+OUTBOUND_IDX+1UL;
  ch->sessions[ ch->candidates[ freed ].session ].owner = -1;
  ch->candidates[ freed ].session = -1;
  ulong free_shared = 0UL;
  for( ulong i=OUTBOUND_IDX+1UL; i<FD_FAILOVER_CHANNEL_SESSION_MAX; i++ ) free_shared += ch->sessions[ i ].owner==-1;
  FD_TEST( free_shared==1UL );

  /* The candidate pool is far larger than the session pool. */
  FD_TEST( FD_FAILOVER_CHANNEL_CANDIDATE_MAX>=256UL*FD_FAILOVER_CHANNEL_SESSION_MAX );

  for( ulong i=0UL; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) {
    ch->candidates[ i ].session = -1;
    if( ch->candidates[ i ].fd!=-1 ) close_candidate( ch, &ch->candidates[ i ] );
  }
  FD_TEST( ch->live==0UL );
  controller_fini( ctx );
}

/* test_demoter_is_a_sighting: the peer that handed the identity to us
   counts as a sign of life like any peer that says it runs it. */
static void
test_demoter_is_a_sighting( void ) {
  int busy = 0;
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  pair( ctx, 77UL, 1, 1000L );
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( ctx->holder_seen_at==1000L );
  /* Its DEMOTED: a history whose adoption we refuse (replay stalls). */
  static uchar payload[ FD_FAILOVER_DEMOTED_PAYLOAD_MAX ];
  fd_failover_history_t history; make_peer_history( &history, 300UL, 300UL, 1UL );
  ulong sz = fd_failover_demoted_encode( payload, 900UL, OUR_BOOT_ID, 300UL, history.state, history.sz );
  FD_TEST( sz );
  ctx->replay_slot = 100UL;
  deliver( ctx, FD_FAILOVER_MSG_DEMOTED, payload, sz );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY && ctx->promotion.from_peer );
  ctx->cmd_nonce   = 1UL;
  ctx->deadline_at = fd_failover_clock()-1L;
  step_controller( ctx, stem );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_ADOPTION_FAILED );
  FD_TEST( ctx->reply.state!=FD_FAILOVER_REPLY_NONE );
  /* Still paired with it: live, whatever it did on this session. */
  fd_keepalive_rx( ctx->channel->keepalive, 1001L );
  poll_peer( ctx, 1001L, &busy );
  FD_TEST( ctx->holder_seen_at==1001L );
  ctx->cmd_nonce = 0UL; ctx->cmd_done = 0;
  long later = 1001L+FD_FAILOVER_GOSSIP_FRESH_NANOS;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, later )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  /* Its session ended (it hangs up after its HANDOFF_RESULT): a sign of
     life for the window after its last frame, then a takeover goes ahead. */
  unpair_session( ctx );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, later-1L )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE, later-1L )==FD_FAILOVER_CMD_PENDING );
  reset_controller( ctx );
  ctx->holder_seen_at = 1001L;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, later )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->action==FD_FAILOVER_ACTION_PROMOTE_WAIT_REPLAY && !ctx->promotion.from_peer );
  controller_fini( ctx );
}

/* test_restarted_holder_heard: the holder's new boot pairing is a
   sighting, so a takeover right after is refused. */
static void
test_restarted_holder_heard( void ) {
  int busy = 0;
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  open_request( ctx, FD_FAILOVER_ACTION_HANDOFF_WAIT_PEER );
  ctx->request.until = 1000L+FD_FAILOVER_DEADLINE_NANOS;
  ctx->cmd_nonce = 1UL;
  pair( ctx, 78UL, 1, 1000L ); /* a new boot of the holder, the request is bound to 77 */
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_PEER_RESTARTED );
  FD_TEST( fd_failover_channel_state( ctx->channel )!=FD_FAILOVER_SESSION_PAIRED && ctx->holder_seen_at==1000L );
  ctx->cmd_nonce = 0UL; ctx->cmd_done = 0;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, 1001L )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  controller_fini( ctx );
}

static void
test_incompatible_offer_preserves_sighting( void ) {
  int busy = 0;
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  fd_failover_channel_t * ch = ctx->channel;
  ctx->target_since = 1000L-FD_FAILOVER_GOSSIP_FRESH_NANOS;
  pair( ctx, 77UL, 1, 1000L );
  poll_peer( ctx, 1000L, &busy );
  FD_TEST( ctx->holder_seen_at==1000L );
  hang_up( ctx, 1001L );

  fd_tls_sign_t signer = { .ctx=ctx, .sign_fn=sign_ed25519 };
  FD_TEST( !fd_failover_tls_ctx_init( &ch->tls_ctx, ctx->hello.staked_pubkey, signer ) );
  fd_failover_admission_start_t offer = { .magic=FD_FAILOVER_ADMISSION_MAGIC, .hello=ctx->hello };
  offer.hello.version = FD_FAILOVER_ADMISSION_VERSION_DEFAULT;
  offer.hello.boot_id = 77UL;
  offer.hello.holds   = 1U;
  uchar client_hello[ FD_FAILOVER_CLIENT_HELLO_MAX+sizeof(fd_tlsrec_hdr_t) ];
  offer.client_hello_sz = (ushort)test_client_hello( client_hello, sizeof(client_hello), (uchar const *)ALPN_V2, sizeof(ALPN_V2)-1UL, 1 );
  int sockets[2];
  FD_TEST( !socketpair( AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, sockets ) );
  start( ch, UNAUTHENTICATED_IDX, sockets[0], FD_IP4_ADDR(10,0,0,2), 2000L, PHASE_START_RECV );
  FD_TEST( send( sockets[1], &offer, sizeof(offer), MSG_NOSIGNAL )==(long)sizeof(offer) );
  poll_peer( ctx, 2000L, &busy );
  FD_TEST( ch->candidates[ UNAUTHENTICATED_IDX ].rx_used==sizeof(offer) );
  FD_TEST( send( sockets[1], client_hello, offer.client_hello_sz, MSG_NOSIGNAL )==(long)offer.client_hello_sz );
  poll_peer( ctx, 2001L, &busy );
  FD_TEST( !ch->live && ch->generation==1UL );
  close( sockets[1] );

  FD_TEST( ctx->holder_seen_at==1000L );
  long expires = 1000L+FD_FAILOVER_GOSSIP_FRESH_NANOS;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, expires-1L )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, expires    )==FD_FAILOVER_CMD_PENDING );
  controller_fini( ctx );
}

/* test_quick_wait_reaches_holder: the quick wait covers a dial nobody
   answers, a demotion under way gets the full deadline. */
static void
test_quick_wait_reaches_holder( void ) {
  int busy = 0;
  fd_failover_tile_ctx_t * ctx = controller_init( 0 );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,2);
  fd_adminctl_failover_req_t req = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_HANDOFF, .flags=FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER|FD_ADMINCTL_FAILOVER_FLAG_FORCE };
  FD_TEST( apply_control( ctx, &req, 1000L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->request.quick && ctx->request.until==1000L+FD_FAILOVER_FORCE_WAIT_NANOS );
  pair( ctx, 77UL, 1, 2000L );
  poll_peer( ctx, 2000L, &busy );
  FD_TEST( ctx->request.send_cnt==1UL && ctx->request.peer.boot_id==77UL );
  FD_TEST( ctx->request.peer.auth==FD_FAILOVER_AUTH_ED25519 );
  FD_TEST( ctx->request.until==2000L+FD_FAILOVER_DEADLINE_NANOS );
  /* Not yet overdue at what was the quick deadline. */
  ctx->cmd_nonce = 1UL;
  poll_peer( ctx, 1000L+FD_FAILOVER_FORCE_WAIT_NANOS+1L, &busy );
  FD_TEST( !ctx->cmd_done && ctx->request.id );
  /* The sighting is the holder's last frame, not the poll. */
  long late = 2000L+FD_FAILOVER_DEADLINE_NANOS-1L;
  poll_peer( ctx, late, &busy );
  FD_TEST( ctx->holder_seen_at==2000L );
  fd_keepalive_rx( ctx->channel->keepalive, late-1L ); /* a KEEPALIVE from the holder */
  poll_peer( ctx, late, &busy );
  FD_TEST( ctx->holder_seen_at==late-1L );
  end_request( ctx, late, FD_FAILOVER_HANDOFF_DECLINED );
  ctx->cmd_nonce = 0UL; ctx->cmd_done = 0;
  ctx->target_since = 0L;
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, late+1L )==FD_FAILOVER_CONTROL_RESULT_HOLDER_LIVE );
  FD_TEST( operator_promote( ctx, FD_ADMINCTL_FAILOVER_FLAG_TAKEOVER, late-1L+FD_FAILOVER_GOSSIP_FRESH_NANOS )==FD_FAILOVER_CMD_PENDING );
  controller_fini( ctx );

  /* A request a holder already has, paused at its deadline and resumed
     with --force, keeps the holder's full budget, not the quick wait. */
  ctx = controller_init( 0 );
  ctx->staked_addr = FD_IP4_ADDR(10,0,0,2);
  FD_TEST( operator_cmd( ctx, FD_ADMINCTL_FAILOVER_CMD_HANDOFF, 0U, 0 )==FD_FAILOVER_CMD_PENDING );
  pair( ctx, 77UL, 1, 2000L );
  poll_peer( ctx, 2000L, &busy );
  FD_TEST( ctx->request.send_cnt==1UL );
  ctx->cmd_nonce = 1UL;
  poll_peer( ctx, ctx->request.until, &busy );
  FD_TEST( ctx->cmd_done && ctx->cmd_result==FD_FAILOVER_CONTROL_RESULT_TIMEOUT && is_request_paused( ctx ) );
  ctx->cmd_nonce = 0UL; ctx->cmd_done = 0;
  FD_TEST( apply_control( ctx, &req, 5000L )==FD_FAILOVER_CMD_PENDING );
  FD_TEST( ctx->request.send_cnt==1UL && ctx->request.until==5000L+FD_FAILOVER_DEADLINE_NANOS );
  end_request( ctx, 5000L, FD_FAILOVER_HANDOFF_DECLINED );
  controller_fini( ctx );
}


static void
test_listen_slot( void ) {
  fd_failover_tile_ctx_t * ctx = controller_init( 1 );
  fd_failover_channel_t  * ch  = ctx->channel;
  long now      = FD_FAILOVER_ADMISSION_START_NANOS;
  uint stranger = FD_IP4_ADDR(10,2,0,1);
  uint known    = FD_IP4_ADDR(10,2,0,2);
  remember_source( ch, known, FD_FAILOVER_AUTH_ED25519, now );
  FD_TEST( listen_slot( ch, stranger, now )==UNAUTHENTICATED_IDX );
  FD_TEST( listen_slot( ch, known,    now )==ADMITTED_IDX );
  ch->tls_ctx.min_auth = 2U;
  FD_TEST( listen_slot( ch, known,    now )==UNAUTHENTICATED_IDX );
  ch->tls_ctx.min_auth = 0U;
  FD_TEST( listen_slot( ch, known,    now )==ADMITTED_IDX );
  for( ulong i=0UL; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) fill( ch, i, FD_IP4_ADDR(10,1,0,(uint)i), now+100L+(long)i );
  FD_TEST( listen_slot( ch, stranger, now )==FD_FAILOVER_CHANNEL_CANDIDATE_MAX );
  FD_TEST( listen_slot( ch, known,    now )==FD_FAILOVER_CHANNEL_CANDIDATE_MAX );
  close( ch->candidates[ UNAUTHENTICATED_IDX ].fd );
  ch->candidates[ UNAUTHENTICATED_IDX ].fd = -1;
  FD_TEST( listen_slot( ch, stranger, now )==UNAUTHENTICATED_IDX );
  FD_TEST( listen_slot( ch, known,    now )==FD_FAILOVER_CHANNEL_CANDIDATE_MAX ); /* only the admitted slot, never the pool */
  FD_TEST( ch->candidates[ OUTBOUND_IDX ].fd!=-1 && ch->candidates[ ADMITTED_IDX ].fd!=-1 );
  FD_TEST( listen_slot( ch, known, now+FD_FAILOVER_CHANNEL_IDLE_NANOS )==UNAUTHENTICATED_IDX ); /* forgotten once idle */
  for( ulong i=0UL; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) if( ch->candidates[ i ].fd!=-1 ) {
    close( ch->candidates[ i ].fd );
    ch->candidates[ i ].fd = -1;
  }
  controller_fini( ctx );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  FD_TEST( fd_failover_channel_footprint()<=sizeof(ch_mem) );
  test_handoff();
  test_no_final_state();
  test_empty_vote_frame();
  test_rejected_same_tip_history();
  test_empty_frame_raises_bounds();
  test_request_replay_behind();
  test_demote_drain();
  test_operator_switch();
  test_operator_failover_identity();
  test_standby_vote_counts();
  test_reconnect_auth();
  test_result_wait_peer_restart();
  test_result_wait_deadline();
  test_demote_wait_ack_deadline();
  test_session_change_drops_result();
  test_request_address();
  test_abort_answers_requester();
  test_wait_result_redials();
  test_refused_command_keeps_stuck();
  test_dialed_non_holder();
  test_restarted_peer_new_request();
  test_force_empty_bound();
  test_promote_flags();
  test_ranked_installed_refuses();
  test_adopt_capacity_retry();
  test_reject_peer_history(  99UL, 6UL, 0UL, FD_FAILOVER_REJECT_ADOPTION_FAILED   ); /* below floor */
  test_reject_peer_history( 101UL, 6UL, 1UL, FD_FAILOVER_REJECT_ADOPTION_FAILED   ); /* truncated */
  test_reject_peer_history( 101UL, 0UL, 0UL, FD_FAILOVER_REJECT_ADOPTION_FAILED   ); /* empty */
  test_reject_peer_history( 151UL, 6UL, 0UL, FD_FAILOVER_REJECT_ADOPTION_MISMATCH ); /* tip mismatch */
  test_rejected_history_bounds( 100UL,                 99UL,  99UL, 116UL,                 119UL,                 FD_FAILOVER_REJECT_ADOPTION_FAILED,   100UL, 119UL );
  test_rejected_history_bounds( 100UL,                 99UL,  99UL, 116UL,                 FD_FAILOVER_SLOT_NULL, FD_FAILOVER_REJECT_ADOPTION_FAILED,   100UL, 116UL );
  test_rejected_history_bounds( 100UL,                 99UL,  99UL, FD_FAILOVER_SLOT_NULL, FD_FAILOVER_SLOT_NULL, FD_FAILOVER_REJECT_ADOPTION_FAILED,   100UL, 100UL );
  test_rejected_history_bounds( FD_FAILOVER_SLOT_NULL, 99UL, 151UL, FD_FAILOVER_SLOT_NULL, FD_FAILOVER_SLOT_NULL, FD_FAILOVER_REJECT_ADOPTION_MISMATCH, 151UL, 151UL );
  test_rejected_history_bounds( 100UL,                 99UL, 151UL, FD_FAILOVER_SLOT_NULL, FD_FAILOVER_SLOT_NULL, FD_FAILOVER_REJECT_ADOPTION_MISMATCH, 151UL, 151UL );
  test_session_wait();
  test_demoter_is_a_sighting();
  test_restarted_holder_heard();
  test_incompatible_offer_preserves_sighting();
  test_quick_wait_reaches_holder();
  test_listen_slot();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
