#include "fd_snapmk_tile.c"

#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>

/* The last snaprd buffer stays live until the compressor flushes and
   returns its data credits.  No further disk pass is needed to free it. */
static void
check_disk_flush( void ) {
  static fd_snapmk_t ctx[1];
  fd_frag_meta_t meta[16] = {0};
  fd_frag_meta_t * mcache = meta;
  ulong seq = 0UL, depth = 16UL, credits = 16UL, min_credits = 16UL;
  int reliable = 1;
  fd_stem_context_t stem[1] = {{
    .mcaches = &mcache, .seqs = &seq, .depths = &depth,
    .cr_avail = &credits, .min_cr_avail = &min_credits,
    .cr_decrement_amount = 1UL, .out_reliable = &reliable
  }};
  ulong ack = 0UL;
  atomic_ulong rd_fseq = 0UL;
  ctx->rd_fseq = &rd_fseq;
  ctx->zp_cons_fseq[0] = &ack;
  ctx->zp_cnt = 1UL;
  ctx->zp_ready = 1UL;
  ctx->in_kind[0] = IN_KIND_SNAPZP;
  ctx->state = SNAPMK_STATE_ACCDB_DISK;
  ctx->accparse->input_active = 1;
  int busy = 0, poll = 1;
  ulong end = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_FRAG, 0, 1, 0 );
  FD_TEST( !snaprd_frag( ctx, stem, 15UL, 0UL, 0UL, end, 0UL ) );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->state==SNAPMK_STATE_ACCDB_DISK_FLUSH && seq==1UL && !rd_fseq );
  FD_TEST( fd_frag_meta_ctl_orig( meta[0].ctl )==FD_BACKUP_ORIG_FLUSH );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, 0UL, 0UL, 0UL, meta[0].ctl, 0UL, 0UL, stem ) );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->state==SNAPMK_STATE_ACCDB_DISK_FLUSH && !rd_fseq );
  ack = seq;
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->state==SNAPMK_STATE_ACCDB_DISK_FINISH && rd_fseq==16UL );
}

static void
check_done_replies( void ) {
  static fd_snapmk_t ctx[1];
  ctx->state = SNAPMK_STATE_DONE;
  ctx->zp_cnt = 2UL;
  ctx->zp_ack_pending = 3UL;
  fd_backup_done_msg_t a __attribute__((aligned(FD_CHUNK_ALIGN))) = { .account_cnt = 2UL, .cached_account_cnt = 2UL, .compress_ticks = 5UL };
  fd_backup_done_msg_t b __attribute__((aligned(FD_CHUNK_ALIGN))) = { .account_cnt = 3UL, .disk_account_cnt = 3UL, .compress_ticks = 7UL };
  ctx->in_kind[0] = IN_KIND_SNAPZP;
  ctx->in_kind[1] = IN_KIND_SNAPZP+1;
  ctx->zp_in[0].mem = &a;
  ctx->zp_in[1].mem = &b;
  ulong ctl = fd_frag_meta_ctl( FD_BACKUP_ORIG_DONE, 0, 1, 0 );
  FD_TEST( !returnable_frag( ctx, 1UL, 0UL, 0UL, 0UL, sizeof(b), ctl, 0UL, 0UL, NULL ) );
  FD_TEST( ctx->zp_ack_pending==1UL && ctx->zp_totals.account_cnt==3UL );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, 0UL, 0UL, sizeof(a), ctl, 0UL, 0UL, NULL ) );
  FD_TEST( !ctx->zp_ack_pending && ctx->zp_totals.account_cnt==5UL );
  FD_TEST( ctx->zp_totals.cached_account_cnt==2UL && ctx->zp_totals.disk_account_cnt==3UL );
  FD_TEST( ctx->zp_totals.compress_ticks==12UL );
}

/* Acknowledge the request to resume compaction, as accdb would. */
static void *
resume_accdb( void * arg ) {
  ulong * sync = arg;
  long deadline = fd_log_wallclock() + (long)5e9;
  while( fd_accdb_snapshot_sync_state( sync )!=FD_ACCDB_SNAPSHOT_SYNC_DONE ) {
    FD_TEST( fd_log_wallclock()<deadline );
    FD_YIELD();
  }
  fd_accdb_snapshot_sync_advance( sync, FD_ACCDB_SNAPSHOT_SYNC_IDLE );
  return NULL;
}

/* Make the partial name a directory so recycling the completed full
   fails after DELETED.  The old file must be announced again. */
static void
check_failed_recycle( fd_snapmk_t * ctx,
                      int           fd ) {
  int pool_fd = FD_SNAP_FD( 0U );
  FD_TEST( dup2( fd, pool_fd )==pool_fd );
  char partial[ FD_SNAP_NAME_MAX ];
  fd_snap_pool_partial_name( partial, 0U );
  FD_TEST( !mkdirat( ctx->snap_dir_fd, partial, 0700 ) );

  fd_frag_meta_t meta[16] = {0};
  fd_frag_meta_t * mcache = meta;
  ulong depth = 16UL, seq = 0UL, credits = 16UL, min_credits = 16UL;
  int reliable = 1;
  fd_stem_context_t stem[1] = {{
    .mcaches = &mcache, .seqs = &seq, .depths = &depth,
    .cr_avail = &credits, .min_cr_avail = &min_credits,
    .cr_decrement_amount = 1UL, .out_reliable = &reliable
  }};
  uchar out[4096] __attribute__((aligned(FD_CHUNK_ALIGN)));
  ulong published = 0UL;
  ctx->out.mem = out;
  ctx->out.wmark = (sizeof(out)-sizeof(fd_snapmk_msg_t))/FD_CHUNK_SZ;
  ctx->out.seq_prod = &published;
  ctx->snap_full_max = ctx->snap_max = 1U;
  ctx->pool_sz[0] = 0UL;
  ctx->bank->f.slot = 44UL;
  ctx->state = SNAPMK_STATE_IDLE;
  ctx->base_slot = ULONG_MAX;
  fd_cstr_ncpy( ctx->final_name, "replacement", sizeof(ctx->final_name) );
  ctx->snap_idx = snap_pool_acquire( ctx, stem );
  ctx->snap_fd = FD_SNAP_FD( ctx->snap_idx );
  FD_TEST( ctx->snap_idx==0U && ctx->error==FD_BACKUP_ERR_WRITE_FAILED );
  FD_TEST( published==1UL && meta[0].sig==FD_SNAPMK_MSG_DELETED );

  /* Resume at the point where all workers have acknowledged FAIL. */
  ulong sync = FD_ACCDB_SNAPSHOT_SYNC_RUNNING;
  ctx->accdb_snapshot_sync = &sync;
  ctx->state = SNAPMK_STATE_FAIL;
  ctx->reset_sent = 1;
  int poll = 1, busy = 0;
  pthread_t thread;
  FD_TEST( !pthread_create( &thread, NULL, resume_accdb, &sync ) );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( !pthread_join( thread, NULL ) );

  FD_TEST( published==3UL && meta[1].sig==FD_SNAPMK_MSG_FOUND && meta[2].sig==FD_SNAPMK_MSG_FAILED );
  fd_snapmk_msg_found_t const * found = fd_chunk_to_laddr_const( out, meta[1].chunk );
  FD_TEST( found->slot==43UL && found->base_slot==ULONG_MAX && !strcmp( found->name, "snapshot" ) );
  FD_TEST( found->sz==5UL && ctx->pool_sz[0]==5UL );
  fd_snapmk_msg_failed_t const * failed = fd_chunk_to_laddr_const( out, meta[2].chunk );
  FD_TEST( failed->slot==44UL && failed->err==FD_BACKUP_ERR_WRITE_FAILED );
  FD_TEST( ctx->metrics.snapshots_failed[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ]==1UL );
  char data[5];
  FD_TEST( pread( pool_fd, data, sizeof(data), 0L )==5L && !memcmp( data, "retry", 5UL ) );
  FD_TEST( !close( pool_fd ) );
  FD_TEST( !unlinkat( ctx->snap_dir_fd, partial, AT_REMOVEDIR ) );
}

static void
check_file_errors( void ) {
  static fd_snapmk_t ctx[1];
  static fd_bank_t bank[1];
  ctx->bank = bank;
  ctx->bank->f.slot = 43UL;
  ctx->pool[0].full_slot = ULONG_MAX;
  ctx->state = SNAPMK_STATE_EOF_MARKER;
  ctx->start_time = fd_log_wallclock();

  int full = open( "/dev/full", O_WRONLY );
  FD_TEST( full>=0 );
  fd_cstr_ncpy( ctx->snap_dir, "/dev", sizeof(ctx->snap_dir) );
  fd_cstr_ncpy( ctx->pool[0].name, "full", sizeof(ctx->pool[0].name) );
  ctx->snap_fd = full;
  FD_TEST( !snapmk_write( ctx, "data", 4UL ) && ctx->error==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE );
  ctx->error = FD_BACKUP_SUCCESS;
  snapmk_done_rename( ctx ); /* fsync on /dev/full fails */
  FD_TEST( ctx->error==FD_BACKUP_ERR_WRITE_FAILED && ctx->state==SNAPMK_STATE_EOF_MARKER );
  FD_TEST( !close( full ) );

  /* A failed rename leaves a reusable partial file. */
  char dir[] = "/tmp/test_snapmk_tile.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  int dfd = open( dir, O_RDONLY|O_DIRECTORY );
  FD_TEST( dfd>=0 );
  fd_cstr_ncpy( ctx->snap_dir, dir, sizeof(ctx->snap_dir) );
  ctx->snap_dir_fd = dfd;
  fd_snap_pool_partial_name( ctx->pool[0].name, 0U );
  int fd = openat( dfd, ctx->pool[0].name, O_CREAT|O_EXCL|O_RDWR, 0600 );
  FD_TEST( fd>=0 );
  ctx->snap_fd = fd;
  ctx->error = FD_BACKUP_SUCCESS;
  FD_TEST( snapmk_write( ctx, "data", 4UL )==4UL );
  fd_cstr_ncpy( ctx->final_name, "missing/snapshot", sizeof(ctx->final_name) );
  snapmk_done_rename( ctx );
  FD_TEST( ctx->error==FD_BACKUP_ERR_WRITE_FAILED && ctx->pool[0].full_slot==ULONG_MAX );
  FD_TEST( !ctx->metrics.snapshots_finished[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ] );
  snapmk_discard( ctx );
  FD_TEST( snapmk_fail_result( ctx->error )==FD_EVENT_SNAPSHOT_CREATED_RESULT_WRITE_FAILED );
  FD_TEST( !lseek( fd, 0L, SEEK_END ) );
  ctx->error = FD_BACKUP_SUCCESS;

  ctx->snap_fd = fd;
  fd_cstr_ncpy( ctx->final_name, "snapshot", sizeof(ctx->final_name) );
  FD_TEST( snapmk_write( ctx, "retry", 5UL )==5UL );
  snapmk_done_rename( ctx );
  FD_TEST( ctx->state==SNAPMK_STATE_DONE && ctx->final_sz==5UL && ctx->pool[0].full_slot==43UL );
  check_failed_recycle( ctx, fd );
  FD_TEST( !unlinkat( dfd, ctx->pool[0].name, 0 ) );
  FD_TEST( !close( fd ) && !close( dfd ) && !rmdir( dir ) );
}

static void
check_cancel( int             incremental,
              fd_backup_err_t err,
              int             expected_result ) {
  static fd_snapmk_t ctx[1];
  static fd_bank_t bank[1];
  static fd_backup_overrun_t overrun[1];
  FD_TEST( !ctx->error );
  ctx->in_kind[0] = IN_KIND_SNAPRD;
  ctx->in_kind[1] = IN_KIND_SNAPZP;
  ctx->in_kind[2] = IN_KIND_SNAPZP+1;
  overrun->slot[0].seq = UINT_MAX;
  ctx->overrun = overrun;
  ctx->bank    = bank;
  ctx->bank->f.slot = 42UL;
  ctx->incremental = incremental;
  ctx->base_slot = incremental ? 40UL : ULONG_MAX;
  ctx->snap_idx = 0U;
  ctx->pool[0].full_slot = ULONG_MAX;
  ctx->state = incremental ? SNAPMK_STATE_ACCDB_DELTA : SNAPMK_STATE_ACCDB_DISK;
  ulong type = incremental ? FD_METRICS_ENUM_SNAP_TYPE_V_INCREMENTAL_IDX : FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX;
  ulong failed_before = ctx->metrics.snapshots_failed[ type ];
  ulong sync = FD_ACCDB_SNAPSHOT_SYNC_RUNNING;
  ctx->accdb_snapshot_sync = &sync;

  /* Two compressors and the link back to replay. */
  fd_frag_meta_t meta[3][16] = {0};
  fd_frag_meta_t * mcaches[] = { meta[0], meta[1], meta[2] };
  ulong depths[] = { 16UL, 16UL, 16UL };
  ulong seqs[] = { 0UL, 1UL, 0UL };
  ulong credits[] = { 16UL, 15UL, 16UL };
  ulong min_credits = 15UL;
  int reliable[] = { 1, 1, 1 };
  fd_stem_context_t stem[1] = {{
    .mcaches = mcaches, .seqs = seqs, .depths = depths,
    .cr_avail = credits, .min_cr_avail = &min_credits,
    .cr_decrement_amount = 1UL, .out_reliable = reliable
  }};
  ulong ack[2] = {0};
  ctx->zp_cnt = 2UL;
  ctx->zp_cons_fseq[0] = &ack[0];
  ctx->zp_cons_fseq[1] = &ack[1];
  atomic_ulong rd_fseq = 0UL;
  ctx->rd_fseq = &rd_fseq;
  fd_snapmk_msg_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  ulong published = 0UL;
  ctx->out.mem      = msg;
  ctx->out.out_idx  = 2UL;
  ctx->out.seq_prod = &published;

  int fd = memfd_create( "test_snapmk_tile", 0U );
  FD_TEST( fd>=0 );
  ctx->snap_fd = fd;
  FD_TEST( snapmk_write( ctx, "data", 4UL )==4UL );
  int busy = 0, blocked = 1, poll = 1;
  credits[1] = 0UL;
  ctx->zp_ready = 0UL;
  ctx->disk_out_idx = 1;
  ctx->rd_seq = 0UL;
  ulong pending = 0UL;
  ctx->rd_shadow[1] = &pending;
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( !blocked );

  /* An error must get through even when a work link has no credit. */
  ulong error = fd_frag_meta_ctl( FD_BACKUP_ORIG_ERROR, 0, 0, 0 );
  FD_TEST( !returnable_frag( ctx, 1UL, 0UL, (ulong)err, 0UL, 0UL, error, 0UL, 0UL, stem ) );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( published==1UL && meta[2][0].sig==FD_SNAPMK_MSG_CTRL_ERROR );
  FD_TEST( !snapmk_write( ctx, "more", 4UL ) );
  FD_TEST( ctx->state==SNAPMK_STATE_FAIL );

  /* Discard late data and keep the first error. */
  ulong data = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_FRAG, 0, 0, 0 );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, 0UL, 0UL, 32UL, data, 0UL, 32UL, stem ) );
  FD_TEST( !returnable_frag( ctx, 2UL, 0UL, FD_BACKUP_ERR_TOO_MANY_ACCOUNTS, 0UL, 0UL, error, 0UL, 0UL, stem ) );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( published==1UL && !ctx->reset_sent );

  /* FAIL follows the last data credit.  An old FLUSH acknowledgment
     cannot stand in for a reset acknowledgment. */
  ack[1] = seqs[1];
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( published==2UL && meta[2][1].sig==FD_SNAPMK_MSG_CTRL_FAIL );
  ulong reset = fd_frag_meta_ctl( FD_BACKUP_ORIG_FAIL, 0, 1, 0 );
  ulong flush = fd_frag_meta_ctl( FD_BACKUP_ORIG_FLUSH, 0, 0, 0 );
  FD_TEST( !returnable_frag( ctx, 1UL, 1UL, 0UL, 0UL, 0UL, reset, 0UL, 0UL, stem ) );
  FD_TEST( !returnable_frag( ctx, 2UL, 1UL, 0UL, 0UL, 0UL, flush, 0UL, 0UL, stem ) );
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( !blocked && rd_fseq==1UL && ctx->zp_ack_pending==2UL );
  FD_TEST( !returnable_frag( ctx, 0UL, 1UL, 0UL, 0UL, 0UL, reset, 0UL, 0UL, stem ) );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( published==2UL && lseek( fd, 0L, SEEK_END )==4L && sync==FD_ACCDB_SNAPSHOT_SYNC_RUNNING );
  FD_TEST( !returnable_frag( ctx, 2UL, 2UL, 0UL, 0UL, 0UL, reset, 0UL, 0UL, stem ) );
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( !blocked && rd_fseq==2UL && !ctx->zp_ack_pending && !ctx->rd_reset_pending );
  fd_event_snapshot_created_t event[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_frag_meta_t events[16];
  ulong event_seq = 0UL;
  fd_event_reporter_t reporter = { .mem = (void *)event, .mtu = sizeof(event),
                                   .mcache = events, .depth = 16UL, .seq_store = &event_seq };
  fd_event_tl = &reporter;
  pthread_t thread;
  FD_TEST( !pthread_create( &thread, NULL, resume_accdb, &sync ) );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( !pthread_join( thread, NULL ) );
  fd_event_tl = NULL;
  FD_TEST( event_seq==1UL && event->result==expected_result );
  FD_TEST( published==3UL && meta[2][2].sig==FD_SNAPMK_MSG_FAILED && !poll );
  FD_TEST( msg->failed.err==err );
  FD_TEST( msg->failed.slot==42UL && msg->failed.base_slot==ctx->base_slot );
  FD_TEST( sync==FD_ACCDB_SNAPSHOT_SYNC_IDLE && ctx->state==SNAPMK_STATE_SLEEP && !ctx->error );
  FD_TEST( ctx->snap_fd==-1 && ctx->snap_idx==UINT_MAX && !lseek( fd, 0L, SEEK_END ) );
  FD_TEST( ctx->metrics.snapshots_failed[ type ]==failed_before+1UL );
  FD_TEST( !close( fd ) );

  /* accdb can reject an incremental before any worker starts. */
  if( incremental ) {
    ctx->state = SNAPMK_STATE_FAIL;
    ctx->error = FD_BACKUP_ERR_TOO_MANY_ACCOUNTS;
    fd_event_tl = &reporter;
    after_credit( ctx, stem, &poll, &busy );
    fd_event_tl = NULL;
    FD_TEST( ctx->state==SNAPMK_STATE_SLEEP && !ctx->error );
    FD_TEST( published==4UL && msg->failed.err==FD_BACKUP_ERR_TOO_MANY_ACCOUNTS );
    FD_TEST( event_seq==2UL && event->result==FD_EVENT_SNAPSHOT_CREATED_RESULT_TOO_MANY_INCREMENTAL_ACCOUNTS );
    FD_TEST( ctx->metrics.snapshots_failed[ type ]==failed_before+2UL );
    FD_TEST( seqs[0]==ack[0] && seqs[1]==ack[1] );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  check_disk_flush();
  check_done_replies();
  check_file_errors();
  FD_TEST( fd_snap_pool_error( ENOSPC )==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE );
  FD_TEST( fd_snap_pool_error( EDQUOT )==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE );
  FD_TEST( fd_snap_pool_error( EIO )==FD_BACKUP_ERR_WRITE_FAILED );
  FD_TEST( fd_snap_pool_error( ECANCELED )==FD_BACKUP_ERR_CANCELLED );
  check_cancel( 0, FD_BACKUP_ERR_CANCELLED,             FD_EVENT_SNAPSHOT_CREATED_RESULT_CANCELLED             );
  check_cancel( 0, FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE, FD_EVENT_SNAPSHOT_CREATED_RESULT_NOT_ENOUGH_DISK_SPACE );
  check_cancel( 1, FD_BACKUP_ERR_WRITE_FAILED,          FD_EVENT_SNAPSHOT_CREATED_RESULT_WRITE_FAILED          );
  check_cancel( 1, FD_BACKUP_ERR_SHORT_WRITE,           FD_EVENT_SNAPSHOT_CREATED_RESULT_WRITE_FAILED          );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
