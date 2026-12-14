#include "fd_snapmk_tile.c"

#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>

static void
check_file_errors( void ) {
  static fd_snapmk_t ctx[1];
  static fd_bank_t bank[1];
  static fd_backup_stats_t stats[1];
  ctx->stats = stats;
  ctx->bank = bank;
  ctx->bank->f.slot = 43UL;
  ctx->pool[0].full_slot = ULONG_MAX;
  ctx->state = SNAPMK_STATE_EOF_MARKER;
  ctx->start_time = fd_log_wallclock();

  int full = open( "/dev/full", O_WRONLY );
  FD_TEST( full>=0 );
  ctx->snap_fd = full;
  FD_TEST( !snapmk_write( ctx, "data", 4UL ) && fd_backup_error( stats )==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE );
  fd_backup_reset( stats );
  snapmk_done_rename( ctx ); /* fsync on /dev/full fails */
  FD_TEST( fd_backup_error( stats )==FD_BACKUP_ERR_WRITE_FAILED && ctx->state==SNAPMK_STATE_EOF_MARKER );
  FD_TEST( !close( full ) );

  /* A failed rename leaves a reusable partial file. */
  char dir[] = "/tmp/test_snapmk_tile.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  int dfd = open( dir, O_RDONLY|O_DIRECTORY );
  FD_TEST( dfd>=0 );
  ctx->snap_dir_fd = dfd;
  fd_snap_pool_partial_name( ctx->pool[0].name, 0U );
  int fd = openat( dfd, ctx->pool[0].name, O_CREAT|O_EXCL|O_RDWR, 0600 );
  FD_TEST( fd>=0 );
  ctx->snap_fd = fd;
  fd_backup_reset( stats );
  FD_TEST( snapmk_write( ctx, "data", 4UL )==4UL );
  fd_cstr_ncpy( ctx->final_name, "missing/snapshot", sizeof(ctx->final_name) );
  snapmk_done_rename( ctx );
  FD_TEST( fd_backup_error( stats )==FD_BACKUP_ERR_WRITE_FAILED && ctx->pool[0].full_slot==ULONG_MAX );
  FD_TEST( !ctx->metrics.snapshots_finished[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ] );
  snapmk_discard( ctx );
  FD_TEST( snapmk_fail_result( fd_backup_reset( stats ) )==FD_EVENT_SNAPSHOT_CREATED_RESULT_WRITE_FAILED );
  FD_TEST( !fd_backup_error( stats ) && !lseek( fd, 0L, SEEK_END ) );

  ctx->snap_fd = fd;
  fd_cstr_ncpy( ctx->final_name, "snapshot", sizeof(ctx->final_name) );
  FD_TEST( snapmk_write( ctx, "retry", 5UL )==5UL );
  snapmk_done_rename( ctx );
  FD_TEST( ctx->state==SNAPMK_STATE_DONE && ctx->final_sz==5UL && ctx->pool[0].full_slot==43UL );
  FD_TEST( !unlinkat( dfd, ctx->final_name, 0 ) );
  FD_TEST( !close( fd ) && !close( dfd ) && !rmdir( dir ) );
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

static void
check_cancel( int             incremental,
              fd_backup_err_t err,
              int             expected_result ) {
  static fd_snapmk_t ctx[1];
  static fd_bank_t bank[1];
  static fd_backup_stats_t stats[1];
  static fd_backup_overrun_t overrun[1];
  FD_TEST( !fd_backup_error( stats ) );
  overrun->slot[0].seq = UINT_MAX;
  ctx->overrun = overrun;
  ctx->stats   = stats;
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
  ulong pending = 0UL;
  ctx->rd_shadow[1] = &pending;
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
  fd_backup_fail( stats, err );
  fd_backup_fail( stats, FD_BACKUP_ERR_TOO_MANY_ACCOUNTS );
  FD_TEST( !snapmk_write( ctx, "more", 4UL ) );

  int busy = 0, blocked = 0, poll = 1;
  if( !incremental ) {
    /* Drain the reader, including an incomplete account. */
    ctx->accparse->acc_active = 1;
    check_credit( ctx, stem, &busy, &blocked );
    FD_TEST( !blocked && ctx->state==SNAPMK_STATE_ACCDB_DISK );
    ulong ctl = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_FRAG, 0, 0, 0 );
    FD_TEST( !snaprd_frag( ctx, stem, 1UL, 0UL, 0UL, ctl, 32UL ) );
    FD_TEST( ctx->state==SNAPMK_STATE_ACCDB_DISK );
    ctl = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_FRAG, 0, 1, 0 );
    FD_TEST( !snaprd_frag( ctx, stem, 2UL, 0UL, 0UL, ctl, 0UL ) );
  }

  /* One worker still has data.  Then it consumes the data but has
     yet to acknowledge FAIL.  The file must survive both waits. */
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( blocked && ctx->state==SNAPMK_STATE_FAIL );
  ack[1] = 1UL;
  blocked = 0;
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( !blocked );
  after_credit( ctx, stem, &poll, &busy );
  for( ulong i=0UL; i<2UL; i++ ) {
    FD_TEST( fd_frag_meta_ctl_orig( meta[i][ fd_mcache_line_idx( ack[i], 16UL ) ].ctl )==FD_BACKUP_ORIG_FAIL );
  }
  ack[0] = seqs[0];
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( blocked && !published && lseek( fd, 0L, SEEK_END )==4L );
  FD_TEST( sync==FD_ACCDB_SNAPSHOT_SYNC_RUNNING && fd_backup_error( stats ) );

  ack[1] = seqs[1];
  blocked = 0;
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( !blocked );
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
  FD_TEST( published==1UL && meta[2][0].sig==FD_SNAPMK_MSG_FAILED );
  FD_TEST( msg->failed.err==err );
  FD_TEST( msg->failed.slot==42UL && msg->failed.base_slot==ctx->base_slot );
  FD_TEST( sync==FD_ACCDB_SNAPSHOT_SYNC_IDLE && ctx->state==SNAPMK_STATE_SLEEP && !fd_backup_error( stats ) );
  FD_TEST( ctx->snap_fd==-1 && ctx->snap_idx==UINT_MAX && !lseek( fd, 0L, SEEK_END ) );
  FD_TEST( ctx->metrics.snapshots_failed[ type ]==failed_before+1UL );
  FD_TEST( !close( fd ) );

  /* accdb can reject an incremental before any worker starts. */
  if( incremental ) {
    ctx->state = SNAPMK_STATE_FAIL;
    fd_backup_fail( stats, FD_BACKUP_ERR_TOO_MANY_ACCOUNTS );
    fd_event_tl = &reporter;
    after_credit( ctx, stem, &poll, &busy );
    fd_event_tl = NULL;
    FD_TEST( ctx->state==SNAPMK_STATE_SLEEP && !fd_backup_error( stats ) );
    FD_TEST( published==2UL && msg->failed.err==FD_BACKUP_ERR_TOO_MANY_ACCOUNTS );
    FD_TEST( event_seq==2UL && event->result==FD_EVENT_SNAPSHOT_CREATED_RESULT_TOO_MANY_INCREMENTAL_ACCOUNTS );
    FD_TEST( ctx->metrics.snapshots_failed[ type ]==failed_before+2UL );
    FD_TEST( seqs[0]==ack[0] && seqs[1]==ack[1] );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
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
