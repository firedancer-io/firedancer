#define _GNU_SOURCE
#include "fd_backup.h"
#include "../../flamenco/runtime/fd_bank.h"
#include <stdio.h>

/* Use the descriptors opened by the test, even with a low file limit. */
static int pool_fds[ FD_SNAP_MAX ];
#undef FD_SNAP_FD
#define FD_SNAP_FD( i ) pool_fds[ i ]
#include "fd_snap_pool.c"

static fd_bank_t    test_bank[1];
static int          fsync_err;
static int          seek_err;
static char const * replace_source;

/* Replace the source between its last stat and the rename. */
static int
test_fstatat( int           dir_fd,
              char const *  name,
              struct stat * st,
              int           flags ) {
  int rc = fstatat( dir_fd, name, st, flags );
  if( replace_source && !rc && !strcmp( name, replace_source ) ) {
    replace_source = NULL;
    FD_TEST( !renameat( dir_fd, "incoming", dir_fd, name ) );
  }
  return rc;
}

static int
test_fsync( int fd ) {
  if( !fsync_err ) return fsync( fd );
  errno = fsync_err;
  fsync_err = 0;
  return -1;
}

static int
test_seek( int     fd,
           long    off,
           int     type,
           ulong * idx ) {
  if( !seek_err ) return fd_io_seek( fd, off, type, idx );
  int err = seek_err;
  seek_err = 0;
  return err;
}

#define fd_banks_bank_query( banks, idx ) test_bank
#define fstatat    test_fstatat
#define fsync      test_fsync
#define fd_io_seek test_seek
#include "fd_snapmk_tile.c"
#undef fd_io_seek
#undef fsync
#undef fstatat
#undef fd_banks_bank_query

#include <pthread.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/resource.h>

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
  ctx->accparse->input_active = 0; /* the last data frag is consumed */
  int busy = 0, poll = 1;
  ulong end = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_END, 0, 0, 0 );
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

/* Acknowledge requests to pause and resume compaction. */
static void *
mock_accdb( void * arg ) {
  fd_snapmk_t * ctx = arg;
  ulong * sync = ctx->accdb_snapshot_sync;
  long deadline = fd_log_wallclock() + (long)5e9;
  while( fd_accdb_snapshot_sync_state( sync )!=FD_ACCDB_SNAPSHOT_SYNC_DONE ) {
    if( fd_accdb_snapshot_sync_state( sync )==FD_ACCDB_SNAPSHOT_SYNC_START_FULL ) {
      /* In the recycle test the partial name becomes occupied after
         file selection, just before snapmk tries the rename. */
      if( ctx->pool[0].full_slot!=ULONG_MAX ) {
        int other = openat( ctx->snap_dir_fd, ".snapshot-x0.partial", O_CREAT|O_EXCL|O_RDWR, 0600 );
        FD_TEST( other>=0 && !close( other ) );
      }
      fd_accdb_snapshot_sync_advance( sync, FD_ACCDB_SNAPSHOT_SYNC_RUNNING );
    }
    FD_TEST( fd_log_wallclock()<deadline );
    FD_YIELD();
  }
  fd_accdb_snapshot_sync_advance( sync, FD_ACCDB_SNAPSHOT_SYNC_IDLE );
  return NULL;
}

/* A failed recycle must stop before truncation.  A failed truncate
   must stop before the initial seek. */
static void
check_start_error( fd_snapmk_t * ctx,
                   int           fd,
                   int           expect_seek ) {
  int recycle = ctx->pool[0].full_slot!=ULONG_MAX;
  pool_fds[0] = fd;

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
  ctx->out.mem      = out;
  ctx->out.chunk    = 0UL;
  ctx->out.wmark    = (sizeof(out)-sizeof(fd_snapmk_msg_t))/FD_CHUNK_SZ;
  ctx->out.seq_prod = &published;

  fd_accdb_fork_shmem_t fork[1] = {0};
  ulong sync = FD_ACCDB_SNAPSHOT_SYNC_IDLE;
  ctx->accdb_root_fork     = &test_bank->accdb_fork_id;
  ctx->accdb_shfork        = fork;
  ctx->accdb_snapshot_sync = &sync;
  static fd_accdb_shmem_t accdb_shmem[1]; /* snap_gen 0 matches fork generation 0 */
  ctx->accdb_shmem = accdb_shmem;
  pthread_t thread;
  FD_TEST( !pthread_create( &thread, NULL, mock_accdb, ctx ) );

  ctx->snap_idx     = UINT_MAX;
  ctx->state        = SNAPMK_STATE_IDLE;
  test_bank->f.slot = 44UL;
  fd_replay_snap_start_t start = { .slot=44UL, .base_slot=44UL };
  seek_err = ESPIPE;
  FD_TEST( snap_start( ctx, stem, &start )==-1 );
  FD_TEST( seek_err==(expect_seek ? 0 : ESPIPE) );
  seek_err = 0;
  FD_TEST( ctx->snap_idx==0U && ctx->error==FD_BACKUP_ERR_WRITE_FAILED );
  FD_TEST( published==1UL && meta[0].sig==(recycle ? FD_SNAPMK_MSG_DELETED : FD_SNAPMK_MSG_STARTED) );

  /* Resume at the point where all workers have acknowledged FAIL. */
  ulong failed_before = ctx->metrics.snapshots_failed[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ];
  ctx->state      = SNAPMK_STATE_FAIL;
  ctx->reset_sent = 1;
  int poll = 1, busy = 0;
  ctx->capture_step = 2U; /* as if FAIL interrupted the disk capture */
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( !pthread_join( thread, NULL ) );
  FD_TEST( !ctx->capture_step );

  FD_TEST( published==(recycle ? 3UL : 2UL) && meta[published-1UL].sig==FD_SNAPMK_MSG_FAILED );
  for( ulong i=0UL; i<published; i++ ) FD_TEST( meta[ i ].sig!=FD_SNAPMK_MSG_RELEASED ); /* failed before the status cache: bank never released by snapmk */
  fd_snapmk_msg_failed_t const * failed = fd_chunk_to_laddr_const( out, meta[published-1UL].chunk );
  FD_TEST( failed->slot==44UL && failed->err==FD_BACKUP_ERR_WRITE_FAILED );
  FD_TEST( ctx->metrics.snapshots_failed[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ]==failed_before+1UL );
  FD_TEST( ctx->state==SNAPMK_STATE_SLEEP && sync==FD_ACCDB_SNAPSHOT_SYNC_IDLE );
  if( !recycle ) return;

  FD_TEST( meta[1].sig==FD_SNAPMK_MSG_FOUND );
  fd_snapmk_msg_found_t const * found = fd_chunk_to_laddr_const( out, meta[1].chunk );
  FD_TEST( found->slot==43UL && found->base_slot==ULONG_MAX && !strcmp( found->name, ctx->pool[0].name ) );
  FD_TEST( found->sz==5UL && ctx->pool_sz[0]==5UL );
  char data[5];
  FD_TEST( pread( fd, data, sizeof(data), 0L )==5L && !memcmp( data, "retry", 5UL ) );

  /* The manifest's full was absent at startup.  Only full 43 is in the pool. */
  start.base_slot = 42UL;
  FD_TEST( snap_start( ctx, stem, &start )==-1 && ctx->state==SNAPMK_STATE_FAIL );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( published==4UL && meta[3].sig==FD_SNAPMK_MSG_FAILED );
  failed = fd_chunk_to_laddr_const( out, meta[3].chunk );
  FD_TEST( failed->err==FD_BACKUP_ERR_MISSING_BASE && failed->base_slot==42UL );

  /* The next full sees the occupied partial name before pausing accdb. */
  start.base_slot = start.slot;
  FD_TEST( snap_start( ctx, stem, &start )==-1 && ctx->state==SNAPMK_STATE_FAIL );
  FD_TEST( snap_pool_select( ctx )==UINT_MAX );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( published==5UL && meta[4].sig==FD_SNAPMK_MSG_FAILED );
  failed = fd_chunk_to_laddr_const( out, meta[4].chunk );
  FD_TEST( failed->err==FD_BACKUP_ERR_WRITE_FAILED );
  FD_TEST( sync==FD_ACCDB_SNAPSHOT_SYNC_IDLE && !ctx->error );
}

/* Let the first write succeed partially and the next fail with EFBIG. */
static void
check_partial_write( fd_snapmk_t * ctx ) {
  struct rlimit old;
  FD_TEST( !getrlimit( RLIMIT_FSIZE, &old ) );
  struct rlimit cut = { .rlim_cur=2048UL, .rlim_max=old.rlim_max };
  struct sigaction prev, ignore = { .sa_handler=SIG_IGN };
  FD_TEST( !sigaction( SIGXFSZ, &ignore, &prev ) );
  FD_TEST( !setrlimit( RLIMIT_FSIZE, &cut ) );
  uchar buf[4096] = {0};
  ulong written = snapmk_write( ctx, buf, sizeof(buf) );
  FD_TEST( !setrlimit( RLIMIT_FSIZE, &old ) );
  FD_TEST( !sigaction( SIGXFSZ, &prev, NULL ) );

  FD_TEST( ctx->error==FD_BACKUP_ERR_WRITE_FAILED && written==2048UL );
  FD_TEST( ctx->metrics.bytes_written==written && ctx->pool_sz[0]==written );
  FD_TEST( lseek( ctx->snap_fd, 0L, SEEK_END )==(long)written );
}

static void
check_pool_loss( void ) {
  static fd_snapmk_t ctx[1];
  char dir[] = "/tmp/test_snapmk_tile.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  int dfd = open( dir, O_RDONLY|O_DIRECTORY );
  FD_TEST( dfd>=0 );
  fd_cstr_ncpy( ctx->snap_dir, dir, sizeof(ctx->snap_dir) );
  ctx->snap_dir_fd   = dfd;
  ctx->snap_max      = 8U;
  ctx->snap_full_max = 2U;
  char const * names[] = {
    "snapshot-40-11111111111111111111111111111111.tar.zst",
    ".snapshot-x1.partial",
    "incremental-snapshot-40-42-11111111111111111111111111111111.tar.zst",
    "incremental-snapshot-40-43-11111111111111111111111111111111.tar.zst",
    "incremental-snapshot-40-44-11111111111111111111111111111111.tar.zst",
    ".snapshot-x5.partial",
    ".snapshot-x6.partial",
    "incremental-snapshot-40-47-11111111111111111111111111111111.tar.zst"
  };
  for( uint i=0U; i<ctx->snap_max; i++ ) {
    pool_fds[i] = openat( dfd, names[i], O_CREAT|O_EXCL|O_RDWR, 0600 );
    FD_TEST( pool_fds[i]>=0 && write( pool_fds[i], "x", 1UL )==1L );
  }

  fd_frag_meta_t meta[16] = {0};
  fd_frag_meta_t * mcache = meta;
  ulong depth = 16UL, seq = 0UL, credits = 16UL, min_credits = 16UL;
  int reliable = 1;
  fd_stem_context_t stem[1] = {{
    .mcaches = &mcache, .seqs = &seq, .depths = &depth,
    .cr_avail = &credits, .min_cr_avail = &min_credits,
    .cr_decrement_amount = 1UL, .out_reliable = &reliable
  }};
  fd_snapmk_msg_t msg[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  ulong published = 0UL;
  ctx->out.mem      = msg;
  ctx->out.seq_prod = &published;

  /* Missing and renamed files are skipped during the initial scan. */
  ctx->state = SNAPMK_STATE_STARTUP;
  ctx->startup_gate->started = 1;
  int poll = 1, busy = 0;
  FD_TEST( !renameat( dfd, names[6], dfd, "saved" ) );
  FD_TEST( !unlinkat( dfd, names[7], 0 ) );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->state==SNAPMK_STATE_STARTUP_BURST );
  for( uint i=0U; i<=ctx->snap_max; i++ ) after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->state==SNAPMK_STATE_SLEEP && published==4UL && meta[0].sig==FD_SNAPMK_MSG_FOUND );
  FD_TEST( !ctx->pool[6].name[0] && !ctx->pool[7].name[0] );
  FD_TEST( ctx->pool_sz[6]==1UL && ctx->pool_sz[7]==1UL );

  /* An untracked final name must block selection before eviction. */
  fd_cstr_ncpy( ctx->final_name, "incoming", sizeof(ctx->final_name) );
  FD_TEST( !mkdirat( dfd, ctx->final_name, 0700 ) );
  FD_TEST( snap_pool_select( ctx )==UINT_MAX );
  FD_TEST( !unlinkat( dfd, ctx->final_name, AT_REMOVEDIR ) );
  fd_cstr_ncpy( ctx->final_name, names[0], sizeof(ctx->final_name) );
  FD_TEST( snap_pool_select( ctx )==0U );
  FD_TEST( !mkdirat( dfd, ".snapshot-x0.partial", 0700 ) );
  FD_TEST( snap_pool_select( ctx )==UINT_MAX );
  FD_TEST( !unlinkat( dfd, ".snapshot-x0.partial", AT_REMOVEDIR ) );

  /* With no free file, pick the oldest usable incremental. */
  ctx->incremental = 1;
  ctx->base_slot   = 40UL;
  fd_cstr_ncpy( ctx->final_name, "incremental-snapshot-40-45-11111111111111111111111111111111.tar.zst", sizeof(ctx->final_name) );
  FD_TEST( snap_pool_select( ctx )==5U );
  FD_TEST( !renameat( dfd, names[5], dfd, ".snapshot-x6.partial" ) );
  FD_TEST( snap_pool_refresh( ctx, stem, ctx->snap_max ) && !ctx->error && snap_pool_select( ctx )==2U );
  for( uint i=2U; i<=4U; i++ ) {
    char partial[ FD_SNAP_NAME_MAX ];
    FD_TEST( !symlinkat( "missing", dfd, fd_snap_pool_partial_name( partial, i ) ) );
    FD_TEST( snap_pool_select( ctx )==(i==4U ? UINT_MAX : i+1U) );
  }
  for( uint i=2U; i<=4U; i++ ) {
    char partial[ FD_SNAP_NAME_MAX ];
    FD_TEST( !unlinkat( dfd, fd_snap_pool_partial_name( partial, i ), 0 ) );
  }
  FD_TEST( snap_pool_select( ctx )==2U );

  /* An incremental needs its own base even if another full remains. */
  ctx->base_slot = 39UL;
  ctx->state     = SNAPMK_STATE_EOF_MARKER;
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->error==FD_BACKUP_ERR_MISSING_BASE && published==4UL );
  ctx->error       = FD_BACKUP_SUCCESS;
  ctx->incremental = 0;
  fd_cstr_ncpy( ctx->final_name, "snapshot-45-11111111111111111111111111111111.tar.zst", sizeof(ctx->final_name) );

  /* More completed files were lost than fit in a single burst. */
  FD_TEST( !renameat( dfd, names[0], dfd, "keep" ) );
  FD_TEST( !unlinkat( dfd, names[2], 0 ) );
  FD_TEST( !renameat( dfd, names[3], dfd, names[4] ) );
  uint deleted[] = { 0U, 2U, 3U, 4U };
  for( ulong i=0UL; i<4UL; i++ ) {
    FD_TEST( !snap_pool_refresh( ctx, stem, ctx->snap_max ) );
    FD_TEST( published==5UL+i && meta[4UL+i].sig==FD_SNAPMK_MSG_DELETED );
    uint idx = deleted[i];
    FD_TEST( msg->deleted.pool_idx==idx && !strcmp( msg->deleted.name, names[idx] ) );
    FD_TEST( msg->deleted.slot==40UL+idx && msg->deleted.base_slot==(idx ? 40UL : ULONG_MAX) );
    FD_TEST( ctx->pool_sz[idx]==1UL );
  }
  FD_TEST( snap_pool_refresh( ctx, stem, ctx->snap_max ) );
  FD_TEST( snap_pool_select( ctx )==1U );
  ctx->incremental = 1;
  FD_TEST( snap_pool_select( ctx )==UINT_MAX );

  /* A partial replaced during a job must be left alone on failure. */
  ctx->incremental = 0;
  ctx->snap_idx    = 1U;
  ctx->snap_fd     = FD_SNAP_FD( 1U );
  FD_TEST( write( ctx->snap_fd, "data", 4UL )==4L );
  FD_TEST( !renameat( dfd, names[1], dfd, "moved" ) );
  FD_TEST( !symlinkat( "moved", dfd, names[1] ) );
  snapmk_done_rename( ctx );
  FD_TEST( ctx->error==FD_BACKUP_ERR_WRITE_FAILED );
  FD_TEST( !snapmk_discard( ctx ) );
  ctx->error = FD_BACKUP_SUCCESS;
  FD_TEST( lseek( FD_SNAP_FD( 1U ), 0L, SEEK_END )==5L && ctx->pool_sz[1]==5UL );
  FD_TEST( !renameat( dfd, "keep", dfd, names[0] ) );
  FD_TEST( snap_pool_refresh( ctx, stem, ctx->snap_max ) && published==8UL );
  FD_TEST( snap_pool_select( ctx )==UINT_MAX );

  /* All eight files are still open, including the four extra bytes
     written by the last job. */
  static ulong metrics[ FD_METRICS_TOTAL_SZ/sizeof(ulong) ];
  static fd_accdb_shmem_t shmem[1];
  ctx->accdb_shmem = shmem;
  ctx->snap_idx = UINT_MAX;
  fd_metrics_tl = metrics;
  metrics_write( ctx );
  FD_TEST( FD_MGAUGE_GET( SNAPMK, DISK_ALLOCATED_BYTES )==12UL );
  fd_metrics_tl = NULL;

  FD_TEST( !unlinkat( dfd, names[1], 0 ) && !unlinkat( dfd, "moved", 0 ) );
  FD_TEST( !unlinkat( dfd, names[0], 0 ) && !unlinkat( dfd, names[4], 0 ) );
  FD_TEST( !unlinkat( dfd, ".snapshot-x6.partial", 0 ) );
  FD_TEST( !unlinkat( dfd, "saved", 0 ) );
  for( uint i=0U; i<ctx->snap_max; i++ ) FD_TEST( !close( FD_SNAP_FD( i ) ) );
  FD_TEST( !close( dfd ) && !rmdir( dir ) );
}

static void
check_file_errors( void ) {
  static fd_snapmk_t ctx[1];
  atomic_ulong file_off = ULONG_MAX;
  ctx->file_off_p        = &file_off;
  ctx->snap_max          = 1U;
  ctx->snap_full_max     = 1U;
  ctx->pool[0].full_slot = ULONG_MAX;

  int full = open( "/dev/full", O_WRONLY );
  FD_TEST( full>=0 );
  fd_cstr_ncpy( ctx->snap_dir, "/dev", sizeof(ctx->snap_dir) );
  fd_cstr_ncpy( ctx->pool[0].name, "full", sizeof(ctx->pool[0].name) );
  ctx->snap_fd = full;
  FD_TEST( !snapmk_write( ctx, "data", 4UL ) && ctx->error==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE );
  zip_align( ctx );
  FD_TEST( file_off==ULONG_MAX );
  FD_TEST( !close( full ) );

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
  ctx->error   = FD_BACKUP_SUCCESS;
  check_partial_write( ctx );
  snapmk_discard( ctx );
  FD_TEST( !lseek( fd, 0L, SEEK_END ) );
  ctx->error = FD_BACKUP_SUCCESS;

  /* The read-only file fails at truncate.  The writable one reaches
     the injected seek error. */
  int ro = openat( dfd, ctx->pool[0].name, O_RDONLY );
  FD_TEST( ro>=0 );
  check_start_error( ctx, ro, 0 );
  FD_TEST( !close( ro ) );
  check_start_error( ctx, fd, 1 );

  /* The rename would succeed if the fsync error were ignored. */
  ctx->snap_idx     = 0U;
  ctx->snap_fd      = fd;
  ctx->state        = SNAPMK_STATE_EOF_MARKER;
  ctx->snap.slot    = 43UL; /* the bank is gone after FAIL */
  char const * name = "snapshot-43-11111111111111111111111111111111.tar.zst";
  FD_TEST( snapmk_write( ctx, "data", 4UL )==4UL );
  fd_cstr_ncpy( ctx->final_name, name, sizeof(ctx->final_name) );
  fsync_err = EIO;
  snapmk_done_rename( ctx );
  FD_TEST( !fsync_err && ctx->error==FD_BACKUP_ERR_WRITE_FAILED && ctx->state==SNAPMK_STATE_EOF_MARKER );
  FD_TEST( faccessat( dfd, ctx->final_name, F_OK, 0 )==-1 && errno==ENOENT );

  /* Consume a delayed write error on the discarded file and keep
     the original failure reason. */
  fsync_err = ENOSPC;
  snapmk_discard( ctx );
  FD_TEST( !fsync_err && ctx->error==FD_BACKUP_ERR_WRITE_FAILED && !lseek( fd, 0L, SEEK_END ) );

  /* A failed rename leaves a reusable partial file. */
  ctx->snap_fd = fd;
  ctx->error   = FD_BACKUP_SUCCESS;
  FD_TEST( snapmk_write( ctx, "data", 4UL )==4UL );
  fd_cstr_ncpy( ctx->final_name, "missing/snapshot", sizeof(ctx->final_name) );
  snapmk_done_rename( ctx );
  FD_TEST( ctx->error==FD_BACKUP_ERR_WRITE_FAILED && ctx->pool[0].full_slot==ULONG_MAX );
  FD_TEST( !ctx->metrics.snapshots_finished[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ] );
  snapmk_discard( ctx );
  FD_TEST( snapmk_fail_result( ctx->error )==FD_EVENT_SNAPSHOT_CREATED_RESULT_WRITE_FAILED );
  FD_TEST( !lseek( fd, 0L, SEEK_END ) );

  ctx->error   = FD_BACKUP_SUCCESS;
  ctx->snap_fd = fd;
  fd_cstr_ncpy( ctx->final_name, name, sizeof(ctx->final_name) );
  FD_TEST( snapmk_write( ctx, "retry", 5UL )==5UL );
  snapmk_done_rename( ctx );
  FD_TEST( ctx->state==SNAPMK_STATE_DONE && ctx->final_sz==5UL && ctx->pool[0].full_slot==43UL );

  /* The blocked rename must leave the old full and the other file in place. */
  check_start_error( ctx, fd, 0 );
  FD_TEST( !unlinkat( dfd, ".snapshot-x0.partial", 0 ) );
  FD_TEST( snap_pool_select( ctx )==0U );
  FD_TEST( !unlinkat( dfd, ctx->pool[0].name, 0 ) );
  FD_TEST( !close( fd ) );

  /* Startup loads final names and deletes partials.  A replacement
     must survive either rename under an unmanaged name. */
  char const * partial = ".snapshot-x0.partial";
  char const * saved[] = { ".snapshot-x0-123.quarantine", ".snapshot-x0-124.quarantine" };
  for( int recycle=0; recycle<=1; recycle++ ) {
    ctx->snap_idx          = 0U;
    ctx->start_time        = 123L;
    ctx->error             = FD_BACKUP_SUCCESS;
    ctx->pool[0].full_slot = recycle ? 44UL : ULONG_MAX;
    replace_source = recycle ? ctx->final_name : partial;
    fd_cstr_ncpy( ctx->pool[0].name, replace_source, FD_SNAP_NAME_MAX );
    fd = openat( dfd, replace_source, O_CREAT|O_EXCL|O_RDWR, 0600 );
    int other = openat( dfd, "incoming", O_CREAT|O_EXCL|O_RDWR, 0600 );
    FD_TEST( fd>=0 && other>=0 && write( other, "keep", 4UL )==4L );
    ctx->snap_fd = fd;
    if( recycle ) FD_TEST( !snapmk_rename( ctx, ctx->pool, partial ) );
    else          snapmk_done_rename( ctx );
    FD_TEST( !replace_source && ctx->error==FD_BACKUP_ERR_WRITE_FAILED );
    FD_TEST( ctx->metrics.snapshots_finished[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ]==1UL );
    FD_TEST( !snapmk_discard( ctx ) && !ctx->pool[0].name[0] );
    FD_TEST( faccessat( dfd, ctx->final_name, F_OK, 0 )==-1 && errno==ENOENT );
    FD_TEST( faccessat( dfd, partial, F_OK, 0 )==-1 && errno==ENOENT );
    struct stat original, quarantined;
    FD_TEST( !fstat( other, &original ) && !fstatat( dfd, saved[recycle], &quarantined, AT_SYMLINK_NOFOLLOW ) );
    FD_TEST( original.st_ino==quarantined.st_ino && quarantined.st_size==4L );
    char data[4];
    FD_TEST( pread( other, data, 4UL, 0L )==4L && !memcmp( data, "keep", 4UL ) );
    FD_TEST( !close( other ) && !close( fd ) );
  }
  FD_TEST( !unlinkat( dfd, saved[0], 0 ) && !unlinkat( dfd, saved[1], 0 ) );
  FD_TEST( !close( dfd ) && !rmdir( dir ) );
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
  ctx->snap.slot    = 42UL;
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

  char path[] = "/tmp/test_snapmk_tile.XXXXXX";
  int fd = mkstemp( path );
  FD_TEST( fd>=0 );
  ctx->snap_dir_fd = AT_FDCWD;
  fd_cstr_ncpy( ctx->pool[0].name, path, sizeof(ctx->pool[0].name) );
  pool_fds[0] = fd;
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
  FD_TEST( !pthread_create( &thread, NULL, mock_accdb, ctx ) );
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
  FD_TEST( !close( fd ) && !unlink( path ) );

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

/* After the cache pass, snapmk waits for writes still in flight, has
   accdb capture the disk scan (CAPTURE, acked by RUNNING), and only
   then tells snaprd to read. */
static void
check_capture_handshake( void ) {
  static fd_snapmk_t          ctx[1];
  static fd_accdb_shmem_t     accdb_shmem[1];
  static fd_backup_overrun_t  overrun[1];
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
  ctx->out.mem      = out;
  ctx->out.chunk    = 0UL;
  ctx->out.wmark    = (sizeof(out)-sizeof(fd_snapmk_msg_t))/FD_CHUNK_SZ;
  ctx->out.seq_prod = &published;

  overrun->slot[0].seq = UINT_MAX; /* empty */
  ctx->overrun = overrun;
  accdb_shmem->joiner_cnt           = 1UL;
  accdb_shmem->joiner_epochs[0].val = 5UL; /* an eviction mid-write */
  ulong sync = FD_ACCDB_SNAPSHOT_SYNC_RUNNING;
  ctx->accdb_shmem         = accdb_shmem;
  ctx->accdb_snapshot_sync = &sync;
  ctx->state               = SNAPMK_STATE_ACCDB_CACHE_FINISH;

  int poll = 1, busy = 0;
  after_credit( ctx, stem, &poll, &busy ); /* captures the writers */
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->state==SNAPMK_STATE_ACCDB_CACHE_FINISH && sync==FD_ACCDB_SNAPSHOT_SYNC_RUNNING );

  accdb_shmem->joiner_epochs[0].val = ULONG_MAX; /* its write landed */
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( sync==FD_ACCDB_SNAPSHOT_SYNC_CAPTURE );
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->state==SNAPMK_STATE_ACCDB_CACHE_FINISH && !seq ); /* accdb has not captured yet */

  sync = FD_ACCDB_SNAPSHOT_SYNC_RUNNING; /* accdb captured */
  after_credit( ctx, stem, &poll, &busy );
  FD_TEST( ctx->state==SNAPMK_STATE_ACCDB_DISK && !ctx->capture_step );
  FD_TEST( seq==1UL && meta[0].sig==FD_SNAPMK_MSG_CTRL_READ );
}

/* A reader holding the oldest snapshot file only delays recycling it
   briefly: snapmk drops the snapshot (replay holds its bank meanwhile)
   and leaves the file as it was.  Once unlocked, recycling works. */
static void
check_recycle_busy( void ) {
  static fd_snapmk_t ctx[1];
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
  ctx->out.mem      = out;
  ctx->out.chunk    = 0UL;
  ctx->out.wmark    = (sizeof(out)-sizeof(fd_snapmk_msg_t))/FD_CHUNK_SZ;
  ctx->out.seq_prod = &published;

  char dir[] = "/tmp/test_snapmk_tile.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  int dfd = open( dir, O_RDONLY|O_DIRECTORY );
  FD_TEST( dfd>=0 );
  fd_cstr_ncpy( ctx->snap_dir, dir, sizeof(ctx->snap_dir) );
  ctx->snap_dir_fd = dfd;
  char const * name = "snapshot-40-11111111111111111111111111111111.tar.zst";
  int fd = openat( dfd, name, O_CREAT|O_EXCL|O_RDWR, 0600 );
  FD_TEST( fd>=0 && write( fd, "full", 4UL )==4L );
  pool_fds[0]            = fd;
  ctx->snap_idx          = 0U;
  ctx->snap_fd           = fd;
  ctx->pool[0].full_slot = 40UL;
  ctx->pool[0].incr_slot = ULONG_MAX;
  fd_cstr_ncpy( ctx->pool[0].name, name, sizeof(ctx->pool[0].name) );

  /* A reader process (locks are per process) holds the file */
  int ready[2], go[2];
  FD_TEST( !pipe( ready ) && !pipe( go ) );
  pid_t pid = fork();
  FD_TEST( pid>=0 );
  if( !pid ) {
    struct flock rd = { .l_type = F_RDLCK, .l_whence = SEEK_SET };
    char c = (char)!fcntl( fd, F_SETLK, &rd );
    if( write( ready[1], &c, 1UL )!=1L || read( go[0], &c, 1UL )!=1L ) _exit( 1 );
    _exit( 0 );
  }
  char c = 0;
  FD_TEST( read( ready[0], &c, 1UL )==1L && c );

  FD_TEST( !snap_pool_recycle( ctx, stem ) );
  FD_TEST( ctx->error==FD_BACKUP_ERR_BUSY );
  FD_TEST( ctx->pool[0].full_slot==40UL && !strcmp( ctx->pool[0].name, name ) );
  FD_TEST( !faccessat( dfd, name, F_OK, 0 ) );
  FD_TEST( seq==1UL && meta[0].sig==FD_SNAPMK_MSG_DELETED ); /* FAIL re-advertises it */

  /* The reader is done: the file is recycled */
  FD_TEST( write( go[1], &c, 1UL )==1L );
  int wstatus;
  FD_TEST( waitpid( pid, &wstatus, 0 )==pid && WIFEXITED( wstatus ) && !WEXITSTATUS( wstatus ) );
  ctx->error = FD_BACKUP_SUCCESS;
  FD_TEST( snap_pool_recycle( ctx, stem ) );
  FD_TEST( ctx->pool[0].full_slot==ULONG_MAX && !ctx->error );
  char partial[ FD_SNAP_NAME_MAX ];
  FD_TEST( !strcmp( ctx->pool[0].name, fd_snap_pool_partial_name( partial, 0U ) ) );

  FD_TEST( !unlinkat( dfd, partial, 0 ) );
  FD_TEST( !close( fd ) && !close( dfd ) && !rmdir( dir ) );
  close( ready[0] ); close( ready[1] ); close( go[0] ); close( go[1] );
  pool_fds[0] = -1;
}

/* Once the status cache is written, snapmk releases the bank exactly
   once and moves on to the accounts: the cache pass for a full, the
   delta pass for an incremental. */
static void
check_status_cache_done( void ) {
  for( int incremental=0; incremental<2; incremental++ ) {
    static fd_snapmk_t ctx[1];
    memset( ctx, 0, sizeof(fd_snapmk_t) );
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
    ctx->out.mem      = out;
    ctx->out.wmark    = (sizeof(out)-sizeof(fd_snapmk_msg_t))/FD_CHUNK_SZ;
    ctx->out.seq_prod = &published;
    atomic_ulong file_off = 0UL;
    ctx->file_off_p  = &file_off;
    ctx->snap_fd     = memfd_create( "status_cache_done", 0U );
    FD_TEST( ctx->snap_fd>=0 );
    ctx->bank        = test_bank;
    ctx->snap.slot   = 44UL;
    ctx->incremental = incremental;
    ctx->state       = SNAPMK_STATE_STATUS_CACHE;

    snapmk_status_cache_done( ctx, stem );
    FD_TEST( seq==1UL && meta[0].sig==FD_SNAPMK_MSG_RELEASED );
    FD_TEST( ((fd_snapmk_msg_t const *)fd_chunk_to_laddr_const( out, meta[0].chunk ))->released.slot==44UL );
    FD_TEST( !ctx->bank );
    FD_TEST( ctx->state==( incremental ? SNAPMK_STATE_ACCDB_DELTA : SNAPMK_STATE_ACCDB_CACHE ) );
    FD_TEST( !ctx->error && !(atomic_load( &file_off )%4096UL) );
    FD_TEST( !close( ctx->snap_fd ) );
  }
}

/* A full snapshot file kept after a failed recycle is reported again
   with the newest incremental based on it (its DELETED dropped that
   from gossip), not older ones or incrementals of another full. */
static void
check_report_full( void ) {
  static fd_snapmk_t ctx[1];
  memset( ctx, 0, sizeof(fd_snapmk_t) );
  fd_frag_meta_t meta[16] = {0};
  fd_frag_meta_t * mcache = meta;
  ulong depth = 16UL, seq = 0UL, credits = 16UL, min_credits = 16UL;
  int reliable = 1;
  fd_stem_context_t stem[1] = {{
    .mcaches = &mcache, .seqs = &seq, .depths = &depth,
    .cr_avail = &credits, .min_cr_avail = &min_credits,
    .cr_decrement_amount = 1UL, .out_reliable = &reliable
  }};
  uchar out[8192] __attribute__((aligned(FD_CHUNK_ALIGN)));
  ulong published = 0UL;
  ctx->out.mem      = out;
  ctx->out.wmark    = (sizeof(out)-sizeof(fd_snapmk_msg_t))/FD_CHUNK_SZ;
  ctx->out.seq_prod = &published;
  ctx->snap_full_max = 2U;
  ctx->snap_max      = 5U;
  /* slot 0: full 40, slot 1: full 30, slots 2..4: incrementals on 40, 30, 40 */
  ulong full[5] = { 40UL, 30UL, 40UL, 30UL, 40UL };
  ulong incr[5] = { ULONG_MAX, ULONG_MAX, 45UL, 35UL, 47UL };
  for( uint i=0U; i<5U; i++ ) {
    pool_fds[ i ] = memfd_create( "report_full", 0U );
    FD_TEST( pool_fds[ i ]>=0 );
    ctx->pool[ i ].full_slot = full[ i ];
    ctx->pool[ i ].incr_slot = incr[ i ];
    FD_TEST( fd_cstr_printf_check( ctx->pool[ i ].name, sizeof(ctx->pool[ i ].name), NULL, "snap-%u", i ) );
  }
  /* full 40: itself, then incremental 47 (not 45) */
  snapmk_report_full( ctx, stem, 0U );
  FD_TEST( seq==2UL && meta[0].sig==FD_SNAPMK_MSG_FOUND && meta[1].sig==FD_SNAPMK_MSG_FOUND );
  fd_snapmk_msg_found_t const * found = fd_chunk_to_laddr_const( out, meta[ 0 ].chunk );
  FD_TEST( found->slot==40UL && found->base_slot==ULONG_MAX );
  found = fd_chunk_to_laddr_const( out, meta[ 1 ].chunk );
  FD_TEST( found->slot==47UL && found->base_slot==40UL );
  /* full 30: itself and incremental 35 */
  snapmk_report_full( ctx, stem, 1U );
  FD_TEST( seq==4UL );
  found = fd_chunk_to_laddr_const( out, meta[ 3 ].chunk );
  FD_TEST( found->slot==35UL && found->base_slot==30UL );
  /* an incremental: only itself */
  snapmk_report_full( ctx, stem, 2U );
  FD_TEST( seq==5UL );
  for( uint i=0U; i<5U; i++ ) { FD_TEST( !close( pool_fds[ i ] ) ); pool_fds[ i ] = -1; }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  check_disk_flush();
  check_capture_handshake();
  check_recycle_busy();
  check_status_cache_done();
  check_report_full();
  check_done_replies();
  check_file_errors();
  check_pool_loss();
  FD_TEST( fd_snap_pool_error( ENOSPC )==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE );
  FD_TEST( fd_snap_pool_error( EDQUOT )==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE );
  FD_TEST( fd_snap_pool_error( EIO )==FD_BACKUP_ERR_WRITE_FAILED );
  FD_TEST( fd_snap_pool_error( ECANCELED )==FD_BACKUP_ERR_WRITE_FAILED );
  check_cancel( 0, FD_BACKUP_ERR_CANCELLED,             FD_EVENT_SNAPSHOT_CREATED_RESULT_CANCELLED             );
  check_cancel( 0, FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE, FD_EVENT_SNAPSHOT_CREATED_RESULT_NOT_ENOUGH_DISK_SPACE );
  check_cancel( 1, FD_BACKUP_ERR_WRITE_FAILED,          FD_EVENT_SNAPSHOT_CREATED_RESULT_WRITE_FAILED          );
  check_cancel( 1, FD_BACKUP_ERR_SHORT_WRITE,           FD_EVENT_SNAPSHOT_CREATED_RESULT_WRITE_FAILED          );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
