/* Drives zip_flush on hand-built snapzp contexts and reads the tar
   entry names back: appendvec slots count down from the snapshot slot
   across tiles, stop at the lowest slot the archive may use, and the
   id takes over from there. */

#define _GNU_SOURCE
#define FD_TILE_TEST
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fd_snapzp_tile.c"

#include <sys/mman.h>
#include <sys/resource.h>

/* shared state that snapmk normally owns */
static ulong volatile    file_off;
static ulong volatile    appendvec_slot_ticket;
static int               snap_fd;
static uchar             zst_mem[ 2 ][ 2UL<<20 ] __attribute__((aligned(32)));

static fd_snapzp_t *
tile_new( ulong kind_id ) {
  fd_snapzp_t * ctx = mmap( NULL, fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( ctx!=MAP_FAILED );

  FD_TEST( ZSTD_estimateCStreamSize( FD_BACKUP_ZSTD_LEVEL )<=sizeof(zst_mem[ 0 ]) );
  zstd_init( ctx, zst_mem[ kind_id ] );
  ctx->raw     = ctx->raw_buf1;
  ctx->raw_buf = (ZSTD_inBuffer){ .src = ctx->raw_buf1, .size = 0UL };

  ctx->file_off    = &file_off;
  ctx->appendvec_slot_ticket = &appendvec_slot_ticket;
  ctx->snap_fd_cnt = 1UL;
  FD_TEST( fd_metrics_histf_new_ns( ctx->metrics.disk_write_hist, FD_MHIST_EDGES_NS( SNAPZP, DISK_WRITE_DURATION_NANOS ) ) );
  return ctx;
}

/* flush_name flushes one 512 byte frame and returns the tar entry name
   the tile wrote for it (the tar header sits in plaintext right after
   the Zstandard frame header). */

static char const *
flush_name( fd_snapzp_t * ctx,
            char          name[ static FD_TAR_NAME_SZ ] ) {
  ulong off = file_off;
  ctx->raw_buf.pos  = 0UL;
  ctx->raw_buf.size = FD_TAR_BLOCK_SZ;
  zip_flush( ctx );

  uchar hdr[ COMP_HEAD ];
  FD_TEST( pread( snap_fd, hdr, sizeof(hdr), (long)off )==(long)sizeof(hdr) );
  fd_tar_meta_t const * meta = (fd_tar_meta_t const *)( hdr+COMP_HEAD-FD_TAR_BLOCK_SZ );
  fd_memcpy( name, meta->name, FD_TAR_NAME_SZ );
  return name;
}

/* check_names starts a snapshot on two tiles and flushes frames from
   them alternately, comparing each entry name to expected. */

static void
check_names( ulong               snapshot_slot,
             ulong               slot_lo,
             char const * const * expected,
             ulong               expected_cnt ) {
  fd_snapzp_t * tile[2] = { tile_new( 0UL ), tile_new( 1UL ) };

  appendvec_slot_ticket = snapshot_slot; /* what snapmk does before START */
  for( ulong i=0UL; i<2UL; i++ ) {
    msg_start( tile[ i ], &(fd_backup_start_msg_t){ .slot = snapshot_slot, .slot_lo = slot_lo } );
    tile[ i ]->snap_fd = snap_fd; /* msg_start picks the well-known descriptor */
  }

  for( ulong i=0UL; i<expected_cnt; i++ ) {
    char name[ FD_TAR_NAME_SZ ];
    FD_TEST( !strncmp( flush_name( tile[ i&1UL ], name ), expected[ i ], FD_TAR_NAME_SZ ) );
  }

  for( ulong i=0UL; i<2UL; i++ ) FD_TEST( 0==munmap( tile[ i ], fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ) ) );
}

static ulong
test_acc_len( ulong id ) {
  /* Mix of small, medium, and 3 MiB fragmented accounts totaling >32 MiB
     so handlers cross a frame boundary. */
  if( id==0UL ) return 0UL;
  if( (id % 37UL)==0UL ) return 3UL<<20;
  ulong const lens[ 4 ] = { 0UL, 165UL, 500UL, 4096UL };
  return lens[ id % 4UL ];
}

static void
send_disk_frag( fd_snapzp_t * ctx,
                uchar *       snapmk_buf,
                uchar *       snaprd_buf,
                uint          acc_idx,
                ulong         data_len ) {
  fd_backup_disk_msg_t * desc = (fd_backup_disk_msg_t *)( snapmk_buf + (1UL<<FD_CHUNK_LG_SZ) );
  memset( desc, 0, sizeof(*desc) );
  FD_STORE( ulong, desc->pubkey.uc, (ulong)acc_idx );
  FD_STORE( ulong, desc->owner.uc,  (ulong)(acc_idx % 7U) );
  desc->size    = (uint)data_len;
  desc->acc_idx = acc_idx;
  desc->snap_sz = (uint)( sizeof(snap_acc_hdr_t) + fd_ulong_align_up( data_len, 8UL ) );

  for( ulong j=0UL; j<data_len; j++ ) {
    snaprd_buf[ j ] = (uchar)((acc_idx + j) & 0xffUL);
  }

  /* Split non-empty accounts across three fragments to test defrag. */
  ulong parts[ 3 ];
  ulong part_cnt;
  if( data_len < 3UL ) {
    parts[ 0 ] = data_len;
    part_cnt   = 1UL;
  } else {
    parts[ 0 ] = data_len / 3UL;
    parts[ 1 ] = data_len / 3UL;
    parts[ 2 ] = data_len - parts[ 0 ] - parts[ 1 ];
    part_cnt   = 3UL;
  }

  ulong off = 0UL;
  for( ulong p=0UL; p<part_cnt; p++ ) {
    int som = (p==0UL);
    int eom = (p+1UL==part_cnt);
    if( som ) desc->data_sz = (uint)parts[ p ];
    ulong ctl = fd_frag_meta_ctl( FD_BACKUP_ORIG_ACC_DISK, som, eom, 0 );
    msg_acc_disk( ctx, 0UL, off, som ? 1UL : 0UL, som ? sizeof(*desc) : 0UL, ctl, 0UL, parts[ p ] );
    off += parts[ p ];
  }
}

static void
verify_frames( ulong start_off,
               ulong end_off,
               ulong id_lo,
               ulong id_cnt,
               ulong min_frames ) {
  ulong comp_sz = end_off - start_off;
  uchar * comp  = mmap( NULL, fd_ulong_align_up( comp_sz, 4096UL ), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  ulong   dcap  = 64UL<<20;
  uchar * decomp = mmap( NULL, dcap, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( comp!=MAP_FAILED && decomp!=MAP_FAILED );
  FD_TEST( pread( snap_fd, comp, comp_sz, (long)start_off )==(long)comp_sz );

  /* Every non-skippable frame must declare its decompressed size. */
  ulong cpos = 0UL;
  while( cpos < comp_sz ) {
    ulong fsz = ZSTD_findFrameCompressedSize( comp + cpos, comp_sz - cpos );
    FD_TEST( !ZSTD_isError( fsz ) && fsz > 0UL );
    uint magic = FD_LOAD( uint, comp + cpos );
    if( (magic & 0xFFFFFFF0U)!=ZSTD_MAGIC_SKIPPABLE_START ) {
      ulong fcs = ZSTD_getFrameContentSize( comp + cpos, fsz );
      FD_TEST( fcs!=ZSTD_CONTENTSIZE_UNKNOWN && fcs!=ZSTD_CONTENTSIZE_ERROR && fcs<=RAW_BUF_SZ );
    }
    cpos += fsz;
  }
  FD_TEST( cpos == comp_sz );

  ZSTD_DStream * ds = ZSTD_createDStream();
  FD_TEST( ds );
  ZSTD_inBuffer  in  = { .src = comp,   .size = comp_sz, .pos = 0UL };
  ZSTD_outBuffer out = { .dst = decomp, .size = dcap,    .pos = 0UL };
  while( in.pos < in.size ) {
    ulong ret = ZSTD_decompressStream( ds, &out, &in );
    FD_TEST( !ZSTD_isError( ret ) );
  }
  ZSTD_freeDStream( ds );

  uchar seen[ 600 ];
  memset( seen, 0, sizeof(seen) );
  ulong pos    = 0UL;
  ulong found  = 0UL;
  ulong frames = 0UL;
  while( pos < out.pos ) {
    FD_TEST( pos + FD_TAR_BLOCK_SZ <= out.pos );
    fd_tar_meta_t const * tar = (fd_tar_meta_t const *)( decomp + pos );
    ulong file_sz = fd_tar_meta_get_size( tar );
    pos += FD_TAR_BLOCK_SZ;
    ulong end = pos + file_sz;
    FD_TEST( fd_ulong_align_up( end, FD_TAR_BLOCK_SZ ) <= out.pos );

    ulong groups     = 0UL;
    ulong prev_owner = ULONG_MAX;
    ulong prev_len   = ULONG_MAX;
    while( pos < end ) {
      snap_acc_hdr_t const * hdr = (snap_acc_hdr_t const *)( decomp + pos );
      ulong id    = FD_LOAD( ulong, hdr->pubkey.uc );
      ulong owner = FD_LOAD( ulong, hdr->owner.uc  );
      FD_TEST( id >= id_lo && id < id_lo + id_cnt );
      FD_TEST( !seen[ id - id_lo ] );
      seen[ id - id_lo ] = 1;
      FD_TEST( owner == id % 7UL );
      FD_TEST( hdr->lamports == 1000UL + id );
      FD_TEST( hdr->executable == (uchar)(id & 1UL) );
      ulong want_len = test_acc_len( id );
      FD_TEST( hdr->data_len == want_len );
      uchar const * data = decomp + pos + sizeof(snap_acc_hdr_t);
      for( ulong j=0UL; j<want_len; j++ ) {
        FD_TEST( data[ j ] == (uchar)((id + j) & 0xffUL) );
      }
      if( owner!=prev_owner || want_len!=prev_len ) {
        groups++;
        prev_owner = owner;
        prev_len   = want_len;
      }
      pos += sizeof(snap_acc_hdr_t) + fd_ulong_align_up( want_len, 8UL );
      found++;
    }
    FD_TEST( pos == end );
    /* 7 owners x 5 distinct lengths = at most 35 sorted runs per frame. */
    FD_TEST( groups <= 35UL );
    pos = fd_ulong_align_up( end, FD_TAR_BLOCK_SZ );
    frames++;
  }
  FD_TEST( frames >= min_frames );
  FD_TEST( found == id_cnt );

  FD_TEST( 0==munmap( comp,   fd_ulong_align_up( comp_sz, 4096UL ) ) );
  FD_TEST( 0==munmap( decomp, dcap ) );
}

/* check_handlers drives msg_acc_disk_batch and fragmented msg_acc_disk
   across a 32 MiB frame boundary, then decodes and checks every account. */

static void
check_handlers( void ) {
  ulong const acc_cnt = 520UL;
  fd_accdb_accmeta_t * pool = mmap( NULL, fd_ulong_align_up( acc_cnt*sizeof(fd_accdb_accmeta_t), 4096UL ),
                                    PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  ulong const rd_cap  = 8UL<<20;
  uchar * snaprd_buf  = mmap( NULL, rd_cap, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  uchar * snapmk_buf  = mmap( NULL, 4096UL, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( pool!=MAP_FAILED && snaprd_buf!=MAP_FAILED && snapmk_buf!=MAP_FAILED );

  for( ulong i=0UL; i<acc_cnt; i++ ) {
    memset( &pool[ i ], 0, sizeof(pool[ i ]) );
    FD_STORE( ulong, pool[ i ].key.pubkey, i );
    pool[ i ].lamports        = 1000UL + i;
    pool[ i ].executable_size = FD_ACCDB_SIZE_PACK( test_acc_len( i ), (int)(i & 1UL) );
  }

  fd_snapzp_t * ctx = tile_new( 0UL );
  ctx->acc_cache->idx = (fd_backup_accidx_t){
    .acc_pool     = pool,
    .max_accounts = acc_cnt
  };
  ctx->snaprd_mem      = snaprd_buf;
  ctx->snaprd_data0    = (ulong)snaprd_buf;
  ctx->snaprd_data1    = (ulong)snaprd_buf + rd_cap;
  ctx->snapmk_zp_mem   = snapmk_buf;
  ctx->snapmk_zp_chunk0 = 1UL;
  ctx->snapmk_zp_wmark  = 1UL;

  appendvec_slot_ticket = 500UL;
  msg_start( ctx, &(fd_backup_start_msg_t){ .slot = 500UL, .slot_lo = 0UL } );
  ctx->snap_fd = snap_fd;

  /* Frame with a single account (sort_cnt==1 fast path). */
  ulong single_off = file_off;
  send_disk_frag( ctx, snapmk_buf, snaprd_buf, 0U, test_acc_len( 0UL ) );
  zip_flush( ctx );
  FD_TEST( ctx->sort_cnt==0U );
  verify_frames( single_off, file_off, 0UL, 1UL, 1UL );

  /* Mixed batched and multi-fragment accounts crossing RAW_BUF_SZ. */
  ulong multi_off = file_off;
  ulong i = 1UL;
  while( i < acc_cnt ) {
    if( (i % 37UL)==0UL || (i % 19UL)==0UL ) {
      send_disk_frag( ctx, snapmk_buf, snaprd_buf, (uint)i, test_acc_len( i ) );
      i++;
      continue;
    }

    fd_backup_disk_batch_msg_t batch;
    for( ulong k=0UL; k<FD_BACKUP_DISK_PARA; k++ ) {
      batch.acc_idx [ k ] = UINT_MAX;
      batch.frag_off[ k ] = 0U;
    }
    ulong rd_off = 0UL;
    ulong cnt    = 0UL;
    while( i < acc_cnt && cnt < FD_BACKUP_DISK_PARA && (i % 37UL)!=0UL && (i % 19UL)!=0UL ) {
      ulong dlen = test_acc_len( i );
      if( rd_off + sizeof(fd_accdb_disk_meta_t) + dlen > rd_cap ) break;
      fd_accdb_disk_meta_t * dm = (fd_accdb_disk_meta_t *)( snaprd_buf + rd_off );
      memset( dm, 0, sizeof(*dm) );
      FD_STORE( ulong, dm->pubkey, i );
      FD_STORE( ulong, dm->owner,  i % 7UL );
      dm->size = (uint)dlen;
      uchar * data = snaprd_buf + rd_off + sizeof(fd_accdb_disk_meta_t);
      for( ulong j=0UL; j<dlen; j++ ) {
        data[ j ] = (uchar)((i + j) & 0xffUL);
      }
      batch.acc_idx [ cnt ] = (uint)i;
      batch.frag_off[ cnt ] = (uint)rd_off;
      rd_off += sizeof(fd_accdb_disk_meta_t) + dlen;
      cnt++;
      i++;
    }
    msg_acc_disk_batch( ctx, &batch, 0UL );
  }
  zip_flush( ctx );
  FD_TEST( ctx->sort_cnt==0U );
  verify_frames( multi_off, file_off, 1UL, acc_cnt - 1UL, 2UL );
  FD_TEST( ctx->stats.account_cnt==acc_cnt && ctx->stats.disk_account_cnt==acc_cnt );

  FD_TEST( 0==munmap( ctx,        fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ) ) );
  FD_TEST( 0==munmap( pool,       fd_ulong_align_up( acc_cnt*sizeof(fd_accdb_accmeta_t), 4096UL ) ) );
  FD_TEST( 0==munmap( snaprd_buf, rd_cap ) );
  FD_TEST( 0==munmap( snapmk_buf, 4096UL ) );
}

static void
check_write_metrics( fd_snapzp_t const * ctx,
                     ulong               bytes,
                     ulong               calls ) {
  fd_histf_t const * hist = ctx->metrics.disk_write_hist;
  ulong samples = 0UL;
  for( ulong i=0UL; i<FD_HISTF_BUCKET_CNT; i++ ) samples += fd_histf_cnt( hist, i );
  FD_TEST( ctx->metrics.bytes_written==bytes && samples==calls );
  FD_TEST( ctx->metrics.io_blocked_ticks && ctx->metrics.io_blocked_ticks==fd_histf_sum( hist ) );
}

/* The control link can interrupt a backlog on the work link. */
static void
check_cancel( int disk_full ) {
  fd_frag_meta_t meta[16] = {0};
  fd_frag_meta_t * mcache = meta;
  ulong seq = 0UL, depth = 16UL, credits = 16UL, min_credits = 16UL;
  int reliable = 1;
  fd_stem_context_t stem[1] = {{
    .mcaches = &mcache, .seqs = &seq, .depths = &depth, .cr_avail = &credits,
    .min_cr_avail = &min_credits, .cr_decrement_amount = 1UL, .out_reliable = &reliable
  }};
  fd_snapzp_t * ctx = tile_new( 0UL );
  ctx->ctrl_in_idx = 1UL;
  msg_start( ctx, &(fd_backup_start_msg_t){ .slot = 10UL } );
  ctx->stats.account_cnt = 1UL;
  ctx->snap_fd = snap_fd;
  ctx->raw_buf.size = FD_TAR_BLOCK_SZ;
  ulong off = file_off;
  ulong flush = fd_frag_meta_ctl( FD_BACKUP_ORIG_FLUSH, 0, 0, 0 );
  /* The first failed write reports ERROR once, even with a second
     flush queued before the controller responds. */
  if( disk_full ) {
    int full = open( "/dev/full", O_WRONLY|O_CLOEXEC );
    FD_TEST( full>=0 );
    ctx->snap_fd = full;
    FD_TEST( !returnable_frag( ctx, 0UL, 0UL, 0UL, 0UL, 0UL, flush, 0UL, 0UL, stem ) );
    FD_TEST( seq==1UL && fd_frag_meta_ctl_orig( meta[0].ctl )==FD_BACKUP_ORIG_ERROR );
    FD_TEST( meta[0].sig==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE );
    check_write_metrics( ctx, 0UL, 1UL );
    FD_TEST( !close( full ) );
    ctx->snap_fd = snap_fd;
    ctx->raw_buf.size = FD_TAR_BLOCK_SZ;
    off = file_off;
    FD_TEST( !returnable_frag( ctx, 0UL, 1UL, 0UL, 0UL, 0UL, flush, 0UL, 0UL, stem ) );
    FD_TEST( seq==1UL && file_off==off );
  }
  ulong replies = seq;
  FD_TEST( !returnable_frag( ctx, 1UL, 0UL, FD_SNAPMK_MSG_CTRL_ERROR, 0UL, 0UL, 0UL, 0UL, 0UL, stem ) );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, 0UL, 0UL, 0UL, flush, 0UL, 0UL, stem ) );
  FD_TEST( ctx->error && seq==replies && ctx->raw_buf.size==FD_TAR_BLOCK_SZ && file_off==off );
  FD_TEST( !returnable_frag( ctx, 1UL, 1UL, FD_SNAPMK_MSG_CTRL_FAIL, 0UL, 0UL, 0UL, 0UL, 0UL, stem ) );
  FD_TEST( !ctx->error && ctx->snap_fd==-1 );
  FD_TEST( seq==replies+1UL && fd_frag_meta_ctl_orig( meta[replies].ctl )==FD_BACKUP_ORIG_FAIL );

  msg_start( ctx, &(fd_backup_start_msg_t){ .slot = 20UL } );
  FD_TEST( !ctx->raw_buf.size );
  ctx->snap_fd = snap_fd;
  ctx->raw_buf.size = FD_TAR_BLOCK_SZ;
  FD_TEST( !returnable_frag( ctx, 0UL, 1UL, 0UL, 0UL, 0UL, flush, 0UL, 0UL, stem ) );
  FD_TEST( seq==replies+2UL && fd_frag_meta_ctl_orig( meta[replies+1UL].ctl )==FD_BACKUP_ORIG_FLUSH );
  FD_TEST( !ctx->error );
  check_write_metrics( ctx, file_off-off, disk_full ? 2UL : 1UL );
  fd_backup_done_msg_t totals __attribute__((aligned(FD_CHUNK_ALIGN)));
  ctx->reply.mem = &totals;
  ulong done = fd_frag_meta_ctl( FD_BACKUP_ORIG_DONE, 0, 1, 0 );
  ulong idx = seq;
  FD_TEST( !returnable_frag( ctx, 0UL, 2UL, 0UL, 0UL, 0UL, done, 0UL, 0UL, stem ) );
  FD_TEST( seq==idx+1UL && meta[idx].ctl==done && meta[idx].sz==sizeof(totals) );
  FD_TEST( !totals.account_cnt && totals.zstd_data_frame_cnt==2UL && totals.uncompressed_sz==2UL*FD_TAR_BLOCK_SZ );
  FD_TEST( totals.compress_ticks==ctx->metrics.compress_ticks-ctx->snapshot_compress_ticks0 );
  FD_TEST( 0==munmap( ctx, fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ) ) );
}

static void
check_short_write( void ) {
  fd_snapzp_t * ctx = tile_new( 0UL );
  msg_start( ctx, &(fd_backup_start_msg_t){ .slot = 30UL } );
  ctx->snap_fd = snap_fd;
  struct rlimit old;
  FD_TEST( !getrlimit( RLIMIT_FSIZE, &old ) );
  struct rlimit cut = { .rlim_cur = file_off+2048UL, .rlim_max = old.rlim_max };
  FD_TEST( !setrlimit( RLIMIT_FSIZE, &cut ) );
  ctx->raw_buf.size = FD_TAR_BLOCK_SZ;
  FD_TEST( !zip_flush( ctx ) );
  FD_TEST( !setrlimit( RLIMIT_FSIZE, &old ) );
  FD_TEST( ctx->error==FD_BACKUP_ERR_SHORT_WRITE );
  FD_TEST( lseek( snap_fd, 0L, SEEK_END )==(long)cut.rlim_cur );
  check_write_metrics( ctx, 2048UL, 1UL );
  FD_TEST( 0==munmap( ctx, fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ) ) );
}

static void
delta_write_acc( fd_accdb_t *       accdb,
                 fd_accdb_fork_id_t fork_id,
                 uchar const        pubkey[ 32 ],
                 ulong              lamports,
                 int                exec,
                 uchar const        owner[ 32 ],
                 uchar const *      data,
                 ulong              data_len ) {
  fd_acc_t acc = fd_accdb_write_one( accdb, fork_id, pubkey );
  acc.lamports   = lamports;
  acc.executable = exec;
  acc.data_len   = data_len;
  acc.commit     = 1;
  fd_memcpy( acc.owner, owner, 32UL );
  if( data_len ) fd_memcpy( acc.data, data, data_len );
  fd_accdb_unwrite_one( accdb, &acc );
}

/* check_delta_handler drives msg_acc_delta against a real accdb with a
   mixed batch (clean on-disk records in reverse disk order, a dirty-
   cache account, and two tombstones, one since reopened)
   while newer rooted versions supersede them, and checks that every
   pubkey is emitted once with its snap_gen payload and exact counters. */

static void
check_delta_handler( void ) {
  ulong cache_fp = 42UL<<20;
  ulong shmem_fp = fd_accdb_shmem_footprint( 1024UL, 32UL, 64UL, 32UL, cache_fp, 1UL, 1UL, 1 );
  FD_TEST( shmem_fp );
  void * shmem_mem = aligned_alloc( fd_accdb_shmem_align(), shmem_fp );
  FD_TEST( shmem_mem );
  fd_accdb_shmem_t * shmem = fd_accdb_shmem_join(
      fd_accdb_shmem_new( shmem_mem, 1024UL, 32UL, 64UL, 32UL, 12UL<<20, cache_fp, 1UL, 0, 77UL, 1UL, 1 ) );
  FD_TEST( shmem );

  int db_fd = memfd_create( "test_snapzp_delta_accdb", 0U );
  FD_TEST( db_fd>=0 );

  ulong accdb_fp = fd_accdb_footprint( 32UL, 1 );
  void * accdb_mem = aligned_alloc( fd_accdb_align(), accdb_fp );
  FD_TEST( accdb_mem );
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( accdb_mem, shmem, db_fd, 0UL, NULL, NULL, 0UL, 1 ) );
  FD_TEST( accdb );

  ulong ro_epoch = ULONG_MAX;
  ulong ro_fp    = fd_accdb_footprint( 32UL, 0 );
  void * ro_mem  = aligned_alloc( fd_accdb_align(), ro_fp );
  FD_TEST( ro_mem );
  fd_accdb_t * accdb_ro = fd_accdb_join_readonly( ro_mem, shmem, &ro_epoch, db_fd );
  FD_TEST( accdb_ro );

  /* 6 distinct accounts:
       0..2: clean on-disk (2 MiB each, class 7, evicted by writing 2
             fillers so all three sit on disk with increasing offsets)
       3:    dirty in cache (100 B, class 0, never evicted)
       4:    closed before snap_gen, reopened after
       5:    closed before snap_gen */
  enum { N = 6, DISK_LEN = 2<<20, CACHE_LEN = 100 };
  fd_pubkey_t keys[ N ];
  for( ulong i=0UL; i<N; i++ ) {
    memset( keys[ i ].uc, 0, 32UL );
    FD_STORE( ulong, keys[ i ].uc, 0x100UL + i );
  }
  uchar owner[ N ][ 32UL ];
  for( ulong i=0UL; i<N; i++ ) {
    memset( owner[ i ], 0, 32UL );
    FD_STORE( ulong, owner[ i ], 0x200UL + i );
  }

  uchar * big = mmap( NULL, DISK_LEN, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( big!=MAP_FAILED );
  uchar small[ CACHE_LEN ] = {0};

  fd_accdb_fork_id_t sentinel = { .val = USHORT_MAX };
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, sentinel );
  fd_accdb_fork_id_t f0   = fd_accdb_attach_child( accdb, root );
  /* Seed accounts 4 and 5, then reset delta via full snap */
  delta_write_acc( accdb, f0, keys[ 5 ].uc, 555UL, 0, owner[ 5 ], small, 16UL );
  delta_write_acc( accdb, f0, keys[ 4 ].uc, 444UL, 0, owner[ 4 ], small, 16UL );
  fd_accdb_advance_root( accdb, f0 );
  int busy = 0;
  for( int k=0; k<4; k++ ) fd_accdb_background( accdb, &busy );

  fd_accdb_snapshot_sync_advance( &shmem->snapshot_sync, FD_ACCDB_SNAPSHOT_SYNC_START_FULL );
  fd_accdb_background( accdb, &busy );
  fd_accdb_snapshot_sync_advance( &shmem->snapshot_sync, FD_ACCDB_SNAPSHOT_SYNC_DONE );
  for( int k=0; k<8; k++ ) fd_accdb_background( accdb, &busy );
  FD_TEST( fd_accdb_snapshot_sync_state( &shmem->snapshot_sync )==FD_ACCDB_SNAPSHOT_SYNC_IDLE );

  /* Populate delta at f1: disk0..2, fillers to push disk0..2 out of
     class 7 cache onto disk, dirty cached account 3 (class 0), close 4 and 5. */
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( accdb, f0 );
  for( ulong i=0UL; i<3UL; i++ ) {
    memset( big, (int)(0x40UL + i), DISK_LEN );
    delta_write_acc( accdb, f1, keys[ i ].uc, 1000UL+i, (int)(i&1UL), owner[ i ], big, DISK_LEN );
  }
  ulong filler_cnt = shmem->cache_class_max[ FD_ACCDB_CACHE_CLASS_CNT-1UL ] + 1UL;
  for( ulong k=0UL; k<filler_cnt; k++ ) {
    uchar fk[ 32UL ] = {0};
    FD_STORE( ulong, fk, 0x900UL + k );
    memset( big, 0x99, DISK_LEN );
    delta_write_acc( accdb, f1, fk, 9999UL, 0, owner[ 0 ], big, DISK_LEN );
  }
  memset( small, 0x73, CACHE_LEN );
  delta_write_acc( accdb, f1, keys[ 3 ].uc, 1003UL, 1, owner[ 3 ], small, CACHE_LEN );
  delta_write_acc( accdb, f1, keys[ 4 ].uc, 0UL,    0, owner[ 4 ], NULL,  0UL );
  delta_write_acc( accdb, f1, keys[ 5 ].uc, 0UL,    0, owner[ 5 ], NULL,  0UL );
  fd_accdb_advance_root( accdb, f1 );
  for( int k=0; k<4; k++ ) fd_accdb_background( accdb, &busy );

  /* Start incremental snapshot at f1 */
  fd_accdb_snapshot_sync_advance( &shmem->snapshot_sync, FD_ACCDB_SNAPSHOT_SYNC_START_INCR );
  fd_accdb_background( accdb, &busy );
  FD_TEST( fd_accdb_snapshot_sync_state( &shmem->snapshot_sync )==FD_ACCDB_SNAPSHOT_SYNC_RUNNING );
  uint snap_gen = shmem->snap_gen;

  /* Supersede accounts 0..3 after snap_gen (closing account 1 -> shadowing
     tombstone) to verify msg_acc_delta still emits snap_gen payloads. */
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( accdb, f1 );
  memset( big, 0xEE, DISK_LEN );
  delta_write_acc( accdb, f2, keys[ 0 ].uc, 8000UL, 0, owner[ 0 ], big, DISK_LEN );
  delta_write_acc( accdb, f2, keys[ 1 ].uc, 0UL,    0, owner[ 1 ], NULL, 0UL );
  delta_write_acc( accdb, f2, keys[ 2 ].uc, 8002UL, 0, owner[ 2 ], big, DISK_LEN );
  memset( small, 0xEE, CACHE_LEN );
  delta_write_acc( accdb, f2, keys[ 3 ].uc, 8003UL, 0, owner[ 3 ], small, CACHE_LEN );
  delta_write_acc( accdb, f2, keys[ 4 ].uc, 8004UL, 0, owner[ 4 ], small, 16UL );
  fd_accdb_advance_root( accdb, f2 );
  for( int k=0; k<4; k++ ) fd_accdb_background( accdb, &busy );

  /* Select just the six test accounts from the snapshot, skipping fillers. */
  fd_snapzp_t * ctx = tile_new( 0UL );
  ctx->accdb = accdb_ro;
  FD_TEST( fd_backup_cache_join( ctx->acc_cache, shmem, &ro_epoch ) );
  uint  idx[ FD_BACKUP_CACHE_PARA ];
  uint  by_key[ N ];
  memset( by_key, 0xff, sizeof(by_key) );
  ulong cursor = 0UL;
  ulong cnt    = fd_accdb_snap_delta( accdb_ro, snap_gen, &cursor, idx, FD_BACKUP_CACHE_PARA );
  FD_TEST( cnt==N+filler_cnt );
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong id = FD_LOAD( ulong, ctx->acc_cache->idx.acc_pool[ idx[ i ] ].key.pubkey ) - 0x100UL;
    if( id<N ) {
      FD_TEST( by_key[ id ]==UINT_MAX );
      by_key[ id ] = idx[ i ];
    }
  }
  /* Scramble disk order. */
  ulong const perm[ N ] = { 2UL, 5UL, 0UL, 4UL, 3UL, 1UL };
  fd_backup_delta_msg_t batch;
  memset( &batch, 0, sizeof(batch) );
  batch.cnt = N;
  for( ulong i=0UL; i<N; i++ ) batch.acc_idx[ i ] = by_key[ perm[ i ] ];

  /* Confirm snap_locate puts disk keys out of order so sorting reorders them,
     and leaves dirty-cache + closed accounts at key 0 */
  ulong loc[ N ] = {0};
  fd_accdb_snap_locate( accdb_ro, N, batch.acc_idx, loc );
  FD_TEST( loc[ 0 ] > 0UL && loc[ 2 ] > 0UL && loc[ 5 ] > 0UL );
  FD_TEST( loc[ 0 ]!=loc[ 2 ] && loc[ 2 ]!=loc[ 5 ] && loc[ 0 ]!=loc[ 5 ] );
  FD_TEST( !( loc[ 0 ] < loc[ 2 ] && loc[ 2 ] < loc[ 5 ] ) ); /* scrambled order */
  FD_TEST( loc[ 1 ]==0UL && loc[ 3 ]==0UL && loc[ 4 ]==0UL ); /* closed / dirty-cache */

  appendvec_slot_ticket = 600UL;
  msg_start( ctx, &(fd_backup_start_msg_t){ .slot = 600UL, .slot_lo = 500UL, .root_gen = snap_gen } );
  ctx->snap_fd = snap_fd;

  ulong start_off = file_off;
  msg_acc_delta( ctx, &batch );
  zip_flush( ctx );
  ulong end_off = file_off;

  FD_TEST( ctx->stats.account_cnt        == 6UL );
  FD_TEST( ctx->stats.disk_account_cnt   == 3UL );
  FD_TEST( ctx->stats.cached_account_cnt == 1UL );
  FD_TEST( ctx->stats.tombstone_cnt      == 2UL );

  /* Decompress and verify every pubkey emitted exactly once with snap_gen data */
  ulong comp_sz = end_off - start_off;
  uchar * comp   = mmap( NULL, fd_ulong_align_up( comp_sz, 4096UL ), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  ulong   dcap   = 16UL<<20;
  uchar * decomp = mmap( NULL, dcap, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( comp!=MAP_FAILED && decomp!=MAP_FAILED );
  FD_TEST( pread( snap_fd, comp, comp_sz, (long)start_off )==(long)comp_sz );

  ZSTD_DStream * ds = ZSTD_createDStream();
  FD_TEST( ds );
  ZSTD_inBuffer  in  = { .src = comp,   .size = comp_sz, .pos = 0UL };
  ZSTD_outBuffer out = { .dst = decomp, .size = dcap,    .pos = 0UL };
  while( in.pos < in.size ) FD_TEST( !ZSTD_isError( ZSTD_decompressStream( ds, &out, &in ) ) );
  ZSTD_freeDStream( ds );

  uchar seen[ N ] = {0};
  ulong pos   = 0UL;
  ulong found = 0UL;
  while( pos < out.pos ) {
    fd_tar_meta_t const * tar = (fd_tar_meta_t const *)( decomp + pos );
    ulong file_sz = fd_tar_meta_get_size( tar );
    pos += FD_TAR_BLOCK_SZ;
    ulong end = pos + file_sz;
    while( pos < end ) {
      snap_acc_hdr_t const * hdr = (snap_acc_hdr_t const *)( decomp + pos );
      ulong id = FD_LOAD( ulong, hdr->pubkey.uc ) - 0x100UL;
      FD_TEST( id < N );
      FD_TEST( !seen[ id ] );
      seen[ id ] = 1;
      uchar const * payload = decomp + pos + sizeof(snap_acc_hdr_t);
      if( id < 3UL ) {
        FD_TEST( hdr->lamports  == 1000UL + id );
        FD_TEST( hdr->executable== (uchar)(id & 1UL) );
        FD_TEST( hdr->data_len  == DISK_LEN );
        FD_TEST( !memcmp( hdr->owner.uc, owner[ id ], 32UL ) );
        FD_TEST( payload[ 0 ]==(uchar)(0x40UL+id) && payload[ DISK_LEN-1 ]==(uchar)(0x40UL+id) );
      } else if( id == 3UL ) {
        FD_TEST( hdr->lamports  == 1003UL );
        FD_TEST( hdr->executable== 1 );
        FD_TEST( hdr->data_len  == CACHE_LEN );
        FD_TEST( !memcmp( hdr->owner.uc, owner[ 3 ], 32UL ) );
        FD_TEST( payload[ 0 ]==0x73 && payload[ CACHE_LEN-1 ]==0x73 );
      } else {
        FD_TEST( hdr->lamports == 0UL );
        FD_TEST( hdr->data_len == 0UL );
      }
      pos += sizeof(snap_acc_hdr_t) + fd_ulong_align_up( hdr->data_len, 8UL );
      found++;
    }
    pos = fd_ulong_align_up( end, FD_TAR_BLOCK_SZ );
  }
  FD_TEST( found == N );

  fd_accdb_snapshot_sync_advance( &shmem->snapshot_sync, FD_ACCDB_SNAPSHOT_SYNC_DONE );
  for( int k=0; k<8; k++ ) fd_accdb_background( accdb, &busy );

  FD_TEST( 0==munmap( comp,   fd_ulong_align_up( comp_sz, 4096UL ) ) );
  FD_TEST( 0==munmap( decomp, dcap ) );
  FD_TEST( 0==munmap( big,    DISK_LEN ) );
  FD_TEST( 0==munmap( ctx,    fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ) ) );
  free( ro_mem );
  free( accdb_mem );
  free( shmem_mem );
  close( db_fd );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  snap_fd = memfd_create( "test_snapzp_tile", 0U );
  FD_TEST( snap_fd>=0 );

  /* full snapshot: slots count down to 0, then the id counts up */
  char const * full[] = { "accounts/2.0", "accounts/1.0", "accounts/0.0", "accounts/0.1", "accounts/0.2" };
  check_names( 2UL, 0UL, full, 5UL );

  /* incremental on a full at slot 97: slots stay above it, then the id
     counts up */
  char const * incr[] = { "accounts/100.0", "accounts/99.0", "accounts/98.0", "accounts/98.1", "accounts/98.2" };
  check_names( 100UL, 98UL, incr, 5UL );

  check_handlers();
  check_cancel( 0 );
  check_cancel( 1 );
  check_short_write();
  check_delta_handler();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
