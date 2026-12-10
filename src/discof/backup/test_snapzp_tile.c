/* Drives zip_flush on hand-built snapzp contexts and reads the tar
   entry names back: appendvec slots count down from the snapshot slot
   across tiles, stop at the lowest slot the archive may use, and the
   id takes over from there. */

#define _GNU_SOURCE
#define FD_TILE_TEST
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fd_snapzp_tile.c"
#include "../../flamenco/accdb/fd_accdb_cache.h"

#include <stdlib.h>
#include <sys/mman.h>

/* shared state that snapmk normally owns */
static fd_backup_stats_t stats[1];
static ulong volatile    file_off;
static ulong volatile    appendvec_slot_ticket;
static int               snap_fd;
static uchar             zst_mem[ 2 ][ 2UL<<20 ] __attribute__((aligned(32)));

static fd_snapzp_t *
tile_new( ulong kind_id ) {
  fd_snapzp_t * ctx = mmap( NULL, fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( ctx!=MAP_FAILED );

  ulong zst_sz = ZSTD_estimateCStreamSize( FD_BACKUP_ZSTD_LEVEL );
  FD_TEST( zst_sz<=sizeof(zst_mem[ 0 ]) );
  ctx->zst = ZSTD_initStaticCStream( zst_mem[ kind_id ], zst_sz );
  FD_TEST( ctx->zst );
  FD_TEST( !ZSTD_isError( ZSTD_CCtx_setParameter( ctx->zst, ZSTD_c_compressionLevel,      FD_BACKUP_ZSTD_LEVEL  ) ) );
  FD_TEST( !ZSTD_isError( ZSTD_CCtx_setParameter( ctx->zst, ZSTD_c_stableInBuffer,        1                     ) ) );
  FD_TEST( !ZSTD_isError( ZSTD_CCtx_setParameter( ctx->zst, ZSTD_c_stableOutBuffer,       1                     ) ) );
  FD_TEST( !ZSTD_isError( ZSTD_CCtx_setParameter( ctx->zst, ZSTD_c_srcSizeHint,           (int)RAW_BUF_SZ       ) ) );
  FD_TEST( !ZSTD_isError( ZSTD_CCtx_setParameter( ctx->zst, ZSTD_c_literalCompressionMode, ZSTD_lcm_uncompressed ) ) );
  ctx->raw     = ctx->raw_buf1;
  ctx->raw_buf = (ZSTD_inBuffer){ .src = ctx->raw_buf1, .size = 0UL };

  ctx->kind_id     = kind_id;
  ctx->stats       = stats;
  ctx->file_off    = &file_off;
  ctx->appendvec_slot_ticket = &appendvec_slot_ticket;
  ctx->snap_fd_cnt = 1UL;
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

  FD_TEST( 0==munmap( ctx,        fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ) ) );
  FD_TEST( 0==munmap( pool,       fd_ulong_align_up( acc_cnt*sizeof(fd_accdb_accmeta_t), 4096UL ) ) );
  FD_TEST( 0==munmap( snaprd_buf, rd_cap ) );
  FD_TEST( 0==munmap( snapmk_buf, 4096UL ) );
}

/* check_delta_range drives msg_acc_delta_range against a real accdb
   with coalesced disk reads, standalone >2 MiB reads, cached accounts,
   and tombstones across a 32 MiB frame boundary. */

static void
check_delta_range( void ) {
  ulong const acc_cnt = 520UL;
  ulong cache_fp = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) cache_fp += 2UL*fd_accdb_cache_slot_sz[ c ];

  int db_fd = memfd_create( "test_snapzp_accdb", 0U );
  FD_TEST( db_fd>=0 );

  ulong shmem_fp = fd_accdb_shmem_footprint( 2048UL, 64UL, 8192UL, 8192UL, cache_fp, 2UL, 1UL, 1024UL );
  void * shmem_mem = aligned_alloc( fd_accdb_shmem_align(), shmem_fp );
  FD_TEST( shmem_mem );
  fd_accdb_shmem_t * shmem = fd_accdb_shmem_join(
      fd_accdb_shmem_new( shmem_mem, 2048UL, 64UL, 8192UL, 8192UL, 1UL<<30UL,
                          cache_fp, 2UL, 0, 42UL, 1UL, 1024UL ) );
  FD_TEST( shmem );

  ulong rw_fp = fd_accdb_footprint( 64UL, 1 );
  void * rw_mem = aligned_alloc( fd_accdb_align(), rw_fp );
  FD_TEST( rw_mem );
  fd_accdb_t * rw = fd_accdb_join( fd_accdb_new( rw_mem, shmem, db_fd, 0UL, NULL, NULL, 0UL, 1 ) );
  FD_TEST( rw );
  fd_accdb_set_preevict_interval( rw, 0L );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( rw, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );
  fd_accdb_fork_id_t f1   = fd_accdb_attach_child( rw, root );

  /* Populate acc_cnt live accounts matching test_acc_len() so we can
     verify via verify_frames. */
  for( ulong i=0UL; i<acc_cnt; i++ ) {
    uchar pk[ 32 ] = {0};
    FD_STORE( ulong, pk, i );
    uchar owner[ 32 ] = {0};
    FD_STORE( ulong, owner, i % 7UL );
    ulong dlen = test_acc_len( i );
    uchar const * pks[ 1 ] = { pk };
    int wr[ 1 ] = { 1 };
    fd_acc_t acc[ 1 ];
    memset( acc, 0, sizeof(acc) );
    fd_accdb_acquire( rw, f1, 1UL, pks, wr, acc );
    acc[ 0 ].lamports   = 1000UL + i;
    acc[ 0 ].executable = (int)(i & 1UL);
    acc[ 0 ].data_len   = dlen;
    memcpy( acc[ 0 ].owner, owner, 32UL );
    for( ulong j=0UL; j<dlen; j++ ) acc[ 0 ].data[ j ] = (uchar)((i + j) & 0xffUL);
    acc[ 0 ].commit     = 1;
    fd_accdb_release( rw, 1UL, acc );
  }
  fd_accdb_advance_root( rw, f1 );
  int charge_busy = 0;
  fd_accdb_background( rw, &charge_busy );

  ulong delta_head = shmem->delta.head;
  FD_TEST( delta_head==acc_cnt );

  ulong epoch_slot = ULONG_MAX;
  ulong ro_fp = fd_accdb_footprint( 64UL, 0 );
  void * ro_mem = aligned_alloc( fd_accdb_align(), ro_fp );
  FD_TEST( ro_mem );
  fd_accdb_t * ro = fd_accdb_join_readonly( ro_mem, shmem, &epoch_slot, db_fd );
  FD_TEST( ro );

  fd_snapzp_t * ctx = tile_new( 0UL );
  ctx->accdb         = ro;
  ctx->accdb_fd      = db_fd;
  ctx->delta_pool    = (fd_accdb_delta_t const *)( (uchar const *)shmem + shmem->delta.ele_off );
  ctx->delta_ele_max = shmem->delta.ele_max;

  appendvec_slot_ticket = 600UL;
  msg_start( ctx, &(fd_backup_start_msg_t){ .slot = 600UL, .slot_lo = 500UL, .fork_id = f1.val } );
  ctx->snap_fd = snap_fd;

  ulong start_off = file_off;
  fd_backup_delta_msg_t rng = { .idx_lo = 0UL, .idx_hi = delta_head };
  msg_acc_delta( ctx, &rng );
  zip_flush( ctx );
  FD_TEST( ctx->sort_cnt==0U );
  FD_TEST( ctx->snapshot_disk_account_cnt>0UL );
  FD_TEST( ctx->snapshot_cached_account_cnt>0UL );
  FD_TEST( epoch_slot==ULONG_MAX );

  verify_frames( start_off, file_off, 0UL, acc_cnt, 2UL );

  /* Verify tombstones (closed accounts) take the MISS path. */
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( rw, f1 );
  uchar tomb_pk[ 32 ] = {0};
  FD_STORE( ulong, tomb_pk, 0xbeefUL );
  uchar const * tpks[ 1 ] = { tomb_pk };
  int twr[ 1 ] = { 1 };
  fd_acc_t tacc[ 1 ];
  memset( tacc, 0, sizeof(tacc) );
  fd_accdb_acquire( rw, f2, 1UL, tpks, twr, tacc );
  tacc[ 0 ].lamports = 100UL;
  tacc[ 0 ].commit   = 1;
  fd_accdb_release( rw, 1UL, tacc );
  memset( tacc, 0, sizeof(tacc) );
  fd_accdb_acquire( rw, f2, 1UL, tpks, twr, tacc );
  tacc[ 0 ].lamports = 0UL;
  tacc[ 0 ].commit   = 1;
  fd_accdb_release( rw, 1UL, tacc );
  fd_accdb_advance_root( rw, f2 );
  fd_accdb_background( rw, &charge_busy );
  FD_TEST( shmem->delta.head==acc_cnt + 1UL );

  msg_start( ctx, &(fd_backup_start_msg_t){ .slot = 601UL, .slot_lo = 500UL, .fork_id = f2.val } );
  ctx->snap_fd = snap_fd;
  fd_backup_delta_msg_t tomb_rng = { .idx_lo = acc_cnt, .idx_hi = acc_cnt + 1UL };
  msg_acc_delta( ctx, &tomb_rng );
  zip_flush( ctx );
  FD_TEST( ctx->snapshot_tombstone_cnt==1UL );

  FD_TEST( 0==munmap( ctx, fd_ulong_align_up( sizeof(fd_snapzp_t), 4096UL ) ) );
  free( ro_mem );
  free( rw_mem );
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
  check_delta_range();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
