/* fd_snapcheck verifies a snapshot offline (development tool).

   Full snapshot: recomputes the accounts lthash over the newest
   revision per pubkey and compares it with the manifest's.  --dups
   also fails if any pubkey appears more than once in the stream.

     zstd -dc snapshot-*.tar.zst | fd_snapcheck [--dups]

   Incremental (--incr): recomputes and verifies the base full
   snapshot's lthash from all base accounts, then verifies that the
   incremental's manifest lthash equals the base lthash minus the
   newest base revisions of the accounts in the incremental, plus their
   newest incremental revisions.  Stream the incremental, then its base:

     ( zstd -dc incr.tar.zst; zstd -dc full.tar.zst ) | fd_snapcheck --incr

   Both also report whether the status cache came before the accounts. */

#include "../restore/utils/fd_ssparse.h"
#include "../restore/utils/fd_ssmanifest_parser.h"
#include "../../ballet/blake3/fd_blake3_private.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../flamenco/runtime/fd_hashes.h"
#include "../../util/fd_hash32.h"
#include "../../util/fd_util.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define BUF_SZ (64UL<<20)

/* Compact per-pubkey record: stores the newest appendvec slot seen and
   the 98-byte BLAKE3 XOF root state (instead of the full 2048-byte
   lthash) so older revisions can be superseded cleanly in a single
   streaming pass before expanding each winning revision once at the
   end of the stream. */

typedef struct {
  fd_pubkey_t pk;
  ulong       slot;
  uchar       root_msg[ 64 ];
  uchar       root_cv [ 32 ];
  uchar       block_sz;
  uchar       flags;
  uchar       has_val;   /* 1 if lamports!=0 */
  uchar       in_incr;   /* 1 if seen in incremental pass (--incr) */
  uchar       base_seen; /* 1 if seen in base pass (--incr) */
} acc_rec_t;

typedef struct {
  uint hash;
  uint idx; /* 0 = empty, otherwise 1-based index into recs[] */
} acc_bucket_t;

typedef struct {
  acc_rec_t *    recs;
  ulong          rec_cnt;
  ulong          rec_cap;
  acc_bucket_t * buckets;
  ulong          bucket_cap; /* power of 2 */
} acc_map_t;

static inline uint
pk_hash32( fd_pubkey_t const * pk ) {
  return (uint)fd_hash32( pk->uc, 0UL );
}

static void
acc_map_init( acc_map_t * m,
              ulong       init_lg ) {
  if( init_lg<10UL ) init_lg = 10UL;
  if( init_lg>32UL ) FD_LOG_ERR(( "--dup-lg %lu exceeds maximum (32)", init_lg ));
  ulong bcap = 1UL << init_lg;
  ulong rcap = fd_ulong_max( 1024UL, fd_ulong_min( bcap >> 1, 1UL << 20 ) );
  m->buckets = calloc( bcap, sizeof(acc_bucket_t) );
  m->recs    = malloc( rcap * sizeof(acc_rec_t) );
  if( FD_UNLIKELY( !m->buckets || !m->recs ) ) {
    FD_LOG_ERR(( "failed to allocate initial account map (%lu MiB)",
                 ( bcap*sizeof(acc_bucket_t) + rcap*sizeof(acc_rec_t) ) >> 20 ));
  }
  m->bucket_cap = bcap;
  m->rec_cap    = rcap;
  m->rec_cnt    = 0UL;
}

static void
acc_map_fini( acc_map_t * m ) {
  free( m->buckets );
  free( m->recs );
  memset( m, 0, sizeof(*m) );
}

static void
acc_map_rehash( acc_map_t * m,
                ulong       new_cap ) {
  acc_bucket_t * nb = calloc( new_cap, sizeof(acc_bucket_t) );
  if( FD_UNLIKELY( !nb ) ) {
    FD_LOG_ERR(( "failed to grow account map buckets to %lu MiB", ( new_cap*sizeof(acc_bucket_t) ) >> 20 ));
  }
  ulong mask = new_cap - 1UL;
  for( ulong i=0UL; i<m->bucket_cap; i++ ) {
    acc_bucket_t b = m->buckets[ i ];
    if( !b.idx ) continue;
    ulong pos = (ulong)b.hash & mask;
    while( nb[ pos ].idx ) pos = (pos + 1UL) & mask;
    nb[ pos ] = b;
  }
  free( m->buckets );
  m->buckets    = nb;
  m->bucket_cap = new_cap;
}

/* acc_map_upsert finds pk or inserts a fresh record.  Sets *inserted=1
   if newly inserted, 0 if already present. */

static acc_rec_t *
acc_map_upsert( acc_map_t *         m,
                fd_pubkey_t const * pk,
                int *               inserted ) {
  if( FD_UNLIKELY( (m->rec_cnt + 1UL)*10UL >= m->bucket_cap*7UL ) ) {
    FD_CHECK_CRIT( m->bucket_cap < (1UL<<33), "account map bucket overflow" );
    acc_map_rehash( m, m->bucket_cap << 1 );
  }
  uint  h    = pk_hash32( pk );
  ulong mask = m->bucket_cap - 1UL;
  ulong pos  = (ulong)h & mask;
  for(;;) {
    acc_bucket_t b = m->buckets[ pos ];
    if( !b.idx ) break;
    if( b.hash==h && !memcmp( m->recs[ b.idx - 1U ].pk.uc, pk->uc, 32UL ) ) {
      *inserted = 0;
      return &m->recs[ b.idx - 1U ];
    }
    pos = (pos + 1UL) & mask;
  }
  if( FD_UNLIKELY( m->rec_cnt==m->rec_cap ) ) {
    ulong new_rcap = m->rec_cap << 1;
    acc_rec_t * nr = realloc( m->recs, new_rcap * sizeof(acc_rec_t) );
    if( FD_UNLIKELY( !nr ) ) {
      FD_LOG_ERR(( "failed to grow account record table to %lu MiB", ( new_rcap*sizeof(acc_rec_t) ) >> 20 ));
    }
    m->recs    = nr;
    m->rec_cap = new_rcap;
  }
  FD_CHECK_CRIT( m->rec_cnt < (ulong)UINT_MAX - 1UL, "too many unique accounts" );
  ulong idx = m->rec_cnt++;
  acc_rec_t * rec = &m->recs[ idx ];
  rec->pk        = *pk;
  rec->slot      = 0UL;
  rec->has_val   = 0;
  rec->in_incr   = 0;
  rec->base_seen = 0;
  m->buckets[ pos ] = (acc_bucket_t){ .hash = h, .idx = (uint)(idx + 1UL) };
  *inserted = 1;
  return rec;
}

static void
acc_xof_compress( fd_pubkey_t const * pk,
                  fd_pubkey_t const * owner,
                  ulong               lamports,
                  int                 exec,
                  uchar const *       data,
                  ulong               data_len,
                  acc_rec_t *         out ) {
  uchar exec_flag = (uchar)!!exec;
  fd_blake3_t b3[1];
  fd_blake3_init( b3 );
  fd_blake3_append( b3, &lamports,  sizeof(ulong) );
  fd_blake3_append( b3, data,       data_len      );
  fd_blake3_append( b3, &exec_flag, sizeof(uchar) );
  fd_blake3_append( b3, owner->uc,  32UL          );
  fd_blake3_append( b3, pk->uc,     32UL          );

  uchar root_msg[ 64 ] __attribute__((aligned(64)));
  uchar root_cv [ 32 ] __attribute__((aligned(32)));
  fd_blake3_fini_xof_compress( b3, root_msg, root_cv );

  ulong input_sz = b3->pos.input_sz;
  if( input_sz<=FD_BLAKE3_CHUNK_SZ ) {
    uint block_sz = (uint)input_sz & 63u;
    if( fd_ulong_is_aligned( input_sz, 64UL ) ) block_sz = 64u;
    if( FD_UNLIKELY( !input_sz ) )              block_sz = 0u;
    uint flags = FD_BLAKE3_FLAG_ROOT | FD_BLAKE3_FLAG_CHUNK_END;
    if( input_sz<=FD_BLAKE3_BLOCK_SZ ) flags |= FD_BLAKE3_FLAG_CHUNK_START;
    memcpy( out->root_msg, root_msg, 64UL );
    memcpy( out->root_cv,  root_cv,  32UL );
    out->block_sz = (uchar)block_sz;
    out->flags    = (uchar)flags;
  } else {
    ulong n = 0UL;
    for( ulong j=FD_BLAKE3_ROW_CNT; j>0UL; j-- ) {
      ulong r = j - 1UL;
      for( uchar k=b3->pos.tail.uc[ r ]; k<b3->pos.head.uc[ r ]; k++ ) {
        FD_TEST( n<2UL );
        memcpy( out->root_msg + n*32UL, b3->buf.slots[ r ][ k ], 32UL );
        n++;
      }
    }
    FD_TEST( n==2UL );
    memcpy( out->root_cv, FD_BLAKE3_IV, 32UL );
    out->block_sz = 64;
    out->flags    = (uchar)( FD_BLAKE3_FLAG_ROOT | FD_BLAKE3_FLAG_PARENT );
  }
}

static void
acc_xof_expand( acc_rec_t const *   rec,
                fd_lthash_value_t * out ) {
  uchar root_msg[ 64 ] __attribute__((aligned(64)));
  uchar root_cv [ 32 ] __attribute__((aligned(32)));
  memcpy( root_msg, rec->root_msg, 64UL );
  memcpy( root_cv,  rec->root_cv,  32UL );
  uint block_sz = rec->block_sz;
  uint flags    = rec->flags;
  for( ulong i=0UL; i<32UL; i+=FD_BLAKE3_PARA_MAX ) {
#if FD_HAS_AVX512
    fd_blake3_avx512_xof16( root_msg, root_cv, i, block_sz, flags, out->bytes + i*64UL );
#elif FD_HAS_AVX
    ulong  batch_data [ 8 ] __attribute__((aligned(32))); for( ulong j=0; j<8; j++ ) batch_data [ j ] = (ulong)root_msg;
    uint   batch_sz   [ 8 ] __attribute__((aligned(32))); for( ulong j=0; j<8; j++ ) batch_sz   [ j ] = block_sz;
    ulong  batch_ctr  [ 8 ] __attribute__((aligned(32))); for( ulong j=0; j<8; j++ ) batch_ctr  [ j ] = i + j;
    uint   batch_flags[ 8 ] __attribute__((aligned(32))); for( ulong j=0; j<8; j++ ) batch_flags[ j ] = flags;
    void * batch_hash [ 8 ] __attribute__((aligned(32))); for( ulong j=0; j<8; j++ ) batch_hash [ j ] = out->bytes + (i + j)*64UL;
    void * batch_cv   [ 8 ] __attribute__((aligned(32))); for( ulong j=0; j<8; j++ ) batch_cv   [ j ] = root_cv;
    fd_blake3_avx_compress8( 8UL, batch_data, batch_sz, batch_ctr, batch_flags, batch_hash, NULL, 64U, batch_cv );
#elif FD_HAS_SVE2
    fd_blake3_sve2_xof4( root_msg, root_cv, i, block_sz, flags, out->bytes + i*64UL );
#elif FD_HAS_SSE
    fd_blake3_sse_compress1( out->bytes + i*64UL, root_msg, block_sz, i, flags, NULL, root_cv );
#else
    fd_blake3_ref_compress1( out->bytes + i*64UL, root_msg, block_sz, i, flags, NULL, root_cv );
#endif
  }
}

/* One snapshot stream: parse until the tar EOF, calling acc_fn per
   account and filling *manifest.  Reads from fd 0, leaving any bytes
   past the stream end in the buffer for the next stream. */

typedef void (*acc_fn_t)( void * ctx, ulong slot, fd_pubkey_t const * pk, fd_pubkey_t const * owner,
                          ulong lamports, int exec, uchar const * data, ulong data_len );

static uchar * g_buf;
static ulong   g_have, g_off;

static long
read_stdin( uchar * buf,
            ulong   sz ) {
  long n;
  do {
    n = read( 0, buf, sz );
  } while( FD_UNLIKELY( n<0L && errno==EINTR ) );
  return n;
}

static void
stream( fd_snapshot_manifest_t * manifest,
        int *                    status_first,
        acc_fn_t                 fn,
        void *                   ctx ) {
  fd_ssparse_t ssparse[1]; fd_ssparse_init( ssparse );
  static uchar mp_mem[ 1<<20 ] __attribute__((aligned(128)));
  FD_TEST( fd_ssmanifest_parser_footprint()<=sizeof(mp_mem) );
  fd_ssmanifest_parser_t * mp = fd_ssmanifest_parser_join( fd_ssmanifest_parser_new( mp_mem ) );
  fd_ssmanifest_parser_init( mp, manifest );
  static uchar acc[ FD_RUNTIME_ACC_SZ_MAX ];
  fd_pubkey_t pk, owner; ulong slot=0UL, lamports=0UL, data_len=0UL, got=0UL; int exec=0;
  int manifest_done=0, done=0, status_seen=0;
  *status_first = 1;
  while( !done ) {
    if( g_off==g_have ) {
      long n = read_stdin( g_buf, BUF_SZ );
      if( n<0 ) FD_LOG_ERR(( "read failed (%d-%s)", errno, fd_io_strerror( errno ) ));
      if( n==0 ) break;
      g_have = (ulong)n; g_off = 0UL;
    }
    fd_ssparse_advance_result_t r[1];
    int res = fd_ssparse_advance( ssparse, g_buf+g_off, g_have-g_off, r );
    switch( res ) {
    case FD_SSPARSE_ADVANCE_ERROR: FD_LOG_ERR(( "snapshot parse error" ));
    case FD_SSPARSE_ADVANCE_AGAIN: break;
    case FD_SSPARSE_ADVANCE_APPENDVEC: fd_ssparse_appendvec_parse( ssparse ); break;
    case FD_SSPARSE_ADVANCE_MANIFEST:
    case FD_SSPARSE_ADVANCE_MANIFEST_DONE:
      FD_TEST( fd_ssmanifest_parser_consume( mp, r->manifest.data, r->manifest.data_sz )!=FD_SSMANIFEST_PARSER_ADVANCE_ERROR );
      if( res==FD_SSPARSE_ADVANCE_MANIFEST_DONE ) { FD_TEST( fd_ssmanifest_parser_fini( mp )==FD_SSMANIFEST_PARSER_ADVANCE_DONE ); manifest_done=1; }
      break;
    case FD_SSPARSE_ADVANCE_STATUS_CACHE: status_seen=1; break;
    case FD_SSPARSE_ADVANCE_ACCOUNT_HEADER:
      if( !status_seen ) *status_first = 0;
      slot = r->account_header.slot;
      memcpy( pk.uc, r->account_header.pubkey, 32 ); memcpy( owner.uc, r->account_header.owner, 32 );
      lamports = r->account_header.lamports; data_len = r->account_header.data_len; exec = r->account_header.executable; got = 0UL;
      if( !data_len ) fn( ctx, slot, &pk, &owner, lamports, exec, acc, 0UL );
      break;
    case FD_SSPARSE_ADVANCE_ACCOUNT_DATA:
      memcpy( acc+got, r->account_data.data, r->account_data.data_sz ); got += r->account_data.data_sz;
      if( got==data_len ) fn( ctx, slot, &pk, &owner, lamports, exec, acc, data_len );
      break;
    case FD_SSPARSE_ADVANCE_DONE: done=1; break;
    default: FD_LOG_ERR(( "unexpected ssparse result %d", res ));
    }
    g_off += r->bytes_consumed;
  }
  FD_TEST( done );
  FD_TEST( manifest_done );
  FD_TEST( manifest->has_accounts_lthash );
  /* skip tar zero padding up to the next stream's first header byte */
  for(;;) {
    while( g_off<g_have && !g_buf[ g_off ] ) g_off++;
    if( g_off<g_have ) break;
    long n = read_stdin( g_buf, BUF_SZ );
    if( n<=0 ) break;
    g_have = (ulong)n; g_off = 0UL;
  }
}

struct chk {
  fd_lthash_value_t sum[1];          /* over newest revisions of the first stream */
  ulong             acc_cnt;         /* total account records seen in first stream */
  ulong             tomb_cnt;        /* newest-revision tombstones in first stream */
  ulong             dup_cnt;         /* duplicate pubkey records in first stream */
  acc_map_t         map[1];          /* pubkey -> newest revision in active pass */
  int               base_pass;       /* incr: streaming the base */
  fd_lthash_value_t base_sum[1];     /* incr: newest revisions of all base accounts */
  fd_lthash_value_t base_sub[1];     /* incr: newest base versions it replaces */
  ulong             base_acc_cnt;
  ulong             base_unique_cnt;
  ulong             base_dup_cnt;
  ulong             base_hit;
};

static void
acc_cb( void * _c, ulong slot, fd_pubkey_t const * pk, fd_pubkey_t const * owner,
        ulong lamports, int exec, uchar const * data, ulong data_len ) {
  struct chk * c = _c;
  if( c->base_pass ) { /* all base accounts, newest base slot per pubkey */
    c->base_acc_cnt++;
    int inserted = 0;
    acc_rec_t * rec = acc_map_upsert( c->map, pk, &inserted );
    c->base_dup_cnt += (!inserted && rec->base_seen);
    if( !rec->base_seen || slot>rec->slot ) {
      if( !rec->base_seen ) {
        c->base_unique_cnt++;
        c->base_hit += rec->in_incr;
      }
      rec->base_seen = 1;
      rec->slot      = slot;
      rec->has_val   = (uchar)(lamports!=0UL);
      if( lamports ) acc_xof_compress( pk, owner, lamports, exec, data, data_len, rec );
    }
    return;
  }

  c->acc_cnt++;
  int inserted = 0;
  acc_rec_t * rec = acc_map_upsert( c->map, pk, &inserted );
  c->dup_cnt += !inserted;
  if( inserted || slot>rec->slot ) {
    if( !inserted ) c->tomb_cnt -= !rec->has_val;
    c->tomb_cnt += !lamports;
    rec->slot    = slot;
    rec->has_val = (uchar)(lamports!=0UL);
    if( lamports ) acc_xof_compress( pk, owner, lamports, exec, data, data_len, rec );
  }
}

static void
sum_map_lthash( acc_map_t const *   m,
                fd_lthash_value_t * out ) {
  fd_lthash_value_t h[1];
  for( ulong i=0UL; i<m->rec_cnt; i++ ) {
    acc_rec_t const * rec = &m->recs[ i ];
    if( !rec->has_val ) continue;
    acc_xof_expand( rec, h );
    fd_lthash_add( out, h );
  }
}

static void
sum_base_lthash( acc_map_t const *   m,
                 fd_lthash_value_t * base_sum,
                 fd_lthash_value_t * base_sub ) {
  fd_lthash_value_t h[1];
  for( ulong i=0UL; i<m->rec_cnt; i++ ) {
    acc_rec_t const * rec = &m->recs[ i ];
    if( !rec->base_seen || !rec->has_val ) continue;
    acc_xof_expand( rec, h );
    fd_lthash_add( base_sum, h );
    if( rec->in_incr ) fd_lthash_add( base_sub, h );
  }
}

static void
print_cmp( char const * what, fd_lthash_value_t const * got, uchar const * want ) {
  uchar h1[32], h2[32];
  fd_blake3_hash( got->bytes, sizeof(fd_lthash_value_t), h1 );
  fd_blake3_hash( want,       sizeof(fd_lthash_value_t), h2 );
  FD_BASE58_ENCODE_32_BYTES( h1, h1_b58 ); FD_BASE58_ENCODE_32_BYTES( h2, h2_b58 );
  printf( "%s computed blake3(lthash)=%s\n%s manifest blake3(lthash)=%s\n", what, h1_b58, what, h2_b58 );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  int   check_dups = fd_env_strip_cmdline_contains( &argc, &argv, "--dups" );
  int   incr       = fd_env_strip_cmdline_contains( &argc, &argv, "--incr" );
  /* Initial log2 bucket count for the growable pubkey map (default:
     2^14 = 16384 slots, ~128 KiB; grows automatically on demand). */
  ulong lg_slot    = fd_env_strip_cmdline_ulong( &argc, &argv, "--dup-lg", NULL, 14UL );

  g_buf = aligned_alloc( 64UL, BUF_SZ );
  FD_TEST( g_buf );
  static struct chk c[1];
  fd_lthash_zero( c->sum ); fd_lthash_zero( c->base_sum ); fd_lthash_zero( c->base_sub );
  acc_map_init( c->map, lg_slot );

  fd_snapshot_manifest_t * m0 = aligned_alloc( 64UL, fd_ulong_align_up( sizeof(fd_snapshot_manifest_t), 64UL ) );
  FD_TEST( m0 );
  int status_first;
  stream( m0, &status_first, acc_cb, c );
  sum_map_lthash( c->map, c->sum );
  printf( "slot=%lu accounts=%lu unique=%lu tombstones=%lu dups=%lu status_cache_before_accounts=%d\n",
          m0->slot, c->acc_cnt, c->map->rec_cnt, c->tomb_cnt, c->dup_cnt, status_first );

  int ok;
  if( !incr ) {
    print_cmp( "full", c->sum, m0->accounts_lthash );
    ok = !memcmp( c->sum->bytes, m0->accounts_lthash, sizeof(fd_lthash_value_t) );
  } else {
    /* Reuse the first stream's pubkey map for the base pass, marking
       incremental pubkeys and resetting slot/value state so all newest
       base revisions are hashed and replaced ones subtracted. */
    for( ulong i=0UL; i<c->map->rec_cnt; i++ ) {
      c->map->recs[ i ].slot      = 0UL;
      c->map->recs[ i ].has_val   = 0;
      c->map->recs[ i ].in_incr   = 1;
      c->map->recs[ i ].base_seen = 0;
    }
    fd_snapshot_manifest_t * m1 = aligned_alloc( 64UL, fd_ulong_align_up( sizeof(fd_snapshot_manifest_t), 64UL ) );
    FD_TEST( m1 );
    c->base_pass = 1;
    int sf1;
    stream( m1, &sf1, acc_cb, c );
    sum_base_lthash( c->map, c->base_sum, c->base_sub );
    printf( "base slot=%lu accounts=%lu unique=%lu dups=%lu replaced_in_base=%lu status_cache_before_accounts=%d\n",
            m1->slot, c->base_acc_cnt, c->base_unique_cnt, c->base_dup_cnt, c->base_hit, sf1 );
    print_cmp( "base", c->base_sum, m1->accounts_lthash );
    int base_ok = !memcmp( c->base_sum->bytes, m1->accounts_lthash, sizeof(fd_lthash_value_t) );
    /* incremental lthash = base - replaced base versions + incremental versions */
    fd_lthash_value_t want[1];
    *want = *c->base_sum;
    fd_lthash_sub( want, c->base_sub );
    fd_lthash_add( want, c->sum );
    print_cmp( "incr", want, m0->accounts_lthash );
    int incr_ok = !memcmp( want->bytes, m0->accounts_lthash, sizeof(fd_lthash_value_t) );
    ok = base_ok && incr_ok;
    free( m1 );
  }
  printf( "%s\n", ok ? "LTHASH MATCH" : "LTHASH MISMATCH" );
  if( check_dups && (c->dup_cnt || c->base_dup_cnt) ) { printf( "DUPLICATE ACCOUNTS\n" ); ok = 0; }

  acc_map_fini( c->map );
  free( m0 );
  free( g_buf );
  fd_halt();
  return ok ? 0 : 1;
}
