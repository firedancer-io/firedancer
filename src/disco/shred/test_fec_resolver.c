#include <stdio.h>
#include "fd_shredder.h"
#include "fd_fec_resolver.h"
#include "fd_fec_set.h"
#include "../../ballet/shred/fd_shred.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/hex/fd_hex.h"
#include "../../util/archive/fd_ar.h"

#include "../../disco/metrics/fd_metrics.h"

/* An entry batch of 64 entries with 20 transactions per entry takes up
   about 256 kB, for about 200B/txn, which seems reasonable.  We'll do a
   10 MB entry batch, which is about 50k transactions. */
#define PERF_TEST_SZ (10UL*1024UL*1024UL)
uchar perf_test_entry_batch[ PERF_TEST_SZ ];

fd_fec_view_t out_sets[ 16UL ];
fd_fec_set_t  _set[ 16UL ];

/* Shred slabs for up to 3 resolvers of depth<=5, complete_depth<=5 */
#define SLAB_SZ (5UL*31UL*1232UL + 33UL*1232UL + 5UL*64UL*1232UL)
uchar slab_mem[ 3UL ][ SLAB_SZ ] __attribute__((aligned(64)));

uchar res_mem[ 1024UL*1024UL ] __attribute__((aligned(FD_FEC_RESOLVER_ALIGN)));

/* First 32B of what Solana calls the private key is what we call the
   private key, second 32B are what we call the public key. */
FD_IMPORT_BINARY( test_private_key,      "src/disco/shred/fixtures/demo-shreds.key"  );

FD_IMPORT_BINARY( test_bin,              "src/disco/shred/fixtures/demo-shreds.bin"  );

FD_IMPORT_BINARY( chained_resigned_test, "src/disco/shred/fixtures/chained_resigned-FT9QgTVo375TgDAQusTgpsfXqTosCJLfrBpoVdcbnhtS.ar"  );

uchar metrics_scratch[ FD_METRICS_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_METRICS_ALIGN)));

fd_shredder_t _shredder[ 1 ];

#define SHRED_VER   (ushort)6051 /* An arbitrary value */
#define MAX         ((ulong)FD_SHRED_BLK_MAX)
#define SEED        10388431120836828144UL
#define SLOT_MAX    (4096UL)

struct signer_ctx {
  fd_sha512_t sha512[ 1 ];

  uchar const * public_key;
  uchar const * private_key;
};
typedef struct signer_ctx signer_ctx_t;

void
signer_ctx_init( signer_ctx_t * ctx,
                 uchar const *  private_key ) {
  FD_TEST( fd_sha512_init( fd_sha512_new( ctx->sha512 ) ) );
  ctx->public_key  = private_key + 32UL;
  ctx->private_key = private_key;
}

void
test_signer( void *        _ctx,
             uchar *       signature,
             uchar const * merkle_root ) {
  signer_ctx_t * ctx = (signer_ctx_t *)_ctx;

  fd_ed25519_sign( signature, merkle_root, 32UL, ctx->public_key, ctx->private_key, ctx->sha512 );
}

/* The shredder leaves the signature to its caller: sign the set's
   root into every shred, as the shred tile does when the sign tile
   answers. */
static fd_fec_set_t *
next_fec_set_signed( fd_shredder_t * shredder,
                     fd_fec_set_t *  set,
                     uchar *         chained_merkle_root,
                     signer_ctx_t *  ctx ) {
  if( FD_UNLIKELY( !fd_shredder_next_fec_set( shredder, set, chained_merkle_root ) ) ) return NULL;
  uchar sig[ 64 ];
  test_signer( ctx, sig, chained_merkle_root );
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) memcpy( set->data_shreds  [ i ].s->signature, sig, 64UL );
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) memcpy( set->parity_shreds[ i ].s->signature, sig, 64UL );
  return set;
}

static int
sets_eq( fd_fec_set_t const *  a,
         fd_fec_view_t const * b ) {
  if( (a==NULL) ^ (b==NULL) ) return 0;

  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) if( !fd_memeq( a->data_shreds[i].b, b->data_shreds[i].b, FD_SHRED_MIN_SZ ) ) {
    FD_LOG_NOTICE(( "data shred %lu not equal", i ));
    FD_LOG_HEXDUMP_NOTICE(( "a:", a->data_shreds[i].b, FD_SHRED_MIN_SZ ));
    FD_LOG_HEXDUMP_NOTICE(( "b:", b->data_shreds[i].b, FD_SHRED_MIN_SZ ));
    return 0;
  }
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) if( !fd_memeq( a->parity_shreds[i].b, b->parity_shreds[i].b, FD_SHRED_MAX_SZ ) ) {
    FD_LOG_NOTICE(( "parity shred %lu not equal", i ));
    FD_LOG_HEXDUMP_NOTICE(( "a:", a->parity_shreds[i].b, FD_SHRED_MAX_SZ ));
    FD_LOG_HEXDUMP_NOTICE(( "b:", b->parity_shreds[i].b, FD_SHRED_MAX_SZ ));
    return 0;
  }

  return 1;
}

#define ADD_SHRED_SRC( resolver, shred, source, expected ) do {                                                                             \
  fd_shred_t const * __parsed = fd_shred_parse( (shred).b, 2048UL, FD_SHRED_BLK_MAX );                                                      \
  fd_fec_resolver_spilled_t spilled = { 0 };                                                                                                \
  int retval = fd_fec_resolver_add_shred( resolver, __parsed, 2048UL, MAX, source, pubkey, out_fec, out_shred, out_merkle_root, &spilled ); \
  FD_TEST( !spilled.slot );                                                                                                                 \
  FD_TEST( !spilled.fec_set_idx );                                                                                                          \
  FD_TEST( retval==FD_FEC_RESOLVER_SHRED_ ## expected );                                                                                    \
} while( 0 )

#define ADD_SHRED( resolver, shred, expected ) \
  ADD_SHRED_SRC( resolver, shred, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, expected )

#define ADD_SHRED_SPILLS( resolver, shred, expected, expected_tslot, expected_tset, expected_tmax ) do {                               \
  fd_shred_t const * __parsed = fd_shred_parse( (shred).b, 2048UL, FD_SHRED_BLK_MAX );                                                 \
  fd_fec_resolver_spilled_t spilled = { 0 };                                                                                           \
  int retval = fd_fec_resolver_add_shred( resolver, __parsed, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, out_merkle_root, &spilled ); \
  FD_TEST( spilled.slot==expected_tslot );                                                                                             \
  FD_TEST( spilled.fec_set_idx==expected_tset );                                                                                       \
  FD_TEST( retval==FD_FEC_RESOLVER_SHRED_ ## expected );                                                                               \
} while( 0 )

static void
test_one_batch( void ) {
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, SHRED_VER );

  uchar const * pubkey = test_private_key+32UL;

  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  meta->block_complete = 1;

  FD_TEST( fd_shredder_init_batch( shredder, test_bin, test_bin_sz, 0UL, meta ) );
  ulong fec_cnt = fd_shredder_count_fec_sets( test_bin_sz );

  ulong foot = fd_fec_resolver_footprint( 4UL, 1UL, 1UL, 1UL );
  fd_fec_resolver_t *r1, *r2, *r3;
  r1 = fd_fec_resolver_join( fd_fec_resolver_new( res_mem+0UL*foot, 2UL, 1UL, 1UL, 1UL, SLOT_MAX, out_sets, slab_mem[ 0 ],     SEED ) );
  r2 = fd_fec_resolver_join( fd_fec_resolver_new( res_mem+1UL*foot, 2UL, 1UL, 1UL, 1UL, SLOT_MAX, out_sets+4UL, slab_mem[ 1 ], SEED ) );
  r3 = fd_fec_resolver_join( fd_fec_resolver_new( res_mem+2UL*foot, 2UL, 1UL, 1UL, 1UL, SLOT_MAX, out_sets+8UL, slab_mem[ 2 ], SEED ) );

  fd_fec_resolver_set_shred_version( r1, SHRED_VER );
  fd_fec_resolver_set_shred_version( r2, SHRED_VER );
  fd_fec_resolver_set_shred_version( r3, SHRED_VER );

  fd_fec_view_t const * out_fec[1];
  fd_shred_t const   * out_shred[1];
  fd_bmtree_node_t     out_merkle_root[1];
  uchar                chained_merkle_root[32] = { 0 };

  /* To complete an FEC set, you need at least (# of data shreds) total
     shreds. */
  for( ulong i=0UL; i<fec_cnt; i++ ) {
    fd_fec_set_t * set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );

    for( ulong j=0UL; j<FD_FEC_SHRED_CNT-1UL; j++ ) ADD_SHRED( r1, set->data_shreds  [ j ], OKAY    );
    ADD_SHRED( r1, set->data_shreds[ FD_FEC_SHRED_CNT-1UL ], COMPLETES );
    FD_TEST( *out_fec==out_sets+(i%4UL) );
    FD_TEST( sets_eq( set, *out_fec ) );
    FD_TEST( (*out_fec)->turbine_shred_rcvd==fd_ulong_mask_lsb( FD_FEC_SHRED_CNT ) );
    FD_TEST( (*out_fec)->repair_shred_rcvd==0UL );

    /* Rejections and duplicates do not affect accounting.  BAD_REPAIR uses
       turbine validation but remains repair-attributed when accepted. */
    set->parity_shreds[ 1 ].s->version++;
    ADD_SHRED_SRC( r2, set->parity_shreds[ 1 ], FD_FEC_RESOLVER_SHRED_SRC_TURBINE, REJECTED );
    set->parity_shreds[ 1 ].s->version--;

    for( ulong j=0UL; j<10UL; j++ )  ADD_SHRED_SRC( r2, set->parity_shreds[ j ], FD_FEC_RESOLVER_SHRED_SRC_TURBINE,    OKAY );
    for( ulong j=10UL; j<20UL; j++ ) ADD_SHRED_SRC( r2, set->parity_shreds[ j ], FD_FEC_RESOLVER_SHRED_SRC_REPAIR,     OKAY );
    for( ulong j=20UL; j<31UL; j++ ) ADD_SHRED_SRC( r2, set->parity_shreds[ j ], FD_FEC_RESOLVER_SHRED_SRC_BAD_REPAIR, OKAY );
    /* only repair can return duplicate, and parity shreds are never treated as repair */
    for( ulong j=0UL; j<5UL; j++ )   ADD_SHRED_SRC( r2, set->parity_shreds[ j ], FD_FEC_RESOLVER_SHRED_SRC_REPAIR,     IGNORED   );
    for( ulong j=5UL; j<10UL; j++ )  ADD_SHRED_SRC( r2, set->parity_shreds[ j ], FD_FEC_RESOLVER_SHRED_SRC_BAD_REPAIR, IGNORED   );
    ADD_SHRED_SRC( r2, set->data_shreds[ 0 ], FD_FEC_RESOLVER_SHRED_SRC_REPAIR, COMPLETES );

    FD_TEST( *out_fec==out_sets+4UL+(i%4UL) );
    FD_TEST( sets_eq( set, *out_fec ) );
    FD_TEST( (*out_fec)->turbine_shred_rcvd==(ulong)fd_ulong_mask( FD_FEC_SHRED_CNT, FD_FEC_SHRED_CNT+9 ) );
    FD_TEST( (*out_fec)->repair_shred_rcvd==(ulong)(fd_ulong_mask( FD_FEC_SHRED_CNT+10, 2*FD_FEC_SHRED_CNT-2 ) | fd_ulong_mask_bit( 0 ) ));

    for( ulong j=1UL; j<FD_FEC_SHRED_CNT;     j++ ) ADD_SHRED( r3, set->parity_shreds[ j ], OKAY    );
    ADD_SHRED( r3, set->parity_shreds[ 0 ], COMPLETES );
    FD_TEST( *out_fec==out_sets+8UL+(i%4UL) );
    FD_TEST( sets_eq( set, *out_fec ) );
    FD_TEST( (*out_fec)->turbine_shred_rcvd==fd_ulong_mask( FD_FEC_SHRED_CNT, 2*FD_FEC_SHRED_CNT-1 ) );
    FD_TEST( (*out_fec)->repair_shred_rcvd==0UL );
  }
  FD_TEST( fd_shredder_fini_batch( shredder ) );

  fd_fec_resolver_delete( fd_fec_resolver_leave( r3 ) );
  fd_fec_resolver_delete( fd_fec_resolver_leave( r2 ) );
  fd_fec_resolver_delete( fd_fec_resolver_leave( r1 ) );
}

static void
test_interleaved( void ) {
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, SHRED_VER );

  uchar const * pubkey = test_private_key+32UL;
  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  meta->block_complete = 1;

  FD_TEST( fd_shredder_init_batch( shredder, test_bin, test_bin_sz, 0UL, meta ) );

  fd_fec_set_t _set[ 2 ];

  uchar chained_merkle_root[32] = { 0 };

  fd_fec_set_t * set0 = next_fec_set_signed( shredder, _set,     chained_merkle_root, signer_ctx );
  fd_fec_set_t * set1 = next_fec_set_signed( shredder, _set+1UL, chained_merkle_root, signer_ctx );
  FD_TEST( fd_shredder_fini_batch( shredder ) );

  fd_fec_view_t const * out_fec[1];
  fd_shred_t const   * out_shred[1];
  fd_bmtree_node_t     out_merkle_root[1];

  fd_fec_resolver_t * resolver = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 2UL, 1UL, 1UL, 1UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( resolver, SHRED_VER );
  for( ulong j=0UL; j<FD_FEC_SHRED_CNT-1UL; j++ ) {
    ADD_SHRED( resolver, set0->data_shreds[ j ], OKAY );
    ADD_SHRED( resolver, set1->data_shreds[ j ], OKAY );
  }
  ADD_SHRED( resolver, set0->parity_shreds[ 0 ], COMPLETES ); FD_TEST( *out_fec==out_sets+0 ); FD_TEST( sets_eq( set0, *out_fec ) );
  ADD_SHRED( resolver, set1->parity_shreds[ 1 ], COMPLETES ); FD_TEST( *out_fec==out_sets+1 ); FD_TEST( sets_eq( set1, *out_fec ) );

  fd_fec_resolver_delete( fd_fec_resolver_leave( resolver ) );
}


static void
test_rolloff( void ) {
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, SHRED_VER );
  uchar const * pubkey = test_private_key+32UL;
  fd_fec_view_t const * out_fec[1];
  fd_shred_t const   * out_shred[1];
  fd_bmtree_node_t     out_merkle_root[1];
  uchar                chained_merkle_root[32] = { 0 };


  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  meta->block_complete = 1;

  FD_TEST( fd_shredder_init_batch( shredder, test_bin, test_bin_sz, 0UL, meta ) );


  fd_fec_set_t * set0 = next_fec_set_signed( shredder, _set,     chained_merkle_root, signer_ctx );
  fd_fec_set_t * set1 = next_fec_set_signed( shredder, _set+1UL, chained_merkle_root, signer_ctx );
  fd_fec_set_t * set2 = next_fec_set_signed( shredder, _set+2UL, chained_merkle_root, signer_ctx );
  FD_TEST( fd_shredder_fini_batch( shredder ) );

  fd_fec_resolver_t * resolver;
  resolver = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 2UL, 1UL, 1UL, 8UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( resolver, SHRED_VER );
  for( ulong j=0UL; j<FD_FEC_SHRED_CNT-1UL; j++ ) { ADD_SHRED( resolver, set0->data_shreds[ j ], OKAY ); }

  for( ulong j=0UL; j<FD_FEC_SHRED_CNT-1UL; j++ ) { ADD_SHRED( resolver, set1->data_shreds[ j ], OKAY ); }

  /* At this point we have set0, set1 as the two in progress sets */

  for( ulong j=0UL; j<FD_FEC_SHRED_CNT-1UL; j++ ) {
    if( j == 0 ) { ADD_SHRED_SPILLS( resolver, set2->data_shreds[ j ], OKAY, 0UL, 32UL, 31UL ); }
    else         { ADD_SHRED( resolver, set2->data_shreds[ j ], OKAY ); }
  }

  /* Now, set1 kicked out, since it is the highest.  set0 and set2 are
     in progress.  if we add set1 again, it should be added to current.
     then set0 and set1 are in progress.*/
  ADD_SHRED_SPILLS( resolver, set1->parity_shreds[ 0 ], OKAY, 0UL, 64UL, 31UL );
  ADD_SHRED( resolver, set0->parity_shreds[ 1 ], COMPLETES ); FD_TEST( *out_fec==out_sets+0 ); FD_TEST( sets_eq( set0, *out_fec ) );
  /* now set0 in completes, only set1 is in progress. */
  for( ulong j=0UL; j<FD_FEC_SHRED_CNT-2UL; j++ ) { ADD_SHRED( resolver, set1->data_shreds[ j ], OKAY ); }
  ADD_SHRED( resolver, set1->parity_shreds[ 1 ], COMPLETES ); FD_TEST( *out_fec==out_sets+1 ); FD_TEST( sets_eq( set1, *out_fec ) );

  ADD_SHRED( resolver, set0->parity_shreds[ 4 ], IGNORED );

  /* Slab slots of spilled, evicted and retired sets are all reused:
     churn far more shreds than the slab holds without running out.
     Repair data shreds bypass the done map, so finished sets start
     over; parity is never treated as repair and may be IGNORED. */
  for( ulong k=0UL; k<200UL; k++ ) {
    fd_fec_set_t * x = k&1UL ? set1 : set2;
    fd_fec_set_t * y = k&1UL ? set2 : set1;
    for( ulong j=0UL; j<16UL; j++ ) {
      int rv = fd_fec_resolver_add_shred( resolver, y->parity_shreds[ j ].s, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_REPAIR, pubkey, out_fec, out_shred, out_merkle_root, NULL );
      FD_TEST( rv==FD_FEC_RESOLVER_SHRED_OKAY || rv==FD_FEC_RESOLVER_SHRED_DUPLICATE || rv==FD_FEC_RESOLVER_SHRED_IGNORED );
    }
    int done = 0;
    for( ulong j=0UL; !done && j<FD_FEC_SHRED_CNT; j++ ) {
      int rv = fd_fec_resolver_add_shred( resolver, x->data_shreds[ j ].s, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_REPAIR, pubkey, out_fec, out_shred, out_merkle_root, NULL );
      FD_TEST( rv==FD_FEC_RESOLVER_SHRED_OKAY || rv==FD_FEC_RESOLVER_SHRED_DUPLICATE || rv==FD_FEC_RESOLVER_SHRED_COMPLETES );
      done = rv==FD_FEC_RESOLVER_SHRED_COMPLETES;
    }
    FD_TEST( done && sets_eq( x, *out_fec ) );
  }

  fd_fec_resolver_delete( fd_fec_resolver_leave( resolver ) );
}

static void
perf_test( void ) {
  for( ulong i=0UL; i<PERF_TEST_SZ; i++ )  perf_test_entry_batch[ i ] = (uchar)i;

  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  meta->block_complete = 1;

  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, SHRED_VER );
  uchar chained_merkle_root[32] = { 0 };

  fd_fec_set_t _set[ 1 ];

  ulong iterations = 100UL;
  long dt = -fd_log_wallclock();
  for( ulong iter=0UL; iter<iterations; iter++ ) {
    fd_shredder_init_batch( shredder, perf_test_entry_batch, PERF_TEST_SZ, 0UL, meta );

    ulong sets_cnt = fd_shredder_count_fec_sets( PERF_TEST_SZ );
    for( ulong j=0UL; j<sets_cnt; j++ ) {
      next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );
    }
    fd_shredder_fini_batch( shredder );
  }
  dt += fd_log_wallclock();
  FD_LOG_NOTICE(( "%li ns/10 MB entry batch = %.3f Gbps", dt/(long)iterations, (double)(8UL * iterations * PERF_TEST_SZ)/(double)dt ));

}

static void
test_new_formats( void ) {
  fd_fec_resolver_t * resolver;
  resolver = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 5UL, 1UL, 5UL, 4UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( resolver, 27350 );
  fd_fec_resolver_advance_slot_old( resolver, 385970983UL ); /* the fixture's parent slot, so its slot is inside the slot_max window */

  uchar leader[32];
  fd_base58_decode_32( "FT9QgTVo375TgDAQusTgpsfXqTosCJLfrBpoVdcbnhtS", leader );

  fd_ar_meta_t meta[1];

  FILE * file = fmemopen( (void *)chained_resigned_test, chained_resigned_test_sz, "rb" );
  FD_TEST( file );
  FD_TEST( !fd_ar_read_init( file ) );

  ulong fec_sets = 0UL;
  int   fec_done = 0; /* a bitset */

  /* 4 chained and one resigned FEC set.  Shreds are out of order. */
  fd_fec_view_t const * resigned_fec = NULL;
  fd_bmtree_node_t     resigned_merkle_root;

  while( !fd_ar_read_next( file, meta ) ) {
    uchar shred[ 2048 ];
    ulong shred_sz = (ulong)meta->filesz;
    fd_shred_t const   * out_shred[1];
    fd_fec_view_t const * out_fec[1];
    fd_bmtree_node_t     out_merkle_root[1];
    FD_TEST( 1==fread( shred, shred_sz, 1UL, file ) );
    fd_msan_unpoison( shred, shred_sz );
    fd_shred_t const * parsed = fd_shred_parse( shred, shred_sz, FD_SHRED_BLK_MAX );

    fd_fec_resolver_spilled_t spilled = { 0 };
    int retval = fd_fec_resolver_add_shred( resolver, parsed, shred_sz, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, leader, out_fec, out_shred, out_merkle_root, &spilled );
    FD_TEST( !spilled.slot );
    FD_TEST( !spilled.fec_set_idx );
    int fec_set_bit = 1<<(parsed->fec_set_idx/32UL);
    if( FD_UNLIKELY( retval==FD_FEC_RESOLVER_SHRED_COMPLETES ) ) {
      fec_sets++;
      FD_TEST( !(fec_done & fec_set_bit ) );
      fec_done |= fec_set_bit;
      if( FD_UNLIKELY( fd_shred_is_resigned( fd_shred_type( parsed->variant ) ) ) ) {
        resigned_fec         = *out_fec;
        resigned_merkle_root = *out_merkle_root;
      }
    } else if( FD_LIKELY( retval==FD_FEC_RESOLVER_SHRED_OKAY ) ) {
      FD_TEST( !(fec_done & fec_set_bit ) );
    } else {
      /* Some shreds are duplicated, so they can be ignored without the
         set being done. */
      FD_TEST( retval==FD_FEC_RESOLVER_SHRED_DUPLICATE || retval==FD_FEC_RESOLVER_SHRED_IGNORED );
    }
  }
  FD_TEST( fec_sets==5UL );
  FD_TEST( !fclose( file ) );

  /* complete_depth is 5, so we know resigned_fec has not been
     overwritten.  The leader's signature of the root is intact and
     every shred, received or recovered, has a zero retransmitter
     signature. */
  fd_sha512_t _sha[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  FD_TEST( FD_ED25519_SUCCESS==fd_ed25519_verify( resigned_merkle_root.hash, sizeof(fd_bmtree_node_t), resigned_fec->data_shreds->s->signature, leader, sha ) );
  fd_sha512_delete( fd_sha512_leave( sha ) );
  static uchar const zero_sig[ 64 ] = { 0 };
  for( ulong i=0UL; i<2UL*FD_FEC_SHRED_CNT; i++ ) {
    fd_shred_t const * s = i<FD_FEC_SHRED_CNT ? resigned_fec->data_shreds[ i ].s : resigned_fec->parity_shreds[ i-FD_FEC_SHRED_CNT ].s;
    FD_TEST( !memcmp( (uchar const *)s + fd_shred_retransmitter_sig_off( s ), zero_sig, 64UL ) );
  }

  fd_fec_resolver_delete( fd_fec_resolver_leave( resolver ) );
}


static void
test_shred_version( void ) {
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, (ushort)~SHRED_VER );

  uchar const * pubkey = test_private_key+32UL;

  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  meta->block_complete = 1;

  FD_TEST( fd_shredder_init_batch( shredder, test_bin, test_bin_sz, 0UL, meta ) );

  fd_fec_resolver_t * r = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 2UL, 1UL, 1UL, 1UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( r, SHRED_VER );

  fd_fec_view_t const * out_fec[1];
  fd_shred_t const   * out_shred[1];
  fd_bmtree_node_t     out_merkle_root[1];
  uchar                chained_merkle_root[32] = { 0 };

  fd_fec_set_t * set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );
  fd_shred_t const * shred = fd_shred_parse( set->data_shreds[ 0 ].b, 2048UL, FD_SHRED_BLK_MAX );
  FD_TEST( shred );
  FD_TEST( FD_FEC_RESOLVER_SHRED_REJECTED==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, out_merkle_root, NULL ) );

  fd_fec_resolver_delete( fd_fec_resolver_leave( r ) );
}

static void
fake_resign( fd_shred_t   * shred,
             signer_ctx_t * sign_ctx ) {

  uchar variant     = shred->variant;
  uchar shred_type  = fd_shred_type( variant );
  int is_data_shred = fd_shred_is_data( shred_type );
  ulong in_type_idx = fd_ulong_if( is_data_shred, shred->idx - shred->fec_set_idx, shred->code.idx );
  ulong shred_idx   = fd_ulong_if( is_data_shred, in_type_idx, in_type_idx + shred->code.data_cnt  );

  ulong tree_depth           = fd_shred_merkle_cnt( variant ); /* In [0, 15] */
  ulong reedsol_protected_sz = 1115UL + FD_SHRED_DATA_HEADER_SZ - FD_SHRED_SIGNATURE_SZ - FD_SHRED_MERKLE_NODE_SZ*tree_depth
                                      - FD_SHRED_MERKLE_ROOT_SZ*fd_shred_is_chained ( shred_type )
                                      - FD_SHRED_SIGNATURE_SZ  *fd_shred_is_resigned( shred_type); /* In [743, 1139] conservatively*/
  ulong data_merkle_protected_sz   = reedsol_protected_sz + FD_SHRED_MERKLE_ROOT_SZ*fd_shred_is_chained ( shred_type );
  ulong parity_merkle_protected_sz = reedsol_protected_sz + FD_SHRED_MERKLE_ROOT_SZ*fd_shred_is_chained ( shred_type )+0x59UL-0x40UL;
  ulong merkle_protected_sz  = fd_ulong_if( is_data_shred, data_merkle_protected_sz, parity_merkle_protected_sz );

  uchar bmtree_mem[ fd_bmtree_commit_footprint( 10UL ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  fd_bmtree_node_t root[1];
  fd_bmtree_node_t leaf[1];
  fd_bmtree_hash_leaf( leaf, (uchar const *)shred + sizeof(fd_ed25519_sig_t), merkle_protected_sz, FD_BMTREE_LONG_PREFIX_SZ );
  fd_shred_merkle_t const * proof = fd_shred_merkle_nodes( shred );
  fd_bmtree_commit_t * tree;
  tree = fd_bmtree_commit_init( bmtree_mem, FD_SHRED_MERKLE_NODE_SZ, FD_BMTREE_LONG_PREFIX_SZ, 10UL );
  int rv = fd_bmtree_commitp_insert_with_proof( tree, shred_idx, leaf, (uchar const *)proof, tree_depth, root );
  FD_TEST( rv );

  test_signer( sign_ctx, shred->signature, root->hash );
}

static void
test_shred_reject( void ) {
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, (ushort)SHRED_VER );

  uchar const * pubkey = test_private_key+32UL;

  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  meta->parent_offset  = 1UL;
  meta->block_complete = 1;

  FD_TEST( fd_shredder_init_batch( shredder, test_bin, test_bin_sz, 2UL, meta ) );

  fd_fec_resolver_t * r = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 2UL, 1UL, 1UL, 1UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( r, SHRED_VER );

  fd_fec_view_t const * out_fec[1];
  fd_shred_t const   * out_shred[1];
  fd_bmtree_node_t     out_merkle_root[1];
  uchar                chained_merkle_root[32] = { 0 };

#define SIGN_ACCEPT( shred )                                                                                                             \
  fake_resign( shred, signer_ctx );                                                                                                      \
  FD_TEST( fd_shred_parse( (uchar const *)shred, 2048UL, FD_SHRED_BLK_MAX ) );                                                                             \
  FD_TEST( FD_FEC_RESOLVER_SHRED_OKAY==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_REPAIR, pubkey, out_fec, out_shred, out_merkle_root, NULL ) );

#define SIGN_REJECT( shred )                                                                                                                 \
  fake_resign( shred, signer_ctx );                                                                                                          \
  FD_TEST( NULL==fd_shred_parse( (uchar const *)shred, 2048UL, FD_SHRED_BLK_MAX ) ||                                                                           \
           FD_FEC_RESOLVER_SHRED_REJECTED==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_REPAIR, pubkey, out_fec, out_shred, out_merkle_root, NULL ) );

  fd_fec_set_t * set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );
  fd_shred_t * shred = set->data_shreds->s;
  /* Test basic setup is working. */
  FD_TEST( FD_FEC_RESOLVER_SHRED_OKAY==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, out_merkle_root, NULL ) );

  shred = set->data_shreds[ 1 ].s;
  (*(uchar *)fd_shred_data_payload( shred ))++;
  /* Data modified but signature not updated */
  FD_TEST( FD_FEC_RESOLVER_SHRED_REJECTED==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, out_merkle_root, NULL ) );

  /* fake_resign fixed up the signature. */
  SIGN_ACCEPT( shred );

  shred = set->data_shreds[ 2 ].s;
  shred->idx = MAX-1UL;  shred->fec_set_idx = MAX-32UL;  SIGN_ACCEPT( shred );
  shred->idx = MAX;      shred->fec_set_idx = MAX-32UL;  SIGN_REJECT( shred );
  shred->idx = MAX+1UL;  shred->fec_set_idx = MAX-32UL;  SIGN_REJECT( shred );

  shred = set->data_shreds[ 3 ].s;
  shred->data.flags = 0x80;    SIGN_REJECT( shred );/* block complete but not batch complete */

  shred = set->data_shreds[ 4 ].s;
  shred->data.parent_off = 2;                    SIGN_ACCEPT( shred ); /* Slot == 2: parent is slot 0 */
  shred->data.parent_off = 0;                    SIGN_REJECT( shred );
  shred->data.parent_off = 3;                    SIGN_REJECT( shred );
  shred->data.parent_off = 0; shred->slot = 0UL; SIGN_ACCEPT( shred );
  shred->data.parent_off = 1;                    SIGN_REJECT( shred );

  shred = set->data_shreds[ 5 ].s;
  shred->idx = 32U; shred->fec_set_idx = 32U;     SIGN_ACCEPT( shred );
  shred->idx = 40U; shred->fec_set_idx = 32U;     SIGN_ACCEPT( shred );
  /* The following two are so malformed that fake_resign chokes on them.
     No matter, because shred_parse rejects them. */
  shred->idx =  1U; shred->fec_set_idx = 32U;     FD_TEST( NULL==fd_shred_parse( (uchar const *)shred, 2048UL, FD_SHRED_BLK_MAX ) );
  shred->idx = 31U; shred->fec_set_idx = 32U;     FD_TEST( NULL==fd_shred_parse( (uchar const *)shred, 2048UL, FD_SHRED_BLK_MAX ) );

  /* fec set idx not a multiple of 32 */
  for( uint i=1U; i<32U; i++ ) { shred->idx = i; shred->fec_set_idx = i; SIGN_REJECT( shred ); }

  /* Now parity shred tests */
  shred = set->parity_shreds[ 0 ].s;
  shred->fec_set_idx = MAX-32UL;
  shred->idx = MAX-32UL;  shred->code.code_cnt = 32UL;  SIGN_ACCEPT( shred );
  shred->idx = MAX;       shred->code.code_cnt = 32UL;  SIGN_REJECT( shred );
  shred->idx = MAX+1UL;   shred->code.code_cnt = 32UL;  SIGN_REJECT( shred );

  shred = set->parity_shreds[ 1 ].s;
  shred->code.data_cnt =  12UL;  shred->code.code_cnt =  12UL;  SIGN_REJECT( shred );
  shred->code.data_cnt = 256UL;  shred->code.code_cnt = 256UL;  SIGN_REJECT( shred );
  shred->code.data_cnt =   0UL;  shred->code.code_cnt =  32UL;  SIGN_REJECT( shred );
  shred->code.data_cnt =  32UL;  shred->code.code_cnt =   0UL;  SIGN_REJECT( shred );

  shred = set->parity_shreds[ 2 ].s;
  shred->code.idx = 0;
  shred->fec_set_idx = shred->idx = 64U;                                         SIGN_ACCEPT( shred );
  shred->fec_set_idx = shred->idx = MAX-32UL;  shred->code.data_cnt = 32UL;      SIGN_ACCEPT( shred );
  shred->fec_set_idx = shred->idx = MAX- 2UL;  shred->code.data_cnt =  3UL;      SIGN_REJECT( shred );
  /* This one is also so malformed that fake_resign can't sign it.  The
     Merkle tree required to sign an FEC set that large wouldn't fit. */
  shred->fec_set_idx = UINT_MAX; shred->code.data_cnt = USHORT_MAX; FD_TEST( NULL==fd_shred_parse( (uchar const *)shred, 2048UL, FD_SHRED_BLK_MAX ) );

  shred = set->parity_shreds[ 3 ].s;
  shred->idx = 31; shred->code.idx = 31; shred->code.code_cnt = 32;            SIGN_ACCEPT( shred );
  shred->idx = 32; shred->code.idx = 32; shred->code.code_cnt = 32;            SIGN_REJECT( shred );

  /* The leader key has verified many times by now, so its signer
     cache entry is warm: a corrupt signature, a signature by another
     key, and a mismatched pubkey are still rejected, and the intact
     shred still accepted. */
  shred = set->data_shreds[ 6 ].s;
  shred->slot++; /* Change slot to avoid equivocation detection */
  fake_resign( shred, signer_ctx );
  shred->signature[ 5 ]++;
  FD_TEST( FD_FEC_RESOLVER_SHRED_REJECTED==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, out_merkle_root, NULL ) );
  shred->signature[ 5 ]--;
  uchar other_key[ 64 ]; for( ulong i=0UL; i<64UL; i++ ) other_key[ i ] = (uchar)(i*37UL+11UL);
  fd_sha512_t _sha[1]; fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  fd_ed25519_public_from_private( other_key+32UL, other_key, sha );
  FD_TEST( FD_FEC_RESOLVER_SHRED_REJECTED ==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, other_key+32UL, out_fec, out_shred, out_merkle_root, NULL ) );
  FD_TEST( FD_FEC_RESOLVER_SHRED_OKAY     ==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey,         out_fec, out_shred, out_merkle_root, NULL ) );
  FD_TEST( FD_FEC_RESOLVER_SHRED_DUPLICATE==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_REPAIR,  pubkey,         out_fec, out_shred, out_merkle_root, NULL ) );
  shred = set->parity_shreds[ 5 ].s;
  signer_ctx_t other_signer[ 1 ];
  signer_ctx_init( other_signer, other_key );
  fake_resign( shred, other_signer );
  FD_TEST( FD_FEC_RESOLVER_SHRED_REJECTED==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_REPAIR,  pubkey, out_fec, out_shred, out_merkle_root, NULL ) );
  fd_sha512_delete( fd_sha512_leave( sha ) );
}

void
test_merkle_root( void ) {
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, (ushort)SHRED_VER );

  uchar const * pubkey = test_private_key+32UL;

  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  meta->parent_offset  = 1UL;
  meta->block_complete = 1;

  FD_TEST( fd_shredder_init_batch( shredder, test_bin, test_bin_sz, 2UL, meta ) );

  fd_fec_resolver_t * r = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 2UL, 1UL, 1UL, 1UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( r, SHRED_VER );

  fd_fec_view_t const * out_fec[1];
  fd_shred_t const   * out_shred[1];

  uchar chained_merkle_root[32] = { 0 };

  fd_fec_set_t *   set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );
  fd_shred_t *     shred;

  /* Test merkle root is written correctly on SUCCESS. */

  shred = set->data_shreds[ 0 ].s;
  fd_bmtree_node_t actual = { 0 };
  FD_TEST( FD_FEC_RESOLVER_SHRED_OKAY==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, &actual, NULL ) );
  uchar bmtree_mem[ fd_bmtree_commit_footprint( 10UL ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  fd_bmtree_node_t expected = { 0 }; FD_TEST( fd_shred_merkle_root( shred, bmtree_mem, &expected ) );
  FD_TEST( 0==memcmp( &actual, &expected, sizeof(fd_bmtree_node_t) ) );

  /* Later shreds resolve the root from the cache: still all 32 B. */

  shred = set->data_shreds[ 2 ].s;
  memset( &actual, 0, sizeof(fd_bmtree_node_t) );
  FD_TEST( FD_FEC_RESOLVER_SHRED_OKAY==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, &actual, NULL ) );
  FD_TEST( 0==memcmp( &actual, &expected, sizeof(fd_bmtree_node_t) ) );
  shred = set->parity_shreds[ 5 ].s;
  memset( &actual, 0, sizeof(fd_bmtree_node_t) );
  FD_TEST( FD_FEC_RESOLVER_SHRED_OKAY==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, &actual, NULL ) );
  FD_TEST( 0==memcmp( &actual, &expected, sizeof(fd_bmtree_node_t) ) );

  /* Test merkle root is not written on REJECTED. */

  shred = set->data_shreds[ 1 ].s;
  (*(uchar *)fd_shred_data_payload( shred ))++;
  memset( &actual, 0, sizeof(fd_bmtree_node_t) ); /* zero out for next test */
  memset( &expected, 0, sizeof(fd_bmtree_node_t) );
  FD_TEST( FD_FEC_RESOLVER_SHRED_REJECTED==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, &actual, NULL ) );
  FD_TEST( 0==memcmp( &actual, &expected, sizeof(fd_bmtree_node_t) ) );

  /* A corrupted copy at an index the in progress set already holds:
     rejected from both repair and Turbine, and neither writes the
     merkle root. */

  shred = set->data_shreds[ 0 ].s;
  (*(uchar *)fd_shred_data_payload( shred ))++;
  memset( &actual, 0, sizeof(fd_bmtree_node_t) );
  memset( &expected, 0, sizeof(fd_bmtree_node_t) );
  FD_TEST( FD_FEC_RESOLVER_SHRED_REJECTED==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, &actual, NULL ) );
  FD_TEST( 0==memcmp( &actual, &expected, sizeof(fd_bmtree_node_t) ) );
  FD_TEST( FD_FEC_RESOLVER_SHRED_REJECTED==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_REPAIR,  pubkey, out_fec, out_shred, &actual, NULL ) );
  FD_TEST( 0==memcmp( &actual, &expected, sizeof(fd_bmtree_node_t) ) );

  /* Test merkle root is not written if NULL. */

  shred = set->parity_shreds[ 0 ].s;
  memset( &actual, 0, sizeof(fd_bmtree_node_t) );
  memset( &expected, 0, sizeof(fd_bmtree_node_t) );
  FD_TEST( FD_FEC_RESOLVER_SHRED_OKAY==fd_fec_resolver_add_shred( r, shred, 2048UL, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, NULL, NULL ) );
  FD_TEST( 0==memcmp( &actual, &expected, sizeof(fd_bmtree_node_t) ) );
}


static void
test_chained_merkle_shreds( void ) {
  uchar expected_final_chained_merkle_root[ 32 ] = { 0 };
  uchar chained_merkle_root[ 32 ] = { 0 };

  /* Initial and expected final merkle root */
  fd_hex_decode( chained_merkle_root,                "0102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f00", 32UL );
  fd_hex_decode( expected_final_chained_merkle_root, "257b665197d88dd93bfa15e9d47023bd042004593b838d2d165ff0d683cb354c", 32UL );

  /* Settings so that we get 32 data + 32 parity shreds */
  ulong data_sz = 28000UL;
  FD_TEST( fd_shredder_count_data_shreds(   data_sz ) == 32UL );
  FD_TEST( fd_shredder_count_parity_shreds( data_sz ) == 32UL );
  FD_TEST( fd_shredder_count_fec_sets(      data_sz ) ==  1UL );

  /* Fill buffer with fake data */
  for( ulong i=0UL; i<data_sz; i++ )  perf_test_entry_batch[ i ] = (uchar)i;

  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, SHRED_VER );

  /* Resolver */
  fd_fec_resolver_t * resolver;
  uchar const * pubkey = test_private_key+32UL;
  fd_fec_view_t const * out_fec[1];
  fd_shred_t const   * out_shred[1];
  fd_bmtree_node_t     out_merkle_root[1];

  resolver = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 2UL, 1UL, 1UL, 8UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( resolver, SHRED_VER );

#define MAX_SLOTS (4UL)
#define MAX_SETS (10UL)

  /* Actual test: create shreds for n slots, the same way the shred tile does it */
  fd_fec_set_t * set = NULL;
  for( ulong slot=10UL; slot<10UL+MAX_SLOTS; slot++ ) {

    /* Simulate skipping slot #1 */
    if( slot==11UL ) slot=12UL;
    meta->parent_offset = slot==12UL ? 2 : 1;

    for( ulong setid=0UL; setid<MAX_SETS; setid++ ) {
      meta->block_complete = (setid==(MAX_SETS-1));

      /* Create set like shred tile does.
         This should take care of numbering shreds correctly, updating chained_merkle_root,
         etc. */
      fd_shredder_init_batch( shredder, perf_test_entry_batch, data_sz - ((setid==(MAX_SETS-1))?2000UL:0UL), slot, meta );
      set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );
      fd_shredder_fini_batch( shredder );

      /* Per-slot checks */
      FD_TEST( set );

      for( ulong j=0; j<FD_FEC_SHRED_CNT; j++ ) {
        int use_data = fd_ulong_hash( (j<<55) ^ (setid<<40) ^ slot ) & 1;

        fd_shred_t const * shred = use_data ? set->data_shreds[ j ].s : set->parity_shreds[ j ].s;
        ulong shred_sz = fd_ulong_if( use_data, FD_SHRED_MIN_SZ, FD_SHRED_MAX_SZ );

        fd_fec_resolver_spilled_t spilled = { 0 };
        int retval = fd_fec_resolver_add_shred( resolver, shred, shred_sz, MAX, FD_FEC_RESOLVER_SHRED_SRC_TURBINE, pubkey, out_fec, out_shred, out_merkle_root, &spilled );
        FD_TEST( retval==((j<FD_FEC_SHRED_CNT-1) ? FD_FEC_RESOLVER_SHRED_OKAY : FD_FEC_RESOLVER_SHRED_COMPLETES) );

        FD_TEST( !spilled.slot );
        FD_TEST( !spilled.fec_set_idx );

        FD_TEST( fd_memeq( chained_merkle_root, out_merkle_root->hash, 32 ) );
      }
      FD_TEST( sets_eq( set, *out_fec ) );
    }
  }
}

static void
test_slot_old( void ) {
  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, SHRED_VER );

  fd_fec_resolver_t * resolver;
  uchar const * pubkey = test_private_key+32UL;
  fd_fec_view_t const * out_fec[1];
  fd_shred_t const   * out_shred[1];
  fd_bmtree_node_t     out_merkle_root[1];
  uchar                chained_merkle_root[32] = { 0 };

  resolver = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 2UL, 1UL, 1UL, 8UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( resolver, SHRED_VER );

  fd_shredder_init_batch( shredder, perf_test_entry_batch, PERF_TEST_SZ, 0UL, meta );
  fd_fec_set_t * set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );

  /* Add one to done_map */
  for( ulong i=0UL; i<15UL; i++ ) {
    ADD_SHRED( resolver, set->data_shreds  [ i ], OKAY );
    ADD_SHRED( resolver, set->parity_shreds[ i ], OKAY );
  }
  ADD_SHRED( resolver, set->parity_shreds[ 16UL ], OKAY );
  ADD_SHRED( resolver, set->data_shreds  [ 16UL ], COMPLETES );

  set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );

  for( ulong i=0UL; i<15UL; i++ ) {
    ADD_SHRED( resolver, set->data_shreds  [ i ], OKAY );
    ADD_SHRED( resolver, set->parity_shreds[ i ], OKAY );
  }

  fd_fec_resolver_advance_slot_old( resolver, 1UL );
  for( ulong i=15UL; i<FD_FEC_SHRED_CNT; i++ ) {
    ADD_SHRED( resolver, set->data_shreds  [ i ], IGNORED );
    ADD_SHRED( resolver, set->parity_shreds[ i ], IGNORED );
  }
  fd_shredder_fini_batch( shredder );

  /* Parent slot is before slot_old */
  meta->parent_offset = 4UL;
  fd_shredder_init_batch( shredder, perf_test_entry_batch, PERF_TEST_SZ, 4UL, meta );
  set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    ADD_SHRED( resolver, set->data_shreds  [ i ], IGNORED );
    ADD_SHRED( resolver, set->parity_shreds[ i ], IGNORED );
  }

  /* Insert depth more (without spilling) which shows that it was actually
     evicted. Repeat 4 times to fill the done_map. */
  meta->parent_offset = 1UL;
  fd_shredder_init_batch( shredder, perf_test_entry_batch, PERF_TEST_SZ, 2UL, meta );
  for( ulong j=0UL; j<4UL; j++ ) {
    fd_fec_set_t * set0 = next_fec_set_signed( shredder, _set+2*j,   chained_merkle_root, signer_ctx );
    fd_fec_set_t * set1 = next_fec_set_signed( shredder, _set+2*j+1, chained_merkle_root, signer_ctx );
    for( ulong i=0UL; i<FD_FEC_SHRED_CNT-1UL; i++ ) {
      ADD_SHRED( resolver, set0->data_shreds  [ i ], OKAY );
      ADD_SHRED( resolver, set1->parity_shreds[ i ], OKAY );
    }
    ADD_SHRED(   resolver, set0->data_shreds  [ FD_FEC_SHRED_CNT-1UL ], COMPLETES );
    ADD_SHRED(   resolver, set1->data_shreds  [ FD_FEC_SHRED_CNT-1UL ], COMPLETES );
  }
  /* Now donemap is full with slot 2 entries */
  for( ulong j=0UL; j<8UL; j++ ) ADD_SHRED( resolver, _set[j].parity_shreds[ FD_FEC_SHRED_CNT-1UL ], IGNORED );

  /* Complete one more */
  set = next_fec_set_signed( shredder, _set+8,   chained_merkle_root, signer_ctx );
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT-1UL; i++ ) { ADD_SHRED( resolver, set->data_shreds  [ i ], OKAY ); }
  ADD_SHRED(   resolver, set->data_shreds  [ FD_FEC_SHRED_CNT-1UL ], COMPLETES );

  /* Because of done_depth, we'll forget about the oldest one */
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT-1UL; i++ ) { ADD_SHRED( resolver, set->parity_shreds[ i ], IGNORED ); }
  set = _set+0;
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT-1UL; i++ ) { ADD_SHRED( resolver, set->parity_shreds[ i ], OKAY ); }
}

/* reseal re-encodes the parity, rebuilds the Merkle tree and re-signs a
   chained FEC set after its data shreds were modified. */
static void
reseal( fd_fec_set_t * set,
        signer_ctx_t * signer_ctx ) {
  uchar data_variant   = set->data_shreds  [ 0 ].s->variant;
  uchar parity_variant = set->parity_shreds[ 0 ].s->variant;
  ulong rs_sz          = fd_shred_chain_off( data_variant ) - FD_SHRED_SIGNATURE_SZ;

  fd_reedsol_t rs[1];
  fd_reedsol_encode_init( rs, rs_sz );
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) fd_reedsol_encode_add_data_shred  ( rs, set->data_shreds  [ i ].b+FD_SHRED_SIGNATURE_SZ   );
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) fd_reedsol_encode_add_parity_shred( rs, set->parity_shreds[ i ].b+FD_SHRED_CODE_HEADER_SZ );
  fd_reedsol_encode_fini( rs );

  fd_bmtree_node_t leaves[ 2UL*FD_FEC_SHRED_CNT ];
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    fd_bmtree_hash_leaf( leaves+i,                  set->data_shreds  [ i ].b+FD_SHRED_SIGNATURE_SZ, fd_shred_merkle_off( set->data_shreds  [ i ].s )-FD_SHRED_SIGNATURE_SZ, FD_BMTREE_LONG_PREFIX_SZ );
    fd_bmtree_hash_leaf( leaves+FD_FEC_SHRED_CNT+i, set->parity_shreds[ i ].b+FD_SHRED_SIGNATURE_SZ, fd_shred_merkle_off( set->parity_shreds[ i ].s )-FD_SHRED_SIGNATURE_SZ, FD_BMTREE_LONG_PREFIX_SZ );
  }
  uchar tree_mem[ FD_BMTREE_COMMIT_FOOTPRINT( FD_SHRED_MERKLE_LAYER_CNT ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  fd_bmtree_commit_t * tree = fd_bmtree_commit_init( tree_mem, FD_SHRED_MERKLE_NODE_SZ, FD_BMTREE_LONG_PREFIX_SZ, FD_SHRED_MERKLE_LAYER_CNT );
  fd_bmtree_commit_append( tree, leaves, 2UL*FD_FEC_SHRED_CNT );
  uchar * root = fd_bmtree_commit_fini( tree );

  uchar sig[ 64 ];
  test_signer( signer_ctx, sig, root );
  for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
    fd_bmtree_get_proof( tree, set->data_shreds  [ i ].b+fd_shred_merkle_off( set->data_shreds  [ i ].s ), i                  );
    fd_bmtree_get_proof( tree, set->parity_shreds[ i ].b+fd_shred_merkle_off( set->parity_shreds[ i ].s ), FD_FEC_SHRED_CNT+i );
    memcpy( set->data_shreds  [ i ].s->signature, sig, 64UL );
    memcpy( set->parity_shreds[ i ].s->signature, sig, 64UL );
  }
  FD_TEST( set->data_shreds  [ 0 ].s->variant==data_variant   );
  FD_TEST( set->parity_shreds[ 0 ].s->variant==parity_variant );
}

/* test_partial_padding checks the SIMD-0504 rule that a data shred
   below capacity is followed only by empty data shreds and that the FEC
   set then ends in batch complete, both when the data shreds are
   received and when they are recovered. */
static void
test_partial_padding( void ) {
  signer_ctx_t signer_ctx[ 1 ];
  signer_ctx_init( signer_ctx, test_private_key );

  FD_TEST( _shredder==fd_shredder_new( _shredder ) );
  fd_shredder_t * shredder = fd_shredder_join( _shredder );           FD_TEST( shredder );
  fd_shredder_set_shred_version( shredder, SHRED_VER );

  uchar const * pubkey = test_private_key+32UL;
  fd_fec_view_t const * out_fec[1];
  fd_shred_t const    * out_shred[1];
  fd_bmtree_node_t      out_merkle_root[1];
  uchar                 chained_merkle_root[32] = { 0 };

  fd_fec_resolver_t * r = fd_fec_resolver_join( fd_fec_resolver_new( res_mem, 2UL, 1UL, 1UL, 64UL, SLOT_MAX, out_sets, slab_mem[ 0 ], SEED ) );
  fd_fec_resolver_set_shred_version( r, SHRED_VER );

  fd_entry_batch_meta_t meta[1];
  fd_memset( meta, 0, sizeof(fd_entry_batch_meta_t) );
  meta->parent_offset  = 1UL;
  meta->block_complete = 1;

  ulong full_sz = 0UL;
  for( ulong c=0UL; c<10UL; c++ ) {
    ulong slot = 1UL+c;
    /* Even cases come from a short batch: data shred 5 is partial and
       shreds 6..31 are empty.  Odd cases come from the first FEC set of
       a long batch: all data shreds are full and none is batch
       complete. */
    ulong batch_sz = fd_ulong_if( c&1UL, test_bin_sz, 5000UL );
    FD_TEST( fd_shredder_init_batch( shredder, test_bin, batch_sz, slot, meta ) );
    fd_fec_set_t * set = next_fec_set_signed( shredder, _set, chained_merkle_root, signer_ctx );
    fd_shredder_fini_batch( shredder );
    full_sz = fd_shred_chain_off( set->data_shreds[ 0 ].s->variant );
    FD_TEST( set->data_shreds[ 0 ].s->data.size==full_sz );

    fd_shred_t * last = set->data_shreds[ FD_FEC_SHRED_CNT-1UL ].s;
    int expect_ok = 1;
    switch( c ) {
    case 0: case 1: /* as produced */
      break;
    case 2: /* data after the partial shred */
      set->data_shreds[ 7 ].s->data.size++;
      expect_ok = 0;
      break;
    case 3: /* only the last data shred is partial, without batch complete */
      last->data.size--;
      expect_ok = 0;
      break;
    case 4: /* partial without batch complete */
      last->data.flags &= (uchar)~(FD_SHRED_DATA_FLAG_DATA_COMPLETE|FD_SHRED_DATA_FLAG_SLOT_COMPLETE);
      expect_ok = 0;
      break;
    case 5: /* only the last data shred is partial, with batch complete */
      last->data.size--;
      last->data.flags |= FD_SHRED_DATA_FLAG_DATA_COMPLETE;
      break;
    case 6: /* empty shred directly after full ones */
      set->data_shreds[ 5 ].s->data.size = FD_SHRED_DATA_HEADER_SZ;
      break;
    case 7: /* full set with an empty last data shred */
      last->data.size  = FD_SHRED_DATA_HEADER_SZ;
      last->data.flags |= FD_SHRED_DATA_FLAG_DATA_COMPLETE;
      break;
    case 8: /* full shred after the partial one */
      set->data_shreds[ 9 ].s->data.size = (ushort)full_sz;
      expect_ok = 0;
      break;
    case 9: /* full set with a partial shred in the middle */
      set->data_shreds[ 3 ].s->data.size--;
      expect_ok = 0;
      break;
    }
    reseal( set, signer_ctx );

    /* Received: all data shreds.  Recovered: all parity shreds, under a
       different slot so the first attempt does not shadow the second. */
    for( ulong i=0UL; i<FD_FEC_SHRED_CNT-1UL; i++ ) ADD_SHRED( r, set->data_shreds[ i ], OKAY );
    if( expect_ok ) ADD_SHRED( r, set->data_shreds[ FD_FEC_SHRED_CNT-1UL ], COMPLETES );
    else            ADD_SHRED( r, set->data_shreds[ FD_FEC_SHRED_CNT-1UL ], REJECTED  );

    for( ulong i=0UL; i<FD_FEC_SHRED_CNT; i++ ) {
      set->data_shreds  [ i ].s->slot += 100UL;
      set->parity_shreds[ i ].s->slot += 100UL;
    }
    reseal( set, signer_ctx );
    for( ulong i=0UL; i<FD_FEC_SHRED_CNT-1UL; i++ ) ADD_SHRED( r, set->parity_shreds[ i ], OKAY );
    if( expect_ok ) ADD_SHRED( r, set->parity_shreds[ FD_FEC_SHRED_CNT-1UL ], COMPLETES );
    else            ADD_SHRED( r, set->parity_shreds[ FD_FEC_SHRED_CNT-1UL ], REJECTED  );
  }

  fd_fec_resolver_delete( fd_fec_resolver_leave( r ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) );
  FD_TEST( fd_fec_resolver_shred_footprint( 5UL, 5UL )==SLAB_SZ );

  (void)perf_test;

  test_interleaved();
  test_one_batch();
  test_rolloff();
  test_new_formats();
  test_shred_version();
  test_shred_reject();
  test_merkle_root();
  test_chained_merkle_shreds();
  test_slot_old();
  test_partial_padding();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
