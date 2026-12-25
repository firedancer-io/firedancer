#include <stdalign.h>
#include <stdlib.h>

#include "fd_rdisp.h"
#if FD_HAS_HOSTED
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#endif

#define TEST_FOOTPRINT (1792UL*1024UL*1024UL)
uchar * footprint;
/* verify used with depth==100 and depth==300 */
#define TEST_ACCT_EXTRA (64UL)
uint  verify_scratch[ 300UL*(FD_RDISP_MAX_ACCT_PER_TXN+1UL)+TEST_ACCT_EXTRA+2UL ];

#define SEED 17UL

/* so that if/when we change RDISP_BLOCK_TAG_T, only one function has to
   change. */
static inline FD_RDISP_BLOCK_TAG_T tag( ulong x ) { return x; }
static inline int tag_eq( FD_RDISP_BLOCK_TAG_T t1, ulong t2 ) { return t1==t2; }

static ulong signer_idx = 0UL;

static fd_acct_addr_t const *
test_acct( char c ) {
  static fd_acct_addr_t acct[1];
  memset( acct, c, sizeof(acct) );
  return acct;
}

static ulong
add_txn( fd_rdisp_t *         rdisp,
         fd_rng_t   *         rng,
         FD_RDISP_BLOCK_TAG_T tag,
         char const *         writable, /* in [A-z] */
         char const *         readonly, /* in [A-z] */
         int                  serializing ) {
  char categorized[3][2][128]; /* (signer, nonsigner, alt) x (writable, readonly) x accts */
  ulong cat_cnts[3][2] = { 0 };

  for( ulong j=0UL; j<2UL; j++ ) {
    char const * str = fd_ptr_if( j==0UL, writable, readonly );
    while( *str ) {
      ulong cat = fd_rng_uint_roll( rng, 3UL );
      categorized[cat][j][ cat_cnts[cat][j]++ ] = *str;
      str++;
    }
  }

  FD_TEST( 1+cat_cnts[0][0]+cat_cnts[0][1]+cat_cnts[1][0]+cat_cnts[1][1]<=1232UL/32UL );

  uchar _txn[ sizeof(fd_txn_t) ] __attribute__((aligned(alignof(fd_txn_t)))) = { 0 };

  fd_txn_t * txn = (fd_txn_t *)fd_type_pun( _txn );
  txn->transaction_version = FD_TXN_V0;
  txn->signature_cnt = (uchar)(cat_cnts[0][0]+cat_cnts[0][1]+1);
  txn->readonly_signed_cnt = (uchar)cat_cnts[0][1];
  txn->readonly_unsigned_cnt = (uchar)cat_cnts[1][1];
  txn->acct_addr_cnt = (uchar)(cat_cnts[0][0]+cat_cnts[0][1]+cat_cnts[1][0]+cat_cnts[1][1]+1);
  txn->acct_addr_off = 0;
  txn->addr_table_lookup_cnt = 1;
  txn->addr_table_adtl_writable_cnt = (uchar)cat_cnts[2][0];
  txn->addr_table_adtl_cnt = (uchar)(cat_cnts[2][0]+cat_cnts[2][1]);

  uchar payload[ 1232 ];
  fd_acct_addr_t * acct = (fd_acct_addr_t *)fd_type_pun( payload );

  memset( acct, '\0', 32UL ); FD_STORE( ulong, acct++, signer_idx++ );

  for( ulong i=0UL; i<4UL; i++ ) for( ulong j=0UL; j<cat_cnts[i>>1][i&1]; j++ ) memset( acct++, categorized[i>>1][i&1][j], 32UL );
  fd_acct_addr_t alt[ 128 ];
  acct = alt;
  for( ulong i=4UL; i<6UL; i++ ) for( ulong j=0UL; j<cat_cnts[2][i&1]; j++ ) memset( acct++, categorized[2][i&1][j], 32UL );

  fd_acct_addr_t const * _alt = serializing && fd_rng_uint_roll( rng, 2U )==0U ? NULL : alt;

  ulong peek = fd_rdisp_peek_free_txn( rdisp );
  ulong idx  = fd_rdisp_add_txn( rdisp, tag, txn, payload, _alt, serializing, NULL );
  FD_TEST( !idx || idx==peek );
  return idx;
}

static void ushort_to_acct( fd_acct_addr_t * a, ushort v ) { for( ulong k=0UL; k<16UL; k++ ) FD_STORE( ushort, a->b+2UL*k, v ); }

static ulong
add_txn2( fd_rdisp_t *         rdisp,
          fd_rng_t   *         rng,
          FD_RDISP_BLOCK_TAG_T tag,
          ushort const *       accts,
          ulong                acct_cnt ) {
  ushort categorized[3][2][128]; /* (signer, nonsigner, alt) x (writable, readonly) x accts */
  ulong  cat_cnts[3][2] = { 0 };
  ulong  imm_cnt = 0UL;

  for( ulong i=0UL; i<acct_cnt; i++ ) {
    ulong cat = fd_ulong_if( imm_cnt<30UL, fd_rng_uint_roll( rng, 3UL ), 2UL );
    ushort a = accts[i];
    categorized[cat][1-(a>>15)][ cat_cnts[cat][1-(a>>15)]++ ] = a&0x7FFF;
    imm_cnt += (ulong)(cat!=2);
  }

  FD_TEST( 1+cat_cnts[0][0]+cat_cnts[0][1]+cat_cnts[1][0]+cat_cnts[1][1]<=1232UL/32UL );

  uchar _txn[ sizeof(fd_txn_t) ] __attribute__((aligned(alignof(fd_txn_t)))) = { 0 };

  fd_txn_t * txn = (fd_txn_t *)fd_type_pun( _txn );
  txn->transaction_version = FD_TXN_V0;
  txn->signature_cnt = (uchar)(cat_cnts[0][0]+cat_cnts[0][1]+1);
  txn->readonly_signed_cnt = (uchar)cat_cnts[0][1];
  txn->readonly_unsigned_cnt = (uchar)cat_cnts[1][1];
  txn->acct_addr_cnt = (uchar)(cat_cnts[0][0]+cat_cnts[0][1]+cat_cnts[1][0]+cat_cnts[1][1]+1);
  txn->acct_addr_off = 0;
  txn->addr_table_lookup_cnt = 1;
  txn->addr_table_adtl_writable_cnt = (uchar)cat_cnts[2][0];
  txn->addr_table_adtl_cnt = (uchar)(cat_cnts[2][0]+cat_cnts[2][1]);

  uchar payload[ 1232 ];
  fd_acct_addr_t * acct = (fd_acct_addr_t *)fd_type_pun( payload );

  memset( acct, '\0', 32UL ); FD_STORE( ulong, acct++, signer_idx++ );

  for( ulong i=0UL; i<4UL; i++ ) for( ulong j=0UL; j<cat_cnts[i>>1][i&1]; j++ ) ushort_to_acct( acct++, categorized[i>>1][i&1][j] );
  fd_acct_addr_t alt[ 128 ];
  acct = alt;
  for( ulong i=4UL; i<6UL; i++ ) for( ulong j=0UL; j<cat_cnts[2][i&1]; j++ ) ushort_to_acct( acct++, categorized[2][i&1][j] );

  ulong peek = fd_rdisp_peek_free_txn( rdisp );
  ulong idx  = fd_rdisp_add_txn( rdisp, tag, txn, payload, alt, 0, NULL );
  FD_TEST( !idx || idx==peek );
  return idx;
}

static ulong
add_txn3( fd_rdisp_t *         rdisp,
          fd_rng_t   *         rng,
          FD_RDISP_BLOCK_TAG_T tag,
          char                 fee_payer, /* in [A-z] */
          char const *         writable, /* in [A-z] */
          char const *         readonly, /* in [A-z] */
          int                  serializing,
          ulong      *         writers_bitset ) {
  char categorized[3][2][128]; /* (signer, nonsigner, alt) x (writable, readonly) x accts */
  ulong cat_cnts[3][2] = { 0 };

  ulong this_writers     = 1UL<<(fee_payer-'A'); /* bit 0 -> A, bit 57 -> z */
  ulong this_imm_writers = 1UL<<(fee_payer-'A');

  for( ulong j=0UL; j<2UL; j++ ) {
    char const * str = fd_ptr_if( j==0UL, writable, readonly );
    while( *str ) {
      ulong cat = fd_rng_uint_roll( rng, 3UL );
      categorized[cat][j][ cat_cnts[cat][j]++ ] = *str;
      this_writers     |= ((ulong)(j==0UL))<<((*str)-'A');
      this_imm_writers |= ((ulong)((j==0UL)&(cat<2UL)))<<((*str)-'A');
      str++;
    }
  }

  FD_TEST( 1+cat_cnts[0][0]+cat_cnts[0][1]+cat_cnts[1][0]+cat_cnts[1][1]<=1232UL/32UL );

  uchar _txn[ sizeof(fd_txn_t) ] __attribute__((aligned(alignof(fd_txn_t)))) = { 0 };

  fd_txn_t * txn = (fd_txn_t *)fd_type_pun( _txn );
  txn->transaction_version = FD_TXN_V0;
  txn->signature_cnt = (uchar)(cat_cnts[0][0]+cat_cnts[0][1]+1);
  txn->readonly_signed_cnt = (uchar)cat_cnts[0][1];
  txn->readonly_unsigned_cnt = (uchar)cat_cnts[1][1];
  txn->acct_addr_cnt = (uchar)(cat_cnts[0][0]+cat_cnts[0][1]+cat_cnts[1][0]+cat_cnts[1][1]+1);
  txn->acct_addr_off = 0;
  txn->addr_table_lookup_cnt = 1;
  txn->addr_table_adtl_writable_cnt = (uchar)cat_cnts[2][0];
  txn->addr_table_adtl_cnt = (uchar)(cat_cnts[2][0]+cat_cnts[2][1]);

  uchar payload[ 1232 ];
  fd_acct_addr_t * acct = (fd_acct_addr_t *)fd_type_pun( payload );

  memset( acct++, fee_payer, 32UL );

  for( ulong i=0UL; i<4UL; i++ ) for( ulong j=0UL; j<cat_cnts[i>>1][i&1]; j++ ) memset( acct++, categorized[i>>1][i&1][j], 32UL );
  fd_acct_addr_t alt[ 128 ];
  acct = alt;
  for( ulong i=4UL; i<6UL; i++ ) for( ulong j=0UL; j<cat_cnts[2][i&1]; j++ ) memset( acct++, categorized[2][i&1][j], 32UL );

  fd_acct_addr_t const * _alt = serializing ? NULL : alt;
  fd_rdisp_neww_t neww[ fd_rdisp_neww_word_cnt ]; /* Also a bitset, but based on position in the transaction */

  ulong ret = fd_rdisp_add_txn( rdisp, tag, txn, payload, _alt, serializing, writers_bitset ? neww : NULL );
  if( !writers_bitset ) return ret; /* neww is only populated when tracking */

  acct = (fd_acct_addr_t *)fd_type_pun( payload );
  ulong new_writers = 0UL;
  for( ulong idx=fd_rdisp_neww_iter_init( neww ); !fd_rdisp_neww_iter_done( idx ); idx=fd_rdisp_neww_iter_next( neww, idx ) ) {
    new_writers |= 1UL<<(fd_ptr_if( idx<txn->acct_addr_cnt, acct+idx, alt+idx-txn->acct_addr_cnt )->b[0]-'A');
  }

  if( FD_LIKELY( writers_bitset ) ) {
    this_writers = fd_ulong_if( !_alt, this_imm_writers, this_writers );
    FD_TEST( new_writers==(this_writers & (~*writers_bitset)) );
    *writers_bitset |= new_writers;
  }

  return ret;
}

static ulong
drain_all_ptxn( fd_rdisp_t * disp,
                FD_RDISP_BLOCK_TAG_T tag,
                ulong * w ) {
  fd_rdisp_verify( disp, verify_scratch );
  fd_rdisp_add_all_pseudo_txn( disp, tag );
  ulong ids[16];
  while(1) {
    ulong i;
    for( i=0UL; i<16UL; i++ ) if( FD_UNLIKELY( 0UL==(ids[i]=fd_rdisp_get_next_ready( disp, tag )) ) ) break;
    if( i==0UL ) break;

    for( ulong j=0UL; j<i; j++ ) {
      FD_TEST( ids[j] & FD_RDISP_LTHASH_PSEUDO_TXN );
      fd_acct_addr_t acct[1];
      fd_rdisp_pseudo_txn_to_addr( disp, ids[j], acct );
      FD_TEST( *w & (1UL<<(acct->b[0]-'A')) );
      *w &= ~(1UL<<(acct->b[0]-'A'));
    }
    for( ulong j=0UL; j<i; j++ ) fd_rdisp_complete_txn( disp, ids[j], 1 );
  }
  fd_rdisp_verify( disp, verify_scratch );
  return *w;
}

#define POPPED 0x8000000000UL /* larger than FD_RDISP_LTHASH_PSEUDO_TXN */

static inline ulong
pop_option( ulong * indices,
            ulong   cnt,
            ulong   idx ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    if( indices[i]==idx ) { indices[i] |= POPPED; return idx; }
  }
  return 0UL;
}

/* test_extra_fallback_gate covers the fallback of
   fd_rdisp_add_extra_pseudo_txn, taken when the account's last
   reference is in a later block.  The edge-free pseudo-transaction it
   creates must not run before any node already inserted in its block,
   here U, a later writer of A.  S stands in for a serializing
   transaction that wrote A through an unresolved ALT.  U is added after
   the drain without LtHash tracking, so nothing in block 0 waits on it
   and every other node of block 0 can complete while U is held.
   later_cnt extras for accounts with no reference in the lane follow on
   the inline path, and their completions must not count toward the
   fallback's gate. */
static void
test_extra_fallback_gate( fd_rdisp_t * disp,
                          fd_rng_t   * rng,
                          ulong        later_cnt ) {
  ulong w[1] = { 0UL };
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 1UL ) );
  ulong t0    = add_txn3( disp, rng, tag( 0UL ), 'F', "A", "", 0, w    ); FD_TEST( t0    ); /* T0 */
  ulong s     = add_txn3( disp, rng, tag( 0UL ), 'G', "B", "", 1, w    ); FD_TEST( s     ); /* S, serializing */
  fd_rdisp_add_all_pseudo_txn( disp, tag( 0UL ) );                                          /* drain before the child joins */
  ulong u     = add_txn3( disp, rng, tag( 0UL ), 'H', "A", "", 0, NULL ); FD_TEST( u     ); /* U */
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 1UL ), 1UL ) );                               /* block 0 is no longer insert-ready */
  ulong child = add_txn3( disp, rng, tag( 1UL ), 'F', "A", "", 0, NULL ); FD_TEST( child ); /* A's last reference is now in block 1 */

  fd_acct_addr_t acct[1]; memset( acct->b, 'A', 32UL );
  FD_TEST(  -1==fd_rdisp_add_writable       ( disp, tag( 0UL ), acct ) );
  FD_TEST( 0UL==fd_rdisp_add_extra_pseudo_txn( disp, tag( 1UL ), acct ) ); /* not schedule-ready */
  FD_TEST( t0==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); fd_rdisp_complete_txn( disp, t0, 1 );
  FD_TEST( s ==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); fd_rdisp_complete_txn( disp, s,  1 );
  ulong extra = fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), acct );
  FD_TEST( extra & FD_RDISP_LTHASH_PSEUDO_TXN );
  for( ulong i=0UL; i<later_cnt; i++ ) {
    memset( acct->b, (int)('X'+i), 32UL );
    FD_TEST( fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), acct ) & FD_RDISP_LTHASH_PSEUDO_TXN );
  }
  fd_rdisp_verify( disp, verify_scratch );

  /* Hold U in flight and complete everything else that becomes ready.
     The extra must stay gated throughout. */
  int   u_dispatched = 0;
  ulong last;
  while( (last=fd_rdisp_get_next_ready( disp, tag( 0UL ) )) ) {
    FD_TEST( last!=extra );
    if( last==u ) { u_dispatched = 1; continue; }
    FD_TEST( last & FD_RDISP_LTHASH_PSEUDO_TXN );
    fd_rdisp_complete_txn( disp, last, 1 );
  }
  FD_TEST( u_dispatched );
  fd_rdisp_complete_txn( disp, u, 1 );

  /* Completing U releases the extra. */
  int saw_extra = 0;
  while( (last=fd_rdisp_get_next_ready( disp, tag( 0UL ) )) ) {
    FD_TEST( last & FD_RDISP_LTHASH_PSEUDO_TXN );
    saw_extra |= (last==extra);
    fd_rdisp_complete_txn( disp, last, 1 );
  }
  FD_TEST( saw_extra );
  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );

  /* Block 1 is now schedule-ready.  Its transaction was added without
     LtHash tracking, so there is nothing to drain. */
  FD_TEST( child==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) ); fd_rdisp_complete_txn( disp, child, 1 );
  *w = 0UL;
  FD_TEST( 0UL==drain_all_ptxn( disp, tag( 1UL ), w ) );
  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 1UL ) ) );
}

typedef struct {
  long timeout;
  uint exec_idx;
  uint txn_idx;
} event_t;
#define PRQ_NAME eq
#define PRQ_T    event_t
#include "../../util/tmpl/fd_prq.c"

static void                               /* unused in non-hosted */
test_mainnet( char const * filename       FD_PARAM_UNUSED,
              ulong        exec_cnt       FD_PARAM_UNUSED,
              ulong        ticks_per_cu   FD_PARAM_UNUSED,
              ulong        staging_lane   FD_PARAM_UNUSED,
              int          check_results  FD_PARAM_UNUSED ) {
  if( (!FD_HAS_HOSTED) || FD_UNLIKELY( !filename ) ) {
    FD_LOG_NOTICE(( "skipping mainnet test.  No --block-file supplied" ));
    return;
  }

#if FD_HAS_HOSTED
  int fdesc = open( filename, O_RDONLY );
  if( FD_UNLIKELY( fdesc==-1 ) ) FD_LOG_ERR(( "opening %s failed. (%i-%s)", filename, errno, fd_io_strerror( errno ) ));
  struct stat sb[1];
  FD_TEST( 0==fstat( fdesc, sb ) );
  ulong file_sz = (ulong)sb->st_size;
  void * ptr = mmap( NULL, file_sz, PROT_READ, MAP_PRIVATE, fdesc, 0L );
  FD_TEST( ptr!=MAP_FAILED );

#define MAX_TXN_PER_BLOCK (5UL*1024UL)
#define MAX_ACCT_PER_BLOCK (16UL*1024UL)
  struct __attribute__((packed)) {
    uint cus_consumed;
    uint txn_payload_sz;
    uint alt_addr_cnt;
    uint acct_cnt;
  } const * parse_ptr;
  parse_ptr = ptr;

  /* transaction i's data is found at acct_result_per_txn[i][j], where
     0<=j<acct_cnt[i] */
  struct __attribute__((packed)) {
    ushort idx;
    ushort w_ver;
  } const * acct_result_per_txn[ MAX_TXN_PER_BLOCK ] = { NULL };
  uchar acct_cnt[ MAX_TXN_PER_BLOCK ];
  uint  cus_consumed[ MAX_TXN_PER_BLOCK ];
  ulong txn_cnt = 0UL;

  FD_TEST( fd_rdisp_footprint( MAX_TXN_PER_BLOCK, 1UL, 0UL )<TEST_FOOTPRINT );
  fd_rdisp_t * disp = fd_rdisp_join( fd_rdisp_new( footprint, MAX_TXN_PER_BLOCK, 1UL, 0UL, SEED ) );
  FD_TEST( disp );

  long insert_duration = -fd_tickcount();
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), staging_lane ) );

  while( (ulong)parse_ptr<(ulong)ptr + file_sz ) {
    uchar _txn[ FD_TXN_MAX_SZ ] __attribute__((aligned(2)));

    ulong payload_sz = parse_ptr->txn_payload_sz;
    uchar const * payload = (uchar const *)(parse_ptr+1);
    FD_TEST( fd_txn_parse( payload, payload_sz, _txn, NULL ) );

    fd_acct_addr_t const * alt = (fd_acct_addr_t const *)(payload + payload_sz);
    FD_TEST( parse_ptr->acct_cnt<256U );

    ulong txn_idx = fd_rdisp_add_txn( disp, tag( 0UL ), (fd_txn_t const *)_txn, payload, alt, 0, NULL );
    FD_TEST( txn_idx>0UL );

    cus_consumed[ txn_idx ] = parse_ptr->cus_consumed;
    acct_cnt    [ txn_idx ] = (uchar)parse_ptr->acct_cnt;
    acct_result_per_txn[ txn_idx ] = (void const *)(alt + parse_ptr->alt_addr_cnt);

    parse_ptr = (void const *)(acct_result_per_txn[ txn_idx ] + parse_ptr->acct_cnt);
    txn_cnt++;
  }
  insert_duration += fd_tickcount();


  ushort current_ver[ MAX_ACCT_PER_BLOCK ] = { 0 };

  FD_TEST( exec_cnt<=64UL );
  FD_TEST( eq_footprint( exec_cnt )<256UL );
  uchar prq_mem[ 256UL ] __attribute__((aligned(32UL)));
  event_t * eq = eq_join( eq_new( prq_mem, exec_cnt ) );
  ulong free = fd_ulong_mask_lsb( (int)exec_cnt );

  long sched_duration = -fd_tickcount();
  long advanced_ticks = 0UL;
  ulong txn_remaining = txn_cnt;
  while( txn_remaining ) {
    ulong ready = 0UL;
    while( eq_cnt( eq ) && eq->timeout<fd_tickcount() + advanced_ticks ) {
      fd_rdisp_complete_txn( disp, eq->txn_idx, 1 );
      free |= 1UL<<eq->exec_idx;
      if( FD_UNLIKELY( check_results ) ) {
        for( ulong i=0UL; i<acct_cnt[ eq->txn_idx ]; i++ ) {
          FD_TEST( current_ver[ acct_result_per_txn[ eq->txn_idx ][ i ].idx ]==(0x7FFF&acct_result_per_txn[ eq->txn_idx ][ i ].w_ver) );
          current_ver[ acct_result_per_txn[ eq->txn_idx ][ i ].idx ] = (ushort)(current_ver[ acct_result_per_txn[ eq->txn_idx ][ i ].idx ] +
                                                                                (acct_result_per_txn[ eq->txn_idx ][ i ].w_ver>>15) );
        }
      }
      eq_remove_min( eq );
      txn_remaining--;
    }
    if( FD_LIKELY( free && 0UL!=(ready=fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ) ) ) {
      event_t new_e[1] = {{
        .timeout  = fd_tickcount() + advanced_ticks + (long)(cus_consumed[ ready ]*ticks_per_cu),
        .exec_idx = (uint)fd_ulong_find_lsb( free ),
        .txn_idx  = (uint)ready
      }};
      eq_insert( eq, new_e );
      free = fd_ulong_pop_lsb( free );
      if( FD_UNLIKELY( check_results ) ) {
        for( ulong i=0UL; i<acct_cnt[ ready ]; i++ )
          FD_TEST( current_ver[ acct_result_per_txn[ ready ][ i ].idx ]==(0x7FFF&acct_result_per_txn[ ready ][ i ].w_ver) );
      }
    } else if( FD_LIKELY( eq_cnt( eq ) ) ) {
      /* We weren't able to schedule anything, so skip forward in time
         until the next transaction is done. */
      advanced_ticks += fd_long_max( 0L, eq->timeout-(fd_tickcount()+advanced_ticks) );
    } /* else, we're done, and we'll break next iteration */
  }
  sched_duration += fd_tickcount();

# if FD_HAS_DOUBLE
  double ticks_per_ns = fd_tempo_tick_per_ns( NULL );
  FD_LOG_NOTICE(( "inserting %lu transactions took %f ms", txn_cnt, (double)insert_duration/ticks_per_ns * 1e-6 ));
  FD_LOG_NOTICE(( "scheduling took %f ms of work at the replay tile, and an estimated %f ms total time with %lu exec tiles and %f ns/CU",
        (double)sched_duration/ticks_per_ns * 1e-6, (double)(sched_duration+advanced_ticks)/ticks_per_ns * 1e-6, exec_cnt, (double)ticks_per_cu/ticks_per_ns ));
# else
  FD_LOG_NOTICE(( "inserting %lu transactions took %li ms", txn_cnt, insert_duration ));
  FD_LOG_NOTICE(( "scheduling took %li ticks of work at the replay tile, and an estimated %li ticks total time with %lu exec tiles and %lu ticks/CU",
        sched_duration, sched_duration+advanced_ticks, exec_cnt, ticks_per_cu ));
# endif

  munmap( ptr, file_sz );
  close( fdesc );

#endif
}

#define SORT_NAME sn_sort
#define SORT_KEY_T ulong
#define SORT_BEFORE(a,b) (a)<(b)
#include "../../util/tmpl/fd_sort.c"

static void
random_test( fd_rng_t * rng,
             ulong      iterations ) {
  FD_LOG_NOTICE(( "testing random graphs" ));

  ulong depth       = 300UL;
  ulong block_depth = 10UL;
  FD_TEST( fd_rdisp_footprint( depth, block_depth, 0UL )<=TEST_FOOTPRINT && fd_rdisp_align()<=128UL ); /* if this fails, update the test */
  fd_rdisp_t * disp = fd_rdisp_join( fd_rdisp_new( footprint, depth, block_depth, 0UL, SEED ) );   FD_TEST( disp );

  const int log_details = 0;

  for( ulong test_outer=0UL; test_outer<iterations; test_outer+=100UL ) {
    FD_LOG_NOTICE(( "iteration %lu/%lu. RNG at (%u, %lu)", test_outer, iterations, fd_rng_seq( rng ), fd_rng_idx( rng ) ));
    for( ulong test=test_outer; test<test_outer+100UL; test++ ) {
      /* If we don't reset the signer idx, the CACHED part of acct_map
         starts getting really big since it holds all the unique signer
         accounts, and fd_rdisp_verify gets really slow.  We can't reset
         it to 0, or it will conflict with ushort_to_acct(0), so just
         reset it to 1. */
      signer_idx = 1UL;
      struct {
        ulong  adj_matrix[64]; /* bit s of adj_matrix[d] is 1 if there's an edge from s to d */
        ushort acct_cnt[64];
        ushort acct[64][32]; /* high bit is 1 if write */
        /* internal ids are in [0, 64) and only independent per-lane.
           txn_ids are in [1, 300] and unique across all lanes. */
        uchar txn_id[64];
        uchar internal_id[301];

        ulong dispatched_pool[64];
        ulong dispatched_cnt;

        ulong dispatched;
        ulong expected;
        ulong inserted_cnt;
      } d[4];
      memset( d, '\0', sizeof(d) );


      /* Construct the graphs we're going to insert */
      for( ulong l=0UL; l<4UL; l++ ) {
        FD_TEST( 0UL==fd_rdisp_add_block( disp, tag( l ), l ) );

        memset( d[l].internal_id, '\xFF', sizeof(d[0].internal_id) );

        ulong edge_cnt = fd_rng_uint_roll( rng, 450U );
        for( ulong edge=0UL; edge<edge_cnt; edge++ ) {
          int edge_type = fd_rng_int_roll( rng, 4 );
          ulong cluster_cnt = fd_ulong_max( 2UL, fd_ulong_min( 16UL, 1UL+(ulong)(2.0f*fd_rng_float_exp( rng )+0.5f) ) );
          ulong selected_nodes[16];
          /* Use reservoir sampling to select cluster_cnt nodes without
             replacement */
          ulong selected = 0UL;
          for( ulong i=0UL; i<64UL; i++ ) {
            if( d[l].acct_cnt[i]==32UL ) continue;
            if( selected<cluster_cnt ) selected_nodes[selected++] = i;
            else {
              ulong j = fd_rng_uint_roll( rng, (uint)i );
              if( j<cluster_cnt ) selected_nodes[j] = i;
            }
          }
          sn_sort_inplace( selected_nodes, cluster_cnt );
          char line[256];
          char * cstr = fd_cstr_init( line );

          switch( edge_type ) {
            case 0: /* w-w */
              if( log_details ) cstr = fd_cstr_append_cstr( cstr, "w-w: " );
              for( ulong j=0UL; j<cluster_cnt; j++ ) {
                ulong n = selected_nodes[j];
                if( log_details ) cstr = fd_cstr_append_printf( cstr, "%lu, ", n );
                d[l].acct[n][d[l].acct_cnt[n]++] = (ushort)(0x8000 | edge);
                if( FD_LIKELY( j>0UL ) ) d[l].adj_matrix[n] |= 1UL << (selected_nodes[j-1UL]);
              }
              break;
            case 1: /* r-w */
              if( log_details ) cstr = fd_cstr_append_cstr( cstr, "r-w: " );
              for( ulong j=0UL; j<cluster_cnt; j++ ) {
                ulong n = selected_nodes[j];
                if( log_details ) cstr = fd_cstr_append_printf( cstr, "%lu, ", n );
                d[l].acct[n][d[l].acct_cnt[n]++] = (ushort)fd_ulong_if( j<cluster_cnt-1UL, edge, 0x8000UL | edge );
                if( FD_LIKELY( j<cluster_cnt-1UL ) ) d[l].adj_matrix[selected_nodes[cluster_cnt-1UL]] |= 1UL << n;
              }
              break;
            case 2: /* w-r */
              {
                ulong n0 = selected_nodes[0UL];
                if( log_details ) cstr = fd_cstr_append_cstr( cstr, "w-r: " );
                if( log_details ) cstr = fd_cstr_append_printf( cstr, "%lu; ", n0 );
                d[l].acct[n0][d[l].acct_cnt[n0]++] = (ushort)(0x8000 | edge);
                for( ulong j=1UL; j<cluster_cnt; j++ ) {
                  ulong n = selected_nodes[j];
                  if( log_details ) cstr = fd_cstr_append_printf( cstr, "%lu, ", n );
                  d[l].acct[n][d[l].acct_cnt[n]++] = (ushort)edge;
                  d[l].adj_matrix[n] |= 1UL << n0;
                }
                break;
              }
            case 3: /* r-r */
              if( log_details ) cstr = fd_cstr_append_cstr( cstr, "r-r: " );
              for( ulong j=0UL; j<cluster_cnt; j++ ) {
                ulong n = selected_nodes[j];
                if( log_details ) cstr = fd_cstr_append_printf( cstr, "%lu, ", n );
                d[l].acct[n][d[l].acct_cnt[n]++] = (ushort)edge;
              }
              break;
            default:
              break;
          }
          fd_cstr_fini( cstr );
          if( log_details ) FD_LOG_NOTICE(( "%lu: %s", edge, line ));
        }
      }


      while( (~d[0].dispatched)|(~d[1].dispatched)|(~d[2].dispatched)|(~d[3].dispatched) ) {
        ulong l = fd_rng_uint_roll( rng, 4U );
        ulong insert_cnt = 1UL + (ulong)fd_rng_uint_roll( rng, 4U );
        insert_cnt = fd_ulong_min( insert_cnt, 64UL-d[l].inserted_cnt );
        for( ulong i=0UL; i<insert_cnt; i++ ) {
          ulong txn = d[l].inserted_cnt + i;
          d[l].txn_id[txn] = (uchar)add_txn2( disp, rng, tag( l ), d[l].acct[txn], d[l].acct_cnt[txn] );
          d[l].internal_id[ d[l].txn_id[ txn ] ] = (uchar)txn;
          if( log_details ) FD_LOG_NOTICE(( "Lane %lu internal id %lu has txnid %hhu", l, txn, d[l].txn_id[txn] ));
        }
        d[l].inserted_cnt += insert_cnt;
        while( 1 ) {
          ulong id = fd_rdisp_get_next_ready( disp, tag( l ) );
          if( log_details ) FD_LOG_NOTICE(( "Lane %lu next ready %lu", l, id ));
          if( FD_UNLIKELY( id==0UL ) ) break;
          d[l].dispatched_pool[ d[l].dispatched_cnt++ ] = id;
          d[l].dispatched |= 1UL<<d[l].internal_id[ id ];
        }
        for( ulong i=0UL; i<d[l].inserted_cnt; i++ ) if( FD_UNLIKELY( !d[l].adj_matrix[i] ) ) d[l].expected |= 1UL<<i;
        FD_TEST( d[l].expected==d[l].dispatched );

        if( FD_UNLIKELY( insert_cnt==0UL && d[l].dispatched_cnt==0UL ) ) continue;

        FD_TEST( d[l].dispatched_cnt>0UL );
        /* Now pick one from dispatched_pool to complete it, and adjust
           adj_matrix appropriately. */
        uint selected_i = fd_rng_uint_roll( rng, (uint)d[l].dispatched_cnt );
        ulong selected = d[l].dispatched_pool[ selected_i ];
        if( log_details ) FD_LOG_NOTICE(( "completing %lu", selected ));
        fd_rdisp_complete_txn( disp, selected, 1 );
        d[l].dispatched_pool[ selected_i ] = d[l].dispatched_pool[ --d[l].dispatched_cnt ];

        ulong mask = ~(1UL<<d[l].internal_id[ selected ]);
        for( ulong i=0UL; i<64UL; i++ ) d[l].adj_matrix[i] &= mask;
        fd_rdisp_verify( disp, verify_scratch );
      }
      for( ulong l=0UL; l<4UL; l++ ) {
        /* Complete any outstanding ones */
        for( ulong i=0UL; i<d[l].dispatched_cnt; i++ ) fd_rdisp_complete_txn( disp, d[l].dispatched_pool[ i ], 1 );

        fd_rdisp_remove_block( disp, tag( l ) );
        fd_rdisp_verify( disp, verify_scratch );
      }
    }
  }

  fd_rdisp_delete( fd_rdisp_leave( disp ) );
}


/* With extra account capacity, writers past the base budget and their
   pseudo-transactions land in the extra range of every pool, which the
   verifier must cover.  Unstaged entries are taken by demotion and given
   back by promotion and abandonment, which the verifier's entry count
   checks. */
static void
test_acct_extra( void ) {
  ulong depth = 8UL;
  ulong base  = depth*FD_RDISP_MAX_ACCT_PER_TXN;
  FD_TEST( fd_rdisp_footprint( depth, 4UL, TEST_ACCT_EXTRA )<=TEST_FOOTPRINT );
  fd_rdisp_t * disp = fd_rdisp_join( fd_rdisp_new( footprint, depth, 4UL, TEST_ACCT_EXTRA, SEED ) );
  FD_TEST( disp );

  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 0UL ) );
  ulong cnt = base+TEST_ACCT_EXTRA/2UL;
  fd_acct_addr_t acct[1];
  for( ulong i=0UL; i<cnt; i++ ) {
    memset( acct->b, 0, 32UL ); FD_STORE( ulong, acct->b, i+1UL );
    FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 0UL ), acct ) );
  }
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==cnt );
  fd_rdisp_verify( disp, verify_scratch );

  ulong created = 0UL;
  while( fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) ) ) created++;
  FD_TEST( created==cnt );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==0UL );
  fd_rdisp_verify( disp, verify_scratch );
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong idx = fd_rdisp_get_next_ready( disp, tag( 0UL ) );
    FD_TEST( idx & FD_RDISP_LTHASH_PSEUDO_TXN );
    fd_rdisp_complete_txn( disp, idx, 1 );
  }
  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );

  /* Demotion registers the lane's writable set as unstaged entries,
     promotion and abandonment give them back. */
  ulong k = TEST_ACCT_EXTRA/4UL;
  for( ulong i=0UL; i<k; i++ ) {
    memset( acct->b, 0, 32UL ); FD_STORE( ulong, acct->b, i+1UL );
    FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 0UL ), acct ) );
  }
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==k );
  FD_TEST( 0==fd_rdisp_demote_block( disp, tag( 0UL ) ) );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==0UL );
  fd_rdisp_verify( disp, verify_scratch );
  FD_TEST( 0==fd_rdisp_promote_block( disp, tag( 0UL ), 1UL ) );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 1UL )==k );
  fd_rdisp_verify( disp, verify_scratch );
  FD_TEST( 0==fd_rdisp_demote_block( disp, tag( 0UL ) ) );
  FD_TEST( 0==fd_rdisp_abandon_block( disp, tag( 0UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );

  fd_rdisp_delete( fd_rdisp_leave( disp ) );
}

/* Clearing a lane's writable set forgets every writer, so no pseudo-
   transaction is created for them and demotion registers none of them.
   Transactions added afterwards without a first-write bitset keep the
   set empty. */
static void
test_clear_writable_set( fd_rng_t * rng ) {
  ulong depth = 8UL;
  FD_TEST( fd_rdisp_footprint( depth, 4UL, TEST_ACCT_EXTRA )<=TEST_FOOTPRINT );
  fd_rdisp_t * disp = fd_rdisp_join( fd_rdisp_new( footprint, depth, 4UL, TEST_ACCT_EXTRA, SEED ) );
  FD_TEST( disp );
  FD_TEST( -1==fd_rdisp_clear_writable_set( disp, tag( 0UL ) ) ); /* no such block */
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 1UL ), FD_RDISP_UNSTAGED ) );
  FD_TEST( -1==fd_rdisp_clear_writable_set( disp, tag( 1UL ) ) ); /* unstaged */

  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 0UL ) );
  ulong w[1] = { 0UL };
  ulong t0 = add_txn3( disp, rng, tag( 0UL ), 'F', "AB", "", 0, w ); FD_TEST( t0 );
  fd_acct_addr_t acct[1]; memset( acct->b, 'C', 32UL );
  FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 0UL ), acct ) );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==4UL ); /* F, A, B, C */

  FD_TEST( 0==fd_rdisp_clear_writable_set( disp, tag( 0UL ) ) );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==0UL );
  FD_TEST( 0UL==fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) ) );
  ulong t1 = add_txn3( disp, rng, tag( 0UL ), 'G', "A", "", 0, NULL ); FD_TEST( t1 );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==0UL );
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( t0==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); fd_rdisp_complete_txn( disp, t0, 1 );
  FD_TEST( t1==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); fd_rdisp_complete_txn( disp, t1, 1 );
  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );

  /* Nothing is parked by demotion or restored by promotion. */
  FD_TEST( 0==fd_rdisp_demote_block( disp, tag( 0UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );
  FD_TEST( 0==fd_rdisp_promote_block( disp, tag( 0UL ), 1UL ) );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 1UL )==0UL );
  FD_TEST( 0UL==fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );
  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );
  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 1UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );

  fd_rdisp_delete( fd_rdisp_leave( disp ) );
}

/* The ready pop creates pseudo-transactions only for accounts whose
   last writer has completed and whose reference EMA is under the
   threshold, so each one is READY on creation.  A new writer takes a
   ready account back out until it completes.  The plain pop still
   drains everything. */
static void
test_ready_pseudo_txn( fd_rng_t * rng ) {
  ulong depth = 16UL;
  FD_TEST( fd_rdisp_footprint( depth, 4UL, TEST_ACCT_EXTRA )<=TEST_FOOTPRINT );
  fd_rdisp_t * disp = fd_rdisp_join( fd_rdisp_new( footprint, depth, 4UL, TEST_ACCT_EXTRA, SEED ) );
  FD_TEST( disp );
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 0UL ) );
  fd_rdisp_set_ready_acct_ema_max( disp, 2.0f ); /* every account qualifies */

  ulong w[1] = { 0UL };
  ulong t0 = add_txn3( disp, rng, tag( 0UL ), 'F', "AB", "", 0, w ); FD_TEST( t0 );
  ulong t1 = add_txn3( disp, rng, tag( 0UL ), 'G', "C",  "", 0, w ); FD_TEST( t1 );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==5UL );
  FD_TEST( fd_rdisp_lane_ready_acct_cnt( disp, 0UL )==0UL );
  FD_TEST( 0UL==fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) ) );

  /* Both transactions dispatch.  Completing t0 readies F, A and B
     while G and C still wait on t1. */
  ulong d0 = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( d0==t0 || d0==t1 );
  ulong d1 = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( d1==t0+t1-d0 );
  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_complete_txn( disp, t0, 1 );
  FD_TEST( fd_rdisp_lane_ready_acct_cnt( disp, 0UL )==3UL );
  fd_acct_addr_t acct[1];
  for( ulong i=0UL; i<3UL; i++ ) {
    ulong p = fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) );
    FD_TEST( p & FD_RDISP_LTHASH_PSEUDO_TXN );
    fd_rdisp_pseudo_txn_to_addr( disp, p, acct );
    FD_TEST( acct->b[0]=='F' || acct->b[0]=='A' || acct->b[0]=='B' );
    FD_TEST( p==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); /* READY on creation */
    fd_rdisp_complete_txn( disp, p, 1 );
  }
  FD_TEST( fd_rdisp_lane_ready_acct_cnt( disp, 0UL )==0UL && fd_rdisp_lane_writable_cnt( disp, 0UL )==2UL );
  FD_TEST( 0UL==fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );
  fd_rdisp_complete_txn( disp, t1, 1 );
  FD_TEST( fd_rdisp_lane_ready_acct_cnt( disp, 0UL )==2UL );

  /* A new writer of C takes it back out until it completes.  H, the
     payer, waits on it too. */
  ulong t2 = add_txn3( disp, rng, tag( 0UL ), 'H', "C", "", 0, w ); FD_TEST( t2 );
  FD_TEST( fd_rdisp_lane_ready_acct_cnt( disp, 0UL )==1UL );
  ulong p = fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) ); FD_TEST( p & FD_RDISP_LTHASH_PSEUDO_TXN );
  fd_rdisp_pseudo_txn_to_addr( disp, p, acct ); FD_TEST( acct->b[0]=='G' );
  FD_TEST( 0UL==fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) ) );
  FD_TEST( t2==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); /* real transactions go first */
  FD_TEST( p ==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_complete_txn( disp, p,  1 );
  fd_rdisp_complete_txn( disp, t2, 1 );
  FD_TEST( fd_rdisp_lane_ready_acct_cnt( disp, 0UL )==2UL );
  for( ulong i=0UL; i<2UL; i++ ) {
    p = fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) ); FD_TEST( p & FD_RDISP_LTHASH_PSEUDO_TXN );
    FD_TEST( p==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
    fd_rdisp_complete_txn( disp, p, 1 );
  }
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==0UL );
  fd_rdisp_verify( disp, verify_scratch );

  /* Y is read by three transactions and then written by one, which
     puts its EMA over the threshold, while each payer is referenced
     once.  Y never readies and the plain pop drains it. */
  fd_rdisp_set_ready_acct_ema_max( disp, 0.0075f );
  char const payer[3] = { 'J', 'K', 'L' };
  for( ulong i=0UL; i<3UL; i++ ) FD_TEST( add_txn3( disp, rng, tag( 0UL ), payer[i], "", "Y", 0, w ) );
  FD_TEST( add_txn3( disp, rng, tag( 0UL ), 'M', "Y", "", 0, w ) );
  for( ulong i=0UL; i<4UL; i++ ) {
    ulong d = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( d );
    fd_rdisp_complete_txn( disp, d, 1 );
  }
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==5UL ); /* J, K, L, M, Y */
  FD_TEST( fd_rdisp_lane_ready_acct_cnt( disp, 0UL )==4UL );
  for( ulong i=0UL; i<4UL; i++ ) {
    p = fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) ); FD_TEST( p & FD_RDISP_LTHASH_PSEUDO_TXN );
    fd_rdisp_pseudo_txn_to_addr( disp, p, acct ); FD_TEST( acct->b[0]!='Y' );
    FD_TEST( p==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
    fd_rdisp_complete_txn( disp, p, 1 );
  }
  FD_TEST( 0UL==fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) ) );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==1UL );
  p = fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) ); FD_TEST( p & FD_RDISP_LTHASH_PSEUDO_TXN );
  fd_rdisp_pseudo_txn_to_addr( disp, p, acct ); FD_TEST( acct->b[0]=='Y' );
  FD_TEST( p==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_complete_txn( disp, p, 1 );
  FD_TEST( fd_rdisp_lane_writable_cnt( disp, 0UL )==0UL );
  fd_rdisp_verify( disp, verify_scratch );

  /* A write the dispatcher learns of outside a transaction has no
     writer in front of it, so it is ready at once under the
     threshold. */
  fd_rdisp_set_ready_acct_ema_max( disp, 2.0f );
  fd_acct_addr_t z[1]; memset( z->b, 'Z', 32UL );
  FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 0UL ), z ) );
  FD_TEST( fd_rdisp_lane_ready_acct_cnt( disp, 0UL )==1UL );
  p = fd_rdisp_add_ready_pseudo_txn( disp, tag( 0UL ) ); FD_TEST( p & FD_RDISP_LTHASH_PSEUDO_TXN );
  FD_TEST( p==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_complete_txn( disp, p, 1 );
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );
  fd_rdisp_delete( fd_rdisp_leave( disp ) );
}

/* Demotion resets a block's counts.  Without the reset, the 2^17
   pseudo-transactions below would count toward the integer part of the
   scores behind the serializing transaction.  That is large enough for
   a transaction and a pseudo-transaction to round to the same score.
   See FD_RDISP_PTXN_SCORE.  With the same score, the one inserted first
   is handed out first.  So the test inserts the pseudo-transaction
   first, and the transaction is handed out first only if the counts
   were reset. */
static void
test_demote_resets_counts( fd_rng_t * rng ) {
  ulong depth = 16UL;
  FD_TEST( fd_rdisp_footprint( depth, 4UL, TEST_ACCT_EXTRA )<=TEST_FOOTPRINT );
  fd_rdisp_t * disp = fd_rdisp_join( fd_rdisp_new( footprint, depth, 4UL, TEST_ACCT_EXTRA, SEED ) );
  FD_TEST( disp );
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 0UL ) );

  fd_acct_addr_t acct[1]; memset( acct->b, 'A', 32UL );
  for( ulong i=0UL; i<(1UL<<17); i++ ) {
    FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 0UL ), acct ) );
    ulong p = fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) ); FD_TEST( p & FD_RDISP_LTHASH_PSEUDO_TXN );
    FD_TEST( p==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
    fd_rdisp_complete_txn( disp, p, 1 );
  }
  FD_TEST( 0==fd_rdisp_demote_block ( disp, tag( 0UL ) ) );
  FD_TEST( 0==fd_rdisp_promote_block( disp, tag( 0UL ), 1UL ) );

  /* S is serializing, so the pseudo-transaction and T are both in the
     class behind it. */
  ulong s = add_txn3( disp, rng, tag( 0UL ), 'G', "", "", 1, NULL ); FD_TEST( s );
  FD_TEST( s==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); fd_rdisp_complete_txn( disp, s, 1 );
  FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 0UL ), acct ) );
  ulong p = fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) );             FD_TEST( p & FD_RDISP_LTHASH_PSEUDO_TXN );
  ulong t = add_txn3( disp, rng, tag( 0UL ), 'H', "", "", 0, NULL ); FD_TEST( t );
  FD_TEST( t==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); /* real transactions go first */
  FD_TEST( p==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_complete_txn( disp, t, 1 );
  fd_rdisp_complete_txn( disp, p, 1 );

  /* The demotion also resets last_serializing, so a transaction
     inserted after it does not wait in the class behind S. */
  FD_TEST( 0==fd_rdisp_demote_block ( disp, tag( 0UL ) ) );
  FD_TEST( 0==fd_rdisp_promote_block( disp, tag( 0UL ), 2UL ) );
  t = add_txn3( disp, rng, tag( 0UL ), 'I', "", "", 0, NULL ); FD_TEST( t );
  FD_TEST( t==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); fd_rdisp_complete_txn( disp, t, 1 );
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );
  fd_rdisp_delete( fd_rdisp_leave( disp ) );
}

/* The fallback of fd_rdisp_add_extra_pseudo_txn gates the first
   pseudo-transaction it creates for a block behind everything inserted
   in the block so far, and later ones reuse that gate.  A demotion
   resets the gate along with the counts.  Otherwise the fallback extra
   for B, created after a round of demotion and promotion, would not
   wait for U, a writer of B inserted after the promotion. */
static void
test_demote_resets_extra_gate( fd_rng_t * rng ) {
  ulong depth = 16UL;
  FD_TEST( fd_rdisp_footprint( depth, 4UL, TEST_ACCT_EXTRA )<=TEST_FOOTPRINT );
  fd_rdisp_t * disp = fd_rdisp_join( fd_rdisp_new( footprint, depth, 4UL, TEST_ACCT_EXTRA, SEED ) );
  FD_TEST( disp );

  /* A's last reference is in block 1, so the extra for A in block 0
     takes the fallback. */
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 1UL ) );
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 1UL ), 1UL ) );
  ulong child1 = add_txn3( disp, rng, tag( 1UL ), 'F', "A", "", 0, NULL ); FD_TEST( child1 );
  fd_acct_addr_t acct[1]; memset( acct->b, 'A', 32UL );
  ulong extra = fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), acct ); FD_TEST( extra & FD_RDISP_LTHASH_PSEUDO_TXN );
  FD_TEST( extra==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); fd_rdisp_complete_txn( disp, extra, 1 );

  /* Same again for B after the round, with U ahead of the extra. */
  FD_TEST( 0==fd_rdisp_demote_block ( disp, tag( 0UL ) ) );
  FD_TEST( 0==fd_rdisp_promote_block( disp, tag( 0UL ), 2UL ) );
  ulong u      = add_txn3( disp, rng, tag( 0UL ), 'H', "B", "", 0, NULL ); FD_TEST( u );
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 2UL ), 2UL ) );
  ulong child2 = add_txn3( disp, rng, tag( 2UL ), 'G', "B", "", 0, NULL ); FD_TEST( child2 );
  memset( acct->b, 'B', 32UL );
  extra = fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), acct ); FD_TEST( extra & FD_RDISP_LTHASH_PSEUDO_TXN );
  FD_TEST( u    ==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_complete_txn( disp, u, 1 );
  FD_TEST( extra==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_complete_txn( disp, extra, 1 );
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );
  FD_TEST( child1==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) ); fd_rdisp_complete_txn( disp, child1, 1 );
  FD_TEST( child2==fd_rdisp_get_next_ready( disp, tag( 2UL ) ) ); fd_rdisp_complete_txn( disp, child2, 1 );
  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 1UL ) ) );
  FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 2UL ) ) );
  fd_rdisp_delete( fd_rdisp_leave( disp ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  footprint = aligned_alloc( fd_rdisp_align(), TEST_FOOTPRINT );
  FD_TEST( footprint );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );

  char const * block_file = fd_env_strip_cmdline_cstr  ( &argc, &argv, "--block-file",        NULL, NULL   );
  ulong        exec_tiles = fd_env_strip_cmdline_ulong ( &argc, &argv, "--exec-tiles",        NULL, 8UL    );
  ulong        rand_iters = fd_env_strip_cmdline_ulong ( &argc, &argv, "--random-iterations", NULL, 200UL );
  FD_LOG_NOTICE(( "Using --random-iterations %lu", rand_iters ));

  FD_LOG_NOTICE(( "%lu", fd_rdisp_footprint( 65536UL, 2048UL, 0UL ) ));
  FD_TEST( fd_rdisp_footprint( 65536UL, 2048UL, 0UL )==1693591424UL );

  test_mainnet( block_file, exec_tiles, 20UL, 0UL, 1 );

  ulong depth       = 100UL;
  ulong block_depth = 10UL;
  FD_TEST( fd_rdisp_footprint( depth, block_depth, 0UL )<=TEST_FOOTPRINT && fd_rdisp_align()<=128UL ); /* if this fails, update the test */

  fd_rdisp_staging_lane_info_t lane_info[ 4 ];

  fd_rdisp_t * disp = fd_rdisp_join( fd_rdisp_new( footprint, depth, block_depth, 0UL, SEED ) );   FD_TEST( disp );

  /* operations on an unknown block fail */
  FD_TEST( -1==fd_rdisp_remove_block( disp, tag( 1UL ) ) );
  FD_TEST( 0UL==add_txn( disp, rng, tag( 1UL ), "ABC", "DEF", 0 ) );
  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) );

  FD_TEST( 0x0UL==fd_rdisp_staging_lane_info( disp, lane_info ) ); /* all free */

  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 0 ) );
  FD_TEST( 0x1UL==fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST( -1==fd_rdisp_add_block( disp, tag( 0UL ), 0                 ) ); /* can't add again */
  FD_TEST( -1==fd_rdisp_add_block( disp, tag( 0UL ), FD_RDISP_UNSTAGED ) ); /* can't add again */

  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 1UL ), FD_RDISP_UNSTAGED ) );
  FD_TEST( 0x1UL==fd_rdisp_staging_lane_info( disp, lane_info ) );

  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 8UL ), FD_RDISP_UNSTAGED ) );
  FD_TEST(  0==fd_rdisp_rekey_block( disp, tag( 9UL ), tag( 8UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );
  FD_TEST( -1==fd_rdisp_remove_block( disp, tag( 8UL ) ) );
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 8UL ), FD_RDISP_UNSTAGED ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 8UL ) ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 9UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 2UL ), 2 ) );
  FD_TEST( 0x5UL==fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 2UL ) ) );
  FD_TEST( 0x1UL==fd_rdisp_staging_lane_info( disp, lane_info ) );

  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 10UL ), 3 ) );
  FD_TEST( 0x9UL==fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST(  0==fd_rdisp_rekey_block( disp, tag( 11UL ), tag( 10UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );
  FD_TEST( 0x9UL==fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST( tag_eq( lane_info[ 3 ].schedule_ready_block, 11UL ) );
  FD_TEST( -1==fd_rdisp_remove_block( disp, tag( 10UL ) ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 11UL ) ) );
  FD_TEST( 0x1UL==fd_rdisp_staging_lane_info( disp, lane_info ) );

  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 6UL ), 2 ) );
  FD_TEST( 0x5UL==fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 2UL ), 2 ) );
  FD_TEST( 0x5UL==fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST( tag_eq( lane_info[ 0 ].schedule_ready_block, 0UL ) );
  FD_TEST( tag_eq( lane_info[ 0 ].insert_ready_block,   0UL ) );
  FD_TEST( tag_eq( lane_info[ 2 ].schedule_ready_block, 6UL ) );
  FD_TEST( tag_eq( lane_info[ 2 ].insert_ready_block,   2UL ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 6UL ) ) );
  FD_TEST( 0x5UL==fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST( tag_eq( lane_info[ 2 ].schedule_ready_block, 2UL ) );

  ulong t0[3];
  ulong t1[3];
  ulong t2[3];
  ulong t3[3];
  /* 3 transactions that have to go in order */
  FD_TEST( 0UL!=(t1[0]=add_txn( disp, rng, tag( 1UL ), "ABC", "DEF", 0 )) );
  FD_TEST( 0UL!=(t1[1]=add_txn( disp, rng, tag( 1UL ), "A",   "DEF", 0 )) );
  FD_TEST( 0UL!=(t1[2]=add_txn( disp, rng, tag( 1UL ), "AF",  "DE",  0 )) );
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( t1[0]==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) );   fd_rdisp_complete_txn( disp, t1[0], 1 );
  FD_TEST( t1[1]==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) );   fd_rdisp_complete_txn( disp, t1[1], 1 );
  FD_TEST( t1[2]==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) );   fd_rdisp_complete_txn( disp, t1[2], 1 );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) ); /* empty */
  fd_rdisp_verify( disp, verify_scratch );

  /* 3 transactions that can go in any order */
  FD_TEST( 0UL!=(t1[0]=add_txn( disp, rng, tag( 1UL ), "A", "DEF", 0 )) );
  FD_TEST( 0UL!=(t1[1]=add_txn( disp, rng, tag( 1UL ), "B", "DEF", 0 )) );
  FD_TEST( 0UL!=(t1[2]=add_txn( disp, rng, tag( 1UL ), "C", "DE",  0 )) );
  fd_rdisp_verify( disp, verify_scratch );

  ulong last;
  last = fd_rdisp_get_next_ready( disp, tag( 1UL ) ); FD_TEST( pop_option( t1, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 1UL ) ); FD_TEST( pop_option( t1, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 1UL ) ); FD_TEST( pop_option( t1, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) ); /* empty */
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( 0UL!=(t0[0]=add_txn( disp, rng, tag( 0UL ), "A", "DEF", 0 )) );
  FD_TEST( 0UL!=(t0[1]=add_txn( disp, rng, tag( 0UL ), "B", "DEF", 0 )) );
  FD_TEST( 0UL!=(t0[2]=add_txn( disp, rng, tag( 0UL ), "C", "DE",  0 )) );
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( 0UL!=(t1[0]=add_txn( disp, rng, tag( 1UL ), "A", "DEF", 0 )) );
  FD_TEST( 0UL!=(t1[1]=add_txn( disp, rng, tag( 1UL ), "B", "DEF", 0 )) );
  FD_TEST( 0UL!=(t1[2]=add_txn( disp, rng, tag( 1UL ), "C", "DE",  0 )) );
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( 0==fd_rdisp_promote_block( disp, tag( 1UL ), 0 ) );

  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); /* empty */

  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 3UL ), 0 ) );
  FD_TEST( 0UL!=(t3[0]=add_txn( disp, rng, tag( 3UL ), "A", "DEF", 0 )) );
  FD_TEST( 0UL!=(t3[1]=add_txn( disp, rng, tag( 3UL ), "B", "DEF", 0 )) );
  FD_TEST( 0UL!=(t3[2]=add_txn( disp, rng, tag( 3UL ), "C", "DE",  0 )) );

  FD_TEST(  0==fd_rdisp_remove_block ( disp, tag( 0UL ) ) );
  FD_TEST( -1==fd_rdisp_abandon_block( disp, tag( 0UL ) ) );
  FD_TEST(  0==fd_rdisp_abandon_block( disp, tag( 1UL ) ) );

  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) );

  last = fd_rdisp_get_next_ready( disp, tag( 3UL ) ); FD_TEST( pop_option( t3, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 3UL ) ); FD_TEST( pop_option( t3, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 3UL ) ); FD_TEST( pop_option( t3, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );

  FD_TEST( 0UL!=(t2[0]=add_txn( disp, rng, tag( 2UL ), "ABC", "DEF", 0 )) );
  FD_TEST( 0UL!=(t2[1]=add_txn( disp, rng, tag( 2UL ), "A",   "DEF", 0 )) );
  FD_TEST( 0UL!=(t2[2]=add_txn( disp, rng, tag( 2UL ), "AF",  "DE",  0 )) );
  FD_TEST( t2[0]==fd_rdisp_get_next_ready( disp, tag( 2UL ) ) );   fd_rdisp_complete_txn( disp, t2[0], 1 );
  FD_TEST( t2[1]==fd_rdisp_get_next_ready( disp, tag( 2UL ) ) );   fd_rdisp_complete_txn( disp, t2[1], 1 );
  FD_TEST( t2[2]==fd_rdisp_get_next_ready( disp, tag( 2UL ) ) );   fd_rdisp_complete_txn( disp, t2[2], 1 );

  /* Now it is possible to demote */
  FD_TEST(   (1UL<<2) & fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST( 0==fd_rdisp_demote_block( disp, tag( 2UL ) ) );
  FD_TEST( !((1UL<<2) & fd_rdisp_staging_lane_info( disp, lane_info )) );

  FD_TEST( 0UL!=(t2[0]=add_txn( disp, rng, tag( 2UL ), "ABC", "DEF", 0 )) );
  FD_TEST( 0UL!=(t2[1]=add_txn( disp, rng, tag( 2UL ), "A",   "DEF", 0 )) );
  FD_TEST( 0UL!=(t2[2]=add_txn( disp, rng, tag( 2UL ), "AF",  "DE",  0 )) );

  FD_TEST( !((1UL<<2) & fd_rdisp_staging_lane_info( disp, lane_info )) );
  FD_TEST( 0==fd_rdisp_promote_block( disp, tag( 2UL ), 3UL ) );
  FD_TEST(   (1UL<<3) & fd_rdisp_staging_lane_info( disp, lane_info ) );
  FD_TEST( t2[0]==fd_rdisp_get_next_ready( disp, tag( 2UL ) ) );   fd_rdisp_complete_txn( disp, t2[0], 1 );
  FD_TEST( t2[1]==fd_rdisp_get_next_ready( disp, tag( 2UL ) ) );   fd_rdisp_complete_txn( disp, t2[1], 1 );
  FD_TEST( t2[2]==fd_rdisp_get_next_ready( disp, tag( 2UL ) ) );   fd_rdisp_complete_txn( disp, t2[2], 1 );

  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 2UL ) ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 3UL ) ) );

  ulong t4[5];
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 4UL ), 1UL ) );

  /* Test serializing */
  FD_TEST( 0UL!=(t4[0]=add_txn( disp, rng, tag( 4UL ), "A", "J", 0 )) );
  FD_TEST( 0UL!=(t4[1]=add_txn( disp, rng, tag( 4UL ), "B", "J", 0 )) );
  FD_TEST( 0UL!=(t4[2]=add_txn( disp, rng, tag( 4UL ), "C", "J", 1 )) );
  FD_TEST( 0UL!=(t4[3]=add_txn( disp, rng, tag( 4UL ), "D", "J", 0 )) );
  FD_TEST( 0UL!=(t4[4]=add_txn( disp, rng, tag( 4UL ), "E", "J", 0 )) );

  last = fd_rdisp_get_next_ready( disp, tag( 4UL ) ); FD_TEST( pop_option( t4,     2UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 4UL ) ); FD_TEST( pop_option( t4,     2UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 4UL ) ); FD_TEST( last==t4[2]                     ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 4UL ) ); FD_TEST( pop_option( t4+3UL, 2UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 4UL ) ); FD_TEST( pop_option( t4+3UL, 2UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 4UL ) ) );

  /* Tests that only apply for the non-simple dispatcher */
  if( 1 ) {
    FD_TEST( 0==fd_rdisp_add_block( disp, tag( 4UL ), 1UL ) );

    ulong txnf;
    FD_TEST( 0UL!=(txnf =add_txn( disp, rng, tag( 4UL ), "J", "F", 0 )) );
    /* All independent */
    FD_TEST( 0UL!=(t4[0]=add_txn( disp, rng, tag( 4UL ), "A", "J", 0 )) );
    FD_TEST( 0UL!=(t4[1]=add_txn( disp, rng, tag( 4UL ), "B", "J", 0 )) );
    FD_TEST( 0UL!=(t4[2]=add_txn( disp, rng, tag( 4UL ), "C", "J", 0 )) );
    FD_TEST( 0UL!=(t4[3]=add_txn( disp, rng, tag( 4UL ), "D", "J", 0 )) );
    FD_TEST( 0UL!=(t4[4]=add_txn( disp, rng, tag( 4UL ), "E", "J", 0 )) );
    ulong txnl;
    FD_TEST( txnf==fd_rdisp_get_next_ready( disp, tag( 4UL ) ) );   fd_rdisp_complete_txn( disp, txnf, 1 );

    for( ulong i=0UL; i<5UL; i++ ) { last = fd_rdisp_get_next_ready( disp, tag( 4UL ) ); FD_TEST( pop_option( t4, 5UL, last ) ); }
    fd_rdisp_complete_txn( disp, t4[4]&0xFFFFUL, 1 );  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 4UL ) ) );
    fd_rdisp_complete_txn( disp, t4[0]&0xFFFFUL, 1 );  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 4UL ) ) );
    FD_TEST( 0UL!=(txnl =add_txn( disp, rng, tag( 4UL ), "J", "F", 0 )) );
    fd_rdisp_complete_txn( disp, t4[3]&0xFFFFUL, 1 );  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 4UL ) ) );
    fd_rdisp_complete_txn( disp, t4[1]&0xFFFFUL, 1 );  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 4UL ) ) );
    fd_rdisp_complete_txn( disp, t4[2]&0xFFFFUL, 1 );

    FD_TEST( txnl==fd_rdisp_get_next_ready( disp, tag( 4UL ) ) );
    fd_rdisp_complete_txn( disp, txnl, 1 );

    FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 4UL ) ) );


    /* Zombie */
    FD_TEST( 0==fd_rdisp_add_block( disp, tag( 5UL ), 3UL ) );
    FD_TEST( 0UL!=(t0[0]=add_txn( disp, rng, tag( 5UL ), "A",   "J", 0 )) );
    FD_TEST( 0UL!=(t0[1]=add_txn( disp, rng, tag( 5UL ), "AB",  "J", 0 )) );
    FD_TEST( 0UL!=(t0[2]=add_txn( disp, rng, tag( 5UL ), "ABC", "J", 0 )) );
    FD_TEST( t0[0]==fd_rdisp_get_next_ready( disp, tag( 5UL ) ) );
    FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 5UL ) ) );
    fd_rdisp_complete_txn( disp, t0[0], 0 );
    FD_TEST( t0[1]==fd_rdisp_get_next_ready( disp, tag( 5UL ) ) );
    FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 5UL ) ) );
    fd_rdisp_complete_txn( disp, t0[1], 1 );
    fd_rdisp_complete_txn( disp, t0[0], 1 );
    FD_TEST( t0[2]==fd_rdisp_get_next_ready( disp, tag( 5UL ) ) );
    fd_rdisp_complete_txn( disp, t0[2], 1 );
    FD_TEST( 0==fd_rdisp_remove_block( disp, tag( 5UL ) ) );


    /* Test that it respects block boundaries */
    FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 1UL ) );

    FD_TEST( 0UL!=(t0[0]=add_txn( disp, rng, tag( 0UL ), "A", "J", 0 )) );
    FD_TEST( 0UL!=(t0[1]=add_txn( disp, rng, tag( 0UL ), "B", "J", 0 )) );
    FD_TEST( 0UL!=(t0[2]=add_txn( disp, rng, tag( 0UL ), "C", "J", 0 )) );

    FD_TEST( 0==fd_rdisp_add_block( disp, tag( 1UL ), 1UL ) );

    FD_TEST( 0UL!=(t1[0]=add_txn( disp, rng, tag( 1UL ), "D", "J", 0 )) );
    FD_TEST( 0UL!=(t1[1]=add_txn( disp, rng, tag( 1UL ), "E", "J", 0 )) );
    FD_TEST( 0UL!=(t1[2]=add_txn( disp, rng, tag( 1UL ), "F", "J", 0 )) );

    FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) ); /* not schedule-ready */
    for( ulong i=0UL; i<3UL; i++ ) { last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); }
    FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); /* empty */
    FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 1UL ) ) ); /* not schedule-ready */
    for( ulong i=0UL; i<3UL; i++ ) fd_rdisp_complete_txn( disp, t0[i]&0xFFFFUL, 1 );
    FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );

    /* Now block 1 is schedule-ready */
    for( ulong i=0UL; i<3UL; i++ ) { last = fd_rdisp_get_next_ready( disp, tag( 1UL ) ); FD_TEST( pop_option( t1, 3UL, last ) ); }
    for( ulong i=0UL; i<3UL; i++ ) fd_rdisp_complete_txn( disp, t1[i]&0xFFFFUL, 1 );
    FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 1UL ) ) );
  }

  ulong txn_idxs[100];

  /* Test transactions with the maximum FD_RDISP_MAX_ACCT_PER_TXN accounts */
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 1UL ) );
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 1UL ), FD_RDISP_UNSTAGED ) );
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 2UL ), FD_RDISP_UNSTAGED ) );
  for( ulong block_tag=0UL; block_tag<=2UL; block_tag++ ) {
    for( ulong i=0UL; i<depth; i++ ) {
      ushort accts[FD_RDISP_MAX_ACCT_PER_TXN];
      ushort acct_idx = 0;
      for( ulong j=0UL; j<FD_RDISP_MAX_ACCT_PER_TXN-1UL; j++ ) {
        acct_idx += (ushort)(fd_rng_ushort_roll( rng, 5 ) + 1); /* no duplicate accounts possible */
        accts[j] = (ushort)((ulong)acct_idx | (((i|j)&1UL)<<15));
      }
      add_txn2( disp, rng, tag( block_tag ), accts, FD_RDISP_MAX_ACCT_PER_TXN-1UL ); /* fee payer added */
    }
    fd_rdisp_verify( disp, verify_scratch );

    if( block_tag==2UL ) {
      FD_TEST( 0==fd_rdisp_promote_block( disp, tag( 2UL ), 2UL ) );
      fd_rdisp_verify( disp, verify_scratch );
    }

    ulong disp_cnt = 0UL;
    ulong done_cnt = 0UL;
    while( done_cnt<100UL ) {
      ulong txn_idx = fd_rdisp_get_next_ready( disp, tag( block_tag ) );
      if( FD_LIKELY( txn_idx==0UL ) ) {
        FD_TEST( disp_cnt );
        ulong compl_i = fd_rng_uint_roll( rng, (uint)disp_cnt );
        fd_rdisp_complete_txn( disp, txn_idxs[compl_i], 1 );
        txn_idxs[compl_i] = txn_idxs[--disp_cnt];
        done_cnt++;
      } else {
        txn_idxs[disp_cnt++] = txn_idx;
      }
    }
    FD_TEST(  0==fd_rdisp_remove_block( disp, tag( block_tag ) ) );
  }


  ulong txn_cnt=0UL;
  /* Thrash the account map */
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 1UL ) );
  ushort accts[38];
  /* 37 accounts will definitely fit in the transaction payload, even if
     we get unlucky and they are all immediate. */
  for( ulong iter=0UL; iter<USHORT_MAX/37UL; iter++ ) {
    for( ulong j=0UL; j<37UL; j++ ) accts[j] = (ushort)(37UL*iter + j);
    ulong txn_idx = add_txn2( disp, rng, tag( 0UL ), accts, 37UL );
    FD_TEST( txn_idx==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
    txn_idxs[txn_cnt++] = txn_idx;
    if( FD_UNLIKELY( txn_cnt==100UL ) ) while( txn_cnt ) fd_rdisp_complete_txn( disp, txn_idxs[--txn_cnt], 1 );
  }
  fd_rdisp_verify( disp, verify_scratch );
  while( txn_cnt ) fd_rdisp_complete_txn( disp, txn_idxs[--txn_cnt], 1 );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );

  /* Test the LtHash support */
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 1UL ) );

  ulong w[1] = {0};
  FD_TEST( 0UL!=(t0[0]=add_txn3( disp, rng, tag( 0UL ), 'F', "A", "J", 0, w )) );
  FD_TEST( 0UL!=(t0[1]=add_txn3( disp, rng, tag( 0UL ), 'F', "B", "J", 0, w )) );
  FD_TEST( 0UL!=(t0[2]=add_txn3( disp, rng, tag( 0UL ), 'F', "C", "J", 0, w )) );
  FD_TEST( *w==0x27UL );

  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); /* empty */
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( 0UL!=(t0[0]=add_txn3( disp, rng, tag( 0UL ), 'F', "ABCDE", "JKL", 0, w )) );
  FD_TEST( *w==0x3FUL );

  fd_acct_addr_t paddr[1];
  ulong ptxn = fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) );  FD_TEST( ptxn );
  fd_rdisp_pseudo_txn_to_addr( disp, ptxn, paddr );
  FD_TEST( paddr->b[0]>='A' && paddr->b[0]<='F' );
  *w &= ~(1UL<<(paddr->b[0]-'A'));
  fd_rdisp_verify( disp, verify_scratch );

  FD_TEST( 0UL!=(t0[1]=add_txn3( disp, rng, tag( 0UL ), 'F', "ABCDE", "JKL", 0, w )) );
  FD_TEST( *w==0x3FUL );

  FD_TEST( t0[0]==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); FD_TEST(   0UL==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  /* ptxn can't start until the writer completes. */ fd_rdisp_complete_txn( disp, t0[0], 1 );
  FD_TEST(  ptxn==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); FD_TEST(   0UL==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  /* second writer can't start until the ptxn completes. */ fd_rdisp_complete_txn( disp, ptxn, 1 );
  FD_TEST( t0[1]==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); FD_TEST(   0UL==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) );
  fd_rdisp_complete_txn( disp, t0[1], 1 );

  FD_TEST( 0UL==drain_all_ptxn( disp, tag( 0UL ), w ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );


  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 0UL ), 1UL ) );

  FD_TEST( 0UL!=(t0[0]=add_txn3( disp, rng, tag( 0UL ), 'F', "A", "J", 0, w )) );
  FD_TEST( 0UL!=(t0[1]=add_txn3( disp, rng, tag( 0UL ), 'F', "B", "J", 0, w )) );
  FD_TEST( 0UL!=(t0[2]=add_txn3( disp, rng, tag( 0UL ), 'F', "C", "J", 0, w )) );
  FD_TEST( *w==0x27UL );

  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( pop_option( t0, 3UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 0UL ) ) ); /* empty */
  /* add ptxns with no transactions */
  FD_TEST( 0UL==drain_all_ptxn( disp, tag( 0UL ), w ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );


  ulong t5[7];
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 5UL ), 1UL ) );

  FD_TEST( 0UL!=(t5[0]=add_txn3( disp, rng, tag( 5UL ), 'F', "J", "",  0, w )) );
  FD_TEST( 0UL!=(t5[1]=add_txn3( disp, rng, tag( 5UL ), 'A', "",  "J", 0, w )) );
  FD_TEST( *w==0x221UL ); /* AFJ */
  for( ulong j=2UL; j<5UL; j++ ) FD_TEST( 0UL!=(t5[j]=fd_rdisp_add_pseudo_txn( disp, tag( 5UL ) )) );
  FD_TEST( 0UL==fd_rdisp_add_pseudo_txn( disp, tag( 5UL ) ) );

  ulong w2[1] = { 0UL };
  FD_TEST( 0UL!=(t5[5]=add_txn3( disp, rng, tag( 5UL ), 'B', "",  "J", 0, w2 )) );
  FD_TEST( *w2==0x2UL );
  FD_TEST( 0UL!=(t5[6]=fd_rdisp_add_pseudo_txn( disp, tag( 5UL ) )) );
  FD_TEST( 0UL==fd_rdisp_add_pseudo_txn( disp, tag( 5UL ) ) );

  last = fd_rdisp_get_next_ready( disp, tag( 5UL ) ); FD_TEST( last==t5[0] );                 fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 5UL ) ); FD_TEST( pop_option( t5, 7UL, last ) ); /* Test that ptxns are readers */
  last = fd_rdisp_get_next_ready( disp, tag( 5UL ) ); FD_TEST( pop_option( t5, 7UL, last ) );
  last = fd_rdisp_get_next_ready( disp, tag( 5UL ) ); FD_TEST( pop_option( t5, 7UL, last ) );
  last = fd_rdisp_get_next_ready( disp, tag( 5UL ) ); FD_TEST( pop_option( t5, 7UL, last ) );
  FD_TEST(   0UL==fd_rdisp_get_next_ready( disp, tag( 5UL ) ) );
  FD_TEST( !(t5[6]&POPPED) );
  for( ulong j=2UL; j<5UL; j++ ) {
    if( FD_UNLIKELY( !(t5[j]&POPPED) ) ) {
      fd_rdisp_pseudo_txn_to_addr( disp, t5[j], paddr );
      FD_TEST( paddr->b[0]=='A' );
    }
  }
  for( ulong j=1UL; j<7UL; j++ ) if( FD_LIKELY( t5[j]&POPPED ) ) fd_rdisp_complete_txn( disp, t5[j]^POPPED, 1 );

  last = fd_rdisp_get_next_ready( disp, tag( 5UL ) ); FD_TEST( pop_option( t5, 7UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 5UL ) ); FD_TEST( pop_option( t5, 7UL, last ) ); fd_rdisp_complete_txn( disp, last, 1 );

  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 5UL ) ) );

  /* Transactions before pseudo-transactions.  C is written three times
     and A once, all complete, then both get a READY pseudo-transaction.
     B's transaction, inserted after them, comes out first, then the two
     pseudo-transactions in no particular order. */
  ulong t6[5];
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 6UL ), 1UL ) );
  *w = 0UL;
  for( ulong j=0UL; j<3UL; j++ ) FD_TEST( 0UL!=(t6[j]=add_txn3( disp, rng, tag( 6UL ), 'C', "", "J", 0, w )) );
  for( ulong j=0UL; j<3UL; j++ ) { last = fd_rdisp_get_next_ready( disp, tag( 6UL ) ); FD_TEST( last==t6[j] ); fd_rdisp_complete_txn( disp, last, 1 ); }
  FD_TEST( 0UL!=(t6[3]=add_txn3( disp, rng, tag( 6UL ), 'A', "", "J", 0, w )) );
  last = fd_rdisp_get_next_ready( disp, tag( 6UL ) ); FD_TEST( last==t6[3] ); fd_rdisp_complete_txn( disp, last, 1 );
  FD_TEST( *w==0x5UL ); /* AC */
  fd_rdisp_add_all_pseudo_txn( disp, tag( 6UL ) ); *w = 0UL;
  FD_TEST( 0UL!=(t6[4]=add_txn3( disp, rng, tag( 6UL ), 'B', "", "J", 0, w )) );
  FD_TEST( t6[4]==fd_rdisp_get_next_ready( disp, tag( 6UL ) ) );
  ulong pa = fd_rdisp_get_next_ready( disp, tag( 6UL ) ); FD_TEST( pa & FD_RDISP_LTHASH_PSEUDO_TXN );
  fd_rdisp_pseudo_txn_to_addr( disp, pa, paddr ); int first = paddr->b[0];
  ulong pc = fd_rdisp_get_next_ready( disp, tag( 6UL ) ); FD_TEST( pc & FD_RDISP_LTHASH_PSEUDO_TXN );
  fd_rdisp_pseudo_txn_to_addr( disp, pc, paddr ); int second = paddr->b[0];
  FD_TEST( (first=='A' && second=='C') || (first=='C' && second=='A') );
  FD_TEST( 0UL==fd_rdisp_get_next_ready( disp, tag( 6UL ) ) );
  fd_rdisp_complete_txn( disp, t6[4], 1 );
  fd_rdisp_complete_txn( disp, pa,    1 );
  fd_rdisp_complete_txn( disp, pc,    1 );
  FD_TEST( 0UL==drain_all_ptxn( disp, tag( 6UL ), w ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 6UL ) ) );

  /* A pseudo-transaction does not cross a serializing boundary.  A's
     pseudo-transaction is created once A's writer completed and before
     the serializing S, so it comes out at once while S waits for it,
     and the transaction after S waits for S like any other. */
  ulong t7[3];
  FD_TEST( 0==fd_rdisp_add_block( disp, tag( 7UL ), 1UL ) );
  *w = 0UL;
  FD_TEST( 0UL!=(t7[0]=add_txn3( disp, rng, tag( 7UL ), 'A', "", "J", 0, w )) );
  last = fd_rdisp_get_next_ready( disp, tag( 7UL ) ); FD_TEST( last==t7[0] ); fd_rdisp_complete_txn( disp, last, 1 );
  ulong p7 = fd_rdisp_add_pseudo_txn( disp, tag( 7UL ) ); FD_TEST( p7 ); *w = 0UL;
  fd_rdisp_pseudo_txn_to_addr( disp, p7, paddr ); FD_TEST( paddr->b[0]=='A' );
  FD_TEST( 0UL!=(t7[1]=add_txn3( disp, rng, tag( 7UL ), 'D', "", "J", 1, w )) ); /* S */
  FD_TEST( 0UL!=(t7[2]=add_txn3( disp, rng, tag( 7UL ), 'E', "", "J", 0, w )) );
  FD_TEST( p7   ==fd_rdisp_get_next_ready( disp, tag( 7UL ) ) );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 7UL ) ) ); /* S waits for the pseudo-transaction */
  fd_rdisp_complete_txn( disp, p7, 1 );
  FD_TEST( t7[1]==fd_rdisp_get_next_ready( disp, tag( 7UL ) ) );
  FD_TEST( 0UL  ==fd_rdisp_get_next_ready( disp, tag( 7UL ) ) ); /* E's writer waits for S */
  fd_rdisp_complete_txn( disp, t7[1], 1 );
  FD_TEST( t7[2]==fd_rdisp_get_next_ready( disp, tag( 7UL ) ) ); fd_rdisp_complete_txn( disp, t7[2], 1 );
  FD_TEST( *w==0x18UL ); /* DE */
  FD_TEST( 0UL==drain_all_ptxn( disp, tag( 7UL ), w ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 7UL ) ) );

  /* multi-lane lthash tracking */
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 0UL ), FD_RDISP_UNSTAGED ) );
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 1UL ), 1                 ) );
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 2UL ), 2                 ) );
  ulong w0[1] = { 0UL }; ulong w1[1] = { 0UL }; w2[0]=0UL;

  FD_TEST( 0UL!=(t0[0]=add_txn3( disp, rng, tag( 0UL ), 'F', "ABCDE", "JKL", 0, w0 )) );  FD_TEST( *w0==0x3FUL );
  FD_TEST( 0UL!=(t1[0]=add_txn3( disp, rng, tag( 1UL ), 'F', "ABCDE", "JKL", 0, w1 )) );  FD_TEST( *w1==0x3FUL );
  FD_TEST( 0UL!=(t2[0]=add_txn3( disp, rng, tag( 2UL ), 'F', "ABCDE", "JKL", 0, w2 )) );  FD_TEST( *w2==0x3FUL );

  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( last==t0[0] );                 fd_rdisp_complete_txn( disp, last, 1 );
  drain_all_ptxn( disp, tag( 0UL ), w0 ); FD_TEST( *w0==0UL );

  FD_TEST( 0UL!=(t0[1]=add_txn3( disp, rng, tag( 0UL ), 'F', "ABCDE", "JKL", 0, w0 )) );  FD_TEST( *w0==0x3FUL );
  FD_TEST( 0UL!=(t1[1]=add_txn3( disp, rng, tag( 1UL ), 'F', "ABCDE", "JKL", 0, w1 )) );  FD_TEST( *w1==0x3FUL );

  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( last==t0[1] );                 fd_rdisp_complete_txn( disp, last, 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 1UL ) ); FD_TEST( last==t1[0] );
  last = fd_rdisp_get_next_ready( disp, tag( 2UL ) ); FD_TEST( last==t2[0] );                 fd_rdisp_complete_txn( disp, last, 1 );
  drain_all_ptxn( disp, tag( 0UL ), w0 ); FD_TEST( *w0==0UL    );
  drain_all_ptxn( disp, tag( 1UL ), w1 ); FD_TEST( *w1==0x3FUL ); /* we still have a writer, t1[1] */
  drain_all_ptxn( disp, tag( 2UL ), w2 ); FD_TEST( *w2==0UL    );
  fd_rdisp_complete_txn( disp, t1[0], 1 );
  last = fd_rdisp_get_next_ready( disp, tag( 1UL ) ); FD_TEST( last==t1[1] );                 fd_rdisp_complete_txn( disp, last, 1 );
  drain_all_ptxn( disp, tag( 1UL ), w1 ); FD_TEST( *w1==0UL    );

  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 1UL ) ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 2UL ) ) );


  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 0UL ), 1 ) );
  *w = 0UL;

  for( ulong j=0UL; j<10UL; j++ ) {
    FD_TEST( 0UL!=(t0[0]=add_txn3( disp, rng, tag( 0UL ), 'M', "ABCDEFGHIJKL", "", 1, w )) );
    FD_TEST( !((*w)&(~0x1FFFUL)) );
    if( FD_UNLIKELY( j==0UL ) ) FD_TEST( (*w)<0x1FFFUL ); /* 99.5% probability at this point*/
    last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( last==t0[0] );                fd_rdisp_complete_txn( disp, last, 1 );
  }
  FD_TEST( (*w)==0x1FFFUL ); /* 99.98% probability */
  drain_all_ptxn( disp, tag( 0UL ), w ); FD_TEST( *w==0UL    );

  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );

  /* Test that add_pseudo_txn adds a reasonable one.  With no ready
     accounts, the coldest account by reference EMA comes out first.
     prio is based on the value at the time of first touch, not when
     the ptxn is created though. */
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 0UL ), 1 ) );
  fd_rdisp_set_ready_acct_ema_max( disp, 0.0f );
  *w = 0UL;
  for( ulong i=0UL; i<40UL; i++ ) {
    FD_TEST( 0UL!=(t0[0]=add_txn3( disp, rng, tag( 0UL ), 'F',  "BCDE", "JKL", 0, w )) );  FD_TEST( *w==0x3EUL ); /* no A */
    last = fd_rdisp_get_next_ready( disp, tag( 0UL ) );                                    FD_TEST( last==t0[0] );
    fd_rdisp_complete_txn( disp, last, 1 );
  }
  drain_all_ptxn( disp, tag( 0UL ), w ); FD_TEST( *w==0UL    );
  FD_TEST( 0UL!=(t0[0]=add_txn3(   disp, rng, tag( 0UL ), 'F', "ABCDE", "JKL", 0, w )) );  FD_TEST( *w==0x3FUL );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( last==t0[0] );               fd_rdisp_complete_txn( disp, last, 1 );

  FD_TEST( 0UL!=(t0[1]=fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) )) );
  fd_rdisp_pseudo_txn_to_addr( disp, t0[1], paddr );
  FD_TEST( paddr->b[0]=='A' );
  drain_all_ptxn( disp, tag( 0UL ), w ); FD_TEST( *w==0UL    );

  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );
  fd_rdisp_set_ready_acct_ema_max( disp, FD_RDISP_READY_ACCT_EMA_MAX );


  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 0UL ), 1 ) );
  FD_TEST( 0UL!=(t0[0]=add_txn3(   disp, rng, tag( 0UL ), 'F', "ABCDE", "JKL", 0, w )) );  FD_TEST( *w==0x3FUL );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( last==t0[0] );              fd_rdisp_complete_txn( disp, last, 1 );
  fd_rdisp_abandon_block( disp, tag( 0UL ) );
  fd_rdisp_verify( disp, verify_scratch );


  /* Test the extra methods */
  for( ulong j=0UL; j<2UL; j++ ) {
    *w0 = 0UL; *w1 = 0UL;
    FD_TEST(  0==fd_rdisp_add_block( disp, tag( 0UL ), j ? 1 : FD_RDISP_UNSTAGED ) );
    FD_TEST(  0==fd_rdisp_add_block( disp, tag( 1UL ), j ? 2 : FD_RDISP_UNSTAGED ) );

    FD_TEST( 0UL!=(t0[0]=add_txn3(   disp, rng, tag( 0UL ), 'F', "ABCD", "JKL", 0, w0 )) );  FD_TEST( *w0==0x2FUL );
    FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 0UL ), test_acct( 'E' ) ) ); *w0 |= 0x10UL;
    FD_TEST( 0==fd_rdisp_add_writable( disp, tag( 0UL ), test_acct( 'F' ) ) );

    FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 1UL ), test_acct( 'E' ) ) );
    FD_TEST( 1==fd_rdisp_add_writable( disp, tag( 1UL ), test_acct( 'F' ) ) );
    *w1 |= 0x30UL;
    FD_TEST( 0UL!=(t1[0]=add_txn3(   disp, rng, tag( 1UL ), 'F', "ABCD", "JKL", 0, w1 )) );  FD_TEST( *w1==0x3FUL );

    last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( last==t0[0] );               fd_rdisp_complete_txn( disp, last, 1 );
    last = fd_rdisp_get_next_ready( disp, tag( 1UL ) ); FD_TEST( last==t1[0] );               fd_rdisp_complete_txn( disp, last, 1 );
    drain_all_ptxn( disp, tag( 0UL ), w0 ); FD_TEST( *w0==0UL );
    drain_all_ptxn( disp, tag( 1UL ), w1 ); FD_TEST( *w1==0UL );

    FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );
    FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 1UL ) ) );
  }

  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 0UL ), 1                 ) );
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 1UL ), 2                 ) );
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 2UL ), FD_RDISP_UNSTAGED ) );

  FD_TEST( 0UL!=(t0[0]=add_txn3(   disp, rng, tag( 0UL ), 'F', "AB", "JKL", 0, w0 )) );  FD_TEST( *w0==0x23UL );
  FD_TEST( 0UL!=(t1[0]=add_txn3(   disp, rng, tag( 1UL ), 'F', "AB", "JKL", 0, w1 )) );  FD_TEST( *w1==0x23UL );
  FD_TEST( 0UL!=(t2[0]=add_txn3(   disp, rng, tag( 2UL ), 'F', "AB", "JKL", 0, w2 )) );  FD_TEST( *w2==0x23UL );

  ulong px[8];
  for( ulong i=0UL; i<3UL; i++ ) px[i] = fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) );
  *w0=0UL;
  fd_rdisp_add_all_pseudo_txn( disp, tag( 1UL ) ); *w1=0UL;
  fd_rdisp_add_all_pseudo_txn( disp, tag( 2UL ) ); *w2=0UL;

  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 10UL ), 1                ) );
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 11UL ), 2                ) );

  FD_TEST( 0UL!=(t0[1]=add_txn3(   disp, rng, tag( 10UL ), 'F', "CD", "JKL", 0, w0 )) );  FD_TEST( *w0==0x2CUL );
  FD_TEST( 0UL!=(t1[1]=add_txn3(   disp, rng, tag( 11UL ), 'F', "AC", "BDL", 0, w1 )) );  FD_TEST( *w1==0x25UL );

  px[3] = fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), test_acct( 'F' ) ); /* Has writer in 10 */
  px[4] = fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), test_acct( 'A' ) ); /* Writer in 0, No writer in 10 */
  px[5] = fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), test_acct( 'J' ) ); /* Readers in both */
  px[6] = fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), test_acct( 'C' ) ); /* Writer in 10 */
  px[7] = fd_rdisp_add_extra_pseudo_txn( disp, tag( 0UL ), test_acct( 'E' ) ); /* Not present */

  fd_rdisp_verify( disp, verify_scratch );

  *w0 = 0x237; /* ABCEFJ */
  ulong cleared = 0UL;
  ulong double_cleared = 0UL;

  while( !!(last=fd_rdisp_get_next_ready( disp, tag( 0UL ) )) ) {
    if( last & FD_RDISP_LTHASH_PSEUDO_TXN ) {
      fd_acct_addr_t acct[1];
      fd_rdisp_pseudo_txn_to_addr( disp, last, acct );
      ulong bit = 1UL<<(acct->b[0]-'A');
      FD_TEST( bit & *w0 );
      FD_TEST( !(bit & double_cleared) );
      if( bit & cleared ) double_cleared |= bit;
      cleared |= bit;
    } else {
      FD_TEST( last==t0[0] );
    }

    fd_rdisp_complete_txn( disp, last, 1 );
  }
  (void)px;
  FD_TEST( cleared==*w0 );
  FD_TEST( !(double_cleared&(~0x21UL)) ); /* A and F */

  fd_rdisp_verify( disp, verify_scratch );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );

  last = fd_rdisp_get_next_ready( disp, tag( 10UL ) ); FD_TEST( last==t0[1] );               fd_rdisp_complete_txn( disp, last, 1 );
  *w0 = 0x2CUL;
  drain_all_ptxn( disp, tag( 10UL ), w0 ); FD_TEST( *w0==0UL );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 10UL ) ) );


  last = fd_rdisp_get_next_ready( disp, tag(  1UL ) ); FD_TEST( last==t1[0] );               fd_rdisp_complete_txn( disp, last, 1 );
  *w1=0x23UL;
  drain_all_ptxn( disp, tag( 1UL ), w1 ); FD_TEST( *w1==0UL ); /* add_pseudo_txn returns 0 immediately if block is not insert_ready */
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 1UL ) ) );

  last = fd_rdisp_get_next_ready( disp, tag( 11UL ) ); FD_TEST( last==t1[1] );               fd_rdisp_complete_txn( disp, last, 1 );
  *w1=0x25UL;
  drain_all_ptxn( disp, tag( 11UL ), w1 ); FD_TEST( *w1==0UL );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 11UL ) ) );


  last = fd_rdisp_get_next_ready( disp, tag( 2UL ) ); FD_TEST( last==t2[0] );               fd_rdisp_complete_txn( disp, last, 1 );
  *w2=0x23;
  drain_all_ptxn( disp, tag( 2UL ), w2 ); FD_TEST( *w2==0UL );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 2UL ) ) );

  test_extra_fallback_gate( disp, rng, 0UL );
  test_extra_fallback_gate( disp, rng, 3UL );

  /* add_writable on an insert-ready block reports whether this is the
     first write since the account's last pseudo-transaction. */
  fd_acct_addr_t acct_a[1]; memset( acct_a->b, 'A', 32UL );
  FD_TEST( -1==fd_rdisp_add_writable( disp, tag( 7UL ), acct_a ) ); /* unknown block */
  FD_TEST(  0==fd_rdisp_add_block( disp, tag( 0UL ), 1UL ) );
  FD_TEST(  1==fd_rdisp_add_writable( disp, tag( 0UL ), acct_a ) );
  FD_TEST(  0==fd_rdisp_add_writable( disp, tag( 0UL ), acct_a ) );
  ptxn = fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) );  FD_TEST( ptxn );
  fd_rdisp_pseudo_txn_to_addr( disp, ptxn, paddr );    FD_TEST( paddr->b[0]=='A' );
  FD_TEST( 0UL==fd_rdisp_add_pseudo_txn( disp, tag( 0UL ) ) );
  FD_TEST(  1==fd_rdisp_add_writable( disp, tag( 0UL ), acct_a ) );
  last = fd_rdisp_get_next_ready( disp, tag( 0UL ) ); FD_TEST( last==ptxn ); fd_rdisp_complete_txn( disp, last, 1 );
  *w = 0x1UL; /* A */
  FD_TEST( 0UL==drain_all_ptxn( disp, tag( 0UL ), w ) );
  FD_TEST(  0==fd_rdisp_remove_block( disp, tag( 0UL ) ) );
  fd_rdisp_verify( disp, verify_scratch );


  fd_rdisp_delete( fd_rdisp_leave( disp ) );

  test_acct_extra();
  test_clear_writable_set( rng );
  test_ready_pseudo_txn( rng );
  test_demote_resets_counts( rng );
  test_demote_resets_extra_gate( rng );

  FD_TEST( fd_rdisp_footprint( FD_RDISP_MAX_BLOCK_DEPTH, FD_RDISP_MAX_BLOCK_DEPTH, 0UL )<=TEST_FOOTPRINT && fd_rdisp_align()<=128UL ); /* if this fails, update the test */

  disp = fd_rdisp_join( fd_rdisp_new( footprint, FD_RDISP_MAX_BLOCK_DEPTH, FD_RDISP_MAX_BLOCK_DEPTH, 0UL, SEED ) );
  FD_TEST( disp );
  /* Fill block_depth, (remove one, add one) a bunch, then drain*/
  ulong txn_idx[ FD_RDISP_MAX_BLOCK_DEPTH*2UL ];
  for( ulong block=0UL; block<3UL*FD_RDISP_MAX_BLOCK_DEPTH; block++ ) {
    if( block>=FD_RDISP_MAX_BLOCK_DEPTH ) {
      ulong ablock = block-FD_RDISP_MAX_BLOCK_DEPTH;
      FD_TEST( txn_idx[ablock]==fd_rdisp_get_next_ready( disp, tag( ablock ) ) );
      fd_rdisp_complete_txn( disp, txn_idx[ablock], 1 );
      FD_TEST( 0==fd_rdisp_remove_block( disp, tag( ablock ) ) );
    }
    if( block<2UL*FD_RDISP_MAX_BLOCK_DEPTH ) {
      FD_TEST( 0==fd_rdisp_add_block( disp, tag( block ), 0UL ) );
      txn_idx[block] = add_txn( disp, rng, tag( block ), "", "A", 0 );
      FD_TEST( txn_idx[block] );
    }
  }

  fd_rdisp_delete( fd_rdisp_leave( disp ) );

  random_test( rng, rand_iters );

  /* test fd_rdisp_score over every integer part a block can reach.
     Pseudo-transactions count toward a block's inserted_cnt, so integer
     parts reach past the transaction limit.  Below 2^17 the score is
     the plain sum, bit for bit.  The pseudo-transaction fraction stays
     in its class as well, and below 2^14 it sorts behind the hottest
     transaction, see FD_RDISP_PTXN_SCORE. */
  ulong max_i = FD_MAX_TXN_PER_SLOT+2UL*FD_RDISP_MAX_WRITERS_PER_BLOCK;
  for( ulong i=0UL; i<max_i; i++ ) {
    float s = fd_rdisp_score( FD_RDISP_MAX_SCORE, (uint)i );
    FD_TEST( (float)i<=s && s<(float)(i+1UL) );
    if( i<(1UL<<17) ) FD_TEST( fd_float_eq( s, FD_RDISP_MAX_SCORE+(float)i ) );
    float p = fd_rdisp_score( FD_RDISP_PTXN_SCORE, (uint)i );
    FD_TEST( (float)i<=p && p<(float)(i+1UL) );
    if( i<(1UL<<14) ) FD_TEST( p>s );
  }
  /* At 2^14 the two fractions round to the same float, and at 2^16 the
     pseudo-transaction sum rounds up to the next integer and is
     clamped. */
  FD_TEST( fd_float_eq( fd_rdisp_score( FD_RDISP_PTXN_SCORE, 1U<<14 ), fd_rdisp_score( FD_RDISP_MAX_SCORE, 1U<<14 ) ) );
  FD_TEST( fd_float_eq( FD_RDISP_PTXN_SCORE+(float)(1U<<16), (float)((1U<<16)+1U) ) );
  FD_TEST( fd_rdisp_score( FD_RDISP_PTXN_SCORE, 1U<<16 )<(float)((1U<<16)+1U) );
  /* A mid fraction at the largest integer part is representable, so
     there is nothing to clamp. */
  FD_TEST( fd_float_eq( fd_rdisp_score( 0.5f, (uint)(max_i-1UL) ), 0.5f+(float)(max_i-1UL) ) );
  /* Just below and at 2^19 the plain sum rounds up to the next integer
     and the clamp returns the float just below it.  The float spacing
     is 2^-5 below 2^19 and 2^-4 from it. */
  FD_TEST( fd_float_eq( FD_RDISP_MAX_SCORE+(float)((1UL<<19)-1UL), (float)(1UL<<19)       ) );
  FD_TEST( fd_float_eq( FD_RDISP_MAX_SCORE+(float)(1UL<<19),       (float)((1UL<<19)+1UL) ) );
  FD_TEST( fd_float_eq( fd_rdisp_score( FD_RDISP_MAX_SCORE, (uint)((1UL<<19)-1UL) ), 524287.96875f ) );
  FD_TEST( fd_float_eq( fd_rdisp_score( FD_RDISP_MAX_SCORE, (uint)(1UL<<19)       ), 524288.9375f  ) );

  fd_rng_delete( fd_rng_leave( rng ) );

  free( footprint );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
