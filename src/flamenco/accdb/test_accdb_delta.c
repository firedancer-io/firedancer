#include "fd_accdb_delta.h"
#include "../../util/fd_util.h"

static void
check_block( ulong const * bits,
             uchar const * states,
             ulong         base ) {
  for( int deleted=0; deleted<2; deleted++ ) {
    uint  out[ FD_ACCDB_DELTA_BLOCK ];
    ulong cnt = fd_accdb_delta_scan( bits, base, deleted, out );
    ulong j   = 0UL;
    for( ulong i=base; i<base+FD_ACCDB_DELTA_BLOCK; i++ ) {
      FD_TEST( fd_accdb_delta_get( bits, (uint)i )==states[ i ] );
      if( deleted ? states[ i ]==FD_ACCDB_DELTA_DELETED : !!states[ i ] ) {
        FD_TEST( j<cnt && out[ j ]==i );
        j++;
      }
    }
    FD_TEST( j==cnt );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  FD_TEST( fd_accdb_delta_word_cnt( 0UL )==0UL );
  FD_TEST( fd_accdb_delta_word_cnt( 1UL )==8UL );
  FD_TEST( fd_accdb_delta_word_cnt( 256UL )==8UL );
  FD_TEST( fd_accdb_delta_word_cnt( 257UL )==16UL );
  FD_TEST( fd_accdb_delta_word_cnt( UINT_MAX )==(1UL<<27) );

  ulong bits[ 16 ] __attribute__((aligned(FD_ACCDB_DELTA_ALIGN))) = {0};
  uchar states[ 512 ] = {0};

  /* Exercise each lane in isolation, including the top bit of each word. */
  for( uint i=31U; i<256U; i+=32U ) {
    states[ i ] = FD_ACCDB_DELTA_DELETED;
    fd_accdb_delta_set( bits, i, states[ i ] );
    check_block( bits, states, 0UL );
    states[ i ] = FD_ACCDB_DELTA_UNCHANGED;
    fd_accdb_delta_set( bits, i, states[ i ] );
  }

  /* Every combination of four adjacent states, including dense blocks. */
  for( uint pattern=0U; pattern<256U; pattern++ ) {
    for( uint i=0U; i<256U; i++ ) {
      states[ i ] = (uchar)((pattern>>(2U*(i&3U)))&3U);
      fd_accdb_delta_set( bits, i, states[ i ] );
    }
    check_block( bits, states, 0UL );
  }

  /* Leave the last five indices as padding. */
  for( ulong i=0UL; i<10000UL; i++ ) {
    ulong h   = fd_ulong_hash( i );
    uint  idx = (uint)(h%507UL);
    states[ idx ] = (uchar)(h>>62);
    fd_accdb_delta_set( bits, idx, states[ idx ] );
    check_block( bits, states, idx & ~255UL );
  }
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
