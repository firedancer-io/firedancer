#include "fd_mldsa44.h"

FD_STATIC_ASSERT( FD_MLDSA44_SUCCESS   == 0, unit_test );
FD_STATIC_ASSERT( FD_MLDSA44_ERR_SIG   ==-1, unit_test );
FD_STATIC_ASSERT( FD_MLDSA44_ERR_PUBKEY==-2, unit_test );
FD_STATIC_ASSERT( FD_MLDSA44_ERR_MSG   ==-3, unit_test );

FD_STATIC_ASSERT( FD_MLDSA44_PUBKEY_SZ ==1312UL, unit_test );
FD_STATIC_ASSERT( FD_MLDSA44_SIG_SZ    ==2420UL, unit_test );
FD_STATIC_ASSERT( FD_MLDSA44_CTX_SZ_MAX== 255UL, unit_test );

static uchar sig       [ FD_MLDSA44_SIG_SZ    ];
static uchar public_key[ FD_MLDSA44_PUBKEY_SZ ];

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  uchar msg[ 32 ] = { 1 };
  uchar ctx[ 32 ] = { 2 };

  /* FIXME: replace with FIPS 204 known answer tests once
     fd_mldsa44_verify is implemented. */
  FD_TEST( fd_mldsa44_verify( msg, sizeof(msg), sig, public_key, ctx, sizeof(ctx) )==FD_MLDSA44_SUCCESS );
  FD_TEST( fd_mldsa44_verify( NULL, 0UL,        sig, public_key, NULL, 0UL        )==FD_MLDSA44_SUCCESS );

  FD_TEST( !strcmp( fd_mldsa44_strerror( FD_MLDSA44_SUCCESS    ), "success"        ) );
  FD_TEST( !strcmp( fd_mldsa44_strerror( FD_MLDSA44_ERR_SIG    ), "bad signature"  ) );
  FD_TEST( !strcmp( fd_mldsa44_strerror( FD_MLDSA44_ERR_PUBKEY ), "bad public key" ) );
  FD_TEST( !strcmp( fd_mldsa44_strerror( FD_MLDSA44_ERR_MSG    ), "bad message"    ) );
  FD_TEST( !strcmp( fd_mldsa44_strerror( 1                     ), "unknown"        ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
