#include "test_failover_tls.h"
#include "../../util/fd_util.h"
#include "../../util/sanitize/fd_fuzz.h"

#include <stdlib.h>

int
LLVMFuzzerInitialize( int *    argc,
                      char *** argv ) {
  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );
  fd_boot( argc, argv );
  atexit( fd_halt );
  fd_log_level_core_set( 3 );
  return 0;
}

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         data_sz ) {
  static fd_failover_tls_ctx_t const configs[] = {
    { .tls={ .alpn=ALPN_V2, .alpn_sz=sizeof(ALPN_V2)-1UL }, .ready=1 },
    { .tls={ .alpn=ALPN_V1, .alpn_sz=sizeof(ALPN_V1)-1UL }, .ready=1 }
  };
  ushort version = USHORT_MAX;
  int err = fd_failover_tls_negotiate( &configs[1], data, data_sz, &version );
  FD_TEST( version==(err ? 0U : FD_FAILOVER_VERSION_V1) );

  if( !data_sz ) return 0;
  int local_v1 = !!(data[0] & 1U);
  int ed25519  = !!(data[0] & 2U);
  fd_failover_tls_ctx_t ctx[1];
  fd_memcpy( ctx, &configs[local_v1], sizeof(*ctx) );

  uchar alpn[ FD_FAILOVER_CLIENT_HELLO_MAX ];
  ulong alpn_sz = 0UL;
  int   peer_v1 = 0;
  for( ulong idx=1UL; idx<data_sz; idx++ ) {
    uchar id = data[idx];
    if( id<2U ) {
      char const * name = id ? ALPN_V2 : ALPN_V1;
      ulong sz = 1UL+(uchar)name[0];
      if( sz>sizeof(alpn)-alpn_sz ) break;
      fd_memcpy( alpn+alpn_sz, name, sz );
      alpn_sz += sz;
      peer_v1 |= !id;
    } else {
      if( 1UL+id>sizeof(alpn)-alpn_sz ) break;
      alpn[alpn_sz++] = id;
      fd_memset( alpn+alpn_sz, 'x', id );
      alpn_sz += id;
    }
  }

  uchar record[ FD_FAILOVER_ADMISSION_MAX ];
  ulong record_sz = test_client_hello( record, sizeof(record), alpn, alpn_sz, ed25519 );
  ulong truncated_sz = data_sz % record_sz;
  version = USHORT_MAX;
  FD_TEST( fd_failover_tls_negotiate( ctx, record, truncated_sz, &version )==FD_FAILOVER_HELLO_ERR_TLS_PARSE );
  FD_TEST( !version );

  int expected = FD_FAILOVER_HELLO_OK;
  if( record_sz>sizeof(fd_tlsrec_hdr_t)+FD_FAILOVER_CLIENT_HELLO_MAX ) expected = FD_FAILOVER_HELLO_ERR_TLS_PARSE;
  else if( !local_v1 || !peer_v1 )                                     expected = FD_FAILOVER_HELLO_ERR_VERSION;
  else if( !ed25519 )                                                  expected = FD_FAILOVER_HELLO_ERR_TLS_SIG;

  version = USHORT_MAX;
  FD_TEST( fd_failover_tls_negotiate( ctx, record, record_sz, &version )==expected );
  FD_TEST( version==(expected ? 0U : FD_FAILOVER_VERSION_V1) );
  FD_TEST( fd_memeq( ctx, &configs[local_v1], sizeof(*ctx) ) );
  ctx->min_auth = FD_FAILOVER_AUTH_ED25519;
  ushort pinned = USHORT_MAX;
  FD_TEST( fd_failover_tls_negotiate( ctx, record, record_sz, &pinned )==expected );
  FD_TEST( pinned==version );
  ctx->min_auth = USHORT_MAX;
  pinned = USHORT_MAX;
  int mismatch = record_sz>sizeof(fd_tlsrec_hdr_t)+FD_FAILOVER_CLIENT_HELLO_MAX ? FD_FAILOVER_HELLO_ERR_TLS_PARSE : FD_FAILOVER_HELLO_ERR_VERSION;
  FD_TEST( fd_failover_tls_negotiate( ctx, record, record_sz, &pinned )==mismatch && !pinned );
  if( !expected ) {
    FD_FUZZ_MUST_BE_COVERED;
    FD_TEST( fd_failover_version_supported( version ) );
  }
  return 0;
}
