#ifndef HEADER_fd_src_discof_failover_test_failover_tls_h
#define HEADER_fd_src_discof_failover_test_failover_tls_h

#include "fd_failover_tls.h"
#include "../../waltz/tls/fd_tls_proto.h"

#define ALPN_V1 "\x17" "fd-failover/on-demand/1"
#define ALPN_V2 "\x07" "fd-fo/2"
#define ALPN_V3 "\x07" "fd-fo/3"
#define ALPN_V4 "\x07" "fd-fo/4"

#define V1_CLIENT_HELLO_MAX (1792UL)
#define V1_ADMISSION_MAX    (2048UL)

static inline void
check_client_offer( fd_tls_client_hello_t * hello,
                    uchar const *           record,
                    ulong                   record_sz,
                    uchar const *           alpn,
                    ulong                   alpn_sz ) {
  ulong header_sz = sizeof(fd_tlsrec_hdr_t)+sizeof(fd_tls_msg_hdr_t);
  FD_TEST( record_sz>header_sz && record_sz<=sizeof(fd_tlsrec_hdr_t)+V1_CLIENT_HELLO_MAX );
  ulong body_sz = record_sz-header_sz;
  FD_TEST( fd_tls_decode_client_hello( hello, record+header_sz, body_sz )==(long)body_sz );
  FD_TEST( hello->alpn.bufsz==alpn_sz && fd_memeq( hello->alpn.buf, alpn, alpn_sz ) );
}

static inline ulong
test_client_hello( uchar *       record,
                   ulong         record_max,
                   uchar const * alpn,
                   ulong         alpn_sz,
                   int           ed25519 ) {
  fd_tls_client_hello_t hello = {
    .signature_algorithms = { .ed25519=!!ed25519, .ecdsa_secp256r1_sha256=1 },
    .alpn = { .buf=alpn, .bufsz=alpn_sz }
  };
  ulong header_sz = sizeof(fd_tlsrec_hdr_t)+sizeof(fd_tls_msg_hdr_t);
  FD_TEST( record_max>=header_sz );
  long body_sz = fd_tls_encode_client_hello( &hello, record+header_sz, record_max-header_sz );
  FD_TEST( body_sz>0L );
  fd_tls_msg_hdr_t msg = { .type=FD_TLS_MSG_CLIENT_HELLO, .sz=fd_uint_to_tls_u24( (uint)body_sz ) };
  fd_tlsrec_hdr_t hdr = { .content_type=FD_TLS_REC_HANDSHAKE, .legacy_record_version=FD_TLS_VERSION_TLS12,
                          .length=(ushort)(sizeof(msg)+(ulong)body_sz) };
  fd_tlsrec_hdr_bswap( &hdr );
  fd_memcpy( record, &hdr, sizeof(hdr) );
  FD_TEST( fd_tls_encode_msg_hdr( &msg, record+sizeof(hdr), sizeof(msg) )==(long)sizeof(msg) );
  return header_sz+(ulong)body_sz;
}

#endif
