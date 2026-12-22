#include "fd_tls.h"
#include "../../util/sanitize/fd_msan.h"
#include "fd_tls_proto.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/ed25519/fd_x25519.h"
#include "../../ballet/hmac/fd_hmac.h"
#include "../../ballet/mlkem/fd_mlkem768.h"
#include "../../ballet/secp256r1/fd_secp256r1.h"
#include "../../ballet/x509/fd_x509.h"
#include "../../ballet/x509/fd_x509_verify.h"

/* Pre-generated keys */

char const fd_tls13_cli_sign_prefix[ 98 ] =
  "                                "  /* 32 spaces */
  "                                "  /* 32 spaces */
  "TLS 1.3, client CertificateVerify";

char const fd_tls13_srv_sign_prefix[ 98 ] =
  "                                "  /* 32 spaces */
  "                                "  /* 32 spaces */
  "TLS 1.3, server CertificateVerify";

//uchar empty_hash[ 32 ];
//fd_sha256_hash( empty_hash, NULL, 0UL );
static uchar const empty_hash[ 32 ] =
  { 0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
    0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
    0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55 };

//static uchar const psk[ 32 ] = {0};
//uchar early_secret[ 32 ];
//fd_hmac_sha256( /* data */ psk, 32UL,
//                /* salt */ NULL, 0UL,
//                early_secret );
//static uchar const early_secret[ 32 ] =
//  { 0x33, 0xad, 0x0a, 0x1c, 0x60, 0x7e, 0xc0, 0x3b,
//    0x09, 0xe6, 0xcd, 0x98, 0x93, 0x68, 0x0c, 0xe2,
//    0x10, 0xad, 0xf3, 0x00, 0xaa, 0x1f, 0x26, 0x60,
//    0xe1, 0xb2, 0x2e, 0x10, 0xf1, 0x70, 0xf9, 0x2a };

//uchar handshake_derived[ 32 ];
//fd_tls_hkdf_expand_label( handshake_derived,
//                          early_secret,
//                          "derived",   7UL,
//                          empty_hash, 32UL );
static uchar const handshake_derived[ 32 ] =
  { 0x6f, 0x26, 0x15, 0xa1, 0x08, 0xc7, 0x02, 0xc5,
    0x67, 0x8f, 0x54, 0xfc, 0x9d, 0xba, 0xb6, 0x97,
    0x16, 0xc0, 0x76, 0x18, 0x9c, 0x48, 0x25, 0x0c,
    0xeb, 0xea, 0xc3, 0x57, 0x6c, 0x36, 0x11, 0xba };

/* fd_tls_t boilerplate */

ulong
fd_tls_align( void ) {
  return alignof(fd_tls_t);
}

ulong
fd_tls_footprint( void ) {
  return sizeof(fd_tls_t);
}

void *
fd_tls_new( void * mem ) {

  if( FD_UNLIKELY( !mem ) ) {
    FD_LOG_WARNING(( "NULL mem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)mem, fd_tls_align() ) ) ) {
    FD_LOG_WARNING(( "unaligned mem" ));
    return NULL;
  }

  ulong fp = fd_tls_footprint();
  memset( mem, 0, fp );
  return mem;
}

fd_tls_t *
fd_tls_join( void * mem ) {
  return (fd_tls_t *)mem;
}

void *
fd_tls_leave( fd_tls_t * server ) {
  return (void *)server;
}

void *
fd_tls_delete( void * mem ) {
  return mem;
}

/* TODO create internal state machine and integrate Tango for
        accelerating cryptographic computations (e.g. FPGA sigverify) */

fd_tls_estate_srv_t *
fd_tls_estate_srv_new( void * mem ) {

  fd_tls_estate_srv_t * hs = mem;

  memset( hs, 0, sizeof(fd_tls_estate_srv_t) );
  hs->base.state  = FD_TLS_HS_START;
  hs->base.server = 1;

  return hs;
}

fd_tls_estate_cli_t *
fd_tls_estate_cli_new( void * mem ) {

  fd_tls_estate_cli_t * hs = mem;

  memset( hs, 0, sizeof(fd_tls_estate_cli_t) );
  hs->base.state = FD_TLS_HS_START;

  return hs;
}

static void
fd_tls_clear_secret( uchar (*secret)[ 32 ] ) {
  fd_memzero_explicit( *secret, 32UL );
}

void *
fd_tls_hkdf_expand_label( uchar *       out,
                          ulong         out_sz,
                          uchar const   secret[ 32 ],
                          char const *  label,
                          ulong         label_sz,
                          uchar const * context,
                          ulong         context_sz ) {

# define LABEL_BUFSZ (64UL)
  FD_TEST( label_sz  <=LABEL_BUFSZ );
  FD_TEST( context_sz<=LABEL_BUFSZ );
  FD_TEST( out_sz    <=32UL        );

  /* Create HKDF info */
  uchar info[ 2+1+6+LABEL_BUFSZ+1+LABEL_BUFSZ+1 ];
  ulong info_sz = 0UL;

  /* Length of hash output */
  info[0]=0; info[1]=(uchar)out_sz;
  info_sz += 2UL;

  /* Length prefix of label */
  info[ info_sz ] = (uchar)( 6UL + label_sz );
  info_sz += 1UL;

  /* Label */
  memcpy( info+info_sz, "tls13 ", 6UL );
  info_sz += 6UL;
  memcpy( info+info_sz, label, label_sz );
  info_sz += label_sz;

  /* Length prefix of context */
  info[ info_sz ] = (uchar)( context_sz );
  info_sz += 1UL;

  /* Context */
  fd_memcpy( info+info_sz, context, context_sz );
  info_sz += context_sz;

  /* HKDF-Expand suffix */
  info[ info_sz ] = 0x01;
  info_sz += 1UL;

  /* Compute result of HKDF-Expand-Label */
  uchar hash[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_msan_unpoison( info, info_sz );
  fd_hmac_sha256( info, info_sz, secret, 32UL, hash );
  fd_memcpy( out, hash, out_sz );
  return out;
# undef LABEL_BUFSZ
}

static void
fd_tls_clear_ikm( uchar (*ikm)[ 64 ] ) {
  fd_memzero_explicit( *ikm, 64UL );
}

static int
fd_tls_has_alpn( uchar const * list,
                 ulong const   list_sz,
                 uchar const * target,
                 ulong const   target_sz ) {
  if( FD_UNLIKELY( target_sz<=1UL ) ) return 0;

  uchar const * list_end = list + list_sz;
  while( list < list_end ) {
    ulong ele_sz = list[0];
    list += 1UL;
    uchar const * ele = list;
    if( FD_UNLIKELY( (long)ele_sz > list_end-list ) ) return -1;
    list += ele_sz;

    if( ele_sz==target_sz-1UL )
      if( 0==memcmp( ele, target+1UL, ele_sz ) )
        return 1;
  }
  return 0;
}

/* fd_tls_alert is a convenience function for setting a handshake
   failure alert and reason code. */

static inline long __attribute__((warn_unused_result))
fd_tls_alert( fd_tls_estate_base_t * hs,
              uint                   alert,
              ushort                 reason ) { /* hint if not yet set */
  hs->state = FD_TLS_HS_FAIL;
  if( !hs->reason ) hs->reason = reason;
  return -(long)alert;
}

/* fd_tls_send_cert_verify generates and sends a CertificateVerify
   message.  Returns 0L on success and negated TLS alert number on
   failure.  this is the local client or server object.  hs is the
   local handshake object.  transcript is the hash state immediately
   preceding the CertificateVerify (where last entry is Certificate).
   is_client is 1 if the local role is a client, 0 otherwise. */

static long
fd_tls_send_cert_verify( fd_tls_t const *       this,
                         fd_tls_estate_base_t * hs,
                         fd_sha256_t *          transcript,
                         int                    is_client ) {

  /* Export current transcript hash
     And create message to be signed */

  uchar sign_msg[ FD_TLS_CV_SIGN_SZ ];
  fd_memcpy( sign_msg,
             is_client ? fd_tls13_cli_sign_prefix : fd_tls13_srv_sign_prefix,
             98UL );

  fd_sha256_t transcript_clone = *transcript;
  fd_sha256_fini( &transcript_clone, sign_msg+98 );

  /* Sign certificate */

  uchar cert_verify_sig[ FD_ED25519_SIG_SZ ];
  fd_tls_sign( &this->sign, cert_verify_sig, sign_msg );

  /* Create CertificateVerify message */

# define MSG_BUFSZ (512UL)
  uchar msg_buf[ MSG_BUFSZ ];

  ulong cv_sz;

  do {
    uchar *       wire     = msg_buf;
    uchar * const wire_end = msg_buf + MSG_BUFSZ;

    /* Leave space for message header */

    void * hdr_ptr = wire;
    wire += sizeof(fd_tls_msg_hdr_t);
    fd_tls_msg_hdr_t hdr = { .type = FD_TLS_MSG_CERT_VERIFY };

    /* Construct CertificateVerify */

    fd_tls_cert_verify_t cv = {
      .algorithm = FD_TLS_SIGNATURE_ED25519,
      .signature_len = 64,
    };
    fd_memcpy( cv.signature, cert_verify_sig, FD_ED25519_SIG_SZ );

    /* Encode CertificateVerify */

    long encode_res = fd_tls_encode_cert_verify( &cv, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( encode_res<0L ) )
      return fd_tls_alert( hs, (uint)(-encode_res), FD_TLS_REASON_CV_ENCODE );
    wire += (ulong)encode_res;

    hdr.sz = fd_uint_to_tls_u24( (uint)encode_res );
    fd_tls_encode_msg_hdr( &hdr, hdr_ptr, sizeof(fd_tls_msg_hdr_t) );
    cv_sz = (ulong)(wire - msg_buf);
  } while(0);

  /* Send CertificateVerify message */

  if( FD_UNLIKELY( !this->sendmsg_fn(
        hs,
        msg_buf, cv_sz,
        FD_TLS_LEVEL_HANDSHAKE,
        /* flush */ 0 ) ) )
    return fd_tls_alert( hs, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

  /* Record CertificateVerify in transcript hash */

  fd_sha256_append( transcript, msg_buf, cv_sz );

# undef MSG_BUFSZ
  return 0L;
}

FD_STATIC_ASSERT( FD_TLS_X25519MLKEM768_CLIENT_SHARE_SZ==FD_MLKEM768_PUBKEY_SZ    +32UL, layout );
FD_STATIC_ASSERT( FD_TLS_X25519MLKEM768_SERVER_SHARE_SZ==FD_MLKEM768_CIPHERTEXT_SZ+32UL, layout );

/* fd_tls_{server,client}_kex derive the shared secret given the peer's
   key share.  Uses X25519MLKEM768 if peer->x25519mlkem768 is present,
   X25519 otherwise.  Writes the input key material for the handshake
   secret to ikm and its size to *ikm_sz.  Returns 0L on success and
   negated TLS alert number on failure.  fd_tls_server_kex writes the
   X25519MLKEM768 key share to send to hybrid_share. */

static long
fd_tls_server_kex( fd_tls_t const *           server,
                   fd_tls_estate_srv_t *      hs,
                   fd_tls_key_share_t const * peer,
                   uchar                      hybrid_share[ FD_TLS_X25519MLKEM768_SERVER_SHARE_SZ ],
                   uchar                      ikm[ 64 ],
                   ulong *                    ikm_sz ) {
  uchar const * x25519_peer = peer->x25519;
  uchar *       x25519_ikm  = ikm;

  if( peer->x25519mlkem768.buf ) {
    uchar entropy[ FD_MLKEM768_ENTROPY_SZ ] __attribute__((cleanup(fd_tls_clear_secret)));
    fd_chacha_rng_read32( server->rng, entropy );
    if( FD_UNLIKELY( !fd_mlkem768_encaps( hybrid_share, ikm, peer->x25519mlkem768.buf, entropy ) ) )
      return fd_tls_alert( &hs->base, FD_TLS_ALERT_ILLEGAL_PARAMETER, FD_TLS_REASON_MLKEM_FAIL );
    fd_memcpy( hybrid_share+FD_MLKEM768_CIPHERTEXT_SZ, server->kex_public_key, 32UL );
    x25519_peer = (uchar const *)peer->x25519mlkem768.buf + FD_MLKEM768_PUBKEY_SZ;
    x25519_ikm  = ikm + FD_MLKEM768_SECRET_SZ;
  }

  if( FD_UNLIKELY( !fd_x25519_exchange( x25519_ikm, server->kex_private_key, x25519_peer ) ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_X25519_FAIL );
  *ikm_sz = (ulong)( x25519_ikm - ikm ) + 32UL;
  return 0L;
}

static long
fd_tls_client_kex( fd_tls_t const *           client,
                   fd_tls_estate_cli_t *      hs,
                   fd_tls_key_share_t const * peer,
                   uchar                      ikm[ 64 ],
                   ulong *                    ikm_sz ) {
  uchar const * x25519_peer = peer->x25519;
  uchar *       x25519_ikm  = ikm;

  if( peer->x25519mlkem768.buf ) {
    if( FD_UNLIKELY( client->x25519_only ) )
      return fd_tls_alert( &hs->base, FD_TLS_ALERT_ILLEGAL_PARAMETER, FD_TLS_REASON_SH_PARSE );
    uchar public_key [ FD_MLKEM768_PUBKEY_SZ  ];
    uchar private_key[ FD_MLKEM768_PRIVKEY_SZ ];
    fd_mlkem768_keygen( public_key, private_key, hs->mlkem_seed );
    fd_mlkem768_decaps( ikm, peer->x25519mlkem768.buf, private_key );
    fd_memzero_explicit( private_key, sizeof(private_key) );
    x25519_peer = (uchar const *)peer->x25519mlkem768.buf + FD_MLKEM768_CIPHERTEXT_SZ;
    x25519_ikm  = ikm + FD_MLKEM768_SECRET_SZ;
  }
  fd_memzero_explicit( hs->mlkem_seed, sizeof(hs->mlkem_seed) );

  if( FD_UNLIKELY( !fd_x25519_exchange( x25519_ikm, client->kex_private_key, x25519_peer ) ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_X25519_FAIL );
  *ikm_sz = (ulong)( x25519_ikm - ikm ) + 32UL;
  return 0L;
}

static long fd_tls_server_hs_start           ( fd_tls_t const *, fd_tls_estate_srv_t *, uchar const *, ulong, uint );
static long fd_tls_server_hs_wait_cert       ( fd_tls_t const *, fd_tls_estate_srv_t *, uchar const *, ulong, uint );
static long fd_tls_server_hs_wait_cert_verify( fd_tls_t const *, fd_tls_estate_srv_t *, uchar const *, ulong, uint );
static long fd_tls_server_hs_wait_finished   ( fd_tls_t const *, fd_tls_estate_srv_t *, uchar const *, ulong, uint );

long
fd_tls_server_handshake( fd_tls_t const *      server,
                         fd_tls_estate_srv_t * handshake,
                         void const *          msg,
                         ulong                 msg_sz,
                         uint                  encryption_level ) {
  switch( handshake->base.state ) {
  case FD_TLS_HS_START:
    return fd_tls_server_hs_start           ( server, handshake, msg, msg_sz, encryption_level );
  case FD_TLS_HS_WAIT_CERT:
    return fd_tls_server_hs_wait_cert       ( server, handshake, msg, msg_sz, encryption_level );
  case FD_TLS_HS_WAIT_CV:
    return fd_tls_server_hs_wait_cert_verify( server, handshake, msg, msg_sz, encryption_level );
  case FD_TLS_HS_WAIT_FINISHED:
    return fd_tls_server_hs_wait_finished   ( server, handshake, msg, msg_sz, encryption_level );
  default:
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_ILLEGAL_STATE );
  }
}

static long
fd_tls_server_hs_retry( fd_tls_t const *              server,
                        fd_tls_estate_srv_t *         handshake,
                        fd_tls_client_hello_t const * ch,
                        uchar const                   ch1_hash[32] ) {

  int hybrid = ch->supported_groups.x25519mlkem768;

  if( FD_UNLIKELY( handshake->hello_retry ) ) {
    /* Already retried but still no usable key share */
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_ILLEGAL_PARAMETER, FD_TLS_REASON_CH_RETRY_KS );
  }
  handshake->hello_retry        = 1;
  handshake->hello_retry_hybrid = !!hybrid;

  /* Message buffer */
# define MSG_BUFSZ 512UL
  uchar msg_buf[ MSG_BUFSZ ];

  /* Transcript hasher (RetryHelloRequest variation)
     https://datatracker.ietf.org/doc/html/rfc8446#section-4.4.1 */
  fd_sha256_t transcript; fd_sha256_init( &transcript );
  uchar const transcript_prefix[] = { 254, 0x00, 0x00, 32 };
  fd_sha256_append( &transcript, transcript_prefix, sizeof(transcript_prefix) );
  fd_sha256_append( &transcript, ch1_hash, 32 );

  /* Create HelloRetryRequest message */

  ulong server_hello_sz;

  do {
    uchar *       wire     = msg_buf;
    uchar * const wire_end = msg_buf + MSG_BUFSZ;

    /* Leave space for message header */

    void * hdr_ptr = wire;
    wire += sizeof(fd_tls_msg_hdr_t);
    fd_tls_msg_hdr_t hdr = { .type = FD_TLS_MSG_SERVER_HELLO };

    /* Construct server hello */

    fd_tls_server_hello_t sh = {
      .cipher_suite = FD_TLS_CIPHER_SUITE_AES_128_GCM_SHA256,
      .session_id   = ch->session_id,
    };

    /* Encode server hello */

    ushort group      = hybrid ? FD_TLS_GROUP_X25519MLKEM768 : FD_TLS_GROUP_X25519;
    long   encode_res = fd_tls_encode_hello_retry_request( &sh, group, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( encode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-encode_res), FD_TLS_REASON_SH_ENCODE );
    wire += (ulong)encode_res;

    hdr.sz = fd_uint_to_tls_u24( (uint)encode_res );
    fd_tls_encode_msg_hdr( &hdr, hdr_ptr, sizeof(fd_tls_msg_hdr_t) );
    server_hello_sz = (ulong)(wire - msg_buf);
  } while(0);

  /* Call back with HelloRetryRequest */

  if( FD_UNLIKELY( !server->sendmsg_fn(
        handshake,
        msg_buf, server_hello_sz,
        FD_TLS_LEVEL_INITIAL,
        /* flush */ 1 ) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

  /* Record HelloRetryRequest in transcript hash */

  fd_sha256_append( &transcript, msg_buf, server_hello_sz );

  /* Finish up ********************************************************/

  /* Store transcript hash state */

  fd_tls_transcript_store( &handshake->transcript, &transcript );

  /* Done */

  handshake->base.state = FD_TLS_HS_START;

# undef MSG_BUFSZ
  return (long)0L;
}

/* fd_tls_server_hs_start is invoked in response to the initial
   ClientHello.  We send back several messages in response, including
   - the ServerHello, completing cryptographic negotiation
   - EncryptedExtensions, for further handshake data
   - Finished, completing the server's handshake message sequence */

static long
fd_tls_server_hs_start( fd_tls_t const *      const server,
                        fd_tls_estate_srv_t * const handshake,
                        uchar const *         const record,
                        ulong                       record_sz,
                        uint                        encryption_level ) {

  /* Request QUIC transport params */
  uchar quic_tp[ FD_TLS_EXT_QUIC_PARAMS_SZ_MAX ];
  long  quic_tp_sz = -1L;
  if( server->quic )
    quic_tp_sz = (long)server->quic_tp_self_fn( handshake, quic_tp, FD_TLS_EXT_QUIC_PARAMS_SZ_MAX );
  if( FD_UNLIKELY( quic_tp_sz > (long)FD_TLS_EXT_QUIC_PARAMS_SZ_MAX ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_QUIC_TP_OVERSZ );

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_INITIAL ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  if( FD_UNLIKELY( !server->cert_x509_sz ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_NO_X509 );

# define MSG_BUFSZ (1280UL)
  FD_STATIC_ASSERT( MSG_BUFSZ>=FD_TLS_SERVER_CERT_MSG_SZ_MAX, layout );
  uchar msg_buf[ MSG_BUFSZ ];

  /* Transcript hasher */
  fd_sha256_t transcript;
  if( handshake->hello_retry ) {
    fd_tls_transcript_load( &handshake->transcript, &transcript );
  } else {
    fd_sha256_init( &transcript );
  }

  /* Read client hello ************************************************/

  fd_tls_client_hello_t ch = {0};

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CH_PARSE );
    wire += (ulong)decode_res;

    if( FD_UNLIKELY( msg_hdr.type != FD_TLS_MSG_CLIENT_HELLO ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_CH_EXPECTED );

    ulong msg_sz = fd_tls_u24_to_uint( msg_hdr.sz );
    if( FD_UNLIKELY( msg_sz > (ulong)(wire_end-wire) ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CH_PARSE );

    /* Decode Client Hello */

    decode_res = fd_tls_decode_client_hello( &ch, wire, msg_sz );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-decode_res), FD_TLS_REASON_CH_PARSE );
    if( FD_UNLIKELY( (ulong)decode_res != msg_sz ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CH_PARSE );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  /* Check for cryptographic compatibility */

  if( FD_UNLIKELY( !ch.supported_versions.tls13 ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_PROTOCOL_VERSION, FD_TLS_REASON_CH_NEG_VER );
  /* RFC 8446 Section 9.2: these extensions are mandatory for our
     certificate-based key exchange.  An empty key_share permits HRR. */
  if( FD_UNLIKELY( !ch.has_supported_groups || !ch.has_key_share ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_MISSING_EXTENSION, FD_TLS_REASON_CH_NEG_KX );
  if( FD_UNLIKELY( !ch.has_signature_algorithms ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_MISSING_EXTENSION, FD_TLS_REASON_CH_NEG_SIG );
  if( server->x25519_only ) ch.supported_groups.x25519mlkem768 = 0;
  if( FD_UNLIKELY( !ch.supported_groups.x25519 && !ch.supported_groups.x25519mlkem768 ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_CH_NEG_KX );
  if( FD_UNLIKELY( !ch.signature_algorithms.ed25519 ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_CH_NEG_SIG );
  if( FD_UNLIKELY( !ch.cipher_suites.aes_128_gcm_sha256 ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_CH_NEG_CIPHER );

  /* Remember client random for SSLKEYLOGFILE */
  fd_memcpy( handshake->base.client_random, ch.random, 32UL );

  /* Detect QUIC */

  if( server->quic ) {
    if( FD_UNLIKELY( ch.session_id.bufsz ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_ILLEGAL_PARAMETER, FD_TLS_REASON_CH_SESSION_ID );
    /* QUIC transport parameters are mandatory in QUIC mode */
    if( FD_UNLIKELY( !ch.quic_tp.buf ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_MISSING_EXTENSION, FD_TLS_REASON_CH_NO_QUIC );

    /* Inform user of peer's QUIC transport parameters */
    server->quic_tp_peer_fn( handshake, ch.quic_tp.buf, ch.quic_tp.bufsz );
  } else if( FD_UNLIKELY( ch.quic_tp.buf ) ) {
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNSUPPORTED_EXTENSION, FD_TLS_REASON_CH_PARSE );
  }

  /* Reject connection if ALPN not advertised */

  if( server->alpn[0] ) {
    if( FD_UNLIKELY( !ch.alpn.bufsz ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_NO_APPLICATION_PROTOCOL, FD_TLS_REASON_NO_ALPN );
    int ok = fd_tls_has_alpn( ch.alpn.buf, ch.alpn.bufsz, server->alpn, server->alpn_sz );
    if( FD_UNLIKELY( ok==-1 ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_ALPN_PARSE );
    if( FD_UNLIKELY( ok==0 ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_NO_APPLICATION_PROTOCOL, FD_TLS_REASON_ALPN_NEG );
  }

  /* Record client hello in transcript hash */

  fd_sha256_append( &transcript, record, read_sz );

  /* Select key exchange group, preferring X25519MLKEM768.  After a
     HelloRetryRequest, only the requested group is acceptable. */

  int offer_hybrid = ch.supported_groups.x25519mlkem768 && ch.key_share.x25519mlkem768.buf;
  int offer_x25519 = ch.supported_groups.x25519         && ch.key_share.has_x25519;
  if( handshake->hello_retry ) {
    offer_hybrid &=  handshake->hello_retry_hybrid;
    offer_x25519 &= !handshake->hello_retry_hybrid;
  }
  if( !offer_hybrid ) ch.key_share.x25519mlkem768 = (fd_tls_ext_opaque_t){0};

  /* Retry if key share is missing */

  if( !offer_hybrid && !offer_x25519 ) {
    uchar ch1_hash[ 32 ];
    fd_sha256_fini( &transcript, ch1_hash );
    long rc = fd_tls_server_hs_retry( server, handshake, &ch, ch1_hash );
    /**/ rc = fd_long_if( rc>=0, (long)read_sz, rc );
    return rc;
  }

  uchar hybrid_share[ FD_TLS_X25519MLKEM768_SERVER_SHARE_SZ ];
  uchar ikm[ 64 ] __attribute__((cleanup(fd_tls_clear_ikm)));
  ulong ikm_sz = 0UL;
  long  kex_res = fd_tls_server_kex( server, handshake, &ch.key_share, hybrid_share, ikm, &ikm_sz );
  if( FD_UNLIKELY( kex_res<0L ) ) return kex_res;

  /* Respond with server hello ****************************************/

  /* Create server random */

  uchar server_random[ 32 ];
  fd_chacha_rng_read32( server->rng, server_random );

  /* Create server hello message */

  ulong server_hello_sz;

  do {
    uchar *       wire     = msg_buf;
    uchar * const wire_end = msg_buf + MSG_BUFSZ;

    /* Leave space for message header */

    void * hdr_ptr = wire;
    wire += sizeof(fd_tls_msg_hdr_t);
    fd_tls_msg_hdr_t hdr = { .type = FD_TLS_MSG_SERVER_HELLO };

    /* Construct server hello */

    fd_tls_server_hello_t sh = {
      .cipher_suite = FD_TLS_CIPHER_SUITE_AES_128_GCM_SHA256,
      .key_share    = { .has_x25519 = 1 },
      .session_id   = ch.session_id,
    };
    memcpy( sh.random,           server_random,            32UL );
    memcpy( sh.key_share.x25519, server->kex_public_key, 32UL );
    if( offer_hybrid )
      sh.key_share.x25519mlkem768 = (fd_tls_ext_opaque_t){ .buf = hybrid_share, .bufsz = sizeof(hybrid_share) };

    /* Encode server hello */

    long encode_res = fd_tls_encode_server_hello( &sh, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( encode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-encode_res), FD_TLS_REASON_SH_ENCODE );
    wire += (ulong)encode_res;

    hdr.sz = fd_uint_to_tls_u24( (uint)encode_res );
    fd_tls_encode_msg_hdr( &hdr, hdr_ptr, sizeof(fd_tls_msg_hdr_t) );
    server_hello_sz = (ulong)(wire - msg_buf);
  } while(0);

  /* Call back with server hello */

  if( FD_UNLIKELY( !server->sendmsg_fn(
        handshake,
        msg_buf, server_hello_sz,
        FD_TLS_LEVEL_INITIAL,
        /* flush */ 1 ) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

  /* Record server hello in transcript hash */

  fd_sha256_append( &transcript, msg_buf, server_hello_sz );

  /* Derive handshake secrets *****************************************/

  /* Export handshake transcript hash */

  fd_sha256_t transcript_clone = transcript;
  uchar transcript_hash[ 32 ];
  fd_sha256_fini( &transcript_clone, transcript_hash );

  /* RFC 8446 Section 7.1: Handshake Secret = HKDF-Extract(
       salt = Derive-Secret(Early Secret, "derived", ""),
       IKM  = (EC)DHE shared secret)
     RFC 5869 Section 2.2: PRK = HMAC-Hash(key=salt, data=IKM) */

  uchar handshake_secret[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_hmac_sha256( /* IKM  */ ikm,               ikm_sz,
                  /* salt */ handshake_derived, 32UL,
                  /* out  */ handshake_secret );

  /* RFC 8446 Section 7.1: client_handshake_traffic_secret =
       Derive-Secret(Handshake Secret, "c hs traffic",
                     ClientHello...ServerHello) */

  uchar client_hs_secret[ 32UL ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( client_hs_secret, 32UL,
                            handshake_secret,
                            "c hs traffic",  12UL,
                            transcript_hash, 32UL );
  memcpy( handshake->client_hs_secret, client_hs_secret, 32UL );

  /* RFC 8446 Section 7.1: server_handshake_traffic_secret =
       Derive-Secret(Handshake Secret, "s hs traffic",
                     ClientHello...ServerHello) */

  uchar server_hs_secret[ 32UL ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( server_hs_secret, 32UL,
                            handshake_secret,
                            "s hs traffic",  12UL,
                            transcript_hash, 32UL );

  /* Call back with handshake secrets */

  server->secrets_fn( handshake,
                      /* read secret  */ client_hs_secret,
                      /* write secret */ server_hs_secret,
                      FD_TLS_LEVEL_HANDSHAKE );

  /* Derive master secret */

  uchar master_derive[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( master_derive, 32UL,
                            handshake_secret,
                            "derived",   7UL,
                            empty_hash, 32UL );

  /* RFC 8446 Section 7.1: Master Secret = HKDF-Extract(
       salt = Derive-Secret(Handshake Secret, "derived", ""),
       IKM  = 0)
     RFC 5869 Section 2.2: PRK = HMAC-Hash(key=salt, data=IKM) */

  static uchar const zeros[ 32 ] = {0};
  uchar master_secret[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_hmac_sha256( /* IKM  */ zeros,         32UL,
                  /* salt */ master_derive, 32UL,
                  /* out  */ master_secret );

  /* Send EncryptedExtensions (EE) message ****************************/

  ulong server_ee_sz;

  do {
    uchar *       wire     = msg_buf;
    uchar * const wire_end = msg_buf + MSG_BUFSZ;

    /* Leave space for message header */

    void * hdr_ptr = wire;
    wire += sizeof(fd_tls_msg_hdr_t);
    fd_tls_msg_hdr_t hdr = { .type = FD_TLS_MSG_ENCRYPTED_EXT };

    uchar * ext_sz_ptr = wire;
    wire += sizeof(ushort);

    /* Construct encrypted extensions */

    fd_tls_enc_ext_t ee = {
      .quic_tp = {
        .buf   = (quic_tp_sz>=0L) ? quic_tp : NULL,
        .bufsz = (ushort)quic_tp_sz,
      },
      .alpn = {
        .buf   = server->alpn,
        .bufsz = server->alpn_sz,
      }
    };

    /* Encode encrypted extensions */

    long encode_res = fd_tls_encode_enc_ext( &ee, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( encode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-encode_res), FD_TLS_REASON_EE_ENCODE );
    wire += (ulong)encode_res;

    FD_STORE( ushort, ext_sz_ptr, fd_ushort_bswap( (ushort)encode_res ) );
    hdr.sz = fd_uint_to_tls_u24( (uint)encode_res + (uint)sizeof(ushort) );
    fd_tls_encode_msg_hdr( &hdr, hdr_ptr, 4UL );
    server_ee_sz = (ulong)(wire - msg_buf);
  } while(0);

  /* Call back with EE */

  if( FD_UNLIKELY( !server->sendmsg_fn(
        handshake,
        msg_buf, server_ee_sz,
        FD_TLS_LEVEL_HANDSHAKE,
        /* flush */ 0 ) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

  /* Record EE in transcript hash */

  fd_sha256_append( &transcript, msg_buf, server_ee_sz );

  /* Send CertificateRequest ******************************************/

  handshake->client_cert = !!server->req_client_cert;
  if( handshake->client_cert ) {
    static uchar const cert_req[] = {
      FD_TLS_MSG_CERT_REQ,     /* msg_type */
      0x00, 0x00, 0x0b,        /* msg_sz */
      0x00,                    /* certificate_request_context */
      0x00, 0x08,              /* extensions length prefix */
      0x00, FD_TLS_EXT_SIGNATURE_ALGORITHMS,
                               /* ext type */
      0x00, 0x04,              /* ext sz */
      0x00, 0x02,              /* sigalg sz */
      0x08, 0x07,              /* Ed25519 */
    };

    if( FD_UNLIKELY( !server->sendmsg_fn(
          handshake,
          cert_req, sizeof(cert_req),
          FD_TLS_LEVEL_HANDSHAKE,
          /* flush */ 0 ) ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

    /* Record CertificateRequest in transcript hash */

    fd_sha256_append( &transcript, cert_req, sizeof(cert_req) );
  }

  /* Send Certificate *************************************************/

  long cert_msg_sz = fd_tls_encode_cert_x509( server->cert_x509, server->cert_x509_sz, msg_buf, MSG_BUFSZ );
  if( FD_UNLIKELY( cert_msg_sz<0L ) )
    return fd_tls_alert( &handshake->base, (uint)(-cert_msg_sz), FD_TLS_REASON_CERT_ENCODE );

  /* Send certificate message */

  if( FD_UNLIKELY( !server->sendmsg_fn(
        handshake,
        msg_buf, (ulong)cert_msg_sz,
        FD_TLS_LEVEL_HANDSHAKE,
        /* flush */ 0 ) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

  /* Record Certificate message in transcript hash */

  fd_sha256_append( &transcript, msg_buf, (ulong)cert_msg_sz );

  /* Send CertificateVerify *******************************************/

  long cvfy_res = fd_tls_send_cert_verify( server, &handshake->base, &transcript, 0 );
  if( FD_UNLIKELY( !!cvfy_res ) ) return cvfy_res;
  /* CertificateVerify already included in transcript hash */

  /* Send Finished ****************************************************/

  /* Create static size message layout */

  struct __attribute__((packed)) {
    fd_tls_msg_hdr_t hdr;
    fd_tls_finished_t   fin;
  } fin_rec;
  fin_rec.hdr = (fd_tls_msg_hdr_t){
    .type = FD_TLS_MSG_FINISHED,
    .sz   = fd_uint_to_tls_u24( 0x20 )
  };
  fd_tls_msg_hdr_bswap( &fin_rec.hdr );
  fd_tls_finished_bswap( &fin_rec.fin );

  /* Export transcript hash ClientHello..CertificateVerify */

  transcript_clone = transcript;
  fd_sha256_fini( &transcript_clone, transcript_hash );

  /* RFC 8446 Section 4.4.4:
       finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
       verify_data  = HMAC(finished_key, Transcript-Hash(
                       Handshake Context, Certificate*, CertificateVerify*)) */

  uchar finished_key[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( finished_key, 32UL,
                            server_hs_secret,
                            "finished", 8UL,
                            NULL,       0UL );

  fd_hmac_sha256( /* data */ transcript_hash, 32UL,
                  /* salt */ finished_key,    32UL,
                  /* out  */ fin_rec.fin.verify );

  /* Send Finished message */

  if( FD_UNLIKELY( !server->sendmsg_fn(
        handshake,
        &fin_rec, sizeof(fin_rec),
        FD_TLS_LEVEL_HANDSHAKE,
        /* flush */ 1 ) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

  /* Record Finished in transcript hash */

  fd_sha256_append( &transcript, &fin_rec, sizeof(fin_rec) );

  /* Derive application secrets ***************************************/

  /* Export transcript hash ClientHello..ServerFinished */

  transcript_clone = transcript;
  fd_sha256_fini( &transcript_clone, transcript_hash );

  /* RFC 8446 Section 7.1:
       client_application_traffic_secret_0 =
         Derive-Secret(Master Secret, "c ap traffic",
                       ClientHello...server Finished) */

  uchar client_app_secret[ 32UL ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( client_app_secret, 32UL,
                            master_secret,
                            "c ap traffic",  12UL,
                            transcript_hash, 32UL );

  /* RFC 8446 Section 7.1:
       server_application_traffic_secret_0 =
         Derive-Secret(Master Secret, "s ap traffic",
                       ClientHello...server Finished) */

  uchar server_app_secret[ 32UL ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( server_app_secret, 32UL,
                            master_secret,
                            "s ap traffic",  12UL,
                            transcript_hash, 32UL );

  /* Call back with application secrets */

  server->secrets_fn( handshake,
                      /* read secret  */ client_app_secret,
                      /* write secret */ server_app_secret,
                      FD_TLS_LEVEL_APPLICATION );

  /* Finish up ********************************************************/

  /* Store transcript hash state */

  fd_tls_transcript_store( &handshake->transcript, &transcript );

  /* Done */

  handshake->base.state = handshake->client_cert ? FD_TLS_HS_WAIT_CERT : FD_TLS_HS_WAIT_FINISHED;

# undef MSG_BUFSZ
  return (long)read_sz;
}

/* fd_tls_handle_cert_chain validates a Certificate message body and
   extracts the leaf public key into *extract.  Returns the number of
   bytes consumed, or a negated alert. */

static long
fd_tls_handle_cert_chain( fd_tls_estate_base_t *             const base,
                          uchar const *                      const cert_chain,
                          ulong                              const cert_chain_sz,
                          fd_tls_extract_cert_pubkey_res_t * const extract ) {

  *extract = fd_tls_extract_cert_pubkey( cert_chain, cert_chain_sz );

  if( FD_UNLIKELY( !extract->pubkey ) ) {
    uint   alert  = extract->alert  ? extract->alert  : FD_TLS_ALERT_DECODE_ERROR;
    ushort reason = extract->reason ? extract->reason : FD_TLS_REASON_CERT_PARSE;
    return fd_tls_alert( base, alert, reason );
  }

  /* Skip extensions */
  /* Skip remaining certificate chain */

  return (long)cert_chain_sz;
}

static long
fd_tls_handle_cert_verify( fd_tls_estate_base_t *    hs,
                           fd_sha256_t const *       transcript,
                           uchar const *             record,
                           ulong                     record_sz,
                           uchar const *             pubkey,
                           ulong                     pubkey_len,
                           uchar                     key_type,
                           int                       is_client ) {

  /* Read CertificateVerify *******************************************/

  fd_tls_cert_verify_t vfy[1] = {{0}};

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CV_PARSE );
    wire += (ulong)decode_res;

    if( FD_UNLIKELY( msg_hdr.type != FD_TLS_MSG_CERT_VERIFY ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_CV_EXPECTED );

    ulong msg_sz = fd_tls_u24_to_uint( msg_hdr.sz );
    if( FD_UNLIKELY( msg_sz > (ulong)(wire_end-wire) ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CV_PARSE );

    /* Decode CertificateVerify */

    decode_res = fd_tls_decode_cert_verify( vfy, wire, msg_sz );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( hs, (uint)(-decode_res), FD_TLS_REASON_CV_PARSE );
    if( FD_UNLIKELY( (ulong)decode_res != msg_sz ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CV_PARSE );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  /* Verify signature *************************************************/

  /* Export transcript hash ClientHello..peer Certificate
     And recover message that was signed */

  uchar sign_msg[ FD_TLS_CV_SIGN_SZ ];
  fd_memcpy( sign_msg,
             is_client ? fd_tls13_cli_sign_prefix : fd_tls13_srv_sign_prefix,
             98UL );

  fd_sha256_t cv_transcript_clone = *transcript;
  fd_sha256_fini( &cv_transcript_clone, sign_msg+98 );

  /* Verify certificate signature
     > If the verification fails, the receiver MUST terminate the handshake
     > with a "decrypt_error" alert. */

  switch( vfy->algorithm ) {

  case FD_TLS_SIGNATURE_ED25519: {
    if( FD_UNLIKELY( key_type != FD_TLS_KEY_ED25519 ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_CV_SIGALG );
    fd_sha512_t sha512[1];
    int sig_err = fd_ed25519_verify( sign_msg, FD_TLS_CV_SIGN_SZ, vfy->signature, pubkey, sha512 );
    if( FD_UNLIKELY( sig_err != FD_ED25519_SUCCESS ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_ED25519_FAIL );
    break;
  }

  case FD_TLS_SIGNATURE_ECDSA_SECP256R1_SHA256: {
    if( FD_UNLIKELY( key_type != FD_TLS_KEY_ECDSA_P256 ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_CV_SIGALG );

    uchar raw_sig[64];
    if( FD_UNLIKELY( fd_x509_decode_ecdsa_sig( vfy->signature, vfy->signature_len, raw_sig, 32 ) ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_CV_PARSE );

    uchar compressed_pk[33];
    if( FD_UNLIKELY( pubkey_len != 65 ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_CV_PARSE );
    if( FD_UNLIKELY( fd_x509_ec_point_compress( pubkey, 32, compressed_pk ) ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_CV_PARSE );

    fd_sha256_t sha256[1];
    int sig_err = fd_secp256r1_verify_allow_high_s( sign_msg, 130UL, raw_sig, compressed_pk, sha256 );
    if( FD_UNLIKELY( sig_err != FD_SECP256R1_SUCCESS ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_SECP256R1_FAIL );
    break;
  }

#if FD_HAS_INT128
  case FD_TLS_SIGNATURE_RSA_PSS_RSAE_SHA256:
  case FD_TLS_SIGNATURE_RSA_PSS_RSAE_SHA384:
  case FD_TLS_SIGNATURE_RSA_PSS_RSAE_SHA512: {
    if( FD_UNLIKELY( key_type != FD_TLS_KEY_RSA ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_CV_SIGALG );

    fd_rsa_pubkey_t key[1];
    if( FD_UNLIKELY( fd_x509_decode_rsa_pubkey( pubkey, pubkey_len, key ) ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_CV_PARSE );

    int hash = vfy->algorithm==FD_TLS_SIGNATURE_RSA_PSS_RSAE_SHA256 ? FD_RSA_HASH_SHA256 :
               vfy->algorithm==FD_TLS_SIGNATURE_RSA_PSS_RSAE_SHA384 ? FD_RSA_HASH_SHA384 :
                                                                      FD_RSA_HASH_SHA512;
    int sig_err = fd_rsa_verify_pss( key, vfy->signature, vfy->signature_len, sign_msg, 130UL, hash );
    if( FD_UNLIKELY( sig_err != FD_RSA_SUCCESS ) )
      return fd_tls_alert( hs, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_RSA_FAIL );
    break;
  }
#endif

  default:
    return fd_tls_alert( hs, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_CV_SIGALG );
  }

  return (long)read_sz;
}

static long
fd_tls_server_hs_wait_cert( fd_tls_t const *      server,
                            fd_tls_estate_srv_t * handshake,
                            uchar const *   const record,
                            ulong           const record_sz,
                            uint                  encryption_level ) {

  (void)server;

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_HANDSHAKE ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  /* Read Certificate *************************************************/

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CERT_PARSE );
    wire += (ulong)decode_res;

    if( FD_UNLIKELY( msg_hdr.type != FD_TLS_MSG_CERT ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_CERT_EXPECTED );

    ulong msg_sz = fd_tls_u24_to_uint( msg_hdr.sz );
    if( FD_UNLIKELY( msg_sz > (ulong)(wire_end-wire) ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CERT_PARSE );

    /* Decode Certificate */

    fd_tls_extract_cert_pubkey_res_t extract;
    decode_res = fd_tls_handle_cert_chain( &handshake->base, wire, msg_sz, &extract );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-decode_res), FD_TLS_REASON_CERT_PARSE );
    if( FD_UNLIKELY( extract.key_type!=FD_TLS_KEY_ED25519 || extract.pubkey_len!=32UL ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNSUPPORTED_CERTIFICATE, FD_TLS_REASON_CERT_KEY_TYPE );
    fd_memcpy( handshake->client_pubkey, extract.pubkey, 32UL );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  fd_sha256_t transcript;
  fd_tls_transcript_load( &handshake->transcript, &transcript );
  fd_sha256_append( &transcript, record, read_sz );
  fd_tls_transcript_store( &handshake->transcript, &transcript );

  /* Finish up ********************************************************/

  handshake->base.state = FD_TLS_HS_WAIT_CV;
  return (long)read_sz;
}

static long
fd_tls_server_hs_wait_cert_verify( fd_tls_t const *      server,
                                   fd_tls_estate_srv_t * hs,
                                   uchar const *   const record,
                                   ulong           const record_sz,
                                   uint                  encryption_level ) {

  (void)server;

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_HANDSHAKE ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  fd_sha256_t transcript;
  fd_tls_transcript_load( &hs->transcript, &transcript );
  fd_sha256_t transcript_clone = transcript;

  /* Decode incoming client CertificateVerify *************************/

  long res = fd_tls_handle_cert_verify( &hs->base, &transcript_clone,
                                        record, record_sz,
                                        hs->client_pubkey, 32UL, FD_TLS_KEY_ED25519, 1 );
  if( FD_UNLIKELY( res<0L ) ) return res;

  fd_sha256_append( &transcript, record, (ulong)res );
  fd_tls_transcript_store( &hs->transcript, &transcript );

  /* Finish up ********************************************************/

  hs->base.state = FD_TLS_HS_WAIT_FINISHED;
  return res;
}

static long
fd_tls_server_hs_wait_finished( fd_tls_t const *      server,
                                fd_tls_estate_srv_t * handshake,
                                uchar const *   const record,
                                ulong                 record_sz,
                                uint                  encryption_level )  {

  (void)server;

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_HANDSHAKE ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  /* Restore state ****************************************************/

  fd_sha256_t transcript;
  fd_tls_transcript_load( &handshake->transcript, &transcript );

  /* Decode incoming client "Finished" message ************************/

  fd_tls_finished_t finished = {0};

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_FINI_PARSE );
    wire += (ulong)decode_res;

    if( FD_UNLIKELY( msg_hdr.type != FD_TLS_MSG_FINISHED ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_FINI_EXPECTED );

    if( FD_UNLIKELY( fd_tls_u24_to_uint( msg_hdr.sz ) != sizeof(fd_tls_finished_t) ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_FINI_PARSE );

    /* Decode client Finished */

    decode_res = fd_tls_decode_finished( &finished, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-decode_res), FD_TLS_REASON_FINI_PARSE );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  /* Check "Finished" verify data *************************************/

  /* Export transcript hash */

  uchar transcript_hash[ 32 ];
  fd_sha256_fini( &transcript, transcript_hash );

  /* RFC 8446 Section 4.4.4:
       finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
       verify_data  = HMAC(finished_key, Transcript-Hash(
                       Handshake Context, Certificate*, CertificateVerify*)) */

  uchar finished_key[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( finished_key, 32UL,
                            handshake->client_hs_secret,
                            "finished", 8UL,
                            NULL,       0UL );

  uchar finished_expected[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_hmac_sha256( /* data */ transcript_hash, 32UL,
                  /* salt */ finished_key,    32UL,
                  /* out  */ finished_expected );

  /* Verify that client and server's transcripts match */

  int match = 0;
  for( ulong i=0; i<32UL; i++ )
    match |= finished.verify[i] ^ finished_expected[i];
  if( FD_UNLIKELY( match!=0 ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_FINI_FAIL );

  /* Done */

  handshake->base.state = FD_TLS_HS_CONNECTED;
  return (long)read_sz;
}

static long fd_tls_client_hs_start           ( fd_tls_t const *, fd_tls_estate_cli_t *                             );
static long fd_tls_client_hs_wait_sh         ( fd_tls_t const *, fd_tls_estate_cli_t *, uchar const *, ulong, uint );
static long fd_tls_client_hs_wait_ee         ( fd_tls_t const *, fd_tls_estate_cli_t *, uchar const *, ulong, uint );
static long fd_tls_client_hs_wait_cert_cr    ( fd_tls_t const *, fd_tls_estate_cli_t *, uchar const *, ulong, uint );
static long fd_tls_client_hs_wait_cert       ( fd_tls_t const *, fd_tls_estate_cli_t *, uchar const *, ulong, uint );
static long fd_tls_client_hs_wait_cert_verify( fd_tls_t const *, fd_tls_estate_cli_t *, uchar const *, ulong, uint );
static long fd_tls_client_hs_wait_finished   ( fd_tls_t const *, fd_tls_estate_cli_t *, uchar const *, ulong, uint );

long
fd_tls_client_handshake( fd_tls_t const *      client,
                         fd_tls_estate_cli_t * handshake,
                         void const *          record,
                         ulong                 record_sz,
                         uint                  encryption_level ) {
  switch( handshake->base.state ) {
  case FD_TLS_HS_START:
    /* Record argument is ignored, since ClientHello is always the first message */
    (void)record; (void)record_sz; (void)encryption_level;
    return fd_tls_client_hs_start( client, handshake );
  case FD_TLS_HS_WAIT_SH:
    /* Incoming ServerHello */
    return fd_tls_client_hs_wait_sh( client, handshake, record, record_sz, encryption_level );
  case FD_TLS_HS_WAIT_EE:
    /* Incoming EncryptedExtensions */
    return fd_tls_client_hs_wait_ee( client, handshake, record, record_sz, encryption_level );
  case FD_TLS_HS_WAIT_CERT_CR:
    /* Incoming CertificateRequest or Certificate */
    return fd_tls_client_hs_wait_cert_cr( client, handshake, record, record_sz, encryption_level );
  case FD_TLS_HS_WAIT_CERT:
    /* Incoming Certificate */
    return fd_tls_client_hs_wait_cert( client, handshake, record, record_sz, encryption_level );
  case FD_TLS_HS_WAIT_CV:
    /* Incoming CertificateVerify */
    return fd_tls_client_hs_wait_cert_verify( client, handshake, record, record_sz, encryption_level );
  case FD_TLS_HS_WAIT_FINISHED:
    /* Incoming Server Finished */
    return fd_tls_client_hs_wait_finished( client, handshake, record, record_sz, encryption_level );
  default:
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_ILLEGAL_STATE );
  }
}

static long
fd_tls_client_hs_start( fd_tls_t const * const      client,
                        fd_tls_estate_cli_t * const handshake ) {

  if( FD_UNLIKELY( client->server_name_len>=sizeof(client->server_name) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_CH_ENCODE );

  /* Request QUIC transport params */
  uchar quic_tp[ FD_TLS_EXT_QUIC_PARAMS_SZ_MAX ];
  long  quic_tp_sz = -1L;
  if( client->quic )
    quic_tp_sz = (long)client->quic_tp_self_fn( handshake, quic_tp, FD_TLS_EXT_QUIC_PARAMS_SZ_MAX );
  if( FD_UNLIKELY( quic_tp_sz > (long)FD_TLS_EXT_QUIC_PARAMS_SZ_MAX ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_QUIC_TP_OVERSZ );

# define MSG_BUFSZ 2304UL
  uchar msg_buf[ MSG_BUFSZ ];

  fd_sha256_init( &handshake->transcript );

  /* Send ClientHello *************************************************/

  /* Create client random */

  uchar client_random[ 32 ];
  fd_chacha_rng_read32( client->rng, client_random );

  /* Remember client random for SSLKEYLOGFILE */
  fd_memcpy( handshake->base.client_random, client_random, 32UL );

  /* Generate session_id for TCP middlebox compat (RFC 8446 Section 4.1.2) */

  uchar session_id_buf[ 32 ];
  uchar session_id_sz = 0;
  if( !client->quic ) {
    fd_chacha_rng_read32( client->rng, session_id_buf );
    session_id_sz = 32;
    fd_memcpy( handshake->session_id, session_id_buf, 32UL );
    handshake->session_id_sz = 32;
  }

  int   hybrid = !client->x25519_only;
  uchar hybrid_share[ FD_TLS_X25519MLKEM768_CLIENT_SHARE_SZ ];
  if( hybrid ) {
    fd_chacha_rng_read32( client->rng, handshake->mlkem_seed      );
    fd_chacha_rng_read32( client->rng, handshake->mlkem_seed+32UL );

    uchar mlkem_private_key[ FD_MLKEM768_PRIVKEY_SZ ];
    fd_mlkem768_keygen( hybrid_share, mlkem_private_key, handshake->mlkem_seed );
    fd_memzero_explicit( mlkem_private_key, sizeof(mlkem_private_key) );
    fd_memcpy( hybrid_share+FD_MLKEM768_PUBKEY_SZ, client->kex_public_key, 32UL );
  }

  /* Create client hello message */

  ulong client_hello_sz;

  do {
    uchar *       wire     = msg_buf;
    uchar * const wire_end = msg_buf + MSG_BUFSZ;

    /* Leave space for message header */

    void * hdr_ptr = wire;
    wire += sizeof(fd_tls_msg_hdr_t);
    fd_tls_msg_hdr_t hdr = { .type = FD_TLS_MSG_CLIENT_HELLO };

    /* Construct client hello */

    fd_tls_client_hello_t ch = {
      .supported_versions   = { .tls13=1 },
      .supported_groups     = { .x25519=1, .x25519mlkem768=!!hybrid },
      /* TPU/QUIC peers always present Ed25519 identities.  Only the
         TCP-based TLS client talks to CAs issuing ECDSA certs. */
      .signature_algorithms =
        { .ed25519 = 1,
          .ecdsa_secp256r1_sha256 = !client->quic,
          .rsa_pss_rsae_sha256    = !client->quic && FD_HAS_INT128,
          .rsa_pss_rsae_sha384    = !client->quic && FD_HAS_INT128,
          .rsa_pss_rsae_sha512    = !client->quic && FD_HAS_INT128 },
      .signature_algorithms_cert =
        { .ed25519                = !client->quic,
          .ecdsa_secp256r1_sha256 = !client->quic,
          .ecdsa_secp384r1_sha384 = !client->quic,
          .rsa_pkcs1_sha256       = !client->quic && FD_HAS_INT128,
          .rsa_pkcs1_sha384       = !client->quic && FD_HAS_INT128,
          .rsa_pkcs1_sha512       = !client->quic && FD_HAS_INT128 },
      .cipher_suites        = { .aes_128_gcm_sha256=1 },
      .key_share            = {
        .has_x25519     = 1,
        .x25519mlkem768 = {
          .buf   = hybrid ? hybrid_share         : NULL,
          .bufsz = hybrid ? sizeof(hybrid_share) : 0UL
        }
      },
      .session_id = {
        .buf   = session_id_sz ? session_id_buf : NULL,
        .bufsz = session_id_sz,
      },
      .quic_tp = {
        .buf   = (quic_tp_sz>=0L) ? quic_tp            : NULL,
        .bufsz = (quic_tp_sz>=0L) ? (ushort)quic_tp_sz : 0,
      },
      .alpn = {
        .buf   = client->alpn,
        .bufsz = client->alpn_sz,
      }
    };
    memcpy( ch.random,           client_random,          32UL );
    memcpy( ch.key_share.x25519, client->kex_public_key, 32UL );

    /* Copy SNI from config if set */
    if( client->server_name_len ) {
      ch.server_name.host_name_len = client->server_name_len;
      fd_memcpy( ch.server_name.host_name, client->server_name, client->server_name_len );
      ch.server_name.host_name[ client->server_name_len ] = '\0';
    }

    /* Encode client hello */

    long encode_res = fd_tls_encode_client_hello( &ch, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( encode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-encode_res), FD_TLS_REASON_CH_ENCODE );
    wire += (ulong)encode_res;

    hdr.sz = fd_uint_to_tls_u24( (uint)encode_res );
    fd_tls_encode_msg_hdr( &hdr, hdr_ptr, sizeof(fd_tls_msg_hdr_t) );
    client_hello_sz = (ulong)(wire - msg_buf);
  } while(0);

  /* Call back with client hello */

  if( FD_UNLIKELY( !client->sendmsg_fn(
        handshake,
        msg_buf, client_hello_sz,
        FD_TLS_LEVEL_INITIAL,
        /* flush */ 1 ) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

  /* Record client hello in transcript hash */

  fd_sha256_append( &handshake->transcript, msg_buf, client_hello_sz );

  /* Finish up ********************************************************/

  handshake->base.state = FD_TLS_HS_WAIT_SH;

# undef MSG_BUFSZ
  return 0L;
}

static long
fd_tls_client_hs_wait_sh( fd_tls_t const *      const client,
                          fd_tls_estate_cli_t * const handshake,
                          uchar const *         const record,
                          ulong                 const record_sz,
                          uint                  const encryption_level ) {

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_INITIAL ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  /* Read server hello ************************************************/

  fd_tls_server_hello_t sh[1] = {0};

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_SH_PARSE );
    wire += (ulong)decode_res;

    if( FD_UNLIKELY( msg_hdr.type != FD_TLS_MSG_SERVER_HELLO ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_SH_EXPECTED );

    ulong msg_sz = fd_tls_u24_to_uint( msg_hdr.sz );
    if( FD_UNLIKELY( msg_sz > (ulong)(wire_end-wire) ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_SH_PARSE );

    /* Decode Server Hello */

    decode_res = fd_tls_decode_server_hello( sh, wire, msg_sz );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-decode_res), FD_TLS_REASON_SH_PARSE );
    if( FD_UNLIKELY( (ulong)decode_res != msg_sz ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_SH_PARSE );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  /* legacy_session_id_echo must match the session_id sent in the
     ClientHello (RFC 8446 Section 4.1.3).  Empty in QUIC mode. */

  if( FD_UNLIKELY( ( sh->session_id.bufsz != handshake->session_id_sz ) ||
                   ( 0!=memcmp( sh->session_id.buf, handshake->session_id, handshake->session_id_sz ) ) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_ILLEGAL_PARAMETER, FD_TLS_REASON_SH_SESSION_ID );

  /* Server must select a cipher suite offered by ClientHello. */

  if( FD_UNLIKELY( sh->cipher_suite != FD_TLS_CIPHER_SUITE_AES_128_GCM_SHA256 ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_ILLEGAL_PARAMETER, FD_TLS_REASON_SH_NEG_CIPHER );

  /* Record server hello in transcript hash */

  fd_sha256_append( &handshake->transcript, record, read_sz );

  /* Derive handshake secrets *****************************************/

  /* Export handshake transcript hash */

  fd_sha256_t transcript_clone = handshake->transcript;
  uchar transcript_hash[ 32 ];
  fd_sha256_fini( &transcript_clone, transcript_hash );

  uchar ikm[ 64 ] __attribute__((cleanup(fd_tls_clear_ikm)));
  ulong ikm_sz = 0UL;
  long  kex_res = fd_tls_client_kex( client, handshake, &sh->key_share, ikm, &ikm_sz );
  if( FD_UNLIKELY( kex_res<0L ) ) return kex_res;

  /* RFC 8446 Section 7.1: Handshake Secret = HKDF-Extract(
       salt = Derive-Secret(Early Secret, "derived", ""),
       IKM  = (EC)DHE shared secret)
     RFC 5869 Section 2.2: PRK = HMAC-Hash(key=salt, data=IKM) */

  uchar handshake_secret[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_hmac_sha256( /* IKM  */ ikm,               ikm_sz,
                  /* salt */ handshake_derived, 32UL,
                  /* out  */ handshake_secret );

  /* RFC 8446 Section 7.1: client_handshake_traffic_secret =
       Derive-Secret(Handshake Secret, "c hs traffic",
                     ClientHello...ServerHello) */

  fd_tls_hkdf_expand_label( handshake->client_hs_secret, 32UL,
                            handshake_secret,
                            "c hs traffic",  12UL,
                            transcript_hash, 32UL );

  /* RFC 8446 Section 7.1: server_handshake_traffic_secret =
       Derive-Secret(Handshake Secret, "s hs traffic",
                     ClientHello...ServerHello) */

  fd_tls_hkdf_expand_label( handshake->server_hs_secret, 32UL,
                            handshake_secret,
                            "s hs traffic",  12UL,
                            transcript_hash, 32UL );

  /* Call back with handshake secrets */

  client->secrets_fn( handshake,
                      /* read secret  */ handshake->server_hs_secret,
                      /* write secret */ handshake->client_hs_secret,
                      FD_TLS_LEVEL_HANDSHAKE );

  /* Derive master secret */

  uchar master_derive[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( master_derive, 32UL,
                            handshake_secret,
                            "derived",  7UL,
                            empty_hash, 32UL );

  /* RFC 8446 Section 7.1: Master Secret = HKDF-Extract(
       salt = Derive-Secret(Handshake Secret, "derived", ""),
       IKM  = 0)
     RFC 5869 Section 2.2: PRK = HMAC-Hash(key=salt, data=IKM) */

  static uchar const zeros[ 32 ] = {0};
  fd_hmac_sha256( /* IKM  */ zeros,         32UL,
                  /* salt */ master_derive, 32UL,
                  /* out  */ handshake->master_secret );

  /* Finish up ********************************************************/

  handshake->base.state = FD_TLS_HS_WAIT_EE;

  return (long)read_sz;
}

static long
fd_tls_client_hs_wait_ee( fd_tls_t const *      const client,
                          fd_tls_estate_cli_t * const handshake,
                          uchar const *         const record,
                          ulong                 const record_sz,
                          uint                  const encryption_level ) {

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_HANDSHAKE ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  /* Read EncryptedExtensions (EE) message ****************************/

  fd_tls_enc_ext_t ee[1] = {0};

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_EE_PARSE );
    wire += (ulong)decode_res;

    if( FD_UNLIKELY( msg_hdr.type != FD_TLS_MSG_ENCRYPTED_EXT ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_EE_EXPECTED );

    ulong msg_sz = fd_tls_u24_to_uint( msg_hdr.sz );
    if( FD_UNLIKELY( msg_sz > (ulong)(wire_end-wire) ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_EE_PARSE );

    /* Decode EncryptedExtensions */

    decode_res = fd_tls_decode_enc_ext( ee, wire, msg_sz );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-decode_res), FD_TLS_REASON_EE_PARSE );
    if( FD_UNLIKELY( (ulong)decode_res != msg_sz ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_EE_PARSE );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  /* Record EE in transcript hash */

  fd_sha256_append( &handshake->transcript, record, read_sz );

  /* QUIC mode */

  if( FD_UNLIKELY( ( ee->server_name && !client->server_name_len ) ||
                   ( ee->quic_tp.buf && !client->quic            ) ||
                   ( ee->alpn.buf && !client->alpn_sz            ) ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNSUPPORTED_EXTENSION, FD_TLS_REASON_EE_PARSE );

  if( client->quic ) {
    /* QUIC transport parameters are mandatory in QUIC mode */
    if( FD_UNLIKELY( !ee->quic_tp.buf ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_MISSING_EXTENSION, FD_TLS_REASON_EE_NO_QUIC );

    /* Inform user of peer's QUIC transport parameters */
    client->quic_tp_peer_fn( handshake, ee->quic_tp.buf, ee->quic_tp.bufsz );
  }

  /* Check ALPN.

     In QUIC mode, ALPN is mandatory (RFC 9001 Section 8.1).
     In TCP mode, many HTTP servers omit the ALPN extension from
     EncryptedExtensions, permitted by RFC 8446 Section 4.2.
     We only enforce ALPN matching when the server actually sends it. */

  if( client->alpn_sz && ee->alpn.bufsz ) {
    if( FD_UNLIKELY( ee->alpn.bufsz != client->alpn_sz ||
                     0!=memcmp( ee->alpn.buf, client->alpn, client->alpn_sz ) ) )
      return fd_tls_alert( &handshake->base,
                           client->quic ? FD_TLS_ALERT_NO_APPLICATION_PROTOCOL : FD_TLS_ALERT_HANDSHAKE_FAILURE,
                           FD_TLS_REASON_ALPN_NEG );
    handshake->alpn_negotiated = 1;
  }
  if( client->quic && client->alpn_sz && !ee->alpn.bufsz )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_NO_APPLICATION_PROTOCOL, FD_TLS_REASON_NO_ALPN );

  /* Finish up ********************************************************/

  handshake->base.state = FD_TLS_HS_WAIT_CERT_CR;

  return (long)read_sz;
}

static long
fd_tls_client_handle_cert_req( fd_tls_estate_cli_t * const handshake,
                               uchar const *         const req,
                               ulong                 const req_sz ) {

  fd_tls_ext_signature_algorithms_t sigalgs = {0};
  long res = fd_tls_decode_cert_req( &sigalgs, req, req_sz );
  if( FD_UNLIKELY( res<0L ) ) return res;
  if( FD_UNLIKELY( (ulong)res != req_sz ) ) return -(long)FD_TLS_ALERT_DECODE_ERROR;

  handshake->client_cert_empty = !sigalgs.ed25519;
  handshake->client_cert = 1;
  handshake->base.state  = FD_TLS_HS_WAIT_CERT;

  return (long)req_sz;
}

static long
fd_tls_client_handle_cert_chain( fd_tls_t const *      const client,
                                 fd_tls_estate_cli_t * const hs,
                                 uchar const *         const cert_chain,
                                 ulong                 const cert_chain_sz ) {
  fd_tls_extract_cert_pubkey_res_t extract;
  long res = fd_tls_handle_cert_chain( &hs->base, cert_chain, cert_chain_sz, &extract );
  if( FD_UNLIKELY( res < 0L ) ) return res;

  /* QUIC mode offers Ed25519 only, so a P-256 or RSA cert is not
     acceptable. */
  if( FD_UNLIKELY( client->quic && extract.key_type!=FD_TLS_KEY_ED25519 ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_UNSUPPORTED_CERTIFICATE, FD_TLS_REASON_CERT_KEY_TYPE );

  if( FD_UNLIKELY( extract.pubkey_len > sizeof(hs->server_pubkey) ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_UNSUPPORTED_CERTIFICATE, FD_TLS_REASON_CERT_KEY_TYPE );

  /* pubkey pinning is ...
       ... enabled  => check that public key matches cert
       ... disabled => update the handshake's public key value based on cert */
  if( hs->server_pubkey_pin ) {
    if( FD_UNLIKELY( extract.pubkey_len!=hs->server_pubkey_len ||
                     0!=memcmp( extract.pubkey, hs->server_pubkey, extract.pubkey_len ) ) )
      return fd_tls_alert( &hs->base, FD_TLS_ALERT_HANDSHAKE_FAILURE, FD_TLS_REASON_WRONG_PUBKEY );
  } else {
    fd_memcpy( hs->server_pubkey, extract.pubkey, extract.pubkey_len );
  }
  hs->server_pubkey_len = extract.pubkey_len;
  hs->server_key_type   = extract.key_type;

  /* Verify the chain against the trust store and the SNI we sent */
  if( client->ca_store ) {
    int verify_err = fd_x509_verify_tls_cert_msg( cert_chain, cert_chain_sz, client->ca_store,
                                                  client->server_name, client->server_name_len,
                                                  fd_x509_unix_now_seconds() );
    hs->cert_verify_err = (uchar)verify_err;
    if( FD_UNLIKELY( verify_err ) ) {
      FD_LOG_WARNING(( "certificate verification failed (%i) for %s", verify_err, client->server_name ));
      uchar alert = FD_TLS_ALERT_BAD_CERTIFICATE;
      switch( verify_err ) {
      case FD_X509_VERIFY_ERR_NOT_YET_VALID:
      case FD_X509_VERIFY_ERR_EXPIRED:         alert = FD_TLS_ALERT_CERTIFICATE_EXPIRED;     break;
      case FD_X509_VERIFY_ERR_NO_TRUST_ANCHOR: alert = FD_TLS_ALERT_UNKNOWN_CA;              break;
      case FD_X509_VERIFY_ERR_UNSUPPORTED:    alert = FD_TLS_ALERT_UNSUPPORTED_CERTIFICATE; break;
      }
      return fd_tls_alert( &hs->base, alert, FD_TLS_REASON_CERT_VERIFY );
    }
  }

  return res;
}

static long
fd_tls_client_hs_wait_cert_cr( fd_tls_t const *      const client,
                               fd_tls_estate_cli_t * const handshake,
                               uchar const *         const record,
                               ulong                 const record_sz,
                               uint                  const encryption_level ) {

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_HANDSHAKE ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  /* Read Certificate(Request) ****************************************/

  uchar next_state;

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CERT_CR_PARSE );
    wire += (ulong)decode_res;

    ulong msg_sz = fd_tls_u24_to_uint( msg_hdr.sz );
    if( FD_UNLIKELY( msg_sz > (ulong)(wire_end-wire) ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CERT_CR_PARSE );

    switch( msg_hdr.type ) {
    case FD_TLS_MSG_CERT_REQ:
      decode_res = fd_tls_client_handle_cert_req( handshake, wire, msg_sz );
      next_state = FD_TLS_HS_WAIT_CERT;
      break;
    case FD_TLS_MSG_CERT:
      decode_res = fd_tls_client_handle_cert_chain( client, handshake, wire, msg_sz );
      next_state = FD_TLS_HS_WAIT_CV;
      break;
    default:
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_CERT_CR_EXPECTED );
    }

    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-decode_res), FD_TLS_REASON_CERT_CR_PARSE );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  fd_sha256_append( &handshake->transcript, record, read_sz );

  /* Finish up ********************************************************/

  handshake->base.state = ((uchar)next_state);
  return (long)read_sz;
}

static long
fd_tls_client_hs_wait_cert( fd_tls_t const *      const client,
                            fd_tls_estate_cli_t * const handshake,
                            uchar const *         const record,
                            ulong                 const record_sz,
                            uint                  const encryption_level ) {

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_HANDSHAKE ) )
    return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  /* Read Certificate *************************************************/

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CERT_PARSE );
    wire += (ulong)decode_res;

    if( FD_UNLIKELY( msg_hdr.type != FD_TLS_MSG_CERT ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_CERT_EXPECTED );

    ulong msg_sz = fd_tls_u24_to_uint( msg_hdr.sz );
    if( FD_UNLIKELY( msg_sz > (ulong)(wire_end-wire) ) )
      return fd_tls_alert( &handshake->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_CERT_PARSE );

    /* Decode Certificate */

    decode_res = fd_tls_client_handle_cert_chain( client, handshake, wire, msg_sz );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &handshake->base, (uint)(-decode_res), FD_TLS_REASON_CERT_PARSE );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  fd_sha256_append( &handshake->transcript, record, read_sz );

  /* Finish up ********************************************************/

  handshake->base.state = (char)FD_TLS_HS_WAIT_CV;
  return (long)read_sz;
}

static long
fd_tls_client_hs_wait_cert_verify( fd_tls_t const *      const client,
                                   fd_tls_estate_cli_t * const hs,
                                   uchar const *         const record,
                                   ulong                 const record_sz,
                                   uint                  const encryption_level ) {

  (void)client;

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_HANDSHAKE ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  /* Decode incoming server CertificateVerify *************************/

  long res = fd_tls_handle_cert_verify( &hs->base, &hs->transcript,
                                        record, record_sz,
                                        hs->server_pubkey, hs->server_pubkey_len, hs->server_key_type, 0 );
  if( FD_UNLIKELY( res<0L ) ) return res;

  fd_sha256_append( &hs->transcript, record, (ulong)res );

  /* Finish up ********************************************************/

  hs->base.state = FD_TLS_HS_WAIT_FINISHED;
  return res;
}

static long
fd_tls_client_hs_wait_finished( fd_tls_t const *      const client,
                                fd_tls_estate_cli_t * const hs,
                                uchar const *         const record,
                                ulong                 const record_sz,
                                uint                  const encryption_level ) {

  if( FD_UNLIKELY( encryption_level != FD_TLS_LEVEL_HANDSHAKE ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_WRONG_ENC_LVL );

  /* Export transcript hash ClientHello..CertificateVerify */

  fd_sha256_t transcript_clone = hs->transcript;
  uchar transcript_hash[ 32 ];
  fd_sha256_fini( &transcript_clone, transcript_hash );

  /* RFC 8446 Section 4.4.4:
       finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
       verify_data  = HMAC(finished_key, Transcript-Hash(
                       Handshake Context, Certificate*, CertificateVerify*)) */

  uchar server_finished_key[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( server_finished_key, 32UL,
                            hs->server_hs_secret,
                            "finished", 8UL,
                            NULL,       0UL );

  uchar server_finished_expected[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_hmac_sha256( /* data */ transcript_hash,     32UL,
                  /* salt */ server_finished_key, 32UL,
                  /* out  */ server_finished_expected );

  /* Read ServerFinished **********************************************/

  fd_tls_finished_t server_fin = {0};

  ulong read_sz;
  do {
    uchar const *       wire     = record;
    uchar const * const wire_end = record + record_sz;

    /* Decode message header */

    fd_tls_msg_hdr_t msg_hdr = {0};
    long decode_res = fd_tls_decode_msg_hdr( &msg_hdr, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &hs->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_FINI_PARSE );
    wire += (ulong)decode_res;

    if( FD_UNLIKELY( msg_hdr.type != FD_TLS_MSG_FINISHED ) )
      return fd_tls_alert( &hs->base, FD_TLS_ALERT_UNEXPECTED_MESSAGE, FD_TLS_REASON_FINI_EXPECTED );

    if( FD_UNLIKELY( fd_tls_u24_to_uint( msg_hdr.sz ) != sizeof(fd_tls_finished_t) ) )
      return fd_tls_alert( &hs->base, FD_TLS_ALERT_DECODE_ERROR, FD_TLS_REASON_FINI_PARSE );

    /* Decode server Finished */

    decode_res = fd_tls_decode_finished( &server_fin, wire, (ulong)(wire_end-wire) );
    if( FD_UNLIKELY( decode_res<0L ) )
      return fd_tls_alert( &hs->base, (uint)(-decode_res), FD_TLS_REASON_FINI_PARSE );
    wire += (ulong)decode_res;

    read_sz = (ulong)(wire - record);
  } while(0);

  /* Record ServerFinished */

  fd_sha256_append( &hs->transcript, record, read_sz );

  /* Verify that client and server's transcripts match */

  int match = 0;
  for( ulong i=0; i<32UL; i++ ) {
    match |= server_fin.verify[i] ^ server_finished_expected[i];
  }
  if( FD_UNLIKELY( match!=0 ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_DECRYPT_ERROR, FD_TLS_REASON_FINI_FAIL );

  /* Derive application secrets ***************************************/

  /* Export transcript hash ClientHello..ServerFinished */

  transcript_clone = hs->transcript;
  fd_sha256_fini( &transcript_clone, transcript_hash );

  /* RFC 8446 Section 7.1:
       client_application_traffic_secret_0 =
         Derive-Secret(Master Secret, "c ap traffic",
                       ClientHello...server Finished) */

  uchar client_app_secret[ 32UL ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( client_app_secret, 32UL,
                            hs->master_secret,
                            "c ap traffic",  12UL,
                            transcript_hash, 32UL );

  /* RFC 8446 Section 7.1:
       server_application_traffic_secret_0 =
         Derive-Secret(Master Secret, "s ap traffic",
                       ClientHello...server Finished) */

  uchar server_app_secret[ 32UL ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( server_app_secret, 32UL,
                               hs->master_secret,
                               "s ap traffic",  12UL,
                               transcript_hash, 32UL );

  /* Call back with application secrets */

  client->secrets_fn( hs,
                      /* read secret  */ server_app_secret,
                      /* write secret */ client_app_secret,
                      FD_TLS_LEVEL_APPLICATION );

  if( hs->client_cert && ( hs->client_cert_empty || !client->cert_x509_sz || !client->sign.sign_fn ) ) {

    /* RFC 8446 Section 4.4.2: a client that was asked for a certificate
       but has none to offer sends a Certificate message with an empty
       certificate_list and no CertificateVerify.  The server decides
       whether to continue. */

    static uchar const empty_cert[] = {
      FD_TLS_MSG_CERT,   /* msg_type */
      0x00, 0x00, 0x04,  /* msg sz */
      0x00,              /* certificate_request_context */
      0x00, 0x00, 0x00,  /* certificate_list */
    };

    if( FD_UNLIKELY( !client->sendmsg_fn(
          hs,
          empty_cert, sizeof(empty_cert),
          FD_TLS_LEVEL_HANDSHAKE,
          /* flush */ 0 ) ) )
      return fd_tls_alert( &hs->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

    fd_sha256_append( &hs->transcript, empty_cert, sizeof(empty_cert) );

  } else if( hs->client_cert ) {

    /* Send client Certificate ****************************************/

    /* Message buffer */
    uchar msg_buf[ FD_TLS_SERVER_CERT_MSG_SZ_MAX ];
    long cert_msg_sz = fd_tls_encode_cert_x509( client->cert_x509, client->cert_x509_sz, msg_buf, sizeof(msg_buf) );
    if( FD_UNLIKELY( cert_msg_sz<0L ) )
      return fd_tls_alert( &hs->base, (uint)(-cert_msg_sz), FD_TLS_REASON_CERT_ENCODE );

    /* Send certificate message */

    if( FD_UNLIKELY( !client->sendmsg_fn(
          hs,
          msg_buf, (ulong)cert_msg_sz,
          FD_TLS_LEVEL_HANDSHAKE,
          /* flush */ 0 ) ) )
      return fd_tls_alert( &hs->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

    /* Record Certificate message in transcript hash */

    fd_sha256_append( &hs->transcript, msg_buf, (ulong)cert_msg_sz );

    /* Send client CertificateVerify **********************************/

    long cvfy_res = fd_tls_send_cert_verify( client, &hs->base, &hs->transcript, 1 );
    if( FD_UNLIKELY( !!cvfy_res ) ) return cvfy_res;

  }

  /* Send client Finished *********************************************/

  struct __attribute__((packed)) {
    fd_tls_msg_hdr_t hdr;
    fd_tls_finished_t   fin;
  } fin_rec;
  fin_rec.hdr = (fd_tls_msg_hdr_t){
    .type = FD_TLS_MSG_FINISHED,
    .sz   = fd_uint_to_tls_u24( 0x20 )
  };

  fd_tls_msg_hdr_bswap( &fin_rec.hdr );

  /* Export transcript hash up to this point */

  fd_sha256_fini( &hs->transcript, transcript_hash );

  /* RFC 8446 Section 4.4.4:
       finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
       verify_data  = HMAC(finished_key, Transcript-Hash(
                       Handshake Context, Certificate*, CertificateVerify*)) */

  uchar client_finished_key[ 32 ] __attribute__((cleanup(fd_tls_clear_secret)));
  fd_tls_hkdf_expand_label( client_finished_key, 32UL,
                            hs->client_hs_secret,
                            "finished", 8UL,
                            NULL,       0UL );

  fd_hmac_sha256( /* data */ transcript_hash,     32UL,
                  /* salt */ client_finished_key, 32UL,
                  /* out  */ fin_rec.fin.verify );

  /* Send client Finished message */

  if( FD_UNLIKELY( !client->sendmsg_fn(
        hs,
        &fin_rec, sizeof(fin_rec),
        FD_TLS_LEVEL_HANDSHAKE,
        /* flush */ 1 ) ) )
    return fd_tls_alert( &hs->base, FD_TLS_ALERT_INTERNAL_ERROR, FD_TLS_REASON_SENDMSG_FAIL );

  hs->base.state = FD_TLS_HS_CONNECTED;
  return (long)read_sz;
}

char const *
fd_tls_alert_cstr( uint alert ) {
  switch( alert ) {
  case FD_TLS_ALERT_UNEXPECTED_MESSAGE:
    return "unexpected message";
  case FD_TLS_ALERT_BAD_RECORD_MAC:
    return "bad record MAC";
  case FD_TLS_ALERT_RECORD_OVERFLOW:
    return "record overflow";
  case FD_TLS_ALERT_HANDSHAKE_FAILURE:
    return "handshake failure";
  case FD_TLS_ALERT_BAD_CERTIFICATE:
    return "bad certificate";
  case FD_TLS_ALERT_UNSUPPORTED_CERTIFICATE:
    return "unsupported certificate";
  case FD_TLS_ALERT_CERTIFICATE_REVOKED:
    return "certificate revoked";
  case FD_TLS_ALERT_CERTIFICATE_EXPIRED:
    return "certificate expired";
  case FD_TLS_ALERT_CERTIFICATE_UNKNOWN:
    return "certificate unknown";
  case FD_TLS_ALERT_ILLEGAL_PARAMETER:
    return "illegal parameter";
  case FD_TLS_ALERT_UNKNOWN_CA:
    return "unknown CA";
  case FD_TLS_ALERT_ACCESS_DENIED:
    return "access denied";
  case FD_TLS_ALERT_DECODE_ERROR:
    return "decode error";
  case FD_TLS_ALERT_DECRYPT_ERROR:
    return "decrypt error";
  case FD_TLS_ALERT_PROTOCOL_VERSION:
    return "unsupported protocol version";
  case FD_TLS_ALERT_INSUFFICIENT_SECURITY:
    return "insufficient security";
  case FD_TLS_ALERT_INTERNAL_ERROR:
    return "internal error";
  case FD_TLS_ALERT_INAPPROPRIATE_FALLBACK:
    return "inappropriate fallback";
  case FD_TLS_ALERT_USER_CANCELED:
    return "user canceled";
  case FD_TLS_ALERT_MISSING_EXTENSION:
    return "missing extension";
  case FD_TLS_ALERT_UNSUPPORTED_EXTENSION:
    return "unsupported extension";
  case FD_TLS_ALERT_UNRECOGNIZED_NAME:
    return "unrecognized name";
  case FD_TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE:
    return "bad certificate status response";
  case FD_TLS_ALERT_UNKNOWN_PSK_IDENTITY:
    return "unknown PSK identity";
  case FD_TLS_ALERT_CERTIFICATE_REQUIRED:
    return "certificate required";
  case FD_TLS_ALERT_NO_APPLICATION_PROTOCOL:
    return "no application protocol";
  default:
    return "unknown alert";
  /* TODO add the other alert codes */
  }
}

char const *
fd_tls_reason_cstr( uint reason ) {
  switch( reason ) {
  case FD_TLS_REASON_ILLEGAL_STATE:
    return "illegal handshake state ID (memory corruption?)";
  case FD_TLS_REASON_SENDMSG_FAIL:
    return "sendmsg callback failed";
  case FD_TLS_REASON_WRONG_ENC_LVL:
    return "wrong encryption level";
  case FD_TLS_REASON_CH_EXPECTED:
    return "expected ClientHello, but got other message type";
  case FD_TLS_REASON_CH_PARSE:
    return "failed to decode ClientHello";
  case FD_TLS_REASON_CH_ENCODE:
    return "failed to encode ClientHello";
  case FD_TLS_REASON_CH_NEG_VER:
    return "unsupported TLS version (fd_tls only supports TLS 1.3)";
  case FD_TLS_REASON_CH_NEG_KX:
    return "ClientHello did not advertise X25519 as a supported key exchange alg";
  case FD_TLS_REASON_CH_NEG_SIG:
    return "ClientHello did not advertise Ed25519 as a supported signature alg";
  case FD_TLS_REASON_CH_NEG_CIPHER:
    return "ClientHello did not advertise AES-128-GCM as a supported cipher suite";
  case FD_TLS_REASON_CH_SESSION_ID:
    return "QUIC ClientHello requested compatibility mode";
  case FD_TLS_REASON_CH_NO_QUIC:
    return "client does not support QUIC (missing QUIC transport params)";
  case FD_TLS_REASON_CH_RETRY_KS:
    return "client didn't provide an X25519 key share even after a RetryHelloRequest";
  case FD_TLS_REASON_X25519_FAIL:
    return "X25519 key exchange failed";
  case FD_TLS_REASON_MLKEM_FAIL:
    return "invalid ML-KEM-768 public key";
  case FD_TLS_REASON_NO_X509:
    return "local X.509 certificate is not configured";
  case FD_TLS_REASON_WRONG_PUBKEY:
    return "peer identity does not match expected public key";
  case FD_TLS_REASON_ED25519_FAIL:
    return "Ed25519 signature verification failed";
  case FD_TLS_REASON_SECP256R1_FAIL:
    return "ECDSA P-256 signature verification failed";
  case FD_TLS_REASON_RSA_FAIL:
    return "RSA-PSS signature verification failed";
  case FD_TLS_REASON_FINI_FAIL:
    return "unexpected 'Finished' data (transcript hash fail)";
  case FD_TLS_REASON_QUIC_TP_OVERSZ:
    return "buffer overflow in QUIC transport param handling (user bug)";
  case FD_TLS_REASON_EE_NO_QUIC:
    return "server does not support QUIC (missing QUIC transport params)";
  case FD_TLS_REASON_X509_PARSE:
    return "X.509 cert parse failed";
  case FD_TLS_REASON_CV_EXPECTED:
    return "expected CertificateVerify, but got other message type";
  case FD_TLS_REASON_CV_SIGALG:
    return "peer CertificateVerify uses a signature algorithm incompatible with its cert";
  case FD_TLS_REASON_FINI_PARSE:
    return "failed to parse 'Finished' message";
  case FD_TLS_REASON_SH_EXPECTED:
    return "expected ServerHello, but got other message type";
  case FD_TLS_REASON_SH_PARSE:
    return "failed to decode ServerHello";
  case FD_TLS_REASON_SH_ENCODE:
    return "failed to encode ServerHello";
  case FD_TLS_REASON_SH_NEG_CIPHER:
    return "ServerHello selected a cipher suite not offered by ClientHello";
  case FD_TLS_REASON_SH_SESSION_ID:
    return "ServerHello legacy_session_id_echo does not match ClientHello";
  case FD_TLS_REASON_EE_EXPECTED:
    return "expected EncryptedExtensions, but got other message type";
  case FD_TLS_REASON_EE_PARSE:
    return "failed to decode EncryptedExtensions";
  case FD_TLS_REASON_EE_ENCODE:
    return "failed to encode EncryptedExtensions";
  case FD_TLS_REASON_CERT_KEY_TYPE:
    return "unsupported certificate key type";
  case FD_TLS_REASON_CERT_EXPECTED:
    return "expected Certificate, but got other message type";
  case FD_TLS_REASON_CERT_PARSE:
   return "failed to decode Certificate";
  case FD_TLS_REASON_CERT_ENCODE:
    return "failed to encode Certificate";
  case FD_TLS_REASON_CERT_VERIFY:
    return "certificate chain failed verification";
  case FD_TLS_REASON_FINI_EXPECTED:
    return "expected Finished, but got other message type";
  case FD_TLS_REASON_CERT_CR_EXPECTED:
    return "expected Certificate or CertificateRequest, but got other message type";
  case FD_TLS_REASON_CERT_CR_PARSE:
    return "failed to decode Certificate or CertificateRequest";
  case FD_TLS_REASON_CERT_CHAIN_EMPTY:
    return "peer did not provide a certificate";
  case FD_TLS_REASON_CERT_CHAIN_PARSE:
    return "invalid peer cert chain";
  case FD_TLS_REASON_CV_PARSE:
    return "failed to decode CertificateVerify";
  case FD_TLS_REASON_CV_ENCODE:
    return "failed to encode CertificateVerify";
  case FD_TLS_REASON_ALPN_PARSE:
    return "failed to decode ALPN extension";
  case FD_TLS_REASON_ALPN_NEG:
    return "ALPN negotiation failed";
  case FD_TLS_REASON_NO_ALPN:
    return "peer did not send ALPN extension";
  case FD_TLS_REASON_POST_HS_MSG:
    return "unexpected post-handshake message type";
  case FD_TLS_REASON_KEY_UPDATE_PARSE:
    return "failed to parse KeyUpdate";
  case FD_TLS_REASON_CCS:
    return "unexpected ChangeCipherSpec record";
  case FD_TLS_REASON_ALERT_PARSE:
    return "malformed alert record";
  case FD_TLS_REASON_PEER_ALERT:
    return "peer sent a fatal alert";
  case FD_TLS_REASON_HS_INTERLEAVED:
    return "record interleaved with a fragmented handshake message";
  case FD_TLS_REASON_REC_TYPE:
    return "unexpected record layer content type";
  case FD_TLS_REASON_REC_OVERFLOW:
    return "record larger than the protocol allows";
  case FD_TLS_REASON_HS_KEY_CHANGE:
    return "handshake data follows a key change in the same record";
  case FD_TLS_REASON_HS_MSG_SIZE:
    return "handshake message length invalid";
  case FD_TLS_REASON_REC_MAC:
    return "record failed authentication";
  case FD_TLS_REASON_REC_PADDING:
    return "record has no content type byte";
  default:
    FD_LOG_WARNING(( "Missing fd_tls_reason_cstr code for %u (memory corruption?)", reason ));
    __attribute__((fallthrough));
  /* TODO need to add a lot more error reason codes */
  case FD_TLS_REASON_NULL:
    return "unknown reason";
  }
}
