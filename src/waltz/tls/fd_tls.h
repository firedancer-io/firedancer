#ifndef HEADER_fd_src_waltz_tls_fd_tls_h
#define HEADER_fd_src_waltz_tls_fd_tls_h

#include "fd_tls_estate.h"
#include "../../ballet/chacha/fd_chacha_rng.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/x509/fd_x509_ca_store.h"

/* fd_tls implements a subset of the TLS v1.3 (RFC 8446) handshake
   protocol.

   fd_tls is not a general purpose TLS library.  It only provides the
   TLS components required to secure peer-to-peer QUIC connections as
   they appear in Solana network protocol.  Specifics are listed below.

   Older TLS versions, such as TLS v1.2, are not supported.

   ### Peer Authentication

   Peers are authenticated with X.509 certificates containing Ed25519
   public keys.  Client cert authentication is optional; servers
   require it when req_client_cert is set.

   Outside of QUIC mode, the client additionally accepts servers with
   ECDSA P-256 and RSA (2048 to 4096 bit) leaf keys, signing the
   handshake with ecdsa_secp256r1_sha256 or rsa_pss_rsae_sha{256,384,
   512}, so that it can talk to Web PKI servers.

   ### Key Exchange

   Peers exchange symmetric keys using X25519MLKEM768, a post-quantum
   hybrid of ML-KEM-768 and X25519 (an Elliptic Curve Diffie-Hellman key
   exchange scheme using Curve25519).  Peers that do not support it fall
   back to X25519.  Clients send key shares for both groups.  Pre-shared
   keys and other key exchange schemes are currently not supported.

   ### Data Confidentiality and Integratity

   fd_tls provides an API for the TLS_AES_128_GCM_SHA256 cipher suite.
   Other cipher suites are currently not supported.

   ### References

   This library implements parts of protocols specified in the following
   IETF RFCs:

     RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
     https://datatracker.ietf.org/doc/html/rfc8446

     RFC 6066: Transport Layer Security (TLS) Extensions:
               Extension Definitions
     https://datatracker.ietf.org/doc/html/rfc6066

     RFC 9001: Using TLS to Secure QUIC
     https://datatracker.ietf.org/doc/html/rfc9001

     RFC 7919: Negotiated Finite Field Diffie-Hellman Ephemeral
               Parameters for Transport Layer Security (TLS)
     RFC 4492: Elliptic Curve Cryptography (ECC) Cipher Suites for
               Transport Layer Security (TLS)
     https://datatracker.ietf.org/doc/html/rfc7919
     https://datatracker.ietf.org/doc/html/rfc4492

     RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)
     https://datatracker.ietf.org/doc/html/rfc8032
     Note: fd_ed25519 uses stricter signature malleability checks!

     RFC 7748: Elliptic Curves for Security
     https://datatracker.ietf.org/doc/html/rfc7748

     RFC 5288: AES Galois Counter Mode (GCM) Cipher Suites for TLS
     https://datatracker.ietf.org/doc/html/rfc5288

     Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLSv1.3
     https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/ */

/* Constants **********************************************************/

/* FD_TLS_CV_SIGN_SZ is the size of the TLS 1.3 CertificateVerify
   signing payload: 64 bytes of 0x20 padding, the 33 byte context
   string, a zero separator and the 32 byte transcript hash (RFC 8446,
   Section 4.4.3). */

#define FD_TLS_CV_SIGN_SZ (130UL)

/* Callbacks **********************************************************/

/* fd_tls_secrets_fn_t is called by fd_tls when new encryption secrets
   have been generated.  {recv/send}_secret are used for incoming/out-
   going data respectively and point to a 32-byte buffer valid for the
   lifetime of the function call.  This function is invoked for each
   new encryption_level, which is FD_TLS_LEVEL_{HANDSHAKE,APPLICATION}.
   It is safe to discard handshake-level decryption secrets after the
   handshake has been completed. */

typedef void
(* fd_tls_secrets_fn_t)( void const * handshake,
                         void const * recv_secret,
                         void const * send_secret,
                         uint         encryption_level );

/* fd_tls_sendmsg_fn_t is called by fd_tls to request transmission of a
   TLS message to the peer.  msg points to a buffer containing msg_sz
   message bytes.  The smallest message size is 4 bytes (the size of a
   message header).  encryption_level indicates which key to use.
   flush==1 requests transmission of buffered data; more callbacks may
   follow in the same handshake call.  It is safe to "flush" (i.e.
   transmit data out through the NIC) even when flush==0.  Returns 1
   on success and 0 on failure. */

typedef int
(* fd_tls_sendmsg_fn_t)( void const * handshake,
                         void const * msg,
                         ulong        msg_sz,
                         uint         encryption_level,
                         int          flush );

/* fd_tls_quic_tp_self_fn_t is called by fd_tls to request QUIC
   transport params to be sent to the peer.  quic_tp points to the
   buffer that may hold serialized QUIC transport parameters (RFC
   Section 18). quic_tp_bufsz is the size of the buffer at quic_tp.
   Return value is actual serialized (<=quic_tp_bufsz) on success.
   On failure, returns (>quic_tp_bufsz) to indicate insufficient bufsz.
   (Zero implies success, however!) */

typedef ulong __attribute__((warn_unused_result))
(* fd_tls_quic_tp_self_fn_t)( void *  handshake,
                              uchar * quic_tp,
                              ulong   quic_tp_bufsz );

/* fd_tls_quic_tp_peer_fn_t is called by fd_tls to inform the user of
   the peer's QUIC transport params.  quic_tp points to the serialized
   QUIC transport parameters (RFC 9000 Section 18). quic_tp_sz is the
   serialized size.  Lifetime of quic_tp buffer ends at return. fd_tls
   does not do any validation on the peer's QUIC TP -- Please ensure
   your deserializer is robust given arbitrary data. */

typedef void
(* fd_tls_quic_tp_peer_fn_t)( void  *       handshake,
                              uchar const * quic_tp,
                              ulong         quic_tp_sz );

/* fd_tls_sign_fn_t is called by by fd_tls to request signing of a
   TLS 1.3 certificate verify payload.

   ctx is an arbitrary pointer that is provided as a callback argument.
   sig points to a 64 byte buffer where the implementor should store the
   ed25519 signature of the payload.  Payload will point to a
   FD_TLS_CV_SIGN_SZ byte buffer containing the TLS 1.3 CertificateVerify
   payload.

   This function must not fail.  Lifetime of the payload buffer ends at
   return.

   May be NULL for clients that never present a client certificate.  If
   such a client (or one without a cert_x509) receives a CertificateRequest,
   fd_tls does not abort: it sends a Certificate message with an empty
   certificate_list and no CertificateVerify, and continues the
   handshake (RFC 8446 Section 4.4.2).  The server then decides whether
   to proceed or to abort with an alert.  Servers must always install a
   signer. */

typedef void
(* fd_tls_sign_fn_t)( void *        ctx,
                      uchar         sig[ static FD_ED25519_SIG_SZ ],
                      uchar const   payload[ static FD_TLS_CV_SIGN_SZ ] );

struct fd_tls_sign_vt {
  void *           ctx;
  fd_tls_sign_fn_t sign_fn;
};

typedef struct fd_tls_sign_vt fd_tls_sign_t;

static inline void
fd_tls_sign( fd_tls_sign_t const * sign,
             uchar                 sig[ static FD_ED25519_SIG_SZ ],
             uchar const           payload[ static FD_TLS_CV_SIGN_SZ ] ) {
  sign->sign_fn( sign->ctx, sig, payload );
}

extern char const fd_tls13_cli_sign_prefix[ 98 ];
extern char const fd_tls13_srv_sign_prefix[ 98 ];

/* Public API *********************************************************/

/* Handshake state identifiers */

#define FD_TLS_HS_FAIL          ( 0) /* client, server */
#define FD_TLS_HS_CONNECTED     ( 1) /* client, server */
#define FD_TLS_HS_START         ( 2) /* client, server */
#define FD_TLS_HS_WAIT_CERT     ( 3) /* client, server */
#define FD_TLS_HS_WAIT_CV       ( 4) /* client, server */
#define FD_TLS_HS_WAIT_FINISHED ( 5) /* client, server */
#define FD_TLS_HS_WAIT_SH       ( 6) /* client */
#define FD_TLS_HS_WAIT_EE       ( 7) /* client */
#define FD_TLS_HS_WAIT_CERT_CR  ( 8) /* client */

/* TLS encryption levels */

#define FD_TLS_LEVEL_INITIAL     (0)
#define FD_TLS_LEVEL_EARLY       (1)
#define FD_TLS_LEVEL_HANDSHAKE   (2)
#define FD_TLS_LEVEL_APPLICATION (3)

/* FD_TLS_SERVER_CERT_SZ_MAX is the max permitted size of the DER-
   serialized X.509 server certificate. */

#define FD_TLS_SERVER_CERT_SZ_MAX (1011UL)

/* FD_TLS_SERVER_CERT_MSG_SZ_MAX is the max permitted size of the pre-
   buffered X.509 server certificate message. */

#define FD_TLS_SERVER_CERT_MSG_SZ_MAX (FD_TLS_SERVER_CERT_SZ_MAX+13UL)

/* FD_TLS_EXT_QUIC_PARAMS_SZ_MAX bounds the encoded QUIC transport
   parameters accepted in EncryptedExtensions. */

# define FD_TLS_EXT_QUIC_PARAMS_SZ_MAX (510UL)

/* fd_tls_t contains the local TLS config.  It is typically shared
   across multiple TLS handshakes. */

struct fd_tls {
  /* CSPRNG, caller-provided.  caller is responsible for reseeding.
     Used to generate ML-KEM secrets, thus must be seeded from
     cryptographically secure randomness. */
  fd_chacha_rng_t *   rng;
  fd_tls_secrets_fn_t secrets_fn;
  fd_tls_sendmsg_fn_t sendmsg_fn;

  /* QUIC specific callbacks -- Only called if quic flag is set.
     TODO: Will optional function pointers stall the pipeline? */
  fd_tls_quic_tp_self_fn_t quic_tp_self_fn;
  fd_tls_quic_tp_peer_fn_t quic_tp_peer_fn;

  /* Trust store for the server certificate chain (client mode).  If
     non-NULL, the chain is verified against it and against server_name
     (RFC 5280 path validation, RFC 6125 hostname matching) and the
     handshake is aborted on failure.  If NULL, no chain validation is
     done (QUIC peer-to-peer mode, or verification disabled). */
  fd_x509_ca_store_t const * ca_store;

  /* key_{private,public}_key is an X25519 key pair.  During the TLS
     handshake, it is used to establish symmetric encryption keys.
     kex_private_key is an arbitrary 32 byte vector.  It is recommended
     to generate a new X25519 key on startup from cryptographically
     secure randomness. kex_public_key is the corresponding public key
     curve point derived via fd_x25519_public.

     Security notes:
     - May not be changed while conns are active. */
  uchar kex_private_key[ 32 ];
  uchar kex_public_key [ 32 ];

   /* Signing function holding the Ed25519 key pair that identifies the
      server.  During TLS handshakes, used to sign a transcript of the
      handshake to prove to the peer that we are in possession of this
      key.  This function should sign with the Solana node identity key.

     Security notes:
     - May not be changed while conns are active.
     - Using a public key that is not derived from the private key may
       reveal the private key (!!!) */
  fd_tls_sign_t sign;

  /* cert_public_key is the Ed25519 public key that identifies the
     server.  Must be the public key corresponding to the Solana node
     identity key used by the signer function above. */
  uchar cert_public_key [ 32 ];

  /* X.509 certificate to present to peer (required for servers,
     optional for clients).
     SubjectPublicKeyInfo must be Ed25519 and match cert_public_key. */
  uchar cert_x509[ FD_TLS_SERVER_CERT_MSG_SZ_MAX ];
  ulong cert_x509_sz;

  /* ALPN protocol identifier.
     Format: <1 byte length prefix> <ASCII chars>.
     Is not NUL delimited. */
  uchar alpn[ 32 ];
  ulong alpn_sz;

  /* Server Name Indication (SNI) for client mode (RFC 6066).
     Set before starting a TLS client handshake.  Omitted when
     server_name_len==0 (e.g. QUIC mode).  NUL terminated. */
  char   server_name[ 254 ];
  ushort server_name_len;

  /* Flags */
  ulong quic            :  1;
  ulong req_client_cert :  1;  /* server: send CertificateRequest */
  ulong x25519_only     :  1;  /* do not negotiate X25519MLKEM768 */
  ulong _flags_reserved : 61;
};

typedef struct fd_tls fd_tls_t;

/* Extended Alert Reasons *********************************************/

/* fd_tls-specific error codes to identify reasons for alerts.  These
   can help with debugging when the error cause is not evident by the
   alert itself. */

#define FD_TLS_REASON_NULL            ( 0)

#define FD_TLS_REASON_ILLEGAL_STATE   ( 1)  /* illegal hs state */
#define FD_TLS_REASON_SENDMSG_FAIL    ( 2)  /* sendmsg callback failed */
#define FD_TLS_REASON_WRONG_ENC_LVL   ( 3)  /* wrong encryption level */

#define FD_TLS_REASON_X25519_FAIL     ( 9)  /* fd_x25519_exchange failed */
#define FD_TLS_REASON_NO_X509         (10)  /* no X.509 cert installed */
#define FD_TLS_REASON_WRONG_PUBKEY    (11)  /* peer cert has different pubkey than expected */
#define FD_TLS_REASON_ED25519_FAIL    (12)  /* Ed25519 signature validation failed */
#define FD_TLS_REASON_MLKEM_FAIL      (13)  /* invalid ML-KEM-768 public key */
#define FD_TLS_REASON_SECP256R1_FAIL  (14)  /* ECDSA P-256 signature validation failed */
#define FD_TLS_REASON_RSA_FAIL        (15)  /* RSA-PSS signature validation failed */

#define FD_TLS_REASON_CH_EXPECTED    (101)  /* wanted ClientHello, got another msg type */
#define FD_TLS_REASON_CH_PARSE       (103)  /* failed to parse ClientHello */
#define FD_TLS_REASON_CH_ENCODE      (104)  /* failed to encode ClientHello */
#define FD_TLS_REASON_CH_NO_QUIC     (106)  /* Missing QUIC transport params in ClientHello */
#define FD_TLS_REASON_CH_RETRY_KS    (107)  /* ClientHello still missing key share after a retry */
#define FD_TLS_REASON_CH_NEG_VER     (108)  /* Unsupported TLS version */
#define FD_TLS_REASON_CH_NEG_KX      (109)  /* Unsupported key exchange alg */
#define FD_TLS_REASON_CH_NEG_SIG     (110)  /* Unsupported signature alg */
#define FD_TLS_REASON_CH_NEG_CIPHER  (111)  /* Unsupported cipher suite */
#define FD_TLS_REASON_CH_SESSION_ID  (112)  /* QUIC ClientHello requested compatibility mode */

#define FD_TLS_REASON_SH_EXPECTED    (201)  /* wanted ServerHello, got another msg type */
#define FD_TLS_REASON_SH_PARSE       (203)  /* failed to parse ServerHello */
#define FD_TLS_REASON_SH_ENCODE      (204)  /* failed to encode ServerHello */
#define FD_TLS_REASON_SH_NEG_CIPHER  (205)  /* ServerHello selected unoffered cipher suite */
#define FD_TLS_REASON_SH_SESSION_ID  (206)  /* ServerHello session_id echo mismatch */

#define FD_TLS_REASON_EE_NO_QUIC     (301)  /* Missing QUIC transport params in EncryptedExtensions */
#define FD_TLS_REASON_EE_EXPECTED    (302)  /* wanted EncryptedExtensions, got another msg type */
#define FD_TLS_REASON_EE_PARSE       (304)  /* failed to parse EncryptedExtensions */
#define FD_TLS_REASON_EE_ENCODE      (305)  /* failed to encode EncryptedExtensions */
#define FD_TLS_REASON_QUIC_TP_OVERSZ (306)  /* Buffer overflow in QUIC transport params callback */

#define FD_TLS_REASON_CV_EXPECTED    (401)  /* wanted CertificateVerify, got another msg type */
#define FD_TLS_REASON_CV_SIGALG      (402)  /* CertificateVerify sig alg doesn't match cert key type */
#define FD_TLS_REASON_CV_PARSE       (404)  /* failed to parse CertificateVerify */
#define FD_TLS_REASON_CV_ENCODE      (405)  /* failed to encode CertificateVerify */

#define FD_TLS_REASON_CERT_CR_EXPECTED (501)  /* wanted Certificate or CertificateRequest, got another msg type */
#define FD_TLS_REASON_CERT_CR_PARSE    (503)  /* failed to parse Certificate or CertificateRequest */

#define FD_TLS_REASON_CERT_KEY_TYPE  (601)  /* unsupported certificate key type */
#define FD_TLS_REASON_CERT_EXPECTED  (602)  /* wanted Certificate, got another msg type */
#define FD_TLS_REASON_CERT_PARSE     (604)  /* failed to parse Certificate */
#define FD_TLS_REASON_X509_PARSE     (605)  /* X.509 DER parse failed */
#define FD_TLS_REASON_CERT_ENCODE    (606)  /* failed to encode Certificate */
#define FD_TLS_REASON_CERT_VERIFY    (607)  /* certificate chain failed verification against ca_store */

#define FD_TLS_REASON_CERT_CHAIN_EMPTY    (701)  /* cert chain contains no certs */
#define FD_TLS_REASON_CERT_CHAIN_PARSE    (702)  /* failed to parse cert chain */

#define FD_TLS_REASON_FINI_PARSE     (901)  /* invalid Finished message */
#define FD_TLS_REASON_FINI_EXPECTED  (902)  /* wanted Finished, got another msg type */
#define FD_TLS_REASON_FINI_FAIL      (904)  /* Finished data mismatch */

#define FD_TLS_REASON_ALPN_PARSE     (1001)  /* failed to parse ALPN */
#define FD_TLS_REASON_ALPN_NEG       (1002)  /* ALPN negotiation failed */
#define FD_TLS_REASON_NO_ALPN        (1003)  /* no ALPN extension */

#define FD_TLS_REASON_POST_HS_MSG      (1101)  /* unexpected post-handshake msg type */
#define FD_TLS_REASON_KEY_UPDATE_PARSE (1102)  /* failed to parse KeyUpdate */
#define FD_TLS_REASON_CCS              (1103)  /* unexpected ChangeCipherSpec record */
#define FD_TLS_REASON_ALERT_PARSE      (1104)  /* malformed alert record */
#define FD_TLS_REASON_PEER_ALERT       (1105)  /* peer sent a fatal alert */
#define FD_TLS_REASON_HS_INTERLEAVED   (1106)  /* record interleaved with a fragmented handshake message */
#define FD_TLS_REASON_REC_TYPE         (1108)  /* unexpected record layer content type */
#define FD_TLS_REASON_REC_OVERFLOW     (1109)  /* record larger than the protocol allows */
#define FD_TLS_REASON_HS_KEY_CHANGE    (1110)  /* handshake data follows a key change in the same record */
#define FD_TLS_REASON_HS_MSG_SIZE      (1111)  /* handshake message length invalid */
#define FD_TLS_REASON_REC_MAC          (1112)  /* record failed authentication */
#define FD_TLS_REASON_REC_PADDING      (1113)  /* record has no content type byte */

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_tls_align( void );

FD_FN_CONST ulong
fd_tls_footprint( void );

/* TODO document new/join/leave/delete */

void *
fd_tls_new( void * mem );

fd_tls_t *
fd_tls_join( void * );

void *
fd_tls_leave( fd_tls_t * );

void *
fd_tls_delete( void * );

char const *
fd_tls_alert_cstr( uint alert );

char const *
fd_tls_reason_cstr( uint reason );

/* fd_tls_server_handshake ingests a TLS message from the client.
   Synchronously processes the message (API may become async in the
   future).  Record must be complete (does not defragment).  Returns
   number of bytes read on success.  On failure, returns negated TLS
   alert code. */

long
fd_tls_server_handshake( fd_tls_t const *      tls,
                         fd_tls_estate_srv_t * handshake,
                         void const *          record,
                         ulong                 record_sz,
                         uint                  encryption_level );

/* fd_tls_client_handshake is the client-side equivalent of
   fd_tls_server_handshake.  Must not be called with messages sent after
   the handshake was completed (such as NewSessionTicket). */

long
fd_tls_client_handshake( fd_tls_t const *      client,
                         fd_tls_estate_cli_t * handshake,
                         void const *          record,
                         ulong                 record_sz,
                         uint                  encryption_level );

static inline long
fd_tls_handshake( fd_tls_t const *  tls,
                  fd_tls_estate_t * handshake,
                  void const *      record,
                  ulong             record_sz,
                  uint              encryption_level ) {
  if( handshake->base.server )
    return fd_tls_server_handshake( tls, &handshake->srv, record, record_sz, encryption_level );
  else
    return fd_tls_client_handshake( tls, &handshake->cli, record, record_sz, encryption_level );
}

/* fd_tls_hkdf_expand_label implements the TLS 1.3 HKDF-Expand function
   with SHA-256.  Writes the resulting hash to out.  secret is a 32 byte
   secret value.  label points to the label string.  label_sz is the
   number of chars in label (not including terminating NUL).  context
   points to the context byte array.  context_sz is the number of bytes
   in context.

   Constraints:

     out   !=NULL
     secret!=NULL
     label_sz  ==0 || label  !=NULL
     context_sz==0 || context!=NULL
     1<=out_sz    <=32
     0<=label_sz  <=64
     0<=context_sz<=64 */

void *
fd_tls_hkdf_expand_label( uchar *       out,
                          ulong         out_sz,
                          uchar const   secret[ static 32 ],
                          char const *  label,
                          ulong         label_sz,
                          uchar const * context,
                          ulong         context_sz );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_tls_fd_tls_h */
