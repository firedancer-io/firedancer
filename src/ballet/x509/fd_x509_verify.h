#ifndef HEADER_fd_src_ballet_x509_fd_x509_verify_h
#define HEADER_fd_src_ballet_x509_fd_x509_verify_h

/* fd_x509_verify.h provides certificate chain verification.  Walks the
   chain from leaf cert through intermediates to a trusted root CA,
   verifying each signature.

   Ensures:
   - Each cert on the path is signed by an issuer found among the other
     presented certs (in any order, RFC 8446 Section 4.4.2) or by a
     trust anchor
   - Where a presented cert is the issuer, its subject matches and it
     has basicConstraints cA=TRUE
   - The path terminates at a trust anchor in the CA store (one whose
     extKeyUsage, if any, permits serverAuth; the store loader drops
     the rest)
   - Hostname: the leaf cert's SAN must match the expected hostname
   - Every cert on the path is within its validity period
   - Leaf/issuer key usage restrictions met
   - Intermediate CA and trust anchor path length constraints are
     respected
   - dNSName, iPAddress and directoryName nameConstraints on
     intermediate CAs and on the trust anchor are respected; a
     constraint of any other name form rejects certs that carry a SAN of
     that form, and a CA constraining rfc822Name does not parse at all

   We do NOT check:
   - Certificate revocation (CRL / OCSP) */

#include "fd_x509.h"
#include "../../util/log/fd_log.h"
#include "fd_x509_ca_store.h"

/* FD_X509_CERT_SZ_MAX bounds each DER-encoded certificate accepted by
   the verifier.  64 KiB is well above ordinary web PKI cert sizes.

   FD_X509_CHAIN_MAX bounds the number of certs in a presented path. */

#define FD_X509_CERT_SZ_MAX (64UL<<10)
#define FD_X509_CHAIN_MAX   (8UL)

#define FD_X509_VERIFY_OK                  (0)
#define FD_X509_VERIFY_ERR_PARSE           (1)  /* certificate parse failed */
#define FD_X509_VERIFY_ERR_CHAIN_BREAK     (2)  /* empty/broken chain or verification budget exhausted */
#define FD_X509_VERIFY_ERR_SIG             (3)  /* signature verification failed */
#define FD_X509_VERIFY_ERR_CA_FLAG         (4)  /* intermediate lacks critical basicConstraints with CA set */
#define FD_X509_VERIFY_ERR_NO_TRUST_ANCHOR (5)  /* root not found in CA store */
#define FD_X509_VERIFY_ERR_HOSTNAME        (6)  /* SAN doesn't match hostname */
#define FD_X509_VERIFY_ERR_UNSUPPORTED     (7)  /* unsupported signature algorithm or leaf key type */
#define FD_X509_VERIFY_ERR_CHAIN_TOO_LONG  (8)  /* chain exceeds FD_X509_CHAIN_MAX */
#define FD_X509_VERIFY_ERR_TIME_PARSE      (9)  /* malformed validity period */
#define FD_X509_VERIFY_ERR_NOT_YET_VALID  (10)  /* now_unix < notBefore */
#define FD_X509_VERIFY_ERR_EXPIRED        (11)  /* now_unix > notAfter */
#define FD_X509_VERIFY_ERR_KEY_USAGE      (12)  /* keyUsage forbids this role */
#define FD_X509_VERIFY_ERR_EXT_KEY_USAGE  (13)  /* extKeyUsage lacks serverAuth */
#define FD_X509_VERIFY_ERR_PATH_LEN       (14)  /* basicConstraints path length exceeded */
#define FD_X509_VERIFY_ERR_CERT_TOO_LARGE (15)  /* cert exceeds FD_X509_CERT_SZ_MAX */
#define FD_X509_VERIFY_ERR_NAME_CONSTRAINT (16) /* CA nameConstraints rejected a name */

FD_PROTOTYPES_BEGIN

/* fd_x509_verify_chain verifies a TLS certificate chain.

   chain_der is an array of DER-encoded certificates, chain_der_sz is
   the corresponding array of sizes.  chain_cnt is the number of
   certificates.  The first entry is the leaf cert.

   ca_store is the trusted CA store to anchor the chain against.

   hostname/hostname_len is the expected server hostname for SAN
   matching. hostname may be NULL or hostname_len may be 0 to skip
   hostname verification.

   Returns FD_X509_VERIFY_OK on success, or a non-zero error code on
   failure. */
int
fd_x509_verify_chain( uchar const * const *        chain_der,
                      ulong const *                chain_der_sz,
                      ulong                        chain_cnt,
                      fd_x509_ca_store_t const *   ca_store,
                      char const *                 hostname,
                      ulong                        hostname_len,
                      long                         unix_seconds );

/* fd_x509_verify_tls_cert_msg verifies the server certificate chain
   carried in the body of a TLS 1.3 Certificate handshake message (RFC
   8446 Section 4.4.2), i.e. an empty certificate_request_context followed
   by a CertificateList.  Parses the chain, then verifies it with
   fd_x509_verify_chain.  ca_store, hostname and hostname_len are as
   documented there.

   Returns FD_X509_VERIFY_OK on success, or a non-zero error code on
   failure. */

int
fd_x509_verify_tls_cert_msg( uchar const *              cert_msg,
                             ulong                      cert_msg_sz,
                             fd_x509_ca_store_t const * ca_store,
                             char const *               hostname,
                             ulong                      hostname_len,
                             long                       unix_seconds );

/* fd_x509_unix_now_seconds returns the current wallclock time in
   seconds since the Unix epoch. */

FD_FN_UNUSED static inline long
fd_x509_unix_now_seconds( void ) {
  return fd_log_wallclock() / 1000000000L;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_x509_fd_x509_verify_h */
