#ifndef HEADER_fd_src_disco_keyguard_fd_keyguard_h
#define HEADER_fd_src_disco_keyguard_fd_keyguard_h

/* fd_keyguard creates digital signatures on behalf of validator
   components. */

#include "../fd_disco_base.h"

FD_PROTOTYPES_BEGIN

/* FD_KEYGUARD_SIGN_REQ_MTU is the maximum size (inclusive) of a signing
   request payload.  The payload in this case is the message byte array
   passed to fd_ed25519_sign. */

#define FD_KEYGUARD_SIGN_REQ_MTU (32768UL)


/* FD_KEYGUARD_AUTH_VOTERS_MAX is the maximum number of authorized voter
   keys the sign tile holds besides the identity.  An authority_idx is
   ULONG_MAX for the identity or in [0,FD_KEYGUARD_AUTH_VOTERS_MAX).
   Vote transaction and Alpenglow vote signing requests encode
   authority_idx in 4 bits of the frag sig. */

#define FD_KEYGUARD_AUTH_VOTERS_MAX (16UL)
FD_STATIC_ASSERT( FD_KEYGUARD_AUTH_VOTERS_MAX<=16UL, auth_voters_max_fits_sign_request );

/* Role definitions ***************************************************/

#define FD_KEYGUARD_ROLE_GOSSIP       (1)  /* gossip participant */
#define FD_KEYGUARD_ROLE_LEADER       (2)  /* block producer (shreds) */
#define FD_KEYGUARD_ROLE_REPAIR       (4)  /* Repair tile */
#define FD_KEYGUARD_ROLE_BUNDLE       (5)  /* Bundle tile */
#define FD_KEYGUARD_ROLE_EVENT        (6)  /* Event tile */
#define FD_KEYGUARD_ROLE_BUNDLE_CRANK (7)  /* Sign cranking transactions for bundle tips */
#define FD_KEYGUARD_ROLE_RSERVE       (8)  /* Repair server tile */
#define FD_KEYGUARD_ROLE_VOTOR        (9)  /* Alpenglow votor tile (QUIC TLS, vote history file) */
#define FD_KEYGUARD_ROLE_FAILOV       (10) /* Failover admission proof and TLS */
#define FD_KEYGUARD_ROLE_CNT          (11) /* number of known roles */

/* The failover identity signs admission proofs, TLS, and the
   admission payload. */
#define FD_KEYGUARD_FAILOVER_CLIENT_DOMAIN "FD_FAILOVER_CLI1"
#define FD_KEYGUARD_FAILOVER_SERVER_DOMAIN "FD_FAILOVER_SRV1"
#define FD_KEYGUARD_FAILOVER_DOMAIN_SZ     (16UL)
#define FD_KEYGUARD_FAILOVER_PROOF_SZ      (FD_KEYGUARD_FAILOVER_DOMAIN_SZ+32UL)

/* The bundle tile signs a BAM node login challenge as the label,
   including its NUL terminator, followed by the challenge string. */
#define FD_KEYGUARD_BAM_AUTH_LABEL    "X_OFF_CHAIN_JITO_BAM_V1"
#define FD_KEYGUARD_BAM_AUTH_LABEL_SZ (sizeof(FD_KEYGUARD_BAM_AUTH_LABEL))
#define FD_KEYGUARD_BAM_CHALLENGE_MAX (127UL)
#define FD_KEYGUARD_BAM_AUTH_MTU      (FD_KEYGUARD_BAM_AUTH_LABEL_SZ+FD_KEYGUARD_BAM_CHALLENGE_MAX)

/* The bundle tile signs a Gravity relay login as the 8-byte magic
   followed by the 32-byte identity pubkey and 32-byte challenge. */
#define FD_KEYGUARD_GRAVITY_AUTH_PREFIX    "SOLGTC01"
#define FD_KEYGUARD_GRAVITY_AUTH_PREFIX_SZ (8UL)
#define FD_KEYGUARD_GRAVITY_AUTH_SZ        (FD_KEYGUARD_GRAVITY_AUTH_PREFIX_SZ+32UL+32UL)

/* Payload types ******************************************************/

#define FD_KEYGUARD_PAYLOAD_LG_TXN          ( 0)  /* Solana transaction message (e.g. vote) */
#define FD_KEYGUARD_PAYLOAD_LG_GOSSIP       ( 1)  /* Gossip CrdsData */
#define FD_KEYGUARD_PAYLOAD_LG_PRUNE        ( 2)  /* Gossip PruneData */
#define FD_KEYGUARD_PAYLOAD_LG_SHRED        ( 3)  /* Solana legacy or merkle shred */
#define FD_KEYGUARD_PAYLOAD_LG_TLS_CV       ( 4)  /* TLS 1.3 certificate verify payload */
#define FD_KEYGUARD_PAYLOAD_LG_REPAIR       ( 6)  /* RepairProtocol */
#define FD_KEYGUARD_PAYLOAD_LG_PING         ( 7)  /* Gossip ping protocol */
#define FD_KEYGUARD_PAYLOAD_LG_BUNDLE       ( 8)  /* Bundle block producer authentication */
#define FD_KEYGUARD_PAYLOAD_LG_EVENT        ( 9)  /* Event reporter authentication */
#define FD_KEYGUARD_PAYLOAD_LG_PONG         (10)  /* Gossip/Repair ping/pong protocol */
#define FD_KEYGUARD_PAYLOAD_LG_AG_VOTE      (11)  /* Alpenglow BLS vote */
#define FD_KEYGUARD_PAYLOAD_LG_BLS_PUBKEY   (12)  /* Alpenglow BLS public key query */
#define FD_KEYGUARD_PAYLOAD_LG_VOTE_HISTORY (14)  /* Alpenglow vote history file */
#define FD_KEYGUARD_PAYLOAD_LG_FAILOV       (15)  /* Failover admission proof */
#define FD_KEYGUARD_PAYLOAD_LG_BAM          (16)  /* BAM node authentication */
#define FD_KEYGUARD_PAYLOAD_LG_GRAVITY      (17)  /* Gravity relay login */

#define FD_KEYGUARD_PAYLOAD_TXN          (1UL<<FD_KEYGUARD_PAYLOAD_LG_TXN         )
#define FD_KEYGUARD_PAYLOAD_GOSSIP       (1UL<<FD_KEYGUARD_PAYLOAD_LG_GOSSIP      )
#define FD_KEYGUARD_PAYLOAD_PRUNE        (1UL<<FD_KEYGUARD_PAYLOAD_LG_PRUNE       )
#define FD_KEYGUARD_PAYLOAD_SHRED        (1UL<<FD_KEYGUARD_PAYLOAD_LG_SHRED       )
#define FD_KEYGUARD_PAYLOAD_TLS_CV       (1UL<<FD_KEYGUARD_PAYLOAD_LG_TLS_CV      )
#define FD_KEYGUARD_PAYLOAD_REPAIR       (1UL<<FD_KEYGUARD_PAYLOAD_LG_REPAIR      )
#define FD_KEYGUARD_PAYLOAD_PING         (1UL<<FD_KEYGUARD_PAYLOAD_LG_PING        )
#define FD_KEYGUARD_PAYLOAD_BUNDLE       (1UL<<FD_KEYGUARD_PAYLOAD_LG_BUNDLE      )
#define FD_KEYGUARD_PAYLOAD_EVENT        (1UL<<FD_KEYGUARD_PAYLOAD_LG_EVENT       )
#define FD_KEYGUARD_PAYLOAD_PONG         (1UL<<FD_KEYGUARD_PAYLOAD_LG_PONG        )
#define FD_KEYGUARD_PAYLOAD_AG_VOTE      (1UL<<FD_KEYGUARD_PAYLOAD_LG_AG_VOTE     )
#define FD_KEYGUARD_PAYLOAD_BLS_PUBKEY   (1UL<<FD_KEYGUARD_PAYLOAD_LG_BLS_PUBKEY  )
#define FD_KEYGUARD_PAYLOAD_VOTE_HISTORY (1UL<<FD_KEYGUARD_PAYLOAD_LG_VOTE_HISTORY)
#define FD_KEYGUARD_PAYLOAD_FAILOV       (1UL<<FD_KEYGUARD_PAYLOAD_LG_FAILOV      )
#define FD_KEYGUARD_PAYLOAD_BAM          (1UL<<FD_KEYGUARD_PAYLOAD_LG_BAM         )
#define FD_KEYGUARD_PAYLOAD_GRAVITY      (1UL<<FD_KEYGUARD_PAYLOAD_LG_GRAVITY     )

/* Sign types *********************************************************/

#define FD_KEYGUARD_SIGN_TYPE_ED25519               (0)  /* ed25519_sign(input) */
#define FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519        (1)  /* ed25519_sign(sha256(data)) */
#define FD_KEYGUARD_SIGN_TYPE_PUBKEY_CONCAT_ED25519 (2)  /* ed25519_sign(pubkey-data) */
#define FD_KEYGUARD_SIGN_TYPE_BLS                   (3)  /* bls_sign(vote) */
#define FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY            (4)  /* ulong authority index -> 48-byte public key, no signing */
#define FD_KEYGUARD_SIGN_TYPE_CNT                   (5)  /* number of sign types */

/* Type confusion/ambiguity checks ************************************/

/* fd_keyguard_payload_match returns a bitwise OR of
   FD_KEYGUARD_PAYLOAD_{...}.

   [data,data+sz) is the payload that is requested to be signed.

   sign_type is in FD_KEYGUARD_SIGN_TYPE_{...}.

   Returns 0 if none matched.  fd_ulong_popcnt(return value) is 1 if the
   payload is unambiguously of a single type. */

FD_FN_PURE ulong
fd_keyguard_payload_match( uchar const * data,
                           ulong         sz,
                           int           sign_type );

/* Authorization ******************************************************/

struct fd_keyguard_authority {
  uchar identity_pubkey[32];
  /* Pack tile is allowed to sign a transaction that invokes these two
     programs that come from the config.toml.  We need to check these
     programs, because otherwise an attacker with RCE on pack can make
     the validator sign a transaction that invokes their malicious
     program which drains the identity key. */
  uchar tip_payment_program[32];
  uchar tip_distribution_program[32];
};

typedef struct fd_keyguard_authority fd_keyguard_authority_t;

/* fd_keyguard_payload_authorize decides whether the keyguard accepts
   a signing request.

   [data,data+sz) is the payload that is requested to be signed.

   role is one of FD_KEYGUARD_ROLE_{...}.  It is assumed that the origin
   of the request was previously authorized for the given role.

   Returns 1 if authorized, otherwise 0.

   This function is more restrictive than the respective
   fd_keyguard_payload_matches functions. */

int
fd_keyguard_payload_authorize( fd_keyguard_authority_t const * authority,
                               uchar const *                   data,
                               ulong                           sz,
                               int                             role,
                               int                             sign_type );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_keyguard_fd_keyguard_h */
