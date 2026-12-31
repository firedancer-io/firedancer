#define _GNU_SOURCE
#include "../tiles.h"

#include <linux/futex.h>
#include "generated/fd_sign_tile_seccomp.h"

#include "../keyguard/fd_keyguard.h"
#include "../keyguard/fd_keyguard_bls.h"
#include "../keyguard/fd_keyload.h"
#include "../keyguard/fd_keyswitch.h"
#include "../../discof/admin/fd_adminctl.h"
#include "../../ballet/base58/fd_base58.h"
#include "../metrics/fd_metrics.h"
#include "../../ballet/bls/fd_bls.h"
#include "../../ballet/hmac/fd_hkdf.h"
#include "../../ballet/hmac/fd_hmac.h"
#include "../../ballet/mldsa44/fd_mldsa44.h"

#include "../../util/hist/fd_histf.h"

#include <errno.h>
#include <sys/mman.h>

#define MAX_IN (32UL)

#define FD_KEYGUARD_BLS_KEY_MAX (FD_KEYGUARD_AUTH_VOTERS_MAX+1UL) /* identity plus authorized voters */

FD_STATIC_ASSERT( sizeof(fd_keyguard_bls_key_t)*FD_KEYGUARD_BLS_KEY_MAX<=4096UL, bls_keys_fit_protected_page );

typedef struct {
  uchar public_key [ FD_MLDSA44_PUBKEY_SZ  ];
  uchar private_key[ FD_MLDSA44_PRIVKEY_SZ ];
} fd_failover_mldsa44_key_t;

FD_STATIC_ASSERT( sizeof(fd_failover_mldsa44_key_t)*FD_KEYGUARD_FAILOVER_KEY_CNT<=2UL*4096UL, failover_keys_fit_protected_pages );
FD_STATIC_ASSERT( FD_MLDSA44_SEED_SZ==FD_SHA256_HASH_SZ, failover_seed_sz );
FD_STATIC_ASSERT( FD_MLDSA44_PUBKEY_SZ<=FD_KEYGUARD_FAILOVER_HYBRID_SZ, failover_pubkey_fits_response );

/* fd_sign_in_ctx_t is a context object for each in (producer) mcache
   connected to the sign tile. */

struct fd_sign_out_ctx {
  fd_wksp_t * out_mem;
  ulong       out_chunk0;
  ulong       out_wmark;
  ulong       out_chunk;
};
typedef struct fd_sign_out_ctx fd_sign_out_ctx_t;

struct fd_sign_in_ctx {
  int              role;
  fd_wksp_t *      mem;
  ulong            chunk0;
  ulong            wmark;
  ulong            mtu;
};
typedef struct fd_sign_in_ctx fd_sign_in_ctx_t;

typedef struct {
  uchar             _data[ FD_KEYGUARD_SIGN_REQ_MTU ];

  /* Pre-staged with the public key base58 encoded, followed by "-" in the first bytes */
  ulong public_key_base58_sz;
  uchar concat[ FD_BASE58_ENCODED_32_SZ+1UL+9UL ];

  fd_sign_in_ctx_t  in[ MAX_IN ];
  fd_sign_out_ctx_t out[ MAX_IN ];

  fd_sha512_t       sha512 [ 1 ];

  fd_keyswitch_t *  keyswitch;

  fd_keyswitch_t *  av_keyswitch; /* authorized voters */

  uchar *           public_key;
  uchar *           private_key;

  uchar const *               failover_junk_key;     /* the junk key that failover installs after it hands away its staked identity, NULL if none */
  uchar *                     failover_key;          /* the staked identity failover hands off */
  fd_failover_mldsa44_key_t * failover_mldsa44_keys; /* admission and TLS keys derived from failover_key on sign tile 0 */

  fd_keyguard_bls_key_t * bls_keys;

  uchar *           mldsa44_private_key;   /* derived from the identity */

  uchar tip_payment_program     [32];
  uchar tip_distribution_program[32];

  ulong             authorized_voters_cnt;
  uchar             authorized_voter_pubkeys[ FD_KEYGUARD_AUTH_VOTERS_MAX ][ 32UL ];
  uchar          (* authorized_voter_private_keys)[ 32UL ];

  fd_histf_t        sign_duration[1];
} fd_sign_ctx_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return alignof( fd_sign_ctx_t );
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  (void)tile;
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_sign_ctx_t ), sizeof( fd_sign_ctx_t ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static void FD_FN_SENSITIVE
derive_fields( fd_sign_ctx_t * ctx ) {
  uchar check_public_key[ 32 ];
  fd_ed25519_public_from_private( check_public_key, ctx->private_key, ctx->sha512 );
  if( FD_UNLIKELY( memcmp( check_public_key, ctx->public_key, 32UL ) ) )
    FD_LOG_EMERG(( "The public key in the identity key file does not match the public key derived from the private key. "
                   "Firedancer will not use the key pair to sign as it might leak the private key." ));

  fd_base58_encode_32( ctx->public_key, &ctx->public_key_base58_sz, (char *)ctx->concat );
  ctx->concat[ ctx->public_key_base58_sz ] = '-';

  fd_keyguard_bls_key_derive( &ctx->bls_keys[ 0 ], ctx->public_key, ctx->private_key, ctx->sha512 );

  /* Like the BLS key, the ML-DSA-44 key is derived from the ed25519
     signature of a fixed string. */

  uchar ikm [ FD_ED25519_SIG_SZ    ];
  uchar seed[ FD_MLDSA44_SEED_SZ   ];
  uchar pub [ FD_MLDSA44_PUBKEY_SZ ];
  fd_ed25519_sign( ikm, (uchar const *)"mldsa44-key-derive-alpenglow", 28UL, ctx->public_key, ctx->private_key, ctx->sha512 );
  fd_sha256_hash( ikm, sizeof(ikm), seed );
  fd_mldsa44_keygen( pub, ctx->mldsa44_private_key, seed );
  fd_memzero_explicit( ikm,  sizeof(ikm)  );
  fd_memzero_explicit( seed, sizeof(seed) );
}

static void FD_FN_SENSITIVE
derive_failover_keys( fd_sign_ctx_t * ctx ) {
  if( !ctx->failover_mldsa44_keys ) return;

  static uchar const salt[ FD_SHA256_HASH_SZ ] = {0};
  static uchar const admission[] = "fd-failover/2/ML-DSA-44/admission\x01";
  static uchar const tls[]       = "fd-failover/2/ML-DSA-44/tls\x01";
  uchar prk [ FD_SHA256_HASH_SZ  ];
  uchar seed[ FD_MLDSA44_SEED_SZ ];
  fd_hkdf_extract( prk, salt, sizeof(salt), ctx->failover_key, 32UL );

  fd_failover_mldsa44_key_t * admission_key = &ctx->failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_ADMISSION ];
  fd_failover_mldsa44_key_t * tls_key       = &ctx->failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_TLS       ];
  fd_hmac_sha256( admission, sizeof(admission)-1UL, prk, sizeof(prk), seed );
  fd_mldsa44_keygen( admission_key->public_key, admission_key->private_key, seed );
  fd_hmac_sha256( tls, sizeof(tls)-1UL, prk, sizeof(prk), seed );
  fd_mldsa44_keygen( tls_key->public_key, tls_key->private_key, seed );
  fd_memzero_explicit( prk,  sizeof(prk)  );
  fd_memzero_explicit( seed, sizeof(seed) );
}

/* A failover switch passes only a public key, we copy the junk key or
   the failover identity into the identity key. */

static void FD_FN_SENSITIVE
failover_select( fd_sign_ctx_t * ctx ) {
  uchar const * selected = NULL;
  if(      fd_memeq( ctx->keyswitch->bytes, ctx->failover_junk_key+32UL, 32UL ) ) selected = ctx->failover_junk_key;
  else if( fd_memeq( ctx->keyswitch->bytes, ctx->failover_key+32UL,      32UL ) ) selected = ctx->failover_key;
  if( FD_UNLIKELY( !selected ) ) FD_LOG_ERR(( "identity switch selects a key that is neither the junk key nor the failover identity" ));
  fd_memzero_explicit( ctx->keyswitch->bytes, 64UL );
  fd_memcpy( ctx->private_key, selected,       32UL );
  fd_memcpy( ctx->public_key,  selected+32UL,  32UL );
  derive_fields( ctx );
  fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
}

static int
failover_identity_allowed( fd_sign_ctx_t const * ctx,
                           uchar const *         pubkey ) {
  for( ulong i=0UL; i<ctx->authorized_voters_cnt; i++ ) {
    if( fd_memeq( pubkey, ctx->authorized_voter_pubkeys[ i ], 32UL ) ) return 0;
  }
  return 1;
}

/* Handles the failover keyswitch params (prepare, check, pubkey select)
   and returns 1 if fully handled.  Returns 0 for a normal keypair switch. */

static int FD_FN_SENSITIVE
failover_keyswitch( fd_sign_ctx_t * ctx ) {
  if( FD_LIKELY( fd_keyswitch_state_query( ctx->keyswitch )!=FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) return 1;
  ulong param = fd_keyswitch_param_query( ctx->keyswitch );
  if( FD_UNLIKELY( param==FD_KEYSWITCH_PARAM_IDENTITY_PREPARE ) ) {
    int allowed = failover_identity_allowed( ctx, ctx->keyswitch->bytes+32UL );
    if( FD_LIKELY( allowed ) ) fd_memcpy( ctx->failover_key, ctx->keyswitch->bytes, 64UL );
    fd_memzero_explicit( ctx->keyswitch->bytes, 64UL );
    if( FD_LIKELY( allowed ) ) derive_failover_keys( ctx );
    ctx->keyswitch->result = allowed ? FD_ADMINCTL_RESULT_SUCCESS : FD_SET_IDENTITY_RESULT_AUTHORIZED_VOTER;
    fd_keyswitch_state( ctx->keyswitch, allowed ? FD_KEYSWITCH_STATE_COMPLETED : FD_KEYSWITCH_STATE_FAILED );
    return 1;
  }
  if( FD_UNLIKELY( param==FD_KEYSWITCH_PARAM_IDENTITY_CHECK ) ) {
    int allowed = failover_identity_allowed( ctx, ctx->keyswitch->bytes );
    fd_memzero_explicit( ctx->keyswitch->bytes, 64UL );
    ctx->keyswitch->result = allowed ? FD_ADMINCTL_RESULT_SUCCESS : FD_SET_IDENTITY_RESULT_AUTHORIZED_VOTER;
    fd_keyswitch_state( ctx->keyswitch, allowed ? FD_KEYSWITCH_STATE_COMPLETED : FD_KEYSWITCH_STATE_FAILED );
    return 1;
  }
  if( FD_UNLIKELY( param==FD_KEYSWITCH_PARAM_IDENTITY_PUBKEY ) ) {
    failover_select( ctx );
    return 1;
  }
  FD_TEST( param==FD_KEYSWITCH_PARAM_IDENTITY_KEYPAIR );
  fd_memcpy( ctx->failover_key, ctx->keyswitch->bytes, 64UL );
  return 0;
}

static void FD_FN_SENSITIVE
during_housekeeping_sensitive( fd_sign_ctx_t * ctx ) {
  int identity_handled = ctx->failover_junk_key && failover_keyswitch( ctx );

  if( FD_UNLIKELY( !identity_handled && fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    memcpy( ctx->private_key, ctx->keyswitch->bytes, 32UL );
    fd_memzero_explicit( ctx->keyswitch->bytes, 32UL );
    FD_COMPILER_MFENCE();
    memcpy( ctx->public_key, ctx->keyswitch->bytes+32UL, 32UL );

    derive_fields( ctx );
    derive_failover_keys( ctx );
    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }

  /* firedancer only */

  if( FD_UNLIKELY( ctx->av_keyswitch && fd_keyswitch_state_query( ctx->av_keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    ulong param = fd_keyswitch_param_query( ctx->av_keyswitch );
    if( FD_LIKELY( param==FD_KEYSWITCH_PARAM_AV_ADD ) ) {
      if( FD_UNLIKELY( ctx->authorized_voters_cnt==FD_KEYGUARD_AUTH_VOTERS_MAX ) ) {
        FD_LOG_WARNING(( "keyswitch failed: maximum number of authorized voters reached" ));
        fd_memzero_explicit( ctx->av_keyswitch->bytes, 64UL );
        ctx->av_keyswitch->result = FD_ADD_AUTHORIZED_VOTER_RESULT_MAX_AUTH_VOTERS;
        fd_keyswitch_state( ctx->av_keyswitch, FD_KEYSWITCH_STATE_FAILED );
        return;
      }
      for( ulong i=0UL; i<ctx->authorized_voters_cnt; i++ ) {
        if( FD_UNLIKELY( !memcmp( ctx->authorized_voter_pubkeys[ i ], ctx->av_keyswitch->bytes+32UL, 32UL ) ) ) {
          FD_BASE58_ENCODE_32_BYTES( ctx->authorized_voter_pubkeys[ i ], pubkey_b58 );
          FD_LOG_WARNING(( "keyswitch failed: authorized voter key duplicate (%s)", pubkey_b58 ));
          fd_memzero_explicit( ctx->av_keyswitch->bytes, 64UL );
          ctx->av_keyswitch->result = FD_ADD_AUTHORIZED_VOTER_RESULT_DUPLICATE_AUTH_VOTER;
          fd_keyswitch_state( ctx->av_keyswitch, FD_KEYSWITCH_STATE_FAILED );
          return;
        }
      }

      memcpy( ctx->authorized_voter_private_keys[ ctx->authorized_voters_cnt ], ctx->av_keyswitch->bytes, 32UL );
      fd_memzero_explicit( ctx->av_keyswitch->bytes, 32UL );
      FD_COMPILER_MFENCE();
      memcpy( ctx->authorized_voter_pubkeys[ ctx->authorized_voters_cnt ], ctx->av_keyswitch->bytes + 32UL, 32UL );
      fd_keyguard_bls_key_derive( &ctx->bls_keys[ ctx->authorized_voters_cnt+1UL ],
                                  ctx->authorized_voter_pubkeys[ ctx->authorized_voters_cnt ],
                                  ctx->authorized_voter_private_keys[ ctx->authorized_voters_cnt ],
                                  ctx->sha512 );
      ctx->authorized_voters_cnt++;
    } else if( FD_LIKELY( param==FD_KEYSWITCH_PARAM_AV_CLEAR ) ) {
      fd_memzero_explicit( ctx->authorized_voter_private_keys, 32UL*FD_KEYGUARD_AUTH_VOTERS_MAX                            );
      fd_memzero_explicit( ctx->authorized_voter_pubkeys,      sizeof( ctx->authorized_voter_pubkeys                     ) );
      fd_memzero_explicit( ctx->bls_keys+1,                    sizeof(fd_keyguard_bls_key_t)*(FD_KEYGUARD_BLS_KEY_MAX-1UL) );
      ctx->authorized_voters_cnt = 0UL;
    } else {
      FD_LOG_CRIT(( "keyswitch: unexpected authorized voter operation %lu", param ));
    }
    fd_keyswitch_state( ctx->av_keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }
}

static inline void
during_housekeeping( fd_sign_ctx_t * ctx ) {
  during_housekeeping_sensitive( ctx );
}

static inline void
metrics_write( fd_sign_ctx_t * ctx ) {
  FD_MHIST_COPY( SIGN, SIGN_DURATION_NANOS, ctx->sign_duration );
}

static void FD_FN_SENSITIVE
during_frag_sensitive( void * _ctx,
                       ulong  in_idx,
                       ulong  seq,
                       ulong  sig,
                       ulong  chunk,
                       ulong  sz ) {
  (void)seq;
  (void)sig;

  fd_sign_ctx_t * ctx = (fd_sign_ctx_t *)_ctx;
  FD_TEST( in_idx<MAX_IN );

  int   role = ctx->in[ in_idx ].role;
  ulong mtu  = ctx->in[ in_idx ].mtu;

  if( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>mtu ) {
    FD_LOG_EMERG(( "oversz or out of bounds signing request (role=%d chunk=%lu sz=%lu mtu=%lu, chunk0=%lu, wmark=%lu)", role, chunk, sz, mtu, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
  }

  void * src = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
  fd_memcpy( ctx->_data, src, sz );
}


static void
during_frag( void * _ctx,
             ulong  in_idx,
             ulong  seq,
             ulong  sig,
             ulong  chunk,
             ulong  sz,
             ulong  ctl FD_PARAM_UNUSED ) {
  during_frag_sensitive( _ctx, in_idx, seq, sig, chunk, sz );
}

/* The failover identity signs the admission proofs and the TLS
   handshakes of the failover channel. */

static void FD_FN_SENSITIVE
failover_sign( fd_sign_ctx_t * ctx,
               uchar *         dst,
               ulong           sz ) {
  fd_ed25519_sign( dst, ctx->_data, sz, ctx->failover_key+32UL, ctx->failover_key, ctx->sha512 );
}

static void FD_FN_SENSITIVE
after_frag_sensitive( void *              _ctx,
                      ulong               in_idx,
                      ulong               seq,
                      ulong               sig,
                      ulong               sz,
                      ulong               tsorig,
                      ulong               tspub,
                      fd_stem_context_t * stem ) {
  (void)seq;
  (void)tspub;

  fd_sign_ctx_t * ctx = (fd_sign_ctx_t *)_ctx;

  /* The lower 32 bits are used to specify the sign type.

     If the frag is coming from the repair tile, then the upper 32 bits
     contain the repair tile nonce to identify the request.

     If the frag is coming from the send tile, then the upper 32 bits
     contain the index of the authorized voter that needs to sign the
     vote transaction.  The next 4 least significant bits are used to
     encode the index of the authorized voter that a signature is needed
     from.

     BLS requests from the votor tile encode the upper 32 bits the same
     way, except that a set least significant bit selects the authorized
     voter's key in place of the identity's instead of adding a second
     signature. */
  int sign_type = (int)(uint)(sig);

  FD_TEST( in_idx<MAX_IN );

  int role = ctx->in[ in_idx ].role;

  fd_keyguard_authority_t authority = {0};
  memcpy( authority.identity_pubkey,          ctx->public_key,               32UL );
  memcpy( authority.tip_payment_program,      ctx->tip_payment_program,      32UL );
  memcpy( authority.tip_distribution_program, ctx->tip_distribution_program, 32UL );

  if( FD_UNLIKELY( !fd_keyguard_payload_authorize( &authority, ctx->_data, sz, role, sign_type ) ) ) {
    FD_LOG_EMERG(( "fd_keyguard_payload_authorize failed (role=%d sign_type=%d)", role, sign_type ));
  }

  long sign_duration = -fd_tickcount();

  uchar * dst    = fd_chunk_to_laddr( ctx->out[ in_idx ].out_mem, ctx->out[ in_idx ].out_chunk );
  ulong   out_sz = 64UL;

  switch( sign_type ) {
  case FD_KEYGUARD_SIGN_TYPE_ED25519: {
    if( FD_UNLIKELY( role==FD_KEYGUARD_ROLE_FAILOV ) ) { failover_sign( ctx, dst, sz ); break; }
    fd_ed25519_sign( dst, ctx->_data, sz, ctx->public_key, ctx->private_key, ctx->sha512 );
    break;
  }
  case FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519: {
    uchar hash[ 32 ];
    fd_sha256_hash( ctx->_data, sz, hash );
    fd_ed25519_sign( dst, hash, 32UL, ctx->public_key, ctx->private_key, ctx->sha512 );
    break;
  }
  case FD_KEYGUARD_SIGN_TYPE_PUBKEY_CONCAT_ED25519: {
    memcpy( ctx->concat+ctx->public_key_base58_sz+1UL, ctx->_data, 9UL );
    fd_ed25519_sign( dst, ctx->concat, ctx->public_key_base58_sz+1UL+9UL, ctx->public_key, ctx->private_key, ctx->sha512 );
    break;
  }
  case FD_KEYGUARD_SIGN_TYPE_BLS: {
    ulong key_idx = 0UL;
    if( (sig>>32) & 1UL ) {
      ulong authority_idx = (sig >> 33) & 0xFUL;
      if( FD_UNLIKELY( authority_idx>=ctx->authorized_voters_cnt ) ) {
        FD_LOG_CRIT(( "invalid sign request from in_idx=%lu: authority_idx=%lu out of range (authorized_voters_cnt=%lu)", in_idx, authority_idx, ctx->authorized_voters_cnt ));
      }
      key_idx = authority_idx+1UL;
    }

    fd_bls_sig_t bls_sig[1];
    fd_bls_sec_sign( &ctx->bls_keys[ key_idx ].secret_key, ctx->_data, sz, bls_sig );
    fd_bls_sig_ser( bls_sig, dst );
    out_sz = FD_BLS_SIG_SZ;
    break;
  }
  case FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY: {
    if( FD_UNLIKELY( sig!=FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY ) ) {
      FD_LOG_EMERG(( "invalid BLS public key request (sig=%lu)", sig ));
    }
    ulong authority_idx = FD_LOAD( ulong, ctx->_data );
    if( FD_UNLIKELY( authority_idx!=ULONG_MAX && authority_idx>=ctx->authorized_voters_cnt ) ) {
      FD_LOG_CRIT(( "invalid BLS public key request from in_idx=%lu: authority_idx=%lu out of range (authorized_voters_cnt=%lu)", in_idx, authority_idx, ctx->authorized_voters_cnt ));
    }
    ulong key_idx = authority_idx==ULONG_MAX ? 0UL : authority_idx+1UL;
    memcpy( dst, ctx->bls_keys[ key_idx ].public_key, FD_BLS_PUB_COMPRESSED_SZ );
    out_sz = FD_BLS_PUB_COMPRESSED_SZ;
    break;
  }
  case FD_KEYGUARD_SIGN_TYPE_MLDSA44: {
    uchar const rnd[ FD_MLDSA44_RND_SZ ] = {0}; /* deterministic variant */
    fd_mldsa44_sign( dst, ctx->_data, sz, ctx->mldsa44_private_key, (uchar const *)"ALPENGLOW_PQF", 13UL, rnd );
    out_sz = FD_MLDSA44_SIG_SZ;
    break;
  }
  case FD_KEYGUARD_SIGN_TYPE_FAILOV_PUBKEY: {
    FD_TEST( sig==FD_KEYGUARD_SIGN_TYPE_FAILOV_PUBKEY && ctx->_data[0]<FD_KEYGUARD_FAILOVER_KEY_CNT );
    fd_memcpy( dst, ctx->failover_mldsa44_keys[ ctx->_data[0] ].public_key, FD_MLDSA44_PUBKEY_SZ );
    out_sz = FD_MLDSA44_PUBKEY_SZ;
    break;
  }
  case FD_KEYGUARD_SIGN_TYPE_FAILOV_PROOF: {
    FD_TEST( sig==FD_KEYGUARD_SIGN_TYPE_FAILOV_PROOF );
    uchar const rnd[ FD_MLDSA44_RND_SZ ] = {0};
    static uchar const context[] = FD_KEYGUARD_FAILOVER_CONTEXT;
    uchar const * key = ctx->failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_ADMISSION ].private_key;
    failover_sign( ctx, dst, sz );
    fd_mldsa44_sign( dst+FD_ED25519_SIG_SZ, ctx->_data, sz, key, context, sizeof(context)-1UL, rnd );
    out_sz = FD_KEYGUARD_FAILOVER_HYBRID_SZ;
    break;
  }
  case FD_KEYGUARD_SIGN_TYPE_FAILOV_TLS: {
    FD_TEST( sig==FD_KEYGUARD_SIGN_TYPE_FAILOV_TLS );
    uchar const rnd[ FD_MLDSA44_RND_SZ ] = {0};
    uchar const * key = ctx->failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_TLS ].private_key;
    fd_mldsa44_sign( dst, ctx->_data, sz, key, NULL, 0UL, rnd );
    out_sz = FD_MLDSA44_SIG_SZ;
    break;
  }
  default:
    FD_LOG_EMERG(( "invalid sign type: %d", sign_type ));
  }

  if( FD_LIKELY( sign_type!=FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY && sign_type!=FD_KEYGUARD_SIGN_TYPE_FAILOV_PUBKEY ) ) {
    sign_duration += fd_tickcount();
    fd_histf_sample( ctx->sign_duration, (ulong)sign_duration );
  }

  fd_stem_publish( stem, in_idx, sig, ctx->out[ in_idx ].out_chunk, out_sz, 0UL, tsorig, 0UL );
  ctx->out[ in_idx ].out_chunk = fd_dcache_compact_next( ctx->out[ in_idx ].out_chunk, out_sz, ctx->out[ in_idx ].out_chunk0, ctx->out[ in_idx ].out_wmark );
}

static void
after_frag( void *              _ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  after_frag_sensitive( _ctx, in_idx, seq, sig, sz, tsorig, tspub, stem );
}

static void FD_FN_SENSITIVE
load_keys( fd_sign_ctx_t *        ctx,
           fd_topo_t const *      topo,
           fd_topo_tile_t const * tile ) {
  ctx->failover_junk_key     = NULL;
  ctx->failover_key          = NULL;
  ctx->failover_mldsa44_keys = NULL;
  int standby = !strcmp( tile->sign.identity_key_path, FD_KEYLOAD_FAILOVER_JUNK );
  if( FD_UNLIKELY( tile->sign.failover_enabled ) ) {
    ulong failov_idx = fd_topo_find_tile( topo, "failov", 0UL );
    FD_TEST( failov_idx!=ULONG_MAX );
    ctx->failover_junk_key = fd_keyload_load( FD_KEYLOAD_FAILOVER_JUNK, /* pubkey only: */ 0 );
    ctx->failover_key      = fd_keyload_mprotect_wr( fd_keyload_load( topo->tiles[ failov_idx ].failov.target_key_path, /* pubkey only: */ 0 ), /* public_key_only: */ 0 );
    if( FD_UNLIKELY( fd_memeq( ctx->failover_junk_key+32UL, ctx->failover_key+32UL, 32UL ) ) ) {
      FD_LOG_ERR(( "the failover junk key must differ from the [paths.identity_key] key" ));
    }

    fd_sha512_t sha512[ 1 ];
    FD_TEST( fd_sha512_join( fd_sha512_new( sha512 ) ) );
    uchar check_public_key[ 32 ];
    fd_ed25519_public_from_private( check_public_key, ctx->failover_key, sha512 );
    fd_memzero_explicit( sha512, sizeof(sha512) );
    if( FD_UNLIKELY( !fd_memeq( check_public_key, ctx->failover_key+32UL, 32UL ) ) ) {
      FD_LOG_EMERG(( "The public key in the failover identity key file does not match the public key derived from the private key. "
                     "Firedancer will not use the key pair to sign as it might leak the private key." ));
    }
    if( tile->kind_id==0UL ) ctx->failover_mldsa44_keys = fd_keyload_alloc_protected_pages( 2UL, 2UL );
  } else {
    FD_TEST( !standby );
  }

  uchar * identity_key;
  if( FD_UNLIKELY( standby ) ) {
    identity_key = fd_keyload_alloc_protected_pages( 1UL, 2UL );
    fd_memcpy( identity_key, ctx->failover_junk_key, 64UL );
  } else {
    identity_key = fd_keyload_mprotect_wr( fd_keyload_load( tile->sign.identity_key_path, /* pubkey only: */ 0 ), /* public_key_only: */ 0 );
  }
  ctx->private_key = identity_key;
  ctx->public_key  = identity_key + 32UL;

  ctx->bls_keys                      = fd_keyload_alloc_protected_pages( 1UL, 2UL );
  ctx->mldsa44_private_key           = fd_keyload_alloc_protected_pages( 1UL, 2UL );
  ctx->authorized_voter_private_keys = fd_keyload_alloc_protected_pages( 1UL, 2UL );

  FD_TEST( tile->sign.authorized_voter_paths_cnt<FD_KEYGUARD_BLS_KEY_MAX );
  ctx->authorized_voters_cnt = tile->sign.authorized_voter_paths_cnt;
  for( ulong i=0UL; i<tile->sign.authorized_voter_paths_cnt; i++ ) {
    uchar const * authorized_voter_key = fd_keyload_load( tile->sign.authorized_voter_paths[ i ], /* pubkey only: */ 0 );
    memcpy( ctx->authorized_voter_private_keys[ i ], authorized_voter_key, 32UL );
    memcpy( ctx->authorized_voter_pubkeys[ i ], authorized_voter_key + 32UL, 32UL );
    fd_keyload_unload( authorized_voter_key, /* public_key_only: */ 0 );
  }
}

static void FD_FN_SENSITIVE
privileged_init_sensitive( fd_topo_t const *      topo,
                           fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_sign_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_sign_ctx_t ), sizeof( fd_sign_ctx_t ) );

  load_keys( ctx, topo, tile );

  /* The stack can be taken over and reorganized by under AddressSanitizer,
     which causes this code to fail.  */
#if FD_HAS_ASAN
  FD_LOG_WARNING(( "!!! SECURITY WARNING !!! YOU ARE RUNNING THE SIGNING TILE "
                   "WITH ADDRESS SANITIZER ENABLED. THIS CAN LEAK SENSITIVE "
                   "DATA INCLUDING YOUR PRIVATE KEYS INTO CORE DUMPS IF THIS "
                   "PROCESS ABORTS. IT IS HIGHLY ADVISED TO NOT TO RUN IN THIS "
                   "MODE IN PRODUCTION!" ));
#else
  /* Prevent the stack from showing up in core dumps just in case the
     private key somehow ends up in there. */
  FD_TEST( fd_tile_stack0() );
  FD_TEST( fd_tile_stack_sz() );
  if( FD_UNLIKELY( madvise( (void*)fd_tile_stack0(), fd_tile_stack_sz(), MADV_DONTDUMP ) ) )
    FD_LOG_ERR(( "madvise failed (%i-%s)", errno, fd_io_strerror( errno ) ));
#endif
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  privileged_init_sensitive( topo, tile );
}

static void FD_FN_SENSITIVE
unprivileged_init_sensitive( fd_topo_t const *      topo,
                             fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_sign_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_sign_ctx_t ), sizeof( fd_sign_ctx_t ) );
  FD_TEST( fd_sha512_join( fd_sha512_new( ctx->sha512 ) ) );

  FD_TEST( tile->in_cnt<=MAX_IN );
  FD_TEST( tile->in_cnt==tile->out_cnt );

  fd_histf_join( fd_metrics_histf_new_ns( ctx->sign_duration, FD_MHIST_EDGES_NS( SIGN, SIGN_DURATION_NANOS ) ) );

  ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  derive_fields( ctx );
  derive_failover_keys( ctx );
  for( ulong i=0UL; i<ctx->authorized_voters_cnt; i++ ) {
    fd_keyguard_bls_key_derive( &ctx->bls_keys[ i+1UL ],
                                ctx->authorized_voter_pubkeys[ i ],
                                ctx->authorized_voter_private_keys[ i ],
                                ctx->sha512 );
  }

  if( FD_LIKELY( tile->av_keyswitch_obj_id!=ULONG_MAX ) ) {
    ctx->av_keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->av_keyswitch_obj_id ) );
    FD_TEST( ctx->av_keyswitch );
  } else {
    ctx->av_keyswitch = NULL;
  }

  memcpy( ctx->tip_payment_program,      tile->sign.bundle.tip_payment_program_addr,      32UL );
  memcpy( ctx->tip_distribution_program, tile->sign.bundle.tip_distribution_program_addr, 32UL );

  for( ulong i=0UL; i<MAX_IN; i++ ) ctx->in[ i ].role = -1;

  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * in_link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_link_t const * out_link = &topo->links[ tile->out_link_id[ i ] ];

    if( in_link->mtu > FD_KEYGUARD_SIGN_REQ_MTU ) FD_LOG_CRIT(( "oversz link[%lu].mtu=%lu", i, in_link->mtu ));
    ctx->in[ i ].mem    = fd_wksp_containing( in_link->dcache );
    ctx->in[ i ].mtu    = in_link->mtu;
    ctx->in[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ i ].mem, in_link->dcache );
    ctx->in[ i ].wmark  = fd_dcache_compact_wmark( ctx->in[ i ].mem, in_link->dcache, in_link->mtu );

    ctx->out[ i ].out_mem    = fd_wksp_containing( out_link->dcache );
    ctx->out[ i ].out_chunk0 = fd_dcache_compact_chunk0( ctx->out[ i ].out_mem, out_link->dcache );
    ctx->out[ i ].out_wmark  = fd_dcache_compact_wmark( ctx->out[ i ].out_mem, out_link->dcache, out_link->mtu );
    ctx->out[ i ].out_chunk  = ctx->out[ i ].out_chunk0;

    if( !strcmp( in_link->name, "shred_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_LEADER;
      FD_TEST( !strcmp( out_link->name, "sign_shred" ) );
      FD_TEST( in_link->mtu==32UL );
      FD_TEST( out_link->mtu==64UL );
    } else if ( !strcmp( in_link->name, "gossip_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_GOSSIP;
      FD_TEST( !strcmp( out_link->name, "sign_gossip" ) );
      FD_TEST( in_link->mtu==2048UL );
      FD_TEST( out_link->mtu==64UL );
    } else if ( !strcmp( in_link->name, "repair_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_REPAIR;
      FD_TEST( !strcmp( out_link->name, "sign_repair" ) );
      FD_TEST( in_link->mtu==124UL ); // FD_REPAIR_SIG_SER_MAX
      FD_TEST( out_link->mtu==64UL );
    } else if( !strcmp(in_link->name, "bundle_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_BUNDLE;
      FD_TEST( !strcmp( out_link->name, "sign_bundle" ) );
      FD_TEST( in_link->mtu==9UL );
      FD_TEST( out_link->mtu==64UL );
    } else if( !strcmp(in_link->name, "event_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_EVENT;
      FD_TEST( !strcmp( out_link->name, "sign_event" ) );
      FD_TEST( in_link->mtu==317UL );
      FD_TEST( out_link->mtu==64UL );
    } else if( !strcmp(in_link->name, "pack_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_BUNDLE_CRANK;
      FD_TEST( !strcmp( out_link->name, "sign_pack" ) );
      FD_TEST( in_link->mtu==1232UL );
      FD_TEST( out_link->mtu==64UL );
    } else if( !strcmp(in_link->name, "rserve_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_RSERVE;
      FD_TEST( !strcmp( out_link->name, "sign_rserve" ) );
      FD_TEST( in_link->mtu==32UL );
      FD_TEST( out_link->mtu==64UL );
    } else if( !strcmp(in_link->name, "votor_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_VOTOR;
      FD_TEST( !strcmp( out_link->name, "sign_votor" ) );
      FD_TEST( in_link->mtu==FD_KEYGUARD_SIGN_REQ_MTU );
      FD_TEST( out_link->mtu==FD_MLDSA44_SIG_SZ );
    } else if( !strcmp(in_link->name, "failov_sign" ) ) {
      ctx->in[ i ].role = FD_KEYGUARD_ROLE_FAILOV;
      FD_TEST( !strcmp( out_link->name, "sign_failov" ) );
      FD_TEST( in_link->mtu==130UL );
      FD_TEST( out_link->mtu==FD_KEYGUARD_FAILOVER_HYBRID_SZ );
      FD_TEST( ctx->failover_junk_key && ctx->failover_key && ctx->failover_mldsa44_keys );
    } else {
      FD_LOG_CRIT(( "unexpected link %s", in_link->name ));
    }
  }

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  unprivileged_init_sensitive( topo, tile );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  (void)topo;
  (void)tile;

  populate_sock_filter_policy_fd_sign_tile( out_cnt, out, (uint)fd_log_private_logfile_fd() );
  return sock_filter_policy_fd_sign_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  (void)topo;
  (void)tile;

  if( FD_UNLIKELY( out_fds_cnt<2UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  return out_cnt;
}

#define STEM_BURST (1UL)

/* See explanation in fd_pack */
#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_sign_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_sign_ctx_t)

#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag

#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_sign = {
  .name                     = "sign",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
