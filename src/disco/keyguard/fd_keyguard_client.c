#include "fd_keyguard_client.h"
#include "fd_keyguard.h"
#include "../../ballet/bls/fd_bls.h"

#include "../../tango/mcache/fd_mcache.h"
#include "../../tango/dcache/fd_dcache.h"

static inline void
fd_keyguard_client_publish( fd_keyguard_client_t * client,
                            ulong                  sig,
                            ulong                  sign_data_len ) {
#if FD_HAS_AVX
  fd_mcache_publish_avx( client->request, client->request_depth, client->request_seq, sig, client->request_chunk, sign_data_len, 0UL, 0UL, 0UL );
#elif FD_HAS_ARM
  fd_mcache_publish_arm( client->request, client->request_depth, client->request_seq, sig, client->request_chunk, sign_data_len, 0UL, 0UL, 0UL );
#else
  fd_mcache_publish( client->request, client->request_depth, client->request_seq, sig, client->request_chunk, sign_data_len, 0UL, 0UL, 0UL );
#endif
}

void *
fd_keyguard_client_new( void *           shmem,
                        fd_frag_meta_t * request_mcache,
                        uchar *          request_dcache,
                        fd_frag_meta_t * response_mcache,
                        uchar *          response_dcache,
                        ulong            request_mtu,
                        ulong            response_mtu,
                        fd_sleep_t *     sleep,
                        ulong            request_link_id,
                        ulong            sign_tile_id ) {
  fd_keyguard_client_t * client = (fd_keyguard_client_t*)shmem;

  client->sleep           = sign_tile_id!=ULONG_MAX ? sleep : NULL;
  client->request_link_id = request_link_id;
  client->wake.w          = sign_tile_id>>6;
  client->wake.mask       = 1UL<<(sign_tile_id&63UL);

  client->request        = request_mcache;
  client->request_depth  = fd_mcache_depth( request_mcache );
  client->request_seq    = 0UL;
  client->request_mem    = fd_wksp_containing( request_dcache );
  client->request_chunk0 = fd_dcache_compact_chunk0( client->request_mem, request_dcache );
  client->request_wmark  = fd_dcache_compact_wmark( client->request_mem, request_dcache, request_mtu );
  client->request_chunk  = client->request_chunk0;
  client->request_mtu    = request_mtu;

  client->response        = response_mcache;
  client->response_depth  = fd_mcache_depth( response_mcache );
  client->response_seq    = 0UL;
  client->response_mem    = fd_wksp_containing( response_dcache );
  client->response_chunk0 = fd_dcache_compact_chunk0( client->response_mem, response_dcache );
  client->response_wmark  = fd_dcache_compact_wmark( client->response_mem, response_dcache, response_mtu );
  client->response_mtu    = response_mtu;

  return shmem;
}

/* fd_keyguard_client_sign_sz is the common request/response path.
   signature_sz is the response size for the request sig, including
   public-key queries. */

static void
fd_keyguard_client_sign_sz( fd_keyguard_client_t * client,
                            uchar *                signature,
                            ulong                  signature_sz,
                            uchar const *          sign_data,
                            ulong                  sign_data_len,
                            ulong                  sig ) {
  FD_TEST( sign_data_len<=client->request_mtu );

  uchar * dst = fd_chunk_to_laddr( client->request_mem, client->request_chunk );
  fd_memcpy( dst, sign_data, sign_data_len );

  fd_keyguard_client_publish( client, sig, sign_data_len );
  client->request_seq   = fd_seq_inc( client->request_seq, 1UL );
  client->request_chunk = fd_dcache_compact_next( client->request_chunk, sign_data_len, client->request_chunk0, client->request_wmark );

  if( FD_UNLIKELY( client->sleep ) ) {
    __atomic_store_n( &client->sleep->seq_mirror[ client->request_link_id ], client->request_seq, __ATOMIC_RELEASE );
    fd_sleep_wake_check( client->sleep, &client->wake, 1UL );
  }

  fd_frag_meta_t meta;
  fd_frag_meta_t const * mline;
  ulong seq_found;
  long seq_diff;
  ulong poll_max = ULONG_MAX;
  FD_MCACHE_WAIT( &meta, mline, seq_found, seq_diff, poll_max, client->response, client->response_depth, client->response_seq );
  if( FD_UNLIKELY( !poll_max ) ) FD_LOG_ERR(( "sign request timed out while polling" ));
  if( FD_UNLIKELY( seq_diff ) ) FD_LOG_ERR(( "sign request was overrun while polling" ));
  FD_HW_MFENCE_LD();

  /* Chunk is in shared memory and might be be written to by an
     attacking tile after we validate it, so load once. */
  ulong chunk = FD_VOLATILE_CONST( mline->chunk );
  FD_TEST( chunk>=client->response_chunk0 && chunk<=client->response_wmark );

  FD_TEST( signature_sz<=client->response_mtu );
  uchar * src = fd_chunk_to_laddr( client->response_mem, chunk );
  fd_memcpy( signature, src, signature_sz );

  FD_HW_MFENCE_LD();
  seq_found = fd_frag_meta_seq_query( mline );
  if( FD_UNLIKELY( fd_seq_ne( seq_found, client->response_seq ) ) ) FD_LOG_ERR(( "sign request was overrun while reading" ));
  client->response_seq = fd_seq_inc( client->response_seq, 1UL );
}

void
fd_keyguard_client_sign( fd_keyguard_client_t * client,
                         uchar *                signature,
                         uchar const *          sign_data,
                         ulong                  sign_data_len,
                         int                    sign_type ) {
  ulong signature_sz;
  switch( sign_type ) {
    case FD_KEYGUARD_SIGN_TYPE_BLS:        signature_sz = FD_BLS_SIG_SZ;               break;
    case FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY: signature_sz = FD_BLS_PUB_COMPRESSED_SZ;    break;
    case FD_KEYGUARD_SIGN_TYPE_BLS_KEY:    signature_sz = FD_KEYGUARD_BLS_KEY_RESP_SZ; break;
    default:                               signature_sz = FD_ED25519_SIG_SZ;           break;
  }
  fd_keyguard_client_sign_sz( client, signature, signature_sz, sign_data, sign_data_len, (ulong)(uint)sign_type );
}

void
fd_keyguard_client_ag_vote_sign( fd_keyguard_client_t * client,
                                 uchar *                signature,
                                 ulong                  authority_idx,
                                 uchar const *          sign_data,
                                 ulong                  sign_data_len ) {
  FD_CHECK_CRIT( authority_idx==ULONG_MAX || authority_idx<FD_KEYGUARD_AUTH_VOTERS_MAX, "unexpected authorized voter index" );

  /* Same encoding as fd_keyguard_client_vote_txn_sign. */

  ulong sig = (ulong)FD_KEYGUARD_SIGN_TYPE_BLS;
  if( authority_idx!=ULONG_MAX ) sig |= (1UL << 32) | (authority_idx << 33);
  fd_keyguard_client_sign_sz( client, signature, FD_BLS_SIG_SZ, sign_data, sign_data_len, sig );
}

void
fd_keyguard_client_bls_pubkey( fd_keyguard_client_t * client,
                               uchar *                public_key,
                               ulong                  authority_idx ) {
  FD_CHECK_CRIT( authority_idx==ULONG_MAX || authority_idx<FD_KEYGUARD_AUTH_VOTERS_MAX, "unexpected authorized voter index" );
  fd_keyguard_client_sign( client, public_key, (uchar const *)&authority_idx, sizeof(authority_idx), FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY );
}

void FD_FN_SENSITIVE
fd_keyguard_client_bls_key_masked( fd_keyguard_client_t * client,
                                   uchar                  masked_secret[ static 32 ],
                                   uchar                  public_key[ static 48 ],
                                   ulong                  authority_idx,
                                   uchar const            otp[ static 32 ] ) {
  FD_CHECK_CRIT( authority_idx==ULONG_MAX || authority_idx<FD_KEYGUARD_AUTH_VOTERS_MAX, "unexpected authorized voter index" );
  uchar req[ FD_KEYGUARD_BLS_KEY_REQ_SZ ];
  uchar resp[ FD_KEYGUARD_BLS_KEY_RESP_SZ ];
  FD_STORE( ulong, req, authority_idx );
  fd_memcpy( req+sizeof(ulong), otp, FD_BLS_SEC_SZ );

  ulong req_chunk = client->request_chunk;
  fd_keyguard_client_sign( client, resp, req, sizeof(req), FD_KEYGUARD_SIGN_TYPE_BLS_KEY );
  /* Wipe OTP from request shared-memory dcache immediately after sign tile read it */
  fd_memzero_explicit( fd_chunk_to_laddr( client->request_mem, req_chunk ), sizeof(req) );

  fd_memcpy( masked_secret, resp,               FD_BLS_SEC_SZ            );
  fd_memcpy( public_key,    resp+FD_BLS_SEC_SZ, FD_BLS_PUB_COMPRESSED_SZ );
  fd_memzero_explicit( req,  sizeof(req)  );
  fd_memzero_explicit( resp, sizeof(resp) );
}

void
fd_keyguard_client_vote_txn_sign( fd_keyguard_client_t * client,
                                  uchar *                signatures,
                                  ulong                  authority_idx,
                                  uchar const *          sign_data,
                                  ulong                  sign_data_len ) {
  FD_CHECK_CRIT( sign_data_len<=client->request_mtu, "the request is too large and will not fit in the mtu" );
  FD_CHECK_CRIT( authority_idx==ULONG_MAX || authority_idx<FD_KEYGUARD_AUTH_VOTERS_MAX, "unexpected authorized voter index" );

  /* In the signature of the message we use the lower 32 bits to
     indicate the sign type.  We can use the upper 32 bits to encode if
     a second signature is needed and what index the authorized voter
     that a signature is needed from.
     The least significant bit of the upper 32 is 1 if a second
     signature is needed.  The next 4 least significant bits of the
     upper 32 are used to encode the index of the authorized voter
     where the index is [0,16). */

  ulong sig = 0UL;
  if( authority_idx!=ULONG_MAX ) sig |= (1UL << 32) | (authority_idx << 33);
  ulong signatures_sz = fd_ulong_if( authority_idx!=ULONG_MAX, 2UL*FD_ED25519_SIG_SZ, FD_ED25519_SIG_SZ );
  fd_keyguard_client_sign_sz( client, signatures, signatures_sz, sign_data, sign_data_len, sig );
}
