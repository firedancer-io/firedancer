/* fd_aes_gcm_x86.c provides wrappers for fd_aes_gcm_{aesni,avx10}.S */

#include "fd_aes_gcm.h"
#include "../../util/sanitize/fd_msan.h"
#include <stddef.h>

FD_STATIC_ASSERT( offsetof( fd_aes_gcm_aesni_t, key.rd_key     )==  0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_aes_gcm_aesni_t, key.key_sz     )==240UL, layout );
FD_STATIC_ASSERT( offsetof( fd_aes_gcm_aesni_t, h_powers       )==256UL, layout );
FD_STATIC_ASSERT( offsetof( fd_aes_gcm_aesni_t, h_powers_xored )==384UL, layout );
FD_STATIC_ASSERT( offsetof( fd_aes_gcm_aesni_t, h_times_x64    )==448UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_aes_gcm_aesni_t                 )==512UL, layout );

FD_STATIC_ASSERT( offsetof( fd_aes_gcm_avx10_t, key.rd_key     )==  0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_aes_gcm_avx10_t, key.key_sz     )==240UL, layout );
FD_STATIC_ASSERT( offsetof( fd_aes_gcm_avx10_t, h_powers       )==256UL, layout );
FD_STATIC_ASSERT( offsetof( fd_aes_gcm_avx10_t, h_powers_pad   )==512UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_aes_gcm_avx10_t                 )==576UL, layout );

static inline void
init_gcm_key( fd_aes_key_t * out,
              uchar const *  key,
              ulong          key_sz ) {
  if( FD_UNLIKELY( key_sz!=16UL && key_sz!=24UL && key_sz!=32UL ) ) {
    FD_LOG_CRIT(( "invalid key_sz %lu", key_sz ));
  }
  fd_aes_set_encrypt_key( key, key_sz<<3, out );
}

static inline void
load_le_ctr( uint        le_ctr[4],
             uchar const iv[12] ) {
  le_ctr[0] = 2;
  le_ctr[1] = fd_uint_bswap( fd_uint_load_4_fast( iv+8 ) );
  le_ctr[2] = fd_uint_bswap( fd_uint_load_4_fast( iv+4 ) );
  le_ctr[3] = fd_uint_bswap( fd_uint_load_4_fast( iv   ) );
}

#if FD_AES_GCM_IMPL == 1

__attribute__((sysv_abi)) extern void
aes_gcm_precompute_aesni( fd_aes_gcm_aesni_t * key );

__attribute__((sysv_abi)) extern void
aes_gcm_aad_update_aesni( fd_aes_gcm_aesni_t const * key,
                          uchar                      ghash_acc[16],
                          uchar const *              aad,
                          int                        aadlen );

__attribute__((sysv_abi)) extern void
aes_gcm_enc_update_aesni( fd_aes_gcm_aesni_t const * key,
                          uint const                 le_ctr[4],
                          uchar                      ghash_acc[16],
                          uchar const *              src,
                          uchar *                    dst,
                          int                        datalen );

__attribute__((sysv_abi)) extern void
aes_gcm_enc_final_aesni( fd_aes_gcm_aesni_t const * key,
                         uint const                 le_ctr[4],
                         uchar                      ghash_acc[16],
                         ulong                      total_aadlen,
                         ulong                      total_datalen );

__attribute__((sysv_abi)) extern void
aes_gcm_dec_update_aesni( fd_aes_gcm_aesni_t const * key,
                          uint const                 le_ctr[4],
                          uchar                      ghash_acc[16],
                          uchar const *              src,
                          uchar *                    dst,
                          int                        datalen );

__attribute__((sysv_abi,warn_unused_result)) extern int
aes_gcm_dec_final_aesni( fd_aes_gcm_aesni_t const * key,
                         uint const                 le_ctr[4],
                         uchar const                ghash_acc[16],
                         ulong                      total_aadlen,
                         ulong                      total_datalen,
                         uchar const                tag[16],
                         int                        taglen );

void
fd_aes_gcm_set_iv_aesni( fd_aes_gcm_aesni_t * aes_gcm,
                         uchar const          iv[ 12 ] ) {
  memcpy( aes_gcm->iv, iv, 12 );
}

void
fd_aes_gcm_init_aesni( fd_aes_gcm_aesni_t * aes_gcm,
                       uchar const *        key,
                       ulong                key_sz,
                       uchar const          iv[ 12 ] ) {
  init_gcm_key( &aes_gcm->key, key, key_sz );
  aes_gcm_precompute_aesni( aes_gcm );
  memcpy( aes_gcm->iv, iv, 12 );
}

void
fd_aes_gcm_encrypt_aesni( fd_aes_gcm_aesni_t * aes_gcm,
                          uchar *              c,
                          uchar const *        p,
                          ulong                sz,
                          uchar const *        aad,
                          ulong                aad_sz,
                          uchar                tag[ 16 ] ) {
  uint le_ctr[4]; load_le_ctr( le_ctr, aes_gcm->iv );
  uchar ghash_acc[16] = {0};
  aes_gcm_aad_update_aesni( aes_gcm, ghash_acc, aad, (int)aad_sz );
  aes_gcm_enc_update_aesni( aes_gcm, le_ctr, ghash_acc, p, c, (int)sz );
  aes_gcm_enc_final_aesni ( aes_gcm, le_ctr, ghash_acc, aad_sz, sz );
  memcpy( tag, ghash_acc, 16 );
  fd_msan_unpoison( c, sz );
}

int
fd_aes_gcm_decrypt_aesni( fd_aes_gcm_aesni_t * aes_gcm,
                          uchar const *        c,
                          uchar *              p,
                          ulong                sz,
                          uchar const *        aad,
                          ulong                aad_sz,
                          uchar const          tag[ 16 ] ) {
  uint le_ctr[4]; load_le_ctr( le_ctr, aes_gcm->iv );
  uchar ghash_acc[16] = {0};
  aes_gcm_aad_update_aesni( aes_gcm, ghash_acc, aad, (int)aad_sz );
  aes_gcm_dec_update_aesni( aes_gcm, le_ctr, ghash_acc, c, p, (int)sz );
  fd_msan_unpoison( p, sz );
  return aes_gcm_dec_final_aesni( aes_gcm, le_ctr, ghash_acc, aad_sz, sz, tag, 16 );
}

#elif FD_AES_GCM_IMPL == 2

__attribute__((sysv_abi)) extern void
aes_gcm_precompute_aesni_avx( fd_aes_gcm_aesni_t * key );

__attribute__((sysv_abi)) extern void
aes_gcm_aad_update_aesni_avx( fd_aes_gcm_aesni_t * key,
                              uchar                ghash_acc[16],
                              uchar const *        aad,
                              int                  aadlen );

__attribute__((sysv_abi)) extern void
aes_gcm_enc_update_aesni_avx( fd_aes_gcm_aesni_t * key,
                              uint const           le_ctr[4],
                              uchar                ghash_acc[16],
                              uchar const *        src,
                              uchar *              dst,
                              int                  datalen );

__attribute__((sysv_abi)) extern void
aes_gcm_enc_final_aesni_avx( fd_aes_gcm_aesni_t * key,
                             uint const           le_ctr[4],
                             uchar                ghash_acc[16],
                             ulong                total_aadlen,
                             ulong                total_datalen );

__attribute__((sysv_abi)) extern void
aes_gcm_dec_update_aesni_avx( fd_aes_gcm_aesni_t const * key,
                              uint const                 le_ctr[4],
                              uchar                      ghash_acc[16],
                              uchar const *              src,
                              uchar *                    dst,
                              int                        datalen );

__attribute__((sysv_abi,warn_unused_result)) extern int
aes_gcm_dec_final_aesni_avx( fd_aes_gcm_aesni_t const * key,
                             uint const                 le_ctr[4],
                             uchar const                ghash_acc[16],
                             ulong                      total_aadlen,
                             ulong                      total_datalen,
                             uchar const                tag[16],
                             int                        taglen );

void
fd_aes_gcm_set_iv_avx2( fd_aes_gcm_aesni_t * aes_gcm,
                        uchar const          iv[ 12 ] ) {
  memcpy( aes_gcm->iv, iv, 12 );
}

void
fd_aes_gcm_init_avx2( fd_aes_gcm_aesni_t * aes_gcm,
                      uchar const *        key,
                      ulong                key_sz,
                      uchar const          iv[ 12 ] ) {
  init_gcm_key( &aes_gcm->key, key, key_sz );
  aes_gcm_precompute_aesni_avx( aes_gcm );
  memcpy( aes_gcm->iv, iv, 12 );
}

void
fd_aes_gcm_encrypt_avx2( fd_aes_gcm_aesni_t * aes_gcm,
                         uchar *              c,
                         uchar const *        p,
                         ulong                sz,
                         uchar const *        aad,
                         ulong                aad_sz,
                         uchar                tag[ 16 ] ) {
  uint le_ctr[4]; load_le_ctr( le_ctr, aes_gcm->iv );
  uchar ghash_acc[16] = {0};
  aes_gcm_aad_update_aesni_avx( aes_gcm, ghash_acc, aad, (int)aad_sz );
  aes_gcm_enc_update_aesni_avx( aes_gcm, le_ctr, ghash_acc, p, c, (int)sz );
  aes_gcm_enc_final_aesni_avx ( aes_gcm, le_ctr, ghash_acc, aad_sz, sz );
  memcpy( tag, ghash_acc, 16 );
  fd_msan_unpoison( c, sz );
}

int
fd_aes_gcm_decrypt_avx2( fd_aes_gcm_aesni_t * aes_gcm,
                         uchar const *        c,
                         uchar *              p,
                         ulong                sz,
                         uchar const *        aad,
                         ulong                aad_sz,
                         uchar const          tag[ 16 ] ) {
  uint le_ctr[4]; load_le_ctr( le_ctr, aes_gcm->iv );
  uchar ghash_acc[16] = {0};
  aes_gcm_aad_update_aesni_avx( aes_gcm, ghash_acc, aad, (int)aad_sz );
  aes_gcm_dec_update_aesni_avx( aes_gcm, le_ctr, ghash_acc, c, p, (int)sz );
  fd_msan_unpoison( p, sz );
  return aes_gcm_dec_final_aesni_avx( aes_gcm, le_ctr, ghash_acc, aad_sz, sz, tag, 16 );
}

#elif FD_AES_GCM_IMPL == 3

__attribute__((sysv_abi)) extern void
aes_gcm_precompute_vaes_avx10_512( fd_aes_gcm_avx10_t * key );

__attribute__((sysv_abi)) extern void
aes_gcm_aad_update_vaes_avx10( fd_aes_gcm_avx10_t const * key,
                               uchar                ghash_acc[16],
                               uchar const *        aad,
                               int                  aadlen );

__attribute__((sysv_abi)) extern void
aes_gcm_enc_update_vaes_avx10_512( fd_aes_gcm_avx10_t * key,
                                   uint const           le_ctr[4],
                                   uchar                ghash_acc[16],
                                   uchar const *        src,
                                   uchar *              dst,
                                   int                  datalen );

__attribute__((sysv_abi)) extern void
aes_gcm_enc_final_vaes_avx10( fd_aes_gcm_avx10_t * key,
                              uint const           le_ctr[4],
                              uchar                ghash_acc[16],
                              ulong                total_aadlen,
                              ulong                total_datalen );

__attribute__((sysv_abi)) extern void
aes_gcm_dec_update_vaes_avx10_512( fd_aes_gcm_avx10_t const * key,
                                   uint const                 le_ctr[4],
                                   uchar                      ghash_acc[16],
                                   uchar const *              src,
                                   uchar *                    dst,
                                   int                        datalen );

__attribute__((sysv_abi,warn_unused_result)) extern int
aes_gcm_dec_final_vaes_avx10( fd_aes_gcm_avx10_t const * key,
                              uint const                 le_ctr[4],
                              uchar const                ghash_acc[16],
                              ulong                      total_aadlen,
                              ulong                      total_datalen,
                              uchar const                tag[16],
                              int                        taglen );

void
fd_aes_gcm_set_iv_avx10_512( fd_aes_gcm_avx10_t * aes_gcm,
                             uchar const          iv[ 12 ] ) {
  memcpy( aes_gcm->iv, iv, 12 );
}

void
fd_aes_gcm_init_avx10_512( fd_aes_gcm_avx10_t * aes_gcm,
                           uchar const *        key,
                           ulong                key_sz,
                           uchar const          iv[ 12 ] ) {
  init_gcm_key( &aes_gcm->key, key, key_sz );
  aes_gcm_precompute_vaes_avx10_512( aes_gcm );
  memcpy( aes_gcm->iv, iv, 12 );
}

void
fd_aes_gcm_encrypt_avx10_512( fd_aes_gcm_avx10_t * aes_gcm,
                              uchar *              c,
                              uchar const *        p,
                              ulong                sz,
                              uchar const *        aad,
                              ulong                aad_sz,
                              uchar                tag[ 16 ] ) {
  uint le_ctr[4]; load_le_ctr( le_ctr, aes_gcm->iv );
  uchar ghash_acc[16] = {0};
  aes_gcm_aad_update_vaes_avx10    ( aes_gcm, ghash_acc, aad, (int)aad_sz );
  aes_gcm_enc_update_vaes_avx10_512( aes_gcm, le_ctr, ghash_acc, p, c, (int)sz );
  aes_gcm_enc_final_vaes_avx10     ( aes_gcm, le_ctr, ghash_acc, aad_sz, sz );
  memcpy( tag, ghash_acc, 16 );
  fd_msan_unpoison( c, sz );
}

int
fd_aes_gcm_decrypt_avx10_512( fd_aes_gcm_avx10_t * aes_gcm,
                              uchar const *        c,
                              uchar *              p,
                              ulong                sz,
                              uchar const *        aad,
                              ulong                aad_sz,
                              uchar const          tag[ 16 ] ) {
  uint le_ctr[4]; load_le_ctr( le_ctr, aes_gcm->iv );
  uchar ghash_acc[16] = {0};
  aes_gcm_aad_update_vaes_avx10      ( aes_gcm, ghash_acc, aad, (int)aad_sz );
  aes_gcm_dec_update_vaes_avx10_512  ( aes_gcm, le_ctr, ghash_acc, c, p, (int)sz );
  fd_msan_unpoison( p, sz );
  return aes_gcm_dec_final_vaes_avx10( aes_gcm, le_ctr, ghash_acc, aad_sz, sz, tag, 16 );
}

#endif /* FD_AES_GCM_IMPL */
