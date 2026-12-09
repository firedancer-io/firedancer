#ifndef HEADER_fd_src_ballet_aes_fd_aes_base_h
#define HEADER_fd_src_ballet_aes_fd_aes_base_h

#include "../fd_ballet_base.h"
#include "../../util/sanitize/fd_msan.h"

#define FD_AES_BLOCK_SZ     (16UL)
#define FD_AES_128_KEY_SZ   (16UL)
#define FD_AES_192_KEY_SZ   (24UL)
#define FD_AES_256_KEY_SZ   (32UL)
#define FD_AES_MAX_RKEY_CNT (15UL) /* AES-128: 11, AES-192: 13, AES-256: 15 */

/* fd_aes_key_t is an expanded AES key.
   Keep layout in sync with asm blobs. */

struct fd_aes_key {
  uchar rd_key[ FD_AES_MAX_RKEY_CNT ][ FD_AES_BLOCK_SZ ];
  uint  key_sz; /* FD_AES_{128,192,256}_KEY_SZ */
};

typedef struct fd_aes_key fd_aes_key_t;

/* Reference backend internals ****************************************/

FD_PROTOTYPES_BEGIN

int
fd_aes_ref_set_encrypt_key( uchar const *  user_key,
                            ulong          bits,
                            fd_aes_key_t * key );

int
fd_aes_ref_set_decrypt_key( uchar const *  user_key,
                            ulong          bits,
                            fd_aes_key_t * key );

void
fd_aes_ref_encrypt_core( uchar const *        in,
                         uchar *              out,
                         fd_aes_key_t const * key );

void
fd_aes_ref_decrypt_core( uchar const *        in,
                         uchar *              out,
                         fd_aes_key_t const * key );

FD_PROTOTYPES_END

/* AES-NI backend internals *******************************************/

#if FD_HAS_AESNI

FD_PROTOTYPES_BEGIN

FD_FN_SENSITIVE void
fd_aesni_set_encrypt_key( uchar const *  user_key,
                          ulong          bits,
                          fd_aes_key_t * key );

FD_FN_SENSITIVE void
fd_aesni_set_decrypt_key( uchar const *  user_key,
                          ulong          bits,
                          fd_aes_key_t * key );

void
fd_aesni_encrypt( uchar const *        in,
                  uchar *              out,
                  fd_aes_key_t const * key );

void
fd_aesni_decrypt( uchar const *        in,
                  uchar *              out,
                  fd_aes_key_t const * key );

FD_PROTOTYPES_END

#endif /* FD_HAS_AESNI */

/* Backend selection **************************************************/

#if FD_HAS_AESNI
#define FD_AES_IMPL 1 /* AESNI */
#else
#define FD_AES_IMPL 0 /* Portable */
#endif

#if FD_AES_IMPL == 0

  #define fd_aes_private_encrypt         fd_aes_ref_encrypt_core
  #define fd_aes_private_decrypt         fd_aes_ref_decrypt_core
  #define fd_aes_private_set_encrypt_key fd_aes_ref_set_encrypt_key
  #define fd_aes_private_set_decrypt_key fd_aes_ref_set_decrypt_key

#elif FD_AES_IMPL == 1

  #define fd_aes_private_encrypt         fd_aesni_encrypt
  #define fd_aes_private_decrypt         fd_aesni_decrypt
  #define fd_aes_private_set_encrypt_key fd_aesni_set_encrypt_key
  #define fd_aes_private_set_decrypt_key fd_aesni_set_decrypt_key

#endif

static inline void
fd_aes_set_encrypt_key( uchar const *  user_key,
                        ulong          bits,
                        fd_aes_key_t * key ) {
  fd_msan_check   ( user_key, bits/8               );
  fd_msan_unpoison( key,      sizeof(fd_aes_key_t) );
  fd_aes_private_set_encrypt_key( user_key, bits, key );
}

static inline void
fd_aes_set_decrypt_key( uchar const *  user_key,
                        ulong          bits,
                        fd_aes_key_t * key ) {
  fd_msan_check   ( user_key, bits/8               );
  fd_msan_unpoison( key,      sizeof(fd_aes_key_t) );
  fd_aes_private_set_decrypt_key( user_key, bits, key );
}

static inline void
fd_aes_encrypt( uchar const *        in,
                uchar *              out,
                fd_aes_key_t const * key ) {
  fd_msan_check   ( key, sizeof(fd_aes_key_t) );
  fd_msan_check   ( in,  16UL );
  fd_msan_unpoison( out, 16UL );
  fd_aes_private_encrypt( in, out, key );
}

static inline void
fd_aes_decrypt( uchar const *        in,
                uchar *              out,
                fd_aes_key_t const * key ) {
  fd_msan_check   ( key, sizeof(fd_aes_key_t) );
  fd_msan_check   ( in,  16UL );
  fd_msan_unpoison( out, 16UL );
  fd_aes_private_decrypt( in, out, key );
}

#endif /* HEADER_fd_src_ballet_aes_fd_aes_base_h */
