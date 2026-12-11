#ifndef HEADER_fd_src_ballet_aes_fd_aes_gcm_ref_h
#define HEADER_fd_src_ballet_aes_fd_aes_gcm_ref_h

#include "fd_aes_base.h"

union fd_gcm128 {
  struct {
    ulong hi;
    ulong lo;
  };
  uint128 u128;
};

typedef union fd_gcm128 fd_gcm128_t;

struct __attribute__((aligned(64UL))) fd_aes_gcm_ref_state {

  /* Following 6 names follow names in GCM specification */
  union {
    ulong u[ 2];
    uint  d[ 4];
    uchar c[16];
    ulong t[ 2];
  } Yi, EKi, EK0, len, Xi, H;
  fd_gcm128_t Htable[16];

  uint    mres, ares;
  uchar   Xn[48];

  fd_aes_key_t key;
};
typedef struct fd_aes_gcm_ref_state fd_aes_gcm_ref_t;

FD_PROTOTYPES_BEGIN

void
fd_gcm_init_4bit( fd_gcm128_t Htable[16],
                  ulong const H[2] );

void
fd_gcm_gmult_4bit( ulong             Xi[2],
                   fd_gcm128_t const Htable[16] );

void
fd_gcm_ghash_4bit( ulong             Xi[2],
                   fd_gcm128_t const Htable[16],
                   uchar const *     in,
                   ulong             len );

void
fd_aes_gcm_init_ref( fd_aes_gcm_ref_t * aes_gcm,
                     uchar const *      key,
                     ulong              key_sz,
                     uchar const        iv[ 12 ] );

void
fd_aes_gcm_set_iv_ref( fd_aes_gcm_ref_t * aes_gcm,
                       uchar const        iv[ 12 ] );

void
fd_aes_gcm_encrypt_ref( fd_aes_gcm_ref_t * aes_gcm,
                        uchar *            c,
                        uchar const *      p,
                        ulong              sz,
                        uchar const *      aad,
                        ulong              aad_sz,
                        uchar              tag[ 16 ] );

int
fd_aes_gcm_decrypt_ref( fd_aes_gcm_ref_t * aes_gcm,
                        uchar const *      c,
                        uchar *            p,
                        ulong              sz,
                        uchar const *      aad,
                        ulong              aad_sz,
                        uchar const        tag[ 16 ] );

void
fd_aes_gcm_encrypt_iv_ref( fd_aes_gcm_ref_t const * aes_gcm,
                           uchar const              iv[ 12 ],
                           uchar *                  c,
                           uchar const *            p,
                           ulong                    sz,
                           uchar const *            aad,
                           ulong                    aad_sz,
                           uchar                    tag[ 16 ] );

int
fd_aes_gcm_decrypt_iv_ref( fd_aes_gcm_ref_t const * aes_gcm,
                           uchar const              iv[ 12 ],
                           uchar const *            c,
                           uchar *                  p,
                           ulong                    sz,
                           uchar const *            aad,
                           ulong                    aad_sz,
                           uchar const              tag[ 16 ] );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_aes_fd_aes_gcm_ref_h */
