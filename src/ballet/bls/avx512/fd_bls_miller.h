#ifndef HEADER_fd_src_ballet_bls_avx512_fd_bls_miller_h
#define HEADER_fd_src_ballet_bls_avx512_fd_bls_miller_h

#include "fd_bls_g2.h"
#include "../fd_bls.h"

#define FD_BLS_PAIR_MAX              (64UL)
#define FD_BLS_G2_PREPARED_ALIGN     (64UL)
#define FD_BLS_G2_PREPARED_FOOTPRINT (52224UL)

typedef struct { ulong x[6];    ulong y[6];    } fd_bls_g1_affine_t;
typedef struct { ulong x[2][6]; ulong y[2][6]; } fd_bls_g2_affine_t;

typedef struct { fd_bls_fp_t  x, y; } fd_bls_g1_rns_affine_t;
typedef struct { fd_bls_fp2_t x, y; } fd_bls_g2_rns_affine_t;

/* The lines of fd_bls_g2_prepare's precomputation, one per Miller step. */
#define FD_BLS_MILLER_PREPARED_LINE_CNT (1UL + 5UL + 2UL + 3UL + 9UL + 32UL + 16UL)

/* An unevaluated line, the constant term c and the coefficients x and
   y of the (pre-scaled) P coordinates. */
typedef struct {
  fd_bls_fp2_t c;
  fd_bls_fp2_t x;
  fd_bls_fp2_t y;
} fd_bls_miller_prepared_line_t;

typedef struct __attribute__((aligned(FD_BLS_G2_PREPARED_ALIGN))) {
  fd_bls_miller_prepared_line_t line[ FD_BLS_MILLER_PREPARED_LINE_CNT ];
} fd_bls_g2_prepared_t;

FD_STATIC_ASSERT( sizeof(fd_bls_g2_prepared_t)==FD_BLS_G2_PREPARED_FOOTPRINT, bls_g2_prepared_footprint );
FD_STATIC_ASSERT( alignof(fd_bls_g2_prepared_t)<=FD_BLS_G2_PREPARED_ALIGN, bls_g2_prepared_alignment );

FD_PROTOTYPES_BEGIN

void fd_bls_miller_loop( fd_bls_fp12_t            * out,
                         fd_bls_g1_affine_t const * p,
                         fd_bls_g2_affine_t const * q );

int fd_bls_pairing( fd_bls_fp12_t            * out,
                    fd_bls_g1_affine_t const * p,
                    fd_bls_g2_affine_t const * q,
                    ulong                      cnt );

int fd_bls_g2_prepare( fd_bls_g2_prepared_t     * out,
                       fd_bls_g2_affine_t const * q );

int fd_bls_pairing_finalverify( fd_bls_g1_affine_t const * p,
                                fd_bls_g2_affine_t const * q,
                                ulong                      cnt );

int fd_bls_pairing_finalverify_mont( blst_p1_affine const * p,
                                     blst_p2_affine const * q,
                                     ulong                  cnt );

int fd_bls_pairing_rns( fd_bls_fp12_t                * out,
                        fd_bls_g1_rns_affine_t const * p,
                        fd_bls_g2_rns_affine_t const * q,
                        ulong                          cnt );
int fd_bls_pairing_finalverify_rns( fd_bls_g1_rns_affine_t const * p,
                                    fd_bls_g2_rns_affine_t const * q,
                                    ulong                          cnt );

int fd_bls_pairing_finalverify_checked( fd_bls_g1_affine_t const * p,
                                        fd_bls_g2_affine_t const * q,
                                        ulong                      cnt,
                                        ulong                      q_subgroup_mask );

/* RFC 9380 map_to_cuve(u[0]) + map_to_curve(u[1]) followed by clear_cofactor */
void fd_bls_hash_to_g2_from_field( fd_bls_hash_t *    h,
                                   fd_bls_fp2_t const u[2] );

FD_PROTOTYPES_END

#endif
