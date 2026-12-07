#include <stdint.h>
#include "../../third_party/s2n-bignum/include/s2n-bignum.h"

/* On CPUs without ADX (mulx/adcx/adox), redirect the ADX-optimized
   s2n-bignum symbols to their _alt equivalents, which use only base
   x86-64 instructions and are functionally identical. */
#ifndef __ADX__
#define bignum_demont_p256     bignum_demont_p256_alt
#define bignum_mod_n256        bignum_mod_n256_alt
#define bignum_montmul_p256    bignum_montmul_p256_alt
#define bignum_montsqr_p256    bignum_montsqr_p256_alt
#define bignum_mul_4_8         bignum_mul_4_8_alt
#define bignum_tomont_p256     bignum_tomont_p256_alt
#define p256_montjdouble       p256_montjdouble_alt
#define p256_montjmixadd       p256_montjmixadd_alt
#define p256_montjscalarmul    p256_montjscalarmul_alt
#define p256_scalarmulbase     p256_scalarmulbase_alt
#endif

#include "fd_secp256r1_table.c"

/* p256_base_table_size is used for p256_scalarmulbase with a blocksize=6.
   B=2^(6-1)=32, there are 43 blocks i with 6*i<=256 (6*42=252<=256), and
   43 * 32 * 8 = 11008 entries.
   https://github.com/awslabs/s2n-bignum/blob/9061e8b76522beafa5ca020f3c8d99b23eba4fbc/x86/p256/p256_scalarmulbase.S#L14-L23 */
FD_STATIC_ASSERT( sizeof(fd_secp256r1_base_point_table)==(43UL*32UL*8UL)*sizeof(ulong), p256_base_table_size );

/* Scalars */

static inline int
fd_secp256r1_scalar_is_zero( fd_secp256r1_scalar_t const * a ) {
  return fd_uint256_eq( a, fd_secp256r1_const_zero );
}

static inline fd_secp256r1_scalar_t *
fd_secp256r1_scalar_frombytes( fd_secp256r1_scalar_t * r,
                               uchar const             in[ 32 ] ) {
  memcpy( r->buf, in, 32 );
  fd_uint256_bswap( r, r );
  if( FD_LIKELY( fd_uint256_cmp( r, fd_secp256r1_const_n )<0 ) ) {
    return r;
  };
  return NULL;
}

static inline fd_secp256r1_scalar_t *
fd_secp256r1_scalar_frombytes_positive( fd_secp256r1_scalar_t * r,
                                        uchar const             in[ 32 ] ) {
  memcpy( r->buf, in, 32 );
  fd_uint256_bswap( r, r );
  if( FD_LIKELY( fd_uint256_cmp( r, fd_secp256r1_const_n_m1_half )<=0 ) ) {
    return r;
  };
  return NULL;
}

static inline void
fd_secp256r1_scalar_from_digest( fd_secp256r1_scalar_t * r,
                                 uchar const             in[ 32 ] ) {
  memcpy( r->buf, in, 32 );
  fd_uint256_bswap( r, r );
  bignum_mod_n256_4( r->limbs, r->limbs );
}

static inline fd_secp256r1_scalar_t *
fd_secp256r1_scalar_mul( fd_secp256r1_scalar_t *       r,
                         fd_secp256r1_scalar_t const * a,
                         fd_secp256r1_scalar_t const * b ) {
  ulong t[ 8 ];
  bignum_mul_4_8( t, (ulong *)a->limbs, (ulong *)b->limbs );
  bignum_mod_n256( r->limbs, 8, t );
  fd_msan_unpoison( r->limbs, 32UL );
  return r;
}

static inline fd_secp256r1_scalar_t *
fd_secp256r1_scalar_inv( fd_secp256r1_scalar_t       * r,
                         fd_secp256r1_scalar_t const * a ) {
  ulong t[ 12 ];
  bignum_modinv( 4, r->limbs, (ulong *)a->limbs, (ulong *)fd_secp256r1_const_n[0].limbs, t );
  fd_msan_unpoison( r->limbs, 32UL );
  return r;
}

/* Field */

static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_set( fd_secp256r1_fp_t * r,
                     fd_secp256r1_fp_t const * a ) {
  r->limbs[0] = a->limbs[0];
  r->limbs[1] = a->limbs[1];
  r->limbs[2] = a->limbs[2];
  r->limbs[3] = a->limbs[3];
  return r;
}

/* r = -a, Montgomery domain */
static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_neg( fd_secp256r1_fp_t *       r,
                     fd_secp256r1_fp_t const * a ) {
  bignum_optneg_p256( r->limbs, 1UL, (ulong *)a->limbs );
  fd_msan_unpoison( r->limbs, 32UL );
  return r;
}

static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_mul( fd_secp256r1_fp_t *       r,
                     fd_secp256r1_fp_t const * a,
                     fd_secp256r1_fp_t const * b ) {
  bignum_montmul_p256( r->limbs, a->limbs, b->limbs );
  fd_msan_unpoison( r->limbs, 32UL );
  return r;
}

static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_sqr( fd_secp256r1_fp_t *       r,
                     fd_secp256r1_fp_t const * a ) {
  bignum_montsqr_p256( r->limbs, a->limbs );
  fd_msan_unpoison( r->limbs, 32UL );
  return r;
}

/* r = 1/a, Montgomery domain.  a MUST not be 0. */
static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_inv( fd_secp256r1_fp_t *       r,
                     fd_secp256r1_fp_t const * a ) {
  bignum_montinv_p256( r->limbs, a->limbs );
  fd_msan_unpoison( r->limbs, 32UL );
  return r;
}

static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_tomont( fd_secp256r1_fp_t *       r,
                        fd_secp256r1_fp_t const * a ) {
  bignum_tomont_p256( r->limbs, a->limbs );
  fd_msan_unpoison( r->limbs, 32UL );
  return r;
}

static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_demont( fd_secp256r1_fp_t *       r,
                        fd_secp256r1_fp_t const * a ) {
  bignum_demont_p256( r->limbs, a->limbs );
  fd_msan_unpoison( r->limbs, 32UL );
  return r;
}

static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_frombytes( fd_secp256r1_fp_t * r,
                           uchar const             in[ 32 ] ) {
  memcpy( r->buf, in, 32 );
  fd_uint256_bswap( r, r );
  if( FD_LIKELY( fd_uint256_cmp( r, fd_secp256r1_const_p )<0 ) ) {
    return r;
  };
  return NULL;
}

static inline fd_secp256r1_fp_t *
fd_secp256r1_fp_sqrt( fd_secp256r1_fp_t *       r,
                      fd_secp256r1_fp_t const * a ) {
  /* https://github.com/golang/go/blob/master/src/crypto/internal/fips140/nistec/p256.go#L656 */
  fd_secp256r1_fp_t _t0[1], _t1[1];
  ulong * t0 = _t0->limbs;
  ulong * t1 = _t1->limbs;
  ulong * x = (ulong *)a->limbs;

	bignum_montsqr_p256( t0, x );
	bignum_montmul_p256( t0, t0, x );
	bignum_montsqr_p256( t1, t0 ); for( int i=1; i<2; i++ ) bignum_montsqr_p256( t1, t1 );
	bignum_montmul_p256( t0, t0, t1);
	bignum_montsqr_p256( t1, t0 ); for( int i=1; i<4; i++ ) bignum_montsqr_p256( t1, t1 );
	bignum_montmul_p256( t0, t0, t1);
	bignum_montsqr_p256( t1, t0 ); for( int i=1; i<8; i++ ) bignum_montsqr_p256( t1, t1 );
	bignum_montmul_p256( t0, t0, t1);
	bignum_montsqr_p256( t1, t0 ); for( int i=1; i<16; i++ ) bignum_montsqr_p256( t1, t1 );
	bignum_montmul_p256( t0, t0, t1);
	for( int i=0; i<32; i++ ) bignum_montsqr_p256( t0, t0 );
	bignum_montmul_p256( t0, t0, x );
	for( int i=0; i<96; i++ ) bignum_montsqr_p256( t0, t0 );
	bignum_montmul_p256( t0, t0, x );
	for( int i=0; i<94; i++ ) bignum_montsqr_p256( t0, t0 );

  bignum_montsqr_p256( t1, t0 );
  fd_msan_unpoison( t0, 32UL );
  fd_msan_unpoison( t1, 32UL );
  if( FD_UNLIKELY( !fd_uint256_eq( _t1, a ) ) ) {
    return NULL;
  }

  return fd_secp256r1_fp_set( r, _t0 );
}

/* Points */

static inline int
fd_secp256r1_point_is_inf( fd_secp256r1_point_t const * a ) {
  return fd_uint256_eq( a->z, fd_secp256r1_const_zero );
}

static inline void
fd_secp256r1_point_set_inf( fd_secp256r1_point_t * r ) {
  fd_secp256r1_fp_set( r->x, fd_secp256r1_const_zero );
  fd_secp256r1_fp_set( r->y, fd_secp256r1_const_one_mont );
  fd_secp256r1_fp_set( r->z, fd_secp256r1_const_zero );
}

/* Returns 1 if (x, y), Montgomery domain, satisfies y^2 = x^3 + ax + b. */
static inline int
fd_secp256r1_point_on_curve( fd_secp256r1_fp_t const * x,
                             fd_secp256r1_fp_t const * y ) {
  fd_secp256r1_fp_t lhs[1], rhs[1];
  bignum_montsqr_p256( lhs->limbs, y->limbs );
  bignum_montsqr_p256( rhs->limbs, x->limbs );
  bignum_add_p256    ( rhs->limbs, rhs->limbs, fd_secp256r1_const_a_mont[0].limbs );
  bignum_montmul_p256( rhs->limbs, rhs->limbs, x->limbs );
  bignum_add_p256    ( rhs->limbs, rhs->limbs, fd_secp256r1_const_b_mont[0].limbs );
  fd_msan_unpoison( lhs->limbs, 32UL );
  fd_msan_unpoison( rhs->limbs, 32UL );
  return fd_uint256_eq( lhs, rhs );
}

static inline int
fd_secp256r1_point_validate_uncompressed( uchar const in[ 65 ] ) {
  if( FD_UNLIKELY( in[ 0 ]!=0x04U ) ) return FD_SECP256R1_FAILURE;

  fd_secp256r1_fp_t x[1], y[1];
  if( FD_UNLIKELY( !fd_secp256r1_fp_frombytes( x, in+1  ) ) ) return FD_SECP256R1_FAILURE;
  if( FD_UNLIKELY( !fd_secp256r1_fp_frombytes( y, in+33 ) ) ) return FD_SECP256R1_FAILURE;

  bignum_tomont_p256( x->limbs, x->limbs );
  bignum_tomont_p256( y->limbs, y->limbs );
  return fd_secp256r1_point_on_curve( x, y );
}

static inline fd_secp256r1_point_t *
fd_secp256r1_point_frombytes( fd_secp256r1_point_t * r,
                              uchar const            in[ 33 ] ) {
  fd_secp256r1_fp_t y2[1], demont_y[1];

  uchar sgn = in[0];
  if( FD_UNLIKELY( sgn!=2U && sgn!=3U ) ) {
    return FD_SECP256R1_FAILURE;
  }

  if( FD_UNLIKELY( !fd_secp256r1_fp_frombytes( r->x, in+1 ) ) ) {
    return FD_SECP256R1_FAILURE;
  }

  bignum_tomont_p256( r->x->limbs, r->x->limbs );

  /* y^2 = x^3 + ax + b */
  bignum_montsqr_p256( y2->limbs, r->x->limbs );
  bignum_add_p256    ( y2->limbs, y2->limbs, (ulong *)fd_secp256r1_const_a_mont[0].limbs );
  bignum_montmul_p256( y2->limbs, y2->limbs, r->x->limbs );
  bignum_add_p256    ( y2->limbs, y2->limbs, (ulong *)fd_secp256r1_const_b_mont[0].limbs );
  fd_msan_unpoison( y2->limbs, 32UL );

  /* y = sqrt(y^2) */
  if( FD_UNLIKELY( !fd_secp256r1_fp_sqrt( r->y, y2 ) ) ) {
    return FD_SECP256R1_FAILURE;
  }

  /* choose y or -y */
  bignum_demont_p256( demont_y->limbs, r->y->limbs );
  fd_msan_unpoison( demont_y->limbs, 32UL );
  ulong cond = (demont_y->limbs[0] % 2) != (sgn == 3U);
  bignum_optneg_p256( r->y->limbs, cond, r->y->limbs );

  fd_secp256r1_fp_set( r->z, fd_secp256r1_const_one_mont );

  return r;
}

static inline int
fd_secp256r1_point_eq_x( fd_secp256r1_point_t const *  p,
                         fd_secp256r1_scalar_t const * r ) {
  fd_secp256r1_fp_t affine_x[1];
  fd_secp256r1_scalar_t * affine_x_mod_n = affine_x;

  if( FD_UNLIKELY( fd_uint256_eq( p->z, fd_secp256r1_const_zero ) ) ) {
    return FD_SECP256R1_FAILURE;
  }

  /* x = demont(X / Z^2) mod n */
  bignum_montinv_p256( affine_x->limbs, (ulong *)p->z->limbs );
  bignum_montsqr_p256( affine_x->limbs, affine_x->limbs );
  bignum_montmul_p256( affine_x->limbs, affine_x->limbs, (ulong *)p->x->limbs );
  bignum_demont_p256( affine_x_mod_n->limbs, affine_x->limbs );
  bignum_mod_n256_4 ( affine_x_mod_n->limbs, affine_x_mod_n->limbs );
  fd_msan_unpoison( affine_x_mod_n->limbs, 32UL );

  if( FD_LIKELY( fd_uint256_eq( r, affine_x_mod_n ) ) ) {
    return FD_SECP256R1_SUCCESS;
  }
  return FD_SECP256R1_FAILURE;
}

/* Given the projective point `r` and the affine point `p`,
   returns 1 if they are equal and 0 otherwise.
   Assumes that `p` X and Y coordinates are in Montgomery domain. */
static inline int
fd_secp256r1_point_eq_mixed( fd_secp256r1_point_t const * a,
                             ulong                const   b[ 8 ] ) {
  fd_secp256r1_fp_t x[1], y[1];
  fd_memcpy( x->limbs, b+0, sizeof(fd_secp256r1_fp_t) );
  fd_memcpy( y->limbs, b+4, sizeof(fd_secp256r1_fp_t) );
  /* Indicates if the affine point is zero. */
  int is_zero = fd_uint256_eq( x, fd_secp256r1_const_zero ) & fd_uint256_eq( y, fd_secp256r1_const_zero );

  /* Easy cases */
  if( FD_UNLIKELY( fd_uint256_eq( a->z, fd_secp256r1_const_zero ) ) ) {
    return is_zero;
  }
  if( FD_UNLIKELY( is_zero ) ) {
    return 0;
  }

  fd_secp256r1_fp_t z1z1[1];
  bignum_montsqr_p256( z1z1->limbs, (ulong *)a->z->limbs );

  fd_secp256r1_fp_t temp[1];
  bignum_montmul_p256( temp->limbs, (ulong *)x->limbs, z1z1->limbs );
  fd_msan_unpoison( temp->limbs, 32UL );

  if( FD_UNLIKELY( fd_uint256_eq( a->x, temp ) ) ) {
    bignum_montmul_p256( temp->limbs, z1z1->limbs,  (ulong *)a->z->limbs );
    bignum_montmul_p256( temp->limbs, temp->limbs, (ulong *)y->limbs );
    return fd_uint256_eq( a->y, temp );
  } else {
    return 0;
  }
}

/* Adds projective point `a` and affine-Montgomery point `b`, both
   in Montgomery domain. Handles identity elements and the equal-point
   (doubling) case. */
static inline void
fd_secp256r1_point_add_mixed( fd_secp256r1_point_t *       r,
                              fd_secp256r1_point_t const * a,
                              ulong const                  b[ 8 ] ) {
  int b_is_zero = fd_uint256_eq( (fd_uint256_t const *)(b+0), fd_secp256r1_const_zero ) &
                  fd_uint256_eq( (fd_uint256_t const *)(b+4), fd_secp256r1_const_zero );

  if( FD_UNLIKELY( b_is_zero ) ) {
    /* a + 0 = a */
    if( r != a ) fd_memcpy( r, a, sizeof(fd_secp256r1_point_t) );
    return;
  }

  if( FD_UNLIKELY( fd_secp256r1_point_eq_mixed( a, b ) ) ) {
    p256_montjdouble( (ulong *)r, (ulong *)a );
  } else {
    /* Also handles a == 0 and a == -b */
    p256_montjmixadd( (ulong *)r, (ulong *)a, b );
  }
  fd_msan_unpoison( r, sizeof(fd_secp256r1_point_t) );
}

static inline void
fd_secp256r1_double_scalar_mul_base( fd_secp256r1_point_t *        r,
                                     fd_secp256r1_scalar_t const * u1,
                                     fd_secp256r1_point_t const *  a,
                                     fd_secp256r1_scalar_t const * u2 ) {
  /* u1*G */
  ulong rtmp[ 8 ];
  p256_scalarmulbase( rtmp, (ulong *)u1->limbs, 6, (ulong *)fd_secp256r1_base_point_table );
  bignum_tomont_p256( rtmp, rtmp );
  bignum_tomont_p256( rtmp+4, rtmp+4 );
  fd_msan_unpoison( rtmp, 64UL );

  /* u2*A */
  p256_montjscalarmul( (ulong *)r, (ulong *)u2->limbs, (ulong *)a );
  fd_msan_unpoison( r, sizeof(fd_secp256r1_point_t) );

  /* u1*G + u2*A */
  fd_secp256r1_point_add_mixed( r, r, rtmp );
}

/* r = 2a.  Maps infinity to infinity.  r may alias a. */
static inline void
fd_secp256r1_point_double( fd_secp256r1_point_t *       r,
                           fd_secp256r1_point_t const * a ) {
  p256_montjdouble( (ulong *)r, (ulong const *)a );
  fd_msan_unpoison( r, sizeof(fd_secp256r1_point_t) );
}

/* r = s*a. s is a plain LE integer of 4 limbs, reduced mod n internally. */
static inline void
fd_secp256r1_point_scalarmul( fd_secp256r1_point_t *       r,
                              ulong const                  s[ 4 ],
                              fd_secp256r1_point_t const * a ) {
  p256_montjscalarmul( (ulong *)r, s, (ulong const *)a );
  fd_msan_unpoison( r, sizeof(fd_secp256r1_point_t) );
}

/* Converts the Jacobian point a to affine-Montgomery (x, y) laid out
   as 8 limbs, (0, 0) for infinity. */
static inline void
fd_secp256r1_point_toaffine_mont( ulong                        r[ 8 ],
                                  fd_secp256r1_point_t const * a ) {
  if( FD_UNLIKELY( fd_secp256r1_point_is_inf( a ) ) ) {
    memset( r, 0, 8*sizeof(ulong) );
    return;
  }
  ulong zinv[ 4 ], zinv2[ 4 ];
  bignum_montinv_p256( zinv, a->z->limbs );
  bignum_montsqr_p256( zinv2, zinv );
  bignum_montmul_p256( r,   a->x->limbs, zinv2 );
  bignum_montmul_p256( r+4, zinv2, zinv );
  bignum_montmul_p256( r+4, r+4, a->y->limbs );
  fd_msan_unpoison( r, 64UL );
}

/* r = a + b, Jacobian points. r may alias a. */
static inline void
fd_secp256r1_point_add( fd_secp256r1_point_t *       r,
                        fd_secp256r1_point_t const * a,
                        fd_secp256r1_point_t const * b ) {
  ulong baff[ 8 ];
  fd_secp256r1_point_toaffine_mont( baff, b );
  fd_secp256r1_point_add_mixed( r, a, baff );
}
