#include "../fd_bls.h"
#include "fd_bls_g1.h"
#include "fd_bls_hash.h"
#include "fd_bls_g2.h"
#include "fd_bls_final.h"
#include "fd_bls_constants.h"

static int
fp_is_zero( fd_bls_fp_t const * a ) {
  fd_bls_fp_t z; fd_bls_fp_zero( &z );
  return fd_bls_fp_equal( a, &z );
}

static int
fp_is_one( fd_bls_fp_t const * a ) {
  fd_bls_fp_t one; fd_bls_fp_one( &one );
  return fd_bls_fp_equal( a, &one );
}

static void
fp_to_blst( blst_fp *           out,
            fd_bls_fp_t const * in ) {
  ulong u[6];
  fd_bls_fp_to_uint64( u, in );
  blst_fp_from_uint64( out, u );
}

/* blst affine -> projective RNS pub with z=1.
   The blst identity maps to the all-zero (z=0) identity. */
static void
pub_from_affine( fd_bls_pub_t         * out,
                 blst_p1_affine const * in ) {
  if( FD_UNLIKELY( blst_p1_affine_is_inf( in ) ) ) {
    fd_memset( out, 0, sizeof(*out) );
    return;
  }
  fd_bls_fp_pub_t w;
  fd_bls_fp_from_mont_batch( &w.x, (ulong const *)in, 2 ); /* x and y */
  fd_bls_fp_one( &w.z );
  fd_bls_fpr_pub_st( out, &w );
}

/* Projective -> affine RNS (x/z, y/z), skipping the inversion if z==1.
   May not have the identity passed.  */
static void
pub_to_rns_affine( fd_bls_g1_rns_affine_t * out,
                   fd_bls_pub_t const *     in ) {
  fd_bls_fp_pub_t w;
  fd_bls_fpr_pub_ld( &w, in );
  out->x=w.x; out->y=w.y;
  if( FD_UNLIKELY( !fp_is_one( &w.z ) ) ) {
    ulong u[6], ui[6];
    fd_bls_fp_to_uint64( u, &w.z );
    fd_bls_fp_inv_canon( ui, u );
    fd_bls_fp_t zi; fd_bls_fp_from_uint64( &zi, ui );
    fd_bls_fp_mul( &out->x, &out->x, &zi );
    fd_bls_fp_mul( &out->y, &out->y, &zi );
  }
}

/* As pub_to_rns_affine, over Fp2. */
static void
sig_to_rns_affine( fd_bls_g2_rns_affine_t * out,
                   fd_bls_sig_t const *     in ) {
  fd_bls_fp_sig_t w;
  fd_bls_fpr_sig_ld( &w, in );
  out->x=w.x; out->y=w.y;
  fd_bls_fp2_t one; fd_bls_fp2_one( &one );
  if( FD_UNLIKELY( !fd_bls_fp2_equal( &w.z, &one ) ) ) {
    fd_bls_fp2_t zi; fd_bls_fp2_inverse( &zi, &w.z );
    fd_bls_fp2_mul( &out->x, &out->x, &zi );
    fd_bls_fp2_mul( &out->y, &out->y, &zi );
  }
}

static void
hash_to_affine( blst_p2_affine *      out,
                fd_bls_hash_t const * in ) {
  fd_bls_fp_hash_t w;
  fd_bls_fpr_hash_ld( &w, in );
  fp_to_blst( &out->x.fp[0], &w.x.c[0] ); fp_to_blst( &out->x.fp[1], &w.x.c[1] );
  fp_to_blst( &out->y.fp[0], &w.y.c[0] ); fp_to_blst( &out->y.fp[1], &w.y.c[1] );
}

/* As pub_from_affine, over Fp2. */
static void
sig_from_affine( fd_bls_sig_t *         out,
                 blst_p2_affine const * in ) {
  if( FD_UNLIKELY( blst_p2_affine_is_inf( in ) ) ) {
    fd_memset( out, 0, sizeof(*out) );
    return;
  }
  fd_bls_fp_sig_t w;
  fd_bls_fp_from_mont_batch( &w.x.c[0], (ulong const *)in, 4 );
  fd_bls_fp2_one( &w.z );
  fd_bls_fpr_sig_st( out, &w );
}

static void
be48_from_limbs( uchar       out[48],
                 ulong const l[6] ) {
  for( int i=0; i<6; i++ ) {
    ulong v = l[5-i];
    for( int b=0; b<8; b++ ) out[8*i+b] = (uchar)( v >> (56-8*b) );
  }
}

static int
fp_canon_is_big( ulong const y[6] ) {
  ulong borrow = 0UL, top = y[5]>>63;
  for( int i=0; i<6; i++ ) {
    ulong yi = (y[i]<<1) | (i ? y[i-1]>>63 : 0UL);
    ulong pi = fd_bls_field_modulus_limbs[i];
    ulong d  = yi - pi;
    borrow   = (ulong)( (yi < pi) | (d < borrow) );
  }
  return (int)( top | (borrow^1UL) );
}

/* Affine canonical limbs of a projective G1 point.
   Returns 0 for the identity. */
static int
pub_affine_canon( ulong                x[6],
                  ulong                y[6],
                  fd_bls_pub_t const * in ) {
  fd_bls_fp_pub_t w;
  fd_bls_fpr_pub_ld( &w, in );
  if( FD_UNLIKELY( fp_is_zero( &w.z ) ) ) return 0;
  fd_bls_fp_t ax = w.x, ay = w.y;
  if( FD_UNLIKELY( !fp_is_one( &w.z ) ) ) {
    ulong u[6], ui[6]; fd_bls_fp_t zinv;
    fd_bls_fp_to_uint64( u, &w.z );
    fd_bls_fp_inv_canon( ui, u );
    fd_bls_fp_from_uint64( &zinv, ui );
    fd_bls_fp_mul( &ax, &ax, &zinv );
    fd_bls_fp_mul( &ay, &ay, &zinv );
  }
  fd_bls_fp_to_uint64( x, &ax );
  fd_bls_fp_to_uint64( y, &ay );
  return 1;
}

/* Affine canonical limbs of a projective G2 point (x0,x1,y0,y1); returns
   0 for the identity. */
static int
sig_affine_canon( ulong                l[4][6],
                  fd_bls_sig_t const * in ) {
  fd_bls_fp_sig_t w;
  fd_bls_fpr_sig_ld( &w, in );
  if( FD_UNLIKELY( fp_is_zero( &w.z.c[0] ) && fp_is_zero( &w.z.c[1] ) ) ) return 0;
  fd_bls_fp2_t ax = w.x, ay = w.y;
  fd_bls_fp2_t one; fd_bls_fp2_one( &one );
  if( FD_UNLIKELY( !fd_bls_fp2_equal( &w.z, &one ) ) ) {
    fd_bls_fp2_t zinv; fd_bls_fp2_inverse( &zinv, &w.z );
    fd_bls_fp2_mul( &ax, &ax, &zinv );
    fd_bls_fp2_mul( &ay, &ay, &zinv );
  }
  fd_bls_fp_to_uint64( l[0], &ax.c[0] ); fd_bls_fp_to_uint64( l[1], &ax.c[1] );
  fd_bls_fp_to_uint64( l[2], &ay.c[0] ); fd_bls_fp_to_uint64( l[3], &ay.c[1] );
  return 1;
}

static int
limbs_are_zero( ulong const l[6] ) {
  return !(l[0]|l[1]|l[2]|l[3]|l[4]|l[5]);
}

/* Secret keys */

void
fd_bls_sec_to_pub( fd_bls_sec_t const * sec,
                   fd_bls_pub_t *       pub ) {
  blst_p1 p; blst_p1_affine a;
  blst_sk_to_pk_in_g1( &p, sec );
  blst_p1_to_affine( &a, &p );
  pub_from_affine( pub, &a );
}

void
fd_bls_sec_derive( fd_bls_sec_t * sec,
                   uchar const *  ikm,
                   ulong          ikm_sz ) {
  FD_TEST( ikm_sz>=32UL );
  blst_keygen( sec, ikm, ikm_sz, NULL, 0UL );
}

void
fd_bls_sec_sign( fd_bls_sec_t const * sec,
                 uchar const *        msg,
                 ulong                msg_sz,
                 fd_bls_sig_t *       sig ) {
  fd_bls_hash_t  hash_native;
  blst_p2_affine hash_affine;
  blst_p2        hash, out;
  blst_p2_affine out_affine;
  /* Our fast hash implementation. */
  fd_bls_hash_msg( msg, msg_sz, &hash_native );
  hash_to_affine( &hash_affine, &hash_native );
  /* Use blst for the final sign (constant-time sensitive). */
  blst_p2_from_affine( &hash, &hash_affine );
  blst_sign_pk_in_g1( &out, &hash, sec );
  blst_p2_to_affine( &out_affine, &out );
  sig_from_affine( sig, &out_affine );
}

/* Public keys (G1) */

void
fd_bls_pub_compress( fd_bls_pub_t const * pub,
                     uchar                buf[ static FD_BLS_PUB_COMPRESSED_SZ ] ) {
  ulong x[6], y[6];
  if( FD_UNLIKELY( !pub_affine_canon( x, y, pub ) ) ) {
    /* blst_p1_affine_compress of infinity */
    fd_memset( buf, 0, FD_BLS_PUB_COMPRESSED_SZ );
    buf[0] = 0xc0;
    return;
  }
  be48_from_limbs( buf, x );
  buf[0] |= (uchar)( 0x80 | ( fp_canon_is_big( y ) << 5 ) );
}

/* out may alias */
void
fd_bls_pub_add( fd_bls_pub_t *       out,
                fd_bls_pub_t const * a,
                fd_bls_pub_t const * b ) {
  if( FD_UNLIKELY( fd_bls_pub_is_inf( a ) ) ) { *out = *b; return; }
  if( FD_UNLIKELY( fd_bls_pub_is_inf( b ) ) ) { *out = *a; return; }
  fd_bls_fp_pub_t wa, wb;
  fd_bls_fpr_pub_ld( &wa, a );
  fd_bls_fpr_pub_ld( &wb, b );
  fd_bls_g1_add( &wa.x, &wb.x );
  fd_bls_fpr_pub_st( out, &wa );
}

void
fd_bls_pub_neg( fd_bls_pub_t *       out,
                fd_bls_pub_t const * a ) {
  fd_bls_fp_pub_t w;
  fd_bls_fpr_pub_ld( &w, a );
  fd_bls_fp_neg( &w.y, &w.y );
  fd_bls_fpr_pub_st( out, &w );
}

int
fd_bls_pub_is_inf( fd_bls_pub_t const * pub ) {
  fd_bls_fp_t z;
  fd_bls_fpr_ld( &z, &pub->z );
  return fp_is_zero( &z );
}

/* Projective equality: X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1. */
int
fd_bls_pub_eq( fd_bls_pub_t const * a,
               fd_bls_pub_t const * b ) {
  if( fd_bls_pub_is_inf( a ) | fd_bls_pub_is_inf( b ) ) return fd_bls_pub_is_inf( a ) & fd_bls_pub_is_inf( b );
  fd_bls_fp_pub_t wa, wb;
  fd_bls_fpr_pub_ld( &wa, a );
  fd_bls_fpr_pub_ld( &wb, b );
  fd_bls_fp_t ax, bx, ay, by;
  fd_bls_fp_mul( &ax, &wa.x, &wb.z );
  fd_bls_fp_mul( &bx, &wb.x, &wa.z );
  fd_bls_fp_mul( &ay, &wa.y, &wb.z );
  fd_bls_fp_mul( &by, &wb.y, &wa.z );
  return fd_bls_fp_equal( &ax, &bx ) & fd_bls_fp_equal( &ay, &by );
}

static void
fd_bls_pub_add_many( fd_bls_pub_t *               out,
                     fd_bls_pub_t const * const * pubs,
                     ulong                        pub_cnt ) {
  fd_bls_g1_sum_batch( out, pubs, pub_cnt );
}

void
fd_bls_pub_sum( fd_bls_pub_t *       out,
                fd_bls_pub_t const * pubs,
                fd_bls_set_t const * set ) {
  fd_bls_pub_t const * pub_ptr[ FD_BLS_SET_MAX ];
  ulong                pub_cnt = 0UL;
  for( ulong rank = fd_bls_set_const_iter_init( set );
                   !fd_bls_set_const_iter_done( rank );
             rank = fd_bls_set_const_iter_next( set, rank ) ) {
    pub_ptr[ pub_cnt++ ] = pubs+rank;
  }
  fd_bls_pub_add_many( out, pub_ptr, pub_cnt );
}

void
fd_bls_pub_sum_cached( fd_bls_pub_t *       out,
                       fd_bls_pub_t const * pubs,
                       ulong                pub_cnt,
                       fd_bls_set_t const * set,
                       fd_bls_pub_t const * full ) {
  if( FD_LIKELY( !full || 2UL*fd_bls_set_cnt( set )<=pub_cnt ) ) {
    fd_bls_pub_sum( out, pubs, set );
    return;
  }

  /* If more than half of the set is present, we go from the other
     direction, summing the missing keys and subtracting them from full. */
  fd_bls_pub_t const * missing[ FD_BLS_SET_MAX ];
  ulong                missing_cnt = 0UL;
  for( ulong rank=0UL; rank<pub_cnt; rank++ ) {
    if( !fd_bls_set_test( set, rank ) ) missing[ missing_cnt++ ] = pubs+rank;
  }
  fd_bls_pub_add_many( out, missing, missing_cnt );
  fd_bls_pub_neg( out, out );
  fd_bls_pub_add( out, full, out );
}

/* Signatures (G2) */

/* Serialized and compressed encodings store the imaginary part of each
   coordinate before the real part (l[1] before l[0]). */

void
fd_bls_sig_ser( fd_bls_sig_t const * sig,
                uchar                buf[ static FD_BLS_SIG_SZ ] ) {
  ulong l[4][6];
  if( FD_UNLIKELY( !sig_affine_canon( l, sig ) ) ) {
    /* blst_p2_affine_serialize of infinity */
    fd_memset( buf, 0, FD_BLS_SIG_SZ );
    buf[0] = 0x40;
    return;
  }
  be48_from_limbs( buf,     l[1] ); be48_from_limbs( buf+48,  l[0] );
  be48_from_limbs( buf+96,  l[3] ); be48_from_limbs( buf+144, l[2] );
}

void
fd_bls_sig_compress( fd_bls_sig_t const * sig,
                     uchar                buf[ static FD_BLS_SIG_COMPRESSED_SZ ] ) {
  ulong l[4][6];
  if( FD_UNLIKELY( !sig_affine_canon( l, sig ) ) ) {
    /* blst_p2_affine_compress of infinity */
    fd_memset( buf, 0, FD_BLS_SIG_COMPRESSED_SZ );
    buf[0] = 0xc0;
    return;
  }
  be48_from_limbs( buf, l[1] ); be48_from_limbs( buf+48, l[0] );
  /* blst sgn0_pty_mont_384x sign, im!=0 ? big(im) : big(re). */
  int big = limbs_are_zero( l[3] ) ? fp_canon_is_big( l[2] ) : fp_canon_is_big( l[3] );
  buf[0] |= (uchar)( 0x80 | ( big << 5 ) );
}

/* 48 big-endian bytes -> little-endian limbs, optionally clearing the
   three flag bits.  Returns whether the value is < p. */
static int
fp_from_be48( ulong       out[6],
              uchar const in[48],
              int         clear_top3 ) {
  for( int i=0; i<6; i++ ) {
    ulong v = 0UL;
    for( int b=0; b<8; b++ ) v = (v<<8) | (ulong)in[ (5-i)*8 + b ];
    out[i] = v;
  }
  if( clear_top3 ) out[5] &= (~0UL)>>3;
  for( int i=5; i>=0; i-- ) {
    if( out[i]<fd_bls_field_modulus_limbs[i] ) return 1;
    if( out[i]>fd_bls_field_modulus_limbs[i] ) return 0;
  }
  return 0;
}

static int
bytes_are_zero( uchar const * b,
                ulong         sz ) {
  uchar acc = 0;
  for( ulong i=0UL; i<sz; i++ ) acc |= b[i];
  return !acc;
}

#define SIG_DECODE_OK   (0)
#define SIG_DECODE_INF  (1)
#define SIG_DECODE_FAIL (-1)

static int
sig_decode_compressed( fd_bls_sig_t * sig,
                       uchar const    in[96] ) {
  uchar in0 = in[0];
  if( FD_UNLIKELY( !(in0 & 0x80) ) ) return SIG_DECODE_FAIL;
  if( FD_UNLIKELY( in0 & 0x40 ) ) {
    if( !(in0 & 0x3f) && bytes_are_zero( in+1, 95UL ) ) return SIG_DECODE_INF;
    return SIG_DECODE_FAIL;
  }
  ulong x_im[6], x_re[6];
  if( FD_UNLIKELY( !fp_from_be48( x_im, in,    1 ) ) ) return SIG_DECODE_FAIL;
  if( FD_UNLIKELY( !fp_from_be48( x_re, in+48, 0 ) ) ) return SIG_DECODE_FAIL;
  fd_bls_fp_sig_t w;
  if( FD_UNLIKELY( fd_bls_g2_decompress_rns( &w.x, &w.y, x_re, x_im, (in0>>5)&1 ) ) ) return SIG_DECODE_FAIL;
  fd_bls_fp2_one( &w.z );
  fd_bls_fpr_sig_st( sig, &w );
  return SIG_DECODE_OK;
}

static int
sig_decode( fd_bls_sig_t * sig,
            uchar const    in[192] ) {
  uchar in0 = in[0];
  /* Reject the compressed and sort encodings, as the ref backend does:
     this 192 byte slot is uncompressed (fd_bls_sig_de_compressed for
     the compressed form).  blst's p2_deserialize would also accept a
     compressed point, hence the explicit flag check in both backends. */
  if( FD_UNLIKELY( in0 & 0xA0U ) ) return SIG_DECODE_FAIL;
  if( (in0 & 0xe0)==0 ) {
    /* Uncompressed, decode x,y and check the curve equation. */
    ulong l[4][6];
    if( FD_UNLIKELY( !fp_from_be48( l[0], in,     1 ) ) ) return SIG_DECODE_FAIL; /* x.im */
    if( FD_UNLIKELY( !fp_from_be48( l[1], in+48,  0 ) ) ) return SIG_DECODE_FAIL; /* x.re */
    if( FD_UNLIKELY( !fp_from_be48( l[2], in+96,  0 ) ) ) return SIG_DECODE_FAIL; /* y.im */
    if( FD_UNLIKELY( !fp_from_be48( l[3], in+144, 0 ) ) ) return SIG_DECODE_FAIL; /* y.re */
    fd_bls_fp_sig_t w;
    fd_bls_fp_from_uint64( &w.x.c[1], l[0] );
    fd_bls_fp_from_uint64( &w.x.c[0], l[1] );
    fd_bls_fp_from_uint64( &w.y.c[1], l[2] );
    fd_bls_fp_from_uint64( &w.y.c[0], l[3] );

    fd_bls_fp2_t xxx, yy, t; /* y^2 == x^3 + 4(1+u) ? */
    fd_bls_fp2_sqr( &t, &w.x );
    fd_bls_fp2_mul( &xxx, &t, &w.x );

    fd_bls_fp_t four;
    fd_bls_fp_mul_small( &four, &fd_bls_one, 4U );
    fd_bls_fp_add( &xxx.c[0], &xxx.c[0], &four );
    fd_bls_fp_add( &xxx.c[1], &xxx.c[1], &four );
    fd_bls_fp2_sqr( &yy, &w.y );

    if( FD_UNLIKELY( !fd_bls_fp2_equal( &xxx, &yy ) ) ) return SIG_DECODE_FAIL;
    fd_bls_fp2_one( &w.z );
    fd_bls_fpr_sig_st( sig, &w );
    return SIG_DECODE_OK;
  }
  if( (in0 & 0x40) && !(in0 & 0x3f) && bytes_are_zero( in+1, 191UL ) ) return SIG_DECODE_INF;
  return SIG_DECODE_FAIL;
}

/* Maps a SIG_DECODE_* result to the API return code, zeroing the
   identity and, if check, running the G2 subgroup check. */
static int
sig_decode_finish( fd_bls_sig_t * sig,
                   int            rc,
                   int            check ) {
  if( FD_UNLIKELY( rc==SIG_DECODE_FAIL ) ) return -1;
  if( FD_UNLIKELY( rc==SIG_DECODE_INF ) ) {
    fd_memset( sig, 0, sizeof(*sig) );
    return 0;
  }
  if( check ) {
    fd_bls_fp_sig_t w;
    fd_bls_fpr_sig_ld( &w, sig );
    if( FD_UNLIKELY( !fd_bls_g2_validate_affine( &w.x, &w.y ) ) ) return -1;
  }
  return 0;
}

/* pub_decode_xy checks the curve equation for (xl,yl), or, for yl=NULL,
   recovers y with the requested sign bit.
   0 on success, -1 if not on the curve. */
static int
pub_decode_xy( fd_bls_fp_pub_t * pub,
               ulong const         xl[6],
               ulong const *       yl,
               int                 sign_bit ) {
  fd_bls_fp_from_uint64( &pub->x, xl );
  fd_bls_fp_t rhs, t;
  fd_bls_fp_mul( &t, &pub->x, &pub->x );
  fd_bls_fp_mul( &rhs, &t, &pub->x );
  fd_bls_fp_t four; fd_bls_fp_mul_small( &four, &fd_bls_one, 4U );
  fd_bls_fp_add( &rhs, &rhs, &four ); /* rhs = x^3 + 4 */
  if( yl ) {
    fd_bls_fp_from_uint64( &pub->y, yl );
    fd_bls_fp_t yy; fd_bls_fp_mul( &yy, &pub->y, &pub->y );
    if( FD_UNLIKELY( !fd_bls_fp_equal( &yy, &rhs ) ) ) return -1;
  } else {
    if( FD_UNLIKELY( !fd_bls_fp_sqrt_rns( &pub->y, &rhs ) ) ) return -1;
    ulong yc[6]; fd_bls_fp_to_uint64( yc, &pub->y );
    ulong borrow = 0UL, top = yc[5]>>63;
    for( int i=0; i<6; i++ ) {
      ulong yi = (yc[i]<<1) | (i ? yc[i-1]>>63 : 0UL);
      ulong pi = fd_bls_field_modulus_limbs[i];
      ulong d  = yi - pi;
      borrow   = (ulong)( (yi < pi) | (d < borrow) );
    }
    int big = (int)( top | (borrow^1UL) ); /* 2y >= p */
    if( big ^ sign_bit ) {
      /* y <- p - y, canonical */
      ulong b2 = 0UL;
      for( int i=0; i<6; i++ ) {
        ulong pi = fd_bls_field_modulus_limbs[i], yi = yc[i];
        ulong d  = pi - yi - b2;
        b2       = (ulong)( (pi < yi) | ((pi - yi) < b2) );
        yc[i]    = d;
      }
    }
    fd_bls_fp_from_uint64( &pub->y, yc );
  }
  fd_bls_fp_one( &pub->z );
  return 0;
}

int
fd_bls_pub_de_unchecked( fd_bls_pub_t * pub,
                         uchar const    buf[ static FD_BLS_PUB_SZ ] ) {
  fd_bls_fp_pub_t p[1];
  ulong xl[6], yl[6];
  uchar in0 = buf[0];
  int rc;

  if( (in0 & 0xe0)==0 ) {
    if( FD_UNLIKELY( !fp_from_be48( xl, buf, 1 ) || !fp_from_be48( yl, buf+48, 0 ) ) ) return -1;
    rc = pub_decode_xy( p, xl, yl, 0 );
  } else if( in0 & 0x80 ) {
    /* blst_p1_deserialize also accepts a compressed point. */
    if( FD_UNLIKELY( in0 & 0x40 ) ) {
      if( !(in0 & 0x3f) && bytes_are_zero( buf+1, 47UL ) ) {
        fd_memset( pub, 0, sizeof(*pub) );
        return 0;
      }
      return -1;
    }
    if( FD_UNLIKELY( !fp_from_be48( xl, buf, 1 ) ) ) return -1;
    rc = pub_decode_xy( p, xl, NULL, (in0>>5)&1 );
  } else if( (in0 & 0x40) && !(in0 & 0x3f) && bytes_are_zero( buf+1, 95UL ) ) {
    fd_memset( pub, 0, sizeof(*pub) );
    return 0;
  } else {
    return -1;
  }

  /* Match blst's (0,+-2) rejection. */
  if( FD_UNLIKELY( rc || fp_is_zero( &p->x ) ) ) return -1;
  fd_bls_fpr_pub_st( pub, p );
  return 0;
}

int
fd_bls_pub_de( fd_bls_pub_t * pub,
               uchar const *  buf,
               ulong          buf_sz ) {
  fd_bls_fp_pub_t p[1];
  ulong xl[6], yl[6];
  int rc;
  switch( buf_sz ) {
  case FD_BLS_PUB_COMPRESSED_SZ: {
    uchar in0 = buf[0];
    if( FD_UNLIKELY( !(in0 & 0x80) || (in0 & 0x40) ) ) return -1; /* Not compressed, or infinity (rejected). */
    if( FD_UNLIKELY( !fp_from_be48( xl, buf, 1 ) ) ) return -1;
    rc = pub_decode_xy( p, xl, NULL, (in0>>5)&1 );
    break;
  }
  case FD_BLS_PUB_SZ:
    if( FD_UNLIKELY( buf[0] & 0xe0 ) ) return -1;                 /* Compressed/infinity/sort flags.         */
    if( FD_UNLIKELY( !fp_from_be48( xl, buf, 1 ) || !fp_from_be48( yl, buf+48, 0 ) ) ) return -1;
    rc = pub_decode_xy( p, xl, yl, 0 );
    break;
  default: return -1;
  }
  if( FD_UNLIKELY( rc ) ) return -1;
  if( FD_UNLIKELY( fp_is_zero( &p->x ) ) ) return -1; /* (0,+-2) is not in G1. */
  if( FD_UNLIKELY( !fd_bls_g1_in_g1_affine( &p->x, &p->y ) ) ) return -1;
  fd_bls_fpr_pub_st( pub, p );
  return 0;
}

int
fd_bls_sig_de( fd_bls_sig_t * sig,
               uchar const    buf[ static FD_BLS_SIG_SZ ] ) {
  fd_bls_sig_t s[1];
  int rc = sig_decode_finish( s, sig_decode( s, buf ), 1 );
  if( FD_LIKELY( !rc ) ) *sig = *s;
  return rc;
}

int
fd_bls_sig_de_unchecked( fd_bls_sig_t * sig,
                         uchar const    buf[ static FD_BLS_SIG_SZ ] ) {
  fd_bls_sig_t s[1];
  int rc = sig_decode_finish( s, sig_decode( s, buf ), 0 );
  if( FD_LIKELY( !rc ) ) *sig = *s;
  return rc;
}

int
fd_bls_sig_de_compressed( fd_bls_sig_t * sig,
                          uchar const    buf[ static FD_BLS_SIG_COMPRESSED_SZ ] ) {
  fd_bls_sig_t s[1];
  int rc = sig_decode_finish( s, sig_decode_compressed( s, buf ), 1 );
  if( FD_LIKELY( !rc ) ) *sig = *s;
  return rc;
}

int
fd_bls_sig_de_compressed_unchecked( fd_bls_sig_t * sig,
                                    uchar const    buf[ static FD_BLS_SIG_COMPRESSED_SZ ] ) {
  fd_bls_sig_t s[1];
  int rc = sig_decode_finish( s, sig_decode_compressed( s, buf ), 0 );
  if( FD_LIKELY( !rc ) ) *sig = *s;
  return rc;
}

void
fd_bls_sig_add( fd_bls_sig_t *       out,
                fd_bls_sig_t const * a,
                fd_bls_sig_t const * b ) {
  if( FD_UNLIKELY( fd_bls_sig_is_inf( a ) ) ) { *out = *b; return; }
  if( FD_UNLIKELY( fd_bls_sig_is_inf( b ) ) ) { *out = *a; return; }

  fd_bls_fp_sig_t wa, wb, wo;
  fd_bls_fpr_sig_ld( &wa, a );
  fd_bls_fpr_sig_ld( &wb, b );
  fd_bls_g2_add_projective( &wo, &wa, &wb );
  fd_bls_fpr_sig_st( out, &wo );
}

void
fd_bls_sig_neg( fd_bls_sig_t *       out,
                fd_bls_sig_t const * a ) {
  fd_bls_fp_sig_t w;
  fd_bls_fpr_sig_ld( &w, a );
  fd_bls_fp2_neg( &w.y, &w.y );
  fd_bls_fpr_sig_st( out, &w );
}

int
fd_bls_sig_validate( fd_bls_sig_t const * sig ) {
  if( FD_UNLIKELY( fd_bls_sig_is_inf( sig ) ) ) return 1;
  fd_bls_g2_rns_affine_t a;
  sig_to_rns_affine( &a, sig );
  return fd_bls_g2_validate_affine( &a.x, &a.y );
}

int
fd_bls_sig_is_inf( fd_bls_sig_t const * sig ) {
  fd_bls_fp_t z0, z1;
  fd_bls_fpr_ld( &z0, &sig->z.c[0] );
  fd_bls_fpr_ld( &z1, &sig->z.c[1] );
  return fp_is_zero( &z0 ) & fp_is_zero( &z1 );
}

int
fd_bls_sig_eq( fd_bls_sig_t const * a,
               fd_bls_sig_t const * b ) {
  if( fd_bls_sig_is_inf( a ) | fd_bls_sig_is_inf( b ) ) return fd_bls_sig_is_inf( a ) & fd_bls_sig_is_inf( b );
  fd_bls_fp_sig_t wa, wb;
  fd_bls_fpr_sig_ld( &wa, a );
  fd_bls_fpr_sig_ld( &wb, b );
  fd_bls_fp2_t ax, bx, ay, by;
  fd_bls_fp2_mul( &ax, &wa.x, &wb.z );
  fd_bls_fp2_mul( &bx, &wb.x, &wa.z );
  fd_bls_fp2_mul( &ay, &wa.y, &wb.z );
  fd_bls_fp2_mul( &by, &wb.y, &wa.z );
  return fd_bls_fp2_equal( &ax, &bx ) & fd_bls_fp2_equal( &ay, &by );
}

/* Affine (decoded) inputs use two alternating complete mixed-add chains,
   merged with one projective add. Mixed-representation inputs use
   sequential complete adds. */
static void
fd_bls_sig_add_many( fd_bls_sig_t *               out,
                     fd_bls_sig_t const * const * sigs,
                     ulong                        sig_cnt ) {
  while( sig_cnt && fd_bls_sig_is_inf( sigs[0] ) ) { sigs++; sig_cnt--; }
  if( FD_UNLIKELY( !sig_cnt ) ) {
    fd_memset( out, 0, sizeof(fd_bls_sig_t) );
    return;
  }

  fd_bls_fp2_t one; fd_bls_fp2_one( &one );
  fd_bls_fp_sig_t w; /* one loaded signature at a time */
  int affine = 1;
  for( ulong i=0UL; i<sig_cnt; i++ ) {
    fd_bls_fpr_sig_ld( &w, sigs[i] );
    affine &= fd_bls_sig_is_inf( sigs[i] ) | fd_bls_fp2_equal( &w.z, &one );
  }
  if( FD_UNLIKELY( !affine ) ) {
    fd_bls_sig_t acc = *sigs[0];
    for( ulong i=1UL; i<sig_cnt; i++ ) fd_bls_sig_add( &acc, &acc, sigs[i] );
    *out = acc;
    return;
  }

  fd_bls_fp_sig_t acc[2];
  fd_bls_fpr_sig_ld( &acc[0], sigs[0] );
  ulong i = 1UL;
  while( i<sig_cnt && fd_bls_sig_is_inf( sigs[i] ) ) i++;
  if( FD_UNLIKELY( i==sig_cnt ) ) { fd_bls_fpr_sig_st( out, &acc[0] ); return; }
  fd_bls_fpr_sig_ld( &acc[1], sigs[i++] );
  int lane = 0;
  for( ; i<sig_cnt; i++ ) {
    if( FD_UNLIKELY( fd_bls_sig_is_inf( sigs[i] ) ) ) continue;
    fd_bls_fpr_sig_ld( &w, sigs[i] );
    fd_bls_g2_add_affine( &acc[lane], &acc[lane], &w.x, &w.y );
    lane ^= 1;
  }
  fd_bls_g2_add_projective( &acc[0], &acc[0], &acc[1] );
  fd_bls_fpr_sig_st( out, &acc[0] );
}

/* Hash-to-curve */

void
fd_bls_hash_msg( uchar const *   msg,
                 ulong           msg_sz,
                 fd_bls_hash_t * hash ) {
  fd_bls_hash_to_g2( msg, msg_sz, (uchar const *)FD_BLS_DST, FD_BLS_DST_SZ, hash );
}

int
fd_bls_hash_eq( fd_bls_hash_t const * a,
                fd_bls_hash_t const * b ) {
  fd_bls_fp_hash_t wa, wb;
  fd_bls_fpr_hash_ld( &wa, a );
  fd_bls_fpr_hash_ld( &wb, b );
  return fd_bls_fp2_equal( &wa.x, &wb.x ) & fd_bls_fp2_equal( &wa.y, &wb.y );
}

/* An affine hash is the identity iff it is all zero. */
static int
fd_bls_hash_is_inf( fd_bls_hash_t const * hash ) {
  fd_bls_fp_hash_t w;
  fd_bls_fpr_hash_ld( &w, hash );
  return fp_is_zero( &w.x.c[0] ) & fp_is_zero( &w.x.c[1] ) &
         fp_is_zero( &w.y.c[0] ) & fp_is_zero( &w.y.c[1] );
}

/* Aggregation and verification */

fd_bls_agg_t *
fd_bls_agg_null( fd_bls_agg_t * agg ) {
  fd_memset( &agg->pub, 0, sizeof(fd_bls_pub_t) );
  fd_memset( &agg->sig, 0, sizeof(fd_bls_sig_t) );
  fd_bls_set_null( agg->set );
  return agg;
}

fd_bls_agg_t *
fd_bls_agg_construct( fd_bls_agg_t *       agg,
                      fd_bls_pub_t const * pub,
                      fd_bls_sig_t const * sig,
                      fd_bls_set_t const * set ) {
  fd_bls_pub_t const * pub_ptr[ FD_BLS_SET_MAX ];
  fd_bls_sig_t const * sig_ptr[ FD_BLS_SET_MAX ];
  ulong                cnt = 0UL;
  fd_bls_set_copy( agg->set, set );
  for( ulong rank = fd_bls_set_const_iter_init( set );
                   !fd_bls_set_const_iter_done( rank );
             rank = fd_bls_set_const_iter_next( set, rank ) ) {
    pub_ptr[ cnt ] = pub+rank;
    sig_ptr[ cnt ] = sig+rank;
    cnt++;
  }
  fd_bls_pub_add_many( &agg->pub, pub_ptr, cnt );
  fd_bls_sig_add_many( &agg->sig, sig_ptr, cnt );
  return agg;
}

static void
hash_to_rns_affine( fd_bls_g2_rns_affine_t * out,
                    fd_bls_hash_t const *    in ) {
  fd_bls_fp_hash_t w;
  fd_bls_fpr_hash_ld( &w, in );
  out->x = w.x;
  out->y = w.y;
}

/* Checks e(pub,h)*[e(pub_fallback,h_fallback)]*e(-g1,sig)==1, with
   the fallback pair present iff pub_fallback is non-NULL.
   Any identity input fails. */
static int
fd_bls_verify_hash_pair( fd_bls_hash_t const * h,
                         fd_bls_pub_t const *  pub,
                         fd_bls_hash_t const * h_fallback,
                         fd_bls_pub_t const *  pub_fallback,
                         fd_bls_sig_t const *  sig ) {
  ulong pair_cnt = 1UL + !!pub_fallback;
  if( FD_UNLIKELY( fd_bls_hash_is_inf( h ) || fd_bls_pub_is_inf( pub ) ||
                   (pub_fallback && (fd_bls_hash_is_inf( h_fallback ) || fd_bls_pub_is_inf( pub_fallback ))) ||
                   fd_bls_sig_is_inf( sig ) ) ) return 0;

  fd_bls_g1_rns_affine_t p[3];
  pub_to_rns_affine( p, pub );

  fd_bls_g2_rns_affine_t q[3];
  hash_to_rns_affine( &q[0], h );
  if( pub_fallback ) {
    pub_to_rns_affine( p+1, pub_fallback );
    hash_to_rns_affine( &q[1], h_fallback );
  }
  p[pair_cnt]=(fd_bls_g1_rns_affine_t){ fd_bls_neg_g1_x, fd_bls_neg_g1_y };
  sig_to_rns_affine( q+pair_cnt, sig );
  return fd_bls_pairing_finalverify_rns( p, q, pair_cnt+1UL )==1;
}

int
fd_bls_agg_verify_hashed( fd_bls_hash_t const * h,
                          fd_bls_pub_t const *  pub,
                          fd_bls_sig_t const *  sig ) {
  return fd_bls_verify_hash_pair( h, pub, NULL, NULL, sig );
}

int
fd_bls_agg_verify( uchar const *        msg,
                   ulong                msg_sz,
                   fd_bls_pub_t const * pub,
                   fd_bls_sig_t const * sig ) {
  fd_bls_hash_t h[1];
  fd_bls_hash_msg( msg, msg_sz, h );
  return fd_bls_agg_verify_hashed( h, pub, sig );
}

int
fd_bls_agg_verify_pair( uchar const *        msg,
                        ulong                msg_sz,
                        fd_bls_pub_t const * pub,
                        uchar const *        msg_fallback,
                        ulong                msg_fallback_sz,
                        fd_bls_pub_t const * pub_fallback,
                        fd_bls_sig_t const * sig ) {
  if( FD_UNLIKELY( !msg_fallback || !pub_fallback ) ) return 0;
  fd_bls_hash_t h[1], h_fallback[1];
  fd_bls_hash_msg( msg,          msg_sz,          h );
  fd_bls_hash_msg( msg_fallback, msg_fallback_sz, h_fallback );
  return fd_bls_verify_hash_pair( h, pub, h_fallback, pub_fallback, sig );
}

/* GT value of the aggregate e(pub,h)*e(-g1,sig).
   the aggregate is valid iff it is one and neither point is the identity. */
static void
fd_bls_agg_gt( fd_bls_fp12_t *       gt,
               fd_bls_hash_t const * h,
               fd_bls_pub_t const *  pub,
               fd_bls_sig_t const *  sig ) {
  fd_bls_g1_rns_affine_t p[2]; fd_bls_g2_rns_affine_t q[2]; ulong cnt = 0UL;
  if( FD_LIKELY( !fd_bls_pub_is_inf( pub ) ) ) {
    pub_to_rns_affine( p+cnt, pub );
    hash_to_rns_affine( &q[cnt], h );
    cnt++;
  }
  if( FD_LIKELY( !fd_bls_sig_is_inf( sig ) ) ) {
    p[cnt] = (fd_bls_g1_rns_affine_t){ fd_bls_neg_g1_x, fd_bls_neg_g1_y };
    sig_to_rns_affine( q+cnt, sig );
    cnt++;
  }
  if( FD_UNLIKELY( !cnt ) ) { fd_bls_fp12_one( gt ); return; }
  FD_TEST( fd_bls_pairing_rns( gt, p, q, cnt )==1 );
}

static int
fd_bls_agg_gt_ok( fd_bls_fp12_t const * gt,
                  fd_bls_pub_t const *  pub,
                  fd_bls_sig_t const *  sig ) {
  return fd_bls_fp12_is_one( gt ) && !fd_bls_pub_is_inf( pub ) && !fd_bls_sig_is_inf( sig );
}

static void
fd_bls_agg_bisect_run( fd_bls_hash_t const *      h,
                       fd_bls_pub_t const * const pub[],
                       fd_bls_sig_t const * const sig[],
                       ushort const *             rank,
                       ulong                      lo,
                       ulong                      hi,
                       fd_bls_pub_t const *       sum_pub,
                       fd_bls_sig_t const *       sum_sig,
                       fd_bls_fp12_t const *      gt,
                       fd_bls_set_t *             bad ) {
  if( FD_UNLIKELY( hi-lo==1UL ) ) { fd_bls_set_insert( bad, rank[lo] ); return; }
  ulong mid = lo + (hi-lo)/2UL;

  /* Left half [lo,mid) summed directly, right half [mid,hi) as the
     parent sum minus the left. */
  fd_bls_pub_t lpub, hpub; fd_bls_sig_t lsig, hsig;
  fd_bls_pub_add_many( &lpub, pub+lo, mid-lo );
  fd_bls_sig_add_many( &lsig, sig+lo, mid-lo );
  fd_bls_pub_neg( &hpub, &lpub ); fd_bls_pub_add( &hpub, &hpub, sum_pub );
  fd_bls_sig_neg( &hsig, &lsig ); fd_bls_sig_add( &hsig, &hsig, sum_sig );

  fd_bls_fp12_t lgt, hgt;
  fd_bls_agg_gt( &lgt, h, &lpub, &lsig );
  hgt = lgt;
  for( int i=6; i<12; i++ ) fd_bls_fp_neg( &hgt.c[i], &hgt.c[i] ); /* hgt = lgt^-1      */
  fd_bls_fp12_mul( &hgt, &hgt, gt );                               /* hgt = parent/left */

  int l_ok = fd_bls_agg_gt_ok( &lgt, &lpub, &lsig );
  int h_ok = fd_bls_agg_gt_ok( &hgt, &hpub, &hsig );
  if( FD_UNLIKELY( !l_ok ) ) fd_bls_agg_bisect_run( h, pub, sig, rank, lo, mid, &lpub, &lsig, &lgt, bad );
  if( FD_UNLIKELY( !h_ok ) ) fd_bls_agg_bisect_run( h, pub, sig, rank, mid, hi, &hpub, &hsig, &hgt, bad );
}

static fd_bls_set_t *
fd_bls_agg_verify_bisect( fd_bls_agg_t const *  agg,
                          fd_bls_hash_t const * h,
                          fd_bls_fp12_t const * gt,
                          fd_bls_pub_t const *  pub,
                          fd_bls_sig_t const *  sig,
                          fd_bls_set_t *        bad ) {
  fd_bls_set_null( bad );
  ulong cnt = fd_bls_set_cnt( agg->set );
  if( FD_UNLIKELY( !cnt ) ) return bad;
  fd_bls_pub_t const * pubs [ FD_BLS_SET_MAX ];
  fd_bls_sig_t const * sigs [ FD_BLS_SET_MAX ];
  ushort               ranks[ FD_BLS_SET_MAX ];
  ulong                n = 0UL;
  for( ulong r = fd_bls_set_const_iter_init( agg->set );
             !fd_bls_set_const_iter_done( r );
         r = fd_bls_set_const_iter_next( agg->set, r ) ) {
    pubs[n] = pub+r; sigs[n] = sig+r; ranks[n] = (ushort)r; n++;
  }
  fd_bls_agg_bisect_run( h, pubs, sigs, ranks, 0UL, n, &agg->pub, &agg->sig, gt, bad );
  return bad;
}

int
fd_bls_agg_verify_subtract( fd_bls_agg_t *       agg,
                            uchar const *        msg,
                            ulong                msg_sz,
                            fd_bls_pub_t const * pub,
                            fd_bls_sig_t const * sig,
                            fd_bls_set_t *       bad ) {
  fd_bls_hash_t h; fd_bls_fp12_t gt;
  fd_bls_hash_msg( msg, msg_sz, &h );
  fd_bls_agg_gt( &gt, &h, &agg->pub, &agg->sig );
  if( FD_LIKELY( fd_bls_agg_gt_ok( &gt, &agg->pub, &agg->sig ) ) ) { fd_bls_set_null( bad ); return 0; }

  /* Find the bad signers and remove them from the aggregate. */
  fd_bls_agg_verify_bisect( agg, &h, &gt, pub, sig, bad );
  fd_bls_agg_t sub = { 0 };
  fd_bls_agg_construct( &sub, pub, sig, bad );
  fd_bls_pub_neg( &sub.pub, &sub.pub ); fd_bls_pub_add( &agg->pub, &agg->pub, &sub.pub );
  fd_bls_sig_neg( &sub.sig, &sub.sig ); fd_bls_sig_add( &agg->sig, &agg->sig, &sub.sig );
  fd_bls_set_subtract( agg->set, agg->set, bad );
  if( FD_UNLIKELY( fd_bls_pub_is_inf( &agg->pub ) ) ) return -1;
  return 0;
}
