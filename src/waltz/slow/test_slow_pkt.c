#include "fd_slow_pkt.h"
#include "fd_slow_crypto.h"
#include "test_slow_enc.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

FD_IMPORT_BINARY( rfc9001_initial_encrypted, "src/waltz/slow/fixtures/rfc9001-client-initial-encrypted.bin" );

FD_UNIT_TEST( varint_roundtrip_and_bounds ) {
  ulong const vals[] = {
    0UL, 1UL, 62UL, 63UL,
    64UL, 65UL, 16382UL, 16383UL,
    16384UL, 16385UL, (1UL<<30)-2UL, (1UL<<30)-1UL,
    1UL<<30, (1UL<<30)+1UL, FD_SLOW_VARINT_MAX - 1UL, FD_SLOW_VARINT_MAX
  };
  ulong const exp_sz[] = {
    1UL, 1UL, 1UL, 1UL,
    2UL, 2UL, 2UL, 2UL,
    4UL, 4UL, 4UL, 4UL,
    8UL, 8UL, 8UL, 8UL
  };

  for( ulong i=0UL; i<sizeof(vals)/sizeof(vals[0]); i++ ) {
    uchar buf[ 16 ];
    FD_TEST( fd_slow_varint_sz( vals[ i ] ) == exp_sz[ i ] );
    FD_TEST( fd_slow_varint_enc( buf, exp_sz[ i ] - 1UL, vals[ i ] ) == 0UL );
    ulong enc = fd_slow_varint_enc( buf, sizeof(buf), vals[ i ] );
    FD_TEST( enc == exp_sz[ i ] );

    ulong dec_v = 0UL;
    for( ulong t=0UL; t<enc; t++ ) {
      FD_TEST( fd_slow_varint_dec( buf, t, &dec_v ) == 0UL );
    }
    ulong dec = fd_slow_varint_dec( buf, enc, &dec_v );
    FD_TEST( dec == enc );
    FD_TEST( dec_v == vals[ i ] );
  }

  /* Values above the 62-bit limit */
  uchar tmp[ 16 ];
  FD_TEST( fd_slow_varint_sz( 1UL<<62 ) == 0UL );
  FD_TEST( fd_slow_varint_enc( tmp, sizeof(tmp), 1UL<<62 ) == 0UL );
  FD_TEST( fd_slow_varint_enc( tmp, sizeof(tmp), ULONG_MAX ) == 0UL );

  /* Non-minimal varint decoding (RFC 9000 Section 16) */
  uchar const nonmin2[ 2 ] = { 0x40, 0x25 };
  ulong v = 0UL;
  FD_TEST( fd_slow_varint_dec( nonmin2, 2UL, &v ) == 2UL );
  FD_TEST( v == 0x25UL );

  /* Encoder writes exact byte count */
  for( ulong i=0UL; i<sizeof(vals)/sizeof(vals[0]); i++ ) {
    uchar exact_buf[ 16 ];
    fd_memset( exact_buf, 0xa5, sizeof(exact_buf) );
    ulong esz = fd_slow_varint_enc( exact_buf, sizeof(exact_buf), vals[ i ] );
    FD_TEST( esz == exp_sz[ i ] );
    for( ulong k=esz; k<sizeof(exact_buf); k++ ) FD_TEST( exact_buf[ k ] == 0xa5U );
  }

  /* Packet number read and write across lengths 1 to 4 */
  ulong const pn_vals[ 4 ] = { 0x5aUL, 0x1234UL, 0x123456UL, 0x89abcdefUL };
  for( uint pl=1U; pl<=4U; pl++ ) {
    uchar pbuf[ 8 ];
    fd_memset( pbuf, 0xee, sizeof(pbuf) );
    fd_slow_pn_write( pbuf, pn_vals[ pl - 1U ], pl );
    for( uint k=pl; k<8U; k++ ) FD_TEST( pbuf[ k ] == 0xeeU );
    FD_TEST( fd_slow_pn_read( pbuf, pl ) == pn_vals[ pl - 1U ] );
  }

  /* Short Header encode and parse across all valid CID lengths */
  uchar full_cid[ FD_SLOW_CID_SZ_MAX ];
  for( ulong i=0UL; i<FD_SLOW_CID_SZ_MAX; i++ ) full_cid[ i ] = (uchar)(0x30U + i);
  for( ulong cl=0UL; cl<=FD_SLOW_CID_SZ_MAX; cl++ ) {
    uchar pkt[ 64 ];
    fd_memset( pkt, 0x77, sizeof(pkt) );
    ulong h = fd_slow_enc_1rtt_hdr( pkt, sizeof(pkt), full_cid, cl, 0xabUL, 2U, 0, 1 );
    FD_TEST( h == 1UL + cl + 2UL );
    ulong pn_off = 0UL;
    FD_TEST( fd_slow_parse_1rtt( pkt, 21UL + cl, cl, &pn_off ) == 21UL + cl );
    FD_TEST( pn_off == 1UL + cl );
    if( cl ) FD_TEST( fd_memeq( pkt + 1UL, full_cid, cl ) );
  }
}

FD_UNIT_TEST( hdr_validation ) {
  /* Long Header fixed bit, version, and CID bounds */
  uchar work[ 1200 ];
  fd_slow_long_pkt_t ipkt[1];
  FD_TEST( rfc9001_initial_encrypted_sz == sizeof(work) );
  fd_memcpy( work, rfc9001_initial_encrypted, sizeof(work) );
  FD_TEST( fd_slow_parse_initial( ipkt, work, 0UL ) == 0UL );

  static uchar const exp_dcid[ 8 ] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
  FD_TEST( fd_slow_parse_initial( ipkt, work, sizeof(work) ) == sizeof(work) );
  FD_TEST( ipkt->dcid.len == 8U );
  FD_TEST( fd_memeq( ipkt->dcid.buf, exp_dcid, 8UL ) );

  work[ 0 ] &= (uchar)~0x40U;
  FD_TEST( fd_slow_parse_initial( ipkt, work, sizeof(work) ) == 0UL );
  work[ 0 ] |= 0x40U;
  work[ 1 ] = 0x12;
  FD_TEST( fd_slow_parse_initial( ipkt, work, sizeof(work) ) == 0UL );
  work[ 1 ] = 0x00;
  work[ 5 ] = 21;
  FD_TEST( fd_slow_parse_initial( ipkt, work, sizeof(work) ) == 0UL );

  /* Short Header length, fixed bit, and DCID length */
  uchar sh[ 32 ];
  fd_memset( sh, 0, sizeof(sh) );
  sh[ 0 ] = 0x40;
  FD_TEST( fd_slow_parse_1rtt( sh, 28UL, 8UL, NULL ) ==  0UL );
  FD_TEST( fd_slow_parse_1rtt( sh, 29UL, 8UL, NULL ) == 29UL );
  FD_TEST( fd_slow_parse_1rtt( sh, 21UL, 0UL, NULL ) == 21UL );
  sh[ 0 ] = 0x00;
  FD_TEST( fd_slow_parse_1rtt( sh, 29UL, 8UL, NULL ) ==  0UL );
}

FD_UNIT_TEST( initial_handshake_0rtt_1rtt_roundtrip ) {
  /* RFC 9001 Client Initial encrypted fixture */
  fd_slow_long_pkt_t ipkt[1];
  ulong parsed = fd_slow_parse_initial( ipkt, rfc9001_initial_encrypted, rfc9001_initial_encrypted_sz );
  FD_TEST( parsed == 1200UL );
  FD_TEST( ipkt->dcid.len == 8U );
  FD_TEST( ipkt->scid.len == 0U );
  FD_TEST( ipkt->token_len == 0U );
  FD_TEST( ipkt->pktnum_off == 18UL );
  FD_TEST( ipkt->total_sz - ipkt->pktnum_off == 1182UL );

  /* Initial packet with a 300-byte token */
  uchar dcid[ 12 ] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
  uchar scid[ 20 ];
  for( ulong i=0UL; i<20UL; i++ ) scid[ i ] = (uchar)( 0xa0U + i );
  uchar tok[ 300 ];
  for( ulong i=0UL; i<sizeof(tok); i++ ) tok[ i ] = (uchar)( i & 0xffU );

  uchar buf[ 1024 ];
  fd_memset( buf, 0x33, sizeof(buf) );
  ulong hdr_sz = fd_slow_enc_initial_hdr(
      buf, sizeof(buf), dcid, 12UL, scid, 20UL, tok, sizeof(tok),
      48UL, 0x42UL, 2U );
  FD_TEST( hdr_sz > 300UL );
  ulong total_sz = (hdr_sz - 2UL) + 48UL;

  FD_TEST( fd_slow_parse_initial( ipkt, buf, total_sz ) == total_sz );
  FD_TEST( ipkt->dcid.len == 12U );
  FD_TEST( fd_memeq( ipkt->dcid.buf, dcid, 12UL ) );
  FD_TEST( ipkt->scid.len == 20U );
  FD_TEST( fd_memeq( ipkt->scid.buf, scid, 20UL ) );
  FD_TEST( ipkt->token_len == 300U );
  FD_TEST( fd_memeq( buf + ipkt->token_off, tok, 300UL ) );
  FD_TEST( ipkt->pktnum_off == hdr_sz - 2UL );
  FD_TEST( ipkt->total_sz - ipkt->pktnum_off == 48UL );
  FD_TEST( ipkt->total_sz == total_sz );

  /* Handshake packet with variable-length CIDs */
  hdr_sz = fd_slow_enc_handshake_hdr( buf, sizeof(buf), scid, 17UL, dcid, 5UL, 40UL, 7UL, 1U );
  FD_TEST( hdr_sz > 0UL );
  total_sz = (hdr_sz - 1UL) + 40UL;
  fd_slow_long_pkt_t hpkt[1];
  FD_TEST( fd_slow_parse_handshake( hpkt, buf, total_sz ) == total_sz );
  FD_TEST( hpkt->dcid.len == 17U );
  FD_TEST( fd_memeq( hpkt->dcid.buf, scid, 17UL ) );
  FD_TEST( hpkt->scid.len == 5U );
  FD_TEST( fd_memeq( hpkt->scid.buf, dcid, 5UL ) );
  FD_TEST( hpkt->pktnum_off == hdr_sz - 1UL );
  FD_TEST( hpkt->total_sz - hpkt->pktnum_off == 40UL );

  /* 1-RTT Short Header */
  hdr_sz = fd_slow_enc_1rtt_hdr( buf, sizeof(buf), dcid, 8UL, 0x123456UL, 3U, 1, 1 );
  FD_TEST( hdr_sz == 12UL );
  FD_TEST( fd_slow_h0_hdr_form( buf[ 0 ] ) == 0U );
  FD_TEST( (buf[ 0 ] & 0x60U) == 0x60U );
  FD_TEST( fd_slow_h0_key_phase( buf[ 0 ] ) == 1U );
  FD_TEST( fd_slow_h0_pktnum_len( buf[ 0 ] ) == 3U );
  FD_TEST( fd_slow_h0_reserved_bits_ok( buf[ 0 ] ) );
  buf[ 0 ] |= 0x08U;
  FD_TEST( !fd_slow_h0_reserved_bits_ok( buf[ 0 ] ) );
  buf[ 0 ] &= (uchar)~0x08U;
  ulong pn_off = 0UL;
  FD_TEST( fd_slow_parse_1rtt( buf, 32UL, 8UL, &pn_off ) == 32UL );
  FD_TEST( pn_off == 9UL );
}

FD_UNIT_TEST( retry_rfc9001_appendix_a4 ) {
  /* RFC 9001 Appendix A.4 Retry packet test vector */
  static uchar const odcid[ 8 ] = {
    0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08
  };
  static uchar const rfc_retry[ 36 ] = {
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
    0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
    0x74, 0x6f, 0x6b, 0x65, 0x6e,
    0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82,
    0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba
  };

  fd_slow_long_pkt_t rpkt[1];
  FD_TEST( fd_slow_parse_retry( rpkt, rfc_retry, sizeof(rfc_retry) ) == sizeof(rfc_retry) );
  FD_TEST( rpkt->dcid.len == 0U );
  FD_TEST( rpkt->scid.len == 8U );
  FD_TEST( rpkt->token_len == 5U );
  FD_TEST( fd_memeq( rfc_retry + rpkt->token_off, "token", 5UL ) );

  /* Verify the RFC 9001 Appendix A.4 integrity tag directly */
  uchar tag[ FD_SLOW_TAG_SZ ];
  fd_slow_retry_integrity_tag( tag, odcid, sizeof(odcid), rfc_retry, 20UL );
  FD_TEST( fd_memeq( tag, rfc_retry + 20UL, FD_SLOW_TAG_SZ ) );

  /* Encode a Retry packet (unused low header bits zeroed) and verify its tag */
  uchar out[ 128 ];
  uchar const scid[ 8 ] = { 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5 };
  fd_slow_long_pkt_t ipkt = { .dcid.len = 8U };
  fd_memcpy( ipkt.dcid.buf, odcid, 8UL );
  ulong rsz = fd_slow_enc_retry_pkt( out, sizeof(out), &ipkt, scid, 8UL, (uchar const *)"token", 5UL );
  FD_TEST( rsz == 36UL );
  FD_TEST( out[ 0 ] == 0xf0U );
  FD_TEST( fd_memeq( out + 1UL, rfc_retry + 1UL, 19UL ) );
  fd_slow_retry_integrity_tag( tag, odcid, sizeof(odcid), out, 20UL );
  FD_TEST( fd_memeq( out + 20UL, tag, FD_SLOW_TAG_SZ ) );
  FD_TEST( fd_slow_parse_retry( rpkt, out, rsz ) == rsz );

  /* Zero-length token must be rejected */
  FD_TEST( fd_slow_enc_retry_pkt( out, sizeof(out), &ipkt, scid, 8UL, (uchar const *)"", 0UL ) == 0UL );
  uchar empty_tok_retry[ 31 ];
  fd_memcpy( empty_tok_retry, rfc_retry, 15UL );
  fd_memcpy( empty_tok_retry + 15UL, rfc_retry + 20UL, 16UL );
  FD_TEST( fd_slow_parse_retry( rpkt, empty_tok_retry, sizeof(empty_tok_retry) ) == 0UL );
}

FD_UNIT_TEST( coalesced_datagram ) {
  uchar const dcid[ 8 ]  = { 1,2,3,4,5,6,7,8 };
  uchar const dcid2[ 8 ] = { 9,9,9,9,9,9,9,9 };
  uchar const scid[ 8 ]  = { 8,7,6,5,4,3,2,1 };

  uchar dgram[ 512 ];
  fd_memset( dgram, 0xee, sizeof(dgram) );
  ulong off = 0UL;

  /* Coalesce Initial, Handshake, and 1-RTT packets sharing one DCID */
  ulong h1 = fd_slow_enc_initial_hdr( dgram + off, sizeof(dgram) - off,
                                      dcid, 8UL, scid, 8UL, NULL, 0UL, 24UL, 0UL, 1U );
  ulong p1_sz = (h1 - 1UL) + 24UL;
  off += p1_sz;

  ulong h2 = fd_slow_enc_handshake_hdr( dgram + off, sizeof(dgram) - off,
                                        dcid, 8UL, scid, 8UL, 28UL, 0UL, 1U );
  ulong p2_sz = (h2 - 1UL) + 28UL;
  off += p2_sz;

  ulong h3 = fd_slow_enc_1rtt_hdr( dgram + off, sizeof(dgram) - off, dcid, 8UL, 0UL, 1U, 0, 0 );
  ulong p3_sz = (h3 - 1UL) + 32UL;
  off += p3_sz;

  fd_slow_coalesce_t it[1];
  fd_slow_coalesce_init( it, dgram, off, 8UL );

  ulong p     = 0UL;
  ulong psz   = 0UL;
  uint  ptype = 99U;

  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  FD_TEST( p == 0UL );
  FD_TEST( psz == p1_sz );
  FD_TEST( ptype == FD_SLOW_PKT_INITIAL );

  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  FD_TEST( p == p1_sz );
  FD_TEST( psz == p2_sz );
  FD_TEST( ptype == FD_SLOW_PKT_HANDSHAKE );

  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  FD_TEST( p == p1_sz + p2_sz );
  FD_TEST( psz == p3_sz );
  FD_TEST( ptype == FD_SLOW_PKT_ONE_RTT );

  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 0 );

  /* Mismatched DCID in a coalesced packet must fail (RFC 9000 Section 12.2) */
  fd_slow_enc_handshake_hdr( dgram + p1_sz, sizeof(dgram) - p1_sz,
                             dcid2, 8UL, scid, 8UL, 28UL, 0UL, 1U );
  fd_slow_coalesce_init( it, dgram, off, 8UL );
  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == -1 );

  /* Coalesced packet count cap enforced */
  uchar flood[ 1024 ];
  fd_memset( flood, 0xaa, sizeof(flood) );
  ulong foff = 0UL;
  for( uint i=0U; i<FD_SLOW_COALESCE_MAX + 1U; i++ ) {
    ulong h = fd_slow_enc_handshake_hdr( flood + foff, sizeof(flood) - foff,
                                         dcid, 8UL, scid, 8UL, 20UL, (ulong)i, 1U );
    FD_TEST( h > 0UL );
    foff += (h - 1UL) + 20UL;
  }
  fd_slow_coalesce_init( it, flood, foff, 8UL );
  for( uint i=0U; i<FD_SLOW_COALESCE_MAX; i++ ) {
    FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  }
  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == -1 );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_unit_tests( argc, argv );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
