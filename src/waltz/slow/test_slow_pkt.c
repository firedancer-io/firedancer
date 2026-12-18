#include "fd_slow_pkt.h"
#include "fd_slow_crypto.h"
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
    /* Undersized output buffer rejected */
    FD_TEST( fd_slow_varint_enc( buf, exp_sz[ i ] - 1UL, vals[ i ] ) == 0UL );
    ulong enc = fd_slow_varint_enc( buf, sizeof(buf), vals[ i ] );
    FD_TEST( enc == exp_sz[ i ] );

    /* Truncated decode rejected */
    ulong dec_v = 0UL;
    for( ulong t=0UL; t<enc; t++ ) {
      FD_TEST( fd_slow_varint_dec( buf, t, &dec_v ) == 0UL );
    }
    ulong dec = fd_slow_varint_dec( buf, enc, &dec_v );
    FD_TEST( dec == enc );
    FD_TEST( dec_v == vals[ i ] );
  }

  /* Values > 2^62 - 1 rejected */
  uchar tmp[ 16 ];
  FD_TEST( fd_slow_varint_sz( 1UL<<62 ) == 0UL );
  FD_TEST( fd_slow_varint_enc( tmp, sizeof(tmp), 1UL<<62 ) == 0UL );
  FD_TEST( fd_slow_varint_enc( tmp, sizeof(tmp), ULONG_MAX ) == 0UL );

  /* Non-minimal varint decoding (RFC 9000 §16) */
  uchar const nonmin2[ 2 ] = { 0x40, 0x25 };
  ulong v = 0UL;
  FD_TEST( fd_slow_varint_dec( nonmin2, 2UL, &v ) == 2UL );
  FD_TEST( v == 0x25UL );

  /* Verify exact-write fd_slow_varint_enc does NOT clobber bytes past sz,
     and verify padded variants match exact variants across all bounds. */
  for( ulong i=0UL; i<sizeof(vals)/sizeof(vals[0]); i++ ) {
    uchar exact_buf[ 16 ];
    fd_memset( exact_buf, 0xa5, sizeof(exact_buf) );
    ulong esz = fd_slow_varint_enc( exact_buf, sizeof(exact_buf), vals[ i ] );
    FD_TEST( esz == exp_sz[ i ] );
    for( ulong k=esz; k<sizeof(exact_buf); k++ ) FD_TEST( exact_buf[ k ] == 0xa5U );

    uchar pad_buf[ 16 + FD_SLOW_BUF_PAD ];
    fd_memset( pad_buf, 0x5a, sizeof(pad_buf) );
    FD_TEST( fd_slow_varint_enc_padded( pad_buf, exp_sz[ i ] - 1UL, vals[ i ] ) == 0UL );
    ulong psz = fd_slow_varint_enc_padded( pad_buf, 16UL, vals[ i ] );
    FD_TEST( psz == exp_sz[ i ] );
    FD_TEST( fd_memeq( pad_buf, exact_buf, psz ) );

    ulong pv = 0UL;
    for( ulong t=0UL; t<psz; t++ ) {
      FD_TEST( fd_slow_varint_dec_padded( pad_buf, t, &pv ) == 0UL );
    }
    FD_TEST( fd_slow_varint_dec_padded( pad_buf, psz, &pv ) == psz );
    FD_TEST( pv == vals[ i ] );
  }
  uchar pad_tmp[ 16 + FD_SLOW_BUF_PAD ];
  FD_TEST( fd_slow_varint_enc_padded( pad_tmp, 16UL, 1UL<<62 ) == 0UL );
  FD_TEST( fd_slow_varint_enc_padded( pad_tmp, 16UL, ULONG_MAX ) == 0UL );

  /* PN read/write exact & padded roundtrip across pn_len 1..4 */
  ulong const pn_vals[ 4 ] = { 0x5aUL, 0x1234UL, 0x123456UL, 0x89abcdefUL };
  for( uint pl=1U; pl<=4U; pl++ ) {
    uchar pbuf[ 8 ];
    fd_memset( pbuf, 0xee, sizeof(pbuf) );
    fd_slow_pn_write( pbuf, pn_vals[ pl - 1U ], pl );
    for( uint k=pl; k<8U; k++ ) FD_TEST( pbuf[ k ] == 0xeeU );
    FD_TEST( fd_slow_pn_read( pbuf, pl ) == pn_vals[ pl - 1U ] );
    FD_TEST( fd_slow_pn_read_padded( pbuf, pl ) == pn_vals[ pl - 1U ] );

    uchar pbuf2[ 8 ];
    fd_memset( pbuf2, 0, sizeof(pbuf2) );
    fd_slow_pn_write_padded( pbuf2, pn_vals[ pl - 1U ], pl );
    FD_TEST( fd_memeq( pbuf, pbuf2, pl ) );
    FD_TEST( fd_slow_pn_read_padded( pbuf2, pl ) == pn_vals[ pl - 1U ] );
  }

  /* Verify 1-RTT header encode + peek across ALL CID lengths 0..20 */
  uchar full_cid[ FD_SLOW_CID_SZ_MAX ];
  for( ulong i=0UL; i<FD_SLOW_CID_SZ_MAX; i++ ) full_cid[ i ] = (uchar)(0x30U + i);
  for( ulong cl=0UL; cl<=FD_SLOW_CID_SZ_MAX; cl++ ) {
    uchar pkt[ 64 ];
    fd_memset( pkt, 0x77, sizeof(pkt) );
    ulong h = fd_slow_enc_1rtt_hdr( pkt, sizeof(pkt), full_cid, cl, 0xabUL, 2U, 0, 1 );
    FD_TEST( h == 1UL + cl + 2UL );
    fd_slow_hdr_t pk[1];
    FD_TEST( fd_slow_peek_hdr_dcid( pk, pkt, 21UL + cl, cl ) == pk );
    FD_TEST( pk->dcid_sz == cl );
    if( cl ) FD_TEST( fd_memeq( pk->dcid_long, full_cid, cl ) );
  }
}

FD_UNIT_TEST( peek_hdr_fixes ) {
  fd_slow_hdr_t peek[1];

  /* Empty rejected */
  FD_TEST( fd_slow_peek_hdr( peek, (uchar const *)"", 0UL ) == NULL );

  /* RFC 9001 Client Initial fixture (Long Header, v1, 8B DCID) */
  FD_TEST( fd_slow_peek_hdr( peek, rfc9001_initial_encrypted, rfc9001_initial_encrypted_sz ) == peek );
  FD_TEST( peek->h0 == rfc9001_initial_encrypted[ 0 ] );
  FD_TEST( peek->version == FD_SLOW_QUIC_V1 );
  FD_TEST( peek->dcid_sz == 8U );
  static uchar const exp_dcid[ 8 ] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
  FD_TEST( fd_memeq( peek->dcid_long, exp_dcid, 8UL ) );

  /* Long Header with Fixed Bit == 0 rejected for v1 */
  uchar bad_lh[ 32 ];
  fd_memcpy( bad_lh, rfc9001_initial_encrypted, 32UL );
  bad_lh[ 0 ] &= (uchar)~0x40U;
  FD_TEST( fd_slow_peek_hdr( peek, bad_lh, sizeof(bad_lh) ) == NULL );

  /* Version Negotiation (version == 0) accepted even with Fixed Bit == 0 */
  uchar vn[ 16 ] = { 0x80, 0,0,0,0, 4, 1,2,3,4, 0 };
  FD_TEST( fd_slow_peek_hdr( peek, vn, sizeof(vn) ) == peek );
  FD_TEST( peek->h0 == 0x80U );
  FD_TEST( peek->version == 0U );
  FD_TEST( peek->dcid_sz == 4U );

  /* Unknown version rejected */
  uchar bad_ver[ 16 ] = { 0xc0, 0x12,0x34,0x56,0x78, 4, 1,2,3,4, 0 };
  FD_TEST( fd_slow_peek_hdr( peek, bad_ver, sizeof(bad_ver) ) == NULL );

  /* DCID > 20 rejected */
  uchar bad_cid[ 32 ] = { 0xc0, 0,0,0,1, 21 };
  FD_TEST( fd_slow_peek_hdr( peek, bad_cid, sizeof(bad_cid) ) == NULL );

  /* Short Header: requires Fixed Bit == 1 and >= 1 + dcid_sz + 20 bytes */
  uchar sh[ 32 ];
  fd_memset( sh, 0, sizeof(sh) );
  sh[ 0 ] = 0x40;
  fd_memcpy( sh + 1UL, exp_dcid, 8UL );
  FD_TEST( fd_slow_peek_hdr( peek, sh, 28UL ) == NULL ); /* too short */
  FD_TEST( fd_slow_peek_hdr( peek, sh, 29UL ) == peek ); /* exact min */
  FD_TEST( peek->h0 == 0x40U );
  FD_TEST( peek->version == 0U );
  FD_TEST( peek->dcid_sz == 8U );
  FD_TEST( fd_memeq( peek->dcid_long, exp_dcid, 8UL ) );

  /* Short Header with Fixed Bit == 0 rejected */
  sh[ 0 ] = 0x00;
  FD_TEST( fd_slow_peek_hdr( peek, sh, 29UL ) == NULL );

  /* Variable-length Short Header DCID (client role) */
  sh[ 0 ] = 0x41;
  FD_TEST( fd_slow_peek_hdr_dcid( peek, sh, 21UL, 0UL ) == peek );
  FD_TEST( peek->dcid_sz == 0U );
}

FD_UNIT_TEST( initial_handshake_0rtt_1rtt_roundtrip ) {
  /* Parse RFC 9001 Client Initial encrypted fixture */
  fd_slow_initial_pkt_t ipkt[1];
  ulong parsed = fd_slow_parse_initial( ipkt, rfc9001_initial_encrypted, rfc9001_initial_encrypted_sz );
  FD_TEST( parsed == 1200UL );
  FD_TEST( ipkt->dcid_len == 8U );
  FD_TEST( ipkt->scid_len == 0U );
  FD_TEST( ipkt->token_len == 0U );
  FD_TEST( ipkt->pktnum_off == 18UL );
  FD_TEST( ipkt->payload_len == 1182UL );

  /* Initial with > 255 byte token (300 B), verifying ushort token_len */
  uchar dcid[ 12 ] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
  uchar scid[ 20 ];
  for( ulong i=0UL; i<20UL; i++ ) scid[ i ] = (uchar)( 0xa0U + i );
  uchar tok[ 300 ];
  for( ulong i=0UL; i<sizeof(tok); i++ ) tok[ i ] = (uchar)( i & 0xffU );

  uchar buf[ 1024 ];
  fd_memset( buf, 0x33, sizeof(buf) );
  ulong hdr_sz = fd_slow_enc_initial_hdr(
      buf, sizeof(buf), dcid, 12UL, scid, 20UL, tok, sizeof(tok),
      /* payload_len = pn(2) + body(30) + tag(16) */ 48UL, 0x42UL, 2U );
  FD_TEST( hdr_sz > 300UL );
  ulong total_sz = (hdr_sz - 2UL) + 48UL;

  FD_TEST( fd_slow_parse_initial( ipkt, buf, total_sz ) == total_sz );
  FD_TEST( ipkt->dcid_len == 12U );
  FD_TEST( fd_memeq( ipkt->dcid, dcid, 12UL ) );
  FD_TEST( ipkt->scid_len == 20U );
  FD_TEST( fd_memeq( ipkt->scid, scid, 20UL ) );
  FD_TEST( ipkt->token_len == 300U );
  FD_TEST( fd_memeq( buf + ipkt->token_off, tok, 300UL ) );
  FD_TEST( ipkt->pktnum_off == hdr_sz - 2UL );
  FD_TEST( ipkt->payload_len == 48UL );
  FD_TEST( ipkt->total_sz == total_sz );

  /* Handshake with variable-length DCID (17B) & SCID (5B) */
  hdr_sz = fd_slow_enc_handshake_hdr( buf, sizeof(buf), scid, 17UL, dcid, 5UL, 40UL, 7UL, 1U );
  FD_TEST( hdr_sz > 0UL );
  total_sz = (hdr_sz - 1UL) + 40UL;
  fd_slow_handshake_pkt_t hpkt[1];
  FD_TEST( fd_slow_parse_handshake( hpkt, buf, total_sz ) == total_sz );
  FD_TEST( hpkt->dcid_len == 17U );
  FD_TEST( fd_memeq( hpkt->dcid, scid, 17UL ) );
  FD_TEST( hpkt->scid_len == 5U );
  FD_TEST( fd_memeq( hpkt->scid, dcid, 5UL ) );
  FD_TEST( hpkt->pktnum_off == hdr_sz - 1UL );
  FD_TEST( hpkt->payload_len == 40UL );

  /* 0-RTT */
  hdr_sz = fd_slow_enc_zero_rtt_hdr( buf, sizeof(buf), dcid, 8UL, scid, 8UL, 24UL, 1UL, 1U );
  FD_TEST( hdr_sz > 0UL );
  total_sz = (hdr_sz - 1UL) + 24UL;
  fd_slow_zero_rtt_pkt_t zpkt[1];
  FD_TEST( fd_slow_parse_zero_rtt( zpkt, buf, total_sz ) == total_sz );
  FD_TEST( zpkt->payload_len == 24UL );

  /* 1-RTT Short Header */
  hdr_sz = fd_slow_enc_1rtt_hdr( buf, sizeof(buf), dcid, 8UL, 0x123456UL, 3U, /*kp*/1, /*spin*/1 );
  FD_TEST( hdr_sz == 12UL );
  FD_TEST( fd_slow_h0_hdr_form( buf[ 0 ] ) == 0U );
  FD_TEST( fd_slow_h0_fixed_bit( buf[ 0 ] ) == 1U );
  FD_TEST( fd_slow_h0_spin( buf[ 0 ] ) == 1U );
  FD_TEST( fd_slow_h0_key_phase( buf[ 0 ] ) == 1U );
  FD_TEST( fd_slow_h0_pktnum_len( buf[ 0 ] ) == 2U );
  FD_TEST( fd_slow_h0_reserved_bits_ok( buf[ 0 ] ) );
  buf[ 0 ] |= 0x08U;
  FD_TEST( !fd_slow_h0_reserved_bits_ok( buf[ 0 ] ) );
  buf[ 0 ] &= (uchar)~0x08U;
  ulong pn_off = 0UL;
  FD_TEST( fd_slow_parse_1rtt( buf, 32UL, 8UL, &pn_off ) == 32UL );
  FD_TEST( pn_off == 9UL );
}

FD_UNIT_TEST( retry_rfc9001_appendix_a4 ) {
  /* RFC 9001 Appendix A.4 exact Retry packet test vector */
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

  fd_slow_retry_pkt_t rpkt[1];
  FD_TEST( fd_slow_parse_retry( rpkt, rfc_retry, sizeof(rfc_retry) ) == sizeof(rfc_retry) );
  FD_TEST( rpkt->dcid_len == 0U );
  FD_TEST( rpkt->scid_len == 8U );
  FD_TEST( rpkt->token_len == 5U );
  FD_TEST( fd_memeq( rfc_retry + rpkt->token_off, "token", 5UL ) );
  FD_TEST( fd_slow_verify_retry_tag( odcid, sizeof(odcid), rfc_retry, sizeof(rfc_retry) ) == 1 );

  /* Any single bit flip invalidates the Retry Integrity Tag */
  for( ulong i=0UL; i<sizeof(rfc_retry); i++ ) {
    uchar bad[ 36 ];
    fd_memcpy( bad, rfc_retry, sizeof(bad) );
    bad[ i ] ^= 0x80U;
    FD_TEST( fd_slow_verify_retry_tag( odcid, sizeof(odcid), bad, sizeof(bad) ) == 0 );
  }

  /* Encode and verify our own Retry packet */
  uchar out[ 128 ];
  uchar const scid[ 8 ] = { 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5 };
  ulong rsz = fd_slow_enc_retry_pkt(
      out, sizeof(out), odcid, 8UL, NULL, 0UL, scid, 8UL, (uchar const *)"token", 5UL );
  FD_TEST( rsz == 36UL );
  FD_TEST( fd_slow_verify_retry_tag( odcid, 8UL, out, rsz ) == 1 );
  FD_TEST( fd_slow_parse_retry( rpkt, out, rsz ) == rsz );

  /* Zero-length token MUST be rejected */
  FD_TEST( fd_slow_enc_retry_pkt( out, sizeof(out), odcid, 8UL, NULL, 0UL, scid, 8UL, (uchar const *)"", 0UL ) == 0UL );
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

  /* 1. Initial packet */
  ulong h1 = fd_slow_enc_initial_hdr( dgram + off, sizeof(dgram) - off,
                                      dcid, 8UL, scid, 8UL, NULL, 0UL, 24UL, 0UL, 1U );
  ulong p1_sz = (h1 - 1UL) + 24UL;
  off += p1_sz;

  /* 2. Handshake packet with SAME DCID */
  ulong h2 = fd_slow_enc_handshake_hdr( dgram + off, sizeof(dgram) - off,
                                        dcid, 8UL, scid, 8UL, 28UL, 0UL, 1U );
  ulong p2_sz = (h2 - 1UL) + 28UL;
  off += p2_sz;

  /* 3. Trailing 1-RTT packet with SAME DCID */
  ulong h3 = fd_slow_enc_1rtt_hdr( dgram + off, sizeof(dgram) - off, dcid, 8UL, 0UL, 1U, 0, 0 );
  ulong p3_sz = (h3 - 1UL) + 32UL;
  off += p3_sz;

  fd_slow_coalesce_t it[1];
  fd_slow_coalesce_init( it, dgram, off, 8UL );

  uchar const * p = NULL;
  ulong psz = 0UL;
  uint  ptype = 99U;

  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  FD_TEST( p == dgram );
  FD_TEST( psz == p1_sz );
  FD_TEST( ptype == FD_SLOW_PKT_INITIAL );

  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  FD_TEST( p == dgram + p1_sz );
  FD_TEST( psz == p2_sz );
  FD_TEST( ptype == FD_SLOW_PKT_HANDSHAKE );

  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  FD_TEST( p == dgram + p1_sz + p2_sz );
  FD_TEST( psz == p3_sz );
  FD_TEST( ptype == FD_SLOW_PKT_ONE_RTT );

  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 0 );

  /* Mismatched DCID in second coalesced packet MUST fail (RFC 9000 §12.2) */
  fd_slow_enc_handshake_hdr( dgram + p1_sz, sizeof(dgram) - p1_sz,
                             dcid2, 8UL, scid, 8UL, 28UL, 0UL, 1U );
  fd_slow_coalesce_init( it, dgram, off, 8UL );
  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == 1 );
  FD_TEST( fd_slow_coalesce_next( it, &p, &psz, &ptype ) == -1 );

  /* Coalesced packet count cap (FD_SLOW_COALESCE_MAX) enforced */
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
