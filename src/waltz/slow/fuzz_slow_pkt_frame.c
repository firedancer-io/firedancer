#include "fuzz_slow_common.h"
#include "fd_slow_pkt.h"
#include "fd_slow_frame.h"
#include "fd_slow_tp.h"

static volatile uchar g_sink;

/* Touch first and last byte of any returned slice so ASan catches any
   out-of-bounds pointer/length immediately. */
static inline void
verify_slice( uchar const * base,
              ulong         base_sz,
              uchar const * ptr,
              ulong         sz ) {
  if( !sz ) return;
  FD_TEST( ptr >= base );
  FD_TEST( ptr <= base + base_sz );
  FD_TEST( sz  <= (ulong)((base + base_sz) - ptr) );
  g_sink ^= ptr[ 0 ] ^ ptr[ sz - 1UL ];
}

static void
fuzz_varints( uchar const * data,
              ulong         size ) {
  ulong off = 0UL;
  uint  iters = 0U;
  while( off < size && iters < 64U ) {
    ulong v = 0UL;
    ulong n = fd_slow_varint_dec( data + off, size - off, &v );
    if( !n ) break;
    FD_TEST( n == 1UL || n == 2UL || n == 4UL || n == 8UL );
    FD_TEST( n <= size - off );
    FD_TEST( v <= FD_SLOW_VARINT_MAX );

    /* Re-encode minimally and verify exact roundtrip */
    uchar enc[ 8 ];
    ulong msz = fd_slow_varint_sz( v );
    FD_TEST( msz >= 1UL );
    FD_TEST( msz <= n );
    ulong w = fd_slow_varint_enc( enc, sizeof(enc), v );
    FD_TEST( w == msz );
    ulong v2 = 0UL;
    ulong n2 = fd_slow_varint_dec( enc, w, &v2 );
    FD_TEST( n2 == w );
    FD_TEST( v2 == v );

    off += n;
    iters++;
  }
  FD_FUZZ_MUST_BE_COVERED;
}

static void
fuzz_pkt_parsers_and_coalesce( uchar const * data,
                               ulong         size,
                               uchar         ctrl ) {
  /* 1. Header peek across standard & arbitrary short_dcid_sz */
  fd_slow_hdr_t peek;
  if( fd_slow_peek_hdr( &peek, data, size ) ) {
    FD_TEST( peek.dcid_sz <= FD_SLOW_CID_SZ_MAX );
    FD_FUZZ_MUST_BE_COVERED;
  }

  ulong short_dcid_sz = (ulong)( ctrl % 24U ); /* includes invalid 21..23 */
  if( fd_slow_peek_hdr_dcid( &peek, data, size, short_dcid_sz ) ) {
    FD_TEST( peek.dcid_sz <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( short_dcid_sz <= FD_SLOW_CID_SZ_MAX || fd_slow_h0_hdr_form( peek.h0 ) );
  }

  /* 2. Individual packet parsers */
  fd_slow_initial_pkt_t init_pkt;
  ulong init_n = fd_slow_parse_initial( &init_pkt, data, size );
  if( init_n ) {
    FD_TEST( init_n <= size );
    FD_TEST( init_n == init_pkt.total_sz );
    FD_TEST( init_pkt.dcid_len <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( init_pkt.scid_len <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( (ulong)init_pkt.token_off + (ulong)init_pkt.token_len <= init_pkt.pktnum_off );
    FD_TEST( init_pkt.pktnum_off + init_pkt.payload_len == init_pkt.total_sz );
    if( init_pkt.token_len ) {
      verify_slice( data, size, data + init_pkt.token_off, init_pkt.token_len );
    }
    FD_FUZZ_MUST_BE_COVERED;
  }

  fd_slow_handshake_pkt_t hs_pkt;
  ulong hs_n = fd_slow_parse_handshake( &hs_pkt, data, size );
  if( hs_n ) {
    FD_TEST( hs_n <= size );
    FD_TEST( hs_n == hs_pkt.total_sz );
    FD_TEST( hs_pkt.dcid_len <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( hs_pkt.scid_len <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( hs_pkt.pktnum_off + hs_pkt.payload_len == hs_pkt.total_sz );
    FD_FUZZ_MUST_BE_COVERED;
  }

  fd_slow_zero_rtt_pkt_t zr_pkt;
  ulong zr_n = fd_slow_parse_zero_rtt( &zr_pkt, data, size );
  if( zr_n ) {
    FD_TEST( zr_n <= size );
    FD_TEST( zr_n == zr_pkt.total_sz );
    FD_TEST( zr_pkt.dcid_len <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( zr_pkt.scid_len <= FD_SLOW_CID_SZ_MAX );
    FD_FUZZ_MUST_BE_COVERED;
  }

  fd_slow_retry_pkt_t retry_pkt;
  ulong retry_n = fd_slow_parse_retry( &retry_pkt, data, size );
  if( retry_n ) {
    FD_TEST( retry_n <= size );
    FD_TEST( retry_n == retry_pkt.total_sz );
    FD_TEST( retry_pkt.dcid_len <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( retry_pkt.scid_len <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( retry_pkt.token_len > 0U );
    FD_TEST( (ulong)retry_pkt.token_off + (ulong)retry_pkt.token_len == (ulong)retry_pkt.integrity_tag_off );
    FD_TEST( (ulong)retry_pkt.integrity_tag_off + 16UL == retry_pkt.total_sz );
    verify_slice( data, size, data + retry_pkt.token_off, retry_pkt.token_len );

    /* Exercise constant-time Retry Integrity Tag verification */
    uchar odcid[ FD_SLOW_CID_SZ_MAX ];
    ulong odcid_len = (ulong)( ctrl % 21U );
    fd_memset( odcid, (int)ctrl, odcid_len );
    (void)fd_slow_verify_retry_tag( odcid, odcid_len, data, retry_n );
    FD_FUZZ_MUST_BE_COVERED;
  }

  ulong pn_off = 0UL;
  ulong one_n  = fd_slow_parse_1rtt( data, size, short_dcid_sz, &pn_off );
  if( one_n ) {
    FD_TEST( one_n == size );
    FD_TEST( short_dcid_sz <= FD_SLOW_CID_SZ_MAX );
    FD_TEST( pn_off == 1UL + short_dcid_sz );
    FD_FUZZ_MUST_BE_COVERED;
  }

  /* 3. Coalesced packet iterator: verify cap, strict progress, bounds,
        and single-DCID invariant */
  fd_slow_coalesce_t iter;
  fd_slow_coalesce_init( &iter, data, size, short_dcid_sz <= FD_SLOW_CID_SZ_MAX ? short_dcid_sz : FD_SLOW_CID_SZ );

  uint yielded = 0U;
  int  rc;
  while( 1 ) {
    ulong         prev_off = iter.off;
    uchar const * pkt      = NULL;
    ulong         pkt_sz   = 0UL;
    uint          pkt_type = 0U;

    rc = fd_slow_coalesce_next( &iter, &pkt, &pkt_sz, &pkt_type );
    FD_TEST( iter.pkt_cnt <= FD_SLOW_COALESCE_MAX );
    if( rc <= 0 ) break;

    yielded++;
    FD_TEST( yielded <= FD_SLOW_COALESCE_MAX );
    FD_TEST( iter.off > prev_off );
    FD_TEST( iter.off <= size );
    FD_TEST( pkt_sz > 0UL );
    verify_slice( data, size, pkt, pkt_sz );
    FD_TEST( pkt_type <= FD_SLOW_PKT_ONE_RTT );

    /* Short Header must consume the remainder of the datagram */
    if( pkt_type == FD_SLOW_PKT_ONE_RTT ) {
      FD_TEST( iter.off == size );
    }
    FD_FUZZ_MUST_BE_COVERED;
  }
  FD_TEST( yielded <= FD_SLOW_COALESCE_MAX );

  /* 4. Retry packet encode + parse + tag verify roundtrip when enough bytes */
  if( size >= 32UL ) {
    ulong odcid_len = (ulong)( data[ 0 ] % 21U );
    ulong dcid_len  = (ulong)( data[ 1 ] % 21U );
    ulong scid_len  = (ulong)( data[ 2 ] % 21U );
    ulong tok_len   = (ulong)( 1U + (data[ 3 ] % 64U) );
    uchar tmp[ 256 ];
    uchar const * src = data + 4UL;
    ulong src_sz = size - 4UL;
    uchar odcid[ 20 ];
    uchar dcid [ 20 ];
    uchar scid [ 20 ];
    uchar tok  [ 64 ];
    for( ulong i=0UL; i<odcid_len; i++ ) odcid[ i ] = src[ i % src_sz ];
    for( ulong i=0UL; i<dcid_len;  i++ ) dcid [ i ] = src[ (i + 3UL) % src_sz ];
    for( ulong i=0UL; i<scid_len;  i++ ) scid [ i ] = src[ (i + 7UL) % src_sz ];
    for( ulong i=0UL; i<tok_len;   i++ ) tok  [ i ] = src[ (i + 11UL) % src_sz ];

    ulong enc_sz = fd_slow_enc_retry_pkt(
        tmp, sizeof(tmp), odcid, odcid_len, dcid, dcid_len, scid, scid_len, tok, tok_len );
    FD_TEST( enc_sz > 0UL );
    FD_TEST( enc_sz <= sizeof(tmp) );
    FD_TEST( fd_slow_verify_retry_tag( odcid, odcid_len, tmp, enc_sz ) == 1 );
    fd_slow_retry_pkt_t rp;
    FD_TEST( fd_slow_parse_retry( &rp, tmp, enc_sz ) == enc_sz );
    FD_TEST( rp.token_len == tok_len );
    FD_TEST( memcmp( tmp + rp.token_off, tok, tok_len ) == 0 );
  }
}

static void
fuzz_frame_iter_at_level( uchar const * data,
                          ulong         size,
                          uint          enc_level,
                          uint          max_frames ) {
  fd_slow_frame_iter_t iter;
  fd_slow_frame_iter_init( &iter, data, size, enc_level, max_frames );
  uint eff_max = max_frames ? max_frames : (uint)FD_SLOW_FRAME_CNT_MAX;
  FD_TEST( iter.max_frames == eff_max );

  uint loop_cnt = 0U;
  while( 1 ) {
    ulong           prev_off = iter.off;
    fd_slow_frame_t f;
    int rc = fd_slow_frame_iter_next( &iter, &f );
    if( rc == 0 ) {
      FD_TEST( iter.off == size );
      FD_TEST( iter.total_frame_cnt > 0U );
      break;
    }
    if( rc < 0 ) {
      FD_TEST( iter.err != FD_SLOW_ERR_NO_ERROR );
      if( size == 0UL ) {
        FD_TEST( iter.err == FD_SLOW_ERR_PROTOCOL_VIOLATION );
      }
      break;
    }

    loop_cnt++;
    FD_TEST( iter.off > prev_off );
    FD_TEST( iter.off <= size );
    FD_TEST( iter.frame_cnt <= eff_max );
    FD_TEST( (ulong)iter.total_frame_cnt <= (ulong)eff_max * 2UL );
    FD_TEST( loop_cnt == iter.total_frame_cnt );

    /* Verify slice pointers and ACK range iterator */
    switch( f.type ) {
    case FD_SLOW_FRAME_PADDING:
      FD_TEST( f.padding.sz > 0UL );
      break;
    case FD_SLOW_FRAME_ACK: {
      FD_TEST( f.ack.largest_acked <= FD_SLOW_PN_MAX );
      FD_TEST( f.ack.first_range   <= f.ack.largest_acked );
      if( f.ack.ranges_sz ) {
        verify_slice( data, size, f.ack.ranges_ptr, f.ack.ranges_sz );
      }

      /* Drive ACK range iterator under multiple caps */
      static ulong const caps[ 3 ] = { 0UL, 4UL, FD_SLOW_ACK_RANGE_MAX };
      for( uint ci=0U; ci<3U; ci++ ) {
        ulong cap = caps[ ci ];
        fd_slow_ack_range_iter_t riter;
        fd_slow_ack_range_iter_init( &riter, &f.ack, cap );
        ulong rcnt    = 0UL;
        ulong prev_lo = 0UL;
        ulong lo      = 0UL;
        ulong hi      = 0UL;
        while( fd_slow_ack_range_iter_next( &riter, &lo, &hi ) ) {
          FD_TEST( lo <= hi );
          FD_TEST( hi <= FD_SLOW_PN_MAX );
          if( rcnt == 0UL ) {
            FD_TEST( hi == f.ack.largest_acked );
            FD_TEST( lo == f.ack.largest_acked - f.ack.first_range );
          } else {
            FD_TEST( prev_lo >= 2UL );
            FD_TEST( hi <= prev_lo - 2UL );
          }
          prev_lo = lo;
          rcnt++;
          FD_TEST( rcnt <= 1UL + cap );
        }
        FD_TEST( rcnt >= 1UL );
        FD_TEST( rcnt <= 1UL + cap );
      }
      FD_FUZZ_MUST_BE_COVERED;
      break;
    }
    case FD_SLOW_FRAME_CRYPTO:
      verify_slice( data, size, f.crypto.data, f.crypto.sz );
      break;
    case FD_SLOW_FRAME_NEW_TOKEN:
      FD_TEST( f.new_token.sz > 0UL );
      verify_slice( data, size, f.new_token.token, f.new_token.sz );
      break;
    case FD_SLOW_FRAME_STREAM:
      verify_slice( data, size, f.stream.data, f.stream.sz );
      break;
    case FD_SLOW_FRAME_NEW_CID:
      FD_TEST( f.new_cid.cid_len >= 1U );
      FD_TEST( f.new_cid.cid_len <= FD_SLOW_CID_SZ_MAX );
      FD_TEST( f.new_cid.retire_prior_to <= f.new_cid.seq );
      break;
    case FD_SLOW_FRAME_CONN_CLOSE_QUIC:
    case FD_SLOW_FRAME_CONN_CLOSE_APP:
      verify_slice( data, size, f.conn_close.reason, f.conn_close.reason_sz );
      break;
    case FD_SLOW_FRAME_DATAGRAM:
      verify_slice( data, size, f.dgram.data, f.dgram.sz );
      break;
    default:
      break;
    }
    FD_FUZZ_MUST_BE_COVERED;
  }
}

static void
fuzz_frames( uchar const * data,
             ulong         size,
             uchar         ctrl ) {
  uint max_frames = (ctrl & 3U) == 0U ? 0U : (uint)( 1U << (ctrl & 3U) ); /* 0(64), 2, 4, 8 */

  /* Exercise all valid encryption levels + one invalid level */
  fuzz_frame_iter_at_level( data, size, FD_SLOW_ENC_INITIAL,   max_frames );
  fuzz_frame_iter_at_level( data, size, FD_SLOW_ENC_HANDSHAKE, max_frames );
  fuzz_frame_iter_at_level( data, size, FD_SLOW_ENC_APP,       max_frames );
  fuzz_frame_iter_at_level( data, size, FD_SLOW_ENC_ZERO_RTT,  max_frames );
  fuzz_frame_iter_at_level( data, size, 99U,                   max_frames );

  /* Also verify empty packet rejection explicitly */
  fuzz_frame_iter_at_level( data, 0UL, FD_SLOW_ENC_APP, 0U );

  /* Direct fd_slow_frame_dec roundtrip for selected encoders */
  if( size >= 24UL ) {
    uchar enc_buf[ 256 ];
    ulong v0 = (ulong)data[ 0 ] | ((ulong)data[ 1 ] << 8);
    ulong v1 = (ulong)data[ 2 ] | ((ulong)data[ 3 ] << 8);
    ulong pay_sz = (ulong)( data[ 4 ] % 64U );
    if( pay_sz > size - 8UL ) pay_sz = size - 8UL;
    uchar const * pay = data + 8UL;

    ulong n = fd_slow_enc_stream( enc_buf, sizeof(enc_buf), v0, v1, pay, pay_sz, ctrl & 1, (ctrl >> 1) & 1 );
    if( n ) {
      fd_slow_frame_t out;
      uint err = 0U;
      ulong dn = fd_slow_frame_dec( &out, enc_buf, n, FD_SLOW_ENC_APP, &err );
      FD_TEST( dn == n );
      FD_TEST( out.type == FD_SLOW_FRAME_STREAM );
      FD_TEST( out.stream.stream_id == v0 );
      FD_TEST( out.stream.off == v1 );
      FD_TEST( out.stream.sz == pay_sz );
      FD_TEST( out.stream.fin == (uchar)(ctrl & 1) );
      if( pay_sz ) FD_TEST( memcmp( out.stream.data, pay, pay_sz ) == 0 );
    }

    n = fd_slow_enc_dgram( enc_buf, sizeof(enc_buf), pay, pay_sz, ctrl & 1 );
    if( n ) {
      fd_slow_frame_t out;
      uint err = 0U;
      ulong dn = fd_slow_frame_dec( &out, enc_buf, n, FD_SLOW_ENC_APP, &err );
      FD_TEST( dn == n );
      FD_TEST( out.type == FD_SLOW_FRAME_DATAGRAM );
      FD_TEST( out.dgram.sz == pay_sz );
      if( pay_sz ) FD_TEST( memcmp( out.dgram.data, pay, pay_sz ) == 0 );
    }
  }
}

static void
fuzz_tp( uchar const * data,
         ulong         size ) {
  for( int peer_is_server=0; peer_is_server<=1; peer_is_server++ ) {
    fd_slow_tp_t tp;
    int err = fd_slow_tp_dec( &tp, data, size, peer_is_server );
    if( err == FD_SLOW_ERR_NO_ERROR ) {
      /* Verify RFC 9000 §18.2 bounds */
      FD_TEST( tp.max_udp_payload_size >= 1200UL );
      FD_TEST( tp.ack_delay_exponent <= 20UL );
      FD_TEST( tp.max_ack_delay < 16384UL );
      FD_TEST( tp.active_connection_id_limit >= 2UL );
      FD_TEST( tp.initial_max_streams_bidi <= (1UL << 60) );
      FD_TEST( tp.initial_max_streams_uni  <= (1UL << 60) );
      FD_TEST( tp.orig_dcid.len  <= FD_SLOW_CID_SZ_MAX );
      FD_TEST( tp.init_scid.len  <= FD_SLOW_CID_SZ_MAX );
      FD_TEST( tp.retry_scid.len <= FD_SLOW_CID_SZ_MAX );
      if( !peer_is_server ) {
        FD_TEST( !( tp.present_mask & ( FD_SLOW_TP_BIT_ORIG_DCID |
                                        FD_SLOW_TP_BIT_STATELESS_RESET_TOKEN |
                                        FD_SLOW_TP_BIT_PREFERRED_ADDRESS |
                                        FD_SLOW_TP_BIT_RETRY_SCID ) ) );
      }

      /* Re-encode and re-decode roundtrip (unless preferred_address was
         present, which is parsed/validated but not emitted by enc) */
      if( !( tp.present_mask & FD_SLOW_TP_BIT_PREFERRED_ADDRESS ) ) {
        uchar enc[ 512 ];
        ulong enc_sz = fd_slow_tp_enc( enc, sizeof(enc), &tp, peer_is_server );
        if( tp.present_mask ) {
          FD_TEST( enc_sz > 0UL );
          FD_TEST( enc_sz <= sizeof(enc) );
        }
        fd_slow_tp_t tp2;
        int err2 = fd_slow_tp_dec( &tp2, enc, enc_sz, peer_is_server );
        FD_TEST( err2 == FD_SLOW_ERR_NO_ERROR );
        FD_TEST( tp2.present_mask == tp.present_mask );
        FD_TEST( tp2.max_idle_timeout == tp.max_idle_timeout );
        FD_TEST( tp2.max_udp_payload_size == tp.max_udp_payload_size );
        FD_TEST( tp2.initial_max_data == tp.initial_max_data );
        FD_TEST( tp2.initial_max_stream_data_bidi_local == tp.initial_max_stream_data_bidi_local );
        FD_TEST( tp2.initial_max_stream_data_bidi_remote == tp.initial_max_stream_data_bidi_remote );
        FD_TEST( tp2.initial_max_stream_data_uni == tp.initial_max_stream_data_uni );
        FD_TEST( tp2.initial_max_streams_bidi == tp.initial_max_streams_bidi );
        FD_TEST( tp2.initial_max_streams_uni == tp.initial_max_streams_uni );
        FD_TEST( tp2.ack_delay_exponent == tp.ack_delay_exponent );
        FD_TEST( tp2.max_ack_delay == tp.max_ack_delay );
        FD_TEST( tp2.active_connection_id_limit == tp.active_connection_id_limit );
        FD_TEST( tp2.max_datagram_frame_size == tp.max_datagram_frame_size );
        FD_TEST( tp2.disable_active_migration == tp.disable_active_migration );
      }
      FD_FUZZ_MUST_BE_COVERED;
    } else {
      FD_TEST( err == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );
    }
  }
}

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         size ) {
  if( size < 2UL ) {
    fuzz_frames( data, size, 0U );
    fuzz_tp( data, size );
    return 0;
  }

  uchar mode = data[ 0 ] & 3U;
  uchar ctrl = data[ 1 ];
  uchar const * sub    = data + 2UL;
  ulong         sub_sz = size - 2UL;

  switch( mode ) {
  case 0U:
    fuzz_pkt_parsers_and_coalesce( sub, sub_sz, ctrl );
    break;
  case 1U:
    fuzz_frames( sub, sub_sz, ctrl );
    break;
  case 2U:
    fuzz_tp( sub, sub_sz );
    fuzz_varints( sub, sub_sz );
    break;
  default:
    fuzz_pkt_parsers_and_coalesce( sub, sub_sz, ctrl );
    fuzz_frames( sub, sub_sz, ctrl );
    fuzz_tp( sub, sub_sz );
    break;
  }

  FD_FUZZ_MUST_BE_COVERED;
  return 0;
}
