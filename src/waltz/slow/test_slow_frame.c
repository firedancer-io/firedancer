#include "fd_slow_frame.h"
#include "fd_slow_tp.h"
#include "test_slow_enc.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

FD_UNIT_TEST( padding_coalescing_and_ping ) {
  uchar buf[ 1210 ];
  ulong n = fd_slow_enc_padding( buf, sizeof(buf), 1200UL );
  FD_TEST( n == 1200UL );
  n += fd_slow_enc_ping( buf + n, sizeof(buf) - n );
  FD_TEST( n == 1201UL );

  fd_slow_frame_t f[1];
  uint err = 0U;
  /* Entire 1200-byte run decoded in ONE call */
  ulong c = fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_INITIAL, &err );
  FD_TEST( c == 1200UL );
  FD_TEST( err == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( f->type == FD_SLOW_FRAME_PADDING );
  FD_TEST( f->padding.sz == 1200UL );
  FD_TEST( !fd_slow_frame_is_ack_eliciting( f->type ) );

  c = fd_slow_frame_dec( f, buf + 1200UL, 1UL, FD_SLOW_ENC_INITIAL, &err );
  FD_TEST( c == 1UL );
  FD_TEST( err == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( f->type == FD_SLOW_FRAME_PING );
  FD_TEST( fd_slow_frame_is_ack_eliciting( f->type ) );

  /* Verify exact-bounds and padded PADDING scanners across all tail
     boundaries (1..129 bytes, both all-zero and terminated by PING) */
  ulong const pad_lens[] = { 1UL, 2UL, 7UL, 8UL, 9UL, 15UL, 31UL, 32UL, 33UL,
                             63UL, 64UL, 65UL, 100UL, 127UL, 128UL, 129UL };
  for( ulong i=0UL; i<sizeof(pad_lens)/sizeof(pad_lens[0]); i++ ) {
    ulong plen = pad_lens[ i ];
    uchar pbuf[ 256 + FD_SLOW_BUF_PAD ];
    fd_memset( pbuf, 0x99, sizeof(pbuf) );
    fd_memset( pbuf, 0x00, plen );
    /* All-zero buffer of exact length plen */
    FD_TEST( fd_slow_frame_dec( f, pbuf, plen, FD_SLOW_ENC_APP, &err ) == plen );
    FD_TEST( f->type == FD_SLOW_FRAME_PADDING );
    FD_TEST( f->padding.sz == plen );
    FD_TEST( fd_slow_frame_dec_padded( f, pbuf, plen, FD_SLOW_ENC_APP, &err ) == plen );
    FD_TEST( f->type == FD_SLOW_FRAME_PADDING );
    FD_TEST( f->padding.sz == plen );
    /* Terminated by PING at offset plen */
    pbuf[ plen ] = FD_SLOW_FRAME_PING;
    FD_TEST( fd_slow_frame_dec( f, pbuf, plen + 1UL, FD_SLOW_ENC_APP, &err ) == plen );
    FD_TEST( f->type == FD_SLOW_FRAME_PADDING );
    FD_TEST( f->padding.sz == plen );
    FD_TEST( fd_slow_frame_dec_padded( f, pbuf, plen + 1UL, FD_SLOW_ENC_APP, &err ) == plen );
    FD_TEST( f->type == FD_SLOW_FRAME_PADDING );
    FD_TEST( f->padding.sz == plen );
  }
}

FD_UNIT_TEST( ack_encode_decode_and_caps ) {
  fd_slow_ack_range_t ranges[ 3 ] = {
    { .lo = 95UL, .hi = 100UL },
    { .lo = 80UL, .hi =  90UL },
    { .lo =  0UL, .hi =  10UL }
  };

  uchar buf[ 128 ];
  ulong enc = fd_slow_enc_ack( buf, sizeof(buf), ranges, 3UL, 42UL );
  FD_TEST( enc > 0UL );

  fd_slow_frame_t f[1];
  uint err = 0U;
  FD_TEST( fd_slow_frame_dec( f, buf, enc, FD_SLOW_ENC_APP, &err ) == enc );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( f->ack.largest_acked == 100UL );
  FD_TEST( f->ack.ack_delay == 42UL );
  FD_TEST( f->ack.first_range == 5UL );
  FD_TEST( f->ack.range_cnt == 2UL );
  FD_TEST( !f->ack.has_ecn );
  FD_TEST( !fd_slow_frame_is_ack_eliciting( f->type ) );

  /* Iterate all 3 ranges */
  fd_slow_ack_range_iter_t it[1];
  fd_slow_ack_range_iter_init( it, &f->ack, FD_SLOW_ACK_RANGE_MAX );
  ulong lo  = 0UL;
  ulong hi  = 0UL;
  ulong idx = 0UL;
  while( fd_slow_ack_range_iter_next( it, &lo, &hi ) ) {
    FD_TEST( idx < 3UL );
    FD_TEST( lo == ranges[ idx ].lo );
    FD_TEST( hi == ranges[ idx ].hi );
    idx++;
  }
  FD_TEST( idx == 3UL );

  /* Cap iterator at 1 additional range -> yields only first 2 ranges */
  fd_slow_ack_range_iter_init( it, &f->ack, 1UL );
  idx = 0UL;
  while( fd_slow_ack_range_iter_next( it, &lo, &hi ) ) idx++;
  FD_TEST( idx == 2UL );

  /* ACK_ECN (0x03) */
  uchar ecn_buf[ 128 ];
  fd_memcpy( ecn_buf, buf, enc );
  ecn_buf[ 0 ] = 0x03U;
  ulong ecn_len = enc;
  ecn_len += fd_slow_varint_enc( ecn_buf + ecn_len, sizeof(ecn_buf) - ecn_len, 11UL );
  ecn_len += fd_slow_varint_enc( ecn_buf + ecn_len, sizeof(ecn_buf) - ecn_len, 22UL );
  ecn_len += fd_slow_varint_enc( ecn_buf + ecn_len, sizeof(ecn_buf) - ecn_len, 33UL );
  FD_TEST( fd_slow_frame_dec( f, ecn_buf, ecn_len, FD_SLOW_ENC_APP, &err ) == ecn_len );
  FD_TEST( f->ack.has_ecn == 1U );
  FD_TEST( f->ack.ect0 == 11UL );
  FD_TEST( f->ack.ect1 == 22UL );
  FD_TEST( f->ack.ecn_ce == 33UL );

  /* Malformed ACK: first_range > largest_acked */
  uchar bad_ack1[] = { 0x02, 5, 0, 0, 6 };
  FD_TEST( fd_slow_frame_dec( f, bad_ack1, sizeof(bad_ack1), FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  /* Malformed ACK: huge range_cnt rejected immediately */
  uchar bad_ack2[ 16 ];
  ulong off = 0UL;
  bad_ack2[ off++ ] = 0x02U;
  off += fd_slow_varint_enc( bad_ack2 + off, sizeof(bad_ack2) - off, 1000000UL );
  off += fd_slow_varint_enc( bad_ack2 + off, sizeof(bad_ack2) - off, 0UL );
  off += fd_slow_varint_enc( bad_ack2 + off, sizeof(bad_ack2) - off, 100000UL );
  off += fd_slow_varint_enc( bad_ack2 + off, sizeof(bad_ack2) - off, 0UL );
  FD_TEST( fd_slow_frame_dec( f, bad_ack2, off, FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  /* Malformed ACK: gap underflow */
  uchar bad_ack3[] = { 0x02, 5, 0, 1, 4, 0, 0 }; /* smallest=1, gap=0 needs smallest>=2 */
  FD_TEST( fd_slow_frame_dec( f, bad_ack3, sizeof(bad_ack3), FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  /* ACK illegal in 0-RTT (RFC 9000 Table 3) */
  FD_TEST( fd_slow_frame_dec( f, buf, enc, FD_SLOW_ENC_ZERO_RTT, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_PROTOCOL_VIOLATION );
}

FD_UNIT_TEST( all_frames_roundtrip ) {
  uchar buf[ 512 ];
  fd_slow_frame_t f[1];
  uint err = 0U;
  ulong n;

  /* CRYPTO */
  uchar const ch[] = "client-hello-bytes";
  n = fd_slow_enc_crypto( buf, sizeof(buf), 128UL, ch, sizeof(ch) );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_INITIAL, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_CRYPTO );
  FD_TEST( f->crypto.off == 128UL );
  FD_TEST( f->crypto.sz == sizeof(ch) );
  FD_TEST( fd_memeq( f->crypto.data, ch, sizeof(ch) ) );

  /* STREAM: with_len=1, off>0, fin=1 */
  uchar const sdata[] = "tx-payload";
  n = fd_slow_enc_stream( buf, sizeof(buf), 6UL, 32UL, sdata, sizeof(sdata), /*fin*/1, /*with_len*/1 );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_STREAM );
  FD_TEST( f->stream.stream_id == 6UL );
  FD_TEST( f->stream.off == 32UL );
  FD_TEST( f->stream.sz == sizeof(sdata) );
  FD_TEST( f->stream.fin == 1U );
  FD_TEST( fd_memeq( f->stream.data, sdata, sizeof(sdata) ) );

  /* STREAM: with_len=0, off=0, fin=0 */
  n = fd_slow_enc_stream( buf, sizeof(buf), 2UL, 0UL, sdata, sizeof(sdata), /*fin*/0, /*with_len*/0 );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->stream.stream_id == 2UL );
  FD_TEST( f->stream.off == 0UL );
  FD_TEST( f->stream.sz == sizeof(sdata) );
  FD_TEST( f->stream.fin == 0U );

  /* RESET_STREAM & STOP_SENDING */
  n = fd_slow_enc_reset_stream( buf, sizeof(buf), 10UL, 77UL, 1024UL );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_RESET_STREAM );
  FD_TEST( f->reset_stream.stream_id == 10UL );
  FD_TEST( f->reset_stream.app_err_code == 77UL );
  FD_TEST( f->reset_stream.final_size == 1024UL );

  n = fd_slow_enc_stop_sending( buf, sizeof(buf), 14UL, 88UL );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_STOP_SENDING );
  FD_TEST( f->stop_sending.stream_id == 14UL );
  FD_TEST( f->stop_sending.app_err_code == 88UL );

  /* Flow control frames */
  n = fd_slow_enc_max_data( buf, sizeof(buf), 1000000UL );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_MAX_DATA );
  FD_TEST( f->max_data.max_data == 1000000UL );

  n = fd_slow_enc_max_stream_data( buf, sizeof(buf), 2UL, 4096UL );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_MAX_STREAM_DATA );
  FD_TEST( f->max_stream_data.max_stream_data == 4096UL );

  n = fd_slow_enc_max_streams( buf, sizeof(buf), 1, 64UL );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_MAX_STREAMS_UNI );
  FD_TEST( f->max_streams.max_streams == 64UL );

  /* MAX_STREAMS > 2^60 rejected */
  FD_TEST( fd_slow_enc_max_streams( buf, sizeof(buf), 1, (1UL<<60)+1UL ) == 0UL );
  uchar bad_ms[ 16 ];
  bad_ms[ 0 ] = FD_SLOW_FRAME_MAX_STREAMS_UNI;
  ulong bms = 1UL + fd_slow_varint_enc( bad_ms + 1UL, sizeof(bad_ms) - 1UL, (1UL<<60) + 1UL );
  FD_TEST( fd_slow_frame_dec( f, bad_ms, bms, FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  /* NEW_CONNECTION_ID & RETIRE_CONNECTION_ID */
  uchar const cid[ 8 ] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 };
  uchar const rst[ 16 ] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
  n = fd_slow_enc_new_cid( buf, sizeof(buf), 5UL, 2UL, cid, 8UL, rst );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_NEW_CID );
  FD_TEST( f->new_cid.seq == 5UL );
  FD_TEST( f->new_cid.retire_prior_to == 2UL );
  FD_TEST( f->new_cid.cid_len == 8U );
  FD_TEST( fd_memeq( f->new_cid.cid, cid, 8UL ) );
  FD_TEST( fd_memeq( f->new_cid.reset_token, rst, 16UL ) );

  /* Invalid NEW_CID (retire_prior_to > seq or cid_len==0) rejected */
  FD_TEST( fd_slow_enc_new_cid( buf, sizeof(buf), 2UL, 3UL, cid, 8UL, rst ) == 0UL );
  uchar bad_ncid[ 32 ] = { 0x18, 5, 6, 8 }; /* retire=6 > seq=5 */
  FD_TEST( fd_slow_frame_dec( f, bad_ncid, sizeof(bad_ncid), FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  n = fd_slow_enc_retire_cid( buf, sizeof(buf), 2UL );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_RETIRE_CID );
  FD_TEST( f->retire_cid.seq == 2UL );

  /* PATH_CHALLENGE & PATH_RESPONSE */
  uchar const pdata[ 8 ] = { 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe };
  n = fd_slow_enc_path_challenge( buf, sizeof(buf), pdata );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_PATH_CHALLENGE );
  FD_TEST( fd_memeq( f->path.data, pdata, 8UL ) );

  n = fd_slow_enc_path_response( buf, sizeof(buf), pdata );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_PATH_RESPONSE );
  FD_TEST( fd_memeq( f->path.data, pdata, 8UL ) );

  /* CONNECTION_CLOSE (QUIC & App) + HANDSHAKE_DONE */
  n = fd_slow_enc_conn_close_quic( buf, sizeof(buf), FD_SLOW_ERR_PROTOCOL_VIOLATION, 0x08UL,
                                   (uchar const *)"bad", 3UL );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_INITIAL, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_CONN_CLOSE_QUIC );
  FD_TEST( f->conn_close.err_code == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  FD_TEST( f->conn_close.frame_type == 0x08UL );
  FD_TEST( f->conn_close.reason_sz == 3UL );

  n = fd_slow_enc_conn_close_app( buf, sizeof(buf), 5UL, (uchar const *)"banned", 6UL );
  /* Illegal in Initial/Handshake */
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_INITIAL,   &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_HANDSHAKE, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP,       &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_CONN_CLOSE_APP );
  FD_TEST( f->conn_close.err_code == 5UL );

  n = fd_slow_enc_hs_done( buf, sizeof(buf) );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_HANDSHAKE, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP,       &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_HANDSHAKE_DONE );

  /* RFC 9221 DATAGRAM (0x30 and 0x31) */
  uchar const vote[] = "alpenglow-vote";
  n = fd_slow_enc_dgram( buf, sizeof(buf), vote, sizeof(vote), /*with_len*/1 );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_INITIAL, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP,     &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_DATAGRAM );
  FD_TEST( f->dgram.sz == sizeof(vote) );
  FD_TEST( f->dgram.wire_sz == n );
  FD_TEST( fd_memeq( f->dgram.data, vote, sizeof(vote) ) );

  n = fd_slow_enc_dgram( buf, sizeof(buf), vote, sizeof(vote), /*with_len*/0 );
  FD_TEST( fd_slow_frame_dec( f, buf, n, FD_SLOW_ENC_APP, &err ) == n );
  FD_TEST( f->type == FD_SLOW_FRAME_DATAGRAM );
  FD_TEST( f->dgram.sz == sizeof(vote) );
  FD_TEST( f->dgram.wire_sz == n );

  /* NEW_TOKEN empty rejected */
  uchar bad_nt[ 2 ] = { 0x07, 0x00 };
  FD_TEST( fd_slow_frame_dec( f, bad_nt, 2UL, FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  /* Unknown frame type */
  uchar unk[ 2 ] = { 0x3f, 0x00 };
  FD_TEST( fd_slow_frame_dec( f, unk, 2UL, FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  /* Truncated length-prefixed frames (exact off-by-1 at length varint boundary) */
  uchar trunc_stream[] = { 0x0a, 0x00, 0x01 }; /* STREAM(LEN), sid=0, len=1, 0 bytes remaining */
  FD_TEST( fd_slow_frame_dec( f, trunc_stream, sizeof(trunc_stream), FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  uchar trunc_dgram[] = { 0x31, 0x01 }; /* DATAGRAM(LEN), len=1, 0 bytes remaining */
  FD_TEST( fd_slow_frame_dec( f, trunc_dgram, sizeof(trunc_dgram), FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  uchar trunc_crypto[] = { 0x06, 0x00, 0x01 }; /* CRYPTO, off=0, len=1, 0 bytes remaining */
  FD_TEST( fd_slow_frame_dec( f, trunc_crypto, sizeof(trunc_crypto), FD_SLOW_ENC_INITIAL, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  uchar trunc_nt[] = { 0x07, 0x01 }; /* NEW_TOKEN, len=1, 0 bytes remaining */
  FD_TEST( fd_slow_frame_dec( f, trunc_nt, sizeof(trunc_nt), FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  uchar trunc_cc[] = { 0x1c, 0x00, 0x00, 0x01 }; /* CONN_CLOSE_QUIC, reason_sz=1, 0 bytes remaining */
  FD_TEST( fd_slow_frame_dec( f, trunc_cc, sizeof(trunc_cc), FD_SLOW_ENC_APP, &err ) == 0UL );
  FD_TEST( err == FD_SLOW_ERR_FRAME_ENCODING_ERROR );

  /* STREAM: tight exact-size buffer and 1-byte-short rejection */
  ulong s_exact = fd_slow_enc_stream( buf, sizeof(buf), 6UL, 32UL, sdata, sizeof(sdata), 1, 1 );
  uchar tight[ 64 + FD_SLOW_BUF_PAD ];
  fd_memset( tight, 0, sizeof(tight) );
  FD_TEST( fd_slow_enc_stream( tight, s_exact - 1UL, 6UL, 32UL, sdata, sizeof(sdata), 1, 1 ) == 0UL );
  FD_TEST( fd_slow_enc_stream( tight, s_exact,       6UL, 32UL, sdata, sizeof(sdata), 1, 1 ) == s_exact );
  FD_TEST( fd_slow_frame_dec_padded( f, tight, s_exact, FD_SLOW_ENC_APP, &err ) == s_exact );
  FD_TEST( f->type == FD_SLOW_FRAME_STREAM );
  FD_TEST( f->stream.stream_id == 6UL );
  FD_TEST( f->stream.off == 32UL );
  FD_TEST( f->stream.sz == sizeof(sdata) );
  FD_TEST( f->stream.fin == 1U );

  /* ACK: tight exact-size buffer + padded decoder parity */
  fd_slow_ack_range_t tr[ 2 ] = { { .lo = 10UL, .hi = 15UL }, { .lo = 2UL, .hi = 5UL } };
  ulong a_exact = fd_slow_enc_ack( buf, sizeof(buf), tr, 2UL, 9UL );
  FD_TEST( a_exact > 0UL );
  FD_TEST( fd_slow_enc_ack( tight, a_exact - 1UL, tr, 2UL, 9UL ) == 0UL );
  FD_TEST( fd_slow_enc_ack( tight, a_exact,       tr, 2UL, 9UL ) == a_exact );
  FD_TEST( fd_slow_frame_dec_padded( f, tight, a_exact, FD_SLOW_ENC_APP, &err ) == a_exact );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( f->ack.largest_acked == 15UL );
  FD_TEST( f->ack.range_cnt == 1UL );

  /* Padded frame iterator parity */
  fd_slow_frame_iter_t pit[1];
  fd_slow_frame_iter_init( pit, tight, a_exact, FD_SLOW_ENC_APP, 64U );
  FD_TEST( fd_slow_frame_iter_next_padded( pit, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next_padded( pit, f ) == 0 );

  /* Truncated TP value by 1 byte */
  fd_slow_tp_t trunc_tp_out[1];
  uchar trunc_tp[] = { 0x01, 0x01 }; /* max_idle_timeout, len=1, 0 bytes remaining */
  FD_TEST( fd_slow_tp_dec( trunc_tp_out, trunc_tp, sizeof(trunc_tp), 0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );
}

FD_UNIT_TEST( frame_iter_empty_and_cap ) {
  fd_slow_frame_iter_t it[1];
  fd_slow_frame_t f[1];

  /* Empty packet rejected with PROTOCOL_VIOLATION (RFC 9000 §12.4) */
  fd_slow_frame_iter_init( it, (uchar const *)"", 0UL, FD_SLOW_ENC_APP, 64U );
  FD_TEST( fd_slow_frame_iter_next( it, f ) == -1 );
  FD_TEST( it->err == FD_SLOW_ERR_PROTOCOL_VIOLATION );

  /* Exactly 64 PING frames accepted */
  uchar pings[ 65 ];
  fd_memset( pings, FD_SLOW_FRAME_PING, sizeof(pings) );
  fd_slow_frame_iter_init( it, pings, 64UL, FD_SLOW_ENC_APP, 64U );
  uint cnt = 0U;
  int rc;
  while( (rc = fd_slow_frame_iter_next( it, f )) == 1 ) cnt++;
  FD_TEST( rc == 0 );
  FD_TEST( cnt == 64U );

  /* 65 PING frames rejected by per-packet frame cap */
  fd_slow_frame_iter_init( it, pings, 65UL, FD_SLOW_ENC_APP, 64U );
  cnt = 0U;
  while( (rc = fd_slow_frame_iter_next( it, f )) == 1 ) cnt++;
  FD_TEST( rc == -1 );
  FD_TEST( it->err == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  FD_TEST( cnt == 64U );

  /* Repeated 2-byte non-minimal varint PADDING {0x40, 0x00} MUST NOT bypass cap */
  uchar nonmin_pad[ 300 ];
  for( ulong i=0UL; i<sizeof(nonmin_pad); i+=2UL ) {
    nonmin_pad[ i     ] = 0x40U;
    nonmin_pad[ i+1UL ] = 0x00U;
  }
  fd_slow_frame_iter_init( it, nonmin_pad, sizeof(nonmin_pad), FD_SLOW_ENC_APP, 64U );
  cnt = 0U;
  while( (rc = fd_slow_frame_iter_next( it, f )) == 1 ) cnt++;
  FD_TEST( rc == -1 );
  FD_TEST( it->err == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  FD_TEST( cnt == 128U );
}

FD_UNIT_TEST( transport_params_roundtrip_and_validation ) {
  fd_slow_tp_t tp[1];
  fd_slow_tp_init_defaults( tp );

  tp->present_mask =
      FD_SLOW_TP_BIT_ORIG_DCID |
      FD_SLOW_TP_BIT_MAX_IDLE_TIMEOUT |
      FD_SLOW_TP_BIT_STATELESS_RESET_TOKEN |
      FD_SLOW_TP_BIT_MAX_UDP_PAYLOAD_SIZE |
      FD_SLOW_TP_BIT_INIT_MAX_DATA |
      FD_SLOW_TP_BIT_INIT_MAX_STREAM_BIDI_LOC |
      FD_SLOW_TP_BIT_INIT_MAX_STREAM_BIDI_REM |
      FD_SLOW_TP_BIT_INIT_MAX_STREAM_UNI |
      FD_SLOW_TP_BIT_INIT_MAX_STREAMS_BIDI |
      FD_SLOW_TP_BIT_INIT_MAX_STREAMS_UNI |
      FD_SLOW_TP_BIT_ACK_DELAY_EXPONENT |
      FD_SLOW_TP_BIT_MAX_ACK_DELAY |
      FD_SLOW_TP_BIT_DISABLE_ACTIVE_MIGRATION |
      FD_SLOW_TP_BIT_ACTIVE_CID_LIMIT |
      FD_SLOW_TP_BIT_INIT_SCID |
      FD_SLOW_TP_BIT_RETRY_SCID |
      FD_SLOW_TP_BIT_MAX_DATAGRAM_FRAME_SIZE;

  tp->orig_dcid.len  = 8U;
  fd_memcpy( tp->orig_dcid.buf,  "ODCID123", 8UL );
  tp->init_scid.len  = 8U;
  fd_memcpy( tp->init_scid.buf,  "ISCID456", 8UL );
  tp->retry_scid.len = 8U;
  fd_memcpy( tp->retry_scid.buf, "RSCID789", 8UL );
  fd_memset( tp->stateless_reset_token, 0xab, 16UL );
  tp->max_idle_timeout                    = 30000UL;
  tp->max_udp_payload_size                = 1472UL;
  tp->initial_max_data                    = 1048576UL;
  tp->initial_max_stream_data_bidi_local  = 0UL;
  tp->initial_max_stream_data_bidi_remote = 0UL;
  tp->initial_max_stream_data_uni         = 4096UL;
  tp->initial_max_streams_bidi            = 0UL;
  tp->initial_max_streams_uni             = 32UL;
  tp->ack_delay_exponent                  = 3UL;
  tp->max_ack_delay                       = 25UL;
  tp->disable_active_migration            = 1U;
  tp->active_connection_id_limit          = 2UL;
  tp->max_datagram_frame_size             = 1232UL;

  uchar buf[ 512 ];
  /* Server-only TPs rejected when encoding as client */
  FD_TEST( fd_slow_tp_enc( buf, sizeof(buf), tp, /*is_server*/0 ) == 0UL );

  ulong enc_sz = fd_slow_tp_enc( buf, sizeof(buf), tp, /*is_server*/1 );
  FD_TEST( enc_sz > 0UL );

  /* Append an unknown GREASE parameter (ID 0x1b1b, 3 bytes); must be ignored */
  ulong grease_off = enc_sz;
  grease_off += fd_slow_varint_enc( buf + grease_off, sizeof(buf) - grease_off, 0x1b1bUL );
  grease_off += fd_slow_varint_enc( buf + grease_off, sizeof(buf) - grease_off, 3UL );
  buf[ grease_off++ ] = 0x11;
  buf[ grease_off++ ] = 0x22;
  buf[ grease_off++ ] = 0x33;

  /* Decoding as server peer succeeds */
  fd_slow_tp_t dec[1];
  FD_TEST( fd_slow_tp_dec( dec, buf, grease_off, /*peer_is_server*/1 ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( dec->present_mask == tp->present_mask );
  FD_TEST( dec->orig_dcid.len == 8U );
  FD_TEST( fd_memeq( dec->orig_dcid.buf, "ODCID123", 8UL ) );
  FD_TEST( dec->init_scid.len == 8U );
  FD_TEST( fd_memeq( dec->init_scid.buf, "ISCID456", 8UL ) );
  FD_TEST( dec->retry_scid.len == 8U );
  FD_TEST( fd_memeq( dec->retry_scid.buf, "RSCID789", 8UL ) );
  FD_TEST( dec->max_idle_timeout == 30000UL );
  FD_TEST( dec->max_udp_payload_size == 1472UL );
  FD_TEST( dec->initial_max_data == 1048576UL );
  FD_TEST( dec->initial_max_stream_data_uni == 4096UL );
  FD_TEST( dec->initial_max_streams_uni == 32UL );
  FD_TEST( dec->disable_active_migration == 1U );
  FD_TEST( dec->max_datagram_frame_size == 1232UL );

  /* Decoding server-only parameters when peer_is_server == 0 MUST fail */
  FD_TEST( fd_slow_tp_dec( dec, buf, enc_sz, /*peer_is_server*/0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );

  /* Duplicate parameter MUST fail */
  uchar dup[] = { 0x01, 0x01, 0x05,  0x01, 0x01, 0x05 };
  FD_TEST( fd_slow_tp_dec( dec, dup, sizeof(dup), 0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );

  /* Bounds violations MUST fail */
  uchar bad_mtu[] = { 0x03, 0x02, 0x44, 0xaf }; /* 1199 < 1200 */
  FD_TEST( fd_slow_tp_dec( dec, bad_mtu, sizeof(bad_mtu), 0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );

  uchar bad_exp[] = { 0x0a, 0x01, 21 }; /* > 20 */
  FD_TEST( fd_slow_tp_dec( dec, bad_exp, sizeof(bad_exp), 0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );

  uchar bad_delay[] = { 0x0b, 0x04, 0x80, 0x00, 0x40, 0x00 }; /* 16384 >= 16384 */
  FD_TEST( fd_slow_tp_dec( dec, bad_delay, sizeof(bad_delay), 0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );

  uchar bad_cid_lim[] = { 0x0e, 0x01, 0x01 }; /* < 2 */
  FD_TEST( fd_slow_tp_dec( dec, bad_cid_lim, sizeof(bad_cid_lim), 0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );

  uchar bad_dam[] = { 0x0c, 0x01, 0x00 }; /* disable_active_migration must be 0 bytes */
  FD_TEST( fd_slow_tp_dec( dec, bad_dam, sizeof(bad_dam), 0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );

  /* Trailing garbage byte inside varint TP value MUST fail */
  uchar bad_trail[] = { 0x01, 0x02, 0x05, 0x00 };
  FD_TEST( fd_slow_tp_dec( dec, bad_trail, sizeof(bad_trail), 0 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );

  /* Zero-length preferred_address CID MUST fail (RFC 9000 Section 18.2) */
  uchar bad_pref[ 2 + 41 ];
  fd_memset( bad_pref, 0, sizeof(bad_pref) );
  bad_pref[ 0 ] = (uchar)FD_SLOW_TP_PREFERRED_ADDRESS;
  bad_pref[ 1 ] = 41U;
  FD_TEST( fd_slow_tp_dec( dec, bad_pref, sizeof(bad_pref), 1 ) == FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );
}

FD_UNIT_TEST( ack_frame_cnt_and_range_caps ) {
  /* Build one minimal valid ACK frame (largest=10, delay=0, cnt=0, first=0) */
  fd_slow_ack_range_t r0 = { .lo = 10UL, .hi = 10UL };
  uchar one_ack[ 16 ];
  ulong one_sz = fd_slow_enc_ack( one_ack, sizeof(one_ack), &r0, 1UL, 0UL );
  FD_TEST( one_sz > 0UL );

  /* Exactly 2 ACK frames in one packet are accepted */
  uchar two_acks[ 64 + FD_SLOW_BUF_PAD ];
  fd_memset( two_acks, 0, sizeof(two_acks) );
  fd_memcpy( two_acks,          one_ack, one_sz );
  fd_memcpy( two_acks + one_sz, one_ack, one_sz );

  fd_slow_frame_iter_t it[1];
  fd_slow_frame_t      f[1];
  fd_slow_frame_iter_init( it, two_acks, 2UL * one_sz, FD_SLOW_ENC_APP, 64U );
  FD_TEST( fd_slow_frame_iter_next( it, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next( it, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next( it, f ) == 0 );

  fd_slow_frame_iter_init( it, two_acks, 2UL * one_sz, FD_SLOW_ENC_APP, 64U );
  FD_TEST( fd_slow_frame_iter_next_padded( it, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next_padded( it, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next_padded( it, f ) == 0 );

  /* 3rd ACK frame in one packet is rejected with PROTOCOL_VIOLATION */
  uchar three_acks[ 96 + FD_SLOW_BUF_PAD ];
  fd_memset( three_acks, 0, sizeof(three_acks) );
  fd_memcpy( three_acks,               one_ack, one_sz );
  fd_memcpy( three_acks + one_sz,      one_ack, one_sz );
  fd_memcpy( three_acks + 2UL * one_sz, one_ack, one_sz );

  fd_slow_frame_iter_init( it, three_acks, 3UL * one_sz, FD_SLOW_ENC_APP, 64U );
  FD_TEST( fd_slow_frame_iter_next( it, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next( it, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next( it, f ) == -1 );
  FD_TEST( it->err == FD_SLOW_ERR_PROTOCOL_VIOLATION );

  fd_slow_frame_iter_init( it, three_acks, 3UL * one_sz, FD_SLOW_ENC_APP, 64U );
  FD_TEST( fd_slow_frame_iter_next_padded( it, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next_padded( it, f ) == 1 );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( fd_slow_frame_iter_next_padded( it, f ) == -1 );
  FD_TEST( it->err == FD_SLOW_ERR_PROTOCOL_VIOLATION );

  /* ACK frame with 80 ranges is capped at <= 64 total ranges by range iterator */
  fd_slow_ack_range_t many[ 80 ];
  for( ulong i=0UL; i<80UL; i++ ) {
    ulong pn = 200UL - 2UL * i;
    many[ i ].lo = pn;
    many[ i ].hi = pn;
  }
  uchar big_ack[ 512 ];
  ulong big_sz = fd_slow_enc_ack( big_ack, sizeof(big_ack), many, 80UL, 0UL );
  FD_TEST( big_sz > 0UL );

  uint err = 0U;
  FD_TEST( fd_slow_frame_dec( f, big_ack, big_sz, FD_SLOW_ENC_APP, &err ) == big_sz );
  FD_TEST( f->type == FD_SLOW_FRAME_ACK );
  FD_TEST( f->ack.range_cnt == 79UL );

  fd_slow_ack_range_iter_t rit[1];
  fd_slow_ack_range_iter_init( rit, &f->ack, FD_SLOW_ACK_RANGE_MAX );
  ulong yielded = 0UL;
  ulong lo      = 0UL;
  ulong hi      = 0UL;
  while( fd_slow_ack_range_iter_next( rit, &lo, &hi ) ) yielded++;
  FD_TEST( yielded == FD_SLOW_FRAME_ACK_RANGE_MAX );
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
