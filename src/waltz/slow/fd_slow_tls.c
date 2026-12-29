#include "fd_slow_tls.h"
#include "../../ballet/ed25519/fd_x25519.h"
#include "../../ballet/x509/fd_x509_mock.h"

static inline uint
slow_tls_level_to_enc( uint tls_level ) {
  switch( tls_level ) {
  case FD_TLS_LEVEL_INITIAL:     return FD_SLOW_ENC_INITIAL;
  case FD_TLS_LEVEL_HANDSHAKE:   return FD_SLOW_ENC_HANDSHAKE;
  case FD_TLS_LEVEL_APPLICATION: return FD_SLOW_ENC_APP;
  default:                       return FD_SLOW_ENC_CNT;
  }
}

/* Internal fd_tls hooks **********************************************/

static void
slow_tls_cb_secrets( void const * handshake,
                     void const * recv_secret,
                     void const * send_secret,
                     uint         tls_level ) {
  fd_slow_tls_hs_t * hs = (fd_slow_tls_hs_t *)handshake;
  uint enc_level = slow_tls_level_to_enc( tls_level );
  if( enc_level != FD_SLOW_ENC_HANDSHAKE && enc_level != FD_SLOW_ENC_APP ) return;
  fd_memcpy( hs->rx_secret[ enc_level ], recv_secret, FD_SLOW_SECRET_SZ );
  fd_memcpy( hs->tx_secret[ enc_level ], send_secret, FD_SLOW_SECRET_SZ );
  hs->has_secrets |= 1U<<enc_level;
}

static int
slow_tls_cb_sendmsg( void const * handshake,
                     void const * msg,
                     ulong        msg_sz,
                     uint         tls_level,
                     int          flush FD_PARAM_UNUSED ) {
  fd_slow_tls_hs_t * hs = (fd_slow_tls_hs_t *)handshake;
  uint enc_level = slow_tls_level_to_enc( tls_level );
  if( FD_UNLIKELY( enc_level >= 2U ) ) return 0;

  fd_slow_crypto_tx_buf_t * tx = &hs->tx[ enc_level ];
  if( FD_UNLIKELY( msg_sz > FD_SLOW_CRYPTO_TX_MAX - (ulong)tx->len ) ) {
    return 0;
  }
  if( msg_sz ) {
    fd_memcpy( tx->buf + tx->len, msg, msg_sz );
    tx->len = (ushort)( (ulong)tx->len + msg_sz );
  }
  return 1;
}

static ulong
slow_tls_cb_tp_self( void *  handshake,
                     uchar * quic_tp,
                     ulong   quic_tp_bufsz ) {
  fd_slow_tls_hs_t * hs = (fd_slow_tls_hs_t *)handshake;
  ulong enc = fd_slow_tp_enc( quic_tp, quic_tp_bufsz, &hs->self_tp, (int)hs->is_server );
  if( FD_UNLIKELY( !enc ) ) {
    return quic_tp_bufsz + 1UL;
  }
  return enc;
}

static void
slow_tls_cb_tp_peer( void *        handshake,
                     uchar const * quic_tp,
                     ulong         quic_tp_sz ) {
  fd_slow_tls_hs_t * hs = (fd_slow_tls_hs_t *)handshake;
  int peer_is_server = !hs->is_server;

  uint rc = fd_slow_tp_dec( &hs->peer_tp, quic_tp, quic_tp_sz, peer_is_server );
  if( FD_UNLIKELY( rc != FD_SLOW_ERR_NO_ERROR ) ) {
    hs->err_code = rc;
    return;
  }

  hs->has_peer_tp = 1U;
}

/* Lifecycle **********************************************************/

fd_slow_tls_t *
fd_slow_tls_init( fd_slow_tls_t *           self,
                  fd_slow_tls_cfg_t const * cfg ) {
  if( FD_UNLIKELY( !cfg->rng ) ) return NULL;
  if( FD_UNLIKELY( !cfg->alpn || !cfg->alpn_sz || cfg->alpn_sz > sizeof(self->tls.alpn) ) ) return NULL;

  fd_memset( self, 0, sizeof(fd_slow_tls_t) );
  self->keylog_enabled = cfg->keylog_enabled ? 1U : 0U;

  fd_tls_t * tls = fd_tls_new( &self->tls );
  if( FD_UNLIKELY( !tls ) ) return NULL;

  *tls = (fd_tls_t) {
    .rng             = cfg->rng,
    .secrets_fn      = slow_tls_cb_secrets,
    .sendmsg_fn      = slow_tls_cb_sendmsg,
    .quic_tp_self_fn = slow_tls_cb_tp_self,
    .quic_tp_peer_fn = slow_tls_cb_tp_peer,
    .sign            = cfg->signer,
    .quic            = 1UL,
    .req_client_cert = (ulong)(!!cfg->req_client_cert)
  };

  /* Derive the X25519 keypair from the caller CSPRNG without syscalls. */
  for( ulong i=0UL; i<4UL; i++ ) {
    ulong r = fd_chacha_rng_ulong( cfg->rng );
    FD_STORE( ulong, tls->kex_private_key + i * 8UL, r );
  }
  fd_x25519_public( tls->kex_public_key, tls->kex_private_key );

  fd_memcpy( tls->cert_public_key, cfg->cert_public_key, 32UL );

  if( cfg->has_cert ) {
    fd_x509_mock_cert( tls->cert_x509, tls->cert_public_key );
    tls->cert_x509_sz = FD_X509_MOCK_CERT_SZ;
  }

  fd_memcpy( tls->alpn, cfg->alpn, cfg->alpn_sz );
  tls->alpn_sz = cfg->alpn_sz;
  return self;
}

void
fd_slow_tls_fini( fd_slow_tls_t * self ) {
  fd_memzero_explicit( self, sizeof(fd_slow_tls_t) );
}

void
fd_slow_tls_set_identity_pubkey( fd_slow_tls_t * self,
                                 uchar const     pubkey[ 32 ],
                                 int             regen_mock_cert ) {
  fd_memcpy( self->tls.cert_public_key, pubkey, 32UL );
  if( regen_mock_cert ) {
    fd_x509_mock_cert( self->tls.cert_x509, self->tls.cert_public_key );
    self->tls.cert_x509_sz = FD_X509_MOCK_CERT_SZ;
  }
}

int
fd_slow_tls_hs_init( fd_slow_tls_hs_t *    hs,
                     fd_slow_tls_t const * slow_tls,
                     int                   is_server,
                     fd_slow_tp_t const *  self_tp,
                     uchar const *         opt_pin_pubkey ) {
  fd_memset( hs, 0, sizeof(fd_slow_tls_hs_t) );
  hs->slow_tls  = slow_tls;
  hs->is_server = is_server ? 1U : 0U;
  hs->self_tp   = *self_tp;

  if( is_server ) {
    fd_tls_estate_srv_new( &hs->estate.srv );
    return 0;
  }

  fd_tls_estate_cli_new( &hs->estate.cli );
  if( opt_pin_pubkey ) {
    hs->estate.cli.server_pubkey_pin = 1U;
    hs->estate.cli.server_pubkey_len = 32UL;
    fd_memcpy( hs->estate.cli.server_pubkey, opt_pin_pubkey, 32UL );
  }

  /* Emit the initial ClientHello immediately. */
  long res = fd_tls_client_handshake( &slow_tls->tls, &hs->estate.cli, NULL, 0UL, FD_TLS_LEVEL_INITIAL );
  if( FD_UNLIKELY( res < 0L ) ) {
    hs->err_code = FD_SLOW_ERR_CRYPTO_BASE + (uint)(-res);
    return -1;
  }
  return 0;
}

void
fd_slow_tls_hs_fini( fd_slow_tls_hs_t * hs ) {
  if( hs->is_server ) {
    fd_tls_estate_srv_delete( &hs->estate.srv );
  } else {
    fd_tls_estate_cli_delete( &hs->estate.cli );
  }
  fd_memzero_explicit( hs, sizeof(fd_slow_tls_hs_t) );
}

/* CRYPTO stream byte ranges ******************************************/

/* slow_crypto_ranges_add adds [lo,hi) to r.  Returns 1 on success, or 0
   if r has no room for another range. */

static int
slow_crypto_ranges_add( fd_slow_crypto_ranges_t * r,
                        ushort                    lo,
                        ushort                    hi ) {
  if( hi <= r->end ) return 1;

  /* Remove the ranges that [lo,hi) overlaps or touches */
  uint cnt = 0U;
  for( uint i=0U; i<r->cnt; i++ ) {
    ushort rlo = r->lo[ i ];
    ushort rhi = r->hi[ i ];
    if( lo <= rhi && rlo <= hi ) {
      lo = fd_ushort_min( lo, rlo );
      hi = fd_ushort_max( hi, rhi );
    } else {
      r->lo[ cnt ] = rlo;
      r->hi[ cnt ] = rhi;
      cnt++;
    }
  }

  if( lo <= r->end ) {
    r->end = hi;
  } else {
    if( FD_UNLIKELY( cnt >= FD_SLOW_CRYPTO_OOO_MAX ) ) return 0;
    r->lo[ cnt ] = lo;
    r->hi[ cnt ] = hi;
    cnt++;
  }
  r->cnt = cnt & 0xfU;
  return 1;
}

/* slow_crypto_ranges_trim shrinks [*lo,*hi) so neither end lies in r.
   The result is empty if r contains all of it. */

static void
slow_crypto_ranges_trim( fd_slow_crypto_ranges_t const * r,
                         ushort *                        lo,
                         ushort *                        hi ) {
  *lo = fd_ushort_max( *lo, r->end );
  for( uint i=0U; i<r->cnt; i++ ) {
    if( r->lo[ i ] <= *lo && r->hi[ i ] >  *lo ) *lo = r->hi[ i ];
    if( r->lo[ i ] <  *hi && r->hi[ i ] >= *hi ) *hi = r->lo[ i ];
  }
}

/* Bounded CRYPTO stream RX reassembly ********************************/

static uint
slow_crypto_rx_insert( fd_slow_crypto_rx_buf_t * rx,
                       ulong                     off,
                       uchar const *             data,
                       ulong                     sz,
                       int *                     out_dropped ) {
  *out_dropped = 0;
  if( FD_UNLIKELY( sz && ( off > FD_SLOW_CRYPTO_RX_MAX || sz > FD_SLOW_CRYPTO_RX_MAX - off ) ) ) {
    return FD_SLOW_ERR_CRYPTO_BUFFER_EXCEEDED;
  }

  ulong end  = off + sz;
  ulong skip = fd_ulong_sat_sub( (ulong)rx->rcvd.end, off );
  if( !sz || skip >= sz ) return FD_SLOW_ERR_NO_ERROR;

  /* Drop data that needs another range when full, so the peer
     retransmits instead of stalling. */
  if( FD_UNLIKELY( !slow_crypto_ranges_add( &rx->rcvd, (ushort)off, (ushort)end ) ) ) {
    *out_dropped = 1;
    return FD_SLOW_ERR_NO_ERROR;
  }
  fd_memcpy( rx->buf + off + skip, data + skip, sz - skip );
  return FD_SLOW_ERR_NO_ERROR;
}

int
fd_slow_tls_hs_fail( fd_slow_tls_hs_t * hs,
                     uint               err_code ) {
  hs->err_code    = err_code;
  hs->has_secrets = 0U;
  fd_memzero_explicit( hs->rx_secret, sizeof(hs->rx_secret) );
  fd_memzero_explicit( hs->tx_secret, sizeof(hs->tx_secret) );
  return -1;
}

/* slow_tls_hs_process feeds complete TLS messages from the CRYPTO stream
   of enc_level to fd_tls.  Returns 0, or -1 if the handshake failed. */

static int
slow_tls_hs_process( fd_slow_tls_hs_t * hs,
                     uint               enc_level ) {
  fd_slow_crypto_rx_buf_t * rx = &hs->rx[ enc_level ];
  uint tls_level = enc_level==FD_SLOW_ENC_INITIAL ? FD_TLS_LEVEL_INITIAL : FD_TLS_LEVEL_HANDSHAKE;

  while( hs->estate.base.state != FD_TLS_HS_CONNECTED ) {
    ulong avail = (ulong)( rx->rcvd.end - rx->read_off );
    if( avail < 4UL ) return 0;

    ulong msg_sz = 4UL + ( fd_uint_bswap( FD_LOAD( uint, rx->buf + rx->read_off ) ) & 0xFFFFFFU );
    if( FD_UNLIKELY( msg_sz > FD_SLOW_CRYPTO_RX_MAX - (ulong)rx->read_off ) ) {
      return fd_slow_tls_hs_fail( hs, FD_SLOW_ERR_CRYPTO_BUFFER_EXCEEDED );
    }
    if( avail < msg_sz ) return 0;

    long res = fd_tls_handshake(
        &hs->slow_tls->tls, &hs->estate, rx->buf + rx->read_off, avail, tls_level );
    if( FD_UNLIKELY( hs->err_code ) ) return fd_slow_tls_hs_fail( hs, hs->err_code ); /* bad peer_tp */
    if( FD_UNLIKELY( res <  0L    ) ) return fd_slow_tls_hs_fail( hs, FD_SLOW_ERR_CRYPTO_BASE + (uint)(-res) );
    if( FD_UNLIKELY( res == 0L    ) ) return fd_slow_tls_hs_fail( hs, FD_SLOW_ERR_INTERNAL_ERROR );

    rx->read_off = (ushort)( (ulong)rx->read_off + (ulong)res );
  }

  if( FD_UNLIKELY( rx->read_off < rx->rcvd.end || rx->rcvd.cnt ) ) {
    return fd_slow_tls_hs_fail( hs, FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE );
  }
  hs->hs_complete = 1U;
  return 0;
}

int
fd_slow_tls_hs_rx( fd_slow_tls_hs_t * hs,
                   uint               enc_level,
                   ulong              off,
                   uchar const *      data,
                   ulong              sz ) {
  if( FD_UNLIKELY( hs->err_code ) ) return -1;

  fd_slow_crypto_rx_buf_t * rx = &hs->rx[ enc_level ];

  /* RFC 8446 Section 5.1: reject extra Handshake CRYPTO bytes after completion. */
  if( FD_UNLIKELY( hs->hs_complete ) ) {
    if( FD_LIKELY( !sz || off + sz <= (ulong)rx->read_off ) ) return 0;
    return fd_slow_tls_hs_fail( hs, FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE );
  }

  int  dropped = 0;
  uint ins_rc  = slow_crypto_rx_insert( rx, off, data, sz, &dropped );
  if( FD_UNLIKELY( ins_rc != FD_SLOW_ERR_NO_ERROR ) ) return fd_slow_tls_hs_fail( hs, ins_rc );
  if( FD_UNLIKELY( dropped ) ) return FD_SLOW_TLS_RX_SKIP_ACK;
  return slow_tls_hs_process( hs, enc_level );
}

uint
fd_slow_tls_rx_1rtt_crypto( fd_slow_post_hs_t * state,
                            int                 is_server,
                            ulong               off,
                            uchar const *       data,
                            ulong               sz,
                            int *               out_skip_ack ) {
  *out_skip_ack = 0;
  if( !sz ) return FD_SLOW_ERR_NO_ERROR;
  if( is_server ) return FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE;
  if( FD_UNLIKELY( off > FD_SLOW_VARINT_MAX || sz > FD_SLOW_VARINT_MAX - off ) ) {
    return FD_SLOW_ERR_CRYPTO_BUFFER_EXCEEDED;
  }
  if( off > state->rx_off ) {
    *out_skip_ack = 1;
    return FD_SLOW_ERR_NO_ERROR;
  }

  ulong cur = state->rx_off;
  ulong end = off + sz;
  while( cur < end ) {
    if( state->remaining ) {
      uint skip = (uint)fd_ulong_min( end - cur, state->remaining );
      state->remaining -= skip;
      cur              += skip;
      continue;
    }

    /* Message header: 1 byte type, 3 byte big-endian length */
    uchar byte = data[ cur - off ];
    if( FD_UNLIKELY( !state->hdr_used && byte != FD_TLS_MSG_NEW_SESSION_TICKET ) ) {
      return FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE;
    }
    state->hdr      = ( state->hdr << 8 ) | byte;
    state->hdr_used = ( state->hdr_used + 1U ) & 3U;
    if( !state->hdr_used ) state->remaining = state->hdr & 0xffffffU;
    cur++;
  }
  state->rx_off = cur;
  return FD_SLOW_ERR_NO_ERROR;
}

/* CRYPTO TX chunking and retransmit helpers **************************/

int
fd_slow_tls_tx_peek( fd_slow_tls_hs_t const * hs,
                     uint                     enc_level,
                     ulong                    max_sz,
                     ulong *                  out_off,
                     uchar const **           out_data,
                     ulong *                  out_sz ) {
  if( FD_UNLIKELY( enc_level >= 2U || !max_sz ) ) return 0;
  fd_slow_crypto_tx_buf_t const * tx = &hs->tx[ enc_level ];

  int    retx = tx->retx_lo < tx->retx_hi;
  ushort lo   = retx ? tx->retx_lo : tx->sent_off;
  ushort hi   = retx ? tx->retx_hi : tx->len;
  if( lo >= hi ) return 0;

  *out_off  = lo;
  *out_data = tx->buf + lo;
  *out_sz   = fd_ulong_min( (ulong)( hi - lo ), max_sz );
  return 1;
}

void
fd_slow_tls_tx_advance( fd_slow_tls_hs_t * hs,
                        uint               enc_level,
                        ulong              off,
                        ulong              sz ) {
  if( FD_UNLIKELY( enc_level >= 2U || !sz ) ) return;
  fd_slow_crypto_tx_buf_t * tx = &hs->tx[ enc_level ];

  if( tx->retx_lo < tx->retx_hi && off == (ulong)tx->retx_lo ) {
    tx->retx_lo = (ushort)fd_ulong_min( off + sz, tx->retx_hi );
    return;
  }

  if( off == (ulong)tx->sent_off ) {
    tx->sent_off = (ushort)fd_ulong_min( off + sz, tx->len );
  }
}

void
fd_slow_tls_tx_mark_acked( fd_slow_tls_hs_t * hs,
                           uint               enc_level,
                           ulong              off,
                           ulong              sz ) {
  if( FD_UNLIKELY( enc_level >= 2U || !sz ) ) return;
  fd_slow_crypto_tx_buf_t * tx = &hs->tx[ enc_level ];
  ulong lim = (ulong)tx->len;
  if( off >= lim ) return;
  ulong end = off + fd_ulong_min( sz, lim - off );

  /* When full, the range is forgotten and may be sent again */
  slow_crypto_ranges_add( &tx->acked, (ushort)off, (ushort)end );
  slow_crypto_ranges_trim( &tx->acked, &tx->retx_lo, &tx->retx_hi );
}

void
fd_slow_tls_tx_mark_lost( fd_slow_tls_hs_t * hs,
                          uint               enc_level,
                          ulong              off,
                          ulong              sz ) {
  if( FD_UNLIKELY( enc_level >= 2U || !sz ) ) return;
  fd_slow_crypto_tx_buf_t * tx = &hs->tx[ enc_level ];
  ulong sent_lim = fd_ulong_min( tx->sent_off, tx->len );
  if( off >= sent_lim ) return;

  ushort lo = (ushort)off;
  ushort hi = (ushort)( off + fd_ulong_min( sz, sent_lim - off ) );
  slow_crypto_ranges_trim( &tx->acked, &lo, &hi );
  if( lo >= hi ) return;

  if( tx->retx_lo >= tx->retx_hi ) {
    tx->retx_lo = lo;
    tx->retx_hi = hi;
  } else {
    if( lo < tx->retx_lo ) tx->retx_lo = lo;
    if( hi > tx->retx_hi ) tx->retx_hi = hi;
  }
}

int
fd_slow_tls_hs_peer_pubkey( fd_slow_tls_hs_t const * hs,
                            uchar                    out_pubkey[ 32 ] ) {
  if( FD_UNLIKELY( !hs->hs_complete ) ) return 0;
  if( hs->is_server ) {
    if( !hs->estate.srv.client_cert ) return 0;
    fd_memcpy( out_pubkey, hs->estate.srv.client_pubkey, 32UL );
    return 1;
  } else {
    if( hs->estate.cli.server_key_type != FD_TLS_KEY_ED25519 ||
        hs->estate.cli.server_pubkey_len != 32UL ) {
      return 0;
    }
    fd_memcpy( out_pubkey, hs->estate.cli.server_pubkey, 32UL );
    return 1;
  }
}
