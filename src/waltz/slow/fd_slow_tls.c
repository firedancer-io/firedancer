#include "fd_slow_tls.h"
#include "../../ballet/ed25519/fd_x25519.h"
#include "../../ballet/x509/fd_x509_mock.h"

/* Map between fd_tls encryption levels and fd_slow encryption levels */

static inline uint
slow_tls_level_to_enc( uint tls_level ) {
  switch( tls_level ) {
  case FD_TLS_LEVEL_INITIAL:     return FD_SLOW_ENC_INITIAL;
  case FD_TLS_LEVEL_HANDSHAKE:   return FD_SLOW_ENC_HANDSHAKE;
  case FD_TLS_LEVEL_APPLICATION: return FD_SLOW_ENC_APP;
  default:                       return FD_SLOW_ENC_CNT;
  }
}

static inline uint
slow_enc_to_tls_level( uint enc_level ) {
  switch( enc_level ) {
  case FD_SLOW_ENC_INITIAL:   return FD_TLS_LEVEL_INITIAL;
  case FD_SLOW_ENC_HANDSHAKE: return FD_TLS_LEVEL_HANDSHAKE;
  case FD_SLOW_ENC_APP:       return FD_TLS_LEVEL_APPLICATION;
  default:                    return FD_TLS_LEVEL_INITIAL;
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
  if( enc_level == FD_SLOW_ENC_HANDSHAKE ) {
    fd_memcpy( hs->hs_rx_secret, recv_secret, FD_SLOW_SECRET_SZ );
    fd_memcpy( hs->hs_tx_secret, send_secret, FD_SLOW_SECRET_SZ );
    hs->has_hs_secrets = 1U;
  } else if( enc_level == FD_SLOW_ENC_APP ) {
    fd_memcpy( hs->app_rx_secret, recv_secret, FD_SLOW_SECRET_SZ );
    fd_memcpy( hs->app_tx_secret, send_secret, FD_SLOW_SECRET_SZ );
    hs->has_app_secrets = 1U;
  }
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

  int rc = fd_slow_tp_dec( &hs->peer_tp, quic_tp, quic_tp_sz, peer_is_server );
  if( FD_UNLIKELY( rc != FD_SLOW_ERR_NO_ERROR ) ) {
    hs->tp_err   = 1U;
    hs->err_code = (uint)rc;
    return;
  }

  hs->has_peer_tp = 1U;
}

/* Lifecycle **********************************************************/

fd_slow_tls_t *
fd_slow_tls_init( fd_slow_tls_t *           self,
                  fd_slow_tls_cfg_t const * cfg ) {
  if( FD_UNLIKELY( !self || !cfg || !cfg->rng ) ) return NULL;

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
    .x25519_only     = 1UL,
    .req_client_cert = (ulong)(!!cfg->req_client_cert)
  };

  /* Generate X25519 keypair from caller CSPRNG (no runtime syscalls) */
  for( ulong i=0UL; i<4UL; i++ ) {
    ulong r = fd_chacha_rng_ulong( cfg->rng );
    FD_STORE( ulong, tls->kex_private_key + i * 8UL, r );
  }
  fd_x25519_public( tls->kex_public_key, tls->kex_private_key );

  fd_memcpy( tls->cert_public_key, cfg->cert_public_key, 32UL );

  if( cfg->cert_x509 && cfg->cert_x509_sz ) {
    if( FD_UNLIKELY( cfg->cert_x509_sz > sizeof(tls->cert_x509) ) ) {
      fd_slow_tls_fini( self );
      return NULL;
    }
    fd_memcpy( tls->cert_x509, cfg->cert_x509, cfg->cert_x509_sz );
    tls->cert_x509_sz = cfg->cert_x509_sz;
  } else if( cfg->has_cert ) {
    fd_x509_mock_cert( tls->cert_x509, tls->cert_public_key );
    tls->cert_x509_sz = FD_X509_MOCK_CERT_SZ;
  } else {
    tls->cert_x509_sz = 0UL;
  }

  if( cfg->alpn && cfg->alpn_sz ) {
    if( FD_UNLIKELY( cfg->alpn_sz > sizeof(tls->alpn) ) ) {
      fd_slow_tls_fini( self );
      return NULL;
    }
    fd_memcpy( tls->alpn, cfg->alpn, cfg->alpn_sz );
    tls->alpn_sz = cfg->alpn_sz;
  } else {
    tls->alpn[ 0 ] = 0x0aU;
    fd_memcpy( tls->alpn + 1UL, "solana-tpu", 10UL );
    tls->alpn_sz = 11UL;
  }

  return self;
}

void
fd_slow_tls_fini( fd_slow_tls_t * self ) {
  if( FD_UNLIKELY( !self ) ) return;
  fd_memzero_explicit( self, sizeof(fd_slow_tls_t) );
}

void
fd_slow_tls_set_identity_pubkey( fd_slow_tls_t * self,
                                 uchar const     pubkey[ 32 ],
                                 int             regen_mock_cert ) {
  if( FD_UNLIKELY( !self || !pubkey ) ) return;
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
  if( FD_UNLIKELY( !hs || !slow_tls || !self_tp ) ) return -1;

  fd_memset( hs, 0, sizeof(fd_slow_tls_hs_t) );
  hs->slow_tls  = slow_tls;
  hs->is_server = is_server ? 1U : 0U;
  hs->self_tp   = *self_tp;
  hs->err_code  = FD_SLOW_ERR_NO_ERROR;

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

  /* Emit ClientHello immediately into tx[FD_SLOW_ENC_INITIAL] */
  long res = fd_tls_client_handshake( &slow_tls->tls, &hs->estate.cli, NULL, 0UL, FD_TLS_LEVEL_INITIAL );
  if( FD_UNLIKELY( res < 0L ) ) {
    hs->hs_failed = 1U;
    hs->err_code  = FD_SLOW_ERR_CRYPTO_BASE + (uint)(-res);
    return -1;
  }
  return 0;
}

void
fd_slow_tls_hs_fini( fd_slow_tls_hs_t * hs ) {
  if( FD_UNLIKELY( !hs ) ) return;
  if( hs->is_server ) {
    fd_tls_estate_srv_delete( &hs->estate.srv );
  } else {
    fd_tls_estate_cli_delete( &hs->estate.cli );
  }
  fd_memzero_explicit( hs, sizeof(fd_slow_tls_hs_t) );
}

/* Bounded CRYPTO stream RX reassembly ********************************/

static int
slow_crypto_rx_insert( fd_slow_crypto_rx_buf_t * rx,
                       ulong                     off,
                       uchar const *             data,
                       ulong                     sz,
                       int *                     out_dropped ) {
  if( out_dropped ) *out_dropped = 0;
  if( !sz ) return FD_SLOW_ERR_NO_ERROR;

  if( FD_UNLIKELY( off > FD_SLOW_CRYPTO_RX_MAX || sz > FD_SLOW_CRYPTO_RX_MAX - off ) ) {
    return FD_SLOW_ERR_CRYPTO_BUFFER_EXCEEDED;
  }

  ulong end = off + sz;
  if( end <= (ulong)rx->contig_end ) {
    return FD_SLOW_ERR_NO_ERROR;
  }

  if( off <= (ulong)rx->contig_end ) {
    ulong copy_start = (ulong)rx->contig_end;
    fd_memcpy( rx->buf + copy_start, data + (copy_start - off), end - copy_start );
    rx->contig_end = (ushort)end;
    int progress = 1;
    while( progress ) {
      progress = 0;
      for( uint i=0U; i<rx->ooo_cnt; ) {
        if( rx->ooo_lo[ i ] <= rx->contig_end ) {
          if( rx->ooo_hi[ i ] > rx->contig_end ) {
            rx->contig_end = rx->ooo_hi[ i ];
          }
          uint last = rx->ooo_cnt - 1U;
          rx->ooo_cnt = last & 0xfU;
          rx->ooo_lo[ i ] = rx->ooo_lo[ last ];
          rx->ooo_hi[ i ] = rx->ooo_hi[ last ];
          progress = 1;
        } else {
          i++;
        }
      }
    }
    return FD_SLOW_ERR_NO_ERROR;
  }

  ushort seg_lo = (ushort)off;
  ushort seg_hi = (ushort)end;

  /* If all OOO slots are full and this range does not overlap/touch an
     existing range, drop it without modifying state and signal skip_ack. */
  if( FD_UNLIKELY( rx->ooo_cnt >= FD_SLOW_CRYPTO_OOO_MAX ) ) {
    int can_merge = 0;
    for( uint i=0U; i<rx->ooo_cnt; i++ ) {
      if( seg_lo <= rx->ooo_hi[ i ] && rx->ooo_lo[ i ] <= seg_hi ) {
        can_merge = 1;
        break;
      }
    }
    if( !can_merge ) {
      if( out_dropped ) *out_dropped = 1;
      return FD_SLOW_ERR_NO_ERROR;
    }
  }

  fd_memcpy( rx->buf + off, data, sz );

  for( uint i=0U; i<rx->ooo_cnt; ) {
    if( seg_lo <= rx->ooo_hi[ i ] && rx->ooo_lo[ i ] <= seg_hi ) {
      if( rx->ooo_lo[ i ] < seg_lo ) seg_lo = rx->ooo_lo[ i ];
      if( rx->ooo_hi[ i ] > seg_hi ) seg_hi = rx->ooo_hi[ i ];
      uint last = rx->ooo_cnt - 1U;
      rx->ooo_cnt = last & 0xfU;
      rx->ooo_lo[ i ] = rx->ooo_lo[ last ];
      rx->ooo_hi[ i ] = rx->ooo_hi[ last ];
    } else {
      i++;
    }
  }

  uint idx = rx->ooo_cnt;
  rx->ooo_lo[ idx ] = seg_lo;
  rx->ooo_hi[ idx ] = seg_hi;
  rx->ooo_cnt = (idx + 1U) & 0xfU;
  return FD_SLOW_ERR_NO_ERROR;
}

int
fd_slow_tls_hs_rx( fd_slow_tls_hs_t * hs,
                   uint               enc_level,
                   ulong              off,
                   uchar const *      data,
                   ulong              sz ) {
  if( FD_UNLIKELY( !hs || enc_level >= 2U ) ) return -1;
  if( FD_UNLIKELY( hs->hs_failed || hs->estate.base.state == FD_TLS_HS_FAIL ) ) {
    return -1;
  }

  fd_slow_crypto_rx_buf_t * rx = &hs->rx[ enc_level ];

  /* RFC 8446 §5.1: reject any new Handshake-level CRYPTO bytes beyond
     what was already consumed once TLS Finished transitioned to CONNECTED. */
  if( FD_UNLIKELY( hs->hs_complete ) ) {
    if( sz && (off > (ulong)rx->read_off || sz > (ulong)rx->read_off - off) ) {
      hs->hs_failed         = 1U;
      hs->estate.base.state = FD_TLS_HS_FAIL;
      hs->err_code          = FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE;
      return -1;
    }
    return 0;
  }

  int dropped = 0;
  int ins_rc  = slow_crypto_rx_insert( rx, off, data, sz, &dropped );
  if( FD_UNLIKELY( ins_rc != FD_SLOW_ERR_NO_ERROR ) ) {
    hs->err_code = (uint)ins_rc;
    goto fail;
  }
  if( FD_UNLIKELY( dropped ) ) {
    return FD_SLOW_TLS_RX_SKIP_ACK;
  }

  uint tls_level = slow_enc_to_tls_level( enc_level );

  while( hs->estate.base.state != FD_TLS_HS_CONNECTED ) {
    ulong avail = (ulong)( rx->contig_end - rx->read_off );
    if( avail < 4UL ) break;

    uint msg_sz = fd_uint_bswap( FD_LOAD( uint, rx->buf + rx->read_off ) ) & 0xFFFFFFU;
    if( FD_UNLIKELY( (ulong)msg_sz + 4UL > FD_SLOW_CRYPTO_RX_MAX - (ulong)rx->read_off ) ) {
      hs->err_code = FD_SLOW_ERR_CRYPTO_BUFFER_EXCEEDED;
      goto fail;
    }
    if( avail < (ulong)msg_sz + 4UL ) break;

    long res = fd_tls_handshake(
        &hs->slow_tls->tls, &hs->estate, rx->buf + rx->read_off, avail, tls_level );

    if( FD_UNLIKELY( hs->tp_err ) ) {
      goto fail;
    }
    if( FD_UNLIKELY( res < 0L ) ) {
      hs->err_code = FD_SLOW_ERR_CRYPTO_BASE + (uint)(-res);
      goto fail;
    }
    if( FD_UNLIKELY( res == 0L ) ) {
      hs->err_code = FD_SLOW_ERR_INTERNAL_ERROR;
      goto fail;
    }

    rx->read_off = (ushort)( (ulong)rx->read_off + (ulong)res );
  }

  if( hs->estate.base.state == FD_TLS_HS_CONNECTED ) {
    if( FD_UNLIKELY( rx->read_off < rx->contig_end || rx->ooo_cnt > 0U ) ) {
      hs->err_code = FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE;
      goto fail;
    }
    hs->hs_complete = 1U;
    return 0;
  }

  if( FD_UNLIKELY( hs->estate.base.state == FD_TLS_HS_FAIL ) ) {
    if( !hs->err_code ) hs->err_code = FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_HANDSHAKE_FAILURE;
    goto fail;
  }

  return 0;

fail:
  hs->hs_failed         = 1U;
  hs->estate.base.state = FD_TLS_HS_FAIL;
  fd_memzero_explicit( hs->hs_rx_secret,  FD_SLOW_SECRET_SZ );
  fd_memzero_explicit( hs->hs_tx_secret,  FD_SLOW_SECRET_SZ );
  fd_memzero_explicit( hs->app_rx_secret, FD_SLOW_SECRET_SZ );
  fd_memzero_explicit( hs->app_tx_secret, FD_SLOW_SECRET_SZ );
  hs->has_hs_secrets  = 0U;
  hs->has_app_secrets = 0U;
  return -1;
}

uint
fd_slow_tls_rx_1rtt_crypto( fd_slow_post_hs_t * state,
                            int                 is_server,
                            ulong               off,
                            uchar const *       data,
                            ulong               sz,
                            int *               out_skip_ack ) {
  if( out_skip_ack ) *out_skip_ack = 0;
  if( !sz ) return FD_SLOW_ERR_NO_ERROR;
  if( is_server ) {
    return FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE;
  }
  if( FD_UNLIKELY( !state || !data ) ) {
    return FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE;
  }
  if( FD_UNLIKELY( off > FD_SLOW_VARINT_MAX || sz > FD_SLOW_VARINT_MAX - off ) ) {
    return FD_SLOW_ERR_CRYPTO_BUFFER_EXCEEDED;
  }
  ulong rcv_hi = off + sz;
  if( off > state->rx_off ) {
    if( out_skip_ack ) *out_skip_ack = 1;
    return FD_SLOW_ERR_NO_ERROR;
  }
  if( rcv_hi <= state->rx_off ) {
    return FD_SLOW_ERR_NO_ERROR;
  }

  ulong cur = state->rx_off;
  while( cur < rcv_hi ) {
    if( state->remaining ) {
      ulong avail = rcv_hi - cur;
      uint  skip  = (uint)( avail < (ulong)state->remaining ? avail : (ulong)state->remaining );
      state->remaining -= skip;
      cur += (ulong)skip;
      continue;
    }
    uchar byte = data[ cur - off ];
    if( state->hdr_used == 0U ) {
      if( FD_UNLIKELY( byte != FD_TLS_MSG_NEW_SESSION_TICKET ) ) {
        return FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE;
      }
      state->length = 0U;
    } else {
      state->length = ( state->length << 8 ) | (uint)byte;
    }
    cur++;
    uint hu = state->hdr_used + 1U;
    if( hu == 4U ) {
      state->remaining = state->length;
      state->length    = 0U;
      state->hdr_used  = 0U;
    } else {
      state->hdr_used = hu & 7U;
    }
  }
  state->rx_off = cur;
  return FD_SLOW_ERR_NO_ERROR;
}

/* CRYPTO TX chunking & retransmit helpers ****************************/

int
fd_slow_tls_tx_peek( fd_slow_tls_hs_t const * hs,
                     uint                     enc_level,
                     ulong                    max_sz,
                     ulong *                  out_off,
                     uchar const **           out_data,
                     ulong *                  out_sz ) {
  if( FD_UNLIKELY( !hs || enc_level >= 2U || !max_sz ) ) return 0;
  fd_slow_crypto_tx_buf_t const * tx = &hs->tx[ enc_level ];

  if( tx->retx_lo < tx->retx_hi ) {
    ulong avail = (ulong)( tx->retx_hi - tx->retx_lo );
    ulong chunk = avail < max_sz ? avail : max_sz;
    *out_off  = (ulong)tx->retx_lo;
    *out_data = tx->buf + tx->retx_lo;
    *out_sz   = chunk;
    return 1;
  }

  if( tx->sent_off < tx->len ) {
    ulong avail = (ulong)( tx->len - tx->sent_off );
    ulong chunk = avail < max_sz ? avail : max_sz;
    *out_off  = (ulong)tx->sent_off;
    *out_data = tx->buf + tx->sent_off;
    *out_sz   = chunk;
    return 1;
  }

  return 0;
}

void
fd_slow_tls_tx_advance( fd_slow_tls_hs_t * hs,
                        uint               enc_level,
                        ulong              off,
                        ulong              sz ) {
  if( FD_UNLIKELY( !hs || enc_level >= 2U || !sz ) ) return;
  fd_slow_crypto_tx_buf_t * tx = &hs->tx[ enc_level ];

  if( tx->retx_lo < tx->retx_hi && off == (ulong)tx->retx_lo ) {
    ulong next = off + sz;
    tx->retx_lo = ( next >= (ulong)tx->retx_hi ) ? tx->retx_hi : (ushort)next;
    if( tx->retx_lo >= tx->retx_hi ) {
      tx->retx_lo = 0U;
      tx->retx_hi = 0U;
    }
    return;
  }

  if( off == (ulong)tx->sent_off ) {
    ulong next = off + sz;
    tx->sent_off = ( next >= (ulong)tx->len ) ? tx->len : (ushort)next;
  }
}

/* slow_crypto_tx_trim_retx trims acknowledged bytes from the pending
   retransmission range, clearing it when empty. */

static void
slow_crypto_tx_trim_retx( fd_slow_crypto_tx_buf_t * tx ) {
  if( tx->retx_lo >= tx->retx_hi ) {
    tx->retx_lo = 0U;
    tx->retx_hi = 0U;
    return;
  }
  if( tx->retx_lo < tx->acked_end ) tx->retx_lo = tx->acked_end;
  int progress = 1;
  while( progress && tx->retx_lo < tx->retx_hi ) {
    progress = 0;
    for( uint i=0U; i<tx->ack_ooo_cnt; i++ ) {
      if( tx->ack_ooo_lo[ i ] <= tx->retx_lo && tx->ack_ooo_hi[ i ] > tx->retx_lo ) {
        tx->retx_lo = tx->ack_ooo_hi[ i ];
        progress = 1;
      }
      if( tx->ack_ooo_lo[ i ] < tx->retx_hi && tx->ack_ooo_hi[ i ] >= tx->retx_hi ) {
        tx->retx_hi = tx->ack_ooo_lo[ i ];
        progress = 1;
      }
    }
  }
  if( tx->retx_lo >= tx->retx_hi ) {
    tx->retx_lo = 0U;
    tx->retx_hi = 0U;
  }
}

void
fd_slow_tls_tx_mark_acked( fd_slow_tls_hs_t * hs,
                           uint               enc_level,
                           ulong              off,
                           ulong              sz ) {
  if( FD_UNLIKELY( !hs || enc_level >= 2U || !sz ) ) return;
  fd_slow_crypto_tx_buf_t * tx = &hs->tx[ enc_level ];
  ulong lim = (ulong)tx->len;
  if( off >= lim ) return;
  ulong end = ( sz > lim - off ) ? lim : ( off + sz );
  if( end <= (ulong)tx->acked_end ) return;

  if( off <= (ulong)tx->acked_end ) {
    tx->acked_end = (ushort)end;
    int progress = 1;
    while( progress ) {
      progress = 0;
      for( uint i=0U; i<tx->ack_ooo_cnt; ) {
        if( tx->ack_ooo_lo[ i ] <= tx->acked_end ) {
          if( tx->ack_ooo_hi[ i ] > tx->acked_end ) {
            tx->acked_end = tx->ack_ooo_hi[ i ];
          }
          uint last = tx->ack_ooo_cnt - 1U;
          tx->ack_ooo_cnt    = last & 0xfU;
          tx->ack_ooo_lo[ i ] = tx->ack_ooo_lo[ last ];
          tx->ack_ooo_hi[ i ] = tx->ack_ooo_hi[ last ];
          progress = 1;
        } else {
          i++;
        }
      }
    }
    slow_crypto_tx_trim_retx( tx );
    return;
  }

  ushort seg_lo = (ushort)off;
  ushort seg_hi = (ushort)end;

  for( uint i=0U; i<tx->ack_ooo_cnt; ) {
    if( seg_lo <= tx->ack_ooo_hi[ i ] && tx->ack_ooo_lo[ i ] <= seg_hi ) {
      if( tx->ack_ooo_lo[ i ] < seg_lo ) seg_lo = tx->ack_ooo_lo[ i ];
      if( tx->ack_ooo_hi[ i ] > seg_hi ) seg_hi = tx->ack_ooo_hi[ i ];
      uint last = tx->ack_ooo_cnt - 1U;
      tx->ack_ooo_cnt    = last & 0xfU;
      tx->ack_ooo_lo[ i ] = tx->ack_ooo_lo[ last ];
      tx->ack_ooo_hi[ i ] = tx->ack_ooo_hi[ last ];
    } else {
      i++;
    }
  }

  if( tx->ack_ooo_cnt < FD_SLOW_CRYPTO_OOO_MAX ) {
    uint idx = tx->ack_ooo_cnt;
    tx->ack_ooo_lo[ idx ] = seg_lo;
    tx->ack_ooo_hi[ idx ] = seg_hi;
    tx->ack_ooo_cnt = (idx + 1U) & 0xfU;
  }
  slow_crypto_tx_trim_retx( tx );
}

void
fd_slow_tls_tx_mark_lost( fd_slow_tls_hs_t * hs,
                          uint               enc_level,
                          ulong              off,
                          ulong              sz ) {
  if( FD_UNLIKELY( !hs || enc_level >= 2U || !sz ) ) return;
  fd_slow_crypto_tx_buf_t * tx = &hs->tx[ enc_level ];
  ulong sent_lim = (ulong)tx->sent_off;
  if( sent_lim > (ulong)tx->len ) sent_lim = (ulong)tx->len;
  if( off >= sent_lim ) return;
  ulong end = ( sz > sent_lim - off ) ? sent_lim : ( off + sz );

  if( off < (ulong)tx->acked_end ) off = (ulong)tx->acked_end;
  int progress = 1;
  while( progress && off < end ) {
    progress = 0;
    for( uint i=0U; i<tx->ack_ooo_cnt; i++ ) {
      if( (ulong)tx->ack_ooo_lo[ i ] <= off && (ulong)tx->ack_ooo_hi[ i ] > off ) {
        off = (ulong)tx->ack_ooo_hi[ i ];
        progress = 1;
      }
      if( (ulong)tx->ack_ooo_lo[ i ] < end && (ulong)tx->ack_ooo_hi[ i ] >= end ) {
        end = (ulong)tx->ack_ooo_lo[ i ];
        progress = 1;
      }
    }
  }
  if( off >= end ) return;

  if( tx->retx_lo >= tx->retx_hi ) {
    tx->retx_lo = (ushort)off;
    tx->retx_hi = (ushort)end;
  } else {
    if( (ushort)off < tx->retx_lo ) tx->retx_lo = (ushort)off;
    if( (ushort)end > tx->retx_hi ) tx->retx_hi = (ushort)end;
  }
}

int
fd_slow_tls_hs_peer_pubkey( fd_slow_tls_hs_t const * hs,
                            uchar                    out_pubkey[ 32 ] ) {
  if( FD_UNLIKELY( !hs || !out_pubkey || !hs->hs_complete ) ) return 0;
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
