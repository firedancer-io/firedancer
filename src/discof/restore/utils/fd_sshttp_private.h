#ifndef HEADER_fd_src_discof_restore_utils_fd_sshttp_private_h
#define HEADER_fd_src_discof_restore_utils_fd_sshttp_private_h

#include "fd_sshttp.h"
#include "../../../waltz/fd_fqdn.h"

#include "../../../waltz/tls/fd_tls.h"
#include "../../../waltz/tlsrec/fd_tlsrec_sock.h"
#include "../../../ballet/x509/fd_x509_ca_store.h"
#include "../../../ballet/x509/fd_x509_verify.h"

#define FD_SSHTTP_MAGIC (0xF17EDA2CE5811900) /* FIREDANCE HTTP V0 */

#define FD_SSHTTP_STATE_INIT          (0) /* start */
#define FD_SSHTTP_STATE_CONNECT       (1) /* connecting ssl */
#define FD_SSHTTP_STATE_REQ           (2) /* sending request */
#define FD_SSHTTP_STATE_RESP          (3) /* receiving response headers */
#define FD_SSHTTP_STATE_DL            (4) /* downloading response body */
#define FD_SSHTTP_STATE_REDIRECT      (5) /* following a redirect */
#define FD_SSHTTP_STATE_DONE          (6) /* done */
#define FD_SSHTTP_STATE_KEEPALIVE     (7) /* idle keep-alive socket between ranges */

#define FD_SSHTTP_DEADLINE_NANOS (10L*1000L*1000L*1000L) /* 10 seconds */

struct fd_sshttp_private {
  int   state;
  long  deadline;

  int   epoll_fd;
  uint  epoll_events;

  ulong hops;

  char  location[ PATH_MAX ];
  ulong location_len;

  fd_ip4_port_t addr;
  char          hostname[ FD_FQDN_BUF_MAX ];
  char          path[ PATH_MAX ];
  ulong         path_len;
  int           is_https;
  int           sockfd;

  char  request[ 4096UL ];
  ulong request_len;
  ulong request_sent;

  ulong response_len;
  char  response[ USHORT_MAX ];

  char  snapshot_name[ PATH_MAX ];
  ulong resolved_slot;       /* effective slot from redirect filename */
  uchar resolved_hash[ 32 ]; /* binary hash from redirect filename */

  fd_tls_t          tls;
  fd_chacha_rng_t   rng[1];
  fd_tlsrec_conn_t  tls_conn;

  fd_x509_ca_store_t ca_store;
  int                ca_store_loaded;

  fd_tlsrec_sock_t  tls_sock[1];

  ulong content_len;
  ulong content_read;
  ulong total_sz;      /* total object size from Content-Range, or content_len on 200 */

  int   range_enabled;  /* 1 if request carries Range: bytes=... */
  ulong range_start;    /* inclusive byte start */
  ulong range_end;      /* inclusive byte end, or ULONG_MAX for open-ended */
  int   is_range_resp;  /* 1 if server responded with 206 Partial Content */
  int   accepts_ranges; /* 1 if server advertised Accept-Ranges: bytes */
  int   keep_alive;     /* 1 if socket may be reused for the next range */
  int   reused;         /* 1 if current request is on a reused keep-alive socket */
  ulong rx_lowat;  /* SO_RCVLOWAT set on a plaintext body socket, 0 until set */
  int   rx_parked; /* last plaintext body read found the socket empty */
  ulong magic;
};

#endif /* HEADER_fd_src_discof_restore_utils_fd_sshttp_private_h */
