#define _GNU_SOURCE
#include "fd_failover_channel.h"
#include "fd_failover_tls.h"
#include "../../util/fd_util.h"
#include "../../util/net/fd_ip4.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../waltz/tls/fd_tls_proto.h"
#include "../../waltz/fd_token_bucket.h"
#include "../../disco/bundle/fd_keepalive.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

/* Candidate slots. */
#define OUTBOUND_IDX         (0UL)
#define ADMITTED_IDX         (1UL)
#define UNAUTHENTICATED_IDX  (2UL)

/* TLS admission phase FSM states. */
#define PHASE_CONNECT        (0)
#define PHASE_START_SEND     (1)
#define PHASE_START_RECV     (2)
#define PHASE_CHALLENGE_SEND (3)
#define PHASE_CHALLENGE_RECV (4)
#define PHASE_REQUEST_SIGN   (5)
#define PHASE_REQUEST_SEND   (6)
#define PHASE_REQUEST_RECV   (7)
#define PHASE_RESPONSE_SIGN  (8)
#define PHASE_RESPONSE_SEND  (9)
#define PHASE_RESPONSE_RECV  (10)
#define PHASE_TLS_START      (11)
#define PHASE_TLS            (12)
#define PHASE_HELLO          (13)
#define PHASE_READY          (14)

struct admission_offer {
  fd_failover_admission_start_t start;
  uchar                         client_hello[ FD_FAILOVER_CLIENT_HELLO_MAX+sizeof(fd_tlsrec_hdr_t) ];
};
typedef struct admission_offer admission_offer_t;

/* Bounds. */
FD_STATIC_ASSERT( FD_FAILOVER_CHANNEL_CANDIDATE_MAX>UNAUTHENTICATED_IDX, admission_pool_capacity );
FD_STATIC_ASSERT( FD_FAILOVER_CHANNEL_SESSION_MAX>=2UL, session_pool_capacity );
FD_STATIC_ASSERT( FD_FAILOVER_CHANNEL_KEEPALIVE_NANOS>=2L && FD_FAILOVER_CHANNEL_IDLE_NANOS>0L, keepalive_params );

FD_STATIC_ASSERT( FD_KEYGUARD_FAILOVER_PROOF_SZ<=FD_TLS_CV_SIGN_SZ, admission_sign_mtu );
FD_STATIC_ASSERT( FD_FAILOVER_ADMISSION_ED25519_SIG_SZ==FD_ED25519_SIG_SZ, admission_sig_size );
FD_STATIC_ASSERT( offsetof(admission_offer_t,client_hello)==sizeof(fd_failover_admission_start_t), admission_layout );
FD_STATIC_ASSERT( sizeof(admission_offer_t)<=FD_FAILOVER_ADMISSION_MAX, admission_buffer );
FD_STATIC_ASSERT( FD_FAILOVER_ADMISSION_MAX<=FD_FAILOVER_FRAME_MAX, response_buffer );

/* A HELLO whose identity does not match the key that was TLS authenticated */
#define HELLO_ERR_TLS_KEY  (-1)
#define HELLO_ERR_MISMATCH (-2)

/* Logging: What the dialer specifically waits for during each phase. */
static char const *
awaited_cstr( int phase ) {
  switch( phase ) {
  case PHASE_CONNECT:        return "its TCP answer";
  case PHASE_START_SEND:     return "our admission start to drain";
  case PHASE_CHALLENGE_RECV: return "its admission challenge";
  case PHASE_REQUEST_SIGN:   return "the sign tile to sign our admission proof";
  case PHASE_REQUEST_SEND:   return "our admission proof to drain";
  case PHASE_RESPONSE_RECV:  return "its answer to our admission proof";
  case PHASE_TLS:            return "the TLS handshake to finish";
  default:                   return "its HELLO";
  }
}

struct candidate {
  int                               fd;          /* -1 for an unused candidate. */
  int                               phase;       /* PHASE_* */
  int                               dialed;      /* we dialed it, else the listener accepted it */
  int                               session;     /* ch->sessions index once TLS starts, else -1 */
  uint                              address;
  ushort                            auth;
  ushort                            proof_sz;
  long                              deadline;
  long                              admission_until;
  fd_failover_hello_t               local_hello;
  admission_offer_t                 offer;
  fd_failover_admission_challenge_t challenge;
  uchar                             transcript[ FD_FAILOVER_TRANSCRIPT_SZ ];
  uchar                             client_proof[ FD_FAILOVER_ADMISSION_ED25519_SIG_SZ ];
  fd_failover_hello_t               hello;
  ulong                             rx_used;
  ulong                             tx_used;
  ulong                             tx_sent;
};

/* Expensive TLS state only for admitted candidates. */
struct session {
  int               owner; /* the candidate index that holds this session, -1 when free */
  fd_failover_tls_t tls;
  uchar             rx[ FD_FAILOVER_FRAME_MAX ];
  uchar             tx[ FD_FAILOVER_FRAME_MAX ];
};

struct fd_failover_channel {
  /* Session */
  ulong                          magic;              /* FD_FAILOVER_CHANNEL_MAGIC once initialized */
  int                            dial_peer;          /* the session machine runs as the dialer */
  uint                           peer_addr;          /* the dial destination, zero when we do not dial */
  ushort                         peer_port;          /* the dial destination port */
  int                            listen_fd;          /* listening socket, -1 until it is open */
  int                            paired_idx;         /* the paired candidate, -1 while none is paired */
  ulong                          cursor;             /* the next unauthenticated candidate idx to service */

  /* Credentials */
  fd_failover_tls_ctx_t          tls_ctx;            /* TLS template every connection starts from */
  fd_failover_hello_t            self_hello;         /* the HELLO we send */
  fd_failover_hello_t            peer_hello;         /* the paired peer's HELLO, zero while unpaired */
  fd_failover_proof_signer_t     proof_signer;       /* signs our admission proofs in the sign tile */
  fd_sha512_t                    sha[ 1 ];           /* scratch hash for checking admission proofs */

  /* Connections */
  struct candidate               candidates[ FD_FAILOVER_CHANNEL_CANDIDATE_MAX ]; /* connections that are being admitted or paired */
  struct session                 sessions[ FD_FAILOVER_CHANNEL_SESSION_MAX ];     /* TLS state, only for the dialer and verified candidates */
  ulong                          live;               /* candidates with an open socket */
  uint                           known_addr;         /* the last address that authenticated, gets the ADMITTED slot ahead of admission */
  ushort                         known_auth;         /* auth scheme of that session */
  long                           known_until;        /* until when */

  /* Rate limits */
  fd_token_bucket_t              accept_bucket;      /* accept syscalls */
  fd_token_bucket_t              verify_bucket;      /* Ed25519 proof checks and signs, at most one per poll */
  int                            verify_budget;      /* proof checks left this poll */
  long                           refused_log_at;     /* when a refusal of an unproven peer is logged next */
  ulong                          refused_cnt;        /* refusals of unproven peers not logged since */

  /* Timers */
  fd_keepalive_t                 keepalive[ 1 ];     /* when the paired session last heard from the peer / pings it next */
  fd_rng_t                       rng[ 1 ];           /* spreads redials and KEEPALIVEs, not for secure RNG */
  long                           retry_at;           /* when the dialer dials again */
  long                           paired_at;          /* when the current session paired */
  long                           backoff;            /* the current dial backoff, doubles up to BACKOFF_MAX */

  /* The paired session */
  int                            expected_close;     /* RESULT was sent, peer may close normally */
  ulong                          generation;         /* identifies the current authenticated session */
};

FD_FN_CONST ulong fd_failover_channel_align    ( void ) { return alignof(fd_failover_channel_t); }
FD_FN_CONST ulong fd_failover_channel_footprint( void ) { return sizeof (fd_failover_channel_t); }

/* A bucket of burst tokens refilling at `rate` per second. */
static fd_token_bucket_t
token_bucket_new( ulong rate,
                  ulong burst ) {
  return (fd_token_bucket_t){ .rate=(float)rate/(float)FD_FAILOVER_NANOS_PER_SECOND, .burst=(float)burst, .balance=(float)burst };
}

void *
fd_failover_channel_new( void * shmem ) {
  if( !shmem || !fd_ulong_is_aligned( (ulong)shmem, fd_failover_channel_align() ) ) return NULL;
  fd_failover_channel_t * ch = shmem;

  /* Initialize the listening state. */
  fd_memset( ch, 0, sizeof(*ch) );
  ch->listen_fd  = -1;
  ch->paired_idx = -1;
  for( ulong i=0; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) { ch->candidates[i].fd = -1; ch->candidates[i].session = -1; }
  for( ulong i=0; i<FD_FAILOVER_CHANNEL_SESSION_MAX;   i++ )   ch->sessions[i].owner = -1;
  ch->backoff = FD_FAILOVER_CHANNEL_BACKOFF_MIN_NANOS;

  /* Rate limiting */
  ch->accept_bucket = token_bucket_new( FD_FAILOVER_ACCEPT_RATE, FD_FAILOVER_ACCEPT_BURST );
  ch->verify_bucket = token_bucket_new( FD_FAILOVER_VERIFY_RATE, FD_FAILOVER_VERIFY_BURST );

  /* Set up secure randomness */
  uint seed;
  FD_TEST( fd_rng_secure( &seed, sizeof(seed) ) );
  FD_TEST( fd_rng_join( fd_rng_new( ch->rng, seed, 0UL ) ) );
  FD_TEST( fd_sha512_join( fd_sha512_new( ch->sha ) ) );

  ch->magic = FD_FAILOVER_CHANNEL_MAGIC;
  return shmem;
}

fd_failover_channel_t *
fd_failover_channel_join( void * shmem ) {
  if( !shmem || !fd_ulong_is_aligned( (ulong)shmem, fd_failover_channel_align() ) ) return NULL;
  fd_failover_channel_t * ch = shmem;
  return ch->magic==FD_FAILOVER_CHANNEL_MAGIC ? ch : NULL;
}

/* Gives candidate idx a TLS session.  Returns 1 once it owns one,
   0 when every session is busy so the caller should try again later,
   and -1 when starting TLS failed. */
static int
acquire_session( fd_failover_channel_t * ch, ulong idx, int dial ) {
  struct candidate * c = &ch->candidates[idx];
  if( c->session!=-1 ) return 1;
  ulong lo = idx==OUTBOUND_IDX ? OUTBOUND_IDX   : OUTBOUND_IDX+1UL;
  ulong hi = idx==OUTBOUND_IDX ? OUTBOUND_IDX+1UL : FD_FAILOVER_CHANNEL_SESSION_MAX;
  for( ulong i=lo; i<hi; i++ ) {
    if( ch->sessions[i].owner!=-1 ) continue;
    if( fd_failover_tls_new( &ch->sessions[i].tls, &ch->tls_ctx, c->fd, dial ) ) return -1;
    ch->sessions[i].owner = (int)idx;
    c->session            = (int)i;
    return 1;
  }
  return 0;
}

static void
close_candidate( fd_failover_channel_t * ch, struct candidate * c ) {
  if( c->session!=-1 ) {
    fd_failover_tls_fini( &ch->sessions[ c->session ].tls );
    ch->sessions[ c->session ].owner = -1;
    c->session = -1;
  }
  /* Closing a candidate frees its slot. */
  if( c->fd!=-1 ) { close( c->fd ); c->fd = -1; ch->live--; }
  c->dialed   = 0;
  c->auth     = 0U;
  c->proof_sz = 0U;
  c->rx_used  = c->tx_used = c->tx_sent = 0UL;
}

/* Discards every candidate and the pairing. */
static void
discard( fd_failover_channel_t * ch ) {
  for( ulong i=0; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) close_candidate( ch, &ch->candidates[i] );
  ch->paired_idx = -1;
  fd_memset( &ch->peer_hello, 0, sizeof(ch->peer_hello) );
}

static int
want_dial( fd_failover_channel_t const * ch ) {
  return !!ch->peer_addr;
}

/* Resets an unpaired channel: drops any dial in flight and goes back
   to listening, or to an immediate redial when a dial address is set. */
static void
reset( fd_failover_channel_t * ch ) {
  if( ch->paired_idx>=0 ) return;
  for( ulong i=0; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) {
    if( ch->candidates[i].dialed ) {
      close_candidate( ch, &ch->candidates[i] );
    }
  }
  ch->dial_peer = want_dial( ch );
  ch->retry_at  = 0L;
}

void
fd_failover_channel_init_listener( fd_failover_channel_t * ch,
                                   uint                    address,
                                   ushort                  port ) {
  discard( ch );
  reset( ch );
  if( ch->listen_fd!=-1 ) return;
  ch->listen_fd = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0 );
  if( ch->listen_fd==-1 ) {
    FD_LOG_ERR(( "failover socket failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  int yes = 1;
  if( setsockopt( ch->listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes) ) ) {
    FD_LOG_ERR(( "failover setsockopt failed" ));
  }
  if( setsockopt( ch->listen_fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes) ) ) {
    FD_LOG_ERR(( "failover setsockopt(TCP_NODELAY) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  int defer = (int)(FD_FAILOVER_ADMISSION_START_NANOS/(long)FD_FAILOVER_NANOS_PER_SECOND);
  if( setsockopt( ch->listen_fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &defer, sizeof(defer) ) ) {
    FD_LOG_ERR(( "failover setsockopt(TCP_DEFER_ACCEPT) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  struct sockaddr_in addr = { .sin_family=AF_INET, .sin_port=fd_ushort_bswap( port ), .sin_addr.s_addr=address };
  if( bind( ch->listen_fd, fd_type_pun( &addr ), sizeof(addr) ) || listen( ch->listen_fd, FD_FAILOVER_LISTEN_BACKLOG ) ) {
    FD_LOG_ERR(( "could not listen on `" FD_IP4_ADDR_FMT ":%hu` (%i-%s)",
                 FD_IP4_ADDR_FMT_ARGS( address ), port, errno, fd_io_strerror( errno ) ));
  }
}

void
fd_failover_channel_init_dialer( fd_failover_channel_t * ch,
                                 uint                    address,
                                 ushort                  port ) {
  if( address==ch->peer_addr && port==ch->peer_port ) return;
  if( address && ch->paired_idx>=0 ) discard( ch );
  ch->peer_addr = address;
  ch->peer_port = port;
  if( address ) {
    ch->backoff = FD_FAILOVER_CHANNEL_BACKOFF_MIN_NANOS;
  }
  reset( ch );
}

int
fd_failover_channel_set_identity( fd_failover_channel_t *     ch,
                                  fd_tls_sign_t               signer,
                                  fd_failover_proof_signer_t  proof_signer,
                                  fd_failover_hello_t const * hello ) {
  if( !proof_signer.sign_fn || !signer.sign_fn || !fd_failover_version_supported( hello->version ) ) return -1;
  discard( ch );
  /* An identity change requires a fresh session. */
  ch->known_addr   = 0U;
  ch->known_auth   = 0U;
  ch->known_until  = 0L;
  ch->self_hello   = *hello;
  ch->proof_signer = proof_signer;
  return fd_failover_tls_ctx_init( &ch->tls_ctx, hello->staked_pubkey, signer );
}

void
fd_failover_channel_fini( fd_failover_channel_t * ch ) {
  discard( ch );
  if( ch->listen_fd!=-1 ) close( ch->listen_fd );
  ch->listen_fd = -1;
  fd_failover_tls_ctx_fini( &ch->tls_ctx );
}

void
fd_failover_channel_set_holds( fd_failover_channel_t * ch,
                               int                     holds ) {
  if( ch->self_hello.holds==(uchar)!!holds ) return;
  ch->self_hello.holds = (uchar)!!holds;
  for( ulong i=0UL; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ )
    if( (int)i!=ch->paired_idx ) close_candidate( ch, &ch->candidates[i] );
  if( ch->paired_idx<0 ) reset( ch );
}

/* Derive the session state from the socket state. */
FD_FN_PURE ulong
fd_failover_channel_state( fd_failover_channel_t const * ch ) {
  if( ch->paired_idx>=0 ) return FD_FAILOVER_SESSION_PAIRED;
  if( !ch->dial_peer    ) return FD_FAILOVER_SESSION_LISTENING;
  struct candidate const * c = &ch->candidates[OUTBOUND_IDX];
  if( c->fd==-1                 ) return FD_FAILOVER_SESSION_BACKOFF;
  if( c->phase==PHASE_CONNECT   ) return FD_FAILOVER_SESSION_DIALING;
  return FD_FAILOVER_SESSION_HELLO;
}

FD_FN_PURE int fd_failover_channel_listen_fd( fd_failover_channel_t const * ch ) { return ch->listen_fd; }

FD_FN_PURE int
fd_failover_channel_tx_pending( fd_failover_channel_t const * ch ) {
  if( ch->paired_idx<0 ) return 0;
  struct candidate const * c = &ch->candidates[ch->paired_idx];
  return !!c->tx_used || fd_tlsrec_sock_tx_pending( &ch->sessions[ c->session ].tls.sock );
}

FD_FN_PURE fd_failover_hello_t const *           fd_failover_channel_peer_hello( fd_failover_channel_t const * ch ) { return &ch->peer_hello; }
FD_FN_PURE ulong fd_failover_channel_generation( fd_failover_channel_t const * ch ) { return ch->generation; }
FD_FN_PURE long  fd_failover_channel_peer_heard_at( fd_failover_channel_t const * ch ) { return ch->paired_idx<0 ? 0L : ch->keepalive->ts_last_rx; }
FD_FN_PURE ushort fd_failover_channel_peer_auth( fd_failover_channel_t const * ch ) { return ch->paired_idx<0 ? (ushort)0 : ch->candidates[ ch->paired_idx ].auth; }

ushort
fd_failover_channel_listen_port( fd_failover_channel_t const * ch ) {
  if( FD_UNLIKELY( ch->listen_fd==-1 ) ) return (ushort)0;
  struct sockaddr_in addr;
  socklen_t          len = sizeof(addr);
  if( getsockname( ch->listen_fd, fd_type_pun( &addr ), &len ) ) FD_LOG_ERR(( "failover getsockname failed" ));
  return fd_ushort_bswap( addr.sin_port );
}

static void
drop( fd_failover_channel_t * ch,
      ulong                   idx,
      long                    now ) {
  struct candidate * c        = &ch->candidates[idx];
  int                paired   = ch->paired_idx==(int)idx;
  int                accepted = c->fd!=-1 && !c->dialed;
  close_candidate( ch, c );
  if( paired ) {
    ch->paired_idx = -1;
    fd_memset( &ch->peer_hello, 0, sizeof(ch->peer_hello) );
  }
  /* A candidate from the listener does not get a session until it pairs. */
  if( !paired && accepted ) return;
  /* After loss, use the current handoff address to choose listener or dialer. */
  if( paired && want_dial( ch )!=ch->dial_peer ) reset( ch );
  if( ch->dial_peer ) {
    /* Recompute backoff parameters */
    int  established = paired && now>=ch->paired_at && now-ch->paired_at>=FD_FAILOVER_CHANNEL_HELLO_TIMEOUT_NANOS;
    long jitter      = (long)fd_rng_ulong_roll( ch->rng, (ulong)FD_FAILOVER_CHANNEL_BACKOFF_MIN_NANOS );
    ch->retry_at = fd_long_sat_add( now, fd_long_sat_add( established ? 0L : ch->backoff, jitter ) );
    ch->backoff  = established ? FD_FAILOVER_CHANNEL_BACKOFF_MIN_NANOS
                               : fd_long_min( fd_long_sat_add( ch->backoff, ch->backoff ), FD_FAILOVER_CHANNEL_BACKOFF_MAX_NANOS );
  }
}

/* Same as drop, and if idx is the paired session we log why it ended. */
static void
lose( fd_failover_channel_t * ch,
      ulong                   idx,
      long                    now,
      char const *            why ) {
  if( ch->paired_idx==(int)idx ) {
    FD_LOG_WARNING(( "lost the failover session with `" FD_IP4_ADDR_FMT "`, %s",
                     FD_IP4_ADDR_FMT_ARGS( ch->candidates[idx].address ), why ));
  } else if( ch->candidates[idx].dialed ) {
    FD_LOG_WARNING(( "the handshake with the failover peer at `" FD_IP4_ADDR_FMT "` ended, %s",
                     FD_IP4_ADDR_FMT_ARGS( ch->candidates[idx].address ), why ));
  }
  drop( ch, idx, now );
}

void
fd_failover_channel_hangup( fd_failover_channel_t * ch,
                            long                    now ) {
  if( ch->paired_idx>=0 ) drop( ch, (ulong)ch->paired_idx, now );
  for( ulong i=0; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) if( ch->candidates[i].fd!=-1 ) drop( ch, i, now );
}

void
fd_failover_channel_protocol_error( fd_failover_channel_t * ch,
                                    long                    now ) {
  if( FD_LIKELY( ch->paired_idx>=0 ) ) {
    lose( ch, (ulong)ch->paired_idx, now, "it sent a message that breaks the protocol" );
  }
  fd_failover_channel_hangup( ch, now );
}

/* Admit at most one live inbound candidate per source address. */
static int
admit( fd_failover_channel_t const * ch,
       uint                          address ) {
  for( ulong i=ADMITTED_IDX; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ )
    if( ch->candidates[i].fd!=-1 && ch->candidates[i].address==address ) return 0;
  return 1;
}

static int
has_proof( struct candidate const * c ) {
  return c->phase==PHASE_REQUEST_RECV && c->rx_used==c->proof_sz;
}

static int
known_source( fd_failover_channel_t const * ch, uint address, long now ) {
  return address==ch->known_addr && fd_failover_auth_ok( ch->known_auth, ch->tls_ctx.min_auth ) && now<ch->known_until;
}

static void
remember_source( fd_failover_channel_t * ch, uint address, ushort auth, long now ) {
  ch->known_addr  = address;
  ch->known_auth  = auth;
  ch->known_until = fd_long_sat_add( now, FD_FAILOVER_CHANNEL_IDLE_NANOS );
}

static ulong
listen_slot( fd_failover_channel_t const * ch,
             uint                          address,
             long                          now ) {
  if( known_source( ch, address, now ) ) {
    return ch->candidates[ADMITTED_IDX].fd==-1 ? ADMITTED_IDX : FD_FAILOVER_CHANNEL_CANDIDATE_MAX;
  }
  for( ulong i=UNAUTHENTICATED_IDX; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) {
    if( ch->candidates[i].fd==-1 ) return i;
  }
  return FD_FAILOVER_CHANNEL_CANDIDATE_MAX;
}

static void
start( fd_failover_channel_t * ch,
       ulong                   idx,
       int                     fd,
       uint                    address,
       long                    now,
       int                     phase ) {
  struct candidate * c = &ch->candidates[idx];
  /* Inbound sockets do not acquire a TLS session until admission succeeds. */
  if( c->fd==-1 ) ch->live++;
  c->fd       = fd;
  c->address  = address;
  c->phase    = phase;
  c->dialed   = phase==PHASE_CONNECT;
  c->session  = -1;
  c->auth     = 0U;
  c->proof_sz = 0U;
  c->deadline = fd_long_sat_add( now, FD_FAILOVER_CHANNEL_HELLO_TIMEOUT_NANOS );
  c->admission_until = c->dialed ? c->deadline : fd_long_min( c->deadline, fd_long_sat_add( now, FD_FAILOVER_ADMISSION_START_NANOS ) );
  c->local_hello = ch->self_hello;
  c->rx_used     = c->tx_used = c->tx_sent = 0UL;
}

static void
accept_candidates( fd_failover_channel_t * ch,
                   long                    now,
                   int *                   busy ) {
  for( ulong n=0; n<FD_FAILOVER_ACCEPT_PER_POLL; n++ ) {
    if( !fd_token_bucket_consume( &ch->accept_bucket, 1.0f, now ) ) return;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    int       fd  = accept4( ch->listen_fd, fd_type_pun( &addr ), &len, SOCK_NONBLOCK|SOCK_CLOEXEC );
    if( fd==-1 ) return;
    *busy = 1;
    uint  address = addr.sin_addr.s_addr;
    ulong idx     = listen_slot( ch, address, now );
    if( ch->paired_idx>=0 || len!=sizeof(addr) || addr.sin_family!=AF_INET ||
        idx==FD_FAILOVER_CHANNEL_CANDIDATE_MAX || !admit( ch, address ) ) {
      close( fd );
      continue;
    }
    start( ch, idx, fd, address, now, PHASE_START_RECV );
  }
}

static int
flush( fd_failover_channel_t * ch,
       ulong                   idx,
       long                    now,
       int *                   busy ) {
  struct candidate * c = &ch->candidates[idx];
  struct session   * s = &ch->sessions[ c->session ];
  if( !c->tx_used ) {
    int rc = fd_tlsrec_sock_flush( &s->tls.sock, s->tls.fd );
    if( rc<0 ) { lose( ch, idx, now, "flushing TLS output failed" ); return -1; }
    return rc;
  }
  long n = fd_failover_tls_write( &s->tls, s->tx+c->tx_sent, c->tx_used-c->tx_sent );
  if( n<0L ) { lose( ch, idx, now, "writing to it failed" ); return -1; }
  if( !n ) return 1;
  *busy = 1;
  c->tx_sent += (ulong)n;
  if( c->tx_sent<c->tx_used ) return 1;
  c->tx_used = c->tx_sent = 0UL;
  return fd_tlsrec_sock_tx_pending( &s->tls.sock ) ? 1 : 0;
}

static int
decode( fd_failover_channel_t * ch,
        ulong                   idx,
        long                    now,
        int *                   busy,
        ushort *                type,
        uchar *                 payload,
        ulong *                 payload_sz ) {
  struct candidate * c   = &ch->candidates[idx];
  uchar *            rx  = ch->sessions[ c->session ].rx;
  uchar const *      data;
  ulong              frame_sz;
  int                err = fd_failover_wire_decode( rx, c->local_hello.version, c->rx_used, type, &data, payload_sz, &frame_sz );
  if( err==FD_FAILOVER_WIRE_ERR_AGAIN ) return 0;
  if( err ) { lose( ch, idx, now, "it sent a malformed frame" ); return -1; }
  fd_memcpy( payload, data, *payload_sz );
  memmove( rx, rx+frame_sz, c->rx_used-frame_sz );
  c->rx_used -= frame_sz;
  *busy = 1;
  return 1;
}

static char const *
hello_err_cstr( int err ) {
  switch( err ) {
  case HELLO_ERR_TLS_KEY:                return "the key TLS authenticated is not the failover identity";
  case HELLO_ERR_MISMATCH:               return "the HELLO inside TLS differs from the admitted HELLO";
  case FD_FAILOVER_HELLO_ERR_VERSION:    return "the failover protocol versions are incompatible";
  case FD_FAILOVER_HELLO_ERR_TLS_PARSE:  return "it sent a malformed TLS ClientHello";
  case FD_FAILOVER_HELLO_ERR_TLS_VER:    return "it did not offer TLS 1.3";
  case FD_FAILOVER_HELLO_ERR_TLS_SIG:    return "it offered no compatible TLS signature algorithm";
  case FD_FAILOVER_HELLO_ERR_STAKED:     return "the failover identity differs";
  case FD_FAILOVER_HELLO_ERR_SELF:       return "its boot id is ours, this machine dialed itself";
  case FD_FAILOVER_HELLO_ERR_BOTH_HOLD:  return "both machines run the identity";
  case FD_FAILOVER_HELLO_ERR_HOLDS:      return "it sent an unknown value";
  case FD_FAILOVER_HELLO_ERR_BOOT_ID:    return "the boot id is zero";
  case FD_FAILOVER_HELLO_ERR_MODE:       return "the consensus mode differs";
  case FD_FAILOVER_HELLO_ERR_PROOF:      return "its admission proof is not signed by the failover identity";
  default:                               return "unknown";
  }
}

static void
refuse_hello( fd_failover_channel_t * ch,
              struct candidate *      c,
              int                     err,
              long                    now ) {
  int proven = c->dialed || c->phase>=PHASE_TLS_START;
  if( !proven && now<ch->refused_log_at ) { ch->refused_cnt++; return; }
  char suppressed[ 96 ] = "";
  if( !proven && ch->refused_cnt )
    fd_cstr_printf( suppressed, sizeof(suppressed), NULL, ", suppressed %lu other unproven peer refusals", ch->refused_cnt );
  char const * why = hello_err_cstr( err );
  /* A min_auth above Ed25519 rules out versions as well. */
  if( err==FD_FAILOVER_HELLO_ERR_VERSION && ch->tls_ctx.min_auth>FD_FAILOVER_AUTH_ED25519 ) {
    why = "it offered no compatible failover protocol version with the authentication the failover in progress requires";
  }
  FD_LOG_WARNING(( "rejected the failover peer at `" FD_IP4_ADDR_FMT "`, %s%s",
                   FD_IP4_ADDR_FMT_ARGS( c->address ), why, suppressed ));
  if( !proven ) {
    ch->refused_cnt    = 0UL;
    ch->refused_log_at = fd_long_sat_add( now, FD_FAILOVER_LOG_INTERVAL_NANOS );
  }
}

static int
read_frame( fd_failover_channel_t * ch,
            ulong                   idx,
            long                    now,
            int *                   busy,
            ushort *                type,
            uchar *                 payload,
            ulong *                 payload_sz ) {
  struct candidate * c  = &ch->candidates[idx];
  struct session   * s  = &ch->sessions[ c->session ];
  int                rc = decode( ch, idx, now, busy, type, payload, payload_sz );
  if( rc ) return rc;
  ulong max = ch->paired_idx==(int)idx ? sizeof(s->rx) : FD_FAILOVER_FRAME_HDR_SZ+sizeof(fd_failover_hello_t);
  if( c->rx_used>=max ) { drop( ch, idx, now ); return -1; }
  long n = fd_failover_tls_read( &s->tls, s->rx+c->rx_used, max-c->rx_used );
  if( n<0L ) {
    if( ch->paired_idx==(int)idx && ch->expected_close && s->tls.peer_closed && !fd_failover_channel_tx_pending( ch ) ) {
      drop( ch, idx, now );
      return -1;
    }
    if( fd_tlsrec_conn_is_failed( &s->tls.conn ) ) {
      char why[ 192 ];
      fd_cstr_printf( why, sizeof(why), NULL, "TLS record rejected (%s)",
                      fd_tls_reason_cstr( s->tls.conn.hs.base.reason ) );
      lose( ch, idx, now, why );
    } else if( s->tls.peer_closed ) {
      if( ch->paired_idx==(int)idx ) {
        FD_LOG_NOTICE(( "the failover peer at `" FD_IP4_ADDR_FMT "` closed the session", FD_IP4_ADDR_FMT_ARGS( c->address ) ));
      } else if( c->dialed && c->phase==PHASE_HELLO ) {
        FD_LOG_WARNING(( "the failover peer at `" FD_IP4_ADDR_FMT "` closed the connection before answering our HELLO",
                         FD_IP4_ADDR_FMT_ARGS( c->address ) ));
      }
      drop( ch, idx, now );
    } else {
      lose( ch, idx, now, "the connection closed" );
    }
    return -1;
  }
  if( n>0L ) { c->rx_used += (ulong)n; *busy = 1; }
  return decode( ch, idx, now, busy, type, payload, payload_sz );
}

/* Return one to continue this poll, zero to stop after a wait or failure. */
static int
connect_candidate( fd_failover_channel_t * ch,
                   ulong                   idx,
                   long                    now ) {
  struct candidate * c = &ch->candidates[idx];
  struct sockaddr_in addr = {
    .sin_family=AF_INET,
    .sin_port=fd_ushort_bswap( ch->peer_port ),
    .sin_addr.s_addr=ch->peer_addr
  };
  if( connect( c->fd, fd_type_pun( &addr ), sizeof(addr) ) && errno!=EISCONN ) {
    if( errno==EINPROGRESS || errno==EALREADY || errno==EINTR ) return 0; /* TCP is still connecting. */
    FD_LOG_WARNING(( "could not connect to the failover peer at `" FD_IP4_ADDR_FMT ":%hu` (%i-%s)",
                     FD_IP4_ADDR_FMT_ARGS( ch->peer_addr ), ch->peer_port, errno, fd_io_strerror( errno ) ));
    drop( ch, idx, now );
    return 0;
  }

  /* Only operator-initiated outbound work prepares a TLS key share here. */
  admission_offer_t * offer = &c->offer;
  ulong hello_sz = sizeof(offer->client_hello);
  if( acquire_session( ch, idx, 1 )<=0 ) {
    drop( ch, idx, now );
    return 0;
  }

  if( fd_failover_tls_client_hello( &ch->sessions[ c->session ].tls, offer->client_hello, &hello_sz ) ||
      hello_sz>sizeof(offer->client_hello) ) {
    drop( ch, idx, now );
    return 0;
  }

  offer->start = (fd_failover_admission_start_t){
    .magic=FD_FAILOVER_ADMISSION_MAGIC,
    .hello=c->local_hello,
    .client_hello_sz=(ushort)hello_sz
  };
  offer->start.hello.version = FD_FAILOVER_ADMISSION_VERSION_DEFAULT;
  if( !fd_rng_secure( offer->start.nonce, sizeof(offer->start.nonce) ) ) {
    drop( ch, idx, now );
    return 0;
  }
  c->tx_used = sizeof(offer->start)+hello_sz;
  c->phase = PHASE_START_SEND;
  return 1;
}

static int
handshake_candidate( fd_failover_channel_t * ch,
                     ulong                   idx,
                     long                    now,
                     int *                   busy ) {
  struct candidate * c = &ch->candidates[idx];
  struct session   * s = &ch->sessions[ c->session ];
  int rc = fd_failover_tls_handshake( &s->tls );
  if( rc<0 ) {
    uint reason = s->tls.conn.hs.base.reason;
    FD_LOG_WARNING(( "TLS handshake with `" FD_IP4_ADDR_FMT "` failed (%s)",
                     FD_IP4_ADDR_FMT_ARGS( c->address ), reason ? fd_tls_reason_cstr( reason ) : "connection closed or socket error" ));
    drop( ch, idx, now );
    return 0;
  }
  if( !rc ) return 0; /* Keep waiting for TLS. */
  *busy = 1;

  /* TLS authenticated a key, send the HELLO! */
  c->phase = PHASE_HELLO;
  if( c->dialed ) {
    c->tx_used = fd_failover_wire_encode( s->tx, c->local_hello.version, FD_FAILOVER_MSG_HELLO,
                                          (uchar const *)&c->local_hello, sizeof(c->local_hello) );
  }
  return 1;
}

static int
read_candidate_hello( fd_failover_channel_t * ch,
                      ulong                   idx,
                      long                    now,
                      int *                   busy,
                      uchar *                 payload ) {
  struct candidate * c = &ch->candidates[idx];
  ushort type;
  ulong  sz;
  if( read_frame( ch, idx, now, busy, &type, payload, &sz )<=0 ) return 0;
  if( type!=FD_FAILOVER_MSG_HELLO || sz!=sizeof(c->hello) ) {
    FD_LOG_WARNING(( "rejected failover HELLO from `" FD_IP4_ADDR_FMT "`", FD_IP4_ADDR_FMT_ARGS( c->address ) ));
    drop( ch, idx, now );
    return 0;
  }

  /* HELLO and TLS must match admission. */
  int err;
  if( !fd_failover_auth_ok( c->auth, ch->tls_ctx.min_auth ) ) err = FD_FAILOVER_HELLO_ERR_VERSION;
  else if( !fd_memeq( payload, &c->hello, sizeof(c->hello) ) ) err = HELLO_ERR_MISMATCH;
  else if( !fd_memeq( c->hello.staked_pubkey, ch->sessions[ c->session ].tls.peer_pubkey, 32UL ) ) err = HELLO_ERR_TLS_KEY;
  else err = fd_failover_hello_check( &c->local_hello, &c->hello );
  if( err!=FD_FAILOVER_HELLO_OK ) {
    refuse_hello( ch, c, err, now );
    drop( ch, idx, now );
    return 0;
  }

  /* The peer is authenticated. */
  c->phase = PHASE_READY;
  if( !c->dialed ) {
    c->tx_used = fd_failover_wire_encode( ch->sessions[ c->session ].tx, c->local_hello.version, FD_FAILOVER_MSG_HELLO,
                                          (uchar const *)&c->local_hello, sizeof(c->local_hello) );
    if( flush( ch, idx, now, busy )!=0 ) return 0; /* Remain READY until output drains, unless the write fails. */
  }
  return 1;
}

static void
pair_candidate( fd_failover_channel_t * ch,
                ulong                   idx,
                long                    now,
                int *                   busy ) {
  struct candidate * c = &ch->candidates[idx];
  /* The first session that authenticates wins. */
  for( ulong i=0; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) if( i!=idx ) close_candidate( ch, &ch->candidates[i] );

  if( !c->dialed ) ch->dial_peer = 0;

  ch->paired_idx = (int)idx;
  ch->sessions[ c->session ].tls.paired = 1;
  ch->peer_hello = c->hello;
  ch->generation++;
  remember_source( ch, c->address, c->auth, now );

  fd_keepalive_init( ch->keepalive, ch->rng, FD_FAILOVER_CHANNEL_KEEPALIVE_NANOS, FD_FAILOVER_CHANNEL_IDLE_NANOS, now );
  fd_keepalive_rx(   ch->keepalive, now );
  ch->paired_at      = now;
  ch->expected_close = 0;
  *busy = 1;

  FD_LOG_NOTICE(( "paired with the failover peer at `" FD_IP4_ADDR_FMT "` via %s, protocol v%hu, %s, boot id %016lx",
                  FD_IP4_ADDR_FMT_ARGS( c->address ), c->dialed ? "outbound dial" : "listener",
                  c->hello.version, c->hello.holds ? "it runs the identity" : "it does not run the identity", c->hello.boot_id ));
}

static int
read_admission( struct candidate * c, void * buf, ulong buf_sz, ulong goal, int * busy ) {
  if( FD_UNLIKELY( goal>buf_sz || goal>FD_FAILOVER_ADMISSION_MAX || c->rx_used>goal ) ) return -1;
  if( c->rx_used==goal ) return 1;
  long n = recv( c->fd, (uchar *)buf+c->rx_used, goal-c->rx_used, MSG_DONTWAIT|MSG_NOSIGNAL );
  if( n<0L ) return ( errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR ) ? 0 : -1;
  if( !n )   return -1;

  c->rx_used += (ulong)n;
  *busy = 1;
  return c->rx_used==goal;
}

static int
write_admission( fd_failover_channel_t * ch, struct candidate * c, int * busy ) {
  void const * buf;
  ulong        buf_sz;
  switch( c->phase ) {
  case PHASE_START_SEND:     buf = &c->offer;       buf_sz = sizeof(c->offer);        break;
  case PHASE_CHALLENGE_SEND: buf = &c->challenge;   buf_sz = sizeof(c->challenge);    break;
  case PHASE_REQUEST_SEND:   buf = c->client_proof; buf_sz = sizeof(c->client_proof); break;
  case PHASE_RESPONSE_SEND:
    if( FD_UNLIKELY( (ulong)c->session>=FD_FAILOVER_CHANNEL_SESSION_MAX ) ) return -1;
    buf    = ch->sessions[ c->session ].tx;
    buf_sz = sizeof(ch->sessions[ c->session ].tx);
    break;
  default: return -1;
  }
  if( FD_UNLIKELY( c->tx_used>buf_sz || c->tx_used>FD_FAILOVER_ADMISSION_MAX || c->tx_sent>=c->tx_used ) ) return -1;
  long n = send( c->fd, (uchar const *)buf+c->tx_sent, c->tx_used-c->tx_sent, MSG_DONTWAIT|MSG_NOSIGNAL );
  if( n<0L ) return ( errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR ) ? 0 : -1;
  if( !n )   return -1;
  c->tx_sent += (ulong)n;
  *busy = 1;
  if( c->tx_sent<c->tx_used ) return 0;
  c->tx_sent = c->tx_used = 0UL;
  return 1;
}

static int
select_admission( struct candidate * c, ushort version, ushort min_auth ) {
  fd_failover_version_t const * spec = fd_failover_version_query( version );
  if( !spec || !fd_failover_auth_ok( spec->auth, min_auth ) ) return 0;
  ulong proof_sz = fd_failover_proof_sz( spec->auth );
  if( !proof_sz || proof_sz>sizeof(c->client_proof) || sizeof(ushort)+proof_sz>=FD_FAILOVER_ADMISSION_MAX ) return 0;
  c->auth                = spec->auth;
  c->proof_sz            = (ushort)proof_sz;
  c->local_hello.version = version;
  return 1;
}

static int
verify_admission_proof( fd_failover_channel_t * ch, struct candidate * c, int server, uchar const * sig ) {
  if( c->auth!=FD_FAILOVER_AUTH_ED25519 ) return 0;
  uchar msg[ FD_KEYGUARD_FAILOVER_PROOF_SZ ];
  fd_failover_proof_msg( msg, server, c->transcript );
  return fd_ed25519_verify( msg, sizeof(msg), sig, c->local_hello.staked_pubkey, ch->sha )==FD_ED25519_SUCCESS;
}

static int
sign_admission_proof( fd_failover_channel_t * ch, struct candidate * c, int server, uchar * sig ) {
  if( c->auth!=FD_FAILOVER_AUTH_ED25519 ) return 0;
  uchar msg[ FD_KEYGUARD_FAILOVER_PROOF_SZ ];
  fd_failover_proof_msg( msg, server, c->transcript );
  ch->proof_signer.sign_fn( ch->proof_signer.ctx, sig, msg );
  return fd_ed25519_verify( msg, sizeof(msg), sig, c->local_hello.staked_pubkey, ch->sha )==FD_ED25519_SUCCESS;
}

/* One Ed25519 operation per poll, within the global rate. */
static int
verify_credit( fd_failover_channel_t * ch, long now ) {
  if( !ch->verify_budget || !fd_token_bucket_consume( &ch->verify_bucket, 1.0f, now ) ) return 0;
  ch->verify_budget--;
  return 1;
}

/* Service the candidate admission state machine. */
static void
service_admission( fd_failover_channel_t * ch, ulong idx, long now, int * busy ) {
  struct candidate * c = &ch->candidates[idx];
  admission_offer_t * offer = &c->offer;
  int          rc        = 1;
  int          hello_err = FD_FAILOVER_HELLO_OK;
  char const * why       = NULL;
  switch( c->phase ) {
  case PHASE_START_SEND:
  case PHASE_CHALLENGE_SEND:
  case PHASE_REQUEST_SEND:
  case PHASE_RESPONSE_SEND:
    rc = write_admission( ch, c, busy );
    if( rc<0 ) break;
    if( !rc ) return;
    c->rx_used = 0UL;
    if( c->phase==PHASE_START_SEND ) {
      c->phase = PHASE_CHALLENGE_RECV;
    }
    else if( c->phase==PHASE_CHALLENGE_SEND ) {
      c->admission_until = fd_long_min( c->deadline, fd_long_sat_add( now, FD_FAILOVER_ADMISSION_PROOF_NANOS ) );
      c->phase = PHASE_REQUEST_RECV;
    }
    else if( c->phase==PHASE_REQUEST_SEND ) {
      c->phase = PHASE_RESPONSE_RECV;
    }
    else {
      c->phase = PHASE_TLS;
    }
    return;
  case PHASE_START_RECV: {
    /* Read only the fixed header until its length is checked. */
    ulong goal = c->rx_used<sizeof(offer->start) ? sizeof(offer->start) : sizeof(offer->start)+offer->start.client_hello_sz;
    rc = read_admission( c, offer, sizeof(*offer), goal, busy );
    if( rc<0 ) break;
    if( !rc ) return;
    if( goal==sizeof(offer->start) ) {
      if( offer->start.magic!=FD_FAILOVER_ADMISSION_MAGIC ) break;
      hello_err = offer->start.client_hello_sz<=sizeof(fd_tlsrec_hdr_t) || offer->start.client_hello_sz>sizeof(offer->client_hello)
                ? FD_FAILOVER_HELLO_ERR_TLS_PARSE
                : fd_failover_start_hello_check( &c->local_hello, &offer->start.hello );
      if( hello_err ) break;
      return;
    }
    ushort version;
    hello_err = fd_failover_tls_negotiate( &ch->tls_ctx, offer->client_hello, offer->start.client_hello_sz, &version );
    if( hello_err ) break;
    if( !select_admission( c, version, ch->tls_ctx.min_auth ) ) { hello_err = FD_FAILOVER_HELLO_ERR_VERSION; break; }
    c->hello = offer->start.hello;
    c->hello.version = version;
    c->challenge = (fd_failover_admission_challenge_t){ .magic=FD_FAILOVER_ADMISSION_MAGIC, .hello=c->local_hello };
    if( !fd_rng_secure( c->challenge.nonce, sizeof(c->challenge.nonce) ) ) break;
    fd_failover_admission_hash( &offer->start, offer->client_hello, &c->challenge, c->transcript );
    c->tx_used = sizeof(c->challenge);
    c->rx_used = 0UL;
    c->admission_until = fd_long_min( c->deadline, fd_long_sat_add( now, FD_FAILOVER_ADMISSION_START_NANOS ) );
    c->phase = PHASE_CHALLENGE_SEND;
    return;
  }
  case PHASE_CHALLENGE_RECV: {
    rc = read_admission( c, &c->challenge, sizeof(c->challenge), sizeof(c->challenge), busy );
    if( rc<0 ) break;
    if( !rc ) return;
    if( c->challenge.magic!=FD_FAILOVER_ADMISSION_MAGIC ) break;
    ushort version = c->challenge.hello.version;
    if( fd_failover_tls_select( &ch->sessions[ c->session ].tls, version ) ) {
      why = "it selected a session version we did not offer";
      break;
    }
    if( !select_admission( c, version, ch->tls_ctx.min_auth ) ) { hello_err = FD_FAILOVER_HELLO_ERR_VERSION; break; }
    hello_err = fd_failover_hello_check( &c->local_hello, &c->challenge.hello );
    if( hello_err ) break;
    c->hello = c->challenge.hello;
    fd_failover_admission_hash( &offer->start, offer->client_hello, &c->challenge, c->transcript );
    c->rx_used = 0UL;
    c->phase = PHASE_REQUEST_SIGN;
    *busy = 1;
    return;
  }
  case PHASE_REQUEST_SIGN:
    if( !verify_credit( ch, now ) ) return;
    if( !sign_admission_proof( ch, c, 0, c->client_proof ) ) { why = "this machine could not sign the admission proof"; break; }
    c->tx_used = c->proof_sz;
    c->phase = PHASE_REQUEST_SEND;
    *busy = 1;
    return;
  case PHASE_RESPONSE_RECV: {
    struct session * session = &ch->sessions[ c->session ];
    ulong header_sz = sizeof(ushort)+c->proof_sz;
    if( c->rx_used<header_sz ) {
      rc = read_admission( c, session->rx, sizeof(session->rx), header_sz, busy );
      if( rc<0 ) break;
      if( !rc ) return;
    }
    ushort flight_sz = FD_LOAD( ushort, session->rx );
    if( !flight_sz || flight_sz>FD_FAILOVER_ADMISSION_MAX-header_sz ) break;
    rc = read_admission( c, session->rx, sizeof(session->rx), header_sz+flight_sz, busy );
    if( rc<0 ) break;
    if( !rc || !verify_credit( ch, now ) ) return;
    uchar const * flight = session->rx+header_sz;
    fd_failover_response_hash( c->transcript, c->client_proof, c->proof_sz, flight, flight_sz, c->transcript );
    if( !verify_admission_proof( ch, c, 1, session->rx+sizeof(ushort) ) ) {
      hello_err = FD_FAILOVER_HELLO_ERR_PROOF;
      break;
    }
    if( fd_failover_tls_accept_flight( &session->tls, flight, flight_sz ) ) { why = "its TLS server flight was rejected"; break; }
    c->phase = PHASE_TLS;
    c->rx_used = 0UL;
    *busy = 1;
    return;
  }
  case PHASE_REQUEST_RECV:
    rc = read_admission( c, c->client_proof, sizeof(c->client_proof), c->proof_sz, busy );
    if( rc<0 ) break;
    if( !rc || !verify_credit( ch, now ) ) return;
    if( !verify_admission_proof( ch, c, 0, c->client_proof ) ) {
      hello_err = FD_FAILOVER_HELLO_ERR_PROOF;
      break;
    }
    c->rx_used         = 0UL;
    c->admission_until = c->deadline;
    c->phase           = PHASE_TLS_START;
    *busy = 1;
    return;
  case PHASE_RESPONSE_SIGN: {
    if( !verify_credit( ch, now ) ) return;
    if( !sign_admission_proof( ch, c, 1, ch->sessions[ c->session ].tx+sizeof(ushort) ) ) break;
    c->phase = PHASE_RESPONSE_SEND;
    *busy = 1;
    return;
  }
  case PHASE_TLS_START: {
    int got = acquire_session( ch, idx, 0 );
    if( !got ) return;
    if( got<0 ) break;
    struct session * s = &ch->sessions[ c->session ];
    if( fd_failover_tls_select( &s->tls, c->local_hello.version ) ) break;
    if( fd_failover_tls_accept_flight( &s->tls, offer->client_hello, offer->start.client_hello_sz ) ) break;
    ulong header_sz = sizeof(ushort)+c->proof_sz;
    ulong flight_sz = s->tls.sock.tx_sz;
    if( !flight_sz || flight_sz>FD_FAILOVER_ADMISSION_MAX-header_sz ) break;
    fd_failover_response_hash( c->transcript, c->client_proof, c->proof_sz, s->tls.sock.tx_buf, (ushort)flight_sz, c->transcript );
    FD_STORE( ushort, s->tx, (ushort)flight_sz );
    fd_memcpy( s->tx+header_sz, s->tls.sock.tx_buf, flight_sz );
    c->tx_used = header_sz+flight_sz;
    s->tls.sock.tx_off = s->tls.sock.tx_sz = 0UL;
    c->phase = PHASE_RESPONSE_SIGN;
    *busy = 1;
    return;
  }
  default:
    break;
  }
  if( hello_err ) {
    refuse_hello( ch, c, hello_err, now );
  } else if( c->dialed ) {
    if( why ) {
      FD_LOG_WARNING(( "the failover peer at `" FD_IP4_ADDR_FMT "` did not complete admission, %s", FD_IP4_ADDR_FMT_ARGS( c->address ), why ));
    } else if( rc<0 ) {
      FD_LOG_WARNING(( "the failover peer at `" FD_IP4_ADDR_FMT "` did not complete admission, the connection closed or failed while we waited for %s",
                       FD_IP4_ADDR_FMT_ARGS( c->address ), awaited_cstr( c->phase ) ));
    } else {
      FD_LOG_WARNING(( "the failover peer at `" FD_IP4_ADDR_FMT "` did not complete admission, it sent an invalid message while we waited for %s",
                       FD_IP4_ADDR_FMT_ARGS( c->address ), awaited_cstr( c->phase ) ));
    }
  }
  drop( ch, idx, now );
}

/* Drive the candidate lifecycle state machine. */
static void
service_candidate( fd_failover_channel_t * ch,
                   ulong                   idx,
                   long                    now,
                   int *                   busy,
                   uchar *                 payload ) {
  struct candidate * c = &ch->candidates[idx];
  if( c->phase==PHASE_CONNECT ) {
    if( connect_candidate( ch, idx, now ) ) *busy = 1;
    return;
  }
  if( c->phase<PHASE_TLS ) {
    service_admission( ch, idx, now, busy );
    return;
  }
  if( c->phase==PHASE_TLS ) {
    if( !handshake_candidate( ch, idx, now, busy ) ) {
      return;
    }
  }
  if( flush( ch, idx, now, busy )!=0 ) return;
  if( c->phase==PHASE_HELLO ) {
    if( !read_candidate_hello( ch, idx, now, busy, payload ) ) {
      return;
    }
  }
  if( c->phase==PHASE_READY && !c->tx_used ) {
    pair_candidate( ch, idx, now, busy );
  }
}

/* The paired session went silent. */
static int
silent( fd_failover_channel_t const * ch, long now ) {
  long last_rx = ch->keepalive->ts_last_rx;
  return now>=last_rx && now-last_rx>FD_FAILOVER_CHANNEL_IDLE_NANOS;
}

/* Services the paired session.  Returns 1 when a post-HELLO frame was delivered. */
static int
service_paired( fd_failover_channel_t * ch,
                long                    now,
                int *                   busy,
                ushort *                type,
                uchar *                 payload,
                ulong *                 payload_sz ) {
  ulong idx = (ulong)ch->paired_idx;
  int delivered = 0;
  int flushed   = flush( ch, idx, now, busy );
  if( !flushed ) {
    int rc = read_frame( ch, idx, now, busy, type, payload, payload_sz );
    if( rc>0 ) {
      if( *type==FD_FAILOVER_MSG_HELLO ) {
        lose( ch, idx, now, "it sent a second HELLO" );
      }
      else {
        fd_keepalive_rx( ch->keepalive, now );
        remember_source( ch, ch->candidates[idx].address, ch->candidates[idx].auth, now );
        delivered = *type!=FD_FAILOVER_MSG_KEEPALIVE;
      }
    } else if( !rc && silent( ch, now ) ) {
      lose( ch, idx, now, "it was idle past its deadline" );
    }
  }
  if( flushed>0 && silent( ch, now ) ) {
    lose( ch, idx, now, "it stopped making progress" );
  }
  if( ch->paired_idx>=0 &&
      !fd_failover_channel_tx_pending( ch ) &&
       fd_keepalive_should_tx( ch->keepalive, now ) )
  {
    if( !fd_failover_channel_send( ch, now, FD_FAILOVER_MSG_KEEPALIVE, NULL, 0UL ) ) {
      fd_keepalive_tx( ch->keepalive, ch->rng, now );
      *busy = 1;
    }
  }
  return delivered && ch->paired_idx>=0;
}

static void
dial( fd_failover_channel_t * ch,
      long                    now,
      int *                   busy ) {
  if( !ch->dial_peer || !ch->peer_addr || ch->candidates[OUTBOUND_IDX].fd!=-1 || now<ch->retry_at ) {
    return;
  }

  *busy = 1;
  int fd  = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0 );
  if( fd==-1 ) {
    drop( ch, OUTBOUND_IDX, now );
    return;
  }

  int yes = 1;
  if( setsockopt( fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes) ) ) {
    close( fd );
    drop( ch, OUTBOUND_IDX, now );
    return;
  }

  start( ch, OUTBOUND_IDX, fd, ch->peer_addr, now, PHASE_CONNECT );
}

/* Dials again on the next poll without backoff. */
static void
redial_now( fd_failover_channel_t * ch ) {
  ch->backoff  = FD_FAILOVER_CHANNEL_BACKOFF_MIN_NANOS;
  ch->retry_at = 0L;
}

/* Sets the weakest auth scheme the channel accepts and closes the
   session and the candidates below it. */
static void
enforce_min_auth( fd_failover_channel_t * ch,
                  ushort                  min_auth,
                  long                    now,
                  int *                   busy ) {
  int changed = min_auth!=ch->tls_ctx.min_auth;
  ch->tls_ctx.min_auth = min_auth;

  if( FD_UNLIKELY( ch->paired_idx>=0 && !fd_failover_auth_ok( ch->candidates[ ch->paired_idx ].auth, min_auth ) ) ) {
    lose( ch, (ulong)ch->paired_idx, now, "its authentication is weaker than the failover in progress requires" );
    fd_failover_channel_hangup( ch, now );
    if( changed ) redial_now( ch );
    *busy = 1;
  }

  /* Admission holds new candidates to min_auth, only a change leaves some below it. */
  if( FD_LIKELY( !changed || ch->live <= (ulong)( ch->paired_idx>=0 ) ) ) return;
  for( ulong i=0; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) {
    struct candidate * c = &ch->candidates[i];
    if( c->fd==-1 || (int)i==ch->paired_idx ) continue;
    int picked = c->auth || c->phase>=PHASE_TLS;                  /* admission picked its auth scheme */
    int weak   = picked && !fd_failover_auth_ok( c->auth, min_auth );
    int stale  = c->dialed && c->phase>PHASE_CONNECT && !c->auth; /* we offered for another min_auth */
    if( FD_LIKELY( !weak && !stale ) ) continue;
    if( c->dialed ) { close_candidate( ch, c ); redial_now( ch ); }
    else            drop( ch, i, now );
    *busy = 1;
  }
}

int
fd_failover_channel_poll( fd_failover_channel_t * ch,
                          long                    now,
                          ushort                  min_auth,
                          int *                   busy,
                          ushort *                type,
                          uchar *                 payload,
                          ulong *                 payload_sz ) {
  ch->verify_budget = 1;
  enforce_min_auth( ch, min_auth, now, busy );
  if( ch->paired_idx>=0 && service_paired( ch, now, busy, type, payload, payload_sz ) ) return 1;

  /* Expire every slot each poll, independently of round-robin service. */
  if( ch->live > (ulong)( ch->paired_idx>=0 ) ) {
    for( ulong i=0; i<FD_FAILOVER_CHANNEL_CANDIDATE_MAX; i++ ) {
      struct candidate * c = &ch->candidates[i];
      if( c->fd!=-1 && (int)i!=ch->paired_idx && ( now>=c->deadline || now>=c->admission_until ) ) {
        int  dialed  = c->dialed;
        int  phase   = c->phase;
        uint address = c->address;
        drop( ch, i, now );
        *busy = 1;
        if( dialed ) {
          long tenths = ch->retry_at>now ? (ch->retry_at-now)/((long)FD_FAILOVER_NANOS_PER_SECOND/10L) : 0L;
          FD_LOG_WARNING(( "the failover peer at `" FD_IP4_ADDR_FMT "` did not finish the handshake within %ld s, it was still waiting for %s, retrying in %ld.%ld s",
                           FD_IP4_ADDR_FMT_ARGS( address ), FD_FAILOVER_CHANNEL_HELLO_TIMEOUT_NANOS/(long)FD_FAILOVER_NANOS_PER_SECOND,
                           awaited_cstr( phase ), tenths/10L, tenths%10L ));
        }
      }
    }
  }

  if( FD_UNLIKELY( !ch->tls_ctx.ready ) || ch->paired_idx>=0 ) {
    return 0;
  }
  dial( ch, now, busy );

  ulong serviced = 0UL;
  for( ulong idx=0UL; idx<UNAUTHENTICATED_IDX; idx++ ) {
    if( ch->candidates[idx].fd==-1 ) continue;
    service_candidate( ch, idx, now, busy, payload );
    serviced++;
    if( ch->paired_idx>=0 ) return 0;
  }

  /* Round-robin the shared pool. */
  ulong reserved = (ulong)( ch->candidates[OUTBOUND_IDX].fd!=-1 ) + (ulong)( ch->candidates[ADMITTED_IDX].fd!=-1 );
  for( ulong n=0UL; ch->live>reserved && n<FD_FAILOVER_CHANNEL_CANDIDATE_MAX-UNAUTHENTICATED_IDX && serviced<FD_FAILOVER_SERVICE_PER_POLL; n++ ) {
    ulong idx = UNAUTHENTICATED_IDX+ch->cursor;
    ch->cursor = (ch->cursor+1UL)%(FD_FAILOVER_CHANNEL_CANDIDATE_MAX-UNAUTHENTICATED_IDX);
    if( ch->candidates[idx].fd==-1 ) continue;
    if( has_proof( &ch->candidates[idx] ) && !ch->verify_budget ) continue;

    service_candidate( ch, idx, now, busy, payload );
    serviced++;
    if( ch->paired_idx>=0 ) {
      return 0;
    }
  }
  if( ch->listen_fd!=-1 ) {
    accept_candidates( ch, now, busy );
  }
  return 0;
}

int
fd_failover_channel_send( fd_failover_channel_t * ch,
                          long                    now,
                          ushort                  type,
                          uchar const *           payload,
                          ulong                   sz ) {
  if( ch->paired_idx<0 ) return -1;

  ulong              idx = (ulong)ch->paired_idx;
  struct candidate * c   = &ch->candidates[idx];

  if( c->tx_used ) return -1;
  c->tx_used = fd_failover_wire_encode( ch->sessions[ c->session ].tx, c->local_hello.version, type, payload, sz );
  if( !c->tx_used ) {
    lose( ch, idx, now, "we could not encode a frame for it" );
    return -1;
  }

  int busy = 0;
  int rc   = flush( ch, idx, now, &busy )<0 ? -1 : 0;
  if( !rc && type==FD_FAILOVER_MSG_HANDOFF_RESULT ) {
    ch->expected_close = 1;
  }
  return rc;
}
