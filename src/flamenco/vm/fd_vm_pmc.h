#ifndef HEADER_fd_src_flamenco_vm_fd_vm_pmc_h
#define HEADER_fd_src_flamenco_vm_fd_vm_pmc_h

/* Experiment: per-thread user-mode PMU counts around top-level
   fd_vm_exec calls.  FD_VM_PMC="cfg,cfg,..." (or the contents of
   /tmp/fd_vm_pmc) lists up to FD_VM_PMC_MAX raw (PERF_TYPE_RAW) event
   configs, opened as one pinned group on the calling thread.  x86 reads
   them with rdpmc, other targets with one group read().  Cumulative
   totals are logged every 16 calls; the last line per thread is the
   result. */

#include "../../util/fd_util_base.h"
#include "../../util/log/fd_log.h"
#include <linux/perf_event.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

long syscall( long, ... ); /* glibc declares it only under _DEFAULT_SOURCE */

#define FD_VM_PMC_MAX 5

static FD_TL int                             fd_vm_pmc_state; /* 0 uninit, 1 on, -1 off */
static FD_TL int                             fd_vm_pmc_cnt;
static FD_TL ulong                           fd_vm_pmc_depth;
static FD_TL ulong                           fd_vm_pmc_calls;
static FD_TL ulong                           fd_vm_pmc_cfg  [ FD_VM_PMC_MAX ];
static FD_TL ulong                           fd_vm_pmc_start[ FD_VM_PMC_MAX ];
static FD_TL ulong                           fd_vm_pmc_acc  [ FD_VM_PMC_MAX ];
static FD_TL struct perf_event_mmap_page *   fd_vm_pmc_pg   [ FD_VM_PMC_MAX ];
static FD_TL int                             fd_vm_pmc_lead;

#if defined(__x86_64__)
static inline ulong
fd_vm_pmc_read( struct perf_event_mmap_page * pc ) {
  uint  seq;
  ulong v;
  do {
    seq = pc->lock;
    FD_COMPILER_MFENCE();
    uint  idx = pc->index;
    ulong raw = 0UL;
    if( FD_LIKELY( idx ) ) {
      uint lo, hi;
      __asm__ volatile( "rdpmc" : "=a"(lo), "=d"(hi) : "c"(idx-1U) );
      int w = (int)pc->pmc_width;
      raw = (ulong)( ( (long)( ( ((ulong)hi<<32) | lo ) << (64-w) ) ) >> (64-w) );
    }
    v = (ulong)pc->offset + raw;
    FD_COMPILER_MFENCE();
  } while( FD_UNLIKELY( pc->lock!=seq ) );
  return v;
}

static inline void
fd_vm_pmc_read_all( ulong * out ) {
  for( int i=0; i<fd_vm_pmc_cnt; i++ ) out[ i ] = fd_vm_pmc_read( fd_vm_pmc_pg[ i ] );
}
#else
static inline void
fd_vm_pmc_read_all( ulong * out ) {
  ulong buf[ 1+FD_VM_PMC_MAX ];
  if( FD_UNLIKELY( read( fd_vm_pmc_lead, buf, sizeof(buf) )<(long)( (ulong)(1+fd_vm_pmc_cnt)*sizeof(ulong) ) ) ) return;
  for( int i=0; i<fd_vm_pmc_cnt; i++ ) out[ i ] = buf[ 1+i ];
}
#endif

static void
fd_vm_pmc_init( void ) {
  fd_vm_pmc_state = -1;
  /* firedancer-dev re-execs itself through sudo with a scrubbed
     environment, so fall back to a file. */
  static FD_TL char buf[ 256 ];
  char const * env = getenv( "FD_VM_PMC" );
  if( !env ) {
    FILE * f = fopen( "/tmp/fd_vm_pmc", "r" );
    if( !f ) return;
    ulong n = fread( buf, 1UL, sizeof(buf)-1UL, f );
    fclose( f );
    buf[ n ] = '\0';
    env = buf;
  }
  char * p = (char *)env;
  int    lead = -1;
  while( *p && fd_vm_pmc_cnt<FD_VM_PMC_MAX ) {
    char * end;
    ulong cfg = strtoul( p, &end, 0 );
    if( end==p ) break;
    struct perf_event_attr attr = {0};
    attr.type           = PERF_TYPE_RAW;
    attr.size           = sizeof(attr);
    attr.config         = cfg;
    attr.exclude_kernel = 1;
    attr.exclude_hv     = 1;
    attr.pinned         = lead<0;
    attr.read_format    = PERF_FORMAT_GROUP;
    int fd = (int)syscall( SYS_perf_event_open, &attr, 0, -1, lead, 0 );
    if( fd<0 ) { FD_LOG_WARNING(( "vm_pmc: perf_event_open(%#lx) failed", cfg )); return; }
    if( lead<0 ) lead = fd;
#if defined(__x86_64__)
    void * pg = mmap( NULL, 4096UL, PROT_READ, MAP_SHARED, fd, 0 );
    if( pg==MAP_FAILED || !((struct perf_event_mmap_page *)pg)->cap_user_rdpmc ) {
      FD_LOG_WARNING(( "vm_pmc: rdpmc unavailable for %#lx", cfg ));
      return;
    }
    fd_vm_pmc_pg [ fd_vm_pmc_cnt ] = pg;
#endif
    fd_vm_pmc_cfg[ fd_vm_pmc_cnt ] = cfg;
    fd_vm_pmc_cnt++;
    p = end;
    while( *p==',' ) p++;
  }
  fd_vm_pmc_lead = lead;
  if( fd_vm_pmc_cnt ) fd_vm_pmc_state = 1;
}

static inline void
fd_vm_pmc_begin( void ) {
  if( FD_UNLIKELY( !fd_vm_pmc_state ) ) fd_vm_pmc_init();
  if( FD_LIKELY( fd_vm_pmc_state<0 ) ) return;
  if( fd_vm_pmc_depth++ ) return;
  fd_vm_pmc_read_all( fd_vm_pmc_start );
}

static inline void
fd_vm_pmc_end( void ) {
  if( FD_LIKELY( fd_vm_pmc_state<0 ) ) return;
  if( --fd_vm_pmc_depth ) return;
  ulong now[ FD_VM_PMC_MAX ];
  fd_vm_pmc_read_all( now );
  for( int i=0; i<fd_vm_pmc_cnt; i++ ) fd_vm_pmc_acc[ i ] += now[ i ] - fd_vm_pmc_start[ i ];
  if( ++fd_vm_pmc_calls & 15UL ) return;
  FD_LOG_NOTICE(( "vm_pmc calls %lu %#lx=%lu %#lx=%lu %#lx=%lu %#lx=%lu %#lx=%lu", fd_vm_pmc_calls,
                  fd_vm_pmc_cfg[0], fd_vm_pmc_acc[0], fd_vm_pmc_cfg[1], fd_vm_pmc_acc[1], fd_vm_pmc_cfg[2], fd_vm_pmc_acc[2],
                  fd_vm_pmc_cfg[3], fd_vm_pmc_acc[3], fd_vm_pmc_cfg[4], fd_vm_pmc_acc[4] ));
}

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_pmc_h */
