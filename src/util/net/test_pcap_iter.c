#include "../fd_util.h"
#include "fd_pcap.h"

#include <stdio.h>

FD_IMPORT_BINARY( simple_pcap, "src/util/net/simple.pcap" );

/* next returns the size of the next packet, 0 on failure */

static ulong
next( fd_pcap_iter_t * iter,
      int              split ) {
  uchar hdr[ 2048UL ]; ulong hdr_sz = sizeof(hdr);
  uchar pld[ 2048UL ]; ulong pld_sz = sizeof(pld);
  long  ts;
  if( !split ) return fd_pcap_iter_next( iter, pld, sizeof(pld), &ts );
  return fd_pcap_iter_next_split( iter, hdr, &hdr_sz, pld, &pld_sz, &ts ) ? hdr_sz+pld_sz : 0UL;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  /* Ethernet-only packet followed by the first packet of simple_pcap */
  uchar empty_pcap[ 140UL ] = {0};
  fd_memcpy( empty_pcap, simple_pcap, 24UL );       /* file header */
  empty_pcap[ 32 ] = empty_pcap[ 36 ] = 14;         /* incl_len, orig_len */
  fd_memcpy( empty_pcap+54, simple_pcap+24, 86UL );

  for( int split=0; split<2; split++ ) {

    /* Truncated payload */
    FILE * file = fmemopen( (void *)simple_pcap, simple_pcap_sz-1UL, "r" ); FD_TEST( file );
    fd_pcap_iter_t * iter = fd_pcap_iter_new( file );                       FD_TEST( iter );
    FD_TEST( next( iter, split )==70UL );
    FD_TEST( next( iter, split )== 0UL );
    FD_TEST( !fclose( fd_pcap_iter_delete( iter ) ) );

    /* Empty payload */
    file = fmemopen( empty_pcap, sizeof(empty_pcap), "r" ); FD_TEST( file );
    iter = fd_pcap_iter_new( file );                        FD_TEST( iter );
    FD_TEST( next( iter, split )==14UL );
    FD_TEST( next( iter, split )==70UL );
    FD_TEST( !fclose( fd_pcap_iter_delete( iter ) ) );

  }

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
