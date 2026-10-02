#include "fd_net_tile.h"
#include "../topo/fd_topo.h"

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  /* Distinct configuration bytes give the listen ports distinct values
     without enumerating the protocols here. */
  fd_topo_net_tile_t net;
  for( ulong i=0UL; i<sizeof(net); i++ ) ((uchar *)&net)[ i ] = (uchar)( i+1UL );
  fd_net_rx_proto_t protos[ FD_NET_RX_PROTO_CNT ];
  fd_net_rx_protos_list( protos, &net );

  /* With distinct configured ports, fd_net_rx_protos_list must return a
     one-to-one mapping between listen ports and protocol ids. */
  for( ulong i=0UL; i<FD_NET_RX_PROTO_CNT; i++ ) {
    FD_TEST( protos[ i ].listen_port );
    for( ulong j=0UL; j<i; j++ ) {
      FD_TEST( protos[ i ].proto_id   !=protos[ j ].proto_id    );
      FD_TEST( protos[ i ].listen_port!=protos[ j ].listen_port );
    }
  }

  /* fd_net_shred_steer must match the shred tile's FEC set ownership
     rule for every shred variant (header fields are at the same offsets
     in all of them), with or without a trailing repair nonce, and must
     not depend on the signature or other bytes. */
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 1234U, 0UL ) );
  uchar const variants[] = { FD_SHRED_TYPE_MERKLE_DATA_CHAINED,          FD_SHRED_TYPE_MERKLE_CODE_CHAINED,
                             FD_SHRED_TYPE_MERKLE_DATA_CHAINED_RESIGNED, FD_SHRED_TYPE_MERKLE_CODE_CHAINED_RESIGNED };
  uchar dgram[ FD_SHRED_MAX_SZ+sizeof(uint) ];
  ulong const hdr_min = offsetof( fd_shred_t, fec_set_idx )+sizeof(uint);
  FD_TEST( hdr_min==0x53UL );
  for( ulong iter=0UL; iter<100000UL; iter++ ) {
    for( ulong i=0UL; i<sizeof(dgram); i++ ) dgram[ i ] = fd_rng_uchar( rng );
    ulong slot        = iter<4096UL ? iter>>4 : fd_rng_ulong( rng );
    uint  fec_set_idx = iter<4096UL ? 32U*(uint)(iter&15UL) : fd_rng_uint( rng );
    fd_shred_t * shred = (fd_shred_t *)dgram;
    shred->variant     = variants[ iter%sizeof(variants) ];
    shred->slot        = slot;
    shred->fec_set_idx = fec_set_idx;
    ulong sz = fd_rng_ulong_roll( rng, sizeof(dgram)-hdr_min+1UL )+hdr_min;
    for( ulong cnt=1UL; cnt<=8UL; cnt++ ) {
      ulong keep = fd_ulong_hash( shred->slot ^ ((ulong)shred->fec_set_idx<<40) )%cnt;
      FD_TEST( fd_net_shred_steer( dgram, sz, cnt )==keep );
    }
    /* Signature, other header fields and payload do not matter */
    ulong steer = fd_net_shred_steer( dgram, sz, 7UL );
    for( ulong i=0UL; i<sizeof(dgram); i++ ) {
      if( i>=offsetof( fd_shred_t, slot        ) && i<offsetof( fd_shred_t, slot        )+sizeof(ulong) ) continue;
      if( i>=offsetof( fd_shred_t, fec_set_idx ) && i<offsetof( fd_shred_t, fec_set_idx )+sizeof(uint)  ) continue;
      dgram[ i ] = fd_rng_uchar( rng );
    }
    FD_TEST( fd_net_shred_steer( dgram, sz,      7UL )==steer );
    FD_TEST( fd_net_shred_steer( dgram, hdr_min, 7UL )==steer );
    /* Too short for the header: tile 0 */
    FD_TEST( fd_net_shred_steer( dgram, hdr_min-1UL,                       7UL )==0UL );
    FD_TEST( fd_net_shred_steer( dgram, fd_rng_ulong_roll( rng, hdr_min ), 7UL )==0UL );
    /* Unaligned datagrams (e.g. after a 42 byte frame header) */
    uchar shifted[ 3UL+sizeof(dgram) ];
    fd_memcpy( shifted+3UL, dgram, sz );
    FD_TEST( fd_net_shred_steer( shifted+3UL, sz, 7UL )==steer );
  }
  FD_TEST( fd_net_shred_steer( NULL, 0UL, 8UL )==0UL );
  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
