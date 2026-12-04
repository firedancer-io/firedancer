#include "fd_tpu.h"
#include "fd_tpu_reasm_private.h"
#include "../../tango/mcache/fd_mcache.h"
#include "../../tango/dcache/fd_dcache.h"

/* An arbitrary valid transaction */
FD_IMPORT_BINARY( transaction4, "src/ballet/txn/fixtures/transaction4.bin" );

/* verify_state checks various data structure invariants */

static uint
verify_state( fd_tpu_reasm_t *   reasm,
              fd_frag_meta_t * * mcache ) {

  FD_TEST( reasm->slots_off  );

  fd_tpu_reasm_slot_t * slots     = fd_tpu_reasm_slots_laddr   ( reasm );
  uint *                pub_slots = fd_tpu_reasm_pub_slots_laddr( reasm );

  uint depth    = reasm->depth;
  uint pub_cnt  = depth*reasm->ring_cnt;
  uint burst    = reasm->burst;
  uint slot_cnt = reasm->slot_cnt;
  uint free_cnt = 0U;

  FD_TEST( pub_cnt+burst==slot_cnt );
  FD_TEST( reasm->head <slot_cnt );
  FD_TEST( reasm->tail <slot_cnt );

  /* Check for invalid state and duplicates in the mcaches, also across
     rings */

  for( ulong i = 0UL; i < pub_cnt; i++ ) {
    fd_frag_meta_t * frag = mcache[ i/depth ] + i%depth;
    uint slot_idx = pub_slots[ i ];

    FD_TEST( frag->sz < sizeof(fd_tpu_msg_t) );

    FD_TEST( slot_idx<slot_cnt );

    fd_tpu_reasm_slot_t * slot = slots + slot_idx;
    FD_TEST( slot->k.state==FD_TPU_REASM_STATE_PUB );

    slot->k.state = 3;  /* mark as visited */
  }
  for( ulong i = 0UL; i < pub_cnt; i++ ) {
    slots[ pub_slots[ i ] ].k.state = FD_TPU_REASM_STATE_PUB;  /* undo */
  }

  /* Scan slots via queue (head to tail) */

  ulong queue_head_depth = 0UL;
  for( uint node = reasm->head; node!=UINT_MAX; ) {
    FD_TEST( node<slot_cnt );
    fd_tpu_reasm_slot_t * slot = slots + node;
    queue_head_depth++;
    FD_TEST( queue_head_depth<=burst );
    FD_TEST( !((node==reasm->tail) ^ (queue_head_depth==burst)) );
    node = slot->lru_next;
    free_cnt += (slot->k.state==FD_TPU_REASM_STATE_FREE);

    fd_tpu_reasm_slot_t * slot2 = smap_query( reasm, slot->k.conn_uid, slot->k.stream_id );
    if( slot->k.state==FD_TPU_REASM_STATE_BUSY ) {
      FD_TEST( slot==slot2 );  /* busy slot lookup must be correct */
    } else {
      FD_TEST( slot2==NULL || slot==slot2 );  /* optionally in map */
    }
  }
  FD_TEST( queue_head_depth==burst );

  /* Scan slots via queue (tail to head) */

  ulong queue_tail_depth = 0UL;
  for( uint node = reasm->tail; node!=UINT_MAX; ) {
    FD_TEST( node<slot_cnt );
    fd_tpu_reasm_slot_t * slot = slots + node;
    queue_tail_depth++;
    FD_TEST( queue_tail_depth<=burst );
    FD_TEST( !((node==reasm->head) ^ (queue_tail_depth==burst)) );
    node = slot->lru_prev;
  }
  FD_TEST( queue_tail_depth==burst );

  return free_cnt;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_rng_t _rng[1];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0x573dc407UL, 0UL ) );

  FD_TEST( fd_tpu_reasm_align()==alignof(fd_tpu_reasm_t) );

  /* Test invalid params */

  FD_TEST( fd_tpu_reasm_footprint( 0UL, 1UL, 0UL )==0UL );
  FD_TEST( fd_tpu_reasm_footprint( 3UL, 1UL, 4UL )==0UL );  /* depth not power of 2 */
  FD_TEST( fd_tpu_reasm_footprint( 4UL, 0UL, 4UL )==0UL );  /* no rings */
  FD_TEST( fd_tpu_reasm_footprint( 4UL, 1UL, 0UL )==0UL );  /* burst too small */
  FD_TEST( fd_tpu_reasm_footprint( 4UL, 1UL, 1UL )==0UL );  /* burst too small */
  FD_TEST( fd_tpu_reasm_footprint( 0x80000000UL, 1UL, 0x80000000UL )==0UL );  /* oversz depth, burst */
  FD_TEST( fd_tpu_reasm_footprint( 0x40000000UL, 2UL, 4UL )==0UL );  /* oversz depth*ring_cnt */

  /* Create test objects.  Frags go to one of two rings. */

# define depth    (128UL)
# define ring_cnt (2UL)
# define burst    (128UL)
# define slot_cnt (depth*ring_cnt+burst)
  ulong seed = 0x0123456789abcdefUL;
  ulong orig = 48UL;

  FD_LOG_DEBUG(( "fd_tpu_reasm_footprint(%lu,%lu,%lu)==%lu", depth, ring_cnt, burst, fd_tpu_reasm_footprint( depth, ring_cnt, burst ) ));

  static uchar __attribute__((aligned(FD_MCACHE_ALIGN)))
  mcache_mem[ ring_cnt ][ FD_MCACHE_FOOTPRINT( depth, 0UL ) ] = {0};

  static uchar __attribute__((aligned(FD_DCACHE_ALIGN)))
  dcache_mem[ FD_DCACHE_FOOTPRINT( FD_DCACHE_REQ_DATA_SZ( sizeof(fd_tpu_msg_t), depth*ring_cnt, burst, 0 ), 0UL ) ] = {0};

  fd_frag_meta_t * mcache[ ring_cnt ];
  ulong            seq   [ ring_cnt ];
  for( ulong r=0UL; r<ring_cnt; r++ ) {
    mcache[ r ] = fd_mcache_join( fd_mcache_new( mcache_mem[ r ], depth, 0UL, 1UL ) );
    FD_TEST( mcache[ r ] );
    seq[ r ] = fd_mcache_seq0( mcache[ r ] );
  }

  ulong  dcache_sz = fd_tpu_reasm_req_data_sz( depth, ring_cnt, burst );
  void * dcache    = fd_dcache_join( fd_dcache_new( dcache_mem, dcache_sz, 0UL ) );
  FD_TEST( dcache );

  static uchar __attribute__((aligned(alignof(fd_tpu_reasm_t)))) tpu_reasm_mem[ 14440 ];
  FD_LOG_INFO(( "fd_tpu_reasm_footprint(%lu,%lu,%lu)==%lu", depth, ring_cnt, burst, fd_tpu_reasm_footprint( depth, ring_cnt, burst ) ));
  FD_TEST( sizeof(tpu_reasm_mem)==fd_tpu_reasm_footprint( depth, ring_cnt, burst ) );

  fd_tpu_reasm_t * reasm = fd_tpu_reasm_join( fd_tpu_reasm_new( tpu_reasm_mem, depth, ring_cnt, burst, seed, orig, dcache ) );
  FD_TEST( reasm );
  FD_TEST( fd_tpu_reasm_map_seed( fd_tpu_reasm_map_laddr( reasm ) )==seed );

  FD_LOG_INFO(( "Test initialization" ));

  fd_tpu_reasm_slot_t * slots = fd_tpu_reasm_slots_laddr( reasm );
  FD_TEST( slots );
  uint * pub_slots = fd_tpu_reasm_pub_slots_laddr( reasm );
  FD_TEST( pub_slots );

  verify_state( reasm, mcache );

  /* Confirm that memory regions are within bounds */

  FD_TEST( reasm->slots_off     + (slot_cnt * sizeof(fd_tpu_reasm_slot_t)) <= sizeof(tpu_reasm_mem) );
  FD_TEST( reasm->pub_slots_off + (depth*ring_cnt * sizeof(uint))         <= sizeof(tpu_reasm_mem) );

  void * base = (void *)( (ulong)dcache - (4UL<<FD_CHUNK_LG_SZ) );
  do {
    ulong  chunk0 = fd_dcache_compact_chunk0( base, dcache );
    ulong  wmark  = fd_dcache_compact_wmark ( base, dcache, sizeof(fd_tpu_msg_t) );
    FD_TEST( chunk0<wmark );

    /* wmark is aligned to the nearest even chunk (i.e. the nearest
       chunk pair boundary), which is why we round down to the nearest
       even here */
    ulong chunk_mtu = fd_ulong_align_up( sizeof(fd_tpu_msg_t), FD_CHUNK_ALIGN )>>FD_CHUNK_LG_SZ;
    FD_TEST( wmark-chunk0 == ((slot_cnt-1UL)*chunk_mtu & ~1UL) );
    FD_TEST( fd_chunk_to_laddr( base, chunk0 ) == ((uchar *)dcache) );
    FD_TEST( (ulong)fd_chunk_to_laddr( base, wmark  ) == (ulong)((uchar *)dcache)+(((slot_cnt-1UL)*chunk_mtu & ~1UL) << FD_CHUNK_LG_SZ) );
  } while(0);

  /* Publish frags */

  for( ulong j=0UL; j<burst; j++ ) {
    fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_acquire( reasm, 0UL, j, 0UL );
    FD_TEST( slot );
    uint idx = slot_get_idx( reasm, slot );

    uchar * buf = reasm->dcache[ idx ].payload;

    int is_zero = 0;
    for( ulong b=0UL; b<FD_TPU_MTU; b++ ) is_zero |= buf[b];
    FD_TEST( is_zero==0 );

    memset( buf, 0xFF, FD_TPU_MTU );
    FD_STORE( ulong, buf, j );
    FD_TEST( slot->k.sz==0 );
    slot->k.sz = 8;
  }

  /* Confirm that 'burst' cnt slots can be active */

  for( ulong j=0UL; j<burst; j++ ) {
    fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_acquire( reasm, 0UL, j, 0UL );
    uint idx = slot_get_idx( reasm, slot );
    fd_tpu_msg_t * data = &reasm->dcache[ idx ];
    FD_TEST( slot->k.sz==8 );
    FD_TEST( FD_LOAD( ulong, data->payload )==j );
  }

  FD_LOG_INFO(( "Test basic publishing" ));

  reasm = fd_tpu_reasm_join( fd_tpu_reasm_new( tpu_reasm_mem, depth, ring_cnt, burst, seed, orig, dcache ) );
  for( ulong r=0UL; r<ring_cnt; r++ ) {
    fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_acquire( reasm, 0UL, r, 0UL );
    FD_TEST( slot->k.state == FD_TPU_REASM_STATE_BUSY );
    FD_TEST( fd_tpu_reasm_frag( reasm, slot, transaction4, transaction4_sz, 0UL )
             == FD_TPU_REASM_SUCCESS );
    FD_TEST( fd_tpu_reasm_publish( reasm, slot, r, mcache[ r ], base, seq[ r ], 0UL, 0U, FD_TXN_M_TPU_SOURCE_QUIC )
             == FD_TPU_REASM_SUCCESS );
    FD_TEST( slot->k.state == FD_TPU_REASM_STATE_PUB );
    verify_state( reasm, mcache );

    ulong            line_idx = fd_mcache_line_idx( seq[ r ], depth );
    fd_frag_meta_t * mline    = mcache[ r ] + line_idx;

    FD_TEST( mline->seq == seq[ r ] );
    FD_TEST( mline->sz == transaction4_sz+sizeof(fd_txn_m_t) );
    FD_TEST( (ulong)(slot - slots) == pub_slots[ r*depth + line_idx ] );

    fd_txn_m_t * data = (fd_txn_m_t *)fd_chunk_to_laddr_const( base, mline->chunk );
    FD_TEST( data->payload_sz == transaction4_sz );
    FD_TEST( 0==memcmp( fd_txn_m_payload( data ), transaction4, transaction4_sz ) );

    seq[ r ] = fd_seq_inc( seq[ r ], 1UL );
  }

  /* A ring's slot is freed only once that ring overwrites the line
     exposing it, however much the other ring publishes */
  do {
    fd_frag_meta_t const * mline = mcache[ 0 ] + fd_mcache_line_idx( seq[ 0 ]-1UL, depth );
    fd_tpu_msg_t const *   msg   = fd_chunk_to_laddr_const( base, mline->chunk );
    fd_tpu_reasm_slot_t *  slot  = slots + (msg - reasm->dcache);
    for( ulong j=0UL; j<4UL*depth; j++ ) {
      FD_TEST( fd_tpu_reasm_publish_fast( reasm, transaction4, transaction4_sz, 1UL, mcache[ 1 ], base, seq[ 1 ], 0L, 0U, FD_TXN_M_TPU_SOURCE_UDP )
               == FD_TPU_REASM_SUCCESS );
      seq[ 1 ] = fd_seq_inc( seq[ 1 ], 1UL );
      FD_TEST( slot->k.state==FD_TPU_REASM_STATE_PUB );
    }
    for( ulong j=0UL; j<depth; j++ ) {
      FD_TEST( slot->k.state==FD_TPU_REASM_STATE_PUB );
      FD_TEST( fd_tpu_reasm_publish_fast( reasm, transaction4, transaction4_sz, 0UL, mcache[ 0 ], base, seq[ 0 ], 0L, 0U, FD_TXN_M_TPU_SOURCE_UDP )
               == FD_TPU_REASM_SUCCESS );
      seq[ 0 ] = fd_seq_inc( seq[ 0 ], 1UL );
    }
    FD_TEST( slot->k.state==FD_TPU_REASM_STATE_FREE );
    verify_state( reasm, mcache );
  } while(0);

  FD_LOG_INFO(( "Test fd_tpu_reasm_prepare" ));

  uint free_cnt;
  for( ulong j=0UL; j<2*burst; j++ ) {
    fd_tpu_reasm_slot_t * slot = fd_tpu_reasm_acquire( reasm, j, 1UL, 0UL );
    FD_TEST( slot->k.state == FD_TPU_REASM_STATE_BUSY );
    free_cnt = verify_state( reasm, mcache );
    FD_TEST( (long)free_cnt==fd_long_max( (long)burst-(long)j-1L, 0L ) );
  }

  FD_LOG_INFO(( "Test fd_tpu_reasm_{cancel,publish}" ));

# define check_free_diff( free_cnt_new, diff ) do {        \
    uint free_cnt_new_ = (free_cnt_new);                   \
    FD_TEST( (long)free_cnt_new_==(long)free_cnt+(diff) ); \
    free_cnt = free_cnt_new_;                              \
  } while(0)

  ulong iter=100000UL;
  for( ulong j=0UL; j<iter; j++ ) {
    uint slot_idx = fd_rng_uint( rng ) % (uint)slot_cnt;
    FD_TEST( slot_idx<slot_cnt );
    fd_tpu_reasm_slot_t * slot = slots + slot_idx;

    switch( slot->k.state ) {
    case FD_TPU_REASM_STATE_FREE:
      FD_TEST( fd_tpu_reasm_acquire( reasm, fd_rng_ulong( rng ), fd_rng_ulong( rng ), 0UL ) );
        check_free_diff( verify_state( reasm, mcache ), -1L );
      continue;
    case FD_TPU_REASM_STATE_BUSY: {
      uint roll = fd_rng_uint( rng );
      if( roll<0x20000000U ) {
        fd_tpu_reasm_cancel( reasm, slot );
        FD_TEST( slot->k.state == FD_TPU_REASM_STATE_FREE );
        FD_TEST( reasm->tail == slot_idx );
        check_free_diff( verify_state( reasm, mcache ), +1L );
      } else {
        FD_TEST( fd_tpu_reasm_frag( reasm, slot, transaction4, transaction4_sz, 0UL )
                 == FD_TPU_REASM_SUCCESS );
        ulong r = fd_rng_uint( rng ) & 1U;
        FD_TEST( fd_tpu_reasm_publish( reasm, slot, r, mcache[ r ], base, seq[ r ], fd_rng_long( rng ), 0U, FD_TXN_M_TPU_SOURCE_QUIC )
                 == FD_TPU_REASM_SUCCESS );
        seq[ r ] = fd_seq_inc( seq[ r ], 1UL );
        check_free_diff( verify_state( reasm, mcache ), +1L );
      }
      break;
    }
    case FD_TPU_REASM_STATE_PUB:
      continue;
    default:
      FD_LOG_CRIT(( "invalid slot state" ));
    }
  }

  /* Clean up */

  fd_tpu_reasm_delete( fd_tpu_reasm_leave( reasm  ) );
  for( ulong r=0UL; r<ring_cnt; r++ ) fd_mcache_delete( fd_mcache_leave( mcache[ r ] ) );
# undef depth
# undef ring_cnt
# undef burst
# undef slot_cnt
  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
