#include "fd_shred_dest.h"
#include "../../util/fd_hash32.h"

static const fd_pubkey_t null_pubkey = {{ 0 }};

/* pubkey_map is a static linear-probing hash table of uint indices
   into all_destinations (UINT_MAX is empty); keys are compared via
   all_destinations[ idx ].pubkey.  Built once with load <= 1/2. */

static inline fd_shred_dest_idx_t
pubkey_map_query( fd_shred_dest_t const * sdest,
                  fd_pubkey_t const *     key ) {
  uint const * map  = sdest->pubkey_map;
  ulong        mask = sdest->pubkey_map_mask;
  ulong        slot = fd_hash32( key->uc, sdest->pubkey_map_seed ) & mask;
  for(;;) {
    uint idx = map[ slot ];
    if( FD_UNLIKELY( idx==UINT_MAX ) ) return FD_SHRED_DEST_NO_DEST;
    if( FD_LIKELY( !memcmp( sdest->all_destinations[ idx ].pubkey.uc, key->uc, 32UL ) ) ) return idx;
    slot = (slot+1UL) & mask;
  }
}

/* This 45 byte struct gets hashed to compute the seed for ChaCha to
   compute the shred destinations. */
struct __attribute__((packed)) shred_dest_input {
  ulong slot;
  uchar type; /*     Data = 0b1010_0101, Code = 0b0101_1010 */
  uint  idx;
  uchar leader_pubkey[32];
};
typedef struct shred_dest_input shred_dest_input_t;

ulong
fd_shred_dest_footprint( ulong staked_cnt, ulong unstaked_cnt ) {
  ulong cnt = staked_cnt+unstaked_cnt;
  ulong map_cnt = fd_ulong_pow2_up( 2UL*fd_ulong_max( cnt, 1UL ) );
  return FD_LAYOUT_FINI( FD_LAYOUT_APPEND( FD_LAYOUT_APPEND( FD_LAYOUT_APPEND( FD_LAYOUT_APPEND( FD_LAYOUT_APPEND(
                FD_LAYOUT_INIT,
                fd_shred_dest_align(),             sizeof(fd_shred_dest_t)              ),
                64UL,                              sizeof(uint)*map_cnt                 ),
                alignof(fd_shred_dest_weighted_t), sizeof(fd_shred_dest_weighted_t)*cnt ),
                fd_wsample_align(),                fd_wsample_footprint( staked_cnt, 1 )),
                alignof(ulong),                    sizeof(ulong)*unstaked_cnt           ),
      FD_SHRED_DEST_ALIGN );
}


void *
fd_shred_dest_new( void                           * mem,
                   fd_shred_dest_weighted_t const * info,
                   ulong                            cnt,
                   fd_epoch_leaders_t const       * lsched,
                   fd_pubkey_t const              * source,
                   ulong                            seed ) {

  if( FD_UNLIKELY( !mem ) ) {
    FD_LOG_WARNING(( "NULL mem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)mem, fd_shred_dest_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned mem" ));
    return NULL;
  }

  ulong map_cnt = fd_ulong_pow2_up( 2UL*fd_ulong_max( cnt, 1UL ) );
  FD_SCRATCH_ALLOC_INIT( footprint, mem );
  fd_shred_dest_t * sdest;
  /* */  sdest     = FD_SCRATCH_ALLOC_APPEND( footprint, fd_shred_dest_align(),             sizeof(fd_shred_dest_t)              );
  uint * map       = FD_SCRATCH_ALLOC_APPEND( footprint, 64UL,                              sizeof(uint)*map_cnt                 );
  void * _info     = FD_SCRATCH_ALLOC_APPEND( footprint, alignof(fd_shred_dest_weighted_t), sizeof(fd_shred_dest_weighted_t)*cnt );

  ulong cnts[2] = { 0UL, 0UL }; /* cnts[0] = staked, cnts[1] = unstaked */

  ulong mask = map_cnt-1UL;
  fd_memset( map, 0xFF, sizeof(uint)*map_cnt );

  fd_shred_dest_weighted_t * copy = (fd_shred_dest_weighted_t *)_info;
  for( ulong i=0UL; i<cnt; i++ ) {
    copy[i] = info[i];
    ulong stake = info[i].stake_lamports;
    /* Check to make we never have a staked node following an unstaked
       node, which would mean info is not sorted properly. */
    if( FD_UNLIKELY( (stake>0UL) & (cnts[1]>0UL) ) ) {
      FD_LOG_WARNING(( "info was not sorted properly. info[%lu] has non-zero stake %lu but follows an unstaked node", i, stake ));
      return NULL;
    }
    cnts[ stake==0UL ]++;

    fd_pubkey_t const * key = &info[ i ].pubkey;
    if( FD_UNLIKELY( !memcmp( key->uc, null_pubkey.uc, 32UL ) ) ) continue;
    ulong slot = fd_hash32( key->uc, seed ) & mask;
    for(;;) {
      uint idx = map[ slot ];
      if( FD_LIKELY  ( idx==UINT_MAX                                     ) ) { map[ slot ] = (uint)i; break; }
      if( FD_UNLIKELY( !memcmp( copy[ idx ].pubkey.uc, key->uc, 32UL ) ) ) break;
      slot = (slot+1UL) & mask;
    }
  }

  ulong staked_cnt   = cnts[0];
  ulong unstaked_cnt = cnts[1];

  void * _wsample  = FD_SCRATCH_ALLOC_APPEND( footprint, fd_wsample_align(), fd_wsample_footprint( staked_cnt, 1 ));
  void * _unstaked = FD_SCRATCH_ALLOC_APPEND( footprint, alignof(ulong),     sizeof(ulong)*unstaked_cnt           );


  fd_chacha_rng_t * rng = fd_chacha_rng_join( fd_chacha_rng_new( sdest->rng, FD_CHACHA_RNG_MODE_SHIFT ) );

  void  *  _staked   = fd_wsample_new_init( _wsample,  rng, staked_cnt,   1, FD_WSAMPLE_HINT_POWERLAW_REMOVE );

  for( ulong i=0UL; i<staked_cnt;   i++ ) _staked   = fd_wsample_new_add( _staked,   info[i].stake_lamports );
  _staked   = fd_wsample_new_fini( _staked, 0UL );

  memset( sdest->null_dest, 0, sizeof(fd_shred_dest_weighted_t) );
  sdest->lsched                     = lsched;
  sdest->cnt                        = cnt;
  sdest->all_destinations           = copy;
  sdest->staked                     = fd_wsample_join( _staked );
  sdest->unstaked                   = _unstaked;
  sdest->unstaked_unremoved_cnt     = 0UL; /* unstaked doesn't get initialized until it's needed */
  sdest->staked_cnt                 = staked_cnt;
  sdest->unstaked_cnt               = unstaked_cnt;
  sdest->pubkey_map                 = map;
  sdest->pubkey_map_mask            = mask;
  sdest->pubkey_map_seed            = seed;

  fd_shred_dest_idx_t source_idx = pubkey_map_query( sdest, source );
  if( FD_UNLIKELY( source_idx==FD_SHRED_DEST_NO_DEST ) ) {
    FD_LOG_WARNING(( "source pubkey not found" ));
    return NULL;
  }
  sdest->source_validator_orig_idx  = source_idx;

  return (void *)sdest;
}

fd_shred_dest_t * fd_shred_dest_join( void * mem  ) { return (fd_shred_dest_t *)mem; }
void * fd_shred_dest_leave( fd_shred_dest_t * sdest ) { return (void *)sdest;          }

void * fd_shred_dest_delete( void * mem ) {
  fd_shred_dest_t * sdest = (fd_shred_dest_t *)mem;

  fd_chacha_rng_delete( fd_chacha_rng_leave( sdest->rng               ) );
  fd_wsample_delete   ( fd_wsample_leave   ( sdest->staked            ) );
  return mem;
}

/* sample_unstaked, sample_unstaked_noprepare, and
   prepare_unstaked_sampling are used to perform the specific form of
   unweighted random sampling that Solana uses for unstaked validators.
   In essence, you:
    1. construct a list of all the unstaked validators,
    2. delete the leader (if present)
    then repeatedly:
    3. choose the chacha_rng_roll( |unstaked| )th element.
    4. swap the last element in unstaked with the chosen element
    5. return and remove the chosen element (which is now in the last
    position, so remove is O(1)).
   Steps 1 and 2 are both O(|unstaked|), but they can be combined
   relatively easily if we wait to construct the list until we know
   which element we need to delete.  prepare_unstaked_sampling performs
   steps 1 and 2. sample_unstaked performs steps 3-5.  Thus, you must
   call prepare_unstaked_sampling prior to calling sample_unstaked.

   When only sampling a single element from the list, forming the whole
   array is wasteful; we just need to know whether the element we choose
   comes before or after the element we deleted.
   sample_unstaked_noprepare returns the same result as
   prepare_unstaked_sampling followed by one call to sample_unstaked.
   sample_unstaked_noprepare does not read or modify the unstaked array,
   so it can be called without calling prepare_unstaked_sampling.

   remove_idx is the index of the element to remove in step 2.  If it is
   not in [sdest->staked_cnt, sdest->staked_cnt+sdest->unstaked_cnt),
   then it will be ignored.  sample_unstaked and
   sample_unstaked_noprepare return the index into
   sdest->all_destinations of the selected sample.  The returned value
   will be in [sdest->staked_cnt, sdest->staked_cnt+sdest->unstaked_cnt)
   or FD_WSAMPLE_EMPTY. */
static inline ulong
sample_unstaked_noprepare( fd_shred_dest_t  * sdest,
                           ulong              remove_idx ) {
  /* is remove_idx in
     [sdest->staked_cnt, sdest->staked_cnt+sdest->unstaked_cnt) ? */
  int remove_in_interval = (sdest->staked_cnt <= remove_idx) & (remove_idx < (sdest->staked_cnt+sdest->unstaked_cnt) );
  ulong unstaked_cnt = sdest->unstaked_cnt - (ulong)remove_in_interval;
  if( FD_UNLIKELY( unstaked_cnt==0UL ) ) return FD_WSAMPLE_EMPTY;

  ulong sample = sdest->staked_cnt + fd_chacha_rng_ulong_roll( sdest->rng, unstaked_cnt );
  return fd_ulong_if( (!remove_in_interval) | (sample<remove_idx), sample, sample+1UL );
}

/* It's cheaper to initialize unstaked without the element we want to
   delete than to delete it after initializing, so we defer the
   initialization until we know who the leader is. */
static inline void
prepare_unstaked_sampling( fd_shred_dest_t  * sdest,
                           ulong              remove_idx ) {
  int remove_in_interval = (sdest->staked_cnt <= remove_idx) & (remove_idx < (sdest->staked_cnt+sdest->unstaked_cnt) );
  ulong unstaked_cnt = sdest->unstaked_cnt - (ulong)remove_in_interval;
  sdest->unstaked_unremoved_cnt = unstaked_cnt;
  if( FD_UNLIKELY( unstaked_cnt==0UL ) ) return;

  /* If we had to remove something in the interval, we want to make sure
     it doesn't occur in the list of indices.  Otherwise just take them
     all. */
  ulong direct_index_up_to = fd_ulong_if( remove_in_interval, remove_idx - sdest->staked_cnt, unstaked_cnt );
  ulong i=0UL;
  for( ; i<direct_index_up_to; i++ ) sdest->unstaked[i] = i+sdest->staked_cnt;
  for( ; i<unstaked_cnt;       i++ ) sdest->unstaked[i] = i+sdest->staked_cnt + 1UL;
  sdest->rng_avail = fd_ulong_min( unstaked_cnt, 256UL );
  sdest->rng_ptr   = 0UL;
  fd_chacha_rng_ulong_roll_decreasing( sdest->rng, unstaked_cnt, sdest->rng_pregen, sdest->rng_avail );

}

static inline ulong
sample_unstaked( fd_shred_dest_t * sdest ) {
  if( FD_UNLIKELY( sdest->unstaked_unremoved_cnt==0UL ) ) return FD_WSAMPLE_EMPTY;

  if( FD_UNLIKELY( sdest->rng_avail==0UL ) ) {
    sdest->rng_avail = fd_ulong_min( sdest->unstaked_unremoved_cnt, 256UL );
    sdest->rng_ptr   = 0UL;
    fd_chacha_rng_ulong_roll_decreasing( sdest->rng, sdest->unstaked_unremoved_cnt, sdest->rng_pregen, sdest->rng_avail );
  }
  ulong sample = sdest->rng_pregen[ sdest->rng_ptr++ ];
  sdest->rng_avail--;
  ulong to_return = sdest->unstaked[sample];
  sdest->unstaked[sample] = sdest->unstaked[--sdest->unstaked_unremoved_cnt];
  return to_return;
}


/* Returns 0 on success
   https://github.com/anza-xyz/agave/blob/v2.2.1/ledger/src/shred.rs#L293 */
static inline int
compute_seeds( fd_shred_dest_t           * sdest,
               fd_shred_t  const * const * input_shreds,
               ulong                       shred_cnt,
               fd_pubkey_t       const   * leader,
               ulong                       slot,
               uchar                       dest_hash_output[ FD_SHRED_DEST_MAX_SHRED_CNT ][ 32 ] ) {

  shred_dest_input_t dest_hash_inputs [ FD_SHRED_DEST_MAX_SHRED_CNT ];
  fd_sha256_batch_t * sha256 = fd_sha256_batch_init( sdest->_sha256_batch );

  for( ulong i=0UL; i<shred_cnt; i++ ) {
    shred_dest_input_t * h_in  = dest_hash_inputs+i;
    fd_shred_t const   * shred = input_shreds[i];
    if( FD_UNLIKELY( shred->slot != slot ) ) return -1;

    uchar shred_type = fd_shred_type( shred->variant );
    h_in->slot = slot;
    h_in->type = fd_uchar_if( fd_shred_is_data( shred_type ), 0xA5, 0x5A );
    h_in->idx  = shred->idx;
    memcpy( h_in->leader_pubkey, leader, 32UL );

    fd_sha256_batch_add( sha256, dest_hash_inputs+i,   sizeof(shred_dest_input_t), dest_hash_output[ i ] );
  }
  fd_sha256_batch_fini( sha256 );
  return 0;
}


fd_shred_dest_idx_t *
fd_shred_dest_compute_first( fd_shred_dest_t          * sdest,
                             fd_shred_t const * const * input_shreds,
                             ulong                      shred_cnt,
                             fd_shred_dest_idx_t      * out ) {

  if( FD_UNLIKELY( shred_cnt==0UL ) ) return out;

  if( FD_UNLIKELY( sdest->cnt<=1UL ) ) {
    /* We are the only validator that we know about, and we can't send
       it to ourself, so there's nobody we can send the shred to. */
    for( ulong i=0UL; i<shred_cnt; i++ ) out[ i ] = FD_SHRED_DEST_NO_DEST;
    return out;
  }

  uchar dest_hash_outputs[ FD_SHRED_DEST_MAX_SHRED_CNT ][ 32 ];

  ulong slot = input_shreds[0]->slot;
  fd_pubkey_t const * leader = fd_epoch_leaders_get( sdest->lsched, slot );
  if( FD_UNLIKELY( !leader ) ) return NULL;

  if( FD_UNLIKELY( compute_seeds( sdest, input_shreds, shred_cnt, leader, slot, dest_hash_outputs ) ) ) return NULL;

  /* If we're calling this, we must be the leader.  That means we had
     some stake when the leader schedule was created, but maybe not
     anymore?  This version of the code is safe either way, but I should
     probably confirm this can happen. */
  int source_validator_is_staked = sdest->source_validator_orig_idx<sdest->staked_cnt;
  if( FD_LIKELY( source_validator_is_staked ) )
    fd_wsample_remove_idx( sdest->staked, sdest->source_validator_orig_idx );

  int any_staked_candidates = sdest->staked_cnt > (ulong)source_validator_is_staked;
  for( ulong i=0UL; i<shred_cnt; i++ ) {
    fd_wsample_seed_rng( sdest->staked, dest_hash_outputs[ i ] );
    /* Map FD_WSAMPLE_EMPTY (UINT_MAX) to FD_SHRED_DEST_NO_DEST.
       Otherwise, since wsample guarantees the returned index is in
       [0, INT_MAX], it will remain non-negative when cast to an int. */
    FD_STATIC_ASSERT( (int)FD_WSAMPLE_EMPTY                     <=-1, wsample_val );
    FD_STATIC_ASSERT( FD_SHRED_DEST_NO_DEST==(fd_shred_dest_idx_t)-1, wsample_val );
    if( FD_LIKELY( any_staked_candidates ) ) out[i] = (fd_shred_dest_idx_t)fd_int_max( (int)fd_wsample_sample( sdest->staked ), -1 );
    else                                     out[i] = (fd_shred_dest_idx_t)sample_unstaked_noprepare( sdest, sdest->source_validator_orig_idx );
  }
  fd_wsample_restore_all( sdest->staked );

  return out;
}

fd_shred_dest_idx_t *
fd_shred_dest_compute_children( fd_shred_dest_t          * sdest,
                                fd_shred_t const * const * input_shreds,
                                ulong                      shred_cnt,
                                fd_shred_dest_idx_t      * out,
                                ulong                      out_stride,
                                ulong                      fanout,
                                ulong                      dest_cnt,
                                ulong                    * opt_max_dest_cnt ) {

  /* The logic here is a little tricky since we are keeping track of
     staked and unstaked separately and only logically concatenating
     them [staked, unstaked] , but that does allow us to skip some
     samples sometimes.  We're operating from the source validator's
     perspective here, so everything in the first person singular refers
     to the source validator. */

  ulong my_orig_idx = sdest->source_validator_orig_idx;
  int   i_am_staked = my_orig_idx<sdest->staked_cnt;

  fd_ulong_store_if( !!opt_max_dest_cnt, opt_max_dest_cnt, 0UL );

  if( FD_UNLIKELY( (shred_cnt==0UL) | (dest_cnt==0UL) ) ) return out; /* Nothing to do */

  ulong               slot   = input_shreds[0]->slot;
  fd_pubkey_t const * leader = fd_epoch_leaders_get   ( sdest->lsched, slot );
  if( FD_UNLIKELY( !leader                 ) ) return NULL; /* Unknown slot */

  fd_shred_dest_idx_t query  = pubkey_map_query( sdest, leader );
  int                 leader_is_staked = query<sdest->staked_cnt; /* NO_DEST is never <staked_cnt */
  ulong               leader_idx       = fd_ulong_if( query!=FD_SHRED_DEST_NO_DEST, (ulong)query, ULONG_MAX );
  if( FD_UNLIKELY( leader_idx==my_orig_idx ) ) return NULL; /* I am the leader. Use compute_first */

  ulong non_leader_cnt = sdest->cnt - (ulong)(query!=FD_SHRED_DEST_NO_DEST);
  ulong max_parent_idx = non_leader_cnt > fanout ? fd_ulong_min( fanout, non_leader_cnt - fanout - 1UL ) : 0UL;

  if( FD_UNLIKELY( (non_leader_cnt<=1UL) | /* At most one peer, so nobody has any children. */
        ( (!i_am_staked) & (sdest->staked_cnt-(ulong)leader_is_staked>max_parent_idx) ) ) ) {
    /* My position is strictly past max_parent_idx, which means my first
       child index (my_idx + fanout, or 1 if my_idx==0) is past the end
       of the Turbine tree so I don't have to send any shreds to anyone.
       Contiguous rows take one memset, NO_DEST is all bytes 0xFF. */
    if( FD_UNLIKELY( sdest->cnt>1UL ) ) {
      for( ulong i=1UL; i<shred_cnt; i++ ) if( FD_UNLIKELY( input_shreds[ i ]->slot!=slot ) ) return NULL;
    }
    if( FD_LIKELY( out_stride==shred_cnt ) ) fd_memset( out, 0xFF, dest_cnt*shred_cnt*sizeof(fd_shred_dest_idx_t) );
    else for( ulong j=0UL; j<dest_cnt; j++ ) for( ulong i=0UL; i<shred_cnt; i++ ) out[ j*out_stride + i ] = FD_SHRED_DEST_NO_DEST;
    return out;
  }

  uchar dest_hash_outputs[ FD_SHRED_DEST_MAX_SHRED_CNT ][ 32 ];


  if( FD_UNLIKELY( compute_seeds( sdest, input_shreds, shred_cnt, leader, slot, dest_hash_outputs ) ) ) return NULL;

  ulong max_dest_cnt = 0UL;

  ulong staked_shuffle[ sdest->staked_cnt+1UL ];
  ulong staked_shuffle_populated_cnt = 0UL;

  for( ulong i=0UL; i<shred_cnt; i++ ) {
    /* Remove the leader. */
    if( FD_LIKELY( leader_is_staked ) ) fd_wsample_remove_idx( sdest->staked, leader_idx );

    ulong my_idx         = 0UL;
    fd_wsample_seed_rng( sdest->staked, dest_hash_outputs[ i ] ); /* Seeds both samplers since the rng is shared */

    if( FD_UNLIKELY( !i_am_staked ) ) {
      /* Quickly burn through all the staked nodes since I'll be in the
         unstaked portion.  We don't care about the values, but we need
         to advance the RNG the right number of times, and sadly there's
         no other way to do it than this. There can't be too many of
         them since otherwise we would have taken the quick exit at the
         start of the function. */
      staked_shuffle_populated_cnt = sdest->staked_cnt + 1UL;
      fd_wsample_sample_and_remove_many( sdest->staked, staked_shuffle, staked_shuffle_populated_cnt );
      my_idx += sdest->staked_cnt - (ulong)leader_is_staked;

      prepare_unstaked_sampling( sdest, leader_idx );
      while( my_idx <= max_parent_idx ) {
        ulong sample = sample_unstaked( sdest );
        if( FD_UNLIKELY( sample==my_orig_idx      ) ) break; /* Found me! */
        if( FD_UNLIKELY( sample==FD_WSAMPLE_EMPTY ) ) return NULL; /* I couldn't find myself.  This should be impossible. */
        my_idx++;
      }
    } else {
      staked_shuffle_populated_cnt = fd_ulong_min( max_parent_idx+1UL, sdest->staked_cnt+1UL );
      fd_wsample_sample_and_remove_many( sdest->staked, staked_shuffle, staked_shuffle_populated_cnt );
      while( my_idx <= max_parent_idx ) {
        /* my_idx < max_parent_idx+1UL because of the while loop condition.
           my_idx < staked_cnt+1UL because my_idx==staked_cnt will
           trigger sample==FD_WSAMPLE_EMPTY below.  Thus, this access is
           safe. */
        ulong sample = staked_shuffle[ my_idx ];
        if( FD_UNLIKELY( sample==my_orig_idx              ) ) break; /* Found me! */
        if( FD_UNLIKELY( sample==FD_WSAMPLE_EMPTY         ) ) return NULL; /* I couldn't find myself.  This should be impossible. */
        my_idx++;
      }
    }

    if( FD_LIKELY( my_idx > max_parent_idx ) ) {
      /* I'm a leaf in the Turbine tree for this shred.  Fill in all
         the destinations with NO_DEST. */
      for( ulong j=0UL; j<dest_cnt; j++ ) out[ j*out_stride + i ] = FD_SHRED_DEST_NO_DEST;

      fd_wsample_restore_all( sdest->staked   );
      continue; /* Next shred */
    }
    /* If my index is    |  Send to indices
       ------------------------------------
        Leader (no idx)  |  0             (just for reference)
        0                |  1, 2, ..., F
        j in [1, F]      |  j + l*F for l in [1,F]
        [F+1, F^2+F]     |  Nobody

       With production fanout 200, the first deeper-layer index is
       40201, beyond the MAX_SHRED_DESTS cap. */
    ulong last_dest_idx = fd_ulong_if( my_idx==0UL, fanout, my_idx+fanout*fanout ); /* inclusive */
    ulong stride        = fd_ulong_if( my_idx==0UL, 1UL,    fanout               );

    last_dest_idx = fd_ulong_min( last_dest_idx, my_idx + stride*dest_cnt );

    ulong cursor     = my_idx+1UL;
    ulong stored_cnt = 0UL;

    if( FD_LIKELY( (last_dest_idx>=staked_shuffle_populated_cnt) & (staked_shuffle_populated_cnt<sdest->staked_cnt+1UL ) ) ) {
      ulong adtl = fd_ulong_min( last_dest_idx+1UL, sdest->staked_cnt+1UL ) - staked_shuffle_populated_cnt;

      fd_wsample_sample_and_remove_many( sdest->staked, staked_shuffle+staked_shuffle_populated_cnt, adtl );
      staked_shuffle_populated_cnt += adtl;
    }

    while( cursor<=fd_ulong_min( last_dest_idx, sdest->staked_cnt ) ) {
      ulong sample = staked_shuffle[ cursor ];
      if( FD_UNLIKELY( sample==FD_WSAMPLE_EMPTY         ) ) break;

      if( FD_UNLIKELY( cursor == my_idx + stride*(stored_cnt+1UL) ) ) {
        out[ stored_cnt*out_stride + i ] = (fd_shred_dest_idx_t)sample;
        stored_cnt++;
      }
      cursor++;
    }

    /* Next set of samples (if any) come from the unstaked portion. If I
       am not staked, then prepare_unstaked_sampling was already called
       earlier. */
    if( FD_LIKELY( (cursor<=last_dest_idx) & !!i_am_staked ) ) prepare_unstaked_sampling( sdest, leader_idx );

    /* sample_unstaked over buffered rng runs: resolve accepts (bounds
       n,n-1,...) first, then swap */
    fd_chacha_rng_t * rng  = sdest->rng;
    ulong *           u    = sdest->unstaked;
    ulong             n    = sdest->unstaked_unremoved_cnt;
    ulong             emit = my_idx + stride*(stored_cnt+1UL);
    ulong             end  = fd_ulong_min( last_dest_idx+1UL, cursor+n );
    while( cursor<end ) {
      if( FD_UNLIKELY( rng->buf_off==rng->buf_fill ) ) {
        if( rng->algo==FD_CHACHA_RNG_ALGO_CHACHA8 ) fd_chacha8_rng_private_refill ( rng );
        else                                        fd_chacha20_rng_private_refill( rng );
      }
      ulong         off  = rng->buf_off;
      ulong         boff = off%FD_CHACHA_RNG_BUFSZ;
      uchar const * wbuf = rng->buf + boff;
      ulong         wcnt = fd_ulong_min( rng->buf_fill-off, FD_CHACHA_RNG_BUFSZ-boff )/8UL;
      ulong         need = end-cursor;
      uint          h[ FD_CHACHA_RNG_BUFSZ/8UL ];
      ulong         nj   = n; /* n-accepts */
      ulong         nend = n-need;
      ulong         k    = 0UL;
      while( k<wcnt ) {
        ulong zone = nj << (63-fd_ulong_find_msb( nj )); /* MODE_SHIFT zone */
        ulong q    = n-nj;
        ulong lo, hi;
#if FD_HAS_X86 && defined(__BMI2__)
        /* nj -= lo<zone; asm keeps lo out of memory */
        __asm__( "mulx %3, %0, %1; cmpq %4, %0; sbbq $0, %2"
                 : "=&r"(lo), "=&r"(hi), "+d"(nj) : "m"(*(ulong const *)(wbuf+8UL*k)), "r"(zone) : "cc" );
#else
        fd_uwide_mul( &hi, &lo, FD_LOAD( ulong, wbuf+8UL*k ), nj );
        nj -= (ulong)( lo<zone );
#endif
        h[ q ] = (uint)hi;
        k++;
        if( FD_UNLIKELY( nj==nend ) ) break;
      }
      ulong j = n-nj;
      rng->buf_off = off + 8UL*k;

      for( ulong q=0UL; q<j; q++ ) {
        ulong sample = u[ h[ q ] ];
        u[ h[ q ] ] = u[ n-1UL-q ];
        if( FD_UNLIKELY( cursor+q==emit ) ) {
          out[ stored_cnt*out_stride + i ] = (fd_shred_dest_idx_t)sample;
          stored_cnt++;
          emit += stride;
        }
      }
      n      -= j;
      cursor += j;
    }
    sdest->unstaked_unremoved_cnt = n;
    max_dest_cnt = fd_ulong_max( max_dest_cnt, stored_cnt );

    /* The rest of my destinations are past the end of the tree */
    for( ulong j=stored_cnt; j<dest_cnt; j++ ) out[ j*out_stride + i ] = FD_SHRED_DEST_NO_DEST;

    fd_wsample_restore_all( sdest->staked );

  }
  fd_ulong_store_if( !!opt_max_dest_cnt, opt_max_dest_cnt, max_dest_cnt );
  return out;
}

fd_shred_dest_idx_t
fd_shred_dest_pubkey_to_idx( fd_shred_dest_t   * sdest,
                             fd_pubkey_t const * pubkey     ) {
  if( FD_UNLIKELY( !memcmp( pubkey, null_pubkey.uc, 32UL ) ) ) return FD_SHRED_DEST_NO_DEST;

  return pubkey_map_query( sdest, pubkey );
}

fd_shred_dest_idx_t
fd_shred_dest_leader_for_slot( fd_shred_dest_t const * sdest,
                               ulong slot ) {
  fd_pubkey_t const * leader = fd_epoch_leaders_get( sdest->lsched, slot );
  if( FD_UNLIKELY( !leader ) ) return FD_SHRED_DEST_NO_DEST;

  fd_shred_dest_idx_t idx = pubkey_map_query( sdest, leader );
  if( FD_UNLIKELY( idx==sdest->source_validator_orig_idx ) ) return FD_SHRED_DEST_NO_DEST;

  return idx;
}

