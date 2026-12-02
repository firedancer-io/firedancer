#include "fd_vote_queue.h"
#include "../../ballet/lthash/fd_lthash_adder.h"

/* Memo-backed images are pushed borrowed (reading directly from memo
   and writing into memo->lthash while accumulating into delta).
   Ephemeral images from acc are pushed copied so acc may be released
   immediately on return without draining the pipeline. */

struct __attribute__((aligned(FD_VOTE_QUEUE_ALIGN))) fd_vote_queue {
  fd_lthash_value_t delta[ 1 ];
  fd_blake3_pipe_t  pipe [ 1 ];
};

FD_STATIC_ASSERT( sizeof (fd_vote_queue_t)==FD_VOTE_QUEUE_FOOTPRINT, vote_queue_footprint );
FD_STATIC_ASSERT( alignof(fd_vote_queue_t)==FD_VOTE_QUEUE_ALIGN,     vote_queue_align     );

fd_vote_queue_t *
fd_vote_queue_init( void * mem ) {
  fd_vote_queue_t * q = (fd_vote_queue_t *)mem;
  fd_lthash_zero( q->delta );
  fd_blake3_pipe_init( q->pipe );
  return q;
}

void
fd_vote_queue_store( fd_vote_queue_t *        q,
                     fd_acc_t const *         acc,
                     fd_footer_cache_memo_t * memo ) {
  if( FD_UNLIKELY( memo && fd_blake3_pipe_has_out( q->pipe, memo->lthash.bytes ) ) ) {
    fd_blake3_pipe_flush( q->pipe );
  }

  fd_lthash_value_t const * pre = memo
    ? fd_footer_cache_memo_query( memo, acc->pubkey, acc->prior_owner, acc->prior_lamports,
                                  acc->prior_executable, acc->prior_data, acc->prior_data_len )
    : NULL;
  if( pre ) {
    fd_lthash_sub( q->delta, pre ); /* before the slot is overwritten */
  } else if( FD_LIKELY( acc->prior_lamports ) ) {
    fd_lthash_pipe_push_solana_account( q->pipe, NULL, q->delta, 1, 0,
                                        acc->pubkey, acc->prior_data, acc->prior_data_len,
                                        acc->prior_lamports, (uchar)!!acc->prior_executable, acc->prior_owner );
  }

  int kept = memo && fd_footer_cache_memo_insert( memo, acc->pubkey, acc->owner, acc->lamports,
                                                  acc->executable, acc->data, acc->data_len );
  FD_TEST( kept || !pre ); /* a hit's prior image fit */
  if( kept ) {
    if( FD_LIKELY( memo->lamports ) ) {
      fd_lthash_pipe_push_solana_account( q->pipe, &memo->lthash, q->delta, 0, 1,
                                          memo->pubkey, memo->data, memo->data_len,
                                          memo->lamports, (uchar)!!memo->executable, memo->owner );
    } else {
      fd_lthash_zero( &memo->lthash );
    }
  } else if( FD_LIKELY( acc->lamports ) ) {
    fd_lthash_pipe_push_solana_account( q->pipe, NULL, q->delta, 0, 0,
                                        acc->pubkey, acc->data, acc->data_len,
                                        acc->lamports, (uchar)!!acc->executable, acc->owner );
  }
}

fd_lthash_value_t const *
fd_vote_queue_fini( fd_vote_queue_t * q ) {
  fd_blake3_pipe_flush( q->pipe );
  return q->delta;
}
