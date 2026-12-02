#ifndef HEADER_fd_src_flamenco_alpenglow_fd_vote_queue_h
#define HEADER_fd_src_flamenco_alpenglow_fd_vote_queue_h

/* fd_vote_queue accumulates the LtHash change of the footer vote
   accounts a footer stores, streaming data continuously through
   fd_blake3_pipe_t. */

#include "fd_footer_cache.h"
#include "../accdb/fd_accdb.h"

#define FD_VOTE_QUEUE_ALIGN     (FD_BLAKE3_PIPE_ALIGN)
#define FD_VOTE_QUEUE_FOOTPRINT (sizeof(fd_lthash_value_t) + FD_BLAKE3_PIPE_FOOTPRINT)

struct fd_vote_queue;
typedef struct fd_vote_queue fd_vote_queue_t;

FD_PROTOTYPES_BEGIN

/* fd_vote_queue_init formats mem as an empty queue. */

fd_vote_queue_t *
fd_vote_queue_init( void * mem );

/* fd_vote_queue_store records acc's change from its prior image to its
   new one.  memo (NULL for none) is the account's slot and takes the
   new image.  Any ephemeral pointers into acc are ingested before
   return, so acc may be released immediately after. */

void
fd_vote_queue_store( fd_vote_queue_t *        q,
                     fd_acc_t const *         acc,
                     fd_footer_cache_memo_t * memo );

/* fd_vote_queue_fini hashes what is left and returns the total lthash
   change. */

fd_lthash_value_t const *
fd_vote_queue_fini( fd_vote_queue_t * q );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_alpenglow_fd_vote_queue_h */
