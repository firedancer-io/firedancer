#ifndef HEADER_fd_src_ballet_lthash_fd_lthash_adder_h
#define HEADER_fd_src_ballet_lthash_fd_lthash_adder_h

/* fd_lthash_adder.h is an optimized pipelined streaming LtHash
   accumulator built directly on fd_blake3_pipe_t.

   Handles arbitrary message sizes (0 bytes to 2 TiB), weaving messages
   and their hash tree nodes continuously through all available SIMD
   lanes, and fusing LtHash uint16 addition/subtraction directly into
   the 2048B XOF output stage.

   Usage:

     fd_lthash_value_t sum[1];
     fd_lthash_zero( sum );
     fd_lthash_adder_t adder[1];
     fd_lthash_adder_new( adder );
     for( ... each value ... ) fd_lthash_adder_push( adder, sum, ... );
     fd_lthash_adder_flush( adder, sum );
     fd_lthash_adder_delete( adder ); */

#include "../blake3/fd_blake3.h"
#include "../lthash/fd_lthash.h"

#define FD_LTHASH_ADDER_ALIGN FD_BLAKE3_PIPE_ALIGN

struct __attribute__((aligned(FD_LTHASH_ADDER_ALIGN))) fd_lthash_adder {
  fd_blake3_pipe_t pipe;
};

typedef struct fd_lthash_adder fd_lthash_adder_t;

FD_PROTOTYPES_BEGIN

/* fd_lthash_adder_{new,delete} {initializes,destroys} an lthash_adder. */

fd_lthash_adder_t *
fd_lthash_adder_new( fd_lthash_adder_t * adder );

void *
fd_lthash_adder_delete( fd_lthash_adder_t * adder );

/* fd_lthash_adder_push enqueues an addition of LtHash(input) into sum.
   input may be modified or freed immediately after return. */

static inline void
fd_lthash_adder_push( fd_lthash_adder_t * adder,
                      fd_lthash_value_t * sum,
                      void const *        input,
                      ulong               input_sz ) {
  fd_blake3_pipe_push_xof2048( &adder->pipe, input, input_sz, NULL, sum->words, 0, 0 );
}

/* fd_lthash_adder_sub enqueues a subtraction of LtHash(input) from sum.
   input may be modified or freed immediately after return. */

static inline void
fd_lthash_adder_sub( fd_lthash_adder_t * adder,
                     fd_lthash_value_t * sum,
                     void const *        input,
                     ulong               input_sz ) {
  fd_blake3_pipe_push_xof2048( &adder->pipe, input, input_sz, NULL, sum->words, 1, 0 );
}

/* fd_lthash_adder_flush commits all previously enqueued additions and
   subtractions to their respective accumulators. */

static inline void
fd_lthash_adder_flush( fd_lthash_adder_t * adder,
                       fd_lthash_value_t * sum ) {
  (void)sum;
  fd_blake3_pipe_flush( &adder->pipe );
}

/* fd_lthash_pipe_push_solana_account submits a Solana account image
   (lamports || data || executable || owner || pubkey) to a pipelined
   BLAKE3 engine.  out and sum may each be NULL or non-NULL; when sum
   is non-NULL, sub==0 adds and sub!=0 subtracts.  data follows borrowed
   lifetime semantics; all other fields are copied on push. */

static inline void
fd_lthash_pipe_push_solana_account(
    fd_blake3_pipe_t *  pipe,
    fd_lthash_value_t * out,
    fd_lthash_value_t * sum,
    int                 sub,
    int                 borrowed,
    void const *        pubkey,
    uchar const *       data,
    ulong               data_sz,
    ulong               lamports,
    uchar               executable,
    void const *        owner
) {
  uchar footer[ 65 ];
  footer[ 0 ] = executable;
  fd_memcpy( footer +  1, owner,  32UL );
  fd_memcpy( footer + 33, pubkey, 32UL );
  fd_blake3_pipe_push_xof2048_3( pipe,
                                 &lamports, sizeof(ulong),
                                 data,      data_sz,
                                 footer,    sizeof(footer),
                                 out ? out->bytes : NULL,
                                 sum ? sum->words : NULL,
                                 sub,
                                 borrowed );
}

/* fd_lthash_adder_push_solana_account enqueues an addition of a Solana
   account's LtHash into sum.  data may be modified or freed immediately
   after return. */

static inline void
fd_lthash_adder_push_solana_account(
    fd_lthash_adder_t * adder,
    fd_lthash_value_t * sum,
    void const *        pubkey,
    uchar const *       data,
    ulong               data_sz,
    ulong               lamports,
    uchar               executable,
    void const *        owner
) {
  fd_lthash_pipe_push_solana_account( &adder->pipe, NULL, sum, 0, 0,
                                      pubkey, data, data_sz, lamports, executable, owner );
}

/* fd_lthash_adder_sub_solana_account enqueues a subtraction of a Solana
   account's LtHash from sum.  data may be modified or freed immediately
   after return. */

static inline void
fd_lthash_adder_sub_solana_account(
    fd_lthash_adder_t * adder,
    fd_lthash_value_t * sum,
    void const *        pubkey,
    uchar const *       data,
    ulong               data_sz,
    ulong               lamports,
    uchar               executable,
    void const *        owner
) {
  fd_lthash_pipe_push_solana_account( &adder->pipe, NULL, sum, 1, 0,
                                      pubkey, data, data_sz, lamports, executable, owner );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_lthash_fd_lthash_adder_h */
