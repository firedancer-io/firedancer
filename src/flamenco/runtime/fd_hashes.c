#include "fd_hashes.h"
#include "fd_bank.h"
#include "../../ballet/lthash/fd_lthash_adder.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../capture/fd_capture_ctx.h"

static void __attribute__((noinline))
hashes_account_lthash_large( uchar const         pubkey[ static FD_HASH_FOOTPRINT ],
                             uchar const         owner[ static FD_HASH_FOOTPRINT ],
                             ulong               lamports,
                             int                 executable,
                             uchar const *       data,
                             ulong               data_len,
                             fd_lthash_value_t * lthash_out ) {
  uchar footer[ 65 ];
  footer[ 0 ] = (uchar)!!executable;
  fd_memcpy( footer +  1, owner,  32UL );
  fd_memcpy( footer + 33, pubkey, 32UL );

  fd_blake3_t blake[1];
  fd_blake3_init( blake );
  fd_blake3_append( blake, &lamports, sizeof(ulong)  );
  fd_blake3_append( blake, data,      data_len       );
  fd_blake3_append( blake, footer,    sizeof(footer) );
  fd_blake3_fini_2048( blake, lthash_out->bytes );
}

void
fd_hashes_account_lthash_simple( uchar const         pubkey[ static FD_HASH_FOOTPRINT ],
                                 uchar const         owner[ static FD_HASH_FOOTPRINT ],
                                 ulong               lamports,
                                 int                 executable,
                                 uchar const *       data,
                                 ulong               data_len,
                                 fd_lthash_value_t * lthash_out ) {
  if( FD_UNLIKELY( !lamports ) ) {
    fd_lthash_zero( lthash_out );
    return;
  }

  if( FD_LIKELY( data_len <= FD_BLAKE3_CHUNK_SZ - 73UL ) ) {
    uchar buf[ FD_BLAKE3_CHUNK_SZ ];
    FD_STORE( ulong, buf, lamports );
    if( data_len ) fd_memcpy( buf + 8UL, data, data_len );
    buf[ 8UL + data_len ] = (uchar)!!executable;
    fd_memcpy( buf +  9UL + data_len, owner,  32UL );
    fd_memcpy( buf + 41UL + data_len, pubkey, 32UL );
    fd_blake3_hash_2048( buf, 73UL + data_len, lthash_out->bytes );
    return;
  }

  hashes_account_lthash_large( pubkey, owner, lamports, executable, data, data_len, lthash_out );
}

void
fd_hashes_account_lthash_xn( ulong                 n,
                             uchar const * const * pubkey,
                             uchar const * const * owner,
                             ulong const *         lamports,
                             int const *           executable,
                             uchar const * const * data,
                             ulong const *         data_len,
                             fd_lthash_value_t **  lthash_out ) {
  fd_blake3_pipe_t pipe[1];
  fd_blake3_pipe_init( pipe );

  for( ulong i=0UL; i<n; i++ ) {
    if( FD_UNLIKELY( !lamports[ i ] ) ) {
      fd_lthash_zero( lthash_out[ i ] );
      continue;
    }

    fd_lthash_pipe_push_solana_account( pipe, lthash_out[ i ], NULL, 0, 1,
                                        pubkey[ i ], data[ i ], data_len[ i ],
                                        lamports[ i ], (uchar)!!executable[ i ], owner[ i ] );
  }

  fd_blake3_pipe_flush( pipe );
}

void
fd_hashes_hash_bank( fd_lthash_value_t const * lthash,
                     fd_hash_t const *         prev_bank_hash,
                     fd_hash_t const *         last_blockhash,
                     ulong                     signature_count,
                     fd_hash_t *               hash_out ) {

  /* The bank hash for a slot is a sha256 of two sub-hashes:
     sha256(
        sha256( previous bank hash, signature count, last PoH blockhash ),
        lthash of the accounts modified in this slot
     )
  */
  fd_sha256_t sha;
  fd_sha256_init( &sha );
  fd_sha256_append( &sha, prev_bank_hash, sizeof( fd_hash_t ) );
  fd_sha256_append( &sha, (uchar const *) &signature_count, sizeof( ulong ) );
  fd_sha256_append( &sha, (uchar const *) last_blockhash, sizeof( fd_hash_t ) );
  fd_sha256_fini( &sha, hash_out->hash );

  fd_sha256_init( &sha );
  fd_sha256_append( &sha, (uchar const *) hash_out->hash, sizeof(fd_hash_t) );
  fd_sha256_append( &sha, (uchar const *) lthash->bytes,  sizeof(fd_lthash_value_t) );
  fd_sha256_fini( &sha, hash_out->hash );
}

static void
update_bank_lthash( fd_bank_t *               bank,
                    fd_lthash_value_t const * lthash_prev,
                    fd_lthash_value_t const * lthash_post ) {
  fd_lthash_value_t delta[1];
  fd_memcpy( delta, lthash_post, sizeof(fd_lthash_value_t) );
  fd_lthash_sub( delta, lthash_prev );

  fd_lthash_value_t * bank_lthash = fd_bank_lthash_locking_modify( bank );
  fd_lthash_add( bank_lthash, delta );
  fd_bank_lthash_end_locking_modify( bank );
}

void
fd_hashes_update_simple( fd_lthash_value_t *       lthash_post, /* out */
                         fd_lthash_value_t const * lthash_prev, /* in */
                         uchar const               pubkey[ static FD_HASH_FOOTPRINT ],
                         uchar const               owner[ static FD_HASH_FOOTPRINT ],
                         ulong                     lamports,
                         int                       executable,
                         uchar const *             data,
                         ulong                     data_len,
                         fd_bank_t               * bank,
                         fd_capture_ctx_t        * capture_ctx ) {
  if( bank->lthash_mode==FD_BANK_LTHASH_MODE_INBAND ) {
    fd_hashes_account_lthash_simple( pubkey, owner, lamports, executable, data, data_len, lthash_post );
    update_bank_lthash( bank, lthash_prev, lthash_post );
  } else if( bank->lthash_mode==FD_BANK_LTHASH_MODE_OOB_RECORD ) {
    fd_bank_lthash_record( bank, pubkey );
  }

  fd_hashes_capture_account( pubkey, owner, lamports, executable, data, data_len, bank, capture_ctx );
}

static void __attribute__((noinline))
hashes_update_pair_inband( uchar const   pubkey[ static FD_HASH_FOOTPRINT ],
                           uchar const   prev_owner[ static FD_HASH_FOOTPRINT ],
                           ulong         prev_lamports,
                           int           prev_executable,
                           uchar const * prev_data,
                           ulong         prev_data_len,
                           uchar const   owner[ static FD_HASH_FOOTPRINT ],
                           ulong         lamports,
                           int           executable,
                           uchar const * data,
                           ulong         data_len,
                           fd_bank_t *   bank ) {
  fd_lthash_value_t delta[1];
  fd_lthash_zero( delta );
  fd_blake3_pipe_t pipe[1];
  fd_blake3_pipe_init( pipe );
  if( FD_LIKELY( prev_lamports ) ) {
    fd_lthash_pipe_push_solana_account( pipe, NULL, delta, 1, 1,
                                        pubkey, prev_data, prev_data_len, prev_lamports, (uchar)!!prev_executable, prev_owner );
  }
  if( FD_LIKELY( lamports ) ) {
    fd_lthash_pipe_push_solana_account( pipe, NULL, delta, 0, 1,
                                        pubkey, data, data_len, lamports, (uchar)!!executable, owner );
  }
  fd_blake3_pipe_flush( pipe );

  fd_lthash_value_t * bank_lthash = fd_bank_lthash_locking_modify( bank );
  fd_lthash_add( bank_lthash, delta );
  fd_bank_lthash_end_locking_modify( bank );
}

void
fd_hashes_update_pair( uchar const        pubkey[ static FD_HASH_FOOTPRINT ],
                       uchar const        prev_owner[ static FD_HASH_FOOTPRINT ],
                       ulong              prev_lamports,
                       int                prev_executable,
                       uchar const *      prev_data,
                       ulong              prev_data_len,
                       uchar const        owner[ static FD_HASH_FOOTPRINT ],
                       ulong              lamports,
                       int                executable,
                       uchar const *      data,
                       ulong              data_len,
                       fd_bank_t *        bank,
                       fd_capture_ctx_t * capture_ctx ) {
  if( bank->lthash_mode==FD_BANK_LTHASH_MODE_INBAND ) {
    hashes_update_pair_inband( pubkey,
                               prev_owner, prev_lamports, prev_executable, prev_data, prev_data_len,
                               owner, lamports, executable, data, data_len,
                               bank );
  } else if( bank->lthash_mode==FD_BANK_LTHASH_MODE_OOB_RECORD ) {
    fd_bank_lthash_record( bank, pubkey );
  }

  fd_hashes_capture_account( pubkey, owner, lamports, executable, data, data_len, bank, capture_ctx );
}

void
fd_hashes_capture_account( uchar const        pubkey[ static FD_HASH_FOOTPRINT ],
                           uchar const        owner[ static FD_HASH_FOOTPRINT ],
                           ulong              lamports,
                           int                executable,
                           uchar const *      data,
                           ulong              data_len,
                           fd_bank_t *        bank,
                           fd_capture_ctx_t * capture_ctx ) {
  if( FD_LIKELY( !capture_ctx ||
                 !capture_ctx->capture_solcap ||
                 bank->f.slot<capture_ctx->solcap_start_slot ) ) return;

  fd_solana_account_meta_t solana_meta[1];
  fd_solana_account_meta_init( solana_meta, lamports, owner, executable );
  fd_capture_link_write_account_update(
    capture_ctx,
    capture_ctx->current_txn_idx,
    (fd_pubkey_t const *)pubkey,
    solana_meta,
    bank->f.slot,
    data,
    data_len );
}

void
fd_hashes_apply_hard_forks( fd_hash_t *            hash,
                            ulong                  slot,
                            ulong                  parent_slot,
                            fd_hard_fork_t const * hard_forks,
                            ulong                  hard_fork_cnt ) {
  ulong sum = 0UL;
  for( ulong i=0UL; i<hard_fork_cnt; i++ ) {
    if( FD_UNLIKELY( parent_slot<hard_forks[ i ].slot && hard_forks[ i ].slot<=slot ) ) sum += hard_forks[ i ].cnt;
  }

  if( FD_UNLIKELY( !sum ) ) return;

  ulong sum_le[ 1 ];
  FD_STORE( ulong, sum_le, sum );

  fd_sha256_t sha;
  fd_sha256_init( &sha );
  fd_sha256_append( &sha, hash->hash, sizeof(fd_hash_t) );
  fd_sha256_append( &sha, sum_le,     sizeof(ulong)     );
  fd_sha256_fini( &sha, hash->hash );
}
