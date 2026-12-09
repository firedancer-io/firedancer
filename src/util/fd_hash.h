#ifndef HEADER_fd_src_util_fd_hash_h
#define HEADER_fd_src_util_fd_hash_h

#include "fd_hash32.h"

#define FD_HASH_HAS_AES FD_HASH32_HAS_AES

/* A shared hash context keeps the fixed-32 cache first, followed by the
   eight AES lane masks for variable-length inputs.  Map hash
   macros borrow an opaque pointer to this context: fd_hash32 consumes
   the initial member, fd_hash consumes the full context, and scalar
   hashes may FD_LOAD the first word.  No pointers are stored here.

   Initialize once from a private scalar seed.  Expansion retains at
   most 64 secret bits; neither public seeds nor the XXH3 fallback carry
   a HashDoS resistance guarantee. */
struct fd_hash_seed {
  fd_hash32_seed_t seed32;
  ulong            key[16];
};

#include "fd_hash_aes.h"

FD_PROTOTYPES_BEGIN

fd_hash_seed_t *
fd_hash_seed_init( fd_hash_seed_t * seed,
                   ulong            scalar );

/* Hash a 32-byte key followed by a 64-bit tag as one 40-byte message.
   Keep the fields separate: XOR-combining them before hashing would
   admit seed-independent cancellations between distinct tuples.
   Inlined on AES targets; always equal to fd_hash( seed, key||tag, 40 )
   (checked by test_hash_general and fuzz_hash). */
FD_FN_PURE static inline ulong
fd_hash_tagged( fd_hash_seed_t const * seed,
                void const *           key,
                ulong                  tag ) {
#if FD_HASH_HAS_AES
  return fd_hash_private_aes_tagged( seed, key, tag );
#else
  ulong message[5];
  memcpy( message, key, 32UL );
  message[4] = tag;
  return fd_hash( seed, message, sizeof(message) );
#endif
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_util_fd_hash_h */
