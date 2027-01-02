#ifndef HEADER_fd_src_flamenco_genesis_fd_genesis_parse_h
#define HEADER_fd_src_flamenco_genesis_fd_genesis_parse_h

#include "../fd_flamenco_base.h"

/* Hardcoded genesis array limits */
#define FD_GENESIS_BUILTIN_MAX_COUNT (16UL)

/* FD_GENESIS_ACCOUNT_MIN_SZ is the smallest bincode encoding of one
   genesis account (32 pubkey + 8 lamports + 8 data_len + 0 data +
   32 owner + 1 executable + 8 rent_epoch).  A blob of N bytes can
   therefore hold at most N/FD_GENESIS_ACCOUNT_MIN_SZ accounts, which is
   how callers size the account offset table (see fd_genesis_account_max). */
#define FD_GENESIS_ACCOUNT_MIN_SZ (89UL)

#define FD_GENESIS_ACCOUNT_MAX( blob_sz_max ) ((blob_sz_max)/FD_GENESIS_ACCOUNT_MIN_SZ)

#define FD_GENESIS_ALIGN (8UL)
#define FD_GENESIS_FOOTPRINT( account_max ) (sizeof(fd_genesis_t) + (account_max)*sizeof(fd_genesis_account_off_t))

#define FD_GENESIS_TYPE_TESTNET     (0)
#define FD_GENESIS_TYPE_MAINNET     (1)
#define FD_GENESIS_TYPE_DEVNET      (2)
#define FD_GENESIS_TYPE_DEVELOPMENT (3)

struct fd_genesis_account_off {
  ulong pubkey_off;
  ulong owner_off;
};
typedef struct fd_genesis_account_off fd_genesis_account_off_t;

struct fd_genesis_builtin_off {
  ulong data_len_off;
  ulong pubkey_off;
};
typedef struct fd_genesis_builtin_off fd_genesis_builtin_off_t;

/* fd_genesis_t helps interpret a genesis blob.  Contains deserialized
   values and offsets to binary account data.  The account offset table
   is a trailing flexible array sized by the caller (fd_genesis_new with
   fd_genesis_footprint), so instances must be allocated with the
   footprint for the desired capacity and not declared directly. */

struct fd_genesis {
  ulong creation_time;
  uint  cluster_type;

  struct {
    ulong ticks_per_slot;
    ulong tick_duration_secs;
    ulong tick_duration_ns;
    ulong target_tick_count;
    ulong hashes_per_tick;
  } poh;

  struct {
    ulong target_lamports_per_signature;
    ulong target_signatures_per_slot;
    ulong min_lamports_per_signature;
    ulong max_lamports_per_signature;
    uchar burn_percent;
  } fee_rate_governor;

  struct {
    ulong  lamports_per_uint8_year;
    double exemption_threshold;
    uchar  burn_percent;
  } rent;

  struct {
    double initial;
    double terminal;
    double taper;
    double foundation;
    double foundation_term;
  } inflation;

  struct {
    ulong slots_per_epoch;
    ulong leader_schedule_slot_offset;
    uchar warmup;
    ulong first_normal_epoch;
    ulong first_normal_slot;
  } epoch_schedule;

  ulong builtin_cnt;
  ulong account_cnt;

  fd_genesis_builtin_off_t builtin[ FD_GENESIS_BUILTIN_MAX_COUNT ];

  ulong account_max; /* capacity of account[], set by fd_genesis_new */
  fd_genesis_account_off_t account[];
};

typedef struct fd_genesis fd_genesis_t;

struct fd_genesis_account {
  fd_pubkey_t   pubkey;
  int           executable;
  ulong         lamports;
  fd_pubkey_t   owner;
  ulong         data_len;
  uchar const * data;
};

typedef struct fd_genesis_account fd_genesis_account_t;

struct fd_genesis_builtin {
  fd_pubkey_t   pubkey;
  ulong         data_len;
  uchar const * data;
};

typedef struct fd_genesis_builtin fd_genesis_builtin_t;

FD_PROTOTYPES_BEGIN

/* fd_genesis_account_max returns the largest account count a genesis
   blob of at most blob_sz_max bytes can encode.  Use it to size the
   account offset table of an fd_genesis_t that will parse blobs bounded
   by blob_sz_max (e.g. development.genesis.max_file_size_mib). */

FD_FN_CONST static inline ulong
fd_genesis_account_max( ulong blob_sz_max ) {
  return FD_GENESIS_ACCOUNT_MAX( blob_sz_max );
}

/* fd_genesis_{align,footprint} describe the memory region backing an
   fd_genesis_t able to hold account_max account offsets (account_max
   may be 0; the caller bounds it, e.g. via fd_genesis_account_max).

   fd_genesis_new formats such a region and returns the fd_genesis_t to
   pass to fd_genesis_parse.  Returns NULL and logs a warning if mem is
   NULL or misaligned.  There is deliberately no join/leave/delete: the
   object is private to the caller and never shared across processes. */

FD_FN_CONST ulong
fd_genesis_align( void );

FD_FN_CONST ulong
fd_genesis_footprint( ulong account_max );

fd_genesis_t *
fd_genesis_new( void * mem,
                ulong  account_max );

/* fd_genesis_parse decodes a bincode-encoded 'GenesisConfig'.
   The genesis blob is found in the genesis archive, e.g.
   GET http://<rpc>/genesis.tar.bz2

   Agave type definition:
   https://github.com/anza-xyz/solana-sdk/blob/genesis-config%40v3.0.0/genesis-config/src/lib.rs#L59

   Decodes the message at bin of size bin_sz.  On success, populates
   and returns the fd_genesis_t object.  On failure, returns NULL
   (may log a warning).  Reasons for failure include:
   - Deserialize failed (invalid bincode?)
   - Hardcoded limit exceeded (builtin count, slots per epoch,
     leader schedule slot offset)
   - Account count exceeds the capacity genesis was created with (only
     possible for a malformed blob when the capacity was derived from
     the blob size bound with fd_genesis_account_max)
   - Garbage trailing data */

fd_genesis_t *
fd_genesis_parse( fd_genesis_t * genesis,
                  uchar const *  bin,
                  ulong          bin_sz );

/* Account/builtin getter */

fd_genesis_account_t *
fd_genesis_account( fd_genesis_t const *   genesis,
                    uchar const *          bin,
                    fd_genesis_account_t * out,
                    ulong                  idx );

fd_genesis_builtin_t *
fd_genesis_builtin( fd_genesis_t const *   genesis,
                    uchar const *          bin,
                    fd_genesis_builtin_t * out,
                    ulong                  idx );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_genesis_fd_genesis_parse_h */
