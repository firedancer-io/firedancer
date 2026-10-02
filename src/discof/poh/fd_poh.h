#ifndef HEADER_fd_src_discof_poh_fd_poh_h
#define HEADER_fd_src_discof_poh_fd_poh_h

#include "../../disco/pack/fd_pack.h"
#include "../../disco/shred/fd_shred_batch.h"

/* The maximum number of microblocks pack may put in a slot.  This is
   not consensus critical.  Alpenglow has one tick per block, so the
   hash budget does not bound microblocks.  The budget is instead how
   many minimum size entries fit in max_data_shreds, shredded the way
   pack sizes its data limit (fd_shred_batch_pack_data_max): 161,070 at
   32,768 shreds, and never below the old fixed 131,072.  Pack's data
   limit stops landing entries first, so only microblocks that do not
   land (data rebated, count not) can reach it. */

FD_FN_CONST static inline ulong
fd_poh_alpenglow_max_microblocks_per_slot( ulong max_data_shreds ) {
  ulong entry_max = sizeof(fd_entry_batch_header_t)+FD_TPU_MTU;
  ulong entry_min = sizeof(fd_entry_batch_header_t)+FD_TXN_MIN_SERIALIZED_SZ;
  return fd_ulong_max( fd_shred_batch_pack_data_max( max_data_shreds, entry_max )/entry_min, 131072UL );
}

/* Per-transaction lifecycle timing for a leader block, captured by poh
   in mix order for telemetry purposes.  The records are stored in a
   shared txn_timing[] array. */

struct fd_leader_txn_timing_rec {
  long received_ns;
  long dispatched_ticks;
  long replayed_ticks;
  long poh_mixed_ticks;
};

typedef struct fd_leader_txn_timing_rec fd_leader_txn_timing_rec_t;

FD_STATIC_ASSERT( sizeof(fd_leader_txn_timing_rec_t)==32UL, leader_txn_timing_rec );

/* The ldr_tt object holds FD_LEADER_TXN_TIMING_TABLE_CNT tables back to
   back, each with room for config->limits.max_txn_per_slot records, so
   the table stride is a runtime value: index them with
   fd_leader_txn_timing_table(). */

struct fd_leader_txn_timing_table {
  ulong slot;
  ulong cnt;
  fd_leader_txn_timing_rec_t rec[]; /* max_txn_per_slot */
};

typedef struct fd_leader_txn_timing_table fd_leader_txn_timing_table_t;

#define FD_LEADER_TXN_TIMING_TABLE_CNT (2UL)

FD_FN_CONST static inline ulong
fd_leader_txn_timing_table_footprint( ulong max_txn_per_slot ) {
  return sizeof(fd_leader_txn_timing_table_t)+max_txn_per_slot*sizeof(fd_leader_txn_timing_rec_t);
}

FD_FN_CONST static inline fd_leader_txn_timing_table_t const *
fd_leader_txn_timing_table_const( fd_leader_txn_timing_table_t const * tables,
                                  ulong                                idx,
                                  ulong                                max_txn_per_slot ) {
  return (fd_leader_txn_timing_table_t const *)( (uchar const *)tables + idx*fd_leader_txn_timing_table_footprint( max_txn_per_slot ) );
}

FD_FN_CONST static inline fd_leader_txn_timing_table_t *
fd_leader_txn_timing_table( fd_leader_txn_timing_table_t * tables,
                            ulong                          idx,
                            ulong                          max_txn_per_slot ) {
  return (fd_leader_txn_timing_table_t *)fd_leader_txn_timing_table_const( tables, idx, max_txn_per_slot );
}

struct fd_poh_leader_slot_ended {
  int   completed;
  ulong slot;
  uchar blockhash[ 32UL ];

  ulong timing_table_idx;

  ulong microblock_count;
  ulong pack_block_cost;
  ulong pack_data_bytes;
  ulong bundle_txn_count;
  int   pack_end_reason;
  long  pack_start_ns;
  long  pack_end_ns;
};

typedef struct fd_poh_leader_slot_ended fd_poh_leader_slot_ended_t;

/* fd_motor_prefix_drained tells replay that no further microblock reads
   that bank anymore, so replay can release it. Motor sends this after
   it has published the UpdateParent marker. */

#define FD_POH_SIG_PREFIX_DRAINED (1UL)

struct fd_motor_prefix_drained {
  ulong slot;
  ulong bank_idx; /* the old bank */
  ulong bank_seq;
};
typedef struct fd_motor_prefix_drained fd_motor_prefix_drained_t;

struct fd_poh_out_private {
  ulong       idx;
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
};

typedef struct fd_poh_out_private fd_poh_out_t;

#endif /* HEADER_fd_src_discof_poh_fd_poh_h */
