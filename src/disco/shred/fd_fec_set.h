#ifndef HEADER_fd_src_disco_shred_fd_fec_set_h
#define HEADER_fd_src_disco_shred_fd_fec_set_h

#include "../../ballet/shred/fd_shred.h"
#include "../../tango/fd_tango_base.h"

#define FD_FEC_SHRED_CNT 32

/* Maximum number of FECs in a slot is max number of shreds in a slot / 32 shreds per FEC */
#define FD_FEC_BLK_MAX (FD_SHRED_BLK_MAX / FD_FEC_SHRED_CNT)

/* When using Merkle shreds, an FEC set is essentially the transmission
   granularity.  Each FEC set has likely dozens of packets, but you have
   to construct the entire FEC set before you can send the first byte.
   Similarly, on the receive side, in order to validate an FEC set, you
   have to receive or reconstruct the whole thing.  */

struct __attribute__((aligned(FD_CHUNK_ALIGN))) fd_fec_set {
  /* Compact bitset of whether we've received the shred or not. */
  uint data_shred_rcvd;
  uint parity_shred_rcvd;
  ulong turbine_shred_rcvd;
  ulong repair_shred_rcvd;

  union {
    fd_shred_t s[ 1 ];
    uchar      b[ FD_SHRED_MIN_SZ ]; /* data shreds never exceed min_sz */
  } data_shreds[ FD_FEC_SHRED_CNT ];
  union {
    fd_shred_t s[ 1 ];
    uchar      b[ FD_SHRED_MAX_SZ ];
  } parity_shreds[ FD_FEC_SHRED_CNT ];
};
typedef struct fd_fec_set fd_fec_set_t;

/* An in-progress FEC set holds at most FD_FEC_SHRED_CNT (32) received
   shreds before completing.  Storing received shreds densely in 32
   slots instead of a 64-shred fd_fec_set_t halves pending FEC memory.
   slot_to_idx[ k ] maps dense slot k to its logical shred index in
   [0, 2*FD_FEC_SHRED_CNT) (0..31 data, 32..63 parity); idx_to_slot[ idx ]
   maps a received logical shred index back to its dense slot for O(1)
   duplicate lookup. */

struct __attribute__((aligned(FD_CHUNK_ALIGN))) fd_fec_pending {
  uint  data_shred_rcvd;
  uint  parity_shred_rcvd;
  ulong turbine_shred_rcvd;
  ulong repair_shred_rcvd;

  uchar slot_to_idx[ FD_FEC_SHRED_CNT ];
  uchar idx_to_slot[ 2UL*FD_FEC_SHRED_CNT ];

  union {
    fd_shred_t s[ 1 ];
    uchar      b[ FD_SHRED_MAX_SZ ];
  } shreds[ FD_FEC_SHRED_CNT ];
};
typedef struct fd_fec_pending fd_fec_pending_t;

#endif /* HEADER_fd_src_disco_shred_fd_fec_set_h */
