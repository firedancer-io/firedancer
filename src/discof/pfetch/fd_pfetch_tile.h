#ifndef HEADER_fd_src_discof_pfetch_fd_pfetch_tile_h
#define HEADER_fd_src_discof_pfetch_fd_pfetch_tile_h

/* The pfetch (prefetch) tile starts disk reads of accounts that will be
   needed soon.  Replay sends it account keys on replay_pfetch, of each
   transaction it parses and of the stake accounts the next block pays
   epoch rewards to, and the tile calls fd_accdb_readahead on them.
   This is only a hint: the link is unreliable, and a lost or late
   message costs a normal disk read. */

#include "../../flamenco/fd_flamenco_base.h"

/* A message is an array of 1 to FD_PFETCH_KEY_MAX account keys.  The
   frag sz gives the count. */

#define FD_PFETCH_KEY_MAX (128UL)
#define FD_PFETCH_MTU     (FD_PFETCH_KEY_MAX*sizeof(fd_pubkey_t))

#endif /* HEADER_fd_src_discof_pfetch_fd_pfetch_tile_h */
