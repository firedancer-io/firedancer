#ifndef HEADER_fd_src_disco_fd_disco_base_h
#define HEADER_fd_src_disco_fd_disco_base_h

#include "../tango/fd_tango.h"
#include "../ballet/shred/fd_shred.h"
#include "../ballet/txn/fd_txn.h"
#include "../flamenco/fd_flamenco_base.h"
#include "../util/wksp/fd_wksp_private.h"

#define DST_PROTO_OUTGOING     (0UL)
#define DST_PROTO_TPU_UDP      (1UL)
#define DST_PROTO_TPU_QUIC     (2UL)
#define DST_PROTO_SHRED        (3UL)
#define DST_PROTO_REPAIR       (4UL)
#define DST_PROTO_GOSSIP       (5UL)
#define DST_PROTO_RSERVE       (7UL)
#define DST_PROTO_VOTOR_CLIENT (8UL)
#define DST_PROTO_VOTOR_SERVER (9UL)

#define POH_PKT_TYPE_MICROBLOCK      (0UL)

/* FD_NET_MTU is the max full packet size, with ethernet, IP, and UDP
   headers that can go in or out of the net tile.  2048 is the maximum
   XSK entry size, so this value follows naturally. */

#define FD_NET_MTU (2048UL)

/* FD_TPU_MTU is the max serialized byte size of a txn sent over TPU.

   As per SIMD-742, this is 8192 bytes. */

#define FD_TPU_MTU (8192UL)

/* FD_GOSSIP_MTU is the max sz of a gossip packet:

   Minimum MTU of IPv6 packet - IPv6 header - UDP header
                         1280 -          40 -          8 */

#define FD_GOSSIP_MTU (1232UL)

#define FD_NETMUX_SIG_MIN_HDR_SZ (42UL) /* The default header size, which means no vlan tags and no IP options. */

/* These limits are defined here to prevent circular dependencies, and
   statically asserted they are calculated correctly in the relevant
   places.  We get one bound using transactions that consume the minimum
   number of CUs and another bound using the minimum size transactions.
   The overall bound is the lower of the two.  The shred bound uses the
   200ms slot params (16384 shreds). The CU bound uses the largest block
   cost limit the raise_block_limit_200ms feature gates can set (100M
   CUs). */
#define FD_MAX_TXN_PER_SLOT_CU    98039UL
#define FD_MAX_TXN_PER_SLOT_SHRED 136306UL
#define FD_MAX_TXN_PER_SLOT       98039UL
FD_STATIC_ASSERT( FD_MAX_TXN_PER_SLOT<=FD_MAX_TXN_PER_SLOT_CU&&FD_MAX_TXN_PER_SLOT<=FD_MAX_TXN_PER_SLOT_SHRED, max_txn_per_slot );
FD_STATIC_ASSERT( FD_MAX_TXN_PER_SLOT>=FD_MAX_TXN_PER_SLOT_CU||FD_MAX_TXN_PER_SLOT>=FD_MAX_TXN_PER_SLOT_SHRED, max_txn_per_slot );


FD_PROTOTYPES_BEGIN

 /* hdr_sz is the total size of network headers, including eth, ip, udp.
    Also required for outgoing packets consumed by the socket tile.
    For incoming packets, hash_{ip_addr,port} are the source IP and port,
    for outgoing packets, they are the destination IP and port. */
FD_FN_CONST static inline ulong
fd_disco_netmux_sig( uint   hash_ip_addr,
                     ushort hash_port,
                     uint   ip_addr,
                     ulong  proto,
                     ulong  hdr_sz ) {
  /* The size of an Ethernet header is 14+4k bytes, where 0<=k<=3 (?) is
     the number of vlan tags.  The size of an IP header is 4j, where
     5<=j<=15 is the size given in the header.  The size of a UDP header
     is 8B.  Thus, the total sum of these is 42+4i, where i=k+j-5,
     0<=i<=13.  Since bits are at a premium here, we compress the header
     size by just storing i. */
  ulong hdr_sz_i = ((hdr_sz - 42UL)>>2)&0xFUL;
  ulong hash     = 0xfffffUL & fd_ulong_hash( (ulong)hash_ip_addr | ((ulong)hash_port<<32) );
  return (hash<<44) | ((hdr_sz_i&0xFUL)<<40UL) | ((proto&0xFFUL)<<32UL) | ((ulong)ip_addr);
}

FD_FN_CONST static inline ulong fd_disco_netmux_sig_hash ( ulong sig ) { return (sig>>44UL); }
FD_FN_CONST static inline ulong fd_disco_netmux_sig_proto( ulong sig ) { return (sig>>32UL) & 0xFFUL; }
FD_FN_CONST static inline uint  fd_disco_netmux_sig_ip   ( ulong sig ) { return (uint)(sig & 0xFFFFFFFFUL); }

/* fd_disco_netmux_sig_hdr_sz extracts the total size of the Ethernet,
   IP, and UDP headers from the netmux signature field.  The UDP payload
   of the packet stored in the corresponding frag begins at the returned
   offset. */
FD_FN_CONST static inline ulong  fd_disco_netmux_sig_hdr_sz( ulong sig ) { return 4UL*((sig>>40UL) & 0xFUL) + 42UL; }

FD_FN_CONST static inline ulong
fd_disco_poh_sig( ulong slot,
                  ulong pkt_type,
                  ulong execle_tile ) {
   /* The high 6 bits of the low byte of the signature field is the
      execle idx.  Execles will filter to only handle frags with their
      own idx.  The higher 7 bytes are the slot number.  Technically,
      the slot number is a ulong, but it won't hit 256^7 for about 10^9
      years at the current rate.  The lowest bits of the low byte is the
      packet type. */
  return (slot << 8) | ((execle_tile & 0x3FUL) << 2) | (pkt_type & 0x3UL);
}

FD_FN_CONST static inline ulong fd_disco_poh_sig_pkt_type( ulong sig ) { return (sig & 0x3UL); }
FD_FN_CONST static inline ulong fd_disco_poh_sig_slot( ulong sig ) { return (sig >> 8); }
FD_FN_CONST static inline ulong fd_disco_poh_sig_execle_tile( ulong sig ) { return (sig >> 2) & 0x3FUL; }

FD_FN_CONST static inline ulong
fd_disco_execle_sig( ulong slot,
                     ulong pack_idx ) {
  return (slot << 32) | (pack_idx & 0xFFFFFFFFUL);
}

FD_FN_CONST static inline ulong fd_disco_execle_sig_slot( ulong sig ) { return (sig >> 32); }
FD_FN_CONST static inline ulong fd_disco_execle_sig_pack_idx( ulong sig ) { return sig & 0xFFFFFFFFUL; }

FD_FN_PURE static inline ulong
fd_disco_compact_chunk0( void * wksp ) {
  return (((struct fd_wksp_private *)wksp)->gaddr_lo) >> FD_CHUNK_LG_SZ;
}

FD_FN_PURE static inline ulong
fd_disco_compact_wmark( void * wksp, ulong mtu ) {
  ulong chunk_mtu  = ((mtu + 2UL*FD_CHUNK_SZ-1UL) >> (1+FD_CHUNK_LG_SZ)) << 1;
  ulong wksp_hi = ((struct fd_wksp_private *)wksp)->gaddr_hi;
  return (wksp_hi >> FD_CHUNK_LG_SZ) - chunk_mtu;
}

/* Returns 0 if not a durable nonce transaction and 1 if it may be a
   durable nonce transaction.  This is suitable for TPU purposes, but
   not for replay purposes, where it needs to be exact in all edge
   cases. */
FD_FN_PURE static inline int
fd_disco_tpu_is_durable_nonce( fd_txn_t const * txn,
                               uchar    const * payload ) {
  if( FD_UNLIKELY( txn->instr_cnt==0 ) ) return 0;

  fd_txn_instr_t const * ix0 = &txn->instr[ 0 ];
  fd_acct_addr_t const * prog0 = fd_txn_get_acct_addrs( txn, payload ) + ix0->program_id;
  /* First instruction must be SystemProgram nonceAdvance instruction */
  fd_acct_addr_t const system_program[1] = { { { 0 } } };
  if( FD_LIKELY( memcmp( prog0, system_program, sizeof(fd_acct_addr_t) ) ) )        return 0;

  /* instruction with three accounts and a four byte instruction data, a
     little-endian uint value 4 */
  if( FD_UNLIKELY( (ix0->data_sz!=4) | (ix0->acct_cnt!=3) ) ) return 0;

  if( FD_UNLIKELY( payload[ ix0->acct_off ]>=txn->acct_addr_cnt ) ) return 0;
  if( FD_UNLIKELY( !fd_txn_is_writable( txn, payload[ ix0->acct_off ] ) ) ) return 0;

  return fd_uint_load_4( payload + ix0->data_off )==4U;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_fd_disco_base_h */
