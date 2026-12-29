#include "../fd_slow_udp.c"

extern void
fdSlowTxCallback( void *  ctx,
                  uint    src_ip4,
                  ushort  src_port,
                  uint    dst_ip4,
                  ushort  dst_port,
                  uchar * data,
                  ulong   data_sz );

void
fd_slow_udp_go_tx_trampoline( void *        ctx,
                              uint          src_ip4,
                              ushort        src_port,
                              uint          dst_ip4,
                              ushort        dst_port,
                              uchar const * data,
                              ulong         data_sz ) {
  fdSlowTxCallback( ctx, src_ip4, src_port, dst_ip4, dst_port, (uchar *)(ulong)data, data_sz );
}
