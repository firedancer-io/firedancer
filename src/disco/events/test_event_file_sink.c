#include "fd_event_file_sink.h"
#include "generated/fd_event_gen.h"

#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  char const * out_path = getenv( "TEST_EVENTS_OUT" );
  char tmpl[] = "/tmp/test_event_file_sink_XXXXXX";
  int fd;
  int unlink_on_exit = 0;
  if( out_path ) {
    fd = open( out_path, O_RDWR | O_CREAT | O_TRUNC, 0644 );
  } else {
    fd = mkstemp( tmpl );
    unlink_on_exit = 1;
  }
  FD_TEST( fd>=0 );

  ulong align     = fd_event_file_sink_align();
  ulong footprint = fd_ulong_align_up( fd_event_file_sink_footprint(), align );
  void * mem      = aligned_alloc( align, footprint );
  FD_TEST( mem );

  fd_event_file_sink_t * sink = fd_event_file_sink_init( mem, fd );
  FD_TEST( sink );
  FD_TEST( fd_event_tl!=NULL );

  /* 1. Single-iov event: runtime_reward */
  fd_event_runtime_reward_t rw = {0};
  rw.bank_seq      = 1UL;
  rw.slot          = 42UL;
  rw.epoch         = 1UL;
  rw.kind          = FD_EVENT_RUNTIME_REWARD_KIND_STAKE;
  rw.pubkey[0]     = 0xAA;
  rw.prev_lamports = 1000UL;
  rw.lamports      = 1500UL;
  fd_event_report_runtime_reward( &rw );

  /* 2. Gather event (dynamic arrays): runtime_txn */
  static fd_event_runtime_txn_t txn;
  fd_memset( &txn, 0, sizeof(txn) );
  txn.bank_seq             = 1UL;
  txn.slot                 = 42UL;
  txn.index_in_slot        = 0UL;
  txn.signature[0]         = 0x11;
  txn.fee_payer[0]         = 0x22;
  txn.is_committable       = 1;
  txn.execution_fee        = 5000UL;
  txn.account_diffs_cnt    = 1UL;
  txn.account_diffs[0].pubkey[0]     = 0x22;
  txn.account_diffs[0].owner[0]      = 0x01;
  txn.account_diffs[0].prev_lamports = 10000UL;
  txn.account_diffs[0].lamports      = 5000UL;
  txn.account_diffs[0].prev_data_sz  = 16UL;
  txn.account_diffs[0].data_sz       = 16UL;
  fd_event_report_runtime_txn( &txn );

  /* 3. Gather event (dynamic arrays): runtime_block */
  static fd_event_runtime_block_t blk;
  fd_memset( &blk, 0, sizeof(blk) );
  blk.bank_seq         = 1UL;
  blk.slot             = 42UL;
  blk.parent_slot      = 41UL;
  blk.epoch            = 1UL;
  blk.bank_hash[0]     = 0x33;
  blk.prev_bank_hash[0]= 0x44;
  blk.num_transactions = 1UL;
  blk.num_signatures   = 1UL;
  blk.execution_fees   = 5000UL;
  blk.capitalization   = 999999UL;
  blk.sysvar_diffs_cnt = 1UL;
  blk.sysvar_diffs[0].pubkey[0]     = 0x55;
  blk.sysvar_diffs[0].prev_lamports = 100UL;
  blk.sysvar_diffs[0].lamports      = 100UL;
  blk.sysvar_diffs[0].prev_data_sz  = 40UL;
  blk.sysvar_diffs[0].data_sz       = 40UL;
  fd_event_report_runtime_block( &blk );

  fd_event_file_sink_fini( sink );
  FD_TEST( fd_event_tl==NULL );

  off_t sz = lseek( fd, 0, SEEK_END );
  FD_TEST( sz>0 );
  FD_LOG_NOTICE(( "wrote %ld bytes across 3 events", (long)sz ));

  close( fd );
  if( unlink_on_exit ) unlink( tmpl );
  free( mem );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
