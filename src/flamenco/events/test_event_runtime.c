#include "fd_event_runtime.h"

static void
init_test_txn( fd_txn_p_t *  txn_p,
               fd_txn_in_t * txn_in ) {
  fd_memset( txn_p,  0, sizeof(*txn_p) );
  fd_memset( txn_in, 0, sizeof(*txn_in) );
  fd_txn_t * txn = TXN( txn_p );
  txn->signature_cnt = 1;
  txn->signature_off = 1;
  txn->instr_cnt     = 0;
  fd_memset( txn_p->payload + txn->signature_off, 0xAA, 64UL );
  txn_in->txn = txn_p;
}

static void
test_txn_emit_skipped_accounts( void ) {
  static fd_txn_p_t             txn_p[1];
  static fd_txn_in_t            txn_in[1];
  static fd_txn_out_t           txn_out[1];
  static fd_bank_t              bank[1];
  static fd_event_runtime_txn_t event[1] __attribute__((aligned(FD_CHUNK_ALIGN)));

  init_test_txn( txn_p, txn_in );
  fd_memset( txn_out, 0, sizeof(*txn_out) );
  fd_memset( bank,    0, sizeof(*bank) );
  fd_memset( event,   0, sizeof(*event) );

  fd_acc_t payer = {
    .prior_lamports = 10000UL,
    .lamports       = 5000UL,
  };
  fd_acc_t ro_acquired = {
    .prior_lamports = 2000UL,
    .lamports       = 2000UL,
  };

  txn_out->accounts.is_setup = 1;
  txn_out->accounts.cnt      = 4UL;
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_memset( txn_out->accounts.keys[ i ].uc, (int)(i+1UL), 32UL );
  }
  txn_out->accounts.is_writable[ 0 ] = 1;
  txn_out->accounts.account    [ 0 ] = &payer;
  txn_out->accounts.is_writable[ 1 ] = 1;
  txn_out->accounts.account    [ 1 ] = NULL;
  txn_out->accounts.is_writable[ 2 ] = 0;
  txn_out->accounts.account    [ 2 ] = &ro_acquired;
  txn_out->accounts.is_writable[ 3 ] = 0;
  txn_out->accounts.account    [ 3 ] = NULL;

  fd_frag_meta_t      mcache[16];
  ulong               event_seq = 0UL;
  fd_event_reporter_t reporter  = {
    .mem       = (void *)event,
    .mtu       = sizeof(event),
    .mcache    = mcache,
    .depth     = 16UL,
    .seq_store = &event_seq,
  };

  fd_event_tl = &reporter;
  fd_event_runtime_txn_emit( txn_in, txn_out, bank );
  fd_event_tl = NULL;

  FD_TEST( event_seq==1UL );
  FD_TEST( event->account_diffs_cnt==1UL );
  FD_TEST( !memcmp( event->account_diffs[ 0 ].pubkey, txn_out->accounts.keys[ 0 ].uc, 32UL ) );

  FD_TEST( event->writable_accounts_cnt==2UL );
  FD_TEST( !memcmp( event->writable_accounts[ 0 ], txn_out->accounts.keys[ 0 ].uc, 32UL ) );
  FD_TEST( !memcmp( event->writable_accounts[ 1 ], txn_out->accounts.keys[ 1 ].uc, 32UL ) );

  FD_TEST( event->readonly_accounts_cnt==2UL );
  FD_TEST( !memcmp( event->readonly_accounts[ 0 ], txn_out->accounts.keys[ 2 ].uc, 32UL ) );
  FD_TEST( !memcmp( event->readonly_accounts[ 1 ], txn_out->accounts.keys[ 3 ].uc, 32UL ) );
}

static void
test_txn_emit_not_setup( void ) {
  static fd_txn_p_t             txn_p[1];
  static fd_txn_in_t            txn_in[1];
  static fd_txn_out_t           txn_out[1];
  static fd_bank_t              bank[1];
  static fd_event_runtime_txn_t event[1] __attribute__((aligned(FD_CHUNK_ALIGN)));

  init_test_txn( txn_p, txn_in );
  fd_memset( txn_out, 0, sizeof(*txn_out) );
  fd_memset( bank,    0, sizeof(*bank) );
  fd_memset( event,   0, sizeof(*event) );

  fd_acc_t stale = {
    .prior_lamports = 10000UL,
    .lamports       = 5000UL,
  };

  /* Mirrors an early setup failure (e.g. ALUT or lock validation) on a
     reused txn_out: keys and cnt are set, is_writable is zeroed, and
     account pointers are stale from a prior transaction. */
  txn_out->accounts.is_setup = 0;
  txn_out->accounts.cnt      = 3UL;
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_memset( txn_out->accounts.keys[ i ].uc, (int)(i+10UL), 32UL );
    txn_out->accounts.account[ i ] = &stale;
  }

  fd_frag_meta_t      mcache[16];
  ulong               event_seq = 0UL;
  fd_event_reporter_t reporter  = {
    .mem       = (void *)event,
    .mtu       = sizeof(event),
    .mcache    = mcache,
    .depth     = 16UL,
    .seq_store = &event_seq,
  };

  fd_event_tl = &reporter;
  fd_event_runtime_txn_emit( txn_in, txn_out, bank );
  fd_event_tl = NULL;

  FD_TEST( event_seq==1UL );
  FD_TEST( !memcmp( event->fee_payer, txn_out->accounts.keys[ 0 ].uc, 32UL ) );
  FD_TEST( event->account_diffs_cnt==0UL );
  FD_TEST( event->writable_accounts_cnt==0UL );
  FD_TEST( event->readonly_accounts_cnt==0UL );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_txn_emit_skipped_accounts();
  test_txn_emit_not_setup();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
