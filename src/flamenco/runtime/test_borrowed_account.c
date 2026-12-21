#include "../../util/fd_util_base.h"
#include "fd_borrowed_account.h"
#include "fd_runtime.h"
#include <string.h>

/* Helper to invoke fd_borrowed_account_is_zeroed on a (data,data_len) pair. */
static int
is_zeroed( uchar const * data, ulong data_len ) {
  fd_acc_t              acc[1] = {0};
  fd_borrowed_account_t ba [1] = {0};
  acc->data     = (uchar *)data;
  acc->data_len = data_len;
  ba->acc       = acc;
  return fd_borrowed_account_is_zeroed( ba );
}

static uchar scratch[ 8192 ] __attribute__((aligned(4096)));
static ulong const test_sz[] = { 0UL, 1UL, 63UL, 64UL, 65UL, 255UL, 256UL, 257UL,
                                 300UL, 511UL, 512UL, 513UL, 700UL, 1023UL, 1024UL,
                                 1025UL, 1536UL, 2048UL };
#define TEST_SZ_CNT (sizeof(test_sz)/sizeof(test_sz[0]))

/* Start offsets mimic account data that is not 64-byte aligned. */
static ulong const test_off[] = { 0UL, 1UL, 8UL, 24UL, 40UL, 63UL };
#define TEST_OFF_CNT (sizeof(test_off)/sizeof(test_off[0]))

static void
test_is_zeroed( void ) {
  FD_LOG_NOTICE(( "Testing fd_borrowed_account_is_zeroed" ));

  /* Test case 1: an empty account (data==NULL, len==0) is zeroed. */
  FD_TEST( is_zeroed( NULL, 0UL )==1 );

  /* Test case 2: sweep size and start offset. */
  for( ulong oi=0UL; oi<TEST_OFF_CNT; oi++ ) {
    for( ulong si=0UL; si<TEST_SZ_CNT; si++ ) {
      uchar * data = scratch + test_off[ oi ];
      ulong   sz   = test_sz[ si ];

      memset( data, 0, sz );
      FD_TEST( is_zeroed( data, sz )==1 );

      for( ulong pos=0UL; pos<sz; pos++ ) {
        data[ pos ] = 0xff; FD_TEST( is_zeroed( data, sz )==0 );
        data[ pos ] = 0x00; FD_TEST( is_zeroed( data, sz )==1 );
      }
    }
  }
}

/* test_shared_data: each data setter on a shared lazy write moves the
   account to staging (filled with stale bytes here), keeps the right
   prefix, zeroes growth and never changes the shared bytes. */

static void
test_shared_data( void ) {
  FD_LOG_NOTICE(( "Testing setters on shared account data" ));

  static fd_txn_out_t    txn_out[1];
  static fd_instr_info_t instr  [1];
  txn_out->accounts.cnt          = 1; /* key 0 is the program and matches the zeroed owner */
  instr->acct_cnt                = 1;
  instr->accounts[0].is_writable = 1;
  fd_exec_instr_ctx_t ctx[1] = {{ .instr = instr, .txn_out = txn_out }};

  for( int op=0; op<3; op++ ) {
    uchar shared [ 64 ]; memset( shared,  0x5A, sizeof(shared)  );
    uchar staging[ 64 ]; memset( staging, 0xEE, sizeof(staging) );
    uchar slice  [ 16 ]; memset( slice,   0x77, sizeof(slice)   );
    uchar expect [ 64 ]; memset( expect,  0x5A, sizeof(expect)  );
    ulong expect_len = 32UL;
    uchar touched    = 0;
    fd_acc_t              acc[1] = {{ .data = shared, .data_len = 32UL, .prior_data = shared, .prior_data_len = 32UL, ._staging_data = staging }};
    fd_borrowed_account_t ba [1] = {{ .acc = acc, .instr_ctx = ctx, .touched = &touched }};

    if( op==0 ) { /* edit in place */
      uchar * data; ulong len;
      FD_TEST( !fd_borrowed_account_get_data_mut( ba, &data, &len ) );
      FD_TEST( data==staging && len==32UL );
      data[ 3 ] = expect[ 3 ] = 0x01;
    } else if( op==1 ) { /* replace */
      FD_TEST( !fd_borrowed_account_set_data_from_slice( ba, slice, sizeof(slice) ) );
      memcpy( expect, slice, sizeof(slice) );
      expect_len = sizeof(slice);
    } else { /* shrink, then grow past the original length */
      FD_TEST( !fd_borrowed_account_set_data_length( ba, 8UL ) );
      FD_TEST( acc->data==staging && acc->data_len==8UL );
      FD_TEST( !fd_borrowed_account_set_data_length( ba, 48UL ) );
      memset( expect+8, 0, 40UL );
      expect_len = 48UL;
    }

    FD_TEST( touched && acc->data==staging );
    FD_TEST( acc->data_len==expect_len && !memcmp( staging, expect, expect_len ) );
    for( ulong i=0UL; i<sizeof(shared); i++ ) FD_TEST( shared[ i ]==0x5A );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_is_zeroed();
  test_shared_data();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
