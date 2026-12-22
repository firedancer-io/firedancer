#include "fd_txn.h"
#include "../../util/sanitize/fd_sanitize.h"

/* This transaction is from the flood pcap. It never landed on chain. */
FD_IMPORT_BINARY( transaction1, "src/ballet/txn/fixtures/transaction1.bin" );

/* This transaction landed on mainnet. The base58 encoded signature is
   4gxceixEGkug6Da4KgTjZ9EVjEyEDWSk5QzokfucQE4d767yyxjwgv46u5y3hntprtVMGWGz1cNzWeC6DtJhUcuz */
FD_IMPORT_BINARY( transaction2, "src/ballet/txn/fixtures/transaction2.bin" );

/* When parsed, this transaction takes up the maximum amount of space */
FD_IMPORT_BINARY( transaction3, "src/ballet/txn/fixtures/transaction3.bin" );

/* This transaction has no instructions and only one account address */
FD_IMPORT_BINARY( transaction4, "src/ballet/txn/fixtures/transaction4.bin" );

/* Hand-crafted invalid instruction that would trigger an out-of-bounds
   write in a previous version. It is not a valid transaction. */
FD_IMPORT_BINARY( transaction5, "src/ballet/txn/fixtures/transaction5.bin" );

/* The program ID is a signer on this transaction.  That's valid. */
FD_IMPORT_BINARY( transaction6, "src/ballet/txn/fixtures/transaction6.bin" );

#define RED_ZONE_SZ (8UL)
#define RED_ZONE_VAL ((uchar)0xCC)

uchar out_buf[ FD_TXN_MAX_SZ+RED_ZONE_SZ ];
uchar test_buf[ FD_TXN_MAX_SZ ];

uchar payload_c[ FD_TXN_MTU ];
uchar min_okay[  FD_TXN_MTU ];
uchar max_okay[  FD_TXN_MTU ];

uchar legacy_buf[ FD_TXN_MTU ];

static ulong
build_legacy_one_instr( uchar * buf, ushort instr_acct_cnt ) {
  ulong o = 0UL;
  buf[ o++ ] = 0x01;                                         /* signature count = 1 (compact-u16)   */
  for( ulong j=0UL; j<64UL; j++ ) buf[ o++ ] = 0;            /* 1 signature                          */
  buf[ o++ ] = 0x01;                                         /* header: num_required_signatures = 1  */
  buf[ o++ ] = 0x00;                                         /* header: num_readonly_signed = 0      */
  buf[ o++ ] = 0x01;                                         /* header: num_readonly_unsigned = 1    */
  buf[ o++ ] = 0x02;                                         /* account address count = 2            */
  for( ulong a=0UL; a<2UL; a++ )
    for( ulong j=0UL; j<32UL; j++ ) buf[ o++ ] = (uchar)(a*32UL+j); /* 2 addresses                   */
  for( ulong j=0UL; j<32UL; j++ ) buf[ o++ ] = (uchar)(0xB0+j);     /* recent blockhash              */
  buf[ o++ ] = 0x01;                                         /* instruction count = 1                */
  buf[ o++ ] = 0x01;                                         /* program_id index = 1                 */
  /* acct_cnt (compact-u16) */
  ushort v = instr_acct_cnt;
  for(;;) {
    uchar b = (uchar)( v & 0x7F );
    v = (ushort)( v >> 7 );
    if( v ) buf[ o++ ] = (uchar)( b | 0x80 );
    else  { buf[ o++ ] = b; break; }
  }
  for( ulong k=0UL; k<instr_acct_cnt; k++ ) buf[ o++ ] = 0;  /* account indices (all 0)              */
  buf[ o++ ] = 0x00;                                         /* instruction data length = 0          */
  return o;
}

void txn1_correctness( void ) {
  fd_txn_parse_counters_t  counters = {0};
  static uchar const first_sig_byte [  4 ] = {   97, 189,  11, 108 };
  static uchar const first_acct_byte[ 23 ] = {  220, 255,  85,  89, 201, 170, 194, 48, 228, 123, 151, 133, 6, 6, 203, 6,
                                                 11,   6,   0, 140,   3,   5, 168 };
  static uchar const ix0_data       [  5 ] = { 0x00,0xE0,0x93,0x04,0x00 };
  fd_txn_t * parsed = (fd_txn_t *)out_buf;
  ulong out_sz = fd_txn_parse( transaction1, transaction1_sz, out_buf, &counters );
  FD_TEST( out_sz );
  FD_TEST( counters.success_cnt==1UL );
  FD_TEST( counters.failure_cnt==0UL );
  FD_TEST( parsed->transaction_version == FD_TXN_VLEGACY );
  FD_TEST( parsed->signature_cnt == 4UL );
  fd_ed25519_sig_t const * sigs = fd_txn_get_signatures( parsed, transaction1 );
  for( ulong j=0UL; j<parsed->signature_cnt; j++ ) {
    FD_TEST( transaction1[ parsed->signature_off + j*FD_TXN_SIGNATURE_SZ ]==first_sig_byte[ j ] );
    FD_TEST( sigs[ j ][ 0 ]                                               ==first_sig_byte[ j ] );
  }
  FD_TEST( parsed->message_off == parsed->signature_off + parsed->signature_cnt*FD_TXN_SIGNATURE_SZ );
  FD_TEST( parsed->readonly_signed_cnt   ==  1UL );
  FD_TEST( parsed->readonly_unsigned_cnt == 11UL );
  FD_TEST( parsed->acct_addr_cnt         == 23UL );
  for( ulong j=0UL; j<parsed->acct_addr_cnt; j++ )
    FD_TEST( transaction1[ parsed->acct_addr_off + j*FD_TXN_ACCT_ADDR_SZ ]==first_acct_byte[ j ] );
  FD_TEST( transaction1[ parsed->recent_blockhash_off ] == 155UL );
  FD_TEST( parsed->addr_table_lookup_cnt        == 0UL );
  FD_TEST( parsed->addr_table_adtl_writable_cnt == 0UL );
  FD_TEST( parsed->addr_table_adtl_cnt          == 0UL );
  FD_TEST( parsed->instr_cnt == 7UL );
  fd_txn_instr_t * ix = parsed->instr;
  FD_TEST( ix[ 0 ].program_id == 20UL );
  FD_TEST( ix[ 0 ].acct_cnt   ==  0UL );
  FD_TEST( ix[ 0 ].data_sz    ==  5UL );
  FD_TEST( !memcmp( &transaction1[ ix[ 0 ].data_off ], ix0_data, 5UL ) );

  FD_TEST( ix[ 1 ].program_id == 18UL );
  FD_TEST( ix[ 1 ].acct_cnt   ==  2UL );
  FD_TEST( ix[ 1 ].data_sz    == 12UL );
  FD_TEST( transaction1[ ix[ 1 ].acct_off ] == 0UL );
  FD_TEST( transaction1[ ix[ 1 ].data_off ] == 2UL );

  FD_TEST( ix[ 6 ].program_id == 22UL );
  FD_TEST( ix[ 6 ].acct_cnt   == 21UL );
  FD_TEST( ix[ 6 ].data_sz    == 12UL );
  FD_TEST( transaction1[ ix[ 6 ].acct_off ] ==  14UL );
  FD_TEST( transaction1[ ix[ 6 ].data_off ] == 211UL );

  { /* exactly 255 accounts parses */
    ulong sz = build_legacy_one_instr( legacy_buf, (ushort)FD_TXN_INSTR_ACCT_MAX );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( fd_txn_parse( legacy_buf, sz, out_buf, &counters ) );
    FD_TEST( counters.success_cnt==1UL );
    FD_TEST( parsed->transaction_version == FD_TXN_VLEGACY );
    FD_TEST( parsed->instr_cnt           == 1 );
    FD_TEST( parsed->instr[0].acct_cnt   == (ushort)FD_TXN_INSTR_ACCT_MAX );
  }
  { /* 256 accounts is rejected */
    ulong sz = build_legacy_one_instr( legacy_buf, (ushort)(FD_TXN_INSTR_ACCT_MAX+1UL) );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( legacy_buf, sz, out_buf, &counters ) );
    FD_TEST( counters.failure_cnt==1UL );
  }
}
void txn2_correctness( void ) {
  fd_txn_parse_counters_t counters = {0};
  static uchar const first_sig_byte    [ 1 ] = { 184 };
  static uchar const first_acct_byte   [ 6 ] = { 216, 176,   9, 213, 3, 4 };
  static uchar const first_lut_writable[ 4 ] = { 142, 141, 143, 144 };
  fd_txn_t * parsed = (fd_txn_t *)out_buf;
  ulong out_sz = fd_txn_parse( transaction2, transaction2_sz, out_buf, &counters );
  FD_TEST( out_sz );
  FD_TEST( counters.success_cnt==1UL );
  FD_TEST( counters.failure_cnt==0UL );
  FD_TEST( parsed->transaction_version == FD_TXN_V0 );
  FD_TEST( parsed->signature_cnt == 1UL );
  fd_ed25519_sig_t const * sigs = fd_txn_get_signatures( parsed, transaction2 );
  for( ulong j=0UL; j<parsed->signature_cnt; j++ ) {
    FD_TEST( transaction2[ parsed->signature_off + j*FD_TXN_SIGNATURE_SZ ]==first_sig_byte[ j ] );
    FD_TEST( sigs[ j ][ 0 ]                                               ==first_sig_byte[ j ] );
  }
  FD_TEST( parsed->message_off == parsed->signature_off + parsed->signature_cnt*FD_TXN_SIGNATURE_SZ );
  FD_TEST( parsed->readonly_signed_cnt   == 0UL );
  FD_TEST( parsed->readonly_unsigned_cnt == 2UL );
  FD_TEST( parsed->acct_addr_cnt         == 6UL );
  for( ulong j=0UL; j<parsed->acct_addr_cnt; j++ )
    FD_TEST( transaction2[ parsed->acct_addr_off + j*FD_TXN_ACCT_ADDR_SZ ]==first_acct_byte[ j ] );
  FD_TEST( transaction2[ parsed->recent_blockhash_off ] == 148UL );
  FD_TEST( parsed->addr_table_lookup_cnt        == 3UL );
  FD_TEST( parsed->addr_table_adtl_writable_cnt == 12UL );
  FD_TEST( parsed->addr_table_adtl_cnt          == 21UL );
  FD_TEST( parsed->instr_cnt == 2UL );
  fd_txn_instr_t * ix = parsed->instr;
  FD_TEST( ix[ 0 ].program_id == 4UL );
  FD_TEST( ix[ 0 ].acct_cnt   == 0UL );
  FD_TEST( ix[ 0 ].data_sz    == 5UL );

  FD_TEST( ix[ 1 ].program_id ==  5UL );
  FD_TEST( ix[ 1 ].acct_cnt   == 39UL );
  FD_TEST( ix[ 1 ].data_sz    == 38UL );
  FD_TEST( transaction2[ ix[ 1 ].acct_off ] ==  18UL );
  FD_TEST( transaction2[ ix[ 1 ].data_off ] == 229UL );

  fd_txn_acct_addr_lut_t const * luts = fd_txn_get_address_tables_const( parsed );
  FD_TEST( transaction2[ luts[ 0 ].addr_off ] == 54UL );
  FD_TEST( luts[ 0 ].writable_cnt == 4UL );
  FD_TEST( luts[ 0 ].readonly_cnt == 4UL );
  FD_TEST( !memcmp( &transaction2[ luts[ 0 ].writable_off ], first_lut_writable, 4UL ) );
  FD_TEST( transaction2[ luts[ 0 ].readonly_off + 1 ] == 117UL );

  FD_TEST( transaction2[ luts[ 1 ].addr_off ] == 34UL );
  FD_TEST( luts[ 1 ].writable_cnt == 4UL );
  FD_TEST( luts[ 1 ].readonly_cnt == 4UL );
  FD_TEST( transaction2[ luts[ 1 ].writable_off ] == 196UL );
  FD_TEST( transaction2[ luts[ 1 ].readonly_off ] == 194UL );

  FD_TEST( transaction2[ luts[ 2 ].addr_off ] == 212UL );
  FD_TEST( luts[ 2 ].writable_cnt == 4UL );
  FD_TEST( luts[ 2 ].readonly_cnt == 1UL );
  FD_TEST( transaction2[ luts[ 2 ].writable_off ] == 91UL );
  FD_TEST( transaction2[ luts[ 2 ].readonly_off ] == 97UL );

}

void test_mutate( uchar const * payload,
    ulong len ) {
  fd_txn_parse_counters_t counters = {0};

  fd_memcpy( payload_c, payload, len );

  fd_txn_t * parsed = (fd_txn_t *)out_buf;
  ulong out_sz = fd_txn_parse( payload_c, len, out_buf, NULL );
  FD_TEST( out_sz );

  ulong footprint = fd_txn_footprint( parsed->instr_cnt, parsed->addr_table_lookup_cnt );
  FD_TEST( out_sz==footprint );
  fd_txn_acct_addr_lut_t const * tables = fd_txn_get_address_tables_const( parsed );

  /* The transaction should be valid if for each byte payload[ i ],
      min_okay[ i ] <= payload[ i ] <= max_okay[ i ]
   */
  fd_memcpy( min_okay, payload_c, len );
  fd_memcpy( max_okay, payload_c, len );

#define MUT_OKAY( start, len ) do { for( ulong _=(start); _<(start)+(len); _++ ) { min_okay[ _ ] = 0; max_okay[ _ ] = 0xFFUL; } } while( 0 )
  MUT_OKAY( parsed->signature_off,        parsed->signature_cnt*FD_TXN_SIGNATURE_SZ );
  MUT_OKAY( parsed->acct_addr_off,        parsed->acct_addr_cnt*FD_TXN_ACCT_ADDR_SZ );
  MUT_OKAY( parsed->recent_blockhash_off,                       FD_TXN_BLOCKHASH_SZ );
  ulong signed_ro_idx = parsed->message_off + (parsed->transaction_version==FD_TXN_V0 ? 2UL : 1UL );
  min_okay[ signed_ro_idx   ] = 0;
  max_okay[ signed_ro_idx   ] = (uchar)(parsed->signature_cnt-1);
  min_okay[ signed_ro_idx+1 ] = 0;
  max_okay[ signed_ro_idx+1 ] = (uchar)(parsed->acct_addr_cnt - parsed->signature_cnt);
  for( ulong j=0; j<parsed->instr_cnt; j++ ) {
    min_okay[ parsed->instr[ j ].acct_off-2 ] = 1;
    max_okay[ parsed->instr[ j ].acct_off-2 ] = (uchar)(parsed->acct_addr_cnt - 1);
    MUT_OKAY( parsed->instr[ j ].data_off, parsed->instr[ j ].data_sz  );
    for( ulong k=0; k<parsed->instr[ j ].data_sz; k++ ) {
      /* Modify contents of instruction data to make it unlikely that reading
         these bytes as some other field can give a valid transaction. */
      payload_c[ parsed->instr[ j ].data_off+k ] = (uchar)0xDA;
    }
    ulong total_accts = (ulong)parsed->acct_addr_cnt + (ulong)parsed->addr_table_adtl_cnt;
    for( ulong k=0; k<parsed->instr[ j ].acct_cnt; k++ ) {
      min_okay[ parsed->instr[ j ].acct_off+k ] = 0;
      max_okay[ parsed->instr[ j ].acct_off+k ] = (uchar)(parsed->acct_addr_cnt + parsed->addr_table_adtl_cnt - 1);
      /* Modify contents of which accounts the instruction references to make
         it unlikely that reading these bytes as some other field can give a
         valid transaction. */
      payload_c[ parsed->instr[ j ].acct_off+k ] = (uchar)((total_accts-1UL-k)%total_accts);
    }
  }
  for( ulong j=0; j<parsed->addr_table_lookup_cnt; j++ ) {
    MUT_OKAY( tables[ j ].addr_off,     FD_TXN_ACCT_ADDR_SZ );
    MUT_OKAY( tables[ j ].writable_off, tables[ j ].writable_cnt );
    MUT_OKAY( tables[ j ].readonly_off, tables[ j ].readonly_cnt );
  }
  FD_TEST( fd_txn_parse( payload_c, len, test_buf, NULL ) );
  FD_TEST( !memcmp( out_buf, test_buf, footprint ) );

#undef MUT_OKAY
  for( ulong i=0; i<len; i++ ) {
    /* Test truncated version */
    FD_TEST( !fd_txn_parse( payload_c, i, test_buf, &counters ) );
    uchar orig = payload_c[ i ];
    for( ulong off=1; off<256; off++ ) {
      payload_c[ i ] = (uchar)(orig+off);
      ulong mut_parsed_footprint = fd_txn_parse( payload_c, len, test_buf, &counters );
      fd_txn_t * mut_parsed = (fd_txn_t *)test_buf;
      if( min_okay[ i ]==0 && max_okay[ i ]==255 ) {
        FD_TEST( footprint == mut_parsed_footprint );
        FD_TEST( !memcmp( parsed, mut_parsed, footprint ) );
      } else if ( payload_c[ i ]<min_okay[ i ] || payload_c[ i ]>max_okay[ i ] ) {
        FD_TEST( !mut_parsed_footprint );
      } else {
        FD_TEST( mut_parsed_footprint );
      }
    }
    payload_c[ i ] = orig;
  }
  FD_TEST( counters.success_cnt );
  FD_TEST( counters.failure_cnt );
  FD_TEST( (counters.success_cnt+counters.failure_cnt) == 256*len );
  for( ulong i=0UL; i<FD_TXN_PARSE_COUNTERS_RING_SZ; i++ ) FD_TEST( counters.failure_ring[ i ] );
}


/* V1 transaction (SIMD-0385) test helpers.

   build_v1 assembles a V1 transaction into buf from the given parameters
   and returns its serialized size.  Layout mirrors Agave
   transaction-view try_new_as_v1:
     VersionByte | LegacyHeader(3) | ConfigMask(u32 LE) | Blockhash(32) |
     NumInstr | NumAddr | Addresses | ConfigValues | InstrHeaders |
     InstrPayloads | Signatures (at the end) */

struct v1_instr {
  uchar  program_id;
  uchar  acct_cnt;
  ushort data_sz;
  uchar  accts[ 8 ]; /* up to 8 account indices for tests */
};
typedef struct v1_instr v1_instr_t;

static ulong
build_v1( uchar       * buf,
          uchar         num_req_sig,
          uchar         ro_signed,
          uchar         ro_unsigned,
          uint          config_mask,
          uchar         num_addr,
          v1_instr_t const * instrs,
          uchar         instr_cnt ) {
  ulong o = 0UL;
  buf[ o++ ] = (uchar)0x81;          /* version byte: MESSAGE_VERSION_PREFIX | 1 */
  buf[ o++ ] = num_req_sig;
  buf[ o++ ] = ro_signed;
  buf[ o++ ] = ro_unsigned;
  /* config mask u32 LE */
  buf[ o++ ] = (uchar)( config_mask        & 0xFF );
  buf[ o++ ] = (uchar)((config_mask >>  8) & 0xFF );
  buf[ o++ ] = (uchar)((config_mask >> 16) & 0xFF );
  buf[ o++ ] = (uchar)((config_mask >> 24) & 0xFF );
  for( ulong j=0UL; j<32UL; j++ ) buf[ o++ ] = (uchar)(0xB0+j); /* blockhash */
  buf[ o++ ] = instr_cnt;
  buf[ o++ ] = num_addr;
  /* addresses */
  for( ulong a=0UL; a<num_addr; a++ )
    for( ulong j=0UL; j<32UL; j++ ) buf[ o++ ] = (uchar)(a*32UL+j);
  /* config values: one 4-byte word per set bit.  When the heap-size bit
     (bit 4, the highest bit) is set its word is last and must hold a valid
     heap size, so use 64 KiB; the other words are arbitrary. */
  ulong nvals = (ulong)fd_uint_popcnt( config_mask );
  for( ulong v=0UL; v<nvals; v++ ) {
    uint word = ( ((config_mask>>4)&1U) && (v==nvals-1UL) ) ? 64U*1024U : 0x0400U;
    buf[o++]=(uchar)( word        & 0xFF );
    buf[o++]=(uchar)((word >>  8) & 0xFF );
    buf[o++]=(uchar)((word >> 16) & 0xFF );
    buf[o++]=(uchar)((word >> 24) & 0xFF );
  }
  /* instruction headers */
  for( ulong j=0UL; j<instr_cnt; j++ ) {
    buf[ o++ ] = instrs[j].program_id;
    buf[ o++ ] = instrs[j].acct_cnt;
    buf[ o++ ] = (uchar)( instrs[j].data_sz       & 0xFF );
    buf[ o++ ] = (uchar)((instrs[j].data_sz >> 8) & 0xFF );
  }
  /* instruction payloads (account indices then data) */
  for( ulong j=0UL; j<instr_cnt; j++ ) {
    for( ulong k=0UL; k<instrs[j].acct_cnt; k++ ) buf[ o++ ] = instrs[j].accts[k];
    for( ulong k=0UL; k<instrs[j].data_sz;  k++ ) buf[ o++ ] = (uchar)k;
  }
  /* signatures */
  for( ulong s=0UL; s<num_req_sig; s++ )
    for( ulong j=0UL; j<64UL; j++ ) buf[ o++ ] = (uchar)(0x40+s);
  return o;
}

static uchar v1_buf[ 2UL*FD_TXN_MTU ];

void txn_v1_correctness( void ) {
  fd_txn_parse_counters_t counters = {0};
  fd_txn_t * parsed = (fd_txn_t *)out_buf;

  /* --- Minimal valid V1: 1 sig, 2 addrs, 1 instr (program=1, 1 acct, no data), no config --- */
  {
    v1_instr_t ix[1] = { { .program_id=1, .acct_cnt=1, .data_sz=0, .accts={0} } };
    ulong sz = build_v1( v1_buf, /*num_req_sig*/1, /*ro_signed*/0, /*ro_unsigned*/1,
                         /*config_mask*/0u, /*num_addr*/2, ix, /*instr_cnt*/1 );
    counters = (fd_txn_parse_counters_t){0};
    ulong out_sz = fd_txn_parse( v1_buf, sz, out_buf, &counters );
    FD_TEST( out_sz );
    FD_TEST( counters.success_cnt==1UL );
    FD_TEST( parsed->transaction_version          == FD_TXN_V1 );
    FD_TEST( parsed->signature_cnt                == 1 );
    FD_TEST( parsed->message_off                  == 0 ); /* message starts at byte 0 in V1 */
    FD_TEST( parsed->readonly_signed_cnt          == 0 );
    FD_TEST( parsed->readonly_unsigned_cnt        == 1 );
    FD_TEST( parsed->acct_addr_cnt                == 2 );
    FD_TEST( parsed->addr_table_lookup_cnt        == 0 ); /* no ALTs in V1 */
    FD_TEST( parsed->addr_table_adtl_cnt          == 0 );
    FD_TEST( parsed->instr_cnt                    == 1 );
    FD_TEST( parsed->instr[0].program_id          == 1 );
    FD_TEST( parsed->instr[0].acct_cnt            == 1 );
    FD_TEST( parsed->instr[0].data_sz             == 0 );
    /* signatures are at the very end */
    FD_TEST( parsed->signature_off                == sz - 64UL );
    /* blockhash sits right after the 4-byte config mask + 3-byte header + version */
    FD_TEST( parsed->recent_blockhash_off         == 8 );
    FD_TEST( v1_buf[ parsed->recent_blockhash_off ] == 0xB0 );
  }

  /* --- Valid V1 with full config mask (priority fee + CU + loaded + heap) --- */
  {
    v1_instr_t ix[1] = { { .program_id=1, .acct_cnt=0, .data_sz=3, .accts={0} } };
    ulong sz = build_v1( v1_buf, 1, 0, 1, /*mask*/0x1Fu, 2, ix, 1 );
    counters = (fd_txn_parse_counters_t){0};
    ulong out_sz = fd_txn_parse( v1_buf, sz, out_buf, &counters );
    FD_TEST( out_sz );
    /* config values region = 5 words * 4 bytes, located after the addresses */
    FD_TEST( parsed->v1_txn_config_values_off == 8UL+32UL+1UL+1UL+2UL*32UL );
  }

  /* --- V1 heap size (bit 4) sanitization: the value must be a multiple of
     1 KiB in [32 KiB, 256 KiB], else the transaction is rejected --- */
  {
    v1_instr_t ix[1] = { { .program_id=1, .acct_cnt=0, .data_sz=0, .accts={0} } };
    ulong sz = build_v1( v1_buf, 1, 0, 1, /*mask*/0x10u, 2, ix, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) ); /* build_v1 wrote a valid 64 KiB heap */
    ulong heap_off = parsed->v1_txn_config_values_off; /* the only config word is the heap */

    uint accept[] = { 32U*1024U, 64U*1024U, 256U*1024U };
    for( ulong t=0UL; t<sizeof(accept)/sizeof(accept[0]); t++ ) {
      fd_memcpy( v1_buf + heap_off, &accept[t], sizeof(uint) );
      counters = (fd_txn_parse_counters_t){0};
      FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    }
    uint reject[] = { 16U*1024U, 512U*1024U, 32U*1024U+1U }; /* <min, >max, non-multiple */
    for( ulong t=0UL; t<sizeof(reject)/sizeof(reject[0]); t++ ) {
      fd_memcpy( v1_buf + heap_off, &reject[t], sizeof(uint) );
      counters = (fd_txn_parse_counters_t){0};
      FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    }
  }

  /* --- Rejection cases --- */
  v1_instr_t ix1[1] = { { .program_id=1, .acct_cnt=1, .data_sz=0, .accts={0} } };

  /* truncation: a valid transaction parsed with too few bytes must fail
     (CHECK_LEFT catches the missing trailing signature bytes) */
  {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz-1UL, out_buf, &counters ) );
    FD_TEST( counters.failure_cnt==1UL );
  }

  /* bad version byte (0x83 = version 3) */
  {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix1, 1 );
    v1_buf[0] = (uchar)0x83;
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* V1 signatures are not typed (0x82 = version 2) */
  {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix1, 1 );
    v1_buf[0] = (uchar)0x82;
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* reserved config mask bit set (bit 5) */
  {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0x20u, 2, ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* priority-fee bit pairing violated (bit 0 set, bit 1 clear) */
  {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0x01u, 2, ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* program id is the fee payer (index 0) */
  {
    v1_instr_t ix[1] = { { .program_id=0, .acct_cnt=1, .data_sz=0, .accts={0} } };
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* program id out of range (>= num_addr) */
  {
    v1_instr_t ix[1] = { { .program_id=2, .acct_cnt=1, .data_sz=0, .accts={0} } };
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* account index out of range (>= num_addr) */
  {
    v1_instr_t ix[1] = { { .program_id=1, .acct_cnt=1, .data_sz=0, .accts={2} } };
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* num_addr above the legacy/V0 limit is valid for V1 up to FD_TXN_ACCT_ADDR_MAX */
  {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, (uchar)(FD_TXN_ACCT_ADDR_MAX_V0+1UL), ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    FD_TEST( ((fd_txn_t *)out_buf)->acct_addr_cnt==FD_TXN_ACCT_ADDR_MAX_V0+1UL );

    sz = build_v1( v1_buf, 1, 0, 1, 0u, (uchar)(MAX_TX_ACCOUNT_LOCKS_V1_96+1UL), ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    FD_TEST( ((fd_txn_t *)out_buf)->acct_addr_cnt==MAX_TX_ACCOUNT_LOCKS_V1_96+1UL );
  }

  /* every num_addr up to FD_TXN_ACCT_ADDR_MAX fits in FD_TXN_MTU, but
     only 124 fit in FD_TXN_MTU_V1_4K */
  {
    ulong fit = 0UL;
    for( ulong num_addr=1UL; num_addr<=FD_TXN_ACCT_ADDR_MAX; num_addr++ ) {
      ulong sz = build_v1( v1_buf, 1, 0, 0, 0u, (uchar)num_addr, NULL, 0 );
      FD_TEST( sz<=FD_TXN_MTU );
      counters = (fd_txn_parse_counters_t){0};
      FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
      FD_TEST( ((fd_txn_t *)out_buf)->acct_addr_cnt==num_addr );
      if( sz<=FD_TXN_MTU_V1_4K ) fit = num_addr;
    }
    FD_TEST( fit==124UL );
  }

  /* every num_addr from 97 to 128 is valid */
  for( ulong num_addr=MAX_TX_ACCOUNT_LOCKS_V1_96+1UL; num_addr<=FD_TXN_ACCT_ADDR_MAX; num_addr++ ) {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, (uchar)num_addr, ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    FD_TEST( parsed->acct_addr_cnt==num_addr );
  }

  /* instruction references the last of 128 addresses */
  {
    v1_instr_t ix[1] = { { .program_id=1, .acct_cnt=1, .data_sz=0, .accts={127} } };
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 128, ix, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    FD_TEST( v1_buf[ parsed->instr[0].acct_off ] == 127 );
  }

  /* account index out of range with 128 addresses */
  {
    v1_instr_t ix[1] = { { .program_id=1, .acct_cnt=1, .data_sz=0, .accts={128} } };
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 128, ix, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* 12 signatures and 128 addresses fit */
  {
    ulong sz = build_v1( v1_buf, 12, 0, 1, 0u, 128, ix1, 1 );
    FD_TEST( (sz>FD_TXN_MTU_V1_4K) & (sz<=FD_TXN_MTU) );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    FD_TEST( parsed->acct_addr_cnt==128 );
    FD_TEST( parsed->signature_cnt==12 );
  }

  /* serialized size limit is FD_TXN_MTU */
  {
    v1_instr_t ix[1] = { { .program_id=1, .acct_cnt=0, .data_sz=0, .accts={0} } };
    ulong sz0 = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix, 1 );
    ulong const target[4] = { FD_TXN_MTU_V1_4K, FD_TXN_MTU_V1_4K+1UL, FD_TXN_MTU, FD_TXN_MTU+1UL };
    for( ulong t=0UL; t<4UL; t++ ) {
      ix[0].data_sz = (ushort)( target[t]-sz0 );
      ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix, 1 );
      FD_TEST( sz==target[t] );
      counters = (fd_txn_parse_counters_t){0};
      ulong out_sz = fd_txn_parse( v1_buf, sz, out_buf, &counters );
      FD_TEST( (!!out_sz)==(sz<=FD_TXN_MTU) );
      if( out_sz ) FD_TEST( parsed->instr[0].data_sz==ix[0].data_sz );

      ulong pay_sz = 0UL;
      out_sz = fd_txn_parse_core( v1_buf, sz+1UL, out_buf, &counters, &pay_sz );
      FD_TEST( (!!out_sz)==(sz<=FD_TXN_MTU) );
      if( out_sz ) FD_TEST( pay_sz==sz );
    }
  }

  /* num_addr exceeds FD_TXN_ACCT_ADDR_MAX */
  {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, (uchar)(FD_TXN_ACCT_ADDR_MAX+1UL), ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* readonly_signed >= num_req_sig (fee payer not writable) */
  {
    ulong sz = build_v1( v1_buf, 1, 1, 0, 0u, 2, ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* trailing-byte rejection when payload_sz_opt is NULL */
  {
    ulong sz = build_v1( v1_buf, 1, 0, 1, 0u, 2, ix1, 1 );
    counters = (fd_txn_parse_counters_t){0};
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz+1UL, out_buf, &counters ) );
  }

  FD_LOG_NOTICE(( "v1 parse tests pass" ));
}

/* build_v2 assembles a V2 transaction: a V1 message with version byte
   0x82 followed by one typed signature per signer, of the scheme given
   in schemes.  Returns the serialized size and stores the offset of the
   typed signatures in opt_sig_off. */
static ulong
build_v2( uchar *            buf,
          uchar const *      schemes,
          uchar              num_req_sig,
          uchar              num_addr,
          v1_instr_t const * instrs,
          uchar              instr_cnt,
          ulong *            opt_sig_off ) {
  ulong o = build_v1( buf, num_req_sig, 0, 1, 0u, num_addr, instrs, instr_cnt ) - 64UL*num_req_sig;
  buf[ 0 ] = (uchar)0x82;
  if( opt_sig_off ) *opt_sig_off = o;
  for( ulong s=0UL; s<num_req_sig; s++ ) {
    buf[ o++ ] = schemes[ s ];
    if( schemes[ s ]==FD_TXN_SIG_SCHEME_MLDSA44 ) {
      buf[ o++ ] = (uchar)(0xF0+s);                                                       /* bump */
      for( ulong j=0UL; j<FD_MLDSA44_PUBKEY_SZ; j++ ) buf[ o++ ] = (uchar)(0x10+s);       /* public key */
      for( ulong j=0UL; j<FD_MLDSA44_SIG_SZ;    j++ ) buf[ o++ ] = (uchar)(0x60+s);       /* signature */
    } else {
      for( ulong j=0UL; j<64UL;                 j++ ) buf[ o++ ] = (uchar)(0x40+s);
    }
  }
  return o;
}

void txn_v2_correctness( void ) {
  fd_txn_parse_counters_t counters = {0};
  fd_txn_t * parsed = (fd_txn_t *)out_buf;
  v1_instr_t ix1[1] = { { .program_id=1, .acct_cnt=1, .data_sz=3, .accts={0} } };
  uchar const E = FD_TXN_SIG_SCHEME_ED25519;
  uchar const M = FD_TXN_SIG_SCHEME_MLDSA44;

  FD_TEST( FD_TXN_TYPED_SIG_SZ_ED25519==  65UL );
  FD_TEST( FD_TXN_TYPED_SIG_SZ_MLDSA44==3734UL );

  /* Ed25519 only: identical to V1 except for the scheme bytes */
  {
    uchar schemes[2] = { E, E };
    ulong sig_off;
    ulong sz    = build_v2( v1_buf, schemes, 2, 3, ix1, 1, &sig_off );
    ulong v1_sz = build_v1( legacy_buf, 2, 0, 1, 0u, 3, ix1, 1 );
    FD_TEST( sz==v1_sz+2UL );
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    FD_TEST( parsed->transaction_version==FD_TXN_V2 );
    FD_TEST( fd_txn_is_v1_layout( parsed ) );
    FD_TEST( parsed->signature_cnt==2 );
    FD_TEST( parsed->signature_off==sig_off );
    FD_TEST( parsed->message_off==0 );
    FD_TEST( fd_txn_msg_sz( parsed, sz )==sig_off );
    FD_TEST( parsed->acct_addr_cnt==3 );
    FD_TEST( parsed->instr_cnt==1 );

    fd_txn_sig_t sig[1];
    uchar const * cur = v1_buf+parsed->signature_off;
    cur = fd_txn_sig_next( parsed, cur, sig );
    FD_TEST( sig->scheme==E && sig->sig==v1_buf+sig_off+1UL && sig->sig_sz==64UL && !sig->public_key );
    FD_TEST( sig->sig[ 0 ]==0x40 && sig->sig[ 63 ]==0x40 );
    FD_TEST( fd_txn_sig0( parsed, v1_buf )==sig->sig );
    cur = fd_txn_sig_next( parsed, cur, sig );
    FD_TEST( sig->scheme==E && sig->sig==v1_buf+sig_off+66UL && sig->sig[ 0 ]==0x41 );
    FD_TEST( cur==v1_buf+sz );

    /* The V1 transaction with the same message walks untyped */
    FD_TEST( fd_txn_parse( legacy_buf, v1_sz, out_buf, &counters ) );
    FD_TEST( parsed->transaction_version==FD_TXN_V1 );
    cur = fd_txn_sig_next( parsed, legacy_buf+parsed->signature_off, sig );
    FD_TEST( sig->scheme==E && sig->sig==legacy_buf+parsed->signature_off && sig->sig_sz==64UL );
    FD_TEST( cur==legacy_buf+parsed->signature_off+64UL );
    FD_TEST( fd_txn_sig0( parsed, legacy_buf )==legacy_buf+parsed->signature_off );
  }

  /* ML-DSA fee payer, mixed with Ed25519 in both orders */
  {
    uchar schemes[3][3] = { { M, E, E }, { E, M, E }, { E, E, M } };
    for( ulong c=0UL; c<3UL; c++ ) {
      ulong sig_off;
      ulong sz = build_v2( v1_buf, schemes[c], 3, 4, ix1, 1, &sig_off );
      FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
      FD_TEST( parsed->transaction_version==FD_TXN_V2 );
      FD_TEST( parsed->signature_cnt==3 );
      FD_TEST( fd_txn_msg_sz( parsed, sz )==sig_off );
      uchar const * cur = v1_buf+parsed->signature_off;
      for( ulong j=0UL; j<3UL; j++ ) {
        fd_txn_sig_t sig[1];
        uchar const * entry = cur;
        cur = fd_txn_sig_next( parsed, cur, sig );
        FD_TEST( sig->scheme==schemes[c][j] );
        if( schemes[c][j]==M ) {
          FD_TEST( sig->bump==(uchar)(0xF0+j) );
          FD_TEST( sig->public_key==entry+2UL && sig->public_key[ 0 ]==(uchar)(0x10+j) && sig->public_key[ 1311 ]==(uchar)(0x10+j) );
          FD_TEST( sig->sig==entry+2UL+1312UL && sig->sig_sz==2420UL && sig->sig[ 0 ]==(uchar)(0x60+j) && sig->sig[ 2419 ]==(uchar)(0x60+j) );
          FD_TEST( cur==entry+3734UL );
        } else {
          FD_TEST( sig->sig==entry+1UL && sig->sig_sz==64UL && sig->sig[ 0 ]==(uchar)(0x40+j) );
          FD_TEST( cur==entry+65UL );
        }
      }
      FD_TEST( cur==v1_buf+sz );
      FD_TEST( fd_txn_sig0( parsed, v1_buf )[ 0 ]==( schemes[c][0]==M ? 0x60 : 0x40 ) );

      /* entry walk mode finds the end of the transaction */
      ulong pay_sz = 0UL;
      FD_TEST( fd_txn_parse_core( v1_buf, sz+100UL, out_buf, &counters, &pay_sz ) );
      FD_TEST( pay_sz==sz );

      /* short by one byte, one trailing byte */
      FD_TEST( 0UL == fd_txn_parse( v1_buf, sz-1UL, out_buf, &counters ) );
      FD_TEST( 0UL == fd_txn_parse( v1_buf, sz+1UL, out_buf, &counters ) );
    }
  }

  /* Two ML-DSA signatures fit in FD_TXN_MTU, three do not */
  {
    uchar schemes[3] = { M, M, M };
    ulong sz = build_v2( v1_buf, schemes, 2, 3, ix1, 1, NULL );
    FD_TEST( (sz>FD_TXN_MTU_V1_4K) & (sz<=FD_TXN_MTU) );
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    FD_TEST( parsed->signature_cnt==2 );

    sz = build_v2( v1_buf, schemes, 3, 3, ix1, 1, NULL );
    FD_TEST( sz>FD_TXN_MTU );
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* Unknown scheme, at each position */
  {
    for( ulong bad=0UL; bad<2UL; bad++ ) {
      uchar schemes[2] = { E, E };
      ulong sig_off;
      ulong sz = build_v2( v1_buf, schemes, 2, 3, ix1, 1, &sig_off );
      v1_buf[ sig_off+65UL*bad ] = (uchar)0x02;
      FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
      v1_buf[ sig_off+65UL*bad ] = (uchar)0xFF;
      FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    }
  }

  /* Relabelled scheme: an Ed25519 typed signature marked ML-DSA is
     truncated, and an ML-DSA one marked Ed25519 leaves trailing bytes */
  {
    uchar schemes[1] = { E };
    ulong sig_off;
    ulong sz = build_v2( v1_buf, schemes, 1, 2, ix1, 1, &sig_off );
    v1_buf[ sig_off ] = M;
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );

    schemes[0] = M;
    sz = build_v2( v1_buf, schemes, 1, 2, ix1, 1, &sig_off );
    v1_buf[ sig_off ] = E;
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* 12 signatures is the limit, as in V1 */
  {
    uchar schemes[13] = { E, E, E, E, E, E, E, E, E, E, E, E, E };
    ulong sz = build_v2( v1_buf, schemes, 12, 13, ix1, 1, NULL );
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
    FD_TEST( parsed->signature_cnt==12 );
    sz = build_v2( v1_buf, schemes, 13, 14, ix1, 1, NULL );
    FD_TEST( 0UL == fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  /* Minimum size: 139 bytes */
  {
    uchar schemes[1] = { E };
    ulong sz = build_v2( v1_buf, schemes, 1, 1, NULL, 0, NULL );
    FD_TEST( sz==139UL );
    v1_buf[ 3 ] = 0; /* no readonly unsigned accounts */
    FD_TEST( fd_txn_parse( v1_buf, sz, out_buf, &counters ) );
  }

  FD_LOG_NOTICE(( "v2 parse tests pass" ));
}

void test_performance( uchar const * payload,
                       ulong sz ) {
  const ulong test_count = 10000000UL;
  long start = fd_log_wallclock( );
  for( ulong i = 0; i < test_count; i++ ) {
    FD_TEST( fd_txn_parse( payload, sz, out_buf, NULL ) );
  }
  long end = fd_log_wallclock( );
  FD_LOG_NOTICE(( "Average time per parse: %f ns", (double)(end-start)/(double)test_count ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );

  txn1_correctness( );
  txn2_correctness( );
  txn_v1_correctness( );
  txn_v2_correctness( );

  test_performance( transaction1, transaction1_sz );
  test_performance( transaction2, transaction2_sz );

  test_mutate( transaction1, transaction1_sz );
  test_mutate( transaction2, transaction2_sz );

  fd_memset( out_buf+FD_TXN_MAX_SZ, RED_ZONE_VAL, RED_ZONE_SZ );
  fd_asan_poison( out_buf+FD_TXN_MAX_SZ, RED_ZONE_SZ );

  FD_TEST( FD_TXN_MAX_SZ                == fd_txn_parse( transaction3, transaction3_sz, out_buf, NULL ) );

  FD_TEST( sizeof(fd_txn_t)             == fd_txn_parse( transaction4, transaction4_sz, out_buf, NULL ) );

  FD_TEST( 0UL                          == fd_txn_parse( transaction5, transaction5_sz, out_buf, NULL ) );

  FD_TEST( fd_txn_footprint( 1UL, 0UL ) == fd_txn_parse( transaction6, transaction6_sz, out_buf, NULL ) );

  fd_asan_unpoison( out_buf+FD_TXN_MAX_SZ, RED_ZONE_SZ );
  for( ulong i=0UL; i<RED_ZONE_SZ; i++ ) FD_TEST( out_buf[ FD_TXN_MAX_SZ+i ] == RED_ZONE_VAL );

  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}

