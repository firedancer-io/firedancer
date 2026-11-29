/* test_gui_tile checks the embedded frontend assets and the static file
   serving path of the gui tile: every STATIC_FILES entry's zstd and gzip
   representations round-trip to the raw bytes (and the zstd frames stay
   within the 8 MiB window browsers accept, RFC 9659), and
   gui_http_request negotiates Content-Encoding, Vary and the per
   representation index.html ETag / 304 as intended. */

#define FD_TILE_TEST
#include "fd_gui_tile.c"
#include "../fd_txn_m.h"

#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <stdlib.h>
#include <unistd.h>

static uint
crc32_( uchar const * p,
        ulong         sz ) {
  uint crc = ~0U;
  for( ulong i=0UL; i<sz; i++ ) {
    crc ^= p[ i ];
    for( int b=0; b<8; b++ ) crc = (crc>>1) ^ (0xEDB88320U & (0U-(crc&1U)));
  }
  return ~crc;
}

/* Minimal RFC 1951 inflate (nothing in the tree decodes deflate; the
   vendored zlib is compress-only).  Bit-at-a-time canonical Huffman
   decode, fine for a test. */

typedef struct {
  uchar const * in;  ulong in_sz;  ulong in_pos;
  uchar *       out; ulong out_sz; ulong out_pos;
  uint bitbuf; int bitcnt;
} inf_t;

typedef struct { ushort count[ 16 ]; ushort symbol[ 288 ]; } huff_t;

static uint
inf_bits( inf_t * s,
          int     n ) {
  while( s->bitcnt<n ) { FD_TEST( s->in_pos<s->in_sz ); s->bitbuf |= (uint)s->in[ s->in_pos++ ]<<s->bitcnt; s->bitcnt += 8; }
  uint v = s->bitbuf & ((1U<<n)-1U);
  s->bitbuf >>= n; s->bitcnt -= n;
  return v;
}

static void
huff_build( huff_t *      h,
            uchar const * len,
            int           n ) {
  memset( h->count, 0, sizeof(h->count) );
  for( int i=0; i<n; i++ ) h->count[ len[ i ] ]++;
  h->count[ 0 ] = 0;
  ushort offs[ 16 ] = {0};
  for( int l=1; l<15; l++ ) offs[ l+1 ] = (ushort)(offs[ l ]+h->count[ l ]);
  for( int i=0; i<n; i++ ) if( len[ i ] ) h->symbol[ offs[ len[ i ] ]++ ] = (ushort)i;
}

static int
huff_decode( inf_t *        s,
             huff_t const * h ) {
  int code = 0, first = 0, index = 0;
  for( int l=1; l<16; l++ ) {
    code |= (int)inf_bits( s, 1 );
    int count = h->count[ l ];
    if( code-count<first ) return h->symbol[ index+(code-first) ];
    index += count; first = (first+count)<<1; code <<= 1;
  }
  FD_LOG_ERR(( "bad huffman code" ));
  return -1;
}

static void
inf_codes( inf_t *        s,
           huff_t const * lencode,
           huff_t const * distcode ) {
  static ushort const lbase[ 29 ] = { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
  static uchar  const lext [ 29 ] = { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
  static ushort const dbase[ 30 ] = { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
  static uchar  const dext [ 30 ] = { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
  for(;;) {
    int sym = huff_decode( s, lencode );
    if( sym==256 ) return;
    if( sym<256 ) { FD_TEST( s->out_pos<s->out_sz ); s->out[ s->out_pos++ ] = (uchar)sym; continue; }
    sym -= 257; FD_TEST( sym<29 );
    ulong len  = lbase[ sym ]+inf_bits( s, lext[ sym ] );
    int   dsym = huff_decode( s, distcode ); FD_TEST( dsym<30 );
    ulong dist = dbase[ dsym ]+inf_bits( s, dext[ dsym ] );
    FD_TEST( dist<=s->out_pos && s->out_pos+len<=s->out_sz );
    for( ulong i=0UL; i<len; i++, s->out_pos++ ) s->out[ s->out_pos ] = s->out[ s->out_pos-dist ];
  }
}

static void
inflate_( inf_t * s ) {
  int last;
  do {
    last = (int)inf_bits( s, 1 );
    int type = (int)inf_bits( s, 2 );
    if( type==0 ) { /* stored */
      s->bitbuf = 0; s->bitcnt = 0;
      FD_TEST( s->in_pos+4UL<=s->in_sz );
      ulong len = fd_ushort_load_2( s->in+s->in_pos ), nlen = fd_ushort_load_2( s->in+s->in_pos+2UL );
      FD_TEST( len==(~nlen&0xFFFFUL) ); s->in_pos += 4UL;
      FD_TEST( s->in_pos+len<=s->in_sz && s->out_pos+len<=s->out_sz );
      memcpy( s->out+s->out_pos, s->in+s->in_pos, len ); s->in_pos += len; s->out_pos += len;
      continue;
    }
    huff_t lencode, distcode;
    uchar lengths[ 320 ] = {0};
    if( type==1 ) { /* fixed */
      for( int i=0;   i<144; i++ ) lengths[ i ] = 8;
      for( int i=144; i<256; i++ ) lengths[ i ] = 9;
      for( int i=256; i<280; i++ ) lengths[ i ] = 7;
      for( int i=280; i<288; i++ ) lengths[ i ] = 8;
      huff_build( &lencode, lengths, 288 );
      memset( lengths, 5, 30 );
      huff_build( &distcode, lengths, 30 );
    } else { /* dynamic */
      FD_TEST( type==2 );
      static uchar const order[ 19 ] = { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
      int nlen = (int)inf_bits( s, 5 )+257, ndist = (int)inf_bits( s, 5 )+1, ncode = (int)inf_bits( s, 4 )+4;
      for( int i=0; i<ncode; i++ ) lengths[ order[ i ] ] = (uchar)inf_bits( s, 3 );
      huff_build( &lencode, lengths, 19 );
      for( int i=0; i<nlen+ndist; ) {
        int sym = huff_decode( s, &lencode );
        if( sym<16 ) { lengths[ i++ ] = (uchar)sym; continue; }
        uchar l = 0; int rep;
        if(      sym==16 ) { FD_TEST( i ); l = lengths[ i-1 ]; rep = 3+(int)inf_bits( s, 2 ); }
        else if( sym==17 ) rep = 3+(int)inf_bits( s, 3 );
        else               rep = 11+(int)inf_bits( s, 7 );
        FD_TEST( i+rep<=nlen+ndist );
        while( rep-- ) lengths[ i++ ] = l;
      }
      huff_build( &lencode,  lengths,      nlen  );
      huff_build( &distcode, lengths+nlen, ndist );
    }
    inf_codes( s, &lencode, &distcode );
  } while( !last );
}

/* RFC 1952 member: header, deflate body, CRC32 + ISIZE trailer */

static void
gunzip_( uchar const * gz,
         ulong         gz_sz,
         uchar *       out,
         ulong         out_sz ) {
  FD_TEST( gz_sz>=18UL && gz[ 0 ]==0x1f && gz[ 1 ]==0x8b && gz[ 2 ]==8 );
  uint flg = gz[ 3 ];
  ulong pos = 10UL;
  if( flg&4U ) pos += 2UL+fd_ushort_load_2( gz+pos );            /* FEXTRA */
  if( flg&8U ) { while( gz[ pos ] ) pos++; pos++; }               /* FNAME */
  if( flg&16U ) { while( gz[ pos ] ) pos++; pos++; }              /* FCOMMENT */
  if( flg&2U ) pos += 2UL;                                        /* FHCRC */
  FD_TEST( pos<gz_sz-8UL );
  inf_t s = { .in = gz, .in_sz = gz_sz-8UL, .in_pos = pos, .out = out, .out_sz = out_sz };
  inflate_( &s );
  FD_TEST( s.in_pos==gz_sz-8UL && s.out_pos==out_sz );
  FD_TEST( fd_uint_load_4( gz+gz_sz-8UL )==crc32_( out, out_sz ) );
  FD_TEST( fd_uint_load_4( gz+gz_sz-4UL )==(uint)out_sz );
}

static void
test_assets( void ) {
  ulong cnt = 0UL;
  for( fd_http_static_file_t const * f = STATIC_FILES; f->name; f++, cnt++ ) {
    FD_TEST( f->data && f->data_len && f->zstd_data && f->zstd_data_len && f->gzip_data && f->gzip_data_len );
    ulong raw_sz = *(f->data_len);

    ZSTD_frameHeader fh;
    FD_TEST( !ZSTD_getFrameHeader( &fh, f->zstd_data, *(f->zstd_data_len) ) );
    FD_TEST( fh.frameType==ZSTD_frame );
    FD_TEST( fh.windowSize<=(8UL<<20) );
    FD_TEST( fh.checksumFlag );
    uchar * buf = malloc( raw_sz+1UL );
    FD_TEST( buf );
    FD_TEST( ZSTD_decompress( buf, raw_sz+1UL, f->zstd_data, *(f->zstd_data_len) )==raw_sz );
    FD_TEST( !memcmp( buf, f->data, raw_sz ) );

    memset( buf, 0, raw_sz );
    gunzip_( f->gzip_data, *(f->gzip_data_len), buf, raw_sz );
    FD_TEST( !memcmp( buf, f->data, raw_sz ) );
    free( buf );
  }
  FD_TEST( cnt );
  FD_LOG_NOTICE(( "%lu assets ok", cnt ));
}

static fd_http_server_response_t
get( fd_gui_ctx_t * ctx,
     char const *   path,
     char const *   accept_encoding,
     char const *   if_none_match ) {
  fd_http_server_request_t request = {
    .method                  = FD_HTTP_SERVER_METHOD_GET,
    .path                    = path,
    .ctx                     = ctx,
    .headers.accept_encoding = accept_encoding,
    .headers.if_none_match   = if_none_match,
  };
  return gui_http_request( &request );
}

static void
expect( fd_http_server_response_t const * r,
        fd_http_static_file_t const *     f,
        char const *                      encoding ) {
  uchar const * data     = f->data;
  ulong const * data_len = f->data_len;
  if( encoding && !strcmp( encoding, "zstd" ) ) { data = f->zstd_data; data_len = f->zstd_data_len; }
  if( encoding && !strcmp( encoding, "gzip" ) ) { data = f->gzip_data; data_len = f->gzip_data_len; }
  FD_TEST( r->status==200UL );
  FD_TEST( r->static_body==data && r->static_body_len==*data_len );
  FD_TEST( !encoding ? !r->content_encoding : (r->content_encoding && !strcmp( r->content_encoding, encoding )) );
  FD_TEST( r->vary && !strcmp( r->vary, "Accept-Encoding" ) );
}

static void
test_negotiation( fd_gui_ctx_t * ctx ) {
  fd_http_static_file_t const * index_html = NULL;
  for( fd_http_static_file_t const * f = STATIC_FILES; f->name; f++ ) {
    if( !strcmp( f->name, "/index.html" ) ) index_html = f;
    int zstd_ok = *(f->zstd_data_len)<*(f->data_len);
    int gzip_ok = *(f->gzip_data_len)<*(f->data_len);

    fd_http_server_response_t r;
    r = get( ctx, f->name, NULL,                       "" ); expect( &r, f, NULL );
    r = get( ctx, f->name, "",                         "" ); expect( &r, f, NULL );
    r = get( ctx, f->name, "identity",                 "" ); expect( &r, f, NULL );
    r = get( ctx, f->name, "*",                        "" ); expect( &r, f, NULL );
    r = get( ctx, f->name, "gzip, deflate",            "" ); expect( &r, f, gzip_ok ? "gzip" : NULL );
    r = get( ctx, f->name, "gzip, deflate, br, zstd",  "" ); expect( &r, f, zstd_ok ? "zstd" : gzip_ok ? "gzip" : NULL );
    r = get( ctx, f->name, "ZSTD",                     "" ); expect( &r, f, zstd_ok ? "zstd" : NULL );
    r = get( ctx, f->name, "zstd;q=0, gzip",           "" ); expect( &r, f, gzip_ok ? "gzip" : NULL );
    r = get( ctx, f->name, "zstd;q=0.1, gzip",         "" ); expect( &r, f, gzip_ok ? "gzip" : zstd_ok ? "zstd" : NULL );
    r = get( ctx, f->name, "zstd;q=0.5, gzip;q=0.5",   "" ); expect( &r, f, zstd_ok ? "zstd" : gzip_ok ? "gzip" : NULL );
    r = get( ctx, f->name, "gzip;q=0.9, zstd;q=1",     "" ); expect( &r, f, zstd_ok ? "zstd" : gzip_ok ? "gzip" : NULL );
    r = get( ctx, f->name, "zstd;q=0, gzip;q=0",       "" ); expect( &r, f, NULL );
    r = get( ctx, f->name, "x-zstd, gzipped",          "" ); expect( &r, f, NULL );
  }
  FD_TEST( index_html );

  /* one ETag per representation; 304 only against the negotiated one */
  char const * ae[ 3 ]  = { "", "zstd", "gzip" };
  char const * enc[ 3 ] = { NULL, "zstd", "gzip" };
  for( ulong e=0UL; e<3UL; e++ ) {
    char const * etag = ctx->index_html_etag[ e ];
    FD_TEST( etag[ 0 ]=='"' );
    for( ulong o=0UL; o<e; o++ ) FD_TEST( strcmp( etag, ctx->index_html_etag[ o ] ) );

    fd_http_server_response_t r = get( ctx, "/index.html", ae[ e ], "" );
    expect( &r, index_html, enc[ e ] );
    FD_TEST( r.etag==etag );

    r = get( ctx, "/", ae[ e ], etag );
    FD_TEST( r.status==304UL && r.etag==etag && !r.static_body );
    FD_TEST( r.vary && !strcmp( r.vary, "Accept-Encoding" ) );

    r = get( ctx, "/index.html", ae[ e ], ctx->index_html_etag[ (e+1UL)%3UL ] );
    expect( &r, index_html, enc[ e ] );
  }

  /* assets carry no ETag */
  for( fd_http_static_file_t const * f = STATIC_FILES; f->name; f++ ) {
    if( f==index_html ) continue;
    fd_http_server_response_t r = get( ctx, f->name, "zstd", "*" );
    FD_TEST( r.status==200UL && !r.etag );
  }
}

static void
test_unreliable_frag_staging( fd_gui_ctx_t * ctx ) {
  ulong const map_bytes = 4UL<<30;
  char path[ 128 ];
  fd_cstr_printf_check( path, sizeof(path), NULL, "/tmp/fd_gui_tile_test.%i", (int)getpid() );
  unlink( path );

  void * gui_mem = aligned_alloc( fd_gui_align(), fd_gui_footprint( 1UL, 1UL, 1UL ) );
  FD_TEST( gui_mem );
  memset( gui_mem, 0, fd_gui_footprint( 1UL, 1UL, 1UL ) );
  fd_gui_t * gui = (fd_gui_t *)gui_mem;

  void * db_mem = aligned_alloc( fd_gui_store_align(),
                                 fd_ulong_align_up( fd_gui_hist_store_footprint( map_bytes ), fd_gui_store_align() ) );
  FD_TEST( db_mem );
  gui->db = fd_gui_store_join( fd_gui_hist_store_new( db_mem, path, map_bytes, 0x0123456789abcdefUL ) );
  FD_TEST( gui->db );

  void * hist_mem = aligned_alloc( fd_gui_hist_align(),
                                   fd_ulong_align_up( fd_gui_hist_footprint(), fd_gui_hist_align() ) );
  FD_TEST( hist_mem );
  gui->hist = fd_gui_hist_join( fd_gui_hist_new( hist_mem, gui->db ) );
  FD_TEST( gui->hist );

  gui->exec_done.ts = malloc( FD_GUI_EXEC_DONE_SLOT_CNT*FD_SHRED_BLK_MAX*sizeof(long) );
  FD_TEST( gui->exec_done.ts );
  for( ulong i=0UL; i<FD_GUI_EXEC_DONE_SLOT_CNT; i++ ) gui->exec_done.slot[ i ] = ULONG_MAX;

  ctx->gui = gui;
  ctx->db  = gui->db;
  fd_clock_tile_init( ctx->clock );

  ulong const dcache_sz = 2UL*FD_PACK_EXECLE_MTU + 4096UL;
  uchar * dcache_buf = aligned_alloc( FD_CHUNK_ALIGN, dcache_sz );
  FD_TEST( dcache_buf );
  memset( dcache_buf, 0, dcache_sz );

  /* Link 0: unreliable pack_execle; Link 1: unreliable execrp_replay */
  ctx->in_kind    [ 0 ] = IN_KIND_PACK_EXECLE;
  ctx->in_reliable[ 0 ] = 0;
  ctx->in[ 0 ].mem      = (fd_wksp_t *)dcache_buf;
  ctx->in[ 0 ].mtu      = FD_PACK_EXECLE_MTU;
  ctx->in[ 0 ].chunk0   = 0UL;
  ctx->in[ 0 ].wmark    = 4UL;

  ctx->in_kind    [ 1 ] = IN_KIND_EXECRP_REPLAY;
  ctx->in_reliable[ 1 ] = 0;
  ctx->in[ 1 ].mem      = (fd_wksp_t *)dcache_buf;
  ctx->in[ 1 ].mtu      = sizeof(fd_execrp_task_done_msg_t);
  ctx->in[ 1 ].chunk0   = 0UL;
  ctx->in[ 1 ].wmark    = 4UL;

  ulong   fseq   [ 2 ] = { 77UL, 88UL };
  ulong * in_fseq[ 2 ] = { &fseq[ 0 ], &fseq[ 1 ] };
  fd_stem_context_t stem = { .in_fseq = in_fseq };

  fd_gui_store_metrics_t const * metrics = fd_gui_store_metrics( gui->db );
  ulong start_appends0 = metrics->ts_appends[ FD_GUI_HIST_TXN_START ];

  /* 1. Torn / out-of-bounds metadata on unreliable links must soft-skip, never crash */
  ulong mb_sig   = fd_disco_poh_sig( 777UL, POH_PKT_TYPE_MICROBLOCK, 0UL );
  ulong exec_sig = ((ulong)FD_EXECRP_TT_TXN_EXEC)<<32;

  during_frag( ctx, 0UL, 1UL, mb_sig, 99UL /* > wmark */, sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t), 0UL );
  FD_TEST( ctx->skip_frag==1 );
  after_frag( ctx, 0UL, 1UL, mb_sig, sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t), 0UL, 0UL, &stem );

  during_frag( ctx, 0UL, 2UL, mb_sig, 0UL, FD_PACK_EXECLE_MTU+64UL /* > mtu */, 0UL );
  FD_TEST( ctx->skip_frag==1 );
  after_frag( ctx, 0UL, 2UL, mb_sig, FD_PACK_EXECLE_MTU+64UL, 0UL, 0UL, &stem );

  during_frag( ctx, 0UL, 3UL, mb_sig, 0UL, sizeof(fd_microblock_execle_trailer_t)+7UL /* unaligned */, 0UL );
  FD_TEST( ctx->skip_frag==1 );
  after_frag( ctx, 0UL, 3UL, mb_sig, sizeof(fd_microblock_execle_trailer_t)+7UL, 0UL, 0UL, &stem );

  ulong bad_poh_sig = fd_disco_poh_sig( 777UL, 1UL /* non-microblock */, 0UL );
  during_frag( ctx, 0UL, 4UL, bad_poh_sig, 0UL, sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t), 0UL );
  FD_TEST( ctx->skip_frag==1 );
  after_frag( ctx, 0UL, 4UL, bad_poh_sig, sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t), 0UL, 0UL, &stem );

  during_frag( ctx, 1UL, 5UL, exec_sig, 0UL, 16UL /* wrong sz */, 0UL );
  FD_TEST( ctx->skip_frag==1 );
  after_frag( ctx, 1UL, 5UL, exec_sig, 16UL, 0UL, 0UL, &stem );

  FD_TEST( metrics->ts_appends[ FD_GUI_HIST_TXN_START ]==start_appends0 );
  FD_TEST( fseq[ 0 ]==77UL && fseq[ 1 ]==88UL );

  /* 2. Valid unreliable pack_execle staged in during_frag survives dcache clobber before after_frag */
  memset( dcache_buf, 0, dcache_sz );
  fd_txn_e_t * txne = (fd_txn_e_t *)dcache_buf;
  txne->txnp->payload[ 0 ]  = 1U;
  for( ulong b=0UL; b<64UL; b++ ) txne->txnp->payload[ 1UL+b ] = (uchar)(0xA0U+b);
  txne->txnp->payload[ 65 ] = 1U;
  txne->txnp->payload[ 68 ] = 1U;
  txne->txnp->payload_sz    = 134U;
  txne->txnp->source_tpu    = FD_TXN_M_TPU_SOURCE_QUIC;
  txne->txnp->source_ipv4   = 0x0A010203U;
  FD_TEST( fd_txn_parse( txne->txnp->payload, txne->txnp->payload_sz, TXN( txne->txnp ), NULL ) );

  fd_microblock_execle_trailer_t * tr = (fd_microblock_execle_trailer_t *)(txne + 1);
  tr->bank_idx       = 0UL;
  tr->bank_seq       = 9UL;
  tr->microblock_idx = 3UL;
  tr->pack_txn_idx   = 42UL;

  ulong mb_sz  = sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t);
  ulong tscomp = fd_frag_meta_ts_comp( fd_tickcount() );
  during_frag( ctx, 0UL, 10UL, mb_sig, 0UL, mb_sz, 0UL );
  FD_TEST( !ctx->skip_frag );

  /* Simulate producer wrapping shared dcache while after_frag runs */
  uchar expected_sig[ 64 ];
  for( ulong b=0UL; b<64UL; b++ ) expected_sig[ b ] = (uchar)(0xA0U+b);
  memset( dcache_buf, 0xFF, mb_sz );

  after_frag( ctx, 0UL, 10UL, mb_sig, mb_sz, tscomp, tscomp, &stem );
  FD_TEST( fseq[ 0 ]==77UL ); /* unreliable link must NOT write fseq */
  FD_TEST( metrics->ts_appends[ FD_GUI_HIST_TXN_START ]==start_appends0+1UL );
  fd_gui_leader_slot_t * lslot = fd_gui_slot_leader_get( gui, 777UL, 9UL );
  FD_TEST( lslot && lslot->begin_microblocks==1U );

  fd_gui_hist_iter_t it[ 1 ];
  FD_TEST( !fd_gui_hist_range_begin( gui, it, FD_GUI_HIST_TXN_START, 0L, LONG_MAX-1L, NULL, NULL ) );
  FD_TEST( fd_gui_hist_range_next( it ) );
  fd_gui_store_txn_start_t const * srec = (fd_gui_store_txn_start_t const *)it->rec;
  FD_TEST( srec->slot==777UL && srec->bank_seq==9UL && srec->txn_idx==42UL && srec->microblock_idx==3U );
  FD_TEST( srec->source_tpu==FD_TXN_M_TPU_SOURCE_QUIC && srec->source_ipv4==0x0A010203U );
  FD_TEST( !memcmp( srec->signature, expected_sig, 64UL ) );
  fd_gui_hist_range_end( it );

  /* 3. Valid unreliable execrp_replay staged in during_frag survives dcache clobber before after_frag */
  memset( dcache_buf, 0, sizeof(fd_execrp_task_done_msg_t) );
  fd_execrp_task_done_msg_t * emsg = (fd_execrp_task_done_msg_t *)dcache_buf;
  emsg->txn_exec->slot            = 888UL;
  emsg->txn_exec->start_shred_idx = 0U;
  emsg->txn_exec->end_shred_idx   = 4U;

  FD_TEST( !before_frag( ctx, 1UL, 20UL, exec_sig ) );
  FD_TEST(  before_frag( ctx, 1UL, 20UL, 0UL      ) ); /* non-TXN_EXEC filtered */
  during_frag( ctx, 1UL, 20UL, exec_sig, 0UL, sizeof(fd_execrp_task_done_msg_t), 0UL );
  FD_TEST( !ctx->skip_frag );
  memset( dcache_buf, 0xFF, sizeof(fd_execrp_task_done_msg_t) );

  after_frag( ctx, 1UL, 20UL, exec_sig, sizeof(fd_execrp_task_done_msg_t), tscomp, tscomp, &stem );
  FD_TEST( fseq[ 1 ]==88UL );
  ulong ring = 888UL % FD_GUI_EXEC_DONE_SLOT_CNT;
  FD_TEST( gui->exec_done.slot[ ring ]==888UL );
  for( ulong s=0UL; s<4UL; s++ ) FD_TEST( gui->exec_done.ts[ ring*FD_SHRED_BLK_MAX + s ] < LONG_MAX );
  FD_TEST( gui->exec_done.ts[ ring*FD_SHRED_BLK_MAX + 4UL ]==LONG_MAX );

  /* 4. Unreliable execle_poh soft-skips torn sizes and survives dcache clobber */
  ctx->in_kind    [ 2 ] = IN_KIND_EXECLE_POH;
  ctx->in_reliable[ 2 ] = 0;
  ctx->in_bank_idx[ 2 ] = 0UL;
  ctx->in[ 2 ].mem      = (fd_wksp_t *)dcache_buf;
  ctx->in[ 2 ].mtu      = FD_EXECLE_POH_MTU;
  ctx->in[ 2 ].chunk0   = 0UL;
  ctx->in[ 2 ].wmark    = 4UL;

  ulong execle_sig   = fd_disco_execle_sig( 777UL, 3UL );
  ulong end_appends0 = metrics->ts_appends[ FD_GUI_HIST_TXN_END ];
  during_frag( ctx, 2UL, 30UL, execle_sig, 0UL, sizeof(fd_microblock_trailer_t)+5UL /* unaligned */, 0UL );
  FD_TEST( ctx->skip_frag==1 );
  after_frag( ctx, 2UL, 30UL, execle_sig, sizeof(fd_microblock_trailer_t)+5UL, tscomp, tscomp, &stem );
  FD_TEST( metrics->ts_appends[ FD_GUI_HIST_TXN_END ]==end_appends0 );

  ulong end_sz = sizeof(fd_txn_p_t)+sizeof(fd_microblock_trailer_t);
  memset( dcache_buf, 0, end_sz );
  fd_txn_p_t * txnp = (fd_txn_p_t *)dcache_buf;
  txnp->payload[ 0 ]  = 1U;
  for( ulong b=0UL; b<64UL; b++ ) txnp->payload[ 1UL+b ] = expected_sig[ b ];
  txnp->payload[ 65 ] = 1U;
  txnp->payload[ 68 ] = 1U;
  txnp->payload_sz    = 134U;
  txnp->flags         = FD_TXN_P_FLAGS_EXECUTE_SUCCESS;
  txnp->execle_cu.actual_consumed_cus = 777U;
  FD_TEST( fd_txn_parse( txnp->payload, txnp->payload_sz, TXN( txnp ), NULL ) );
  fd_microblock_trailer_t * etr = (fd_microblock_trailer_t *)(txnp + 1);
  etr->pack_txn_idx   = 42UL;
  etr->bank_seq       = 9UL;
  etr->tips           = 12UL;
  etr->exec_end_ticks = fd_tickcount();

  during_frag( ctx, 2UL, 31UL, execle_sig, 0UL, end_sz, 0UL );
  FD_TEST( !ctx->skip_frag );
  memset( dcache_buf, 0xFF, end_sz ); /* simulate producer wrap */
  after_frag( ctx, 2UL, 31UL, execle_sig, end_sz, tscomp, tscomp, &stem );
  FD_TEST( metrics->ts_appends[ FD_GUI_HIST_TXN_END ]==end_appends0+1UL );
  FD_TEST( lslot->end_microblocks==1U );

  /* 5. Reliable pack_execle still returns credit immediately */
  ctx->in_reliable[ 0 ] = 1;
  memset( dcache_buf, 0, mb_sz );
  txne->txnp->payload[ 0 ]  = 1U;
  txne->txnp->payload[ 65 ] = 1U;
  txne->txnp->payload[ 68 ] = 1U;
  txne->txnp->payload_sz    = 134U;
  txne->txnp->source_tpu    = FD_TXN_M_TPU_SOURCE_UDP;
  FD_TEST( fd_txn_parse( txne->txnp->payload, txne->txnp->payload_sz, TXN( txne->txnp ), NULL ) );
  tr->bank_seq       = 9UL;
  tr->microblock_idx = 4UL;
  tr->pack_txn_idx   = 43UL;
  during_frag( ctx, 0UL, 100UL, mb_sig, 0UL, mb_sz, 0UL );
  after_frag( ctx, 0UL, 100UL, mb_sig, mb_sz, tscomp, tscomp, &stem );
  FD_TEST( fseq[ 0 ]==101UL );

  fd_gui_store_delete( fd_gui_store_leave( gui->db ) );
  unlink( path );
  free( dcache_buf );
  free( gui->exec_done.ts );
  free( hist_mem );
  free( db_mem );
  free( gui_mem );
  ctx->gui = NULL;
  ctx->db  = NULL;
  FD_LOG_NOTICE(( "test_unreliable_frag_staging: ok" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_gui_ctx_t * ctx = aligned_alloc( alignof(fd_gui_ctx_t), sizeof(fd_gui_ctx_t) );
  FD_TEST( ctx );
  memset( ctx, 0, sizeof(fd_gui_ctx_t) );
  index_html_etag_init( ctx );

  test_assets();
  test_negotiation( ctx );
  test_unreliable_frag_staging( ctx );

  free( ctx );

  (void)rlimit_file_cnt; (void)populate_allowed_seccomp; (void)populate_allowed_fds;
  (void)scratch_align; (void)scratch_footprint;
  (void)privileged_init; (void)unprivileged_init; (void)stem_run;

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
