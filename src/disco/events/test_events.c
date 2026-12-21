/* test_events ties each generated event's BUF_MAX bound to the real
   serializer: fill every field to its maximum encoded width, run the
   production serializer (which FD_TESTs that no push failed), and check
   the encoded size fits the modeled bound. */

#include "fd_event_client.c" /* struct visibility; only id_reserve is exercised */

#include "generated/fd_event_gen.h"
#include "generated/fd_event_gen_test.h"

#include <stdlib.h>

static ulong
varint64_sz( ulong v ) {
  ulong n = 1UL;
  while( v>=0x80UL ) { v >>= 7; n++; }
  return n;
}

static void
test_admin_command_fields( fd_circq_t *        circq,
                           fd_event_client_t * client ) {
  fd_event_admin_command_t event = {
    .type                = FD_EVENT_ADMIN_COMMAND_TYPE_GET_IDENTITY,
    .result              = FD_EVENT_ADMIN_COMMAND_RESULT_CUSTOM,
    .custom_result       = { 'b', 'u', 's', 'y' },
    .custom_result_len   = 4UL,
    .start_time          = 123UL,
    .end_time            = 456UL,
    .payload_version     = 7UL,
    .has_payload_version = 1,
    .payload_size        = 88UL,
    .args_json           = { '{', '}' },
    .args_json_len       = 2UL,
  };
  fd_event_admin_command_serialize( circq, client, 789L, 0UL, &event );

  ulong msg_sz = 0UL;
  uchar const * msg = fd_circq_cursor_advance( circq, &msg_sz );
  FD_TEST( msg );

  fd_pb_inbuf_t envelope[1];
  fd_pb_inbuf_init( envelope, msg, msg_sz );
  fd_pb_tlv_t tlv[1];
  for( uint id=1U; id<=4U; id++ ) FD_TEST( fd_pb_tlv_read( envelope, tlv ) && tlv->field_id==id );
  FD_TEST( fd_pb_tlv_read( envelope, tlv ) && tlv->field_id==5U && tlv->wire_type==FD_PB_WIRE_TYPE_LEN );

  fd_pb_inbuf_t event_msg[1];
  fd_pb_inbuf_init( event_msg, envelope->cur, tlv->len );
  FD_TEST( fd_pb_tlv_read( event_msg, tlv ) && tlv->field_id==12U && tlv->wire_type==FD_PB_WIRE_TYPE_LEN );

  fd_pb_inbuf_t command[1];
  fd_pb_inbuf_init( command, event_msg->cur, tlv->len );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==1U );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==2U && tlv->varint==FD_EVENT_ADMIN_COMMAND_RESULT_CUSTOM );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==3U && tlv->len==4UL );
  FD_TEST( !memcmp( command->cur, "busy", 4UL ) );
  fd_pb_inbuf_skip( command, 4UL );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==4U && tlv->varint==123UL );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==5U && tlv->varint==456UL );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==6U && tlv->varint==7UL );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==7U && tlv->varint==1UL );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==8U && tlv->varint==88UL );
  FD_TEST( fd_pb_tlv_read( command, tlv ) && tlv->field_id==9U && tlv->len==2UL );
  FD_TEST( !memcmp( command->cur, "{}", 2UL ) );
  fd_pb_inbuf_skip( command, 2UL );
  FD_TEST( !fd_pb_inbuf_sz( command ) );
}

/* The arrays nested in the elements of a dynamic array reach the wire
   inside the message of the element that owns their entries, in order.
   An element that owns no entries carries none, and a zero entry is
   still an entry. */
static void
test_block_completed_nested( fd_circq_t *                 circq,
                             fd_event_client_t *          client,
                             fd_event_block_completed_t * ev ) {
  /* The event has three tasks.  The first owns two nested entries, the
     second none and the third one. */
  fd_memset( ev, 0, FD_EVENT_BLOCK_COMPLETED_PREFIX_SZ );
  ev->exec_task_timing_cnt        = 3UL;
  ev->exec_task_timing_nested_cnt = 3UL;
  ev->exec_task_timing[ 0 ] = (fd_event_block_completed_exec_task_timing_t){ .task_type = FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_LTHASH_SUB,  .item_count = 2, .nested_cnt = 2 };
  ev->exec_task_timing[ 1 ] = (fd_event_block_completed_exec_task_timing_t){ .task_type = FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_POH_HASH,    .item_count = 5 };
  ev->exec_task_timing[ 2 ] = (fd_event_block_completed_exec_task_timing_t){ .task_type = FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_LTHASH_SPEC, .item_count = 1, .nested_cnt = 1 };
  ev->exec_task_timing_nested[ 0 ] = (fd_event_block_completed_exec_task_timing_nested_t){ .accounts_index_in_slot = 7,        .accounts_index_in_txn = 3   };
  ev->exec_task_timing_nested[ 1 ] = (fd_event_block_completed_exec_task_timing_nested_t){ .accounts_index_in_slot = 0,        .accounts_index_in_txn = 0   };
  ev->exec_task_timing_nested[ 2 ] = (fd_event_block_completed_exec_task_timing_nested_t){ .accounts_index_in_slot = UINT_MAX, .accounts_index_in_txn = 255 };

  /* The serializer takes the event packed, as the report helper ships
     it.  That is the prefix, then the used entries of each dynamic
     array. */
  static uchar packed[ FD_EVENT_BLOCK_COMPLETED_PREFIX_SZ + 3UL*sizeof(fd_event_block_completed_exec_task_timing_t) + 3UL*sizeof(fd_event_block_completed_exec_task_timing_nested_t) ] __attribute__((aligned(FD_EVENT_GEN_STRUCT_ALIGN)));
  FD_TEST( sizeof(packed)==fd_event_block_completed_footprint( ev ) );
  uchar * tail = packed;
  memcpy( tail, ev,                          FD_EVENT_BLOCK_COMPLETED_PREFIX_SZ           ); tail += FD_EVENT_BLOCK_COMPLETED_PREFIX_SZ;
  memcpy( tail, ev->exec_task_timing,        3UL*sizeof(ev->exec_task_timing[ 0 ])        ); tail += 3UL*sizeof(ev->exec_task_timing[ 0 ]);
  memcpy( tail, ev->exec_task_timing_nested, 3UL*sizeof(ev->exec_task_timing_nested[ 0 ]) );

  ulong type = ULONG_MAX;
  for( ulong i=0UL; i<FD_EVENT_GEN_TEST_CASE_CNT; i++ ) {
    if( !strcmp( fd_event_gen_test_cases[ i ].name, "block_completed" ) ) type = fd_event_gen_test_cases[ i ].type;
  }
  FD_TEST( type!=ULONG_MAX );
  fd_event_serialize_by_type( type, circq, client, 1L, 0UL, packed, sizeof(packed) );

  ulong msg_sz = 0UL;
  uchar const * msg = fd_circq_cursor_advance( circq, &msg_sz );
  FD_TEST( msg );

  fd_pb_inbuf_t envelope[1];
  fd_pb_inbuf_init( envelope, msg, msg_sz );
  fd_pb_tlv_t tlv[1];
  for( uint id=1U; id<=4U; id++ ) FD_TEST( fd_pb_tlv_read( envelope, tlv ) && tlv->field_id==id );
  FD_TEST( fd_pb_tlv_read( envelope, tlv ) && tlv->field_id==5U && tlv->wire_type==FD_PB_WIRE_TYPE_LEN );

  fd_pb_inbuf_t event_msg[1];
  fd_pb_inbuf_init( event_msg, envelope->cur, tlv->len );
  FD_TEST( fd_pb_tlv_read( event_msg, tlv ) && tlv->field_id==(uint)type && tlv->wire_type==FD_PB_WIRE_TYPE_LEN );

  fd_pb_inbuf_t block[1];
  fd_pb_inbuf_init( block, event_msg->cur, tlv->len );
  ulong task_cnt = 0UL;
  while( fd_pb_inbuf_sz( block ) ) {
    FD_TEST( fd_pb_tlv_read( block, tlv ) );
    if( tlv->wire_type!=FD_PB_WIRE_TYPE_LEN ) continue;
    ulong len = tlv->len;
    if( tlv->field_id==79U ) { /* exec_task_timing */
      fd_pb_inbuf_t task_msg[1];
      fd_pb_inbuf_init( task_msg, block->cur, len );
      ulong index_in_slot[ 4 ]; ulong index_in_txn[ 4 ]; ulong account_cnt = 0UL;
      while( fd_pb_inbuf_sz( task_msg ) ) {
        FD_TEST( fd_pb_tlv_read( task_msg, tlv ) );
        if( tlv->field_id!=6U ) { FD_TEST( tlv->wire_type==FD_PB_WIRE_TYPE_VARINT ); continue; }
        /* One message per account.  A zero index is left out of it. */
        FD_TEST( tlv->wire_type==FD_PB_WIRE_TYPE_LEN && account_cnt<4UL );
        ulong account_len = tlv->len;
        fd_pb_inbuf_t account_msg[1];
        fd_pb_inbuf_init( account_msg, task_msg->cur, account_len );
        index_in_slot[ account_cnt ] = 0UL;
        index_in_txn [ account_cnt ] = 0UL;
        while( fd_pb_inbuf_sz( account_msg ) ) {
          FD_TEST( fd_pb_tlv_read( account_msg, tlv ) && tlv->wire_type==FD_PB_WIRE_TYPE_VARINT );
          if( tlv->field_id==1U ) index_in_slot[ account_cnt ] = tlv->varint;
          if( tlv->field_id==2U ) index_in_txn [ account_cnt ] = tlv->varint;
        }
        account_cnt++;
        fd_pb_inbuf_skip( task_msg, account_len );
      }
      switch( task_cnt++ ) {
        case 0UL: FD_TEST( account_cnt==2UL && index_in_slot[ 0 ]==7UL && index_in_txn[ 0 ]==3UL && !index_in_slot[ 1 ] && !index_in_txn[ 1 ] ); break;
        case 1UL: FD_TEST( !account_cnt ); break;
        case 2UL: FD_TEST( account_cnt==1UL && index_in_slot[ 0 ]==(ulong)UINT_MAX && index_in_txn[ 0 ]==255UL ); break;
        default:  FD_TEST( 0 );
      }
    }
    fd_pb_inbuf_skip( block, len );
  }
  FD_TEST( task_cnt==3UL );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  ulong  cap = 128UL<<20;
  void * mem = aligned_alloc( FD_CIRCQ_ALIGN, fd_ulong_align_up( fd_circq_footprint( cap ), FD_CIRCQ_ALIGN ) );
  FD_TEST( mem );
  fd_circq_t * circq = fd_circq_join( fd_circq_new( mem, cap ) );
  FD_TEST( circq );

  /* Zero-initialized: the serializers only call
     fd_event_client_id_reserve, a plain counter. */
  static fd_event_client_t client[1];

  static uchar ev_buf[ FD_EVENT_GEN_STRUCT_MAX ] __attribute__((aligned(FD_EVENT_GEN_STRUCT_ALIGN)));

  int have_admin_command = 0;

  for( ulong i=0UL; i<FD_EVENT_GEN_TEST_CASE_CNT; i++ ) {
    fd_event_gen_test_case_t const * c = &fd_event_gen_test_cases[ i ];
    have_admin_command |= !strcmp( c->name, "admin_command" );
    c->fill_max( ev_buf );
    /* Encode all four envelope fields at max width: -1 timestamp and
       ULONG_MAX link_seq directly; event_id via the client counter; the
       nonce (circq push seq) cannot be forced wide, so charge its
       underfill against the measured size below.  The serializer aborts
       if any push was truncated, i.e. if buf_max under-models the
       encoder. */
    client->event_id = ULONG_MAX;
    ulong nonce = circq->cursor_push_seq; /* value the serializer will push */
    ulong nonce_underfill = 10UL - varint64_sz( nonce );
    fd_event_serialize_by_type( c->type, circq, client, -1L, ULONG_MAX, ev_buf, c->ev_sz );
    ulong sz = 0UL;
    FD_TEST( fd_circq_cursor_advance( circq, &sz ) );
    FD_TEST( sz+nonce_underfill<=c->buf_max );
    /* The largest chunk that carries this event has to stay under the
       server's cap. */
    ulong chunk_sz = FD_EVENT_CLIENT_ZSTD_BATCH+fd_pb_varint64_sz_max+sz+nonce_underfill;
    FD_TEST( chunk_sz<=FD_EVENT_CLIENT_ZSTD_CHUNK_MAX );
    FD_LOG_NOTICE(( "%s: worst-case encode %lu (+%lu nonce underfill) <= BUF_MAX %lu (headroom %lu), worst-case chunk %lu <= CHUNK_MAX %lu (headroom %lu)", c->name, sz, nonce_underfill, c->buf_max, c->buf_max-sz-nonce_underfill, chunk_sz, FD_EVENT_CLIENT_ZSTD_CHUNK_MAX, FD_EVENT_CLIENT_ZSTD_CHUNK_MAX-chunk_sz ));
  }

  FD_TEST( have_admin_command );
  test_admin_command_fields( circq, client );
  test_block_completed_nested( circq, client, (fd_event_block_completed_t *)ev_buf );

  free( fd_circq_delete( fd_circq_leave( circq ) ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
