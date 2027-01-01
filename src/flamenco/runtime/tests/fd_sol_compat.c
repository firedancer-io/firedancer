#include "fd_solfuzz.h"
#include "fd_solfuzz_private.h"
#include "fd_sol_compat.h"
#include "../../capture/fd_solcap_writer.h"
#include "../../events/fd_event_runtime.h"
#include "../../../disco/events/fd_event_file_sink.h"
#include "fd_gossip_harness.h"

#include "generated/block.pb.h"
#include "generated/instr.pb.h"
#include "generated/vm.pb.h"
#include "generated/txn.pb.h"
#include "generated/bundle.pb.h"
#include "generated/cost.pb.h"
#include "generated/elf.pb.h"
#include "generated/vm_serialization.pb.h"
#include "generated/shred.pb.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

static fd_wksp_t *           wksp   = NULL;
static fd_solfuzz_runner_t * runner = NULL;

static fd_solfuzz_runner_t *
sol_compat_setup_runner( fd_solfuzz_runner_options_t const * options ) {
  runner = fd_solfuzz_runner_new( wksp, 3UL, options );
  if( FD_UNLIKELY( !runner ) ) {
    FD_LOG_ERR(( "fd_solfuzz_runner_new() failed" ));
    return NULL;
  }

  char const * solcap_path = getenv( "FD_SOLCAP" );
  if( solcap_path ) {
    int fd = open( solcap_path, O_WRONLY | O_CREAT | O_TRUNC, 0644 );
    if( FD_UNLIKELY( fd == -1 ) ) {
      FD_LOG_ERR(( "open($FD_SOLCAP=%s) failed (%i-%s)", solcap_path, errno, fd_io_strerror( errno ) ));
    }
    runner->solcap_file = (void *)(ulong)fd;
    FD_LOG_NOTICE(( "Logging to solcap file %s", solcap_path ));

    void * solcap_mem = fd_wksp_alloc_laddr( runner->wksp, fd_solcap_writer_align(), fd_solcap_writer_footprint(), 1UL );
    runner->solcap = fd_solcap_writer_init( solcap_mem, fd );
    FD_TEST( runner->solcap );
  }

  char const * events_path = getenv( "FD_EVENTS_PATH" );
  if( events_path ) {
    int fd = open( events_path, O_WRONLY | O_CREAT | O_TRUNC, 0644 );
    if( FD_UNLIKELY( fd == -1 ) ) {
      FD_LOG_ERR(( "open($FD_EVENTS_PATH=%s) failed (%i-%s)", events_path, errno, fd_io_strerror( errno ) ));
    }
    runner->events_fd = fd;
    FD_LOG_NOTICE(( "Logging runtime events to %s", events_path ));

    void * sink_mem = fd_wksp_alloc_laddr( runner->wksp, fd_event_file_sink_align(), fd_event_file_sink_footprint(), 1UL );
    FD_TEST( sink_mem );
    runner->events_sink = fd_event_file_sink_init( sink_mem, fd );
    FD_TEST( runner->events_sink );

    ulong bank_max = runner->banks->max_total_banks;
    void * slot_diffs = fd_wksp_alloc_laddr( runner->wksp, 8UL, bank_max * FD_EVENT_RUNTIME_SLOT_DIFFS_FOOTPRINT, 1UL );
    FD_TEST( slot_diffs );
    runner->events_slot_diffs = slot_diffs;
    fd_event_runtime_slot_diffs_init( slot_diffs, bank_max );

    runner->banks->report_runtime_diffs = 1;
  }

  return runner;
}

static void
sol_compat_cleanup_runner( fd_solfuzz_runner_t * runner ) {
  /* Cleanup test runner */
  if( runner->solcap ) {
    fd_wksp_free_laddr( ( runner->solcap ) );
    runner->solcap = NULL;
    if( runner->solcap_file ) {
      close( (int)(ulong)runner->solcap_file );
      runner->solcap_file = NULL;
    }
  }
  if( runner->events_sink ) {
    fd_event_file_sink_fini( (fd_event_file_sink_t *)runner->events_sink );
    fd_wksp_free_laddr( runner->events_sink );
    runner->events_sink = NULL;
  }
  if( runner->events_slot_diffs ) {
    fd_wksp_free_laddr( runner->events_slot_diffs );
    runner->events_slot_diffs = NULL;
  }
  if( runner->events_fd>=0 ) {
    close( runner->events_fd );
    runner->events_fd = -1;
  }
  fd_solfuzz_runner_delete( runner );
}

void
sol_compat_init( int log_level ) {
  int argc = 1;
  char * argv[2] = { (char *)"fd_exec_sol_compat", NULL };
  char ** argv_ = argv;
  if( !getenv( "FD_LOG_PATH" ) ) {
    setenv( "FD_LOG_PATH", "", 1 );
  }

  char const * enable_vm_tracing_env  = getenv( "ENABLE_VM_TRACING");
  int enable_vm_tracing               = enable_vm_tracing_env!=NULL;
  fd_solfuzz_runner_options_t options = {
    .enable_vm_tracing = enable_vm_tracing
  };

  fd_log_enable_unclean_exit();
  fd_boot( &argc, &argv_ );

  if( FD_UNLIKELY( wksp || runner ) ) {
    FD_LOG_ERR(( "sol_compat_init() called multiple times" ));
  }

  ulong footprint = 22UL<<30;
  ulong part_max  = fd_wksp_part_max_est( footprint, 64UL<<10 );
  ulong data_max  = fd_wksp_data_max_est( footprint, part_max );
  wksp = fd_wksp_demand_paged_new( "sol_compat", 42U, part_max, data_max );
  if( FD_UNLIKELY( !wksp ) ) FD_LOG_ERR(( "fd_wksp_demand_paged_new() failed" ));

  runner = sol_compat_setup_runner( &options );
  if( FD_UNLIKELY( !runner ) ) FD_LOG_ERR(( "sol_compat_setup_runner() failed" ));

  fd_log_level_logfile_set( log_level );
  fd_log_level_core_set(4);  /* abort on FD_LOG_ERR */
}

void
sol_compat_fini( void ) {
  sol_compat_cleanup_runner( runner );
  fd_wksp_demand_paged_delete( wksp );
  wksp   = NULL;
  runner = NULL;
  fd_halt();
}

sol_compat_features_t const *
sol_compat_get_features_v1( void ) {
  static sol_compat_features_t features;
  static ulong hardcoded_features[ FD_FEATURE_ID_CNT ];
  static ulong supported_features[ FD_FEATURE_ID_CNT ];

  FD_ONCE_BEGIN {
    features.struct_size = sizeof(sol_compat_features_t);
    features.hardcoded_features = hardcoded_features;
    features.supported_features = supported_features;
    for( fd_feature_id_t const * iter = fd_feature_iter_init();
         !fd_feature_iter_done( iter );
         iter = fd_feature_iter_next( iter ) ) {
      if( iter->reverted    ) continue; /* skip reverted features */
      if( !iter->implemented ) continue; /* skip features firedancer does not implement yet */

      /* Pretend that features activated on all clusters are hardcoded */
      if( iter->hardcode_for_fuzzing ) {
        hardcoded_features[ features.hardcoded_features_cnt++ ] = iter->id.ul[0];
      } else {
        supported_features[ features.supported_feature_cnt++  ] = iter->id.ul[0];
      }
    }
  }
  FD_ONCE_END;

  return &features;
}

/*
 * execute_v1
 */

int
sol_compat_instr_execute_v1( uchar *       out,
                             ulong *       out_sz,
                             uchar const * in,
                             ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_instr_context_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_instr_context_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_instr_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_instr_effects_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_txn_execute_v1( uchar *       out,
                           ulong *       out_sz,
                           uchar const * in,
                           ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_txn_context_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_txn_context_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_txn_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_txn_result_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_bundle_execute_v1( uchar *       out,
                              ulong *       out_sz,
                              uchar const * in,
                              ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_bundle_context_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_bundle_context_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_bundle_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_bundle_effects_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_txn_cost_v1( uchar *       out,
                        ulong *       out_sz,
                        uchar const * in,
                        ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_cost_context_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_cost_context_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_cost_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_cost_result_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_block_execute_v1( uchar *       out,
                             ulong *       out_sz,
                             uchar const * in,
                             ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_block_context_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_block_context_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_block_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_block_effects_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_vm_syscall_execute_v1( uchar *       out,
                                  ulong *       out_sz,
                                  uchar const * in,
                                  ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_syscall_context_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_syscall_context_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_syscall_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_syscall_effects_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_gossip_decode_v1( uchar *       out,
                             ulong *       out_sz,
                             uchar const * in,
                             ulong         in_sz ) {
  fd_spad_push( runner->spad );
  int ok = fd_solfuzz_gossip_decode( runner, out, out_sz, in, in_sz );
  fd_spad_pop( runner->spad );
  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_elf_loader_v1( uchar *       out,
                          ulong *       out_sz,
                          uchar const * in,
                          ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_elf_loader_ctx_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_elf_loader_ctx_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_elf_loader_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_elf_loader_effects_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_vm_serialize_execute_v1( uchar *       out,
                                    ulong *       out_sz,
                                    uchar const * in,
                                    ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_instr_context_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_instr_context_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_vm_serialize_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_vm_serialization_effects_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}

int
sol_compat_shred_parse_v1( uchar *       out,
                           ulong *       out_sz,
                           uchar const * in,
                           ulong         in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_shred_parse_context_t input[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_shred_parse_context_desc, &input, in, in_sz, runner->spad ) ) ) {
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, input, &output, fd_solfuzz_pb_shred_run );
  if( output ) {
    ok = !!fd_pb_encode( &fd_exec_test_shred_parse_effects_desc, output, out, out_sz );
  }
  fd_spad_pop( runner->spad );

  fd_solfuzz_runner_leak_check( runner );
  return ok;
}
