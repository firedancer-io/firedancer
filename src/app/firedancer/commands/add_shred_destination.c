#include "adminctl_client.h"
#include "../../shared/fd_config.h"
#include "../../shared/fd_action.h"

#include "../../../disco/shred/fd_shred_dest_resolver.h"
#include "../../../util/net/fd_ip4.h"

#include <string.h>

void
add_shred_destination_cmd_args( int *    pargc,
                                char *** pargv,
                                args_t * args ) {
  for( int i=0; i<*pargc; i++ ) {
    if( FD_UNLIKELY( !strcmp( (*pargv)[ i ], "--name" ) && ( i+1==*pargc || !strncmp( (*pargv)[ i+1 ], "--", 2UL ) ) ) ) {
      FD_LOG_ERR(( "`--name` needs a value" ));
    }
    if( FD_UNLIKELY( !strcmp( (*pargv)[ i ], "--type" ) && ( i+1==*pargc || !strncmp( (*pargv)[ i+1 ], "--", 2UL ) ) ) ) {
      FD_LOG_ERR(( "`--type` needs a value (`retransmit` or `leader`)" ));
    }
  }

  char const * name = fd_env_strip_cmdline_cstr( pargc, pargv, "--name", NULL, NULL );
  if( FD_UNLIKELY( name ) ) fd_cstr_ncpy( args->add_shred_destination.name, name, sizeof(args->add_shred_destination.name) );

  char const * type = fd_env_strip_cmdline_cstr( pargc, pargv, "--type", NULL, NULL );
  if( !type ) {
    args->add_shred_destination.retransmit = 1;
    args->add_shred_destination.leader     = 1;
  } else if( !strcmp( type, "retransmit" ) ) {
    args->add_shred_destination.retransmit = 1;
    args->add_shred_destination.leader     = 0;
  } else if( !strcmp( type, "leader" ) ) {
    args->add_shred_destination.retransmit = 0;
    args->add_shred_destination.leader     = 1;
  } else {
    FD_LOG_ERR(( "invalid `--type` value `%s`: expected `retransmit` or `leader`", type ));
  }

  if( FD_UNLIKELY( *pargc<1 ) ) {
    FD_LOG_ERR(( "Usage: %s add-shred-destination <host:port> [--type <retransmit|leader>] [--name <name>]", FD_BINARY_NAME ));
  }

  char const * dest = (*pargv)[ 0 ];
  (*pargc)--;
  (*pargv)++;

  if( FD_UNLIKELY( strlen( dest )>=FD_HOSTPORT_BUF_MAX ) ) {
    FD_LOG_ERR(( "invalid [add-shred-destination] entry \"%s\": too long (max %lu)", dest, FD_HOSTPORT_BUF_MAX-1UL ));
  }

  fd_cstr_ncpy( args->add_shred_destination.endpoint, dest, sizeof(args->add_shred_destination.endpoint) );
}

void
add_shred_destination_cmd_fn( args_t *   args,
                              config_t * config ) {
  fd_shred_dest_weighted_t resolved = {0};
  fd_shred_resolve_additional_destinations( (char const (*)[ FD_HOSTPORT_BUF_MAX ])&args->add_shred_destination.endpoint,
                                            1UL,
                                            "add-shred-destination",
                                            &resolved );

  fd_adminctl_t * adminctl = adminctl_client_attach( config, args->add_shred_destination.name );

  void * payload     = NULL;
  ulong  payload_max = 0UL;
  ulong  slot_idx    = fd_adminctl_reserve( adminctl, &payload, &payload_max );
  if( FD_UNLIKELY( slot_idx==ULONG_MAX ) ) {
    FD_LOG_ERR(( "Failed to process `add-shred-destination` command as there are other pending "
                 "commands that are being processed.  Please wait for other commands to complete "
                 "or forcefully terminate the other processes and retry the command." ));
  }
  if( FD_UNLIKELY( sizeof(fd_adminctl_add_shred_dest_t)>payload_max ) ) {
    FD_LOG_ERR(( "adminctl add-shred-destination payload too large" ));
  }

  fd_adminctl_add_shred_dest_t * req = (fd_adminctl_add_shred_dest_t *)payload;
  req->version = FD_ADMINCTL_ADD_SHRED_DEST_PAYLOAD_VERSION;
  req->ip4     = resolved.ip4;
  req->port    = resolved.port;
  req->type    = (args->add_shred_destination.retransmit ? FD_ADMINCTL_SHRED_DEST_TYPE_RETRANSMIT : 0UL) |
                 (args->add_shred_destination.leader     ? FD_ADMINCTL_SHRED_DEST_TYPE_LEADER     : 0UL);

  fd_adminctl_publish( adminctl, slot_idx, FD_ADMINCTL_CMD_ADD_SHRED_DEST, sizeof(fd_adminctl_add_shred_dest_t) );

  ulong result = fd_adminctl_wait( adminctl, slot_idx );
  switch( result ) {
    case FD_ADMINCTL_RESULT_SUCCESS:
      FD_LOG_NOTICE(( "Shred destination " FD_IP4_ADDR_FMT ":%hu added", FD_IP4_ADDR_FMT_ARGS( resolved.ip4 ), resolved.port ));
      break;
    case FD_ADMINCTL_RESULT_UNKNOWN_COMMAND:
    case FD_ADMINCTL_RESULT_ABI_VERSION_MISMATCH:
    case FD_ADMINCTL_RESULT_ABI_SIZE_MISMATCH:
      FD_LOG_ERR(( "Failed to add shred destination: the command was not able to successfully "
                   "communicate with the running Firedancer process.  It is possible that you are "
                   "running the command from an older or newer version of Firedancer that is no "
                   "longer compatible." ));
    case FD_ADD_SHRED_DEST_RESULT_BUSY:
      FD_LOG_ERR(( "Another add-shred-destination command is pending.  Retry when it completes." ));
    case FD_ADD_SHRED_DEST_RESULT_FULL:
      FD_LOG_ERR(( "The running validator has reached its max amount of shred destinations." ));
    case FD_ADMINCTL_RESULT_UNSUPPORTED:
      FD_LOG_ERR(( "Failed to add shred destination: the command is not supported by the running "
                   "Firedancer configuration." ));
    default:
      FD_LOG_ERR(( "Unexpected add-shred-destination result %lu.  This can be a result of a "
                   "version mismatch between the command and the running Firedancer process.  "
                   "Please report this to the Firedancer team for investigation.", result ));
  }
}

static void
add_shred_destination_args_help( fd_action_help_t * help ) {
  fd_action_help_arg( help, "<host:port>", NULL,
      "Shred destination address in host:port format (IPv4 or hostname)" );
  fd_action_help_arg( help, "--type",      "<retransmit|leader>",
      "Which shred stream to forward to this destination: `retransmit` for\n"
      "shreds relayed from other leaders, or `leader` for shreds produced\n"
      "by this validator.  If omitted, forwards both" );
  fd_action_help_arg( help, "--name",      "<name>",
      "Name of the validator instance to attach to, if more than one is\n"
      "running on this host" );
}

action_t fd_action_add_shred_destination = {
  .name           = "add-shred-destination",
  .args           = add_shred_destination_cmd_args,
  .fn             = add_shred_destination_cmd_fn,
  .require_config = 0,
  .no_topo        = 1,
  .perm           = NULL,
  .description    = "Add a shred destination to the running validator",
  .detail         = "Sends a copy of the validator's outgoing and/or incoming shreds to a given\n"
                    "UDP address.  This shred forwarding happens independently of the existing\n"
                    "protocol-level shred forwarding which happens via the turbine protocol.  By\n"
                    "default this includes both, but can be configured to just forward leader or\n"
                    "retransmitted shreds from other validators via `--type`.\n"
                    "\n"
                    "The command reports success once every shred tile has added the destination\n"
                    "or already has it for the selected streams.  The validator rejects the\n"
                    "request if another `add-shred-destination` request is pending or if a\n"
                    "selected shred stream has no room for a new destination.  Adding the same\n"
                    "destination again does not create a duplicate.\n"
                    "\n"
                    "This command doesn't update the configuration file.  To keep the destination\n"
                    "across restarts, add to additional_shred_destinations_{retransmit,leader}.\n",
  .usage          = "add-shred-destination <host:port> [--type <retransmit|leader>] [--name <name>]",
  .args_help      = add_shred_destination_args_help,
};
