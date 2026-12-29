#define _GNU_SOURCE
#include "fd_genesi_tile.h"
#include "fd_genesis_client.h"
#include "../../disco/topo/fd_topo.h"
#include "../../disco/topo/fd_dns_resolve.h"
#include "../../disco/waker/fd_waker.h"
#include "../../disco/fd_clock_tile.h"
#include "../../flamenco/accdb/fd_accdb.h"
#include "../../flamenco/accdb/fd_accdb_shmem.h"
#include "../../flamenco/genesis/fd_genesis_parse.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../third_party/bzip2/bzlib.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../flamenco/runtime/fd_hashes.h"
#include "../../util/archive/fd_tar.h"

#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <netinet/in.h>
#include <linux/fs.h>

#include <sys/socket.h>
#include <linux/futex.h>
#include "generated/fd_genesi_tile_seccomp.h"

static void *
bz2_malloc( void * opaque,
            int    items,
            int    size ) {
  fd_alloc_t * alloc = (fd_alloc_t *)opaque;

  if( FD_UNLIKELY( items<=0 || size<=0 ) ) {
    FD_LOG_WARNING(( "bz2_malloc: invalid items=%d or size=%d", items, size ));
    return NULL;
  }
  void * result = fd_alloc_malloc( alloc, alignof(max_align_t), (ulong)items*(ulong)size );
  if( FD_UNLIKELY( !result ) ) return NULL;
  return result;
}

static void
bz2_free( void * opaque,
          void * addr ) {
  fd_alloc_t * alloc = (fd_alloc_t *)opaque;

  if( FD_UNLIKELY( !addr ) ) return;
  fd_alloc_free( alloc, addr );
}

struct fd_genesi_tile {
  fd_accdb_t * accdb;
  fd_accdb_fork_id_t accdb_root;

  fd_hash_t genesis_hash[1];

  fd_genesis_client_t * client;

  ulong   waker_client_idx;
  ulong * waker_fseq;

  fd_clock_tile_t clock[1];

  fd_ip4_port_t entrypoints[ FD_TOPO_GOSSIP_ENTRYPOINTS_MAX ];
  ulong         entrypoints_cnt;

  fd_lthash_value_t lthash[1];

  int local_genesis;
  int bootstrap;
  int shutdown;

  int has_expected_genesis_hash;
  uchar expected_genesis_hash[ 32UL ];
  ushort expected_shred_version;
  int validate_genesis_hash;

  char genesis_path[ PATH_MAX ];

  int in_fd;
  int out_fd;
  int out_dir_fd;

  struct {
    fd_wksp_t * mem;
    ulong       chunk0;
  } out;

  fd_alloc_t * bz2_alloc;

  fd_genesis_t * genesis;
  uchar *        genesis_blob;
  ulong          genesis_blob_sz;
  ulong          max_message_size;
};

typedef struct fd_genesi_tile fd_genesi_tile_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  ulong a = alignof( fd_genesi_tile_t );
  a = fd_ulong_max( a, fd_genesis_client_align() );
  a = fd_ulong_max( a, fd_alloc_align() );
  a = fd_ulong_max( a, fd_genesis_align() );
  return a;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_genesi_tile_t ), sizeof( fd_genesi_tile_t )    );
  l = FD_LAYOUT_APPEND( l, fd_genesis_client_align(),   fd_genesis_client_footprint() );
  l = FD_LAYOUT_APPEND( l, fd_alloc_align(),            fd_alloc_footprint()          );
  if( FD_UNLIKELY( !tile->genesi.entrypoints_cnt ) ) {
    l = FD_LAYOUT_APPEND( l, fd_accdb_align(),          fd_accdb_footprint( tile->genesi.max_live_slots, FD_ACCDB_JOIN_WRITER ) );
  }
  l = FD_LAYOUT_APPEND( l, fd_genesis_align(),          fd_genesis_footprint( fd_genesis_account_max( tile->genesi.max_message_size ) ) );
  l = FD_LAYOUT_APPEND( l, alignof(uchar),              tile->genesi.max_message_size + 4UL*FD_TAR_BLOCK_SZ );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

FD_FN_CONST static inline ulong
loose_footprint( fd_topo_tile_t const * tile ) {
  (void)tile;
  /* Leftover space for bzip2 allocations */
  return 1UL<<26; /* 64 MiB */
}

static inline int
should_shutdown( fd_genesi_tile_t * ctx ) {
  return ctx->shutdown;
}

static void
during_housekeeping( fd_genesi_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) fd_clock_tile_recal( ctx->clock );
}

static long
next_deadline( fd_genesi_tile_t * ctx ) {
  if( FD_LIKELY( ctx->shutdown || ctx->local_genesis ) ) return LONG_MAX;

  long deadline = fd_genesis_client_deadline_nanos( ctx->client );
  if( FD_UNLIKELY( deadline==LONG_MAX ) ) return 0L; /* first poll starts the clock */
  return fd_clock_tile_wallclock_to_tickcount( ctx->clock, deadline );
}

static fd_accdb_fork_id_t
initialize_accdb( fd_accdb_t *         accdb,
                  fd_genesis_t const * genesis,
                  uchar const *        genesis_blob,
                  fd_lthash_value_t *  lthash ) {
  fd_accdb_fork_id_t fork_id = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t) {.val = USHORT_MAX } );

  for( ulong i=0UL; i<genesis->account_cnt; i++ ) {
    fd_genesis_account_t account[1];
    fd_genesis_account( genesis, genesis_blob, account, i );

    fd_acc_t acc = fd_accdb_write_one( accdb, fork_id, account->pubkey.key );
    fd_memcpy( acc.owner, account->owner.uc, 32UL );
    acc.lamports = account->lamports;
    acc.executable = !!account->executable;
    /* An account with no lamports is stored with no data */
    acc.data_len = account->lamports ? account->data_len : 0UL;
    fd_memcpy( acc.data, account->data, acc.data_len );

    fd_lthash_value_t new_hash[1];
    fd_hashes_account_lthash_simple( account->pubkey.uc, acc.owner, acc.lamports, acc.executable, account->data, account->data_len, new_hash );
    fd_lthash_add( lthash, new_hash );

    acc.commit = 1;
    fd_accdb_unwrite_one( accdb, &acc );
  }
  return fork_id;
}

static inline void
verify_cluster_type( fd_genesis_t const * genesis,
                     fd_hash_t const *    genesis_hash,
                     char const *         genesis_path ) {

  fd_hash_t mainnet_hash[1];
  FD_TEST( fd_base58_decode_32( "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d", mainnet_hash->uc ) );

  fd_hash_t testnet_hash[1];
  FD_TEST( fd_base58_decode_32( "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY", testnet_hash->uc ) );

  fd_hash_t devnet_hash[1];
  FD_TEST( fd_base58_decode_32( "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", devnet_hash->uc ) );

  switch( genesis->cluster_type ) {
    case FD_GENESIS_TYPE_MAINNET: {
      if( FD_UNLIKELY( !fd_hash_eq( genesis_hash, mainnet_hash ) ) ) {
        FD_BASE58_ENCODE_32_BYTES( genesis_hash->uc, genesis_hash_b58 );
        FD_LOG_ERR(( "genesis file `%s` has cluster type MAINNET but unexpected genesis hash `%s`",
                     genesis_path, genesis_hash_b58 ));
      }
      break;
    }
    case FD_GENESIS_TYPE_TESTNET: {
      if( FD_UNLIKELY( !fd_hash_eq( genesis_hash, testnet_hash ) ) ) {
        FD_BASE58_ENCODE_32_BYTES( genesis_hash->uc, genesis_hash_b58 );
        FD_LOG_ERR(( "genesis file `%s` has cluster type TESTNET but unexpected genesis hash `%s`",
                     genesis_path, genesis_hash_b58 ));
      }
      break;
    }
    case FD_GENESIS_TYPE_DEVNET: {
      if( FD_UNLIKELY( !fd_hash_eq( genesis_hash, devnet_hash ) ) ) {
        FD_BASE58_ENCODE_32_BYTES( genesis_hash->uc, genesis_hash_b58 );
        FD_LOG_ERR(( "genesis file `%s` has cluster type DEVNET but unexpected genesis hash `%s`",
                     genesis_path, genesis_hash_b58 ));
      }
      break;
    }
    default:
      break;
  }
}

static void
after_credit( fd_genesi_tile_t *  ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  (void)opt_poll_in;

  if( FD_UNLIKELY( ctx->shutdown ) ) return;

  if( FD_LIKELY( ctx->local_genesis ) ) {
    FD_TEST( -1!=ctx->in_fd );

    if( FD_UNLIKELY( ctx->genesis_blob_sz>ctx->max_message_size ) ) {
      FD_LOG_ERR(( "Genesis file `%s` exceeds maximum size (blob_sz=%lu max=%lu)",
                   ctx->genesis_path, ctx->genesis_blob_sz, ctx->max_message_size ));
    }
    ulong msg_sz = sizeof(fd_genesis_meta_t) + ctx->genesis_blob_sz;
    if( FD_UNLIKELY( msg_sz>fd_genesi_tile_mtu( ctx->max_message_size ) ) ) {
      FD_LOG_ERR(( "The genesis file `%s` is too large for this Firedancer configuration (msg_sz=%lu max=%lu).\n"
                   "Cannot start Firedancer. Please use a different genesis config or increase `development.genesis.max_file_size_mib`.",
                   ctx->genesis_path, msg_sz, fd_genesi_tile_mtu( ctx->max_message_size ) ));
    }

    fd_genesis_meta_t * dst = fd_chunk_to_laddr( ctx->out.mem, ctx->out.chunk0 );
    memset( dst, 0, sizeof(fd_genesis_meta_t) );
    dst->creation_time_seconds = ctx->genesis->creation_time;
    dst->genesis_hash = *ctx->genesis_hash;

    if( FD_UNLIKELY( ctx->bootstrap ) ) {
      dst->accdb_root = ctx->accdb_root;
      dst->bootstrap  = 1;
      dst->has_lthash = 1;
      dst->lthash     = *ctx->lthash;
    }

    uchar * dst_blob = (uchar *)( dst+1 );
    dst->blob_sz = ctx->genesis_blob_sz;
    fd_memcpy( dst_blob, ctx->genesis_blob, ctx->genesis_blob_sz );

    fd_stem_publish( stem, 0UL, msg_sz, ctx->out.chunk0, 0UL, 0UL, 0UL, 0UL );
    *charge_busy = 1;
    FD_LOG_NOTICE(( "loaded local genesis.bin from file %s%s%s", fd_log_style_dim(), ctx->genesis_path, fd_log_style_normal() ));

    ctx->shutdown = 1;
  } else {
    int fired = fd_fseq_query( ctx->waker_fseq )==1UL;
    if( FD_LIKELY( fired ) ) fd_fseq_update( ctx->waker_fseq, 0UL );
    uchar * buffer;
    ulong buffer_sz;
    fd_ip4_port_t peer;
    int result = fd_genesis_client_poll( ctx->client, fd_clock_tile_now( ctx->clock ), &peer, &buffer, &buffer_sz, charge_busy );
    if( FD_LIKELY( fired ) ) fd_waker_client_rearm( ctx->waker_client_idx );
    if( FD_UNLIKELY( -1==result ) ) FD_LOG_ERR(( "failed to retrieve genesis.bin from any configured gossip entrypoints" ));
    if( FD_LIKELY( 1==result ) ) return;

    uchar * decompressed = ctx->genesis_blob;
    ulong   actual_decompressed_sz = 0UL;
    bz_stream bzstrm = {0};
    bzstrm.bzalloc = bz2_malloc;
    bzstrm.bzfree  = bz2_free;
    bzstrm.opaque  = ctx->bz2_alloc;
    int bzerr = BZ2_bzDecompressInit( &bzstrm, 0, 0 );
    if( FD_UNLIKELY( BZ_OK!=bzerr ) ) FD_LOG_ERR(( "BZ2_bzDecompressInit() failed (%d)", bzerr ));

    ulong decompressed_sz = ctx->max_message_size + 4UL*FD_TAR_BLOCK_SZ;

    bzstrm.next_in   = (char *)buffer;
    bzstrm.avail_in  = (uint)buffer_sz;
    bzstrm.next_out  = (char *)decompressed;
    bzstrm.avail_out = (uint)decompressed_sz;
    bzerr = BZ2_bzDecompress( &bzstrm );
    /* genesis.bin is the first archive entry.  Stop after filling the
       bounded prefix buffer instead of retaining the trailing RocksDB
       entries included by Agave. */
    if( FD_UNLIKELY( BZ_STREAM_END!=bzerr && !(BZ_OK==bzerr && !bzstrm.avail_out) ) ) {
      FD_LOG_ERR(( "BZ2_bzDecompress() failed or input was truncated (%d)", bzerr ));
    }

    actual_decompressed_sz = decompressed_sz - (ulong)bzstrm.avail_out;

    bzerr = BZ2_bzDecompressEnd( &bzstrm );
    if( FD_UNLIKELY( BZ_OK!=bzerr ) ) FD_LOG_ERR(( "BZ2_bzDecompressEnd() failed (%d)", bzerr ));

    FD_TEST( actual_decompressed_sz>=FD_TAR_BLOCK_SZ );

    fd_tar_meta_t const * meta = (fd_tar_meta_t const *)decompressed;
    FD_TEST( !strcmp( meta->name, "genesis.bin" ) );
    uchar const * blob    = decompressed+FD_TAR_BLOCK_SZ;
    ulong         blob_sz = fd_tar_meta_get_size( meta );
    if( FD_UNLIKELY( blob_sz==ULONG_MAX ) ) {
      FD_LOG_ERR(( "Genesis blob from peer at `http://" FD_IP4_ADDR_FMT ":%hu` has invalid tar header size",
                   FD_IP4_ADDR_FMT_ARGS( peer.addr ), fd_ushort_bswap( peer.port ) ));
    }
    if( FD_UNLIKELY( blob_sz>ctx->max_message_size ) ) {
      FD_LOG_ERR(( "Genesis blob from peer at `http://" FD_IP4_ADDR_FMT ":%hu` exceeds maximum size (blob_sz=%lu max=%lu)",
                   FD_IP4_ADDR_FMT_ARGS( peer.addr ), fd_ushort_bswap( peer.port ), blob_sz, ctx->max_message_size ));
    }
    FD_TEST( actual_decompressed_sz>=fd_ulong_sat_add( FD_TAR_BLOCK_SZ, blob_sz ) );

    fd_hash_t hash[1];
    fd_sha256_hash( blob, blob_sz, hash->uc );

    /* Can't verify expected_shred_version here because it needs to be
       mixed in with hard_forks from the snapshot.  Replay tile will
       combine them and do this verification. */

    if( FD_LIKELY( ctx->has_expected_genesis_hash && memcmp( hash, ctx->expected_genesis_hash, 32UL ) ) ) {
      FD_BASE58_ENCODE_32_BYTES( ctx->expected_genesis_hash, expected_genesis_hash_b58 );
      FD_BASE58_ENCODE_32_BYTES( hash->uc, hash_b58 );
      FD_LOG_ERR(( "An expected genesis hash of `%s` has been set in your configuration file at [consensus.expected_genesis_hash] "
                   "but the genesis hash derived from the peer at `http://" FD_IP4_ADDR_FMT ":%hu` has unexpected hash `%s`",
                   expected_genesis_hash_b58, FD_IP4_ADDR_FMT_ARGS( peer.addr ), fd_ushort_bswap( peer.port ), hash_b58 ));
    }

    FD_TEST( !ctx->bootstrap );

    fd_genesis_t * genesis = fd_genesis_parse( ctx->genesis, blob, blob_sz );
    if( FD_UNLIKELY( !genesis ) ) {
      FD_LOG_ERR(( "unable to decode downloaded solana genesis file due to violated hardcoded limits" ));
    }

    if( FD_LIKELY( ctx->validate_genesis_hash ) ) {
      verify_cluster_type( genesis, hash, ctx->genesis_path );
    }

    ulong msg_sz = sizeof(fd_genesis_meta_t) + blob_sz;
    if( FD_UNLIKELY( msg_sz>fd_genesi_tile_mtu( ctx->max_message_size ) ) ) {
      FD_LOG_ERR(( "The genesis blob downloaded from peer at `http://" FD_IP4_ADDR_FMT ":%hu` is too large for this Firedancer configuration (msg_sz=%lu max=%lu).\n"
                   "Cannot start Firedancer. Please use a different genesis config or increase `development.genesis.max_file_size_mib`.",
                   FD_IP4_ADDR_FMT_ARGS( peer.addr ), fd_ushort_bswap( peer.port ), msg_sz, fd_genesi_tile_mtu( ctx->max_message_size ) ));
    }

    fd_genesis_meta_t * dst = fd_chunk_to_laddr( ctx->out.mem, ctx->out.chunk0 );
    memset( dst, 0, sizeof(fd_genesis_meta_t) );
    dst->creation_time_seconds = genesis->creation_time;
    dst->genesis_hash = *hash;

    uchar * dst_blob = (uchar *)( dst+1 );
    dst->blob_sz = blob_sz;
    fd_memcpy( dst_blob, blob, blob_sz );

    fd_stem_publish( stem, 0UL, msg_sz, ctx->out.chunk0, 0UL, 0UL, 0UL, 0UL );

    ulong bytes_written = 0UL;
    while( bytes_written<blob_sz ) {
      long result = write( ctx->out_fd, blob+bytes_written, blob_sz-bytes_written );
      if( FD_UNLIKELY( -1==result ) ) FD_LOG_ERR(( "write() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
      bytes_written += (ulong)result;
    }

    char basename[ PATH_MAX ];
    const char * last_slash = strrchr( ctx->genesis_path, '/' );
    if( FD_LIKELY( last_slash ) ) FD_TEST( fd_cstr_printf_check( basename, PATH_MAX, NULL, "%s", last_slash+1UL ) );
    else                          FD_TEST( fd_cstr_printf_check( basename, PATH_MAX, NULL, "%s", ctx->genesis_path ) );

    char basename_partial[ PATH_MAX ];
    FD_TEST( fd_cstr_printf_check( basename_partial, PATH_MAX, NULL, "%s.partial", basename ) );

    int err = (int)syscall( SYS_renameat2, ctx->out_dir_fd, basename_partial, ctx->out_dir_fd, basename, RENAME_NOREPLACE );
    if( FD_UNLIKELY( -1==err ) ) FD_LOG_ERR(( "renameat2() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    FD_LOG_NOTICE(( "retrieved genesis %s%s%s from peer at %shttp://" FD_IP4_ADDR_FMT ":%hu/genesis.tar.bz2%s",
                    fd_log_style_dim(), ctx->genesis_path, fd_log_style_normal(),
                    fd_log_style_dim(), FD_IP4_ADDR_FMT_ARGS( peer.addr ), fd_ushort_bswap( peer.port ), fd_log_style_normal() ));

    ctx->shutdown = 1;
  }
}

static void
process_local_genesis( fd_genesi_tile_t * ctx,
                       char const *       genesis_path ) {
  ctx->genesis_blob_sz = 0UL;
  for(;;) {
    if( FD_UNLIKELY( ctx->genesis_blob_sz==ctx->max_message_size ) ) {
      uchar extra;
      long result = read( ctx->in_fd, &extra, 1UL );
      if( FD_UNLIKELY( -1==result ) ) FD_LOG_ERR(( "read() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
      if( FD_UNLIKELY( result ) ) {
        FD_LOG_ERR(( "The genesis file at `%s` exceeds `development.genesis.max_file_size_mib` (%lu MiB).",
                     genesis_path, ctx->max_message_size>>20 ));
      }
      break;
    }
    long result = read( ctx->in_fd, ctx->genesis_blob+ctx->genesis_blob_sz, ctx->max_message_size-ctx->genesis_blob_sz );
    if( FD_UNLIKELY( -1==result ) ) FD_LOG_ERR(( "read() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( !result ) ) break;
    ctx->genesis_blob_sz += (ulong)result;
  }

  if( FD_UNLIKELY( -1==close( ctx->in_fd ) ) ) FD_LOG_ERR(( "close() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

  fd_genesis_t * genesis = fd_genesis_parse( ctx->genesis, ctx->genesis_blob, ctx->genesis_blob_sz );
  if( FD_UNLIKELY( !genesis ) ) {
    FD_LOG_ERR(( "unable to decode solana genesis from local file due to violated hardcoded limits" ));
  }

  fd_sha256_hash( ctx->genesis_blob, ctx->genesis_blob_sz, ctx->genesis_hash );
  if( FD_LIKELY( ctx->validate_genesis_hash ) ) {
    verify_cluster_type( genesis, ctx->genesis_hash, genesis_path );
  }

  if( FD_UNLIKELY( ctx->bootstrap && ctx->expected_shred_version ) ) {
    ushort xor = 0;
    for( ulong i=0UL; i<16UL; i++ ) xor ^= ctx->genesis_hash->us[ i ];

    xor = fd_ushort_bswap( xor );
    xor = fd_ushort_if( xor<USHORT_MAX, (ushort)(xor + 1), USHORT_MAX );

    FD_TEST( xor );

    if( FD_UNLIKELY( xor!=ctx->expected_shred_version ) ) {
      FD_LOG_ERR(( "This node is bootstrapping the cluster as it has no gossip entrypoints provided, but "
                   "a [consensus.expected_shred_version] of %hu is provided which does not match the shred "
                   "version of %hu computed from the genesis.bin file at `%s`",
                   ctx->expected_shred_version, xor, genesis_path ));
    }
  }

  if( FD_LIKELY( ctx->has_expected_genesis_hash && memcmp( ctx->genesis_hash, ctx->expected_genesis_hash, 32UL ) ) ) {
    FD_BASE58_ENCODE_32_BYTES( ctx->expected_genesis_hash, expected_genesis_hash_b58 );
    FD_BASE58_ENCODE_32_BYTES( ctx->genesis_hash->uc,      genesis_hash_b58          );
    FD_LOG_ERR(( "An expected genesis hash of %s%s%s has been set in your configuration file at [consensus.expected_genesis_hash] "
                 "but the genesis hash derived from the genesis file at %s%s%s has unexpected hash %s%s%s",
                 fd_log_style_bold(), expected_genesis_hash_b58, fd_log_style_normal(),
                 fd_log_style_dim(), genesis_path, fd_log_style_normal(),
                 fd_log_style_bold(), genesis_hash_b58, fd_log_style_normal() ));
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_genesi_tile_t * ctx        = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_genesi_tile_t ), sizeof( fd_genesi_tile_t )    );
  fd_genesis_client_t * _client = FD_SCRATCH_ALLOC_APPEND( l, fd_genesis_client_align(),   fd_genesis_client_footprint() );

  fd_memset( ctx, 0, sizeof( fd_genesi_tile_t ) );

  ctx->local_genesis = 1;
  ctx->in_fd = open( tile->genesi.genesis_path, O_RDONLY|O_CLOEXEC );
  if( FD_UNLIKELY( -1==ctx->in_fd ) ) {
    if( FD_LIKELY( errno==ENOENT  ) ) {
      FD_LOG_INFO(( "no local genesis.bin file found at `%s`", tile->genesi.genesis_path ));

      if( FD_UNLIKELY( !tile->genesi.entrypoints_cnt ) ) {
        FD_LOG_ERR(( "This node is bootstrapping the cluster as it has no gossip entrypoints provided, but "
                     "the genesis.bin file at `%s` does not exist.  Please provide a valid genesis.bin "
                     "file by running genesis, or join an existing cluster.",
                     tile->genesi.genesis_path ));
      } else {
        if( FD_UNLIKELY( !tile->genesi.allow_download ) ) {
          FD_LOG_ERR(( "There is no genesis.bin file at `%s` and automatic downloading is disabled as "
                       "genesis_download is false in your configuration file.  Please either provide a valid "
                       "genesis.bin file locally, or allow downloading from a gossip entrypoint.",
                       tile->genesi.genesis_path ));
        } else {
          char basename[ PATH_MAX ];
          fd_cstr_ncpy( basename, tile->genesi.genesis_path, PATH_MAX );
          char * last_slash = strrchr( basename, '/' );
          if( FD_LIKELY( last_slash ) ) *last_slash = '\0';

          ctx->out_dir_fd = open( basename, O_RDONLY|O_CLOEXEC|O_DIRECTORY );
          if( FD_UNLIKELY( -1==ctx->out_dir_fd ) ) FD_LOG_ERR(( "open() failed for genesis dir `%s` (%i-%s)", basename, errno, fd_io_strerror( errno ) ));

          /* Switch to non-root uid/gid for file creation.  Permissions checks
            are still done as root. */
          gid_t gid = getgid();
          uid_t uid = getuid();
          if( FD_LIKELY( !gid && -1==syscall( __NR_setresgid, -1, tile->genesi.target_gid, -1 ) ) ) FD_LOG_ERR(( "setresgid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
          if( FD_LIKELY( !uid && -1==syscall( __NR_setresuid, -1, tile->genesi.target_uid, -1 ) ) ) FD_LOG_ERR(( "setresuid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

          char const * genesis_basename = strrchr( tile->genesi.genesis_path, '/' );
          genesis_basename = genesis_basename ? genesis_basename+1UL : tile->genesi.genesis_path;

          char partialname[ PATH_MAX ];
          FD_TEST( fd_cstr_printf_check( partialname, PATH_MAX, NULL, "%s.partial", genesis_basename ) );
          ctx->out_fd = openat( ctx->out_dir_fd, partialname, O_CREAT|O_WRONLY|O_CLOEXEC|O_TRUNC, S_IRUSR|S_IWUSR );
          if( FD_UNLIKELY( -1==ctx->out_fd ) ) FD_LOG_ERR(( "openat() failed for genesis file `%s.partial` (%i-%s)", tile->genesi.genesis_path, errno, fd_io_strerror( errno ) ));

          if( FD_UNLIKELY( -1==syscall( __NR_setresuid, -1, uid, -1 ) ) ) FD_LOG_ERR(( "setresuid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
          if( FD_UNLIKELY( -1==syscall( __NR_setresgid, -1, gid, -1 ) ) ) FD_LOG_ERR(( "setresgid() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

          ctx->local_genesis = 0;
          ctx->client = fd_genesis_client_join( fd_genesis_client_new( _client ) );
          FD_TEST( ctx->client );

          fd_dns_resolve_peers( tile->genesi.entrypoints[ 0 ], sizeof(tile->genesi.entrypoints[ 0 ]), tile->genesi.entrypoints_cnt, "gossip.entrypoints", ctx->entrypoints );
          ctx->entrypoints_cnt = tile->genesi.entrypoints_cnt;

          fd_genesis_client_init( ctx->client, ctx->entrypoints, ctx->entrypoints_cnt, FD_WAKER_INNER_FD( tile->waker_client_idx ) );
        }
      }
    } else {
      FD_LOG_ERR(( "could not open genesis.bin file at `%s` (%i-%s)", tile->genesi.genesis_path, errno, fd_io_strerror( errno ) ));
    }
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_genesi_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_genesi_tile_t ), sizeof( fd_genesi_tile_t )                        );
                           FD_SCRATCH_ALLOC_APPEND( l, fd_genesis_client_align(),   fd_genesis_client_footprint()                     );
  void * _alloc          = FD_SCRATCH_ALLOC_APPEND( l, fd_alloc_align(),            fd_alloc_footprint()                              );
  void * _accdb          = !tile->genesi.entrypoints_cnt ?
                           FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(),            fd_accdb_footprint( tile->genesi.max_live_slots, FD_ACCDB_JOIN_WRITER ) ) :
                           NULL;
  void * _genesis        = FD_SCRATCH_ALLOC_APPEND( l, fd_genesis_align(),          fd_genesis_footprint( fd_genesis_account_max( tile->genesi.max_message_size ) ) );
  void * _genesis_blob   = FD_SCRATCH_ALLOC_APPEND( l, alignof(uchar),              tile->genesi.max_message_size + 4UL*FD_TAR_BLOCK_SZ );

  fd_lthash_zero( ctx->lthash );

  ctx->waker_client_idx = tile->waker_client_idx;
  FD_TEST( ctx->waker_client_idx!=ULONG_MAX );
  ctx->waker_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->waker_fseq_obj_id ) );
  FD_TEST( ctx->waker_fseq );
  fd_clock_tile_init( ctx->clock );

  ctx->genesis = fd_genesis_new( _genesis, fd_genesis_account_max( tile->genesi.max_message_size ) );
  FD_TEST( ctx->genesis );
  ctx->genesis_blob = _genesis_blob;
  ctx->max_message_size = tile->genesi.max_message_size;
  ctx->shutdown = 0;
  ctx->bootstrap = !tile->genesi.entrypoints_cnt;
  ctx->expected_shred_version = tile->genesi.expected_shred_version;
  ctx->has_expected_genesis_hash = tile->genesi.has_expected_genesis_hash;
  ctx->validate_genesis_hash = tile->genesi.validate_genesis_hash;
  fd_memcpy( ctx->expected_genesis_hash, tile->genesi.expected_genesis_hash, 32UL );

  ctx->accdb = NULL;
  if( FD_UNLIKELY( ctx->bootstrap ) ) {
    void * _accdb_shmem = fd_topo_obj_laddr( topo, tile->genesi.accdb_obj_id );
    fd_accdb_shmem_t * accdb_shmem = fd_accdb_shmem_join( _accdb_shmem );
    FD_TEST( accdb_shmem );
    fd_sleep_t * accdb_sleep = topo->sleep_obj_id!=ULONG_MAX ? fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) ) : NULL;
    ctx->accdb = fd_accdb_join( fd_accdb_new( _accdb, accdb_shmem, FD_ACCDB_FD_RW, FD_ACCDB_FD_DIRECT, 0UL, NULL, accdb_sleep, fd_topo_find_tile( topo, "accdb", 0UL ), FD_ACCDB_JOIN_WRITER ) );
    FD_TEST( ctx->accdb );
  }

  if( FD_LIKELY( -1!=ctx->in_fd ) ) {
    process_local_genesis( ctx, tile->genesi.genesis_path );
    if( FD_UNLIKELY( ctx->bootstrap ) ) {
      ctx->accdb_root = initialize_accdb( ctx->accdb, ctx->genesis, ctx->genesis_blob, ctx->lthash );
      fd_accdb_flush_metrics( ctx->accdb );
    }
  }

  FD_TEST( fd_cstr_printf_check( ctx->genesis_path, PATH_MAX, NULL, "%s", tile->genesi.genesis_path ) );

  FD_TEST( tile->out_cnt==1UL );
  fd_topo_link_t const * out_link = &topo->links[ tile->out_link_id[ 0 ] ];
  FD_TEST( out_link->depth==1UL );  /* buffer holds a single message (dcache not a ring buffer) */
  FD_TEST( out_link->mtu>=fd_genesi_tile_mtu( tile->genesi.max_message_size ) );
  ctx->out.mem    = fd_wksp_containing( out_link->dcache );
  ctx->out.chunk0 = fd_dcache_compact_chunk0( ctx->out.mem, out_link->dcache );

  ctx->bz2_alloc = fd_alloc_join( fd_alloc_new( _alloc, 1UL ), 1UL );
  FD_TEST( ctx->bz2_alloc );

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
rlimit_file_cnt( fd_topo_t const *      topo FD_PARAM_UNUSED,
                 fd_topo_tile_t const * tile ) {
  return 1UL +                         /* stderr */
         1UL +                         /* logfile */
         1UL +                         /* genesis file */
         1UL +                         /* genesis dir */
         tile->genesi.entrypoints_cnt; /* for the client */
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {

  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_genesi_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_genesi_tile_t ), sizeof( fd_genesi_tile_t ) );

  uint in_fd, out_fd, out_dir_fd;
  if( FD_LIKELY( -1!=ctx->in_fd ) ) {
    in_fd      = (uint)ctx->in_fd;
    out_fd     = (uint)-1;
    out_dir_fd = (uint)-1;
  } else {
    in_fd      = (uint)-1;
    out_fd     = (uint)ctx->out_fd;
    out_dir_fd = (uint)ctx->out_dir_fd;
  }

  uint accounts_fd = !tile->genesi.entrypoints_cnt ? (uint)FD_ACCDB_FD_RW : (uint)-1;
  uint accounts_direct_fd = !tile->genesi.entrypoints_cnt ? (uint)FD_ACCDB_FD_DIRECT : (uint)-1;
  uint epoll_inner_fd = (uint)FD_WAKER_INNER_FD( tile->waker_client_idx );
  uint epoll_outer_fd = (uint)FD_WAKER_OUTER_FD;
  populate_sock_filter_policy_fd_genesi_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), in_fd, out_fd, out_dir_fd, accounts_fd, epoll_inner_fd, epoll_outer_fd, accounts_direct_fd );
  return sock_filter_policy_fd_genesi_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_genesi_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_genesi_tile_t ), sizeof( fd_genesi_tile_t ) );

  if( FD_UNLIKELY( out_fds_cnt<tile->genesi.entrypoints_cnt+9UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = FD_WAKER_OUTER_FD;                           /* waker outer epoll fd (rearm) */
  out_fds[ out_cnt++ ] = FD_WAKER_INNER_FD( tile->waker_client_idx ); /* waker inner epoll fd */
  if( FD_UNLIKELY( !tile->genesi.entrypoints_cnt ) ) {
    out_fds[ out_cnt++ ] = FD_ACCDB_FD_RW; /* accounts db */
    out_fds[ out_cnt++ ] = FD_ACCDB_FD_DIRECT; /* accounts db, O_DIRECT writes */
  }

  if( FD_UNLIKELY( -1==ctx->in_fd ) ) {
    FD_TEST( -1!=ctx->out_dir_fd );
    FD_TEST( -1!=ctx->out_fd );
    out_fds[ out_cnt++ ] = ctx->out_dir_fd;
    out_fds[ out_cnt++ ] = ctx->out_fd;

    for( ulong i=0UL; i<tile->genesi.entrypoints_cnt; i++ ) {
      int fd = fd_genesis_client_get_pollfds( ctx->client )[ i ].fd;
      if( FD_LIKELY( -1!=fd ) ) out_fds[ out_cnt++ ] = fd;
    }
  } else {
    FD_TEST( -1!=ctx->in_fd );
    out_fds[ out_cnt++ ] = ctx->in_fd;
  }

  return out_cnt;
}

#define STEM_LAZY ((long)1e5) /* 0.1ms */
#define STEM_BURST (1UL)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_genesi_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_genesi_tile_t)

#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_SHOULD_SHUTDOWN     should_shutdown

#include "../../disco/stem/fd_stem.c"

static ulong
max_event_sz( fd_topo_tile_t const * tile FD_PARAM_UNUSED ) {
  return sizeof(fd_event_accdb_partition_added_t);
}

fd_topo_run_tile_t fd_tile_genesi = {
  .name                     = "genesi",
  .rlimit_file_cnt_fn       = rlimit_file_cnt,
  .allow_connect            = 1,
  .allow_renameat           = 1,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .loose_footprint          = loose_footprint,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .max_event_sz             = max_event_sz,
  .run                      = stem_run,
};
