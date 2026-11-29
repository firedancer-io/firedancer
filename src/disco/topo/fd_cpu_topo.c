#include "fd_cpu_topo.h"
#include "fd_topob_layout.h"

#include "../../util/shmem/fd_shmem_private.h"
#include "../../util/tile/fd_tile_private.h"

#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint
read_uint_file( char const * path,
                char const * errmsg_enoent ) {
  FILE * fp = fopen( path, "r" );
  if( FD_UNLIKELY( !fp ) ) {
    if( FD_LIKELY( errno==ENOENT ) ) FD_LOG_ERR(( "%s fopen failed `%s` (%i-%s)", errmsg_enoent, path, errno, fd_io_strerror( errno ) ));
    else                             FD_LOG_ERR(( "fopen failed `%s` (%i-%s)", path, errno, fd_io_strerror( errno ) ));
  }

  uint value = 0U;
  if( FD_UNLIKELY( 1!=fscanf( fp, "%u\n", &value ) ) ) FD_LOG_ERR(( "failed to read uint from `%s`", path ));
  if( FD_UNLIKELY( fclose( fp ) ) ) FD_LOG_ERR(( "fclose failed `%s` (%i-%s)", path, errno, fd_io_strerror( errno ) ));
  return value;
}

static int
parse_topology_id( char const * buf,
                   ulong        sz ) {
  if( FD_UNLIKELY( !sz ) ) return -1;
  ulong i = 0UL;
  uint id = 0U;
  while( i<sz && buf[ i ]>='0' && buf[ i ]<='9' ) {
    uint digit = (uint)(buf[ i++ ]-'0');
    if( FD_UNLIKELY( id>((uint)INT_MAX-digit)/10U ) ) return -1;
    id = 10U*id+digit;
  }
  if( FD_UNLIKELY( !i || (i!=sz && !(i+1UL==sz && buf[ i ]=='\n')) ) ) return -1;
  return (int)id;
}

static int
read_topology_id( char const * path ) {
  int fd;
retry:
  do fd = open( path, O_RDONLY ); while( fd<0 && errno==EINTR );
  if( FD_UNLIKELY( fd<0 ) ) {
    if( errno!=ENOENT ) FD_LOG_WARNING(( "open `%s` failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
    return -1;
  }

  char buf[ 64 ];
  ulong sz;
  int err = fd_io_read( fd, buf, sizeof(buf), sizeof(buf), &sz );
  if( FD_UNLIKELY( close( fd ) ) ) {
    FD_LOG_WARNING(( "close `%s` failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
    return -1;
  }
  /* fd_io_read may have advanced the file offset before EINTR. */
  if( FD_UNLIKELY( err==EINTR ) ) goto retry;
  if( FD_UNLIKELY( err>0 ) ) {
    FD_LOG_WARNING(( "read `%s` failed (%i-%s)", path, err, fd_io_strerror( err ) ));
    return -1;
  }
  if( FD_UNLIKELY( sz==sizeof(buf) ) ) return -1;
  return parse_topology_id( buf, sz );
}

static void
assign_die_indices( fd_topo_cpus_t * cpus,
                    int const *      package_ids,
                    int const *      die_ids ) {
  ulong die_cnt = 0UL;
  for( ulong i=0UL; i<cpus->cpu_cnt; i++ ) {
    cpus->cpu[ i ].die_idx = ULONG_MAX;
    if( FD_UNLIKELY( package_ids[ i ]<0 || die_ids[ i ]<0 ) ) continue;
    for( ulong j=0UL; j<i; j++ ) {
      if( package_ids[ i ]==package_ids[ j ] && die_ids[ i ]==die_ids[ j ] ) {
        cpus->cpu[ i ].die_idx = cpus->cpu[ j ].die_idx;
        break;
      }
    }
    if( cpus->cpu[ i ].die_idx==ULONG_MAX ) cpus->cpu[ i ].die_idx = die_cnt++;
  }
}

static void
assign_l3_indices( fd_topo_cpus_t * cpus,
                   int const *      package_ids,
                   int const *      l3_ids ) {
  cpus->l3_cnt = 0UL;
  for( ulong i=0UL; i<cpus->cpu_cnt; i++ ) {
    cpus->cpu[ i ].l3_idx = ULONG_MAX;
    if( FD_UNLIKELY( package_ids[ i ]<0 || l3_ids[ i ]<0 ) ) continue;

    for( ulong j=0UL; j<i; j++ ) {
      if( package_ids[ i ]==package_ids[ j ] && l3_ids[ i ]==l3_ids[ j ] ) {
        cpus->cpu[ i ].l3_idx = cpus->cpu[ j ].l3_idx;
        break;
      }
    }
    if( cpus->cpu[ i ].l3_idx==ULONG_MAX ) cpus->cpu[ i ].l3_idx = cpus->l3_cnt++;
  }
}

static int
read_l3_id( ulong cpu_idx ) {
  for( ulong index=0UL; index<8UL; index++ ) {
    char path[ PATH_MAX ];
    fd_cstr_printf_check( path, sizeof(path), NULL, "/sys/devices/system/cpu/cpu%lu/cache/index%lu/level", cpu_idx, index );
    int level = read_topology_id( path );
    if( level<0 ) return -1;
    if( level!=3 ) continue;
    fd_cstr_printf_check( path, sizeof(path), NULL, "/sys/devices/system/cpu/cpu%lu/cache/index%lu/id", cpu_idx, index );
    return read_topology_id( path );
  }
  return -1;
}

static int
fd_topo_cpus_online( ulong cpu_idx ) {
  if( FD_UNLIKELY( cpu_idx==0UL ) ) return 1; /* Cannot set cpu0 to offline */

  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, sizeof( path ), NULL, "/sys/devices/system/cpu/cpu%lu/online", cpu_idx ) );
  return (int)read_uint_file( path, "error reading cpu online status" );
}

static int
parse_cpulist( char const *  list,
               fd_cpuset_t * cpuset ) {
  fd_cpuset_new( cpuset );
  char const * p = list;
  while( *p==' ' ) p++;
  if( !strncmp( p, "(null)", 6UL ) ) return 1;
  while( *p && *p!='\n' ) {
    char * end;
    ulong lo = strtoul( p, &end, 10 );
    if( end==p ) return 0;
    ulong hi = lo;
    p = end;
    if( *p=='-' ) {
      hi = strtoul( p+1, &end, 10 );
      if( end==p+1 || hi<lo ) return 0;
      p = end;
    }
    for( ulong cpu=lo; cpu<=hi && cpu<FD_TILE_MAX; cpu++ ) fd_cpuset_insert( cpuset, cpu );
    if( *p==',' ) p++;
    else if( *p && *p!='\n' ) return 0;
  }
  return 1;
}

static void
read_cpulist( char const *  path,
              fd_cpuset_t * cpuset ) {
  fd_cpuset_new( cpuset );
  int fd = open( path, O_RDONLY );
  if( FD_UNLIKELY( fd<0 ) ) {
    if( FD_UNLIKELY( errno!=ENOENT ) ) FD_LOG_WARNING(( "open `%s` failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
    return;
  }
  char list[ 16384 ]; /* alternating cpulist over 1024 cpus */
  long sz = read( fd, list, sizeof(list)-1UL );
  if( FD_UNLIKELY( close( fd ) ) ) FD_LOG_ERR(( "close `%s` failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( sz<0L ) ) FD_LOG_ERR(( "read `%s` failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
  list[ sz ] = '\0';
  if( FD_UNLIKELY( !parse_cpulist( list, cpuset ) ) ) FD_LOG_ERR(( "failed to parse `%s` (\"%s\")", path, list ));
}

void
fd_topo_cpus_init( fd_topo_cpus_t * cpus ) {
  cpus->numa_node_cnt = fd_numa_node_cnt();
  cpus->cpu_cnt = fd_numa_cpu_cnt();
  if( FD_UNLIKELY( !cpus->cpu_cnt ) ) FD_LOG_ERR(( "could not determine the number of CPUs" ));
  if( FD_UNLIKELY( cpus->cpu_cnt > FD_TILE_MAX ) ) {
    FD_LOG_ERR(( "unsupported system: Firedancer supports up to %lu CPUs", FD_TILE_MAX ));
  }

  int package_ids[ FD_TILE_MAX ];
  int die_ids    [ FD_TILE_MAX ];
  int l3_ids     [ FD_TILE_MAX ];
  for( ulong i=0UL; i<cpus->cpu_cnt; i++ ) {
    cpus->cpu[ i ].idx = i;
    cpus->cpu[ i ].online = fd_topo_cpus_online( i );
    cpus->cpu[ i ].numa_node = fd_numa_node_idx( i );
    if( FD_LIKELY( cpus->cpu[ i ].online ) ) cpus->cpu[ i ].sibling = fd_tile_private_sibling_idx( i );
    else                                     cpus->cpu[ i ].sibling = ULONG_MAX;

    char path[ PATH_MAX ];
    fd_cstr_printf_check( path, sizeof(path), NULL, "/sys/devices/system/cpu/cpu%lu/topology/physical_package_id", i );
    package_ids[ i ] = read_topology_id( path );
    cpus->cpu[ i ].package_idx = package_ids[ i ]<0 ? ULONG_MAX : (ulong)package_ids[ i ];
    fd_cstr_printf_check( path, sizeof(path), NULL, "/sys/devices/system/cpu/cpu%lu/topology/die_id", i );
    die_ids[ i ] = read_topology_id( path );
    l3_ids[ i ] = cpus->cpu[ i ].online ? read_l3_id( i ) : -1;
  }

  FD_CPUSET_DECL( isolated  ); read_cpulist( "/sys/devices/system/cpu/isolated",  isolated  );
  FD_CPUSET_DECL( nohz_full ); read_cpulist( "/sys/devices/system/cpu/nohz_full", nohz_full );
  for( ulong i=0UL; i<cpus->cpu_cnt; i++ ) {
    cpus->cpu[ i ].isolated  = fd_cpuset_test( isolated,  i );
    cpus->cpu[ i ].nohz_full = fd_cpuset_test( nohz_full, i );
  }
  assign_die_indices( cpus, package_ids, die_ids );
  assign_l3_indices( cpus, package_ids, l3_ids );
}

int
fd_topo_cpus_l3_complete( fd_topo_cpus_t const * cpus ) {
  if( FD_UNLIKELY( cpus->l3_cnt<2UL ) ) return 0;
  for( ulong i=0UL; i<cpus->cpu_cnt; i++ ) {
    if( FD_UNLIKELY( cpus->cpu[ i ].online && cpus->cpu[ i ].l3_idx==ULONG_MAX ) ) return 0;
  }
  return 1;
}

void
fd_topo_cpus_printf( fd_topo_cpus_t * cpus ) {
  for( ulong i=0UL; i<cpus->cpu_cnt; i++ ) {
    FD_LOG_NOTICE(( "cpu%lu: online=%i sibling=%lu numa_node=%lu package_idx=%lu die_idx=%lu l3_idx=%lu isolated=%i nohz_full=%i", i, cpus->cpu[ i ].online, cpus->cpu[ i ].sibling, cpus->cpu[ i ].numa_node, cpus->cpu[ i ].package_idx, cpus->cpu[ i ].die_idx, cpus->cpu[ i ].l3_idx, cpus->cpu[ i ].isolated, cpus->cpu[ i ].nohz_full ));
  }
}

void
fd_topo_cpus_floating( fd_topo_cpus_t const * cpus,
                       fd_topo_t const *      topo,
                       fd_cpuset_t const *    launch,
                       fd_cpuset_t *          float_cpu_set,
                       fd_cpuset_t *          cpuless_cpu_set ) {
  int efficient = topo->sleep_obj_id!=ULONG_MAX;
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) efficient |= topo->tiles[ i ].floats;

  FD_CPUSET_DECL( pinned );
  FD_CPUSET_DECL( pinned_smt );
  fd_cpuset_new( float_cpu_set );
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_tile_t const * tile = &topo->tiles[ i ];
    if( FD_UNLIKELY( tile->cpu_idx>=FD_TILE_MAX ) ) continue;
    if( tile->floats ) {
      fd_cpuset_insert( float_cpu_set, tile->cpu_idx );
    } else {
      fd_cpuset_insert( pinned, tile->cpu_idx );
      uint cls = fd_topob_tile_class( tile->name );
      int pin_eff_only = efficient && !!(cls & FD_TOPOB_TILE_PIN_EFFICIENT) &&
                         !(cls & (FD_TOPOB_TILE_SMT_CRITICAL|FD_TOPOB_TILE_THROUGHPUT));
      if( !pin_eff_only ) fd_cpuset_insert( pinned_smt, tile->cpu_idx );
    }
  }

  FD_CPUSET_DECL( claimed );
  fd_cpuset_copy( claimed, pinned );
  for( ulong cpu=0UL; cpu<fd_ulong_min( cpus->cpu_cnt, FD_TILE_MAX ); cpu++ ) {
    ulong sibling = cpus->cpu[ cpu ].sibling;
    if( fd_cpuset_test( pinned_smt, cpu ) && sibling<FD_TILE_MAX ) fd_cpuset_insert( claimed, sibling );
  }

  /* mwaitx sleeps in hardware MWAITX, yielding its physical core's
     execution resources to its HT sibling; expose that sibling to the
     floating pool when inside the launch mask and not claimed/isolated. */
  if( efficient && fd_cpuset_cnt( float_cpu_set ) ) {
    for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
      fd_topo_tile_t const * tile = &topo->tiles[ i ];
      if( tile->cpu_idx>=FD_TILE_MAX || strcmp( tile->name, "mwaitx" ) ) continue;
      ulong sibling = tile->cpu_idx<cpus->cpu_cnt ? cpus->cpu[ tile->cpu_idx ].sibling : ULONG_MAX;
      if( sibling<cpus->cpu_cnt && cpus->cpu[ sibling ].online && !cpus->cpu[ sibling ].isolated &&
          fd_cpuset_test( launch, sibling ) && !fd_cpuset_test( claimed, sibling ) ) {
        fd_cpuset_insert( float_cpu_set, sibling );
      }
    }
  }

  fd_cpuset_subtract( float_cpu_set, float_cpu_set, claimed );

  for( ulong cpu=0UL; cpu<fd_ulong_min( cpus->cpu_cnt, FD_TILE_MAX ); cpu++ ) {
    if( cpus->cpu[ cpu ].isolated ) fd_cpuset_insert( claimed, cpu );
  }
  fd_cpuset_intersect( cpuless_cpu_set, float_cpu_set, launch );
  fd_cpuset_subtract( cpuless_cpu_set, cpuless_cpu_set, claimed );
  if( FD_LIKELY( !fd_cpuset_cnt( cpuless_cpu_set ) ) ) {
    /* floats tiles are claimed too: they share their own pool */
    for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
      if( topo->tiles[ i ].cpu_idx<FD_TILE_MAX ) fd_cpuset_insert( claimed, topo->tiles[ i ].cpu_idx );
    }
    fd_cpuset_subtract( cpuless_cpu_set, launch, claimed );
  }
  if( FD_UNLIKELY( !fd_cpuset_cnt( cpuless_cpu_set ) ) ) fd_cpuset_copy( cpuless_cpu_set, launch );
}

int
fd_topo_tile_nice( fd_topo_tile_t const * tile,
                   int                    any_floats,
                   int                    save_priority ) {
  if( !any_floats ) {
    return tile->cpu_idx<FD_TILE_MAX ? -19 : save_priority;
  }
  if( !tile->floats && tile->cpu_idx<FD_TILE_MAX ) return -19;

  /* Shared floating pool CFS priority tiers:
     - Tier 0 (-20, weight 88,761): sign, waker, shred, repair (forwards
       shred_out -> repair_out to replay on every live FEC set), votor.
     - Tier 1 (-15, weight 29,154): leader block-production & TPU pipeline.
     - Tier 2 ( +5, weight    335): background persistence, gossip,
       GUI, and telemetry. */
  char const * n = tile->name;
  if( !strcmp( n, "sign"   ) || !strcmp( n, "waker"  ) ||
      !strcmp( n, "shred"  ) || !strcmp( n, "repair" ) ||
      !strcmp( n, "votor"  ) ) {
    return -20;
  }
  if( !strcmp( n, "quic"   ) || !strcmp( n, "bundle" ) ||
      !strcmp( n, "verify" ) || !strcmp( n, "dedup"  ) ||
      !strcmp( n, "resolv" ) || !strcmp( n, "pack"   ) ||
      !strcmp( n, "execle" ) || !strcmp( n, "motor"  ) ||
      !strcmp( n, "accdb"  ) || !strcmp( n, "sock"   ) ) {
    return -15;
  }
  return save_priority > 5 ? save_priority : 5;
}
