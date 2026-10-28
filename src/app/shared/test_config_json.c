#define _GNU_SOURCE
#include "fd_config_json.h"
#include "fd_config_private.h"

#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

FD_IMPORT_CSTR( default_config, "src/app/firedancer/config/default.toml" );

/* the fail-closed classification must cover every string key the
   extractor accepts, a superset of the default.toml vocabulary; both
   directions are swept from source below */

FD_IMPORT_CSTR( config_parse_src, "src/app/shared/fd_config_parse.c" );
FD_IMPORT_CSTR( config_json_src,  "src/app/shared/fd_config_json.c"  );

/* extractor_cstr_keys scans src for CFG_POP*( cstr, <toml path>, ... )
   and collects the paths */

static ulong
extractor_cstr_keys( char const * src,
                     char         out[][ 64 ],
                     int *        arr,
                     ulong        max ) {
  ulong cnt = 0UL;
  for( char const * p=strstr( src, "CFG_POP" ); p; p=strstr( p+1UL, "CFG_POP" ) ) {
    char const * q = p+7UL;
    int is_arr = 0;
    while( ( *q>='A' && *q<='Z' ) || ( *q>='0' && *q<='9' ) || *q=='_' ) { is_arr |= !strncmp( q, "_ARRAY", 6UL ); q++; }
    while( *q==' ' ) q++;
    if( *q!='(' ) continue;
    q++;
    while( *q==' ' ) q++;
    /* boolau and boolaf also accept strings in TOML. */
    if(      !strncmp( q, "cstr,",   5UL ) || !strncmp( q, "cstr ",   5UL ) ) q += 4UL;
    else if( !strncmp( q, "boolau,", 7UL ) || !strncmp( q, "boolau ", 7UL ) ) q += 6UL;
    else if( !strncmp( q, "boolaf,", 7UL ) || !strncmp( q, "boolaf ", 7UL ) ) q += 6UL;
    else continue;
    while( *q==' ' || *q==',' ) q++;
    ulong len = 0UL;
    while( q[ len ]!=',' && q[ len ]!=' ' && q[ len ]!=')' ) len++;
    FD_TEST( cnt<max && len<64UL );
    ulong dup = 0UL;
    for( ; dup<cnt; dup++ ) if( strlen( out[ dup ] )==len && !strncmp( out[ dup ], q, len ) ) break;
    if( dup<cnt ) continue;
    fd_memcpy( out[ cnt ], q, len );
    out[ cnt ][ len ] = '\0';
    arr[ cnt ] = is_arr;
    cnt++;
  }
  FD_TEST( cnt );
  return cnt;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  static fd_config_t config[1];
  fd_config_load( 0, default_config, strlen( default_config ), NULL, NULL, 0UL, NULL, 0UL, NULL, config, 0 );
  FD_TEST( config->firedancer.runtime.transaction_cache_size_mib==480UL );
  char expected_stake_delegations[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( expected_stake_delegations,
                                 sizeof(expected_stake_delegations),
                                 NULL,
                                 "%s/stakedelegations.db",
                                 config->paths.base ) );
  FD_TEST( !strcmp( config->paths.stake_delegations, expected_stake_delegations ) );
  char expected_epoch_credits[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( expected_epoch_credits,
                                 sizeof(expected_epoch_credits),
                                 NULL,
                                 "%s/epochcredits.db",
                                 config->paths.base ) );
  FD_TEST( !strcmp( config->paths.epoch_credits, expected_epoch_credits ) );
  char expected_cost_tracker[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( expected_cost_tracker,
                                 sizeof(expected_cost_tracker),
                                 NULL,
                                 "%s/costtracker.db",
                                 config->paths.base ) );
  FD_TEST( !strcmp( config->paths.cost_tracker, expected_cost_tracker ) );
  char expected_vote_stakes[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( expected_vote_stakes,
                                 sizeof(expected_vote_stakes),
                                 NULL,
                                 "%s/votestakes.db",
                                 config->paths.base ) );
  FD_TEST( !strcmp( config->paths.vote_stakes, expected_vote_stakes ) );
  char expected_txncache[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( expected_txncache,
                                 sizeof(expected_txncache),
                                 NULL,
                                 "%s/txncache.db",
                                 config->paths.base ) );
  FD_TEST( !strcmp( config->paths.txncache, expected_txncache ) );

  strcpy( config->tiles.bundle.url, "https://user:hunter2@mainnet.example.com:443/v1/txns?api-key=SECRET#frag" );
  strcpy( config->tiles.event.url,  "https://events.example.com/submit" );

  static char json[ 262144 ];
  ulong len = fd_config_to_json( config, json, sizeof(json) );
  FD_TEST( len && len==strlen( json ) );

  /* balanced braces/brackets outside strings */
  long depth = 0L; int in_str = 0, esc = 0;
  for( ulong i=0UL; i<len; i++ ) {
    char c = json[ i ];
    if( esc ) { esc = 0; continue; }
    if( in_str ) {
      if( c=='\\' ) esc = 1;
      if( c=='"'  ) in_str = 0;
      continue;
    }
    if( c=='"' ) in_str = 1;
    if( c=='{' || c=='[' ) depth++;
    if( c=='}' || c==']' ) depth--;
    FD_TEST( depth>=0L );
  }
  FD_TEST( !depth && !in_str );

  /* host identity and paths are redacted, settings are present */
  FD_TEST( !strstr( json, config->hostname ) );
  FD_TEST( !strstr( json, config->paths.base ) );
  FD_TEST(  strstr( json, "\"tick_per_ns_mu\"" ) );
  FD_TEST(  strstr( json, "\"max_live_slots\"" ) );
  FD_TEST(  strstr( json, "\"max_unfinalized_slots\":2048" ) );
  FD_TEST(  strstr( json, "\"shred_listen_port\"" ) );
  FD_TEST(  strstr( json, "\"vf_index\":0" ) );
  config->net.iavf.vf_index = 2U;
  FD_TEST( fd_config_to_json( config, json, sizeof(json) ) );
  FD_TEST( strstr( json, "\"vf_index\":2" ) );
  config->net.iavf.vf_index = 0U;

  /* external service urls are fully redacted */
  FD_TEST( !strstr( json, "SECRET" ) );
  FD_TEST( !strstr( json, "hunter2" ) );
  FD_TEST( !strstr( json, "example.com" ) );

  /* failover settings are reported, failover is on by default */
  FD_TEST( strstr( json, "\"failover\":{\"enabled\":true,\"boot_to_standby\":false,\"listen_address\":\"[redacted]\",\"listen_port\":8010}" ) );

  /* the listen address is redacted, the rest is reported */
  config->firedancer.failover.enabled = 0;
  strcpy( config->firedancer.failover.listen_address, "10.9.8.7" );
  FD_TEST( fd_config_to_json( config, json, sizeof(json) ) );
  FD_TEST( !strstr( json, "10.9.8.7" ) );
  FD_TEST(  strstr( json, "\"failover\":{\"enabled\":false,\"boot_to_standby\":false,\"listen_address\":\"[redacted]\",\"listen_port\":8010}" ) );

  /* user override toml renders with keyword redaction */
  static char const user_toml[] =
    "name = \"fd1\"\n"
    "[tiles.bundle]\n"
    "  url = \"https://mainnet.example.com/?api-key=SECRET\"\n"
    "[gossip]\n"
    "  entrypoints = [\"entrypoint.mainnet-beta.solana.com:8001\"]\n"
    "  port = 8001\n"
    "[paths]\n"
    "  accounts = \"/data/accounts\"\n"
    "  txncache = \"/data/txncache\"\n"
    "[tiles.pack]\n"
    "  account_blocklist = []\n";
  strcpy( config->user_config, user_toml );
  config->user_config_len = strlen( user_toml );

  static char user_json[ 65536 ];
  ulong user_len = fd_config_user_toml_to_json( config, user_json, sizeof(user_json) );
  FD_TEST( user_len && user_len==strlen( user_json ) );
  FD_TEST( !strstr( user_json, "SECRET" ) );
  FD_TEST( !strstr( user_json, "/data/accounts" ) );
  FD_TEST( !strstr( user_json, "/data/txncache" ) );
  FD_TEST(  strstr( user_json, "\"port\":8001" ) );
  FD_TEST( !strstr( user_json, "entrypoint.mainnet-beta.solana.com" ) );
  FD_TEST(  strstr( user_json, "\"name\":\"fd1\"" ) );
  FD_TEST(  strstr( user_json, "\"account_blocklist\":[]" ) );
  FD_LOG_NOTICE(( "user config json %s", user_json ));

  /* the full default.toml vocabulary must classify: an unlisted string
     key aborts here rather than on an operator's boot */
  FD_TEST( strlen( default_config )<sizeof(config->user_config) );
  strcpy( config->user_config, default_config );
  config->user_config_len = strlen( default_config );
  FD_TEST( fd_config_user_toml_to_json( config, user_json, sizeof(user_json) ) );

  /* every string key the extractor accepts for firedancer must also
     classify, since the extractor vocabulary is wider than default.toml
     (e.g. the capture keys); a synthetic toml exercises all of them */
  static char keys[ 128 ][ 64 ]; static int is_arr[ 128 ];
  char const * podf = strstr( config_parse_src, "fd_config_extract_podf" );
  FD_TEST( podf );
  ulong key_cnt = extractor_cstr_keys( podf, keys, is_arr, 128UL );
  ulong off = 0UL;
  for( ulong i=0UL; i<key_cnt; i++ ) {
    ulong n;
    FD_TEST( fd_cstr_printf_check( config->user_config+off, sizeof(config->user_config)-off, &n, is_arr[ i ] ? "%s = [\"x\"]\n" : "%s = \"x\"\n", keys[ i ] ) );
    off += n;
  }
  config->user_config_len = off;
  FD_TEST( fd_config_user_toml_to_json( config, user_json, sizeof(user_json) ) );
  FD_LOG_NOTICE(( "extractor vocabulary swept: %lu cstr keys", key_cnt ));

  /* deprecated keys are dropped by the extractor but can still sit in
     an operator's file with any value type, so they must render too,
     always redacted */
# define DEP_KEY( path ) #path,
  static char const * const dep_keys[] = { FD_CONFIG_DEPRECATED_KEYS( DEP_KEY ) };
# undef DEP_KEY
  ulong dep_cnt = sizeof(dep_keys)/sizeof(dep_keys[0]);
  for( ulong i=0UL; i<dep_cnt; i++ ) {
    char quoted[ 96 ];
    FD_TEST( fd_cstr_printf_check( quoted, sizeof(quoted), NULL, "\"%s\"", dep_keys[ i ] ) );
    if( FD_UNLIKELY( strstr( config_json_src, quoted ) ) ) FD_LOG_ERR(( "deprecated key %s is also classified in fd_config_json.c; remove it from jw_redacted_keys or jw_reported_keys", dep_keys[ i ] ));
  }
  static char const * const dep_vals[] = {
    "%s = \"SECRET\"\n",
    "%s = true\n",
    "%s = [\"SECRET\"]\n",
    "%s = { a = \"SECRET\" }\n",
    "[%s]\n  a = \"SECRET\"\n",
    "[[%s]]\n  a = \"SECRET\"\n",
  };
  for( ulong v=0UL; v<sizeof(dep_vals)/sizeof(dep_vals[0]); v++ ) {
    for( ulong i=0UL; i<dep_cnt; i++ ) {
      FD_TEST( fd_cstr_printf_check( config->user_config, sizeof(config->user_config), &config->user_config_len, dep_vals[ v ], dep_keys[ i ] ) );
      FD_TEST( fd_config_user_toml_to_json( config, user_json, sizeof(user_json) ) );
      char const * leaf = strrchr( dep_keys[ i ], '.' );
      char expected[ 96 ];
      FD_TEST( fd_cstr_printf_check( expected, sizeof(expected), NULL, "\"%s\":\"[redacted]\"", leaf ? leaf+1 : dep_keys[ i ] ) );
      FD_TEST( !strstr( user_json, "SECRET" ) );
      FD_TEST(  strstr( user_json, expected ) );
    }
  }
  FD_LOG_NOTICE(( "deprecated vocabulary swept: %lu keys", dep_cnt ));

  /* and the reverse: every classified key must exist in the extractor
     vocabulary, catching dead list entries */
  static char all_keys[ 160 ][ 64 ]; static int all_arr[ 160 ];
  ulong all_cnt = extractor_cstr_keys( config_parse_src, all_keys, all_arr, 160UL );
  for( int list=0; list<2; list++ ) {
    char const * p = strstr( config_json_src, list ? "jw_reported_keys[] = {" : "jw_redacted_keys[] = {" );
    FD_TEST( p );
    char const * end = strstr( p, "};" );
    FD_TEST( end );
    while( 1 ) {
      p = strchr( p+1UL, '"' );
      if( !p || p>=end ) break;
      char const * q = strchr( p+1UL, '"' );
      FD_TEST( q && q<end );
      ulong len = (ulong)( q-p )-1UL;
      ulong i = 0UL;
      for( ; i<all_cnt; i++ ) if( strlen( all_keys[ i ] )==len && !strncmp( all_keys[ i ], p+1UL, len ) ) break;
      if( FD_UNLIKELY( i==all_cnt ) ) FD_LOG_ERR(( "classified key %.*s is not popped by the config extractor; remove the dead entry from fd_config_json.c", (int)len, p+1UL ));
      p = q;
    }
  }

  /* Custom spill paths use the same substitutions as the other paths. */
  static char const spill_toml[] = "[paths]\n  txncache = \"/data/{user}/{name}/spill.db\"\n";
  fd_config_load( 0, default_config, strlen( default_config ), NULL, NULL, 0UL, spill_toml, strlen( spill_toml ), "spill.toml", config, 0 );
  FD_TEST( fd_cstr_printf_check( expected_txncache,
                                 sizeof(expected_txncache),
                                 NULL,
                                 "/data/%s/%s/spill.db",
                                 config->user, config->name ) );
  FD_TEST( !strcmp( config->paths.txncache, expected_txncache ) );

  static char const cache_toml[] = "[runtime]\n  transaction_cache_size_mib = 3072\n";
  fd_config_load( 0, default_config, strlen( default_config ), NULL, NULL, 0UL, cache_toml, strlen( cache_toml ), "cache.toml", config, 0 );
  FD_TEST( config->firedancer.runtime.transaction_cache_size_mib==3072UL );
  FD_TEST( fd_config_to_json( config, json, sizeof(json) ) );
  FD_TEST( strstr( json, "\"transaction_cache_size_mib\":3072" ) );

  do { /* memfd handoff round-trips and stays sparse on both ends */
    int fd = fd_config_to_memfd( config );
    FD_TEST( fd>=0 );
    struct stat st;
    FD_TEST( !fstat( fd, &st ) && (ulong)st.st_size==sizeof(fd_config_t) );
    FD_TEST( (ulong)st.st_blocks*512UL < sizeof(fd_config_t)/4UL );
    ulong sz = fd_ulong_align_up( sizeof(fd_config_t), FD_SHMEM_NORMAL_PAGE_SZ );
    fd_config_t * copy = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
    FD_TEST( copy!=MAP_FAILED );
    fd_config_from_memfd( fd, copy );
    uchar vec[ sizeof(fd_config_t)/FD_SHMEM_NORMAL_PAGE_SZ+1UL ];
    FD_TEST( !mincore( copy, sz, vec ) ); /* before memcmp maps zero pages */
    ulong resident = 0UL;
    for( ulong i=0UL; i<sz/FD_SHMEM_NORMAL_PAGE_SZ; i++ ) resident += vec[ i ]&1;
    FD_TEST( resident*FD_SHMEM_NORMAL_PAGE_SZ < sizeof(fd_config_t)/4UL );
    FD_TEST( !memcmp( copy, config, sizeof(fd_config_t) ) );
    FD_LOG_NOTICE(( "config handoff touches %lu of %lu pages", resident, sz/FD_SHMEM_NORMAL_PAGE_SZ ));
    FD_TEST( !munmap( copy, sz ) );
    FD_TEST( !close( fd ) );
  } while(0);

  FD_LOG_NOTICE(( "rendered %lu bytes", len ));
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
