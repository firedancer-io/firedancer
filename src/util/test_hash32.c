#define _GNU_SOURCE
#include "fd_util.h"
#include "fd_hash32.h"
#include "test_hash32_vectors.h"

#include <sys/mman.h>
#include <unistd.h>

typedef struct { ulong word[4]; } test_key_t;
typedef struct { test_key_t key; ulong next; uint map_hash; } test_entry_t;

#define MAP_NAME                  test_dynamic
#define MAP_T                     test_entry_t
#define MAP_KEY_T                 test_key_t
#define MAP_HASH                  map_hash
#define MAP_KEY_NULL              ((test_key_t){{0UL,0UL,0UL,0UL}})
#define MAP_KEY_INVAL(k)           (!(k).word[0])
#define MAP_KEY_EQUAL(k0,k1)       (!memcmp( &(k0), &(k1), sizeof(test_key_t) ))
#define MAP_KEY_EQUAL_IS_SLOW      1
#define MAP_KEY_HASH(k,s)          ((uint)fd_hash32( &(k), (s) ))
#include "tmpl/fd_map_dynamic.c"

typedef struct { ulong key; ulong next; } scalar_entry_t;
#define MAP_NAME                  test_scalar
#define MAP_ELE_T                 scalar_entry_t
#include "tmpl/fd_map_chain.c"

#define MAP_NAME                  test_parallel
#define MAP_ELE_T                 test_entry_t
#define MAP_KEY_T                 test_key_t
#define MAP_KEY_EQ(k0,k1)          (!memcmp( (k0), (k1), sizeof(test_key_t) ))
#define MAP_KEY_HASH(k,s)          fd_hash32( (k), (s) )
#include "tmpl/fd_map_chain_para.c"

__attribute__((noinline)) static ulong
bounded_hash( void const * key, fd_hash32_seed_t const * seed32 ) {
  return fd_hash32( key, seed32 );
}

static void
check_maps( void ) {
  uchar mem[4096]  __attribute__((aligned(128)));
  uchar copy[4096] __attribute__((aligned(128)));
  ulong seed = 0x0123456789abcdefUL;
  fd_hash32_seed_t seed32[1];
  fd_hash32_seed_init( seed32, seed );

  test_entry_t * dynamic = test_dynamic_join( test_dynamic_new( mem, 3, seed ) );
  FD_TEST( dynamic );
  FD_TEST( !memcmp( seed32, test_dynamic_seed32( dynamic ), sizeof(*seed32) ) );
  test_key_t key = {{ 1UL, 2UL, 3UL, 4UL }};
  test_entry_t * entry = test_dynamic_insert( dynamic, key );
  entry->next = 123UL;
  FD_TEST( test_dynamic_key_hash( key, test_dynamic_hash_seed( dynamic ) )==(uint)fd_hash32( &key, seed32 ) );
  fd_memcpy( copy, mem, test_dynamic_footprint( 3 ) );
  test_entry_t * dynamic_copy = test_dynamic_join( copy );
  fd_memset( mem, 0, sizeof(mem) );
  FD_TEST( !test_dynamic_join( mem ) );
  FD_TEST( test_dynamic_query( dynamic_copy, key, NULL )->next==123UL );
  test_dynamic_remove( dynamic_copy, test_dynamic_query( dynamic_copy, key, NULL ) );
  FD_TEST( !test_dynamic_query( dynamic_copy, key, NULL ) );

  scalar_entry_t scalar_pool[2] = {{1UL,0UL},{2UL,0UL}};
  test_scalar_t * scalar = test_scalar_join( test_scalar_new( mem, 8UL, seed ) );
  FD_TEST( scalar );
  FD_TEST( test_scalar_key_hash( &scalar_pool[0].key, test_scalar_hash_seed( scalar ) )==
           fd_ulong_hash( 1UL ^ FD_LOAD( ulong, seed32 ) ) );
  test_scalar_idx_insert( scalar, 0UL, scalar_pool );
  fd_memcpy( copy, mem, test_scalar_footprint( 8UL ) );
  scalar = test_scalar_join( copy );
  fd_memset( mem, 0, sizeof(mem) );
  FD_TEST( test_scalar_ele_query_const( scalar, &scalar_pool[0].key, NULL, scalar_pool )==scalar_pool );

  test_entry_t pool[2] = { { .key={{1UL,2UL,3UL,4UL}} }, { .key={{5UL,6UL,7UL,8UL}} } };
  test_parallel_t join[1];
  FD_TEST( test_parallel_join( join, test_parallel_new( mem, 8UL, seed ), pool, 2UL ) );
  FD_TEST( !memcmp( test_parallel_seed32( join ), seed32, sizeof(*seed32) ) );
  FD_TEST( test_parallel_key_hash( &pool[0].key, test_parallel_hash_seed( join ) )==fd_hash32( &pool[0].key, seed32 ) );
  FD_TEST( !test_parallel_insert( join, pool, FD_MAP_FLAG_BLOCKING ) );
  fd_memcpy( copy, mem, test_parallel_footprint( 8UL ) );
  FD_TEST( test_parallel_join( join, copy, pool, 2UL ) );
  fd_memset( mem, 0, sizeof(mem) );
  FD_TEST( !memcmp( test_parallel_seed32( join ), seed32, sizeof(*seed32) ) );
  FD_TEST( !test_parallel_verify( join ) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  FD_STATIC_ASSERT( sizeof(fd_hash32_seed_t)==32UL, state_size );
  FD_STATIC_ASSERT( alignof(fd_hash32_seed_t)==alignof(ulong), state_align );
  ulong seeds[4] = { 0UL, 1UL, 0x0123456789abcdefUL, ULONG_MAX };
  uchar keys[6][32];
  for( ulong j=0UL; j<32UL; j++ ) {
    keys[0][j] = 0U;
    keys[1][j] = 255U;
    keys[2][j] = (uchar)j;
    keys[3][j] = (uchar)(37UL*j+11UL);
    keys[4][j] = (uchar)(j%16UL);
    keys[5][j] = (uchar)((j+16UL)%32UL);
  }
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_hash32_seed_t seed32[1];
    FD_TEST( fd_hash32_seed_init( seed32, seeds[i] )==seed32 );
#if FD_HASH32_HAS_AES
    FD_TEST( !memcmp( seed32->key, test_hash32_state[i], 32UL ) );
#else
    FD_TEST( seed32->key[0]==seeds[i] );
    FD_TEST( !(seed32->key[1] | seed32->key[2] | seed32->key[3]) );
#endif
    fd_hash32_seed_t saved = *seed32;
    for( ulong k=0UL; k<6UL; k++ ) {
      ulong expected = FD_HASH32_HAS_AES ? test_hash32_aes[i][k] : test_hash32_xxh3[i][k];
      uchar scratch[96];
      for( ulong offset=0UL; offset<64UL; offset++ ) {
        fd_memcpy( scratch+offset, keys[k], 32UL );
        FD_TEST( bounded_hash( scratch+offset, seed32 )==expected );
        FD_TEST( bounded_hash( scratch+offset, &saved )==expected );
      }
    }
    FD_TEST( !memcmp( seed32, &saved, sizeof(saved) ) );
  }

  ulong page_sz = (ulong)sysconf( _SC_PAGESIZE );
  uchar * pages = mmap( NULL, 3UL*page_sz, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( pages!=MAP_FAILED );
  FD_TEST( !mprotect( pages+page_sz, page_sz, PROT_READ|PROT_WRITE ) );
  fd_hash32_seed_t seed32[1];
  fd_hash32_seed_init( seed32, seeds[2] );
  ulong expected = bounded_hash( keys[3], seed32 );
  fd_memcpy( pages+page_sz, keys[3], 32UL );
  FD_TEST( bounded_hash( pages+page_sz, seed32 )==expected );
  fd_memcpy( pages+2UL*page_sz-32UL, keys[3], 32UL );
  FD_TEST( bounded_hash( pages+2UL*page_sz-32UL, seed32 )==expected );
  fd_hash32_seed_t * guarded = (fd_hash32_seed_t *)(pages+2UL*page_sz-32UL);
  fd_hash32_seed_init( guarded, seeds[2] );
  FD_TEST( bounded_hash( keys[3], guarded )==expected );
  fd_hash32_seed_t * unaligned = (fd_hash32_seed_t *)(pages+page_sz+8UL);
  fd_hash32_seed_init( unaligned, seeds[2] );
  FD_TEST( bounded_hash( keys[3], unaligned )==expected );
  FD_TEST( !munmap( pages, 3UL*page_sz ) );

  check_maps();
  FD_LOG_NOTICE(( "pass (AES=%i)", FD_HASH32_HAS_AES ));
  fd_halt();
  return 0;
}
