#define _GNU_SOURCE
#include "fd_util.h"
#include "fd_hash.h"
#include "test_hash_general_vectors.h"

#include <stddef.h>
#include <sys/mman.h>
#include <unistd.h>

static uchar input[65728];
static uchar source[65728];
static uchar output[65728];

static void
check_tagged( fd_hash_seed_t const * seed, void const * key ) {
  uchar message[40];
  memcpy( message, key, 32UL );
  ulong tags[] = { 0UL, 1UL, ULONG_MAX };
  for( ulong i=0UL; i<sizeof(tags)/sizeof(ulong); i++ ) {
    FD_STORE( ulong, message+32UL, tags[i] );
    FD_TEST( fd_hash_tagged( seed, key, tags[i] )==fd_hash( seed, message, sizeof(message) ) );
  }
  FD_TEST( fd_hash_tagged( seed, key, 1UL )!=fd_hash_tagged( seed, key, 2UL ) );

  /* These tuples collide under key ^ dup4(tag), but not when the fields
     are hashed separately as one complete message. */
  ulong changed[4];
  for( ulong i=0UL; i<4UL; i++ ) changed[i] = FD_LOAD( ulong, (uchar const *)key+8UL*i ) ^ 3UL;
  FD_TEST( fd_hash_tagged( seed, key, 1UL )!=fd_hash_tagged( seed, changed, 2UL ) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  FD_STATIC_ASSERT( offsetof(fd_hash_seed_t,seed32)==0UL, shared_prefix );
  FD_STATIC_ASSERT( alignof(fd_hash_seed_t)==alignof(ulong), seed_align );
  for( ulong i=0UL; i<sizeof(input); i++ ) input[i] = (uchar)(37UL*i+11UL);
  ulong scalars[2] = { 0UL, 0x0123456789abcdefUL };
  ulong count = sizeof(test_hash_general_lengths)/sizeof(ulong);
  for( ulong s=0UL; s<2UL; s++ ) {
    fd_hash_seed_t seed[1];
    FD_TEST( fd_hash_seed_init( seed, scalars[s] )==seed );
    fd_hash_seed_t copy = *seed;
    fd_hash32_seed_t fixed[1];
    fd_hash32_seed_init( fixed, scalars[s] );
    FD_TEST( !memcmp( fixed, &seed->seed32, sizeof(*fixed) ) );
    if( !s ) FD_TEST( !memcmp( seed, &fd_hash_seed_zero, sizeof(*seed) ) );
    for( ulong k=0UL; k<count; k++ ) {
      ulong sz = test_hash_general_lengths[k];
      ulong expected = fd_hash( seed, input, sz );
      if( FD_HASH_HAS_AES ) FD_TEST( expected==test_hash_general_aes_expected[s][k] );
      if( sz==32UL ) FD_TEST( expected==fd_hash32( input, &seed->seed32 ) );
      for( ulong offset=0UL; offset<32UL; offset++ ) {
        fd_memcpy( source+offset, input, sz );
        FD_TEST( fd_hash( &copy, source+offset, sz )==expected );
        if( sz==32UL ) check_tagged( seed, source+offset );
        ulong dst_offset = (7UL*offset+3UL)&31UL;
        fd_memset( output, 0xa5, sizeof(output) );
        FD_TEST( fd_hash_memcpy( seed, output+dst_offset, source+offset, sz )==expected );
        FD_TEST( !memcmp( output+dst_offset, input, sz ) );
        FD_TEST( !memcmp( source+offset, input, sz ) );
        FD_TEST( output[dst_offset+sz]==0xa5U );
        if( dst_offset ) FD_TEST( output[dst_offset-1UL]==0xa5U );
      }
    }
    FD_TEST( fd_hash( seed, NULL, 0UL )==fd_hash( seed, input, 0UL ) );
    FD_TEST( fd_hash_memcpy( seed, NULL, NULL, 0UL )==fd_hash( seed, NULL, 0UL ) );
    FD_TEST( !memcmp( seed, &copy, sizeof(copy) ) );
  }
#if !FD_HASH_HAS_AES
  FD_TEST( fd_hash( &fd_hash_seed_zero, NULL, 0UL )==0x2d06800538d394c2UL );
  FD_TEST( fd_hash( &fd_hash_seed_zero, "abc", 3UL )==0x78af5f94892f3950UL );
#endif

  ulong page = (ulong)sysconf( _SC_PAGESIZE );
  ulong payload = fd_ulong_align_up( 65537UL, page );
  ulong total = payload+2UL*page;
  uchar * in  = mmap( NULL, total, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  uchar * out = mmap( NULL, total, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( in!=MAP_FAILED && out!=MAP_FAILED );
  FD_TEST( !mprotect( in+page, payload, PROT_READ|PROT_WRITE ) );
  FD_TEST( !mprotect( out+page, payload, PROT_READ|PROT_WRITE ) );
  fd_hash_seed_t seed[1];
  fd_hash_seed_init( seed, scalars[1] );
  for( ulong k=0UL; k<count; k++ ) {
    ulong sz = test_hash_general_lengths[k];
    ulong expected = fd_hash( seed, input, sz );
    fd_memcpy( in+page, input, sz );
    FD_TEST( fd_hash( seed, in+page, sz )==expected );
    uchar * tail = in+page+payload-sz;
    uchar * dest = out+page+payload-sz;
    fd_memcpy( tail, input, sz );
    FD_TEST( !mprotect( in+page, payload, PROT_READ ) );
    FD_TEST( fd_hash( seed, tail, sz )==expected );
    FD_TEST( fd_hash_memcpy( seed, dest, tail, sz )==expected );
    FD_TEST( !memcmp( dest, input, sz ) );
    FD_TEST( !mprotect( in+page, payload, PROT_READ|PROT_WRITE ) );
  }
  memcpy( in+page, input, 32UL );
  check_tagged( seed, in+page );
  uchar * key_tail = in+page+payload-32UL;
  memcpy( key_tail, input, 32UL );
  check_tagged( seed, key_tail );
  fd_hash_seed_t * guarded = (fd_hash_seed_t *)(in+page+payload-sizeof(fd_hash_seed_t));
  fd_hash_seed_init( guarded, scalars[1] );
  FD_TEST( !memcmp( seed, guarded, sizeof(*seed) ) );
  FD_TEST( fd_hash( guarded, input, 65537UL )==fd_hash( seed, input, 65537UL ) );
  fd_hash_seed_t * unaligned = (fd_hash_seed_t *)(in+page+8UL);
  fd_hash_seed_init( unaligned, scalars[1] );
  FD_TEST( fd_hash( unaligned, input, 65537UL )==fd_hash( seed, input, 65537UL ) );
  FD_TEST( !munmap( in, total ) && !munmap( out, total ) );
  FD_LOG_NOTICE(( "pass (AES=%i)", FD_HASH_HAS_AES ));
  fd_halt();
  return 0;
}
