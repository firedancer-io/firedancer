#include "fd_sbpf_loader.h"
#include "../../util/fd_util.h"

#define LOAD_ELF(id) \
  FD_IMPORT_BINARY( id##_elf, "src/ballet/sbpf/fixtures/" #id ".elf" );

LOAD_ELF( duplicate_entrypoint_entry )
LOAD_ELF( zero_text_cnt )

/* Properties of duplicate_entrypoint_entry.elf we are testing:
  * Two symbol entries with the "entrypoint" as st_name:
    Num:    Value          Size Type    Bind   Vis      Ndx Name
    21: 0000000000001380  1264 FUNC    GLOBAL DEFAULT    1 entrypoint
    30: 0000000000007b68  1392 FUNC    GLOBAL DEFAULT    1 entrypoint

    - Second entry is the actual entrypoint
    - First entry is a bad dynsym entry
    - First entry would be PC 595
    - This entry should not be registered in calldests
    - So in a call to fd_sbpf_calldests_test( prog->calldests, 595 ), we should get 0

  * Entrypoint is not referenced in text section or relocation table
    - It is tracked in prog->entry_pc, not in calldests
    - So in a call to fd_sbpf_calldests_test( prog->calldests, 3920 ), we should get 0
    - And prog->entry_pc should be 3920

*/

void test_duplicate_entrypoint_entry( void ) {
  fd_scratch_push();
  fd_sbpf_elf_info_t info;

  fd_sbpf_loader_config_t config = { 0 };
  config.elf_deploy_checks = 1;
  config.sbpf_min_version = FD_SBPF_V0;
  config.sbpf_max_version = FD_SBPF_V3;

  fd_sbpf_elf_peek( &info, duplicate_entrypoint_entry_elf, duplicate_entrypoint_entry_elf_sz, &config );

  void * rodata = fd_scratch_alloc( FD_SBPF_PROG_RODATA_ALIGN, info.bin_sz );
  FD_TEST( rodata );

  fd_sbpf_program_t * prog = fd_sbpf_program_new( fd_scratch_alloc( fd_sbpf_program_align(), fd_sbpf_program_footprint( &info ) ), &info, rodata );

  void * scratch = fd_scratch_alloc( 1UL, duplicate_entrypoint_entry_elf_sz );
  int res = fd_sbpf_program_load( prog, duplicate_entrypoint_entry_elf, duplicate_entrypoint_entry_elf_sz, FD_SBPF_SYSCALL_ALL, &config, scratch, duplicate_entrypoint_entry_elf_sz );

  FD_TEST( res == 0 );
  FD_TEST( fd_sbpf_calldests_test( prog->calldests, 595UL )==0 );
  FD_TEST( fd_sbpf_calldests_test( prog->calldests, 3920UL )==0 );
  FD_TEST( prog->entry_pc==3920UL );
}

void test_zero_text_cnt( void ) {
  fd_scratch_push();
  fd_sbpf_elf_info_t info;

  fd_sbpf_loader_config_t config = { 0 };
  config.elf_deploy_checks = 0;
  config.sbpf_min_version = FD_SBPF_V0;
  config.sbpf_max_version = FD_SBPF_V3;

  fd_sbpf_elf_peek( &info, zero_text_cnt_elf, zero_text_cnt_elf_sz, &config );

  void * rodata = fd_scratch_alloc( FD_SBPF_PROG_RODATA_ALIGN, info.bin_sz );
  FD_TEST( rodata );

  fd_sbpf_program_t * prog = fd_sbpf_program_new( fd_scratch_alloc( fd_sbpf_program_align(), fd_sbpf_program_footprint( &info ) ), &info, rodata );

  void * scratch = fd_scratch_alloc( 1UL, zero_text_cnt_elf_sz );
  int res = fd_sbpf_program_load( prog, zero_text_cnt_elf, zero_text_cnt_elf_sz, FD_SBPF_SYSCALL_ALL, &config, scratch, zero_text_cnt_elf_sz );

  FD_TEST( res == 0 );
  FD_TEST( prog->entry_pc==0UL );
}


int
main(   int argc,
        char ** argv ) {
  fd_boot( &argc, &argv );

  static uchar scratch_mem [ 1<<25 ];  /* 32MB */
  static ulong scratch_fmem[ 4UL ] __attribute((aligned(FD_SCRATCH_FMEM_ALIGN)));
  fd_scratch_attach( scratch_mem, scratch_fmem, 1UL<<25, 4UL );

  // testing here
  test_duplicate_entrypoint_entry();
  test_zero_text_cnt();

  fd_scratch_detach( NULL );
  fd_halt();
  return 0;
}
