#include "fd_bpf_loader_program.h"
#include "../fd_bank.h"
#include "../fd_runtime.h"
#include "../../progcache/fd_progcache_user.h"
#include "../fd_executor_err.h"
#include "../fd_borrowed_account.h"
#include "../sysvar/fd_sysvar_rent.h"
#include "../../features/fd_features.h"
#include "../../../ballet/sbpf/fd_sbpf_loader.h"
#include "../../../ballet/elf/fd_elf64.h"
#include "../../../ballet/elf/fd_elf.h"
#include "../../../ballet/murmur3/fd_murmur3.h"
#include "../../vm/fd_vm.h"

/* Each instruction stack level puts one fd_bpf_execute frame on the
   tile's native stack.  Check that the deepest stack fits. */

#define FD_BPF_EXECUTE_STACK_EST                                        \
  ( sizeof(fd_vm_t)                        /* _vm               */ +    \
    1000UL*sizeof(fd_vm_input_region_t)    /* input_mem_regions */ +    \
    256UL *sizeof(fd_vm_acc_region_meta_t) /* acc_region_metas  */ +    \
    (64UL<<10)                             /* other frames      */ )

FD_STATIC_ASSERT( FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268*FD_BPF_EXECUTE_STACK_EST +
                  (768UL<<10) < FD_TILE_PRIVATE_STACK_SZ, tile_stack_budget );

/* SBPF v0 ELF (e_flags=0). */
FD_IMPORT_BINARY( elf_v0, "src/ballet/sbpf/fixtures/hello_solana_program.so" );

/* Build a minimal valid SBPF-V3 ELF with one rodata phdr and one
   bytecode phdr, where the bytecode is a single EXIT instruction.
   Mirrors the layout used by test_sbpf_strict_elf.c. */

#define MM_RODATA_START   (0x0UL)
#define MM_BYTECODE_START (0x100000000UL)
#define ELF_V3_MAX        (256UL)
#define PF_X              (1U)
#define PF_R              (4U)

static ulong
build_v3_elf_text( uchar         buf[ ELF_V3_MAX ],
                   ulong const * text,
                   ulong         text_cnt ) {
  fd_memset( buf, 0, ELF_V3_MAX );

  ulong phdr_end    = sizeof(fd_elf64_ehdr) + 2UL*sizeof(fd_elf64_phdr);
  ulong rodata_sz   = 8UL;
  ulong bytecode_sz = 8UL*text_cnt;
  FD_TEST( (phdr_end + rodata_sz + bytecode_sz)<=ELF_V3_MAX );

  fd_elf64_ehdr ehdr;
  fd_memset( &ehdr, 0, sizeof(ehdr) );
  ehdr.e_ident[0] = 0x7f;
  ehdr.e_ident[1] = 'E';
  ehdr.e_ident[2] = 'L';
  ehdr.e_ident[3] = 'F';
  ehdr.e_ident[ FD_ELF_EI_CLASS   ] = FD_ELF_CLASS_64;
  ehdr.e_ident[ FD_ELF_EI_DATA    ] = FD_ELF_DATA_LE;
  ehdr.e_ident[ FD_ELF_EI_VERSION ] = 1;
  ehdr.e_machine   = FD_ELF_EM_BPF;
  ehdr.e_version   = 1;
  ehdr.e_entry     = MM_BYTECODE_START;
  ehdr.e_phoff     = sizeof(fd_elf64_ehdr);
  ehdr.e_flags     = FD_SBPF_V3;
  ehdr.e_ehsize    = sizeof(fd_elf64_ehdr);
  ehdr.e_phentsize = sizeof(fd_elf64_phdr);
  ehdr.e_phnum     = 2;
  fd_memcpy( buf, &ehdr, sizeof(ehdr) );

  fd_elf64_phdr ph0 = {0};
  ph0.p_type   = FD_ELF_PT_LOAD;
  ph0.p_flags  = PF_R;
  ph0.p_offset = phdr_end;
  ph0.p_vaddr  = MM_RODATA_START;
  ph0.p_paddr  = MM_RODATA_START;
  ph0.p_filesz = rodata_sz;
  ph0.p_memsz  = rodata_sz;
  fd_memcpy( buf + sizeof(fd_elf64_ehdr), &ph0, sizeof(ph0) );

  fd_elf64_phdr ph1 = {0};
  ph1.p_type   = FD_ELF_PT_LOAD;
  ph1.p_flags  = PF_X;
  ph1.p_offset = phdr_end + rodata_sz;
  ph1.p_vaddr  = MM_BYTECODE_START;
  ph1.p_paddr  = MM_BYTECODE_START;
  ph1.p_filesz = bytecode_sz;
  ph1.p_memsz  = bytecode_sz;
  fd_memcpy( buf + sizeof(fd_elf64_ehdr) + sizeof(fd_elf64_phdr), &ph1, sizeof(ph1) );

  fd_memcpy( buf + phdr_end + rodata_sz, text, bytecode_sz );

  return phdr_end + rodata_sz + bytecode_sz;
}

/* Single EXIT instruction (opcode 0x95) terminates execution.
   This passes fd_vm_validate which would otherwise reject the
   all-zero bytecode used by test_sbpf_strict_elf. */

static ulong
build_v3_elf( uchar buf[ ELF_V3_MAX ] ) {
  ulong const text[1] = { 0x95UL };
  return build_v3_elf_text( buf, text, 1UL );
}

static fd_progcache_t deploy_progcache[1];

struct deploy_env {
  fd_banks_t *        banks;
  fd_bank_t *         bank;
  fd_runtime_t *      runtime;
  void *              frames_shmem;
  void *              frames_join;
  fd_txn_out_t *      txn_out;
  fd_instr_info_t     instr[1];
  fd_exec_instr_ctx_t ctx[1];
};
typedef struct deploy_env deploy_env_t;

static void
deploy_env_init( deploy_env_t * env,
                 fd_wksp_t *    wksp ) {
  ulong tag = 1UL;

  ulong banks_footprint = fd_banks_footprint( 1UL, 8UL, 2048UL, 2048UL );
  void * banks_mem = fd_wksp_alloc_laddr( wksp, fd_banks_align(), banks_footprint, tag++ );
  FD_TEST( banks_mem );
  env->banks = fd_banks_join( fd_banks_new( banks_mem, FD_STAKE_DELEGATIONS_FD, 1UL, 8UL, 2048UL, 32768UL, 2048UL, 0, 42UL ) );
  FD_TEST( env->banks );

  env->bank = fd_banks_init_bank( env->banks );
  FD_TEST( env->bank );
  env->bank->f.slot = 100UL;

  env->runtime = fd_wksp_alloc_laddr( wksp, alignof(fd_runtime_t), sizeof(fd_runtime_t), tag++ );
  FD_TEST( env->runtime );
  fd_memset( env->runtime, 0, sizeof(fd_runtime_t) );
  env->runtime->instr.stack_sz = 1;
  env->runtime->progcache      = deploy_progcache;

  ulong local_cnt = FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268;
  env->frames_shmem = fd_wksp_alloc_laddr( wksp, fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 0UL, 1UL, local_cnt ), tag++ );
  env->frames_join  = fd_wksp_alloc_laddr( wksp, fd_bpf_frames_align(),       fd_bpf_frames_footprint(),                       tag++ );
  FD_TEST( env->frames_shmem && env->frames_join );
  env->runtime->bpf_frames = fd_bpf_frames_join( env->frames_join, fd_bpf_frames_shmem_new( env->frames_shmem, 0UL, 1UL, local_cnt ) );
  FD_TEST( env->runtime->bpf_frames );

  env->txn_out = fd_wksp_alloc_laddr( wksp, alignof(fd_txn_out_t), sizeof(fd_txn_out_t), tag++ );
  FD_TEST( env->txn_out );
  fd_memset( env->txn_out, 0, sizeof(fd_txn_out_t) );
  env->txn_out->details.compute_budget.heap_size     = 32UL*1024UL;
  env->txn_out->details.compute_budget.compute_meter = 200000UL;

  fd_memset( env->instr, 0, sizeof(env->instr) );

  fd_memset( env->ctx, 0, sizeof(env->ctx) );
  env->ctx->instr   = env->instr;
  env->ctx->txn_out = env->txn_out;
  env->ctx->bank    = env->bank;
  env->ctx->runtime = env->runtime;

  /* Enable all features so syscall registration is permissive, then
     disable the version-related features the deploy gate cares about
     so the version envelope is fully under test control. */
  fd_features_t * f = &env->bank->f.features;
  fd_features_enable_all( f );
  FD_FEATURE_SET_ACTIVE( f, disable_sbpf_v0_execution,        FD_FEATURE_DISABLED );
  FD_FEATURE_SET_ACTIVE( f, reenable_sbpf_v0_execution,       FD_FEATURE_DISABLED );
  FD_FEATURE_SET_ACTIVE( f, disable_sbpf_v0_v1_v2_deployment, FD_FEATURE_DISABLED );
}

static void
deploy_env_destroy( deploy_env_t * env ) {
  fd_wksp_free_laddr( env->txn_out );
  fd_wksp_free_laddr( env->frames_join );
  fd_wksp_free_laddr( env->frames_shmem );
  fd_wksp_free_laddr( env->runtime );
  fd_wksp_free_laddr( env->banks );
}

static void
test_deploy_v0_succeeds( fd_wksp_t * wksp ) {
  deploy_env_t env[1];
  deploy_env_init( env, wksp );

  int err = fd_deploy_program( env->ctx, elf_v0, elf_v0_sz,
                               /* disable_sbpf_v0_v1_v2_deployment    */ 0,
                               /* reject_unregistered_static_syscalls */ 0 );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );

  deploy_env_destroy( env );
}

static void
test_deploy_v3_succeeds( fd_wksp_t * wksp ) {
  deploy_env_t env[1];
  deploy_env_init( env, wksp );

  uchar elf[ ELF_V3_MAX ];
  ulong elf_sz = build_v3_elf( elf );

  int err = fd_deploy_program( env->ctx, elf, elf_sz,
                               /* disable_sbpf_v0_v1_v2_deployment    */ 0,
                               /* reject_unregistered_static_syscalls */ 0 );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );

  /* The gate must NOT block a v3 deploy. */
  err = fd_deploy_program( env->ctx, elf, elf_sz,
                           /* disable_sbpf_v0_v1_v2_deployment    */ 1,
                           /* reject_unregistered_static_syscalls */ 0 );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );

  deploy_env_destroy( env );
}

/* SIMD-0500: with the gate active, deploying a v0 ELF must fail
   because the loader's accepted version range is restricted to
   [V3, max] for deployment.  Mirrors the agave PR-12410 test
   "Case: Deploy SBPFv0". */
static void
test_deploy_v0_rejected_when_gated( fd_wksp_t * wksp ) {
  deploy_env_t env[1];
  deploy_env_init( env, wksp );

  int err = fd_deploy_program( env->ctx, elf_v0, elf_v0_sz,
                               /* disable_sbpf_v0_v1_v2_deployment    */ 1,
                               /* reject_unregistered_static_syscalls */ 0 );
  FD_TEST( err==FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA );

  deploy_env_destroy( env );
}

static void
test_deploy_static_syscalls( fd_wksp_t * wksp ) {
  deploy_env_t env[1];
  deploy_env_init( env, wksp );

  uint alloc_free_key = fd_murmur3_32( "sol_alloc_free_", 15UL, 0U );
  uint sol_log_key    = fd_murmur3_32( "sol_log_",         8UL, 0U );
  uint keys[3]        = { alloc_free_key, 0xdeadbeefU, sol_log_key };
  int  expect[3]      = { FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA, FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA, FD_EXECUTOR_INSTR_SUCCESS };

  for( ulong i=0UL; i<3UL; i++ ) {
    ulong const text[2] = { 0x85UL | ((ulong)keys[i]<<32), 0x95UL };
    uchar elf[ ELF_V3_MAX ];
    ulong elf_sz = build_v3_elf_text( elf, text, 2UL );

    for( int disable_v0_v1_v2=0; disable_v0_v1_v2<2; disable_v0_v1_v2++ ) {
      FD_TEST( fd_deploy_program( env->ctx, elf, elf_sz, disable_v0_v1_v2, 0 )==FD_EXECUTOR_INSTR_SUCCESS );
      FD_TEST( fd_deploy_program( env->ctx, elf, elf_sz, disable_v0_v1_v2, 1 )==expect[i] );
    }
  }

  FD_TEST( fd_deploy_program( env->ctx, elf_v0, elf_v0_sz, 0, 1 )==FD_EXECUTOR_INSTR_SUCCESS );

  deploy_env_destroy( env );
}

/* SIMD-0500 finalize gate: full Cartesian product of {v0, v3} ELF
   payload x {feature off, feature on}.  v0 with the feature on is
   the only case that should reject (matches agave PR-12410 "Case:
   Finalize a SBPFv0 program"); the other three are no-ops. */

static ulong
build_programdata_with_sbpf_version( uchar buf[ PROGRAMDATA_METADATA_SIZE + 64UL ],
                                     uint  sbpf_version ) {
  fd_memset( buf, 0, PROGRAMDATA_METADATA_SIZE + 64UL );
  /* e_flags lives at offset 48 of the ELF64 header. */
  FD_STORE( uint, buf + PROGRAMDATA_METADATA_SIZE + 48UL, sbpf_version );
  return PROGRAMDATA_METADATA_SIZE + 64UL;
}

static void
test_finalize_v0_feature_off( void ) {
  uchar buf[ PROGRAMDATA_METADATA_SIZE + 64UL ];
  ulong sz  = build_programdata_with_sbpf_version( buf, FD_SBPF_V0 );
  int   err = fd_bpf_loader_finalize_v3_check( 0, buf, sz );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
}

static void
test_finalize_v0_feature_on( void ) {
  uchar buf[ PROGRAMDATA_METADATA_SIZE + 64UL ];
  ulong sz  = build_programdata_with_sbpf_version( buf, FD_SBPF_V0 );
  int   err = fd_bpf_loader_finalize_v3_check( 1, buf, sz );
  FD_TEST( err==FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA );
}

static void
test_finalize_v3_feature_off( void ) {
  uchar buf[ PROGRAMDATA_METADATA_SIZE + 64UL ];
  ulong sz  = build_programdata_with_sbpf_version( buf, FD_SBPF_V3 );
  int   err = fd_bpf_loader_finalize_v3_check( 0, buf, sz );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
}

static void
test_finalize_v3_feature_on( void ) {
  uchar buf[ PROGRAMDATA_METADATA_SIZE + 64UL ];
  ulong sz  = build_programdata_with_sbpf_version( buf, FD_SBPF_V3 );
  int   err = fd_bpf_loader_finalize_v3_check( 1, buf, sz );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
}


/* SIMD-0433: ProgramData is resized to the new ELF length on upgrade.
   Covers {feature off, feature on} x {grow, exact, shrink} plus the
   MAX_PERMITTED_DATA_LENGTH boundary and the 1-lamport balance floor. */

#define SIZING_META (PROGRAMDATA_METADATA_SIZE)

static void
test_upgrade_sizing_feature_off( void ) {
  fd_rent_t rent = FD_RENT_DEFAULT_PARAMS;
  ulong     len  = 0UL;
  ulong     bal  = 0UL;

  /* Exactly large enough: keeps its length. */
  int err = fd_bpf_loader_v3_upgrade_sizing( 0, SIZING_META+100UL, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( len==SIZING_META+100UL );
  FD_TEST( bal==fd_rent_exempt_minimum_balance( &rent, SIZING_META+100UL ) );

  /* Oversized: must NOT shrink, and rent is charged on the old size. */
  err = fd_bpf_loader_v3_upgrade_sizing( 0, SIZING_META+500UL, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( len==SIZING_META+500UL );
  FD_TEST( bal==fd_rent_exempt_minimum_balance( &rent, SIZING_META+500UL ) );

  /* Too small: rejected rather than grown. */
  err = fd_bpf_loader_v3_upgrade_sizing( 0, SIZING_META+50UL, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_ERR_ACC_DATA_TOO_SMALL );

  /* One byte short is still too small. */
  err = fd_bpf_loader_v3_upgrade_sizing( 0, SIZING_META+99UL, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_ERR_ACC_DATA_TOO_SMALL );
}

static void
test_upgrade_sizing_feature_on( void ) {
  fd_rent_t rent = FD_RENT_DEFAULT_PARAMS;
  ulong     len  = 0UL;
  ulong     bal  = 0UL;

  /* Grow: an account too small for the old rules is now resized. */
  int err = fd_bpf_loader_v3_upgrade_sizing( 1, SIZING_META+50UL, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( len==SIZING_META+100UL );
  FD_TEST( bal==fd_rent_exempt_minimum_balance( &rent, SIZING_META+100UL ) );

  /* Shrink: an oversized account is trimmed to the ELF, and the
     required balance drops with it (the excess is spilled). */
  ulong big_bal = fd_rent_exempt_minimum_balance( &rent, SIZING_META+500UL );
  err = fd_bpf_loader_v3_upgrade_sizing( 1, SIZING_META+500UL, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( len==SIZING_META+100UL );
  FD_TEST( bal==fd_rent_exempt_minimum_balance( &rent, SIZING_META+100UL ) );
  FD_TEST( bal<big_bal );

  /* The result does not depend on the current length. */
  ulong len2 = 0UL, bal2 = 0UL;
  err = fd_bpf_loader_v3_upgrade_sizing( 1, 0UL, 100UL, &rent, &len2, &bal2 );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( len2==len );
  FD_TEST( bal2==bal );
}

static void
test_upgrade_sizing_max_len_boundary( void ) {
  fd_rent_t rent = FD_RENT_DEFAULT_PARAMS;
  ulong     len  = 0UL;
  ulong     bal  = 0UL;

  /* Exactly MAX_PERMITTED_DATA_LENGTH is allowed. */
  int err = fd_bpf_loader_v3_upgrade_sizing( 1, 0UL, MAX_PERMITTED_DATA_LENGTH-SIZING_META,
                                             &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( len==MAX_PERMITTED_DATA_LENGTH );

  /* One byte over is rejected, and the offending length is reported
     so the caller can log it. */
  err = fd_bpf_loader_v3_upgrade_sizing( 1, 0UL, MAX_PERMITTED_DATA_LENGTH-SIZING_META+1UL,
                                         &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA );
  FD_TEST( len==MAX_PERMITTED_DATA_LENGTH+1UL );

  /* The cap applies only to the resizing path: an already-huge account
     is still accepted when the feature is off. */
  err = fd_bpf_loader_v3_upgrade_sizing( 0, MAX_PERMITTED_DATA_LENGTH, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( len==MAX_PERMITTED_DATA_LENGTH );
}

static void
test_upgrade_sizing_balance_floor( void ) {
  /* With zero rent the required balance is floored at 1 lamport, not 0. */
  fd_rent_t rent = { .lamports_per_uint8_year=0UL, .exemption_threshold=0.0, .burn_percent=(uchar)0 };
  ulong     len  = 0UL;
  ulong     bal  = 0UL;

  FD_TEST( fd_rent_exempt_minimum_balance( &rent, SIZING_META+100UL )==0UL );

  int err = fd_bpf_loader_v3_upgrade_sizing( 1, 0UL, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( bal==1UL );

  err = fd_bpf_loader_v3_upgrade_sizing( 0, SIZING_META+100UL, 100UL, &rent, &len, &bal );
  FD_TEST( err==FD_EXECUTOR_INSTR_SUCCESS );
  FD_TEST( bal==1UL );
}

#define WRITE_HDR_SZ (16UL)

static ulong
build_write( uchar * buf,
             ulong   declared_len,
             ulong   present,
             ulong   trailing ) {
  FD_STORE( uint,  buf,      FD_BPF_INSTR_WRITE );
  FD_STORE( uint,  buf+4UL,  0U                 );
  FD_STORE( ulong, buf+8UL,  declared_len       );
  fd_memset( buf+WRITE_HDR_SZ,         42, present  );
  fd_memset( buf+WRITE_HDR_SZ+present,  7, trailing );
  return WRITE_HDR_SZ+present+trailing;
}

static void
test_decode_write( int unbound ) {
  static uchar buf[ FD_RUNTIME_CPI_MAX_INSTR_DATA_LEN+64UL ];
  fd_bpf_instruction_t instr[1];
  ulong max_legacy = FD_TXN_MTU_V0-WRITE_HDR_SZ;
  ulong max_cpi    = FD_RUNTIME_CPI_MAX_INSTR_DATA_LEN-WRITE_HDR_SZ;

  ulong sz = build_write( buf, 9UL, 9UL, 100UL );
  FD_TEST( !fd_bpf_instruction_decode( instr, buf, sz, unbound ) );
  FD_TEST( instr->discriminant==FD_BPF_INSTR_WRITE );
  FD_TEST( instr->inner.write.bytes_len==9UL );
  FD_TEST( instr->inner.write.bytes==buf+WRITE_HDR_SZ );

  sz = build_write( buf, max_legacy, max_legacy, 0UL );
  FD_TEST( !fd_bpf_instruction_decode( instr, buf, sz, unbound ) );
  FD_TEST( instr->inner.write.bytes_len==max_legacy );

  sz = build_write( buf, max_legacy, max_legacy, 64UL );
  FD_TEST( !fd_bpf_instruction_decode( instr, buf, sz, unbound ) );
  FD_TEST( instr->inner.write.bytes_len==max_legacy );

  sz = build_write( buf, max_legacy+1UL, max_legacy+1UL, 0UL );
  FD_TEST( fd_bpf_instruction_decode( instr, buf, sz, unbound )==(unbound ? 0 : -1) );
  if( unbound ) FD_TEST( instr->inner.write.bytes_len==max_legacy+1UL );

  sz = build_write( buf, max_cpi, max_cpi, 0UL );
  FD_TEST( fd_bpf_instruction_decode( instr, buf, sz, unbound )==(unbound ? 0 : -1) );
  if( unbound ) FD_TEST( instr->inner.write.bytes_len==max_cpi );

  sz = build_write( buf, 600UL, 512UL, 0UL );
  FD_TEST( fd_bpf_instruction_decode( instr, buf, sz, unbound )==-1 );

  sz = build_write( buf, ULONG_MAX, 512UL, 0UL );
  FD_TEST( fd_bpf_instruction_decode( instr, buf, sz, unbound )==-1 );

  sz = build_write( buf, max_cpi+1UL, max_cpi, 0UL );
  FD_TEST( fd_bpf_instruction_decode( instr, buf, sz, unbound )==-1 );
}

static void
test_decode_non_write( int unbound ) {
  static uchar buf[ FD_RUNTIME_CPI_MAX_INSTR_DATA_LEN ];
  fd_bpf_instruction_t instr[1];
  fd_memset( buf, 0xAB, sizeof(buf) );

  FD_STORE( uint,  buf,     FD_BPF_INSTR_DEPLOY_WITH_MAX_DATA_LEN );
  FD_STORE( ulong, buf+4UL, 12345UL );
  FD_TEST( !fd_bpf_instruction_decode( instr, buf, sizeof(buf), unbound ) );
  FD_TEST( instr->discriminant==FD_BPF_INSTR_DEPLOY_WITH_MAX_DATA_LEN );
  FD_TEST( instr->inner.deploy_with_max_data_len.max_data_len==12345UL );
  FD_TEST( fd_bpf_instruction_decode( instr, buf, 11UL, unbound )==-1 );

  FD_STORE( uint, buf, FD_BPF_INSTR_CLOSE );
  FD_TEST( !fd_bpf_instruction_decode( instr, buf, sizeof(buf), unbound ) );
  FD_TEST( instr->discriminant==FD_BPF_INSTR_CLOSE );

  FD_STORE( uint, buf, FD_BPF_INSTR_EXTEND_PROGRAM_CHECKED+1U );
  FD_TEST( fd_bpf_instruction_decode( instr, buf, sizeof(buf), unbound )==-1 );
  FD_TEST( fd_bpf_instruction_decode( instr, buf, 3UL,         unbound )==-1 );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>fd_shmem_cpu_cnt() ) cpu_idx = 0UL;

  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, "normal" );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 262144UL );
  ulong        numa_idx = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, fd_shmem_numa_idx( cpu_idx ) );

  ulong page_sz = fd_cstr_to_shmem_page_sz( _page_sz );
  FD_TEST( page_sz );

  fd_wksp_t * wksp = fd_wksp_new_anonymous( page_sz, page_cnt, fd_shmem_cpu_idx( numa_idx ), "wksp", 0UL );
  FD_TEST( wksp );

  test_deploy_v0_succeeds( wksp );
  test_deploy_v3_succeeds( wksp );
  test_deploy_v0_rejected_when_gated( wksp );
  test_deploy_static_syscalls( wksp );

  test_finalize_v0_feature_off( );
  test_finalize_v0_feature_on ( );
  test_finalize_v3_feature_off( );
  test_finalize_v3_feature_on ( );

  test_upgrade_sizing_feature_off();
  test_upgrade_sizing_feature_on();
  test_upgrade_sizing_max_len_boundary();
  test_upgrade_sizing_balance_floor();

  test_decode_write    ( 0 );
  test_decode_write    ( 1 );
  test_decode_non_write( 0 );
  test_decode_non_write( 1 );

  fd_wksp_delete_anonymous( wksp );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
