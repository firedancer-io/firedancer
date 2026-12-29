/* Unit tests for CPI semantics. */

#include "fd_vm_syscall.h"
#include "../test_vm_util.h"
#include "../../runtime/fd_system_ids.h"
#include "../../runtime/fd_pubkey_utils.h"
#include "../../runtime/fd_borrowed_account.h"
#include "../../runtime/context/fd_exec_instr_ctx.h"
#include "../../runtime/program/fd_native_cpi.h"
#include "../../runtime/tests/fd_svm_mini.h"
#include "../../runtime/tests/fd_svm_elfgen.h"
#include "../../../ballet/murmur3/fd_murmur3.h"
#include "../../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../../ballet/sbpf/fd_sbpf_opcodes.h"

#include <limits.h>

#define LAMPORTS    1000000UL
#define INIT_DLEN   8UL

/* ABI v1 per-account serialization layout:
   80-byte header + 8-byte data_len + data (8-aligned) + 10240 realloc + 8 rent_epoch */
#define ACCT_META_SZ       88UL
#define ACCT_DLEN_OFF      (ACCT_META_SZ - sizeof(ulong))
#define ACCT_SERIALIZED_SZ (ACCT_META_SZ + fd_ulong_align_up( INIT_DLEN, 8UL ) + 10240UL + 8UL)

#define HEAP_VA(off) (FD_VM_MEM_MAP_HEAP_REGION_START + (off))

#define MAX_CFG_ACCTS 8

static fd_pubkey_t const callee_program_pubkey = {{
  0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA, 0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,
  0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA, 0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA }};

static fd_pubkey_t const acct1_pubkey = {{
  0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11, 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,
  0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11, 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11 }};

/* acct2_pubkey is reserved for multi-account tests */
static fd_pubkey_t const acct2_pubkey = {{
  0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22, 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,
  0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22, 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22 }};

typedef struct {
  fd_pubkey_t const * pubkey;
  fd_pubkey_t const * owner;
  ulong               lamports;
  ulong               dlen;
  uchar               data_fill;
  uint                executable : 1;
} acct_spec_t;

typedef struct {
  uchar acct_idx;        /* index into cfg->accts[] */
  uchar is_signer  : 1;
  uchar is_writable: 1;  /* outer writability */
} outer_acct_spec_t;

/* signer_seed_group_t: one PDA signer group.  The CPI runtime derives a PDA
   from (seeds[0..num_seeds-1], caller_program_id) and grants signer privilege
   to any account whose pubkey matches. */
typedef struct {
  uchar num_seeds;          /* number of byte-slice seeds for this signer */
  uchar seed_lens[ 8 ];     /* up to 8 seeds, each up to 32 bytes */
  uchar seed_data[ 8 ][ 32 ];
} signer_seed_group_t;

typedef struct {
  uchar acct_idx;                /* index into cfg->accts[] */
  uchar omit             : 1;    /* skip this entry from account_infos */
  uchar bad_key          : 1;    /* corrupt key pointer check */
  uchar bad_owner        : 1;    /* corrupt owner pointer check */
  uchar bad_lamports     : 1;    /* corrupt lamports pointer check */
  uchar bad_data         : 1;    /* corrupt data pointer check */
  uchar dlen_override_set: 1;    /* if 1, write claimed_data_len_override; else write real dlen */
  ulong claimed_data_len_override;
} info_spec_t;

typedef struct cpi_test_cfg cpi_test_cfg_t;
typedef void (*pre_cpi_hook_t)( cpi_test_cfg_t const * cfg );

struct cpi_test_cfg {
  int is_deprecated;

  /* Callee program text (built via build_*_text helpers) */
  ulong text_buf[ 64 ];
  ulong text_sz;

  /* Accounts known to the env */
  acct_spec_t       accts[ MAX_CFG_ACCTS ]; ulong n_accts;

  /* Outer instruction's account list */
  outer_acct_spec_t outer[ MAX_CFG_ACCTS ]; ulong n_outer;

  /* CPI instruction account metas */
  info_spec_t       infos[ MAX_CFG_ACCTS ]; ulong n_infos;
  uchar             cpi_meta_writable[ MAX_CFG_ACCTS ];
  uchar             cpi_meta_signer  [ MAX_CFG_ACCTS ];

  /* Optional hook: mutate input_buf after env_build but before the CPI
     syscall.  NULL = no mutation. */
  pre_cpi_hook_t    pre_cpi_hook;

  /* PDA signer seed groups (signers_seeds argument).  n_signers=0 means no
     signer seeds (the default, equivalent to signers_seeds_len=0).  Each
     entry describes one PDA signer group; the runtime derives a PDA from
     (seed_data[0..num_seeds-1], caller_program_id) and grants signer
     privilege to matching accounts. */
  signer_seed_group_t signers[ 4 ];
  ulong               n_signers;

  /* Out: filled in by rust_cpi_build / c_cpi_build to expose the heap byte
     offset of the per-info data_len field that ref_to_len_in_vm reads/writes
     during update_caller_acc. */
  ulong               data_len_haddr_off[ MAX_CFG_ACCTS ];
};

static ulong
build_noop_text( ulong * buf ) {
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode = {.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg = 0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode = {.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

static ulong
build_set_data_len_text( ulong * buf, ulong acct_idx_in_input, ulong new_len ) {
  ulong dlen_off = 8UL + acct_idx_in_input * ACCT_SERIALIZED_SZ + ACCT_DLEN_OFF;
  FD_TEST( dlen_off <= SHRT_MAX );
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=(uint)new_len } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_STXDW},     .dst_reg=1, .src_reg=2, .offset=(short)dlen_off } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

static ulong
build_write_data_text( ulong * buf, ulong acct_idx_in_input, uchar pat, ulong cnt ) {
  ulong data_off = 8UL + acct_idx_in_input * ACCT_SERIALIZED_SZ + ACCT_META_SZ;
  FD_TEST( data_off + cnt <= SHRT_MAX );
  FD_TEST( cnt <= 16UL ); /* keep unrolled small */
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=pat } );
  for( ulong i=0UL; i<cnt; i++ ) {
    buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_STXB}, .dst_reg=1, .src_reg=2, .offset=(short)(data_off+i) } );
  }
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

static ulong
build_grow_then_write_text( ulong * buf, ulong acct_idx_in_input, ulong new_dlen, uchar pat, ulong cnt ) {
  ulong dlen_off = 8UL + acct_idx_in_input * ACCT_SERIALIZED_SZ + ACCT_DLEN_OFF;
  ulong data_off = 8UL + acct_idx_in_input * ACCT_SERIALIZED_SZ + ACCT_META_SZ;
  FD_TEST( data_off + cnt <= SHRT_MAX );
  FD_TEST( cnt <= 16UL );
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=(uint)new_dlen } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_STXDW},     .dst_reg=1, .src_reg=2, .offset=(short)dlen_off } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=pat } );
  for( ulong i=0UL; i<cnt; i++ ) {
    buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_STXB}, .dst_reg=1, .src_reg=2, .offset=(short)(data_off+i) } );
  }
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

/* Returns a non-zero error code from the callee.  Used for testing CPI
   error propagation. */
static ulong
build_error_return_text( ulong * buf, ulong err_code ) {
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0, .imm=(uint)err_code } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

#define ACCT_BUF_SZ (MAX_PERMITTED_DATA_INCREASE + 1024)

static uchar prog_data_buf[ 4096 ] __attribute__((aligned(8)));
static uchar acct_data_buf[ MAX_CFG_ACCTS ][ ACCT_BUF_SZ ] __attribute__((aligned(8)));

static void
init_entry_from_spec( fd_acc_t *          acc,
                      uchar *             data_buf,
                      ulong               data_buf_sz,
                      acct_spec_t const * spec ) {
  FD_TEST( data_buf_sz >= spec->dlen );
  memset( acc, 0, sizeof(*acc) );
  memcpy( acc->pubkey, spec->pubkey, sizeof(fd_pubkey_t) );
  memcpy( acc->owner,  spec->owner,  sizeof(fd_pubkey_t) );
  acc->lamports   = spec->lamports;
  acc->executable = (int)spec->executable;
  acc->data_len   = spec->dlen;
  acc->data       = data_buf;
  if( spec->dlen ) {
    memset( data_buf, spec->data_fill, spec->dlen );
  }
}

static fd_acc_t * g_acct_entries[ MAX_CFG_ACCTS ];

static void
env_build( fd_svm_mini_t *        mini,
           cpi_test_cfg_t const * cfg ) {
  FD_TEST( cfg->n_accts >= 1UL && cfg->n_accts <= MAX_CFG_ACCTS );

  fd_runtime_t * runtime = mini->runtime;
  fd_vm_t *      vm      = mini->vm;

  /* Build callee ELF */
  ulong elf_sz = fd_svm_elfgen_sz( cfg->text_sz, 0UL );
  static uchar elf_buf[ 4096 ];
  FD_TEST( elf_sz <= sizeof(elf_buf) );
  fd_svm_elfgen( elf_buf, elf_sz, (uchar const *)cfg->text_buf, cfg->text_sz, NULL, 0UL );

  /* Reset svm_mini */
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root_bank_idx = fd_svm_mini_reset( mini, params );
  fd_bank_t * bank = fd_svm_mini_bank( mini, root_bank_idx );

  fd_features_disable_all( &bank->f.features );
  bank->f.features.loosen_cpi_size_restriction = 0UL;

  /* Build txn_out: index 0 is the program; indices 1.. are the cfg accounts */
  static fd_txn_out_t txn_out[1];
  memset( txn_out, 0, sizeof(fd_txn_out_t) );
  ulong txn_acc_cnt = 1UL + cfg->n_accts;
  FD_TEST( txn_acc_cnt <= FD_TXN_ACCT_ADDR_MAX );
  txn_out->accounts.cnt = (ushort)txn_acc_cnt;
  fd_memset( txn_out->accounts.keys,    0, sizeof(fd_pubkey_t)*MAX_TX_ACCOUNT_LOCKS );
  fd_memset( runtime->accounts.account, 0, sizeof(fd_acc_t)*MAX_TX_ACCOUNT_LOCKS );
  for( ulong i=0UL; i<MAX_TX_ACCOUNT_LOCKS; i++ ) {
    txn_out->accounts.account[i] = &runtime->accounts.account[ i ];
  }

  /* Program account at index 0 */
  FD_TEST( sizeof(prog_data_buf) >= elf_sz );
  fd_acc_t * prog_entry = txn_out->accounts.account[0];
  memset( prog_entry, 0, sizeof(*prog_entry) );
  memcpy( prog_entry->pubkey, &callee_program_pubkey, sizeof(fd_pubkey_t) );
  memcpy( prog_entry->owner, &fd_solana_bpf_loader_program_id, sizeof(fd_pubkey_t) );
  prog_entry->executable = 1;
  prog_entry->lamports   = LAMPORTS;
  prog_entry->data_len   = elf_sz;
  prog_entry->data       = prog_data_buf;
  memcpy( prog_data_buf, elf_buf, elf_sz );
  memcpy( &txn_out->accounts.keys[0], &callee_program_pubkey, sizeof(fd_pubkey_t) );

  /* Data accounts at indices 1..n_accts */
  for( ulong i=0UL; i<cfg->n_accts; i++ ) {
    fd_acc_t * acc = txn_out->accounts.account[1UL+i];
    init_entry_from_spec( acc, acct_data_buf[i], sizeof(acct_data_buf[i]), &cfg->accts[i] );
    g_acct_entries[i] = acc;
    memcpy( &txn_out->accounts.keys[1UL+i], cfg->accts[i].pubkey, sizeof(fd_pubkey_t) );
  }
  for( ulong i=0UL; i<txn_acc_cnt; i++ ) {
    fd_svm_mini_put_account_rooted( mini, txn_out->accounts.account[i] );
  }
  /* Reset refcnts (stale from prior env_build invocation) */
  for( ulong i=0UL; i<txn_acc_cnt; i++ ) runtime->accounts.refcnt[i] = 0UL;

  ulong exec_bank_idx = fd_svm_mini_attach_child( mini, root_bank_idx, bank->f.slot + 1UL );
  bank = fd_svm_mini_bank( mini, exec_bank_idx );

  fd_instr_info_t * instr = &runtime->instr.trace[0];
  memset( instr, 0, sizeof(fd_instr_info_t) );
  instr->program_id = 0;
  ulong outer_acct_total = 1UL + cfg->n_outer;
  FD_TEST( outer_acct_total <= FD_TXN_INSTR_ACCT_MAX );
  instr->acct_cnt = (ushort)outer_acct_total;

  uchar acc_idx_seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};
  fd_instr_info_setup_instr_account( instr, acc_idx_seen, 0, 0, 0, 0, 0 );

  ulong start_lamp_lo = LAMPORTS;
  for( ulong i=0UL; i<cfg->n_outer; i++ ) {
    ushort outer_pos = (ushort)(1UL + i);
    /* txn_idx reflects the true txn position of this account (1 + acct_idx),
       enabling duplicate detection when two slots share the same acct_idx. */
    ushort txn_idx = (ushort)(1UL + cfg->outer[i].acct_idx);
    fd_instr_info_setup_instr_account( instr, acc_idx_seen,
        txn_idx, outer_pos, outer_pos,
        cfg->outer[i].is_writable,
        cfg->outer[i].is_signer );
    /* Only count unique accounts in lamport sum (skip duplicates). */
    if( !instr->is_duplicate[ outer_pos ] ) {
      start_lamp_lo += cfg->accts[ cfg->outer[i].acct_idx ].lamports;
    }
  }
  instr->starting_lamports_h = 0UL;
  instr->starting_lamports_l = start_lamp_lo;

  /* Instr exec ctx */
  fd_exec_instr_ctx_t * instr_ctx = &runtime->instr.stack[0];
  memset( instr_ctx, 0, sizeof(fd_exec_instr_ctx_t) );
  instr_ctx->instr   = instr;
  instr_ctx->runtime = runtime;
  instr_ctx->txn_out = txn_out;
  instr_ctx->bank    = bank;
  runtime->instr.stack_sz     = 1;
  runtime->instr.trace_length = 1UL;
  runtime->instr.current_idx  = 0;

  static fd_vm_acc_region_meta_t arm[ MAX_CFG_ACCTS + 1UL ];
  memset( arm, 0, sizeof(arm) );
  for( ulong i=0UL; i<cfg->n_outer; i++ ) {
    ulong block = i*ACCT_SERIALIZED_SZ;
    arm[ 1UL + i ].acc             = g_acct_entries[ cfg->outer[i].acct_idx ];
    arm[ 1UL + i ].touched           = &txn_out->accounts.touched[ 1UL + cfg->outer[i].acct_idx ];
    arm[ 1UL + i ].original_data_len = cfg->accts[ cfg->outer[i].acct_idx ].dlen;
    arm[ 1UL + i ].vm_addr           = FD_VM_MEM_MAP_INPUT_REGION_START + block;
    arm[ 1UL + i ].vm_key_addr       = FD_VM_MEM_MAP_INPUT_REGION_START + block + 8UL;
    arm[ 1UL + i ].vm_owner_addr     = FD_VM_MEM_MAP_INPUT_REGION_START + block + 40UL;
    arm[ 1UL + i ].vm_lamports_addr  = FD_VM_MEM_MAP_INPUT_REGION_START + block + 72UL;
    arm[ 1UL + i ].vm_data_addr      = FD_VM_MEM_MAP_INPUT_REGION_START + block + ACCT_META_SZ;
  }

  static uchar rodata[ 100 ];
  memset( rodata, 0, sizeof(rodata) );
  FD_TEST( fd_vm_init(
    vm, instr_ctx,
    FD_VM_HEAP_DEFAULT, FD_VM_COMPUTE_UNIT_LIMIT,
    rodata, sizeof(rodata),
    NULL, 0UL, 0UL, 0UL, 0UL, NULL,
    TEST_VM_DEFAULT_SBPF_VERSION,
    NULL, mini->sha256, NULL, 0U,
    arm, (uchar)cfg->is_deprecated,
    0, (ulong[ FD_VM_REG_CNT ]){ 0 }
  ) );

  fd_vm_mem_init_full( vm );
}

static uchar                input_buf [ 131072 ] __attribute__((aligned(16)));
static fd_vm_input_region_t input_regs[ MAX_CFG_ACCTS + 2 ];

/* Canonical-offset helpers: vaddrs for a given outer-instr account index `i`,
   matching the layout env_build wrote into acc_region_metas. */
static inline ulong canonical_key_vaddr     ( ulong i ) { return FD_VM_MEM_MAP_INPUT_REGION_START + i*ACCT_SERIALIZED_SZ +  8UL; }
static inline ulong canonical_owner_vaddr   ( ulong i ) { return FD_VM_MEM_MAP_INPUT_REGION_START + i*ACCT_SERIALIZED_SZ + 40UL; }
static inline ulong canonical_lamports_vaddr( ulong i ) { return FD_VM_MEM_MAP_INPUT_REGION_START + i*ACCT_SERIALIZED_SZ + 72UL; }
static inline ulong canonical_data_vaddr    ( ulong i ) { return FD_VM_MEM_MAP_INPUT_REGION_START + i*ACCT_SERIALIZED_SZ + ACCT_META_SZ; }

static inline ulong canonical_key_off     ( ulong i ) { return i*ACCT_SERIALIZED_SZ +  8UL; }
static inline ulong canonical_owner_off   ( ulong i ) { return i*ACCT_SERIALIZED_SZ + 40UL; }
static inline ulong canonical_lamports_off( ulong i ) { return i*ACCT_SERIALIZED_SZ + 72UL; }
static inline ulong canonical_dlen_off    ( ulong i ) { return i*ACCT_SERIALIZED_SZ + ACCT_DLEN_OFF; }
static inline ulong canonical_data_off    ( ulong i ) { return i*ACCT_SERIALIZED_SZ + ACCT_META_SZ; }

static void
setup_input_region_for_cfg( fd_vm_t * vm, cpi_test_cfg_t const * cfg ) {
  memset( input_buf, 0, sizeof(input_buf) );

  /* Per outer account, write the canonical pubkey/owner/lamports/dlen bytes
     into input_buf so the pointer-equality checks find consistent data. */
  for( ulong i=0UL; i<cfg->n_outer; i++ ) {
    acct_spec_t const * spec = &cfg->accts[ cfg->outer[i].acct_idx ];
    memcpy( input_buf + canonical_key_off  ( i ), spec->pubkey, 32 );
    memcpy( input_buf + canonical_owner_off( i ), spec->owner,  32 );
    *(ulong *)( input_buf + canonical_lamports_off( i ) ) = spec->lamports;
    /* dlen: use info override if the explicit flag is set, else the real dlen */
    ulong stored_len = spec->dlen;
    if( i < cfg->n_infos && cfg->infos[i].dlen_override_set ) {
      stored_len = cfg->infos[i].claimed_data_len_override;
    }
    *(ulong *)( input_buf + canonical_dlen_off( i ) ) = stored_len;
    /* data: copy the real bytes too so callee reads see them */
    if( spec->dlen ) {
      memset( input_buf + canonical_data_off( i ), spec->data_fill, spec->dlen );
    }
  }

  /* Initialize all region slots to the same backing buffer.  The runtime
     writes to input_mem_regions[ region_idx + 1 ] for per-account
     region updates; sharing the buffer is harmless because each slot has
     independent {region_sz, is_writable} fields. */
  for( ulong i=0UL; i<sizeof(input_regs)/sizeof(input_regs[0]); i++ ) {
    input_regs[i] = (fd_vm_input_region_t){
      .haddr                  = (ulong)input_buf,
      .region_sz              = (uint)sizeof(input_buf),
      .address_space_reserved = sizeof(input_buf),
      .is_writable            = 1,
    };
  }
  vm->input_mem_regions     = input_regs;
  vm->input_mem_regions_cnt = (uint)( sizeof(input_regs)/sizeof(input_regs[0]) );
  vm->region_haddr[4]       = (ulong)input_buf;
  vm->region_ld_sz[4]       = (uint)sizeof(input_buf);
  vm->region_st_sz[4]       = (uint)sizeof(input_buf);
}

/* -------------------------------------------------------------------------- *
 * Rust ABI CPI memory builder                                                *
 * -------------------------------------------------------------------------- */

static void
rust_cpi_build( fd_vm_t *              vm,
                cpi_test_cfg_t const * cfg,
                ulong *                out_instr_va,
                ulong *                out_acct_infos_va,
                ulong *                out_num_infos ) {
  ulong h = 0UL;

  /* Instruction header */
  fd_vm_rust_instruction_t * instr = (fd_vm_rust_instruction_t *)&vm->heap[h];
  *out_instr_va = HEAP_VA( h );
  h += sizeof(fd_vm_rust_instruction_t);

  /* Account metas (CPI side) */
  h = fd_ulong_align_up( h, 8UL );
  ulong metas_off = h;
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    fd_vm_rust_account_meta_t * m = (fd_vm_rust_account_meta_t *)&vm->heap[h];
    h += sizeof(fd_vm_rust_account_meta_t);
    memcpy( m->pubkey, cfg->accts[ cfg->infos[i].acct_idx ].pubkey, 32 );
    m->is_signer   = cfg->cpi_meta_signer  [i];
    m->is_writable = cfg->cpi_meta_writable[i];
  }

  /* Per-info: lamports box and data box live in the heap (the user-allocated
     Rc<RefCell<...>> structures), but their `addr` payloads point at the
     canonical input-region vaddrs.  Pubkey and owner addrs are direct
     pointers into the input region (no Rc wrapper). */
  h = fd_ulong_align_up( h, 8UL );
  ulong lb_off[ MAX_CFG_ACCTS ];
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    lb_off[i] = h;
    /* fd_vm_rc_refcell_ref_t = {strong, weak, borrow, addr}; payload (addr)
       lives at offset offsetof(fd_vm_rc_refcell_t, payload) = 24.  The macro
       LAMPORTS_VADDR reads `addr` at that payload offset. */
    *(fd_vm_rc_refcell_ref_t *)&vm->heap[h] = (fd_vm_rc_refcell_ref_t){
      .strong = 1,
      .addr   = canonical_lamports_vaddr( i ),
    };
    h += sizeof(fd_vm_rc_refcell_ref_t);
  }

  h = fd_ulong_align_up( h, 8UL );
  ulong db_off[ MAX_CFG_ACCTS ];
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    db_off[i] = h;
    /* If dlen_override_set, write the lie into the RefCell vec's len field —
       this is what ref_to_len_in_vm reads for the Rust ABI (data_len_vaddr =
       data_box_addr + 24 + 8 = the `len` field of fd_vm_rc_refcell_vec_t). */
    ulong dlen = cfg->accts[ cfg->infos[i].acct_idx ].dlen;
    if( cfg->infos[i].dlen_override_set ) dlen = cfg->infos[i].claimed_data_len_override;
    *(fd_vm_rc_refcell_vec_t *)&vm->heap[h] = (fd_vm_rc_refcell_vec_t){
      .strong = 1,
      .addr   = canonical_data_vaddr( i ),
      .len    = dlen,
    };
    /* Expose the heap offset of the `len` field for tests that need to
       inspect post-CPI. */
    ((cpi_test_cfg_t *)cfg)->data_len_haddr_off[i] = h + offsetof(fd_vm_rc_refcell_vec_t, len);
    h += sizeof(fd_vm_rc_refcell_vec_t);
  }

  /* Account infos array */
  h = fd_ulong_align_up( h, 8UL );
  *out_acct_infos_va = HEAP_VA( h );
  ulong included = 0UL;
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    if( cfg->infos[i].omit ) continue;
    fd_vm_rust_account_info_t * info = (fd_vm_rust_account_info_t *)&vm->heap[h];
    h += sizeof(fd_vm_rust_account_info_t);
    *info = (fd_vm_rust_account_info_t){
      .pubkey_addr       = canonical_key_vaddr  ( i ),
      .lamports_box_addr = HEAP_VA( lb_off[i] ),
      .data_box_addr     = HEAP_VA( db_off[i] ),
      .owner_addr        = canonical_owner_vaddr( i ),
      .is_signer         = cfg->cpi_meta_signer  [i],
      .is_writable       = cfg->cpi_meta_writable[i],
    };
    /* Pointer-corruption switches: nudge to a still-8-byte-aligned but
       wrong address.  +1 would break alignment on the Rc dereference and
       trigger a VM error before the equality check fires. */
    if( cfg->infos[i].bad_key      ) info->pubkey_addr       += 8UL;
    if( cfg->infos[i].bad_owner    ) info->owner_addr        += 8UL;
    if( cfg->infos[i].bad_lamports ) info->lamports_box_addr += 8UL;
    if( cfg->infos[i].bad_data     ) info->data_box_addr     += 8UL;
    included++;
  }
  *out_num_infos = included;

  instr->accounts = (fd_vm_rust_vec_t){ .addr = HEAP_VA( metas_off ), .cap = cfg->n_infos, .len = cfg->n_infos };
  ulong data_off = fd_ulong_align_up( h, 8UL );
  vm->heap[ data_off ] = 0;
  instr->data     = (fd_vm_rust_vec_t){ .addr = HEAP_VA( data_off ), .cap = 1, .len = 1 };
  memcpy( instr->pubkey, callee_program_pubkey.uc, 32 );

  setup_input_region_for_cfg( vm, cfg );
}

/* -------------------------------------------------------------------------- *
 * C ABI CPI memory builder                                                   *
 * -------------------------------------------------------------------------- */

static void
c_cpi_build( fd_vm_t *              vm,
             cpi_test_cfg_t const * cfg,
             ulong *                out_instr_va,
             ulong *                out_acct_infos_va,
             ulong *                out_num_infos ) {
  ulong h = 0UL;

  fd_vm_c_instruction_t * instr = (fd_vm_c_instruction_t *)&vm->heap[h];
  *out_instr_va = HEAP_VA( h );
  h += sizeof(fd_vm_c_instruction_t);

  h = fd_ulong_align_up( h, 8UL );
  ulong metas_off = h;
  ulong meta_pubkey_off[ MAX_CFG_ACCTS ];
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    fd_vm_c_account_meta_t * m = (fd_vm_c_account_meta_t *)&vm->heap[h];
    h += sizeof(fd_vm_c_account_meta_t);
    /* For C ABI we still need a pubkey to point at */
    meta_pubkey_off[i] = 0UL; /* filled in below */
    (void)m;
  }

  h = fd_ulong_align_up( h, 8UL );
  ulong prog_off = h;
  memcpy( &vm->heap[h], callee_program_pubkey.uc, 32 ); h += 32;

  /* Fill in the meta pubkey_addr to point at the canonical input-region
     pubkey vaddr (same as the pointer check expects). */
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    fd_vm_c_account_meta_t * m = (fd_vm_c_account_meta_t *)( vm->heap + metas_off
        + i*sizeof(fd_vm_c_account_meta_t) );
    m->pubkey_addr = canonical_key_vaddr( i );
    m->is_signer   = cfg->cpi_meta_signer  [i];
    m->is_writable = cfg->cpi_meta_writable[i];
    meta_pubkey_off[i] = 0UL; (void)meta_pubkey_off;
  }
  (void)meta_pubkey_off;

  /* Account infos array.  All field addrs point into the canonical input-region
     layout (matching env_build's acc_region_metas). */
  h = fd_ulong_align_up( h, 8UL );
  *out_acct_infos_va = HEAP_VA( h );
  ulong included = 0UL;
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    if( cfg->infos[i].omit ) continue;
    fd_vm_c_account_info_t * info = (fd_vm_c_account_info_t *)&vm->heap[h];
    /* Expose the heap offset of the data_sz field for tests that need to
       inspect post-CPI. */
    ((cpi_test_cfg_t *)cfg)->data_len_haddr_off[i] = h + offsetof(fd_vm_c_account_info_t, data_sz);
    h += sizeof(fd_vm_c_account_info_t);
    /* If dlen_override_set, write the lie into info->data_sz — this is what
       ref_to_len_in_vm reads for the C ABI (data_len_vaddr resolves to the
       vaddr of info->data_sz). */
    ulong dlen = cfg->accts[ cfg->infos[i].acct_idx ].dlen;
    if( cfg->infos[i].dlen_override_set ) dlen = cfg->infos[i].claimed_data_len_override;
    *info = (fd_vm_c_account_info_t){
      .pubkey_addr   = canonical_key_vaddr     ( i ),
      .lamports_addr = canonical_lamports_vaddr( i ),
      .data_sz       = dlen,
      .data_addr     = canonical_data_vaddr    ( i ),
      .owner_addr    = canonical_owner_vaddr   ( i ),
      .is_signer     = cfg->cpi_meta_signer  [i],
      .is_writable   = cfg->cpi_meta_writable[i],
    };
    /* +8 (still aligned, but wrong) — see Rust ABI counterpart for rationale. */
    if( cfg->infos[i].bad_key      ) info->pubkey_addr   += 8UL;
    if( cfg->infos[i].bad_owner    ) info->owner_addr    += 8UL;
    if( cfg->infos[i].bad_lamports ) info->lamports_addr += 8UL;
    if( cfg->infos[i].bad_data     ) info->data_addr     += 8UL;
    included++;
  }
  *out_num_infos = included;

  instr->program_id_addr = HEAP_VA( prog_off );
  instr->accounts_addr   = HEAP_VA( metas_off );
  instr->accounts_len    = cfg->n_infos;
  ulong data_off = fd_ulong_align_up( h, 8UL );
  vm->heap[ data_off ] = 0;
  instr->data_addr       = HEAP_VA( data_off );
  instr->data_len        = 1UL;

  setup_input_region_for_cfg( vm, cfg );
}

/* -------------------------------------------------------------------------- *
 * Test runners                                                               *
 * -------------------------------------------------------------------------- */

typedef int (* cpi_syscall_fn_t)( void *, ulong, ulong, ulong, ulong, ulong );

/* build_signers_in_heap: lay out the signers_seeds argument in vm->heap
   starting at `*h_inout` (heap byte offset), and return the vm vaddr of
   the outer slice.  Returns 0 if n_signers==0 (no signers).

   Memory layout (all 8-byte aligned):

     outer_array[n_signers]    : fd_vm_vec_t  — outer level
     per_signer[i][num_seeds]  : fd_vm_vec_t  — mid level (seeds list)
     seed_bytes[i][j][len]     : uchar[]      — leaf level (actual bytes)

   The signers_seeds_va argument to the CPI syscall must point at the outer
   array and signers_seeds_cnt = n_signers. */
static ulong
build_signers_in_heap( fd_vm_t *              vm,
                       cpi_test_cfg_t const * cfg,
                       ulong *                h_inout,
                       ulong *                out_cnt ) {
  *out_cnt = cfg->n_signers;
  if( cfg->n_signers == 0UL ) return 0UL;

  ulong h = *h_inout;
  h = fd_ulong_align_up( h, 8UL );

  /* Allocate the outer slice (n_signers fd_vm_vec_t entries). */
  ulong outer_off = h;
  h += cfg->n_signers * FD_VM_VEC_SIZE;

  /* For each signer group, allocate its per-seed slice and then each seed. */
  for( ulong i=0UL; i<cfg->n_signers; i++ ) {
    signer_seed_group_t const * sg = &cfg->signers[i];
    h = fd_ulong_align_up( h, 8UL );
    ulong mid_off = h;
    h += sg->num_seeds * FD_VM_VEC_SIZE;

    /* Fill in the outer entry: addr = mid slice vaddr, len = num_seeds. */
    fd_vm_vec_t * outer = (fd_vm_vec_t *)( vm->heap + outer_off + i*FD_VM_VEC_SIZE );
    outer->addr = HEAP_VA( mid_off );
    outer->len  = sg->num_seeds;

    /* Allocate and fill each seed's bytes, fill in the mid entry. */
    for( ulong j=0UL; j<sg->num_seeds; j++ ) {
      h = fd_ulong_align_up( h, 1UL );
      ulong seed_off = h;
      ulong seed_len = sg->seed_lens[j];
      memcpy( vm->heap + seed_off, sg->seed_data[j], seed_len );
      h += seed_len;

      fd_vm_vec_t * mid = (fd_vm_vec_t *)( vm->heap + mid_off + j*FD_VM_VEC_SIZE );
      mid->addr = HEAP_VA( seed_off );
      mid->len  = seed_len;
    }
  }

  *h_inout = h;
  return HEAP_VA( outer_off );
}

static int
run_one( fd_svm_mini_t *  mini,
         cpi_test_cfg_t * cfg,
         int              rust_abi ) {
  env_build( mini, cfg );

  ulong instr_va, infos_va, n_infos;
  if( rust_abi ) rust_cpi_build( mini->vm, cfg, &instr_va, &infos_va, &n_infos );
  else           c_cpi_build   ( mini->vm, cfg, &instr_va, &infos_va, &n_infos );

  fd_vm_t * vm      = mini->vm;
  ulong signers_h   = 4096UL;
  ulong signers_cnt = 0UL;
  ulong signers_va  = build_signers_in_heap( vm, cfg, &signers_h, &signers_cnt );

  if( cfg->pre_cpi_hook ) cfg->pre_cpi_hook( cfg );

  cpi_syscall_fn_t fn = rust_abi ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
  return fn( mini->vm, instr_va, infos_va, n_infos, signers_va, signers_cnt );
}

static fd_vm_v2_account_meta_t * g_v2_metas;

static ulong
v2_cpi_build( fd_vm_t *              vm,
              cpi_test_cfg_t const * cfg ) {
  ulong h = 0UL;

  fd_vm_c_instruction_t * instr = (fd_vm_c_instruction_t *)&vm->heap[h];
  h += sizeof(fd_vm_c_instruction_t);

  ulong metas_off = h;
  g_v2_metas = (fd_vm_v2_account_meta_t *)&vm->heap[h];
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    g_v2_metas[i] = (fd_vm_v2_account_meta_t){
      .account_index = (ushort)( 1UL + i ),
      .is_writable   = cfg->cpi_meta_writable[i],
      .is_signer     = cfg->cpi_meta_signer  [i],
    };
    h += sizeof(fd_vm_v2_account_meta_t);
  }

  h = fd_ulong_align_up( h, 8UL );
  ulong prog_off = h;
  memcpy( &vm->heap[h], callee_program_pubkey.uc, 32 ); h += 32;

  ulong data_off = h;
  vm->heap[ data_off ] = 0;

  instr->program_id_addr = HEAP_VA( prog_off );
  instr->accounts_addr   = HEAP_VA( metas_off );
  instr->accounts_len    = cfg->n_infos;
  instr->data_addr       = HEAP_VA( data_off );
  instr->data_len        = 1UL;

  setup_input_region_for_cfg( vm, cfg );
  return HEAP_VA( 0UL );
}

typedef void (* v2_mut_fn_t)( fd_vm_t * vm );

static int
run_one_v2( fd_svm_mini_t *  mini,
            cpi_test_cfg_t * cfg,
            v2_mut_fn_t      mut ) {
  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;

  ulong instr_va    = v2_cpi_build( vm, cfg );
  ulong signers_h   = 4096UL;
  ulong signers_cnt = 0UL;
  ulong signers_va  = build_signers_in_heap( vm, cfg, &signers_h, &signers_cnt );

  if( cfg->pre_cpi_hook ) cfg->pre_cpi_hook( cfg );
  if( mut ) mut( vm );

  return fd_vm_syscall_sol_invoke_signed_v2( vm, instr_va, signers_va, signers_cnt, 0UL, 0UL );
}

static void
run_matrix( fd_svm_mini_t *  mini,
            cpi_test_cfg_t * cfg,
            char const *     name,
            int              expected_err[2][2] ) {
  int has_v2 = 1;
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    info_spec_t const * info = &cfg->infos[i];
    if( info->omit | info->bad_key | info->bad_owner | info->bad_lamports | info->bad_data ) has_v2 = 0;
  }
  for( int dep=0; dep<(2*has_v2); dep++ ) {
    cfg->is_deprecated = dep;
    int want = dep ? FD_VM_SYSCALL_ERR_SEGFAULT : expected_err[0][1];
    int got  = run_one_v2( mini, cfg, NULL );
    if( FD_UNLIKELY( got!=want ) ) FD_LOG_ERR(( "%s: dep=%d abi=v2 expected=%d got=%d", name, dep, want, got ));
  }

  for( int dep=0; dep<2; dep++ ) {
    for( int abi=0; abi<2; abi++ ) {
      cfg->is_deprecated = dep;
      int want = expected_err[dep][abi];
      int got = run_one( mini, cfg, /*rust_abi=*/!abi );
      if( FD_UNLIKELY( got != want ) ) {
        fd_txn_out_t * txo = mini->vm->instr_ctx->txn_out;
        FD_LOG_ERR(( "%s: dep=%d abi=%s expected=%d got=%d "
                     "(txn.err.exec_err=%d idx=%u)",
                     name, dep, abi==0 ? "rust" : "c", want, got,
                     txo->err.exec_err, txo->err.exec_err_idx ));
      }
    }
  }
}

/* Fill expected_err[2][2] with a single value across every cell. */
static void
expect_all( int e[2][2], int err ) {
  for( int d=0; d<2; d++ ) for( int a=0; a<2; a++ )
    e[d][a] = err;
}

/* Initialize a single-account writable cfg: one acct (acct1, owned by callee
   program, INIT_DLEN), one outer slot (writable), one CPI info, CPI writable.
   Tests start from this and override what they need. */
static void
simple_writable_cfg( cpi_test_cfg_t * cfg ) {
  memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  cfg->n_accts = 1;
  cfg->accts[0] = (acct_spec_t){
    .pubkey = &acct1_pubkey, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN };
  cfg->n_outer = 1;
  cfg->outer[0] = (outer_acct_spec_t){ .acct_idx=0, .is_writable=1 };
  cfg->n_infos = 1;
  cfg->infos[0] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[0] = 1;
}

/* Pre-CPI hooks: run after env_build / setup_input_region but before the CPI
   syscall fires.  Use to mutate the serialized input region (lamports, owner,
   data_len) so that update_callee_acc sees the mutated values. */

static void
hook_lamports_plus1000( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = LAMPORTS + 1000UL;
}

static void
hook_owner_system_program( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  memcpy( input_buf + canonical_owner_off( 0UL ),
          fd_solana_system_program_id.uc, 32 );
}

static void
hook_owner_same( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  memcpy( input_buf + canonical_owner_off( 0UL ),
          callee_program_pubkey.uc, 32 );
}

static void
hook_dlen_to_100( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) = 100UL;
}

static void
hook_lamports_uint64_max( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = ULONG_MAX;
}

static void
hook_lamports_zero( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = 0UL;
}

/* Mutates BOTH lamports (LAMPORTS+500) and owner (system program). */
static void
hook_lamports_and_owner( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = LAMPORTS + 500UL;
  memcpy( input_buf + canonical_owner_off( 0UL ),
          fd_solana_system_program_id.uc, 32 );
}

static void
hook_lamports_plus777( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = LAMPORTS + 777UL;
}

/* Extra pubkeys for multi-account tests (acct3..acct7, alt owner). */
static fd_pubkey_t const acct3_pubkey = {{
  0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33, 0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,
  0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33, 0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33 }};
static fd_pubkey_t const acct4_pubkey = {{
  0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44, 0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,
  0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44, 0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44 }};
static fd_pubkey_t const acct5_pubkey = {{
  0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55, 0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,
  0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55, 0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55 }};
static fd_pubkey_t const acct6_pubkey = {{
  0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66, 0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
  0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66, 0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66 }};
static fd_pubkey_t const acct7_pubkey = {{
  0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77, 0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77,
  0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77, 0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77 }};

static fd_pubkey_t const acct1_alt_owner = {{
  0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC, 0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,
  0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC, 0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC }};

static void
hook_owner_alt( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  memcpy( input_buf + canonical_owner_off( 0UL ), acct1_alt_owner.uc, 32 );
}

/* build_burn_cus_text: callee that issues `n_movs` MOV64_IMM then EXIT.
   Each MOV consumes 1 CU under the canonical sBPF model. */
static ulong
build_burn_cus_text( ulong * buf, ulong n_movs ) {
  if( n_movs > 60UL ) n_movs = 60UL;  /* text_buf cap */
  ulong ic = 0UL;
  for( ulong i=0UL; i<n_movs; i++ ) {
    buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){
      .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=(uint)i } );
  }
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){
    .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

/* Find the smallest bump such that PDA(callee_program, [seed, bump]) is
   off-curve.  Iterates bump 255..1 and writes the result into *out_pda. */
static void
find_pda_two_seeds( uchar const * seed, ulong seed_len, fd_pubkey_t * out_pda, uchar * out_bump ) {
  uchar bump = 0;
  uchar const * sa[2] = { seed, &bump };
  ulong         sl[2] = { seed_len, 1UL };
  uint custom_err = UINT_MAX;
  for( ulong i=0UL; i<255UL; i++ ) {
    bump = (uchar)(255UL - i);
    sa[1] = &bump;
    int rc = fd_pubkey_derive_pda( &callee_program_pubkey, 2UL, sa, sl,
                                   NULL, out_pda, &custom_err );
    if( rc == FD_PUBKEY_SUCCESS ) { *out_bump = bump; return; }
    if( custom_err != FD_PUBKEY_ERR_INVALID_SEEDS ) {
      FD_LOG_ERR(( "find_pda: derive error %d custom=%u", rc, custom_err ));
    }
  }
  FD_LOG_ERR(( "find_pda: failed to find off-curve PDA" ));
}

/* -------------------------------------------------------------------------- *
 * ===== Privilege checks =====                                               *
 * -------------------------------------------------------------------------- */

static void
test_escalation_writable( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->outer[0].is_writable = 0;  /* outer readonly, CPI tries writable -> escalation */

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION );
  run_matrix( mini, cfg, "test_escalation_writable", e );
}

static void
test_signer_demotion( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->outer[0].is_signer = 1;
  /* CPI signer stays 0: legitimate demotion */

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_signer_demotion", e );
}

static void
test_cpi_demotion_input_region_not_clobbered( fd_svm_mini_t * mini ) {
  /* Outer-writable, CPI-readonly (legitimate demotion).  Smoke check that
     the exit-side data update gate is correctly off (per the bug-fix). */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].data_fill = 0xAA;
  cfg->cpi_meta_writable[0] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_cpi_demotion_input_region_not_clobbered", e );
}

static void
test_missing_account( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->infos[0].omit = 1;  /* excluded from the user-facing account_infos */

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_MISSING_ACC );
  run_matrix( mini, cfg, "test_missing_account", e );
}

static void
test_duplicate_accounts( fd_svm_mini_t * mini ) {
  /* Two outer slots and two CPI infos at the same acct_idx; OR-merge of
     duplicate slots gives effective writability=1. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=0, .is_writable=1 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[1] = 1;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_duplicate_accounts", e );
}

static void
test_executable_account( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_accts = 2;
  cfg->accts[1] = (acct_spec_t){
    .pubkey = &acct2_pubkey, .owner = &fd_solana_bpf_loader_program_id,
    .lamports = LAMPORTS, .dlen = INIT_DLEN, .executable = 1 };
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=1, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=1 };
  cfg->cpi_meta_writable[1] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_executable_account", e );
}

static void
test_cpi_dup_writable_or_merge( fd_svm_mini_t * mini ) {
  /* Two slots at same pubkey, one writable one readonly.  OR-merge to writable. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=0, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[1] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_cpi_dup_writable_or_merge", e );
}

static void
test_cpi_dup_signer_or_merge( fd_svm_mini_t * mini ) {
  /* Two slots at same pubkey, signer OR-merge.  Outer signer=1 so no escalation. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->cpi_meta_signer[0]   = 1;
  cfg->outer[0].is_writable = 0;
  cfg->outer[0].is_signer   = 1;
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=0, .is_signer=1, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[1] = 0;
  cfg->cpi_meta_signer  [1] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_cpi_dup_signer_or_merge", e );
}

static void
test_empty_data_account( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].dlen = 0UL;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_empty_data_account", e );
}

static void
test_max_data_length( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].dlen      = 1024UL;
  cfg->accts[0].data_fill = 0x55;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_max_data_length", e );
}

static void
test_zero_account_cpi( fd_svm_mini_t * mini ) {
  /* env_build needs n_accts>=1; just don't reference it from outer/infos. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_outer = 0;
  cfg->n_infos = 0;
  cfg->cpi_meta_writable[0] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_zero_account_cpi", e );
}

static void
test_zero_data_cpi( fd_svm_mini_t * mini ) {
  /* data_len=0 is the default in both ABI builders. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_zero_data_cpi", e );
}

/* Pubkey set used by tests 45 and 88 (7 distinct accounts at the harness cap). */
static fd_pubkey_t const * const seven_pks[7] = {
  &acct1_pubkey, &acct2_pubkey,
  &acct3_pubkey, &acct4_pubkey, &acct5_pubkey, &acct6_pubkey, &acct7_pubkey };

static void
test_max_instruction_accounts_at_limit( fd_svm_mini_t * mini ) {
  /* 7 distinct writable accounts -- at MAX_CFG_ACCTS-1 (the framework cap). */
  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  ulong const N = 7UL;
  FD_TEST( N+1 <= MAX_CFG_ACCTS );
  cfg->n_accts = N; cfg->n_outer = N; cfg->n_infos = N;
  for( ulong i=0UL; i<N; i++ ) {
    cfg->accts[i] = (acct_spec_t){
      .pubkey = seven_pks[i], .owner = &callee_program_pubkey,
      .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = (uchar)(0xA0|(uchar)i) };
    cfg->outer[i] = (outer_acct_spec_t){ .acct_idx=(uchar)i, .is_writable=1 };
    cfg->infos[i] = (info_spec_t){ .acct_idx=(uchar)i };
    cfg->cpi_meta_writable[i] = 1;
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_max_instruction_accounts_at_limit", e );
}

static void
test_exceed_max_account_infos( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, 256UL, 0UL, 0UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNT_INFOS_EXCEEDED );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, 256UL, 0UL, 0UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNT_INFOS_EXCEEDED );
}

static void
test_account_infos_at_max_limit( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  ulong const N = 7UL;
  cfg->n_accts = N; cfg->n_outer = N; cfg->n_infos = N;
  for( ulong i=0UL; i<N; i++ ) {
    cfg->accts[i] = (acct_spec_t){
      .pubkey = seven_pks[i], .owner = &callee_program_pubkey,
      .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = (uchar)(0xB0|(uchar)i) };
    cfg->outer[i] = (outer_acct_spec_t){ .acct_idx=(uchar)i, .is_writable=1 };
    cfg->infos[i] = (info_spec_t){ .acct_idx=(uchar)i };
    cfg->cpi_meta_writable[i] = 1;
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_account_infos_at_max_limit", e );
}

static void
test_exceed_max_instruction_accounts( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ((fd_vm_rust_instruction_t *)vm->heap)->accounts.len = 256UL;
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNTS_EXCEEDED );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ((fd_vm_c_instruction_t *)vm->heap)->accounts_len = 256UL;
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNTS_EXCEEDED );
}

static void
test_carrier_overflow_max_instruction_accounts( fd_svm_mini_t * mini ) {
  ulong const N = MAX_CFG_ACCTS - 1UL;
  static fd_pubkey_t extra_pks[ MAX_CFG_ACCTS - 1UL ];
  for( ulong i=0UL; i<N; i++ ) memset( &extra_pks[i], 0x30 + (uchar)i, sizeof(fd_pubkey_t) );

  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  cfg->n_accts = N; cfg->n_outer = N; cfg->n_infos = N;
  for( ulong i=0UL; i<N; i++ ) {
    cfg->accts[i] = (acct_spec_t){
      .pubkey = &extra_pks[i], .owner = &callee_program_pubkey,
      .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = (uchar)(0xA0 + i) };
    cfg->outer[i] = (outer_acct_spec_t){ .acct_idx=(uchar)i, .is_writable=1 };
    cfg->infos[i] = (info_spec_t){ .acct_idx=(uchar)i };
    cfg->cpi_meta_writable[i] = 1;
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_carrier_overflow_max_instruction_accounts", e );
}

static void
test_mixed_carrier( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].data_fill = 0x11;
  cfg->n_accts = 2;
  cfg->accts[1] = (acct_spec_t){
    .pubkey = &acct2_pubkey, .owner = &fd_solana_bpf_loader_program_id,
    .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = 0x22, .executable = 1 };
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=1, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=1 };
  cfg->cpi_meta_writable[1] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_mixed_carrier", e );
}

static void
test_bad_owner_addr( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->infos[0].bad_owner = 1;

  int e[2][2];
  expect_all( e, FD_VM_SYSCALL_ERR_INVALID_POINTER );
  run_matrix( mini, cfg, "test_bad_owner_addr", e );
}

static void
test_bad_lamports_addr( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->infos[0].bad_lamports = 1;

  int e[2][2];
  expect_all( e, FD_VM_SYSCALL_ERR_INVALID_POINTER );
  run_matrix( mini, cfg, "test_bad_lamports_addr", e );
}

static void
test_bad_data_addr( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->infos[0].bad_data = 1;

  int e[2][2];
  expect_all( e, FD_VM_SYSCALL_ERR_INVALID_POINTER );
  run_matrix( mini, cfg, "test_bad_data_addr", e );
}

static void
test_account_infos_array_in_input_region( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int dep=0; dep<2; dep++ ) {
    for( int abi=0; abi<2; abi++ ) {
      cfg->is_deprecated=dep;
      env_build( mini, cfg );
      fd_vm_t * vm = mini->vm;

      ulong instr_va, dummy_infos, n_infos;
      if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &dummy_infos, &n_infos );
      else         c_cpi_build   ( vm, cfg, &instr_va, &dummy_infos, &n_infos );

      ulong infos_va = FD_VM_MEM_MAP_INPUT_REGION_START;
      cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
      int got = fn( vm, instr_va, infos_va, 1UL, 0UL, 0UL );

      FD_TEST( got == FD_VM_SYSCALL_ERR_INVALID_POINTER );
    }
  }
}

static void
test_account_info_struct_in_input_region( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int dep=0; dep<2; dep++ ) {
    cfg->is_deprecated=dep;
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;

    ulong instr_va, infos_va, n_infos;
    rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );

    fd_vm_rust_account_info_t * info = (fd_vm_rust_account_info_t *)( vm->heap + (infos_va - HEAP_VA(0)) );
    info->lamports_box_addr = FD_VM_MEM_MAP_INPUT_REGION_START;

    int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, 1UL, 0UL, 0UL );
    FD_TEST( got == FD_VM_SYSCALL_ERR_INVALID_POINTER );
  }
}

static void
test_data_refcell_vec_in_input_region( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int dep=0; dep<2; dep++ ) {
    cfg->is_deprecated=dep;
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;

    ulong instr_va, infos_va, n_infos;
    rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );

    fd_vm_rust_account_info_t * info = (fd_vm_rust_account_info_t *)( vm->heap + (infos_va - HEAP_VA(0)) );
    info->data_box_addr = FD_VM_MEM_MAP_INPUT_REGION_START;

    int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, 1UL, 0UL, 0UL );
    FD_TEST( got == FD_VM_SYSCALL_ERR_INVALID_POINTER );
  }
}

static void
test_data_in_rodata( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int dep=0; dep<2; dep++ ) {
    for( int abi=0; abi<2; abi++ ) {
      cfg->is_deprecated=dep;
      env_build( mini, cfg );
      fd_vm_t * vm = mini->vm;

      ulong instr_va, infos_va, n_infos;
      if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
      else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

      if( abi==0 ) {
        fd_vm_rust_account_info_t * info = (fd_vm_rust_account_info_t *)( vm->heap + (infos_va - HEAP_VA(0)) );
        fd_vm_rc_refcell_vec_t * vec = (fd_vm_rc_refcell_vec_t *)( vm->heap + (info->data_box_addr - HEAP_VA(0)) );
        vec->addr = FD_VM_MEM_MAP_RODATA_REGION_START;
      } else {
        fd_vm_c_account_info_t * info = (fd_vm_c_account_info_t *)( vm->heap + (infos_va - HEAP_VA(0)) );
        info->data_addr = FD_VM_MEM_MAP_RODATA_REGION_START;
      }

      cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
      int got = fn( vm, instr_va, infos_va, 1UL, 0UL, 0UL );
      FD_TEST( got == FD_VM_SYSCALL_ERR_INVALID_POINTER );
    }
  }
}

static void
test_length_grow_propagation( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 100UL );
  cfg->accts[0].data_fill = 0xAA;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 100UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 100UL );

  /* Deprecated: address_space_reserved = orig_data_len = 8; post=100 -> INVALID_REALLOC. */
  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_length_grow_propagation", e );
}

static void
test_length_shrink_propagation( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 4UL );
  cfg->accts[0].dlen      = 16UL;
  cfg->accts[0].data_fill = 0xBB;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 4UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 4UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_length_shrink_propagation", e );
}

static void
test_lamports_change( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_plus1000;

  /* set_lamports succeeds, then fd_instr_stack_push detects lamport sum
     imbalance (no balancing subtract) -> UNBALANCED_INSTR. */
  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == LAMPORTS + 1000UL );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_lamports_change", e );
}

static void
test_owner_change( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_system_program;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( !memcmp( g_acct_entries[0]->owner, fd_solana_system_program_id.uc, 32 ) );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_change", e );
}

static void
test_region_size_update( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 100UL );

  for( int dep=0; dep<2; dep++ ) {
    for( int abi=0; abi<2; abi++ ) {
      cfg->is_deprecated=dep;
      int err = run_one( mini, cfg, /*rust_abi=*/!abi );
      if( dep ) {
        FD_TEST( err == FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
        continue;
      }
      FD_TEST( err == FD_VM_SUCCESS );
      FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 100UL );
    }
  }
}

static void
test_region_size_shrink( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 16UL );
  cfg->accts[0].dlen      = 64UL;
  cfg->accts[0].data_fill = 0xCC;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 16UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 16UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_region_size_shrink", e );
}

static void
test_region_size_unchanged_when_callee_no_modify( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].dlen      = 32UL;
  cfg->accts[0].data_fill = 0x55;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 32UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 32UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_region_size_unchanged_when_callee_no_modify", e );
}

static void
test_lamports_noop( fd_svm_mini_t * mini ) {
  /* No hook: lamports already match -> early-out in update_callee_acc. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_lamports_noop", e );
}

static void
test_owner_noop( fd_svm_mini_t * mini ) {
  /* Hook writes the SAME owner -> memcmp at cpi_common.c:215 skips set_owner. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_same;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_noop", e );
}

static void
test_data_noop( fd_svm_mini_t * mini ) {
  /* Data bytes match (both zero) -> set_data_from_slice no-change path. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_data_noop", e );
}

static void
test_lamports_change_readonly( fd_svm_mini_t * mini ) {
  /* update_callee_acc borrows under OUTER instr_ctx (outer-writable), so
     set_lamports succeeds; lamport conservation then trips UNBALANCED_INSTR. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->pre_cpi_hook = hook_lamports_plus1000;

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_lamports_change_readonly", e );
}

static void
test_owner_change_readonly( fd_svm_mini_t * mini ) {
  /* Same as test_lamports_change_readonly but no lamport delta -> SUCCESS. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->pre_cpi_hook = hook_owner_system_program;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_change_readonly", e );
}

static void
test_owner_change_to_system_program( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_system_program;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_change_to_system_program", e );
}

static void
test_lamports_uint64_max( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_uint64_max;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == ULONG_MAX );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_lamports_uint64_max", e );
}

static void
test_lamports_drain_to_zero( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_zero;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == 0UL );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_lamports_drain_to_zero", e );
}

static void
test_multi_field_update_in_cpi( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_and_owner;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == LAMPORTS + 500UL );
  FD_TEST( !memcmp( g_acct_entries[0]->owner, fd_solana_system_program_id.uc, 32 ) );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_multi_field_update_in_cpi", e );
}

static void
test_owner_change_last_ordering( fd_svm_mini_t * mini ) {
  /* New owner must differ from callee_program_pubkey to keep the executor
     lookup (which keys on callee at txn idx 0) intact. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_alt;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( !memcmp( g_acct_entries[0]->owner, acct1_alt_owner.uc, 32 ) );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_change_last_ordering", e );
}

/* The executable byte is NOT a field copied by update_callee_acc (which only
   propagates lamports, owner, data).  Smoke-asserts the carrier never carries it. */
static void
test_executable_flag_immutable_via_cpi( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->executable == 0 );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_executable_flag_immutable_via_cpi", e );
}

static void
test_caller_view_propagated_via_update_callee_acc( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_plus777;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == LAMPORTS + 777UL );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_caller_view_propagated_via_update_callee_acc", e );
}

static void
test_realloc_cap_exact_boundary( fd_svm_mini_t * mini ) {
  ulong const EXACT = INIT_DLEN + MAX_PERMITTED_DATA_INCREASE;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, EXACT );

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == EXACT );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_realloc_cap_exact_boundary", e );
}

static void
test_realloc_to_exact_cap( fd_svm_mini_t * mini ) {
  ulong const EXACT = INIT_DLEN + MAX_PERMITTED_DATA_INCREASE;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, EXACT );

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == EXACT );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_realloc_to_exact_cap", e );
}

static void
test_realloc_cap_exceeded( fd_svm_mini_t * mini ) {
  ulong const OVER = INIT_DLEN + MAX_PERMITTED_DATA_INCREASE + 1UL;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, OVER );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
  run_matrix( mini, cfg, "test_realloc_cap_exceeded", e );
}

static void
test_callee_modifies_outer_readonly( fd_svm_mini_t * mini ) {
  /* Outer + CPI both readonly; callee writes 1 byte -> READONLY_DATA_MODIFIED. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xBB, 1UL );
  cfg->accts[0].data_fill = 0xAA;
  cfg->outer[0].is_writable = 0;
  cfg->cpi_meta_writable[0] = 0;

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_READONLY_DATA_MODIFIED );
  run_matrix( mini, cfg, "test_callee_modifies_outer_readonly", e );
}

static void
test_empty_grown_to_nonzero( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 64UL );
  cfg->accts[0].dlen = 0UL;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 64UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 64UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_empty_grown_to_nonzero", e );
}

static void
test_already_at_max_grow_attempt( fd_svm_mini_t * mini ) {
  /* dlen=4096; grow by MAX+1.  BPF-loader serialization rejects pre-update_caller. */
  ulong const INIT_42 = 4096UL;
  ulong const OVER    = INIT_42 + MAX_PERMITTED_DATA_INCREASE + 1UL;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, OVER );
  cfg->accts[0].dlen = INIT_42;

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
  run_matrix( mini, cfg, "test_already_at_max_grow_attempt", e );
}

static void
test_callee_writes_within_data( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xAB, 8UL );
  cfg->accts[0].dlen = 16UL;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  uchar * d = g_acct_entries[0]->data;
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( d[i] == 0xAB );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_callee_writes_within_data", e );
}

static void
test_callee_writes_past_dlen( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_grow_then_write_text( cfg->text_buf, 0UL, 16UL, 0xCC, 12UL );
  cfg->accts[0].dlen = 4UL;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 16UL );
  uchar * d = g_acct_entries[0]->data;
  for( ulong i=0UL; i<12UL; i++ ) FD_TEST( d[i] == 0xCC );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_callee_writes_past_dlen", e );
}

static void
test_growth_budget_exhausted( fd_svm_mini_t * mini ) {
  /* dlen=4 + MAX equals the allowed growth (delta == MAX, not strictly greater). */
  ulong const INIT_75 = 4UL;
  ulong const EXACT   = INIT_75 + MAX_PERMITTED_DATA_INCREASE;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, EXACT );
  cfg->accts[0].dlen = INIT_75;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == EXACT );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_growth_budget_exhausted", e );
}

static void
test_multi_account_realloc_within_budget( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  /* Callee grows acct[1] (idx 1 in callee's serialized input) to 100. */
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 1UL, 100UL );
  cfg->accts[0].data_fill = 0x11;
  cfg->n_accts = 2;
  cfg->accts[1] = (acct_spec_t){
    .pubkey = &acct2_pubkey, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = 0x22 };
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=1, .is_writable=1 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=1 };
  cfg->cpi_meta_writable[1] = 1;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == INIT_DLEN );
  FD_TEST( g_acct_entries[1]->data_len == 100UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_multi_account_realloc_within_budget", e );
}

static void
test_shrink_to_zero( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 0UL );
  cfg->accts[0].dlen      = 64UL;
  cfg->accts[0].data_fill = 0xDD;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 0UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 0UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_shrink_to_zero", e );
}

static void
test_shrink_below_orig_data_len( fd_svm_mini_t * mini ) {
  /* Shrink 64 -> 32; address_space_reserved=64 still covers post=32 even when deprecated. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 32UL );
  cfg->accts[0].dlen      = 64UL;
  cfg->accts[0].data_fill = 0xEE;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 32UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 32UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_shrink_below_orig_data_len", e );
}

static void
test_shared_account_first_write( fd_svm_mini_t * mini ) {
  /* The first write to account data lands in place. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xDD, 8UL );
  cfg->accts[0].dlen = 16UL;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_shared_account_first_write", e );

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  uchar * d = g_acct_entries[0]->data;
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( d[i] == 0xDD );
}

/* -------------------------------------------------------------------------- *
 * ===== Readonly account mutations (errors) =====                            *
 * -------------------------------------------------------------------------- */

static void
test_callee_readonly_with_caller_changed_dlen( fd_svm_mini_t * mini ) {
  /* CPI-readonly but update_callee_acc borrows via OUTER instr_ctx
     (outer-writable), so set_data_length(100) succeeds. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->pre_cpi_hook = hook_dlen_to_100;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_callee_readonly_with_caller_changed_dlen", e );
}

static void
test_callee_readonly_with_caller_changed_owner( fd_svm_mini_t * mini ) {
  /* Like test_callee_readonly_with_caller_changed_dlen for owner; data zeroed so set_owner passes its checks. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->pre_cpi_hook = hook_owner_system_program;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_callee_readonly_with_caller_changed_owner", e );
}

static void
test_pda_signer_valid( fd_svm_mini_t * mini ) {
  static const uchar seed0[] = "pda_test_21";
  fd_pubkey_t pda_pubkey = {0};
  uchar bump = 0;
  find_pda_two_seeds( seed0, sizeof(seed0)-1, &pda_pubkey, &bump );

  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  cfg->n_accts = 1;
  cfg->accts[0] = (acct_spec_t){
    .pubkey = &pda_pubkey, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN };
  cfg->n_outer = 1;
  cfg->outer[0] = (outer_acct_spec_t){ .acct_idx=0, .is_signer=1, .is_writable=0 };
  cfg->n_infos = 1;
  cfg->infos[0] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_signer[0] = 1;

  cfg->n_signers = 1;
  cfg->signers[0].num_seeds = 2;
  cfg->signers[0].seed_lens[0] = (uchar)(sizeof(seed0)-1);
  memcpy( cfg->signers[0].seed_data[0], seed0, sizeof(seed0)-1 );
  cfg->signers[0].seed_lens[1] = 1;
  cfg->signers[0].seed_data[1][0] = bump;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_pda_signer_valid", e );
}

static void
test_pda_signer_invalid_seeds( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->outer[0].is_writable = 0;
  cfg->cpi_meta_writable[0] = 0;
  cfg->cpi_meta_signer[0]   = 1;

  cfg->n_signers = 1;
  cfg->signers[0].num_seeds = 1;
  cfg->signers[0].seed_lens[0] = 10;
  memcpy( cfg->signers[0].seed_data[0], "wrong_seed", 10 );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION );
  run_matrix( mini, cfg, "test_pda_signer_invalid_seeds", e );
}

static void
test_pda_signer_multiple( fd_svm_mini_t * mini ) {
  static const uchar seed_23[] = "pda_23";
  fd_pubkey_t pda23 = {0};
  uchar bump23 = 0;
  find_pda_two_seeds( seed_23, sizeof(seed_23)-1, &pda23, &bump23 );

  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  cfg->n_accts = 2;
  cfg->accts[0] = (acct_spec_t){
    .pubkey = &acct1_pubkey, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN };
  cfg->accts[1] = (acct_spec_t){
    .pubkey = &pda23, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN };
  cfg->n_outer = 2;
  cfg->outer[0] = (outer_acct_spec_t){ .acct_idx=0, .is_signer=1, .is_writable=0 };
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=1, .is_signer=0, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[0] = (info_spec_t){ .acct_idx=0 };
  cfg->infos[1] = (info_spec_t){ .acct_idx=1 };
  cfg->cpi_meta_signer[0] = 1;
  cfg->cpi_meta_signer[1] = 1;

  cfg->n_signers = 1;
  cfg->signers[0].num_seeds = 2;
  cfg->signers[0].seed_lens[0] = (uchar)(sizeof(seed_23)-1);
  memcpy( cfg->signers[0].seed_data[0], seed_23, sizeof(seed_23)-1 );
  cfg->signers[0].seed_lens[1] = 1;
  cfg->signers[0].seed_data[1][0] = bump23;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_pda_signer_multiple", e );
}

static void
test_empty_signer_seeds( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  /* n_signers=0 is the default. */

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_empty_signer_seeds", e );
}

static void
test_too_many_signers( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ulong outer_off = 4096UL;
  memset( vm->heap + outer_off, 0, 17 * FD_VM_VEC_SIZE );
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, n_infos,
                                    HEAP_VA( outer_off ), 17UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_TOO_MANY_SIGNERS );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  memset( vm->heap + outer_off, 0, 17 * FD_VM_VEC_SIZE );
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, n_infos,
                             HEAP_VA( outer_off ), 17UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_TOO_MANY_SIGNERS );
}

static void
test_too_many_seeds_per_signer( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ulong outer_off = 4096UL;
  fd_vm_vec_t * outer = (fd_vm_vec_t *)( vm->heap + outer_off );
  ulong mid_off = outer_off + FD_VM_VEC_SIZE;
  memset( vm->heap + mid_off, 0, 17 * FD_VM_VEC_SIZE );
  outer->addr = HEAP_VA( mid_off );
  outer->len  = 17UL;
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, n_infos,
                                    HEAP_VA( outer_off ), 1UL );
  FD_TEST( got == FD_EXECUTOR_INSTR_ERR_MAX_SEED_LENGTH_EXCEEDED );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  outer = (fd_vm_vec_t *)( vm->heap + outer_off );
  memset( vm->heap + mid_off, 0, 17 * FD_VM_VEC_SIZE );
  outer->addr = HEAP_VA( mid_off );
  outer->len  = 17UL;
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, n_infos,
                             HEAP_VA( outer_off ), 1UL );
  FD_TEST( got == FD_EXECUTOR_INSTR_ERR_MAX_SEED_LENGTH_EXCEEDED );
}

static void
test_seed_too_long( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ulong outer_off = 4096UL;
  fd_vm_vec_t * outer = (fd_vm_vec_t *)( vm->heap + outer_off );
  ulong mid_off  = outer_off + FD_VM_VEC_SIZE;
  fd_vm_vec_t * mid = (fd_vm_vec_t *)( vm->heap + mid_off );
  ulong seed_off = mid_off + FD_VM_VEC_SIZE;
  memset( vm->heap + seed_off, 0xAB, 33 );
  mid->addr = HEAP_VA( seed_off );
  mid->len  = 33UL;
  outer->addr = HEAP_VA( mid_off );
  outer->len  = 1UL;
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, n_infos,
                                    HEAP_VA( outer_off ), 1UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_BAD_SEEDS );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  outer = (fd_vm_vec_t *)( vm->heap + outer_off );
  mid   = (fd_vm_vec_t *)( vm->heap + mid_off );
  memset( vm->heap + seed_off, 0xAB, 33 );
  mid->addr = HEAP_VA( seed_off );
  mid->len  = 33UL;
  outer->addr = HEAP_VA( mid_off );
  outer->len  = 1UL;
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, n_infos,
                             HEAP_VA( outer_off ), 1UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_BAD_SEEDS );
}

static void
test_entry_borrow_conflict( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;

    fd_borrowed_account_t pre_borrow[1] = {0};
    int berr = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, 1,
                                                           pre_borrow );
    FD_TEST( berr == FD_EXECUTOR_INSTR_SUCCESS );

    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_EXECUTOR_INSTR_ERR_ACC_BORROW_FAILED );
    fd_borrowed_account_drop( pre_borrow );
  }
}

static void
test_borrow_lifecycle( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_VM_SUCCESS );

    fd_borrowed_account_t pb[1] = {0};
    int berr = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, 1, pb );
    FD_TEST( berr == FD_EXECUTOR_INSTR_SUCCESS );
    fd_borrowed_account_drop( pb );
  }
}

static void
test_callee_borrow_modify_release_lifecycle( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xEE, 4UL );

    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_VM_SUCCESS );

    fd_borrowed_account_t pb[1] = {0};
    int berr = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, 1, pb );
    FD_TEST( berr == FD_EXECUTOR_INSTR_SUCCESS );
    uchar const * data = fd_borrowed_account_get_data( pb );
    for( ulong i=0UL; i<4UL; i++ ) FD_TEST( data[i] == 0xEE );
    fd_borrowed_account_drop( pb );
  }
}

static void
test_caller_borrow_released_before_cpi( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;

    fd_borrowed_account_t pb[1] = {0};
    int berr = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, 1, pb );
    FD_TEST( berr == FD_EXECUTOR_INSTR_SUCCESS );
    fd_borrowed_account_drop( pb );

    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_VM_SUCCESS );
  }
}

static void
test_sequential_cpis_re_borrow( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;

    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );
    FD_TEST( fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL ) == FD_VM_SUCCESS );

    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );
    FD_TEST( fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL ) == FD_VM_SUCCESS );
  }
}

static void
test_stack_depth_limit( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  /* A CPI from the limit must fail and a CPI from one below it must
     succeed, with the feature off and on. */
  for( int simd_0268=0; simd_0268<2; simd_0268++ ) {
    ulong limit = simd_0268 ? FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 : FD_MAX_INSTRUCTION_STACK_DEPTH;
    for( int at_limit=0; at_limit<2; at_limit++ ) {
      ulong depth = at_limit ? limit : limit-1UL;
      for( int dep=0; dep<2; dep++ ) {
        for( int abi=0; abi<2; abi++ ) {
          cfg->is_deprecated=dep;
          env_build( mini, cfg );
          fd_vm_t * vm = mini->vm;
          vm->instr_ctx->bank->f.features.raise_cpi_nesting_limit_to_8 = simd_0268 ? 0UL : FD_FEATURE_DISABLED;

          ulong instr_va, infos_va, n_infos;
          if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
          else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

          fd_runtime_t * rt = mini->runtime;
          for( ulong lvl=1UL; lvl<depth; lvl++ ) {
            fd_instr_info_t * fi = &rt->instr.trace[ lvl ];
            memset( fi, 0, sizeof(*fi) );
            fi->program_id = 0U;
            rt->instr.stack[ lvl ] = (fd_exec_instr_ctx_t){
              .instr   = fi,
              .runtime = rt,
              .txn_out = vm->instr_ctx->txn_out,
              .bank    = vm->instr_ctx->bank,
            };
          }
          rt->instr.trace_length = depth;
          rt->instr.stack_sz     = (uchar)depth;

          cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
          int got  = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
          int want = at_limit ? FD_EXECUTOR_INSTR_ERR_CALL_DEPTH : FD_VM_SUCCESS;
          if( FD_UNLIKELY( got!=want ) ) {
            FD_LOG_ERR(( "test_stack_depth_limit: simd_0268=%d depth=%lu dep=%d abi=%s got=%d want=%d",
                         simd_0268, depth, dep, abi==0?"rust":"c", got, want ));
          }
        }
      }
    }
  }
}

/* run_trace_cpi does one CPI from top-level instruction 0 of a
   transaction with instr_cnt top-level instructions, after cpi_cnt
   earlier CPIs.  early selects the instruction trace limit rule.
   Returns the CPI result and the compute units it used in *cu_used. */

static int
run_trace_cpi( fd_svm_mini_t * mini,
               int             rust_abi,
               int             early,
               ushort          instr_cnt,
               ulong           cpi_cnt,
               ulong *         cu_used ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  env_build( mini, cfg );
  fd_vm_t *      vm = mini->vm;
  fd_runtime_t * rt = mini->runtime;

  static fd_txn_p_t  txn_p[1];
  static fd_txn_in_t txn_in[1];
  memset( txn_p,  0, sizeof(txn_p)  );
  memset( txn_in, 0, sizeof(txn_in) );
  TXN( txn_p )->instr_cnt = instr_cnt;
  txn_in->txn             = txn_p;
  rt->instr.stack[0].txn_in = txn_in;

  vm->instr_ctx->bank->f.features.early_instruction_trace_overflow_detection = early ? 0UL : FD_FEATURE_DISABLED;

  rt->instr.trace_length = 1UL + cpi_cnt;

  ulong instr_va, infos_va, n_infos;
  if( rust_abi ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  else           c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

  cpi_syscall_fn_t fn = rust_abi ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
  ulong cu0 = vm->cu;
  int   got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
  *cu_used = cu0 - vm->cu;
  return got;
}

static void
test_trace_overflow_early( fd_svm_mini_t * mini ) {
  static const struct {
    ushort instr_cnt;
    ulong  cpi_cnt;
    int    early;
    int    want;
  } cases[] = {
    /* 64 top-level instructions leave no room for a CPI */
    { 64,  0UL, 0, FD_VM_SUCCESS                                      },
    { 64,  0UL, 1, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
    /* 63 top-level instructions leave room for one CPI */
    { 63,  0UL, 1, FD_VM_SUCCESS                                      },
    { 63,  1UL, 0, FD_VM_SUCCESS                                      },
    { 63,  1UL, 1, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
    /* The last top-level instruction: both rules agree */
    {  1, 62UL, 0, FD_VM_SUCCESS                                      },
    {  1, 62UL, 1, FD_VM_SUCCESS                                      },
    {  1, 63UL, 0, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
    {  1, 63UL, 1, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
  };

  for( int abi=0; abi<2; abi++ ) {
    for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
      ulong cu_used;
      int got = run_trace_cpi( mini, abi==0, cases[i].early, cases[i].instr_cnt, cases[i].cpi_cnt, &cu_used );
      if( FD_UNLIKELY( got!=cases[i].want ) ) {
        FD_LOG_ERR(( "test_trace_overflow_early: case=%lu abi=%s want=%d got=%d", i, abi==0?"rust":"c", cases[i].want, got ));
      }
    }

    /* A CPI over the limit is charged the same under both rules */
    ulong cu_late;
    ulong cu_early;
    FD_TEST( run_trace_cpi( mini, abi==0, 0,  1, 63UL, &cu_late  )==FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED );
    FD_TEST( run_trace_cpi( mini, abi==0, 1, 64,  0UL, &cu_early )==FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED );
    FD_TEST( cu_late>0UL );
    FD_TEST( cu_late==cu_early );
  }
}

/* Test which failed CPIs are recorded in the instruction trace */

#define TRACE_COMMIT_SETUP_NONE            (0)
#define TRACE_COMMIT_SETUP_UNKNOWN_PROGRAM (1) /* callee program not in the txn */
#define TRACE_COMMIT_SETUP_UNAUTH_PROGRAM  (2) /* callee program is a precompile */
#define TRACE_COMMIT_SETUP_INFOS_IN_INPUT  (3) /* account_infos in the input region */
#define TRACE_COMMIT_SETUP_ACCT_DATA_CU    (4) /* out of CUs on the account data charge */
#define TRACE_COMMIT_SETUP_REENTRANCY      (5)
#define TRACE_COMMIT_SETUP_TRACE_FULL      (6)
#define TRACE_COMMIT_SETUP_TRACE_LAST      (7) /* fills the last trace entry */
#define TRACE_COMMIT_SETUP_CALL_DEPTH      (8)
#define TRACE_COMMIT_SETUP_FULL_AND_DEPTH  (9) /* trace length is checked first */

typedef struct {
  char const *   name;
  int            setup;
  int            want_err;      /* INT_MAX: any error */
  int            want_recorded;
  pre_cpi_hook_t hook;
  uchar          readonly_outer : 1;
  uchar          readonly_cpi   : 1;
  uchar          signer_cpi     : 1;
  uchar          omit_info      : 1;
  uchar          bad_owner      : 1;
  uchar          bad_seeds      : 1;
  uchar          callee_fails   : 1;
} trace_commit_t;

static void
trace_commit_set_program( fd_vm_t *           vm,
                          int                 rust_abi,
                          ulong               instr_va,
                          fd_pubkey_t const * program_id ) {
  uchar * instr = vm->heap + ( instr_va - HEAP_VA( 0 ) );
  if( rust_abi ) memcpy( ((fd_vm_rust_instruction_t *)instr)->pubkey, program_id, 32UL );
  else           memcpy( vm->heap + ( ((fd_vm_c_instruction_t *)instr)->program_id_addr - HEAP_VA( 0 ) ), program_id, 32UL );
}

static void
push_mock_frames( fd_vm_t * vm,
                  ulong     depth,
                  uchar     program_idx ) {
  fd_runtime_t * rt = vm->instr_ctx->runtime;
  for( ulong lvl=1UL; lvl<depth; lvl++ ) {
    fd_instr_info_t * fi = &rt->instr.trace[ rt->instr.trace_length++ ];
    memset( fi, 0, sizeof(*fi) );
    fi->program_id   = program_idx;
    fi->stack_height = (uchar)( lvl+1UL );
    rt->instr.stack[ lvl ] = (fd_exec_instr_ctx_t){
      .instr   = fi,
      .runtime = rt,
      .txn_out = vm->instr_ctx->txn_out,
      .bank    = vm->instr_ctx->bank,
    };
  }
  rt->instr.stack_sz = (uchar)depth;
}

static void
test_trace_commit( fd_svm_mini_t * mini ) {
  static trace_commit_t const cases[] = {
    { .name="bad signer seeds",     .bad_seeds=1,                                 .want_err=FD_VM_SYSCALL_ERR_BAD_SEEDS },
    { .name="unauthorized program", .setup=TRACE_COMMIT_SETUP_UNAUTH_PROGRAM,     .want_err=FD_VM_SYSCALL_ERR_PROGRAM_NOT_SUPPORTED },
    { .name="unknown program",      .setup=TRACE_COMMIT_SETUP_UNKNOWN_PROGRAM,    .want_err=FD_EXECUTOR_INSTR_ERR_MISSING_ACC },
    { .name="writable escalation",  .readonly_outer=1,                            .want_err=FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION },
    { .name="signer escalation",    .signer_cpi=1,                                .want_err=FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION },
    { .name="infos in input",       .setup=TRACE_COMMIT_SETUP_INFOS_IN_INPUT,     .want_err=FD_VM_SYSCALL_ERR_INVALID_POINTER },
    { .name="missing account info", .omit_info=1,                                 .want_err=FD_EXECUTOR_INSTR_ERR_MISSING_ACC },
    { .name="bad account info",     .bad_owner=1,                                 .want_err=FD_VM_SYSCALL_ERR_INVALID_POINTER },
    { .name="account data CUs",     .setup=TRACE_COMMIT_SETUP_ACCT_DATA_CU,       .want_err=FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED },
    { .name="callee acct update",   .hook=hook_lamports_plus1000, .readonly_outer=1, .readonly_cpi=1, .want_err=INT_MAX },
    { .name="reentrancy",           .setup=TRACE_COMMIT_SETUP_REENTRANCY,         .want_err=FD_EXECUTOR_INSTR_ERR_REENTRANCY_NOT_ALLOWED },
    { .name="unbalanced lamports",  .hook=hook_lamports_plus1000,                 .want_err=FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR },
    { .name="trace full",           .setup=TRACE_COMMIT_SETUP_TRACE_FULL,         .want_err=FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
    { .name="trace full and depth", .setup=TRACE_COMMIT_SETUP_FULL_AND_DEPTH,     .want_err=FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
    { .name="call depth",           .setup=TRACE_COMMIT_SETUP_CALL_DEPTH,         .want_err=FD_EXECUTOR_INSTR_ERR_CALL_DEPTH, .want_recorded=1 },
    { .name="callee fails",         .callee_fails=1,                              .want_err=INT_MAX,       .want_recorded=1 },
    { .name="last trace entry",     .setup=TRACE_COMMIT_SETUP_TRACE_LAST,         .want_err=FD_VM_SUCCESS, .want_recorded=1 },
    { .name="success",                                                            .want_err=FD_VM_SUCCESS, .want_recorded=1 },
  };

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    trace_commit_t const * c = &cases[i];
    for( int rust_abi=0; rust_abi<2; rust_abi++ ) {
      cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
      if( c->setup==TRACE_COMMIT_SETUP_ACCT_DATA_CU ) cfg->accts[0].dlen = 1000UL; /* 4 CUs */
      if( c->callee_fails ) cfg->text_sz = build_error_return_text( cfg->text_buf, 42UL );
      cfg->outer[0].is_writable = !c->readonly_outer;
      cfg->cpi_meta_writable[0] = !c->readonly_cpi;
      cfg->cpi_meta_signer  [0] = c->signer_cpi;
      cfg->infos[0].omit        = c->omit_info;
      cfg->infos[0].bad_owner   = c->bad_owner;
      env_build( mini, cfg );

      fd_vm_t *        vm = mini->vm;
      fd_runtime_t *   rt = mini->runtime;
      cpi_syscall_fn_t fn = rust_abi ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;

      ulong instr_va, infos_va, n_infos;
      if( rust_abi ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
      else           c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

      ulong signers_va = 0UL;
      if( c->bad_seeds ) {
        /* Find seeds { seed, 255 } that derive an on-curve address */
        uchar seed = 0;
        for(;;) {
          fd_pubkey_t pda; uchar bump;
          find_pda_two_seeds( &seed, 1UL, &pda, &bump );
          if( bump!=255 ) break;
          seed++;
        }
        cfg->n_signers               = 1UL;
        cfg->signers[0].num_seeds    = 2;
        cfg->signers[0].seed_lens[0] = 1; cfg->signers[0].seed_data[0][0] = seed;
        cfg->signers[0].seed_lens[1] = 1; cfg->signers[0].seed_data[1][0] = 255;
        ulong h = 4096UL; ulong cnt;
        signers_va = build_signers_in_heap( vm, cfg, &h, &cnt );
      }
      if( c->hook ) c->hook( cfg );

      switch( c->setup ) {
      case TRACE_COMMIT_SETUP_UNKNOWN_PROGRAM: trace_commit_set_program( vm, rust_abi, instr_va, &acct7_pubkey ); break;
      case TRACE_COMMIT_SETUP_UNAUTH_PROGRAM:  trace_commit_set_program( vm, rust_abi, instr_va, &fd_solana_ed25519_sig_verify_program_id ); break;
      case TRACE_COMMIT_SETUP_INFOS_IN_INPUT:  infos_va = FD_VM_MEM_MAP_INPUT_REGION_START; break;
      case TRACE_COMMIT_SETUP_ACCT_DATA_CU:    vm->cu = FD_VM_INVOKE_UNITS + 3UL; break;
      case TRACE_COMMIT_SETUP_REENTRANCY:      push_mock_frames( vm, 2UL, 1U ); break;
      case TRACE_COMMIT_SETUP_CALL_DEPTH:      push_mock_frames( vm, FD_MAX_INSTRUCTION_STACK_DEPTH, 0U ); break;
      case TRACE_COMMIT_SETUP_FULL_AND_DEPTH:  push_mock_frames( vm, FD_MAX_INSTRUCTION_STACK_DEPTH, 0U );
                                               rt->instr.trace_length = FD_MAX_INSTRUCTION_TRACE_LENGTH; break;
      case TRACE_COMMIT_SETUP_TRACE_FULL:      rt->instr.trace_length = FD_MAX_INSTRUCTION_TRACE_LENGTH;     break;
      case TRACE_COMMIT_SETUP_TRACE_LAST:      rt->instr.trace_length = FD_MAX_INSTRUCTION_TRACE_LENGTH-1UL; break;
      default: break;
      }

      ulong len0   = rt->instr.trace_length;
      ulong cpi0   = rt->metrics.cpi_cum;
      ulong instr0 = rt->metrics.instr_cum;
      uchar height = (uchar)( rt->instr.stack_sz+1 );

      int   got = fn( vm, instr_va, infos_va, n_infos, signers_va, cfg->n_signers );
      int   err_ok = c->want_err==INT_MAX ? got!=FD_VM_SUCCESS : got==c->want_err;
      ulong added  = rt->instr.trace_length - len0;
      if( FD_UNLIKELY( !err_ok || added!=(ulong)c->want_recorded ) ) {
        FD_LOG_ERR(( "test_trace_commit: %s abi=%s got=%d want=%d recorded=%lu want_recorded=%d",
                     c->name, rust_abi?"rust":"c", got, c->want_err, added, c->want_recorded ));
      }
      FD_TEST( rt->metrics.cpi_cum  ==cpi0+added );
      FD_TEST( rt->metrics.instr_cum==instr0     );
      if( added ) {
        fd_instr_info_t const * rec = &rt->instr.trace[ len0 ];
        FD_TEST( rec->program_id==0U      );
        FD_TEST( rec->stack_height==height );
        FD_TEST( rec->acct_cnt==1U        );
        FD_TEST( rec->data_sz==1U         );
      }
    }
  }
}

static void
test_trace_commit_sequence( fd_svm_mini_t * mini ) {
  for( int rust_abi=0; rust_abi<2; rust_abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t *        vm = mini->vm;
    fd_runtime_t *   rt = mini->runtime;
    cpi_syscall_fn_t fn = rust_abi ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;

    for( ulong i=0UL; i<3UL; i++ ) {
      ulong instr_va, infos_va, n_infos;
      if( rust_abi ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
      else           c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );
      if( i==2UL ) trace_commit_set_program( vm, rust_abi, instr_va, &acct7_pubkey );
      int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
      FD_TEST( got==( i==2UL ? FD_EXECUTOR_INSTR_ERR_MISSING_ACC : FD_VM_SUCCESS ) );
    }

    FD_TEST( rt->instr.trace_length==3UL ); /* caller, two CPIs */
    for( ulong i=1UL; i<3UL; i++ ) {
      FD_TEST( rt->instr.trace[ i ].program_id  ==0U );
      FD_TEST( rt->instr.trace[ i ].stack_height==2U );
    }
  }
}

static void
test_trace_commit_native( fd_svm_mini_t * mini ) {
  static const struct {
    fd_pubkey_t const * program;
    uchar               is_signer;
    ulong               trace_length;
    int                 want_err;
    ulong               want_recorded;
  } cases[] = {
    { &callee_program_pubkey, 0,  1UL, FD_EXECUTOR_INSTR_SUCCESS,                          1UL },
    { &callee_program_pubkey, 0, 63UL, FD_EXECUTOR_INSTR_SUCCESS,                          1UL },
    { &callee_program_pubkey, 0, 64UL, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED, 0UL },
    { &callee_program_pubkey, 1,  1UL, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION,         0UL },
    { &acct7_pubkey,          0,  1UL, FD_EXECUTOR_INSTR_ERR_MISSING_ACC,                  0UL },
  };
  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_exec_instr_ctx_t * ctx = mini->vm->instr_ctx;
    fd_runtime_t *        rt  = mini->runtime;
    ctx->txn_out->details.compute_budget.compute_meter = FD_VM_COMPUTE_UNIT_LIMIT;
    rt->instr.trace_length = cases[i].trace_length;
    ulong cpi0 = rt->metrics.cpi_cum;

    uchar data[1] = {0};
    fd_vm_rust_account_meta_t meta[1];
    fd_native_cpi_create_account_meta( &acct1_pubkey, cases[i].is_signer, 1, meta );
    int got = fd_native_cpi_native_invoke( ctx, cases[i].program, data, 1UL, meta, 1UL, NULL, 0UL );
    ulong added = rt->instr.trace_length - cases[i].trace_length;
    if( FD_UNLIKELY( got!=cases[i].want_err || added!=cases[i].want_recorded ) ) {
      FD_LOG_ERR(( "test_trace_commit_native: case=%lu got=%d want=%d recorded=%lu want_recorded=%lu",
                   i, got, cases[i].want_err, added, cases[i].want_recorded ));
    }
    FD_TEST( rt->metrics.cpi_cum==cpi0+added );
  }
}

static void
test_sequential_cpis( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int abi=0; abi<2; abi++ ) {
    FD_TEST( run_one( mini, cfg, /*rust_abi=*/abi==0 ) == FD_VM_SUCCESS );
    FD_TEST( run_one( mini, cfg, /*rust_abi=*/abi==0 ) == FD_VM_SUCCESS );
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_sequential_cpis", e );
}

static void
test_sequential_cpis_state_visible( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xBB, 4UL );

  FD_TEST( run_one( mini, cfg, /*rust_abi=*/1 ) == FD_VM_SUCCESS );
  uchar * d1 = g_acct_entries[0]->data;
  for( ulong i=0UL; i<4UL; i++ ) FD_TEST( d1[i] == 0xBB );

  FD_TEST( run_one( mini, cfg, /*rust_abi=*/1 ) == FD_VM_SUCCESS );
  uchar * d2 = g_acct_entries[0]->data;
  for( ulong i=0UL; i<4UL; i++ ) FD_TEST( d2[i] == 0xBB );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_sequential_cpis_state_visible", e );
}

static void
test_sequential_cpis_modify_same_account( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  cfg->text_sz = build_grow_then_write_text( cfg->text_buf, 0UL, 16UL, 0xAA, 8UL );
  FD_TEST( run_one( mini, cfg, /*rust_abi=*/1 ) == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 16UL );
  uchar * d1 = g_acct_entries[0]->data;
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( d1[i] == 0xAA );

  cfg->text_sz = build_grow_then_write_text( cfg->text_buf, 0UL, 16UL, 0xFF, 8UL );
  FD_TEST( run_one( mini, cfg, /*rust_abi=*/1 ) == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 16UL );
  uchar * d2 = g_acct_entries[0]->data;
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( d2[i] == 0xFF );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_sequential_cpis_modify_same_account", e );
}

static void
test_callee_returns_error( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_error_return_text( cfg->text_buf, 42UL );

  cfg->is_deprecated=0;
  int err_observed = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err_observed != FD_VM_SUCCESS );

  int e[2][2]; expect_all( e, err_observed );
  run_matrix( mini, cfg, "test_callee_returns_error", e );
}

static void
test_cpi_to_authorized_program_restricted( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->outer[0].is_writable = 0;
    cfg->cpi_meta_writable[0] = 0;

    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    if( abi==0 ) {
      fd_vm_rust_instruction_t * instr = (fd_vm_rust_instruction_t *)
        ( vm->heap + (instr_va - HEAP_VA(0)) );
      memcpy( instr->pubkey, fd_solana_ed25519_sig_verify_program_id.uc, 32 );
    } else {
      fd_vm_c_instruction_t * instr = (fd_vm_c_instruction_t *)
        ( vm->heap + (instr_va - HEAP_VA(0)) );
      memcpy( vm->heap + (instr->program_id_addr - HEAP_VA(0)),
              fd_solana_ed25519_sig_verify_program_id.uc, 32 );
    }

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_VM_SYSCALL_ERR_PROGRAM_NOT_SUPPORTED );
  }
}

/* CU exhaustion mid-callee-execution. */
static void
test_callee_cu_exhaustion_during( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->text_sz = build_burn_cus_text( cfg->text_buf, 60UL );

    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    vm->cu = FD_VM_INVOKE_UNITS + 30UL;

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got != FD_VM_SUCCESS );
  }
}

/* Verify that CPI invalidates the caller input MRU cache so post-CPI
   loads and stores use the updated bounds after a callee shrinks an
   account. */
static void
test_cpi_caller_input_bounds_after_shrink( fd_svm_mini_t * mini ) {
  uint cpi_hashes[2] = {
    fd_murmur3_32( "sol_invoke_signed_rust", 22UL, 0U ),
    fd_murmur3_32( "sol_invoke_signed_c",    19UL, 0U ),
  };

  /* split_at_dlen==0: realistic [0, 88) metadata + [88, 152) data layout.
     split_at_dlen==1: [0, 80) metadata + [80, 152) dlen+data layout so
     that update_caller_acc's write to caller_len (offset 80) caches
     input_regs[1] itself in both region_ld_sz[4] and region_st_sz[4]
     immediately before fd_vm_cpi_update_caller_account_region shrinks
     input_regs[1] and invalidates slot 4. */
  for( int abi=0; abi<2; abi++ ) {
    for( int split_at_dlen=0; split_at_dlen<2; split_at_dlen++ ) {
      for( int is_store=0; is_store<2; is_store++ ) {
        for( int oob_after_shrink=0; oob_after_shrink<2; oob_after_shrink++ ) {
          cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
          cfg->accts[0].dlen      = 64UL;
          cfg->accts[0].data_fill = 0x5AU;
          cfg->text_sz            = build_set_data_len_text( cfg->text_buf, 0UL, 16UL );

          env_build( mini, cfg );
          fd_vm_t * vm = mini->vm;
          ulong instr_va, infos_va, n_infos;
          if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
          else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

          ulong split_off = split_at_dlen ? 80UL : 88UL;
          uint  reg1_sz   = split_at_dlen ? 72U  : 64U;
          vm->acc_region_metas[1].region_idx = 0U;
          input_regs[0] = (fd_vm_input_region_t){
            .vaddr_offset = 0UL,       .haddr = (ulong)input_buf,               .region_sz = (uint)split_off,
            .address_space_reserved = split_off, .is_writable = 1U, .acc_region_meta_idx = 1UL,
          };
          input_regs[1] = (fd_vm_input_region_t){
            .vaddr_offset = split_off, .haddr = (ulong)(input_buf + split_off), .region_sz = reg1_sz,
            .address_space_reserved = (ulong)reg1_sz + MAX_PERMITTED_DATA_INCREASE, .is_writable = 1U, .acc_region_meta_idx = 1UL,
          };
          vm->input_mem_regions_cnt = 2U;

          if( is_store ) {
            /* Exhaust remaining growth budget (accounting for the 64->16
               shrink delta of -48) so an OOB store must fault rather than
               auto-resizing the account. */
            vm->instr_ctx->txn_out->details.accounts_resize_delta =
              FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION + 48L;
          }

          short post_off = split_at_dlen
            ? (short)( oob_after_shrink ? 96 : 88 )
            : (short)( 88 + (oob_after_shrink ? 16 : 8) );
          ulong post_insn = is_store
            ? fd_vm_instr( FD_SBPF_OP_STXDW, 6UL, 7UL, post_off, 0U )
            : fd_vm_instr( FD_SBPF_OP_LDXDW, 0UL, 6UL, post_off, 0U );

          ulong caller_prog[] = {
            /* 1. Pre-CPI load at data+32 caches the original region */
            fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U  ),
            fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U ),
            fd_vm_instr( FD_SBPF_OP_LDXDW,     7UL, 6UL, 88 + 32, 0U ),
            /* 2. Invoke CPI (callee shrinks account 0 data_len from 64 -> 16) */
            fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, cpi_hashes[abi] ),
            /* 3. Post-CPI load/store at in-bounds vs out-of-bounds offset */
            post_insn,
            fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
          };

          vm->text         = caller_prog;
          vm->text_cnt     = sizeof(caller_prog) / sizeof(ulong);
          vm->text_sz      = sizeof(caller_prog);
          vm->sbpf_version = FD_SBPF_V3;
          vm->syscall_set  = FD_SBPF_SYSCALL_ALL;
          vm->pc           = 0UL;
          vm->ic           = 0UL;
          vm->cu           = 200000UL;
          vm->frame_cnt    = 0UL;
          vm->reg[1]       = instr_va;
          vm->reg[2]       = infos_va;
          vm->reg[3]       = n_infos;
          vm->reg[4]       = 0UL;
          vm->reg[5]       = 0UL;
          fd_vm_mem_cfg( vm );
          vm->region_ld_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;
          vm->region_st_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;

          int exec_err = fd_vm_exec( vm );
          if( oob_after_shrink ) {
            FD_TEST( exec_err == FD_VM_ERR_EBPF_ACCESS_VIOLATION );
          } else {
            FD_TEST( exec_err == FD_VM_SUCCESS );
            if( !is_store ) FD_TEST( vm->reg[0] == 0x5a5a5a5a5a5a5a5aUL );
          }
        }
      }

      /* Also verify directly that slot 4 load/store sizes are zeroed on
         CPI return before any subsequent caller input access. */
      cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
      cfg->accts[0].dlen      = 64UL;
      cfg->accts[0].data_fill = 0x5AU;
      cfg->text_sz            = build_set_data_len_text( cfg->text_buf, 0UL, 16UL );

      env_build( mini, cfg );
      fd_vm_t * vm = mini->vm;
      ulong instr_va, infos_va, n_infos;
      if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
      else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

      ulong split_off = split_at_dlen ? 80UL : 88UL;
      uint  reg1_sz   = split_at_dlen ? 72U  : 64U;
      vm->acc_region_metas[1].region_idx = 0U;
      input_regs[0] = (fd_vm_input_region_t){
        .vaddr_offset = 0UL,       .haddr = (ulong)input_buf,               .region_sz = (uint)split_off,
        .address_space_reserved = split_off, .is_writable = 1U, .acc_region_meta_idx = 1UL,
      };
      input_regs[1] = (fd_vm_input_region_t){
        .vaddr_offset = split_off, .haddr = (ulong)(input_buf + split_off), .region_sz = reg1_sz,
        .address_space_reserved = (ulong)reg1_sz + MAX_PERMITTED_DATA_INCREASE, .is_writable = 1U, .acc_region_meta_idx = 1UL,
      };
      vm->input_mem_regions_cnt = 2U;

      ulong cpi_only_prog[] = {
        fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U  ),
        fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U ),
        fd_vm_instr( FD_SBPF_OP_STXDW,     6UL, 6UL, 88 + 32, 0U ),
        fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, cpi_hashes[abi] ),
        fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
      };
      vm->text         = cpi_only_prog;
      vm->text_cnt     = sizeof(cpi_only_prog) / sizeof(ulong);
      vm->text_sz      = sizeof(cpi_only_prog);
      vm->sbpf_version = FD_SBPF_V3;
      vm->syscall_set  = FD_SBPF_SYSCALL_ALL;
      vm->pc           = 0UL;
      vm->ic           = 0UL;
      vm->cu           = 200000UL;
      vm->frame_cnt    = 0UL;
      vm->reg[1]       = instr_va;
      vm->reg[2]       = infos_va;
      vm->reg[3]       = n_infos;
      vm->reg[4]       = 0UL;
      vm->reg[5]       = 0UL;
      fd_vm_mem_cfg( vm );
      vm->region_ld_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;
      vm->region_st_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;

      FD_TEST( fd_vm_exec( vm ) == FD_VM_SUCCESS );
      FD_TEST( vm->region_ld_sz[ FD_VM_INPUT_REGION ] == 0U );
      FD_TEST( vm->region_st_sz[ FD_VM_INPUT_REGION ] == 0U );
    }
  }
}

/* When the caller's data region maps an account's shared line (a lazy
   write) and the callee writes the account, the caller's region follows
   it to staging, post-CPI loads see the callee's bytes, and the shared
   bytes never change. */
static void
test_cpi_callee_materializes_shared_caller_region( fd_svm_mini_t * mini ) {
  uint cpi_hashes[3] = {
    fd_murmur3_32( "sol_invoke_signed_rust", 22UL, 0U ),
    fd_murmur3_32( "sol_invoke_signed_c",    19UL, 0U ),
    fd_murmur3_32( "sol_invoke_signed_v2",   20UL, 0U ),
  };
  static uchar staging[ ACCT_BUF_SZ ] __attribute__((aligned(8)));

  for( int abi=0; abi<3; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->accts[0].dlen      = 64UL;
    cfg->accts[0].data_fill = 0x5AU;
    cfg->text_sz            = build_write_data_text( cfg->text_buf, 0UL, 0xAB, 8UL );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va=0UL, n_infos=0UL;
    if(      abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else if( abi==1 ) c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );
    else              instr_va = v2_cpi_build( vm, cfg );

    fd_acc_t * acc    = g_acct_entries[0];   /* make it a shared lazy write */
    uchar *    shared = acc->data;
    acc->prior_data     = shared;
    acc->prior_data_len = acc->data_len;
    acc->_staging_data  = staging;

    vm->acc_region_metas[1].region_idx = 0U;  /* [0,88) metadata, data at 88 maps the shared line */
    input_regs[0] = (fd_vm_input_region_t){ .haddr = (ulong)input_buf, .region_sz = 88U, .address_space_reserved = 88UL,
                                            .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX }; /* as serialized: only the callee's write unshares */
    input_regs[1] = (fd_vm_input_region_t){ .vaddr_offset = 88UL, .haddr = (ulong)shared, .region_sz = 64U,
                                            .address_space_reserved = 64UL + MAX_PERMITTED_DATA_INCREASE,
                                            .is_writable = 1U, .acc_region_meta_idx = 1UL };
    vm->input_mem_regions_cnt = 2U;

    ulong caller_prog[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0,  4U  ),
      fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0,  32U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     7UL, 6UL, 88, 0U  ), /* caches the shared mapping */
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0,  cpi_hashes[abi] ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 6UL, 88, 0U  ), /* the callee's bytes */
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0,  0U  ),
    };
    vm->text = caller_prog; vm->text_cnt = sizeof(caller_prog)/sizeof(ulong); vm->text_sz = sizeof(caller_prog);
    vm->sbpf_version = FD_SBPF_V3; vm->syscall_set = FD_SBPF_SYSCALL_ALL;
    vm->pc = 0UL; vm->ic = 0UL; vm->cu = 200000UL; vm->frame_cnt = 0UL;
    vm->reg[1] = instr_va; vm->reg[2] = infos_va; vm->reg[3] = n_infos; vm->reg[4] = 0UL; vm->reg[5] = 0UL;
    fd_vm_mem_cfg( vm );
    vm->region_ld_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;
    vm->region_st_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;

    FD_TEST( fd_vm_exec( vm )==FD_VM_SUCCESS );
    FD_TEST( vm->reg[7]==0x5A5A5A5A5A5A5A5AUL && vm->reg[0]==0xABABABABABABABABUL );
    FD_TEST( acc->data==staging && input_regs[1].haddr==(ulong)staging );
    for( ulong i=0UL; i<64UL; i++ ) FD_TEST( shared[ i ]==0x5A );
  }
}

/* -------------------------------------------------------------------------- *
 * ===== sol_invoke_signed_v2 =====                                           *
 * -------------------------------------------------------------------------- */

static void
run_matrix_v2( fd_svm_mini_t *  mini,
               cpi_test_cfg_t * cfg,
               v2_mut_fn_t      mut,
               char const *     name,
               int              want ) {
  cfg->is_deprecated = 0;
  int got = run_one_v2( mini, cfg, mut );
  if( FD_UNLIKELY( got!=want ) ) {
    fd_txn_out_t * txo = mini->vm->instr_ctx->txn_out;
    FD_LOG_ERR(( "%s: expected=%d got=%d (txn.err.exec_err=%d idx=%u)",
                 name, want, got, txo->err.exec_err, txo->err.exec_err_idx ));
  }
}

static void
test_v2_basic( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  run_matrix_v2( mini, cfg, NULL, "test_v2_basic", FD_VM_SUCCESS );

  cfg->is_deprecated=0;
  FD_TEST( run_one_v2( mini, cfg, NULL )==FD_VM_SUCCESS );
  ulong expected_cu = FD_VM_COMPUTE_UNIT_LIMIT
                    - FD_VM_INVOKE_UNITS
                    - ( ( 1UL*FD_VM_RUST_ACCOUNT_META_SIZE )/FD_VM_CPI_BYTES_PER_UNIT )
                    - ( ( 1UL*FD_VM_ACCOUNT_INFO_BYTE_SIZE )/FD_VM_CPI_BYTES_PER_UNIT )
                    - ( INIT_DLEN/FD_VM_CPI_BYTES_PER_UNIT )
                    - 2UL;
  FD_TEST( mini->vm->cu==expected_cu );
}

static void
test_v2_requires_abi_v1( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->is_deprecated=1;
  FD_TEST( run_one_v2( mini, cfg, NULL )==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( mini->vm->instr_ctx->txn_out->err.exec_err==FD_VM_SYSCALL_ERR_UNALIGNED_POINTER );
  FD_TEST( mini->vm->cu==FD_VM_COMPUTE_UNIT_LIMIT );
}

static void
test_v2_bad_instruction_addr( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va = v2_cpi_build( vm, cfg );
  FD_TEST( fd_vm_syscall_sol_invoke_signed_v2( vm, instr_va+1UL, 0UL, 0UL, 0UL, 0UL )==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( vm->cu==FD_VM_COMPUTE_UNIT_LIMIT );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_TEST( fd_vm_syscall_sol_invoke_signed_v2( vm, 0UL, 0UL, 0UL, 0UL, 0UL )==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( vm->cu==FD_VM_COMPUTE_UNIT_LIMIT );
}

static void mut_v2_bad_signer  ( fd_vm_t * vm ) { (void)vm; g_v2_metas[0].is_signer     = 2; }
static void mut_v2_bad_writable( fd_vm_t * vm ) { (void)vm; g_v2_metas[0].is_writable   = 2; }
static void mut_v2_index_oob   ( fd_vm_t * vm ) { (void)vm; g_v2_metas[0].account_index = 2; }
static void mut_v2_index_max   ( fd_vm_t * vm ) { (void)vm; g_v2_metas[0].account_index = USHORT_MAX; }
static void mut_v2_index_dup   ( fd_vm_t * vm ) { (void)vm; g_v2_metas[0].account_index = 2; }

static void
test_v2_invalid_meta( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  run_matrix_v2( mini, cfg, mut_v2_bad_signer,   "test_v2_bad_signer",   FD_EXECUTOR_INSTR_ERR_INVALID_ARG );
  run_matrix_v2( mini, cfg, mut_v2_bad_writable, "test_v2_bad_writable", FD_EXECUTOR_INSTR_ERR_INVALID_ARG );
  run_matrix_v2( mini, cfg, mut_v2_index_oob,    "test_v2_index_oob",    FD_EXECUTOR_INSTR_ERR_MISSING_ACC );
  run_matrix_v2( mini, cfg, mut_v2_index_max,    "test_v2_index_max",    FD_EXECUTOR_INSTR_ERR_MISSING_ACC );
}

static void
test_v2_privilege_escalation( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->outer[0].is_writable = 0;
  run_matrix_v2( mini, cfg, NULL, "test_v2_escalation_writable", FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION );

  simple_writable_cfg( cfg );
  cfg->cpi_meta_signer[0] = 1;
  run_matrix_v2( mini, cfg, NULL, "test_v2_escalation_signer", FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION );
}

static void
test_v2_duplicate_metas( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[0] = 0;
  cfg->cpi_meta_writable[1] = 1;
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 100UL );
  /* v2_cpi_build numbers metas 1,2; point both at caller account 1 */
  run_matrix_v2( mini, cfg, NULL, "test_v2_duplicate_metas_oob", FD_EXECUTOR_INSTR_ERR_MISSING_ACC );

  cfg->is_deprecated=0;
  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va = v2_cpi_build( vm, cfg );
  g_v2_metas[1].account_index = 1;
  FD_TEST( fd_vm_syscall_sol_invoke_signed_v2( vm, instr_va, 0UL, 0UL, 0UL, 0UL )==FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len==100UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) )==100UL );
}

static void
test_v2_account_pointer_mismatch( fd_svm_mini_t * mini ) {
  /* The harness gives each duplicate caller slot its own serialized
     block, so referencing the second slot yields a vm_addr that differs
     from the first slot's metadata. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_outer  = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=0, .is_writable=1 };
  run_matrix_v2( mini, cfg, mut_v2_index_dup, "test_v2_account_pointer_mismatch", FD_VM_SYSCALL_ERR_INVALID_POINTER );
  run_matrix_v2( mini, cfg, NULL,             "test_v2_account_pointer_match",    FD_VM_SUCCESS );
}

static void
test_v2_metas_in_input_region( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_infos = 0;
  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va = v2_cpi_build( vm, cfg );
  FD_TEST( fd_vm_syscall_sol_invoke_signed_v2( vm, instr_va, 0UL, 0UL, 0UL, 0UL )==FD_VM_SUCCESS );

  env_build( mini, cfg );
  instr_va = v2_cpi_build( vm, cfg );
  ((fd_vm_c_instruction_t *)vm->heap)->accounts_addr = FD_VM_MEM_MAP_INPUT_REGION_START;
  FD_TEST( fd_vm_syscall_sol_invoke_signed_v2( vm, instr_va, 0UL, 0UL, 0UL, 0UL )==FD_VM_SYSCALL_ERR_INVALID_POINTER );
}

static void
test_v2_exceed_max_instruction_accounts( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va = v2_cpi_build( vm, cfg );
  ((fd_vm_c_instruction_t *)vm->heap)->accounts_len = 256UL;
  FD_TEST( fd_vm_syscall_sol_invoke_signed_v2( vm, instr_va, 0UL, 0UL, 0UL, 0UL )==FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNTS_EXCEEDED );
}

static void
test_v2_caller_changes_propagate( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_system_program;
  run_matrix_v2( mini, cfg, NULL, "test_v2_owner_change", FD_VM_SUCCESS );
  FD_TEST( !memcmp( g_acct_entries[0]->owner, fd_solana_system_program_id.uc, 32 ) );

  simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_plus1000;
  run_matrix_v2( mini, cfg, NULL, "test_v2_lamports_change", FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports==LAMPORTS + 1000UL );

  simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_dlen_to_100;
  run_matrix_v2( mini, cfg, NULL, "test_v2_dlen_change", FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len==100UL );
}

static void
hook_dlen_over_cap( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) = INIT_DLEN + MAX_PERMITTED_DATA_INCREASE + 1UL;
}

static void
test_v2_caller_realloc_over_cap( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_dlen_over_cap;
  cfg->is_deprecated = 0;
  FD_TEST( run_one_v2( mini, cfg, NULL )!=FD_VM_SUCCESS );
  FD_TEST( mini->vm->instr_ctx->txn_out->err.exec_err==FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
}

static void
test_v2_callee_changes_propagate( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 100UL );
  cfg->accts[0].data_fill = 0xAA;
  run_matrix_v2( mini, cfg, NULL, "test_v2_length_grow", FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len==100UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) )==100UL );

  simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 4UL );
  cfg->accts[0].dlen      = 16UL;
  cfg->accts[0].data_fill = 0xBB;
  run_matrix_v2( mini, cfg, NULL, "test_v2_length_shrink", FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len==4UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) )==4UL );

  simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, INIT_DLEN + MAX_PERMITTED_DATA_INCREASE + 1UL );
  run_matrix_v2( mini, cfg, NULL, "test_v2_realloc_cap_exceeded", FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );

  simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xCC, 4UL );
  cfg->accts[0].data_fill = 0xAA;
  cfg->is_deprecated=0;
  FD_TEST( run_one_v2( mini, cfg, NULL )==FD_VM_SUCCESS );
  for( ulong i=0UL; i<4UL; i++ ) FD_TEST( g_acct_entries[0]->data[i]==0xCC );
}

static void
test_v2_pda_signer( fd_svm_mini_t * mini ) {
  static uchar const seed[] = { 'v','2' };
  fd_pubkey_t pda; uchar bump;
  find_pda_two_seeds( seed, sizeof(seed), &pda, &bump );

  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].pubkey    = &pda;
  cfg->cpi_meta_signer[0] = 1;
  cfg->n_signers = 1;
  cfg->signers[0].num_seeds    = 2;
  cfg->signers[0].seed_lens[0] = (uchar)sizeof(seed);
  memcpy( cfg->signers[0].seed_data[0], seed, sizeof(seed) );
  cfg->signers[0].seed_lens[1] = 1;
  cfg->signers[0].seed_data[1][0] = bump;
  run_matrix_v2( mini, cfg, NULL, "test_v2_pda_signer", FD_VM_SUCCESS );
}

static void
test_v2_registration( void ) {
  uint const key = fd_murmur3_32( "sol_invoke_signed_v2", 20UL, 0U );
  FD_TEST( key==0xa2437f44U );

  fd_features_t features[1];
  fd_features_disable_all( features );
  FD_TEST( !fd_vm_syscall_query( key, fd_vm_syscall_set( 10UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( key, fd_vm_syscall_set( 10UL, features, 1 ) ) );

  features->invoke_signed_v2 = 11UL;
  FD_TEST( !fd_vm_syscall_query( key, fd_vm_syscall_set( 10UL, features, 0 ) ) );

  features->invoke_signed_v2 = 5UL;
  fd_vm_syscall_t const * entry = fd_vm_syscall_query( key, fd_vm_syscall_set( 10UL, features, 0 ) );
  FD_TEST( entry && entry->func==fd_vm_syscall_sol_invoke_signed_v2 );
  FD_TEST( fd_vm_syscall_query( key, fd_vm_syscall_set( 10UL, features, 1 ) ) );
  FD_TEST( fd_vm_syscall_query( key, fd_vm_syscall_set( 0UL, NULL, 0 ) ) );
}

int
main( int argc, char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );

  test_escalation_writable                    ( mini );
  test_signer_demotion                        ( mini );
  test_cpi_demotion_input_region_not_clobbered( mini );

  /* ===== Account translation ===== */
  test_missing_account                          ( mini );
  test_duplicate_accounts                       ( mini );
  test_executable_account                       ( mini );
  test_cpi_dup_writable_or_merge                ( mini );
  test_cpi_dup_signer_or_merge                  ( mini );
  test_empty_data_account                       ( mini );
  test_max_data_length                          ( mini );
  test_zero_account_cpi                         ( mini );
  test_zero_data_cpi                            ( mini );
  test_max_instruction_accounts_at_limit        ( mini );
  test_exceed_max_account_infos                 ( mini );
  test_account_infos_at_max_limit               ( mini );
  test_exceed_max_instruction_accounts          ( mini );
  test_carrier_overflow_max_instruction_accounts( mini );
  test_mixed_carrier                            ( mini );

  /* ===== Pointer equality checks ===== */
  test_bad_owner_addr                     ( mini );
  test_bad_lamports_addr                  ( mini );
  test_bad_data_addr                      ( mini );
  test_account_infos_array_in_input_region( mini );
  test_account_info_struct_in_input_region( mini );
  test_data_refcell_vec_in_input_region   ( mini );
  test_data_in_rodata                     ( mini );

  /* ===== lamports / owner / data update propagation ===== */
  test_length_grow_propagation                     ( mini );
  test_length_shrink_propagation                   ( mini );
  test_lamports_change                             ( mini );
  test_owner_change                                ( mini );
  test_region_size_update                          ( mini );
  test_region_size_shrink                          ( mini );
  test_region_size_unchanged_when_callee_no_modify ( mini );
  test_lamports_noop                               ( mini );
  test_owner_noop                                  ( mini );
  test_data_noop                                   ( mini );
  test_lamports_change_readonly                    ( mini );
  test_owner_change_readonly                       ( mini );
  test_owner_change_to_system_program              ( mini );
  test_lamports_uint64_max                         ( mini );
  test_lamports_drain_to_zero                      ( mini );
  test_multi_field_update_in_cpi                   ( mini );
  test_owner_change_last_ordering                  ( mini );
  test_executable_flag_immutable_via_cpi           ( mini );
  test_caller_view_propagated_via_update_callee_acc( mini );

  /* ===== Realloc / data growth ===== */
  test_realloc_cap_exact_boundary         ( mini );
  test_realloc_to_exact_cap               ( mini );
  test_realloc_cap_exceeded               ( mini );
  test_callee_modifies_outer_readonly     ( mini );
  test_empty_grown_to_nonzero             ( mini );
  test_already_at_max_grow_attempt        ( mini );
  test_callee_writes_within_data          ( mini );
  test_callee_writes_past_dlen            ( mini );
  test_growth_budget_exhausted            ( mini );
  test_multi_account_realloc_within_budget( mini );
  test_shrink_to_zero                     ( mini );
  test_shrink_below_orig_data_len         ( mini );
  test_shared_account_first_write         ( mini );

  /* ===== Readonly account mutations ===== */
  test_callee_readonly_with_caller_changed_dlen ( mini );
  test_callee_readonly_with_caller_changed_owner( mini );

  /* ===== PDA signers ===== */
  test_pda_signer_valid                 ( mini );
  test_pda_signer_invalid_seeds         ( mini );
  test_pda_signer_multiple              ( mini );
  test_empty_signer_seeds               ( mini );
  test_too_many_signers                 ( mini );
  test_too_many_seeds_per_signer        ( mini );
  test_seed_too_long                    ( mini );

  /* ===== Borrow lifecycle ===== */
  test_entry_borrow_conflict                   ( mini );
  test_borrow_lifecycle                        ( mini );
  test_callee_borrow_modify_release_lifecycle  ( mini );
  test_caller_borrow_released_before_cpi       ( mini );
  test_sequential_cpis_re_borrow               ( mini );

  /* ===== Stack depth / sequential ===== */
  test_stack_depth_limit                  ( mini );
  test_trace_overflow_early               ( mini );
  test_trace_commit                       ( mini );
  test_trace_commit_sequence              ( mini );
  test_trace_commit_native                ( mini );
  test_sequential_cpis                    ( mini );
  test_sequential_cpis_state_visible      ( mini );
  test_sequential_cpis_modify_same_account( mini );

  /* ===== Error propagation / restricted programs ===== */
  test_callee_returns_error                ( mini );
  test_cpi_to_authorized_program_restricted( mini );
  test_callee_cu_exhaustion_during         ( mini );
  test_cpi_caller_input_bounds_after_shrink( mini );
  test_cpi_callee_materializes_shared_caller_region( mini );

  /* ===== sol_invoke_signed_v2 ===== */
  test_v2_registration                   ();
  test_v2_basic                          ( mini );
  test_v2_requires_abi_v1                ( mini );
  test_v2_bad_instruction_addr           ( mini );
  test_v2_invalid_meta                   ( mini );
  test_v2_privilege_escalation           ( mini );
  test_v2_duplicate_metas                ( mini );
  test_v2_account_pointer_mismatch       ( mini );
  test_v2_metas_in_input_region          ( mini );
  test_v2_exceed_max_instruction_accounts( mini );
  test_v2_caller_changes_propagate       ( mini );
  test_v2_caller_realloc_over_cap        ( mini );
  test_v2_callee_changes_propagate       ( mini );
  test_v2_pda_signer                     ( mini );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
