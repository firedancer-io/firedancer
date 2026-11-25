#ifndef HEADER_fd_src_ballet_sbpf_fd_sbpf_loader_h
#define HEADER_fd_src_ballet_sbpf_fd_sbpf_loader_h

/* fd_sbpf_loader prepares an sBPF program for execution.  This involves
   parsing and dynamic relocation.

   Due to historical reasons, this loader is neither a pure static
   linker nor a real dynamic loader.  The lenient path loads sections
   and performs dynamic relocation; the strict SBPF v3 path loads
   read-only and text segments from the program header table. */

#include "../../util/fd_util_base.h"
#include "../elf/fd_elf64.h"

/* Error types ********************************************************/

#define FD_SBPF_PROG_RODATA_ALIGN 8UL

/* https://github.com/anza-xyz/sbpf/blob/v0.12.2/src/elf_parser/mod.rs#L17 */
#define FD_SBPF_ELF_PARSER_SUCCESS                           ( 0)
#define FD_SBPF_ELF_PARSER_ERR_INVALID_FILE_HEADER           (-1)
#define FD_SBPF_ELF_PARSER_ERR_INVALID_PROGRAM_HEADER        (-2)
#define FD_SBPF_ELF_PARSER_ERR_INVALID_SECTION_HEADER        (-3)
#define FD_SBPF_ELF_PARSER_ERR_INVALID_STRING                (-4)
#define FD_SBPF_ELF_PARSER_ERR_STRING_TOO_LONG               (-5)
#define FD_SBPF_ELF_PARSER_ERR_OUT_OF_BOUNDS                 (-6)
#define FD_SBPF_ELF_PARSER_ERR_INVALID_SIZE                  (-7)
#define FD_SBPF_ELF_PARSER_ERR_OVERLAP                       (-8)
#define FD_SBPF_ELF_PARSER_ERR_SECTION_NOT_IN_ORDER          (-9)
#define FD_SBPF_ELF_PARSER_ERR_NO_SECTION_NAME_STRING_TABLE  (-10)
#define FD_SBPF_ELF_PARSER_ERR_INVALID_DYNAMIC_SECTION_TABLE (-11)
#define FD_SBPF_ELF_PARSER_ERR_INVALID_RELOCATION_TABLE      (-12)
#define FD_SBPF_ELF_PARSER_ERR_INVALID_ALIGNMENT             (-13)
#define FD_SBPF_ELF_PARSER_ERR_NO_STRING_TABLE               (-14)
#define FD_SBPF_ELF_PARSER_ERR_NO_DYNAMIC_STRING_TABLE       (-15)

/* Map Rust ElfError (elf.rs v0.12.2) to C error codes */
/* https://github.com/anza-xyz/sbpf/blob/v0.12.2/src/elf.rs#L40-L66 */
#define FD_SBPF_ELF_SUCCESS                                  (  0)
#define FD_SBPF_ELF_ERR_FAILED_TO_PARSE                      ( -1)
#define FD_SBPF_ELF_ERR_ENTRYPOINT_OUT_OF_BOUNDS             ( -2)
#define FD_SBPF_ELF_ERR_INVALID_ENTRYPOINT                   ( -3)
#define FD_SBPF_ELF_ERR_FAILED_TO_GET_SECTION                ( -4)
#define FD_SBPF_ELF_ERR_UNRESOLVED_SYMBOL                    ( -5)
#define FD_SBPF_ELF_ERR_SECTION_NOT_FOUND                    ( -6)
#define FD_SBPF_ELF_ERR_RELATIVE_JUMP_OUT_OF_BOUNDS          ( -7)
#define FD_SBPF_ELF_ERR_SYMBOL_HASH_COLLISION                ( -8)
#define FD_SBPF_ELF_ERR_WRONG_ENDIANNESS                     ( -9)
#define FD_SBPF_ELF_ERR_WRONG_ABI                            (-10)
#define FD_SBPF_ELF_ERR_WRONG_MACHINE                        (-11)
#define FD_SBPF_ELF_ERR_WRONG_CLASS                          (-12)
#define FD_SBPF_ELF_ERR_NOT_ONE_TEXT_SECTION                 (-13)
#define FD_SBPF_ELF_ERR_WRITABLE_SECTION_NOT_SUPPORTED       (-14)
#define FD_SBPF_ELF_ERR_ADDRESS_OUTSIDE_LOADABLE_SECTION     (-15)
#define FD_SBPF_ELF_ERR_INVALID_VIRTUAL_ADDRESS              (-16)
#define FD_SBPF_ELF_ERR_UNKNOWN_RELOCATION                   (-17)
#define FD_SBPF_ELF_ERR_FAILED_TO_READ_RELOCATION_INFO       (-18)
#define FD_SBPF_ELF_ERR_WRONG_TYPE                           (-19)
#define FD_SBPF_ELF_ERR_UNKNOWN_SYMBOL                       (-20)
#define FD_SBPF_ELF_ERR_VALUE_OUT_OF_BOUNDS                  (-21)
#define FD_SBPF_ELF_ERR_UNSUPPORTED_SBPF_VERSION             (-22)
#define FD_SBPF_ELF_ERR_INVALID_PROGRAM_HEADER               (-23)

/* https://github.com/anza-xyz/sbpf/blob/v0.12.2/src/program.rs */
#define FD_SBPF_VERSION_COUNT (5U)
#define FD_SBPF_V0            (0U)
#define FD_SBPF_V1            (1U)
#define FD_SBPF_V2            (2U)
#define FD_SBPF_V3            (3U)
#define FD_SBPF_V4            (4U)
#define FD_SBPF_RESERVED      (FD_SBPF_VERSION_COUNT)

/* FD_SBPF_ENTRYPOINT_HASH is the murmur3_32 hash of "entrypoint".
   FD_SBPF_ENTRYPOINT_PC is the PC whose fd_pchash is that hash. */
#define FD_SBPF_ENTRYPOINT_PC   (0xb00c380U)
#define FD_SBPF_ENTRYPOINT_HASH (0x71e3cf81U) /* fd_pchash( FD_SBPF_ENTRYPOINT_PC ) */

#define E_FLAGS_SBPF_V2         (0x20U)

/* Program struct *****************************************************/

/* fd_sbpf_calldests is a bit vector of valid call destinations.
   Should be configured to fit any possible program counter.  The max
   program counter is <size of ELF binary> divided by 8. */

#define SET_NAME fd_sbpf_calldests
#include "../../util/tmpl/fd_set_dynamic.c"

/* The sbpf program footprint is large when stricter elf headers are
   not enabled due to the calldests bitmap being included.  So, the
   total footprint of the sbpf_program is the size of the sbpf_program
   struct plus the calldests bitmap.

   The calldests bitmap is variable with the text_cnt.  A loose bound on
   the textcnt is the max size of an account / 8.  So, the max possible
   text_cnt is 1310720.  So the footprint of the sbpf_calldests is as
   follows:
   sizeof(SET_(private_t))-sizeof(SET_(t)) + sizeof(SET_(t))*SET_(private_word_cnt)( max )
   private_word_cnt(1310720) = 20480
   sizeof(SET_(t)) = 8 (ulong)
   sizeof(SET_(private_t)) = 32
   */
#define FD_SBPF_TEXT_CNT_MAX (FD_RUNTIME_ACC_SZ_MAX / 8UL)
#define FD_SBPF_CALLDESTS_PRIVATE_WORD_CNT ( (FD_SBPF_TEXT_CNT_MAX +63UL)>>6 )
#define FD_SBPF_PROGRAM_FOOTPRINT                                      \
  FD_LAYOUT_FINI( FD_LAYOUT_APPEND( FD_LAYOUT_APPEND( FD_LAYOUT_INIT,  \
    alignof(fd_sbpf_program_t), sizeof(fd_sbpf_program_t) ),           \
    alignof(fd_sbpf_calldests_private_t),                              \
    sizeof(fd_sbpf_calldests_private_t)-sizeof(ulong) + sizeof(ulong)*FD_SBPF_CALLDESTS_PRIVATE_WORD_CNT ), \
    alignof(fd_sbpf_program_t) )

/* fd_sbpf_syscall_func_t is a callback implementing an sBPF syscall.
   vm is a handle to the running VM.  Returns 0 on success or an integer
   error code on failure.

   IMPORTANT SAFETY TIP!  See notes in
   flamenco/vm/syscall/fd_vm_syscall.h on what a syscall should expect
   to see and expect to return. */

/* FIXME: THIS BELONGS IN FLAMENCO/VM */

typedef int
(*fd_sbpf_syscall_func_t)( void *  vm,
                           ulong   arg0,
                           ulong   arg1,
                           ulong   arg2,
                           ulong   arg3,
                           ulong   arg4 );

/* Syscall sets.  A syscall is callable iff its gate bit is in the set.
   BASE is in every set. */

#define FD_SBPF_SYSCALL_BASE            (0x01U)
#define FD_SBPF_SYSCALL_NODEPLOY        (0x02U) /* absent when deploying */
#define FD_SBPF_SYSCALL_SHA512          (0x04U)
#define FD_SBPF_SYSCALL_BIG_MOD_EXP     (0x08U)
#define FD_SBPF_SYSCALL_MULTI3          (0x10U)
#define FD_SBPF_SYSCALL_ALL             (0x1fU)

/* FD_SBPF_SYSCALLS lists all syscalls as
   X( murmur3_32(name), name, VM handler, gate ).
   FIXME: THIS ALSO PROBABLY BELONGS IN FLAMENCO/VM */

#if FD_HAS_S2NBIGNUM
#define FD_SBPF_SYSCALLS_BIG_MOD_EXP( X ) \
  X( 0x780e4c15U, "sol_big_mod_exp", fd_vm_syscall_sol_big_mod_exp, FD_SBPF_SYSCALL_BIG_MOD_EXP )
#else
#define FD_SBPF_SYSCALLS_BIG_MOD_EXP( X )
#endif

#define FD_SBPF_SYSCALLS( X ) \
  X( 0xb6fc1a11U, "abort",                                 fd_vm_syscall_abort,                                 FD_SBPF_SYSCALL_BASE            ) \
  X( 0x686093bbU, "sol_panic_",                            fd_vm_syscall_sol_panic,                             FD_SBPF_SYSCALL_BASE            ) \
  X( 0x83f00e8fU, "sol_alloc_free_",                       fd_vm_syscall_sol_alloc_free,                        FD_SBPF_SYSCALL_NODEPLOY        ) \
  X( 0x207559bdU, "sol_log_",                              fd_vm_syscall_sol_log,                               FD_SBPF_SYSCALL_BASE            ) \
  X( 0x5c2a3178U, "sol_log_64_",                           fd_vm_syscall_sol_log_64,                            FD_SBPF_SYSCALL_BASE            ) \
  X( 0x52ba5096U, "sol_log_compute_units_",                fd_vm_syscall_sol_log_compute_units,                 FD_SBPF_SYSCALL_BASE            ) \
  X( 0x7ef088caU, "sol_log_pubkey",                        fd_vm_syscall_sol_log_pubkey,                        FD_SBPF_SYSCALL_BASE            ) \
  X( 0x9377323cU, "sol_create_program_address",            fd_vm_syscall_sol_create_program_address,            FD_SBPF_SYSCALL_BASE            ) \
  X( 0x48504a38U, "sol_try_find_program_address",          fd_vm_syscall_sol_try_find_program_address,          FD_SBPF_SYSCALL_BASE            ) \
  X( 0x11f49d86U, "sol_sha256",                            fd_vm_syscall_sol_sha256,                            FD_SBPF_SYSCALL_BASE            ) \
  X( 0xd7793abbU, "sol_keccak256",                         fd_vm_syscall_sol_keccak256,                         FD_SBPF_SYSCALL_BASE            ) \
  X( 0x17e40350U, "sol_secp256k1_recover",                 fd_vm_syscall_sol_secp256k1_recover,                 FD_SBPF_SYSCALL_BASE            ) \
  X( 0x9229cdccU, "sol_sha512",                            fd_vm_syscall_sol_sha512,                            FD_SBPF_SYSCALL_SHA512          ) \
  X( 0xd56b5fe9U, "sol_get_clock_sysvar",                  fd_vm_syscall_sol_get_clock_sysvar,                  FD_SBPF_SYSCALL_BASE            ) \
  X( 0x23a29a61U, "sol_get_epoch_schedule_sysvar",         fd_vm_syscall_sol_get_epoch_schedule_sysvar,         FD_SBPF_SYSCALL_BASE            ) \
  X( 0xbf7188f6U, "sol_get_rent_sysvar",                   fd_vm_syscall_sol_get_rent_sysvar,                   FD_SBPF_SYSCALL_BASE            ) \
  X( 0x188a0031U, "sol_get_last_restart_slot",             fd_vm_syscall_sol_get_last_restart_slot_sysvar,      FD_SBPF_SYSCALL_BASE            ) \
  X( 0x13c1b505U, "sol_get_sysvar",                        fd_vm_syscall_sol_get_sysvar,                        FD_SBPF_SYSCALL_BASE            ) \
  X( 0x5be92f4aU, "sol_get_epoch_stake",                   fd_vm_syscall_sol_get_epoch_stake,                   FD_SBPF_SYSCALL_BASE            ) \
  X( 0x717cc4a3U, "sol_memcpy_",                           fd_vm_syscall_sol_memcpy,                            FD_SBPF_SYSCALL_BASE            ) \
  X( 0x434371f8U, "sol_memmove_",                          fd_vm_syscall_sol_memmove,                           FD_SBPF_SYSCALL_BASE            ) \
  X( 0x5fdcde31U, "sol_memcmp_",                           fd_vm_syscall_sol_memcmp,                            FD_SBPF_SYSCALL_BASE            ) \
  X( 0x3770fb22U, "sol_memset_",                           fd_vm_syscall_sol_memset,                            FD_SBPF_SYSCALL_BASE            ) \
  X( 0xa22b9c85U, "sol_invoke_signed_c",                   fd_vm_syscall_cpi_c,                                 FD_SBPF_SYSCALL_BASE            ) \
  X( 0xd7449092U, "sol_invoke_signed_rust",                fd_vm_syscall_cpi_rust,                              FD_SBPF_SYSCALL_BASE            ) \
  X( 0xa226d3ebU, "sol_set_return_data",                   fd_vm_syscall_sol_set_return_data,                   FD_SBPF_SYSCALL_BASE            ) \
  X( 0x5d2245e4U, "sol_get_return_data",                   fd_vm_syscall_sol_get_return_data,                   FD_SBPF_SYSCALL_BASE            ) \
  X( 0x7317b434U, "sol_log_data",                          fd_vm_syscall_sol_log_data,                          FD_SBPF_SYSCALL_BASE            ) \
  X( 0xadb8efc8U, "sol_get_processed_sibling_instruction", fd_vm_syscall_sol_get_processed_sibling_instruction, FD_SBPF_SYSCALL_BASE            ) \
  X( 0x85532d94U, "sol_get_stack_height",                  fd_vm_syscall_sol_get_stack_height,                  FD_SBPF_SYSCALL_BASE            ) \
  X( 0xfdba2b3bU, "sol_get_epoch_rewards_sysvar",          fd_vm_syscall_sol_get_epoch_rewards_sysvar,          FD_SBPF_SYSCALL_BASE            ) \
  X( 0xaa2607caU, "sol_curve_validate_point",              fd_vm_syscall_sol_curve_validate_point,              FD_SBPF_SYSCALL_BASE            ) \
  X( 0xdd1c41a6U, "sol_curve_group_op",                    fd_vm_syscall_sol_curve_group_op,                    FD_SBPF_SYSCALL_BASE            ) \
  X( 0x60a40880U, "sol_curve_multiscalar_mul",             fd_vm_syscall_sol_curve_multiscalar_mul,             FD_SBPF_SYSCALL_BASE            ) \
  X( 0x080c98b0U, "sol_curve_decompress",                  fd_vm_syscall_sol_curve_decompress,                  FD_SBPF_SYSCALL_BASE            ) \
  X( 0xf111a47eU, "sol_curve_pairing_map",                 fd_vm_syscall_sol_curve_pairing_map,                 FD_SBPF_SYSCALL_BASE            ) \
  X( 0xae0c318bU, "sol_alt_bn128_group_op",                fd_vm_syscall_sol_alt_bn128_group_op,                FD_SBPF_SYSCALL_BASE            ) \
  X( 0x334fd5edU, "sol_alt_bn128_compression",             fd_vm_syscall_sol_alt_bn128_compression,             FD_SBPF_SYSCALL_BASE            ) \
  X( 0xc4947c21U, "sol_poseidon",                          fd_vm_syscall_sol_poseidon,                          FD_SBPF_SYSCALL_BASE            ) \
  X( 0xdb0f6d13U, "sol_multi3",                            fd_vm_syscall_sol_multi3,                            FD_SBPF_SYSCALL_MULTI3          ) \
  FD_SBPF_SYSCALLS_BIG_MOD_EXP( X )

/* Syscall tables are perfect hash tables indexed by
   FD_SBPF_SYSCALL_SLOT( key ).  Unused slots have a zero gate. */

#define FD_SBPF_SYSCALL_SLOT_CNT    (128UL)
#define FD_SBPF_SYSCALL_SLOT( key ) (((uint)(key)*0x0a3450fdU)>>25)

struct fd_sbpf_syscall {
  uint key;  /* Murmur3-32 hash of function name */
  uint gate; /* FD_SBPF_SYSCALL_* bit */
};

typedef struct fd_sbpf_syscall fd_sbpf_syscall_t;

extern fd_sbpf_syscall_t const fd_sbpf_syscall_tbl[ FD_SBPF_SYSCALL_SLOT_CNT ];

/* fd_sbpf_syscall_test returns 1 if key is a syscall in set (bit-or of
   FD_SBPF_SYSCALL_*) and 0 otherwise. */

FD_FN_PURE static inline int
fd_sbpf_syscall_test( uint key,
                      uint set ) {
  fd_sbpf_syscall_t const * e = fd_sbpf_syscall_tbl + FD_SBPF_SYSCALL_SLOT( key );
  return (e->key==key) & !!(e->gate & set);
}

/* fd_sbpf_elf_info_t contains basic information extracted from an ELF
   binary. Indicates how much scratch memory and buffer size is required
   to fully load the program. */

struct fd_sbpf_elf_info {
  ulong bin_sz;   /* size of ELF binary */

  ulong calldests_max;  /* Size of calldests set */
  uint  text_off;       /* Offset of text within the assembled rodata image */
  uint  text_cnt;       /* Instruction count */
  ulong text_sz;        /* size of text segment. Guaranteed to be <= bin_sz. */

  /* Size of the buffer the loader assembles the program into, computed at
     peek.  This is exactly the buffer the program cache must allocate:
       - strict (v3+):       rodata + text segments (text_off + text_sz)
       - lenient fast path:  the assembled rodata image (highest ro section
                             end) -- exact size, no scratch buffer needed.
                             Selected only when the read-only sections already
                             sit at their file offsets (section address ==
                             file offset), so the image needs no section
                             repositioning, only zeroing of the gaps between
                             and around the read-only slices.
       - lenient legacy path: bin_sz -- the loader relocates in place over the
                             full ELF image (and may read the unused account
                             tail), so it needs the whole binary plus scratch
     fd_sbpf_loader_is_legacy_lenient() selects the scratch path when
     load_buf_sz==bin_sz, including fast-eligible images ending at EOF. */
  ulong load_buf_sz;

  /* Known section indices
     In [-1,USHORT_MAX) where -1 means "not found" */
  int shndx_text;
  int shndx_symtab;
  int shndx_strtab;
  int shndx_dyn;
  int shndx_dynstr;
  int shndx_dynsymtab; /* Section header index of the dynamic symbol table */

  /* Known program header indices (like shndx_*) */
  int phndx_dyn;

  /* Dynamic relocation table entries */
  uint dt_rel_off; /* File offset of dynamic relocation table */
  uint dt_rel_sz;  /* Byte size of dynamic relocation table */

  /* SBPF version, SIMD-0161 */
  ulong sbpf_version;

  /* Detail of the most recent FD_SBPF_ELF_ERR_* failure, consumed by
     fd_sbpf_elf_err_cstr.  Only meaningful right after a failed peek or
     load.  err_parser is the FD_SBPF_ELF_PARSER_* code behind a
     FAILED_TO_PARSE (or STRING_TOO_LONG's arguments live in err_arg*).
     err_arg0/err_arg1 and err_name hold the per-error arguments, see
     fd_sbpf_elf_err_cstr. */
  int   err_parser;
  ulong err_arg0;
  ulong err_arg1;
  ulong err_name_len;
  uchar err_name[ 64 ];
};
typedef struct fd_sbpf_elf_info fd_sbpf_elf_info_t;

/* fd_sbpf_loader_is_legacy_lenient selects the scratch-based lenient load
   path when load_buf_sz==bin_sz.  This conservatively includes fast-eligible
   lenient images whose read-only image ends at EOF. */
FD_FN_PURE static inline int
fd_sbpf_loader_is_legacy_lenient( fd_sbpf_elf_info_t const * info ) {
  return info->load_buf_sz==info->bin_sz;
}

/* fd_sbpf_program_t describes a loaded program in memory.

   [rodata,rodata+info.load_buf_sz) is an externally allocated buffer
   holding the read-only segment to be loaded into the VM.  On the
   legacy lenient path load_buf_sz is bin_sz, which is larger than the
   area mapped into the VM (rodata_sz).

   [text,text+8*text_cnt) is a sub-region of the read-only segment
   containing executable code.

   We need to maintain a separate value tracking the entrypoint calldest
   because we lay out our calldests in a set instead of a map (like
   Agave does), which is more performant but comes with a few footguns.
   Since we only store the target PC and not a keypair of <hash, target
   PC>, we need to make sure we unregister the correct target PC from
   the map. For all other cases besides the b"entrypoint" string, we can
   simply check for membership within the calldests set because the
   32-bit murmur3 hash function is bijective, implying key collision iff
   value collision. However, the b"entrypoint" string is a special case
   because the key is the hardcoded hash of the b"entrypoint" string,
   but the value can correspond to any target PC. This means that
   someone could register several different target PCs with the same
   entrypoint PC, and we cannot figure out which target PC we must
   unregister. Additionally, we would not be able to check for
   collisions for multiple registered b"entrypoint" strings with
   different target PCs.

   Once entry_pc is set, any future calls to set the entry_pc within the
   loader will error out with FD_SBPF_ELF_ERR_SYMBOL_HASH_COLLISION. */

struct __attribute__((aligned(32UL))) fd_sbpf_program {
  fd_sbpf_elf_info_t info;

  /* rodata segment to be mapped into VM memory */
  void * rodata;     /* rodata segment data */
  ulong  rodata_sz;  /* size of read-only data */

  /* text section within rodata segment */
  ulong * text;
  ulong   entry_pc;  /* entrypoint PC (at text[ entry_pc ]). ULONG_MAX if not set. */

  /* Bit vector of valid call destinations. */
  void * calldests_shmem;
  /* Local join to bit vector of valid call destinations (target PCs) */
  fd_sbpf_calldests_t * calldests;
};
typedef struct fd_sbpf_program fd_sbpf_program_t;

struct fd_sbpf_loader_config {
  union {
   int elf_deploy_checks;
   int reject_broken_elfs;
  };
  uint sbpf_min_version;
  uint sbpf_max_version;
};
typedef struct fd_sbpf_loader_config fd_sbpf_loader_config_t;

/* Prototypes *********************************************************/

FD_PROTOTYPES_BEGIN

/* fd_sbpf_elf_peek partially parses the given ELF file in memory region
   [bin,bin+bin_sz)  Populates `info`.  Returns FD_SBPF_ELF_SUCCESS (0)
   on success.  On failure, returns a negative FD_SBPF_ELF_ERR_* error
   code, and the contents of `info` are unspecified.

   elf_deploy_checks: The Agave ELF loader introduced additional checks
   that would fail on (certain) existing mainnet programs. Since it is
   impossible to retroactively enforce these checks on already deployed programs,
   a guard flag is used to enable these checks only when deploying programs.

   sbpf_min_version, sbpf_max_version: determine the min, max SBPF version
   allowed, version is retrieved from the ELF header. See SIMD-0161. */

int
fd_sbpf_elf_peek( fd_sbpf_elf_info_t *            info,
                  void const *                    bin,
                  ulong                           bin_sz,
                  fd_sbpf_loader_config_t const * config );

/* fd_sbpf_program_{align,footprint} return the alignment and size
   requirements of the memory region backing the fd_sbpf_program_t
   object. */

FD_FN_CONST ulong
fd_sbpf_program_align( void );

FD_FN_PURE ulong
fd_sbpf_program_footprint( fd_sbpf_elf_info_t const * info );

/* fd_sbpf_program_new formats prog_mem to hold an fd_sbpf_program_t.
   prog_mem must match footprint requirements of the given elf_info.
   elf_info may be deallocated on return.

   rodata is the read-only segment buffer that the program is configured
   against and must be valid for the lifetime of the program object. It
   should also meet the alignment requirements of the program object.
   */

fd_sbpf_program_t *
fd_sbpf_program_new( void *                     prog_mem,
                     fd_sbpf_elf_info_t const * elf_info,
                     void *                     rodata );

/* fd_sbpf_program_load loads an eBPF program for execution.

   prog is a program object allocated with fd_sbpf_program_new and must
   match the footprint requirements of this ELF file.

   Initializes and populates the program struct with information about
   the program and prepares the read-only segment provided in
   fd_sbpf_program_new. This includes performing relocations in the
   ELF file and zeroing gaps between rodata sections.

   Memory region [bin,bin+bin_sz) contains the ELF file to be loaded.

   syscall_set is the set of available syscalls (bit-or of
   FD_SBPF_SYSCALL_*) and will be checked against when registering
   calldests for potential symbol collisions.

   scratch should be a pointer to a scratch area with size scratch_sz,
   used to allocate a temporary buffer for the parsed rodata sections
   before copying it back into the rodata.  recommended size is bin_sz.

   On success, returns FD_SBPF_ELF_SUCCESS (0).
   On error, returns a negative FD_SBPF_ELF_ERR_* code.

   ### Compliance

   As of writing, this loader is conformant with Solana SBPF v0.12.2,
   SBPF versions V0, V1, and V2.
   */

int
fd_sbpf_program_load( fd_sbpf_program_t *             prog,
                      void const *                    bin,
                      ulong                           bin_sz,
                      uint                            syscall_set,
                      fd_sbpf_loader_config_t const * config,
                      void *                          scratch,
                      ulong                           scratch_sz );

/* fd_sbpf_program_delete destroys the program object and unformats the
   memory regions holding it. */

void *
fd_sbpf_program_delete( fd_sbpf_program_t * program );

/* fd_sbpf_elf_err_cstr renders the FD_SBPF_ELF_ERR_* code err, together
   with the detail recorded in info by the failed fd_sbpf_elf_peek or
   fd_sbpf_program_load call, as the Display text of the corresponding
   sbpf ElfError (elf.rs, elf_parser/mod.rs).  Writes a cstr to buf of
   capacity buf_sz and returns the number of bytes written (excluding
   the NUL).  Names that are not valid UTF-8 are rendered as the
   replacement character sequence, matching String::from_utf8_lossy for
   the common case of a single run of invalid bytes. */

ulong
fd_sbpf_elf_err_cstr( fd_sbpf_elf_info_t const * info,
                      int                        err,
                      char *                     buf,
                      ulong                      buf_sz );

/* SBPF versions and features. This should stay in sync with the macro
   definitions in fd_vm_private.h until they are removed (once Agave
   cleans up the jump table).
   https://github.com/anza-xyz/sbpf/blob/v0.12.2/src/program.rs#L28 */

#define FD_VM_SBPF_DYNAMIC_STACK_FRAMES_ALIGN (64U)

/* SIMD-0166 */
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L32-L34 */
static inline int fd_sbpf_manual_stack_frame_bump_enabled            ( ulong v ) { return v==FD_SBPF_V1 || v==FD_SBPF_V2; }

/* SIMD-0174 */
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L41-L43 */
static inline int fd_sbpf_enable_pqr_enabled                         ( ulong v ) { return v==FD_SBPF_V2; }
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L45-L47 */
static inline int fd_sbpf_explicit_sign_extension_of_results_enabled ( ulong v ) { return v==FD_SBPF_V2; }
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L49-L51 */
static inline int fd_sbpf_swap_sub_reg_imm_operands_enabled          ( ulong v ) { return v==FD_SBPF_V2; }
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L53-L55 */
static inline int fd_sbpf_disable_neg_enabled                        ( ulong v ) { return v==FD_SBPF_V2; }

/* SIMD-0173 */
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L58-L60 */
static inline int fd_sbpf_callx_uses_src_reg_enabled                 ( ulong v ) { return v==FD_SBPF_V2; }
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L62-L64 */
static inline int fd_sbpf_disable_lddw_enabled                       ( ulong v ) { return v==FD_SBPF_V2; }
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L66-L68 */
static inline int fd_sbpf_disable_le_enabled                         ( ulong v ) { return v==FD_SBPF_V2; }
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L70-L72 */
static inline int fd_sbpf_move_memory_ix_classes_enabled             ( ulong v ) { return v==FD_SBPF_V2; }

/* SIMD-0178 */
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L75-L77 */
static inline int fd_sbpf_static_syscalls_enabled                    ( ulong v ) { return v>=FD_SBPF_V3; }

/* SIMD-0189 */
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L79-L81 */
static inline int fd_sbpf_enable_stricter_elf_headers_enabled        ( ulong v ) { return v>=FD_SBPF_V3; }
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L83-L85 */
static inline int fd_sbpf_enable_lower_rodata_vaddr_enabled          ( ulong v ) { return v>=FD_SBPF_V3; }

/* SIMD-0377 */
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L87-L89 */
static inline int fd_sbpf_enable_jmp32_enabled                       ( ulong v ) { return v>=FD_SBPF_V3; }
/* https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/program.rs#L91-L93 */
static inline int fd_sbpf_callx_uses_dst_reg_enabled                 ( ulong v ) { return v>=FD_SBPF_V3; }

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_sbpf_fd_sbpf_loader_h */
