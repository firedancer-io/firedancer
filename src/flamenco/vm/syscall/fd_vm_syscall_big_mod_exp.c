#include "fd_vm_syscall.h"

#if FD_HAS_S2NBIGNUM

#include "../../../ballet/bigint/fd_big_mod_exp.h"

/* sol_big_mod_exp (SIMD-0529): result = (base ^ exponent) mod modulus.

   All operands and the result are little-endian unsigned integers; the
   modulus must be odd and > 1.  The computation lives in ballet
   (fd_big_mod_exp, wrapping s2n-bignum); this file handles the syscall
   ABI: reading params, validating, the compute-unit cost model, and
   writing the result.

   The syscall is gated behind the enable_big_mod_exp_syscall feature
   (registration in fd_vm_syscall.c); if it runs, the feature is active. */

/* SIMD-0529 cost-model constants. */
#define FD_BIG_MOD_EXP_BASE_CU                           (50UL)
#define FD_BIG_MOD_EXP_MULT_COMPLEXITY_CONSTANT          (22UL)
#define FD_BIG_MOD_EXP_SETUP_MULTIPLICATIONS             (12UL)
#define FD_BIG_MOD_EXP_MULTIPLICATIONS_PER_EXPONENT_WORD (80UL)
#define FD_BIG_MOD_EXP_CU_DIVISOR                        ( 4UL)
#define FD_BIG_MOD_EXP_MOD_REDUCTION_CU_DIVISOR          (15UL)

/* BigModExpParams as laid out in VM memory (repr(C), 48 bytes, 8-byte
   aligned).  Pointers are VM virtual addresses. */
struct __attribute__((packed)) fd_vm_big_mod_exp_params {
  ulong base;          /* vaddr */
  ulong base_len;
  ulong exponent;      /* vaddr */
  ulong exponent_len;
  ulong modulus;       /* vaddr */
  ulong modulus_len;
};
typedef struct fd_vm_big_mod_exp_params fd_vm_big_mod_exp_params_t;

/* mult_complexity per SIMD-0529 */
static inline ulong
fd_big_mod_exp_mult_complexity( ulong operand_words ) {
  return operand_words*operand_words + FD_BIG_MOD_EXP_MULT_COMPLEXITY_CONSTANT;
}

/* adjusted_exponent_length per SIMD-0529 (EIP-198 form), over the
   little-endian exponent exp[0,exp_len). */
static ulong
fd_big_mod_exp_adjusted_exponent_length( uchar const * exp,
                                         ulong         exp_len ) {
  if( exp_len<=32UL ) {
    /* highest set bit index (0-based) over the whole value; 0 if zero */
    for( ulong i=exp_len; i-->0UL; ) {
      if( exp[i] ) return i*8UL + (ulong)fd_ulong_find_msb( (ulong)exp[i] );
    }
    return 0UL;
  }
  /* exp_len>32 */
  ulong base_term = 8UL*( exp_len-32UL );
  ulong lo        = exp_len-32UL;
  for( ulong i=exp_len; i-->lo; ) {
    if( exp[i] ) return base_term + (i-lo)*8UL + (ulong)fd_ulong_find_msb( (ulong)exp[i] );
  }
  return base_term;
}

/* decoded exponent == 1 (little-endian) */
static inline int
fd_big_mod_exp_exponent_is_one( uchar const * exp,
                                ulong         exp_len ) {
  if( FD_UNLIKELY( exp_len==0UL ) ) return 0;
  if( exp[0]!=1U ) return 0;
  for( ulong i=1UL; i<exp_len; i++ ) if( exp[i] ) return 0;
  return 1;
}

/* SIMD-0529 operation cost, i.e. what is charged on top of the flat
   FD_BIG_MOD_EXP_BASE_CU. */
static ulong
fd_big_mod_exp_operation_cost( uchar const * exp,
                               ulong         exp_len,
                               ulong         base_len,
                               ulong         mod_len ) {
  ulong operand_words    = ( fd_ulong_max( base_len, mod_len ) + 7UL ) / 8UL;
  ulong mult_complexity  = fd_big_mod_exp_mult_complexity( operand_words );
  if( fd_big_mod_exp_exponent_is_one( exp, exp_len ) ) {
    /* a single modular reduction of the base */
    return (mult_complexity + FD_BIG_MOD_EXP_MOD_REDUCTION_CU_DIVISOR - 1UL)
         / FD_BIG_MOD_EXP_MOD_REDUCTION_CU_DIVISOR;
  }
  ulong exponent_words  = fd_big_mod_exp_adjusted_exponent_length( exp, exp_len ) / 64UL + 1UL;
  ulong multiplications = FD_BIG_MOD_EXP_SETUP_MULTIPLICATIONS
                        + FD_BIG_MOD_EXP_MULTIPLICATIONS_PER_EXPONENT_WORD*exponent_words;
  /* operand_words<=64 and exponent_words<=64, so the product is below 2^25 */
  return (mult_complexity*multiplications + FD_BIG_MOD_EXP_CU_DIVISOR - 1UL)
       / FD_BIG_MOD_EXP_CU_DIVISOR;
}

int
fd_vm_syscall_sol_big_mod_exp( /**/  void *  _vm,
                               /**/  ulong   params_vaddr,
                               /**/  ulong   result_vaddr,
                               FD_PARAM_UNUSED ulong r3,
                               FD_PARAM_UNUSED ulong r4,
                               FD_PARAM_UNUSED ulong r5 ) {
  fd_vm_t * vm = (fd_vm_t *)_vm;

  /* Charge the flat base cost up front, before any translation that could
     fail without being paid for. */
  FD_VM_CU_UPDATE( vm, FD_BIG_MOD_EXP_BASE_CU );

  /* Read the params record (48B, 8-byte aligned). */
  fd_vm_big_mod_exp_params_t const * params =
    (fd_vm_big_mod_exp_params_t const *)FD_VM_MEM_HADDR_LD(
        vm, params_vaddr, FD_VM_ALIGN_RUST_U64, sizeof(fd_vm_big_mod_exp_params_t) );

  ulong base_len = params->base_len;
  ulong exp_len  = params->exponent_len;
  ulong mod_len  = params->modulus_len;

  /* Length validation rejects only operands over the maximum; mod_len==0 is
     deliberately allowed through. */
  if( FD_UNLIKELY( base_len>FD_BIG_MOD_EXP_MAX_BYTES ||
                   exp_len >FD_BIG_MOD_EXP_MAX_BYTES ||
                   mod_len >FD_BIG_MOD_EXP_MAX_BYTES ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_LENGTH );
    return FD_VM_SYSCALL_ERR_INVALID_LENGTH;
  }

  /* Translate the exponent and charge before translating the base and modulus. */
  uchar const * exp = exp_len ? FD_VM_MEM_HADDR_LD( vm, params->exponent, FD_VM_ALIGN_RUST_U8, exp_len ) : (uchar const *)"";

  FD_VM_CU_UPDATE( vm, fd_big_mod_exp_operation_cost( exp, exp_len, base_len, mod_len ) );

  uchar const * base = base_len ? FD_VM_MEM_HADDR_LD( vm, params->base,    FD_VM_ALIGN_RUST_U8, base_len ) : (uchar const *)"";
  uchar const * mod  = mod_len  ? FD_VM_MEM_HADDR_LD( vm, params->modulus, FD_VM_ALIGN_RUST_U8, mod_len  ) : (uchar const *)"";

  /* An empty, zero, one or even modulus fails here, having been charged. */
  if( FD_UNLIKELY( !fd_big_mod_exp_modulus_is_valid( mod, mod_len ) ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE );
    return FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE;
  }

  uchar * out = FD_VM_MEM_HADDR_ST( vm, result_vaddr, FD_VM_ALIGN_RUST_U8, mod_len );

  int err = fd_big_mod_exp( out, base, base_len, exp, exp_len, mod, mod_len );
  if( FD_UNLIKELY( err!=FD_BIG_MOD_EXP_SUCCESS ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE );
    return FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE;
  }

  vm->reg[0] = 0UL;
  return FD_VM_SUCCESS;
}

#endif /* FD_HAS_S2NBIGNUM */
