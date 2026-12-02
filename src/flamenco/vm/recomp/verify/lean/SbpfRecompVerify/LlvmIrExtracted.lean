/-
  LlvmIrExtracted.lean — AUTO-GENERATED from ACTUAL C code via Clang LLVM IR.
  DO NOT EDIT MANUALLY! Regenerate or drift-check with:
    python3 src/flamenco/vm/recomp/verify/lean/extract_llvm_ir.py [--check]
  Compiler: Ubuntu clang version 21.1.8 (6ubuntu1)
  Sources:  fd_recomp_ir.h, fd_recomp_idiv.h, fd_recomp_x86.h,
            fd_recomp_frontend.c, fd_recomp_x86.c (via llvm_extract_harness.c)
-/

import SbpfRecompVerify.LlvmSsa

namespace SbpfRecomp.Llvm

/-! ### Extracted Constant Global Byte Tables -/

def llvm_global_caller_saved_regs : List (BitVec 8) := [0#8, 1#8, 2#8, 6#8, 8#8, 9#8, 10#8, 11#8]
def llvm_global_fd_recomp_x86_reg_map : List (BitVec 8) := [0#8, 6#8, 2#8, 1#8, 8#8, 9#8, 10#8, 11#8, 3#8, 13#8, 14#8]

/-! ### Extracted Clang LLVM-IR Functions -/

/-- Extracted directly from Clang LLVM IR of `@wrap_sext32` (`llvm_extract_harness.c`). -/
def llvm_wrap_sext32 (v_0 : BitVec 32) : BitVec 64 :=
  let v_2 : BitVec 64 := llvmZext 64 v_0
  let v_3 : BitVec 64 := llvmOr v_2 18446744069414584320#64
  let v_4 : BitVec 1 := llvmIcmpSlt v_0 0#32
  let v_5 : BitVec 64 := llvmSelect v_4 v_3 v_2
  v_5

/-- Extracted directly from Clang LLVM IR of `@wrap_sar32` (`llvm_extract_harness.c`). -/
def llvm_wrap_sar32 (v_0 : BitVec 32) (v_1 : BitVec 32) : BitVec 32 :=
  let bb_12 (v_13 : BitVec 32) : BitVec 32 :=
    v_13
  let bb_5 (v_0 : BitVec 32) (v_3 : BitVec 32) : BitVec 32 :=
    let v_6 : BitVec 32 := llvmLshr v_0 v_3
    let v_7 : BitVec 32 := llvmSub 32#32 v_3
    let v_8 : BitVec 32 := llvmShl 4294967295#32 v_7
    let v_9 : BitVec 1 := llvmIcmpSlt v_0 0#32
    let v_10 : BitVec 32 := llvmSelect v_9 v_8 0#32
    let v_11 : BitVec 32 := llvmOr v_10 v_6
    bb_12 v_11
  let v_3 : BitVec 32 := llvmAnd v_1 31#32
  let v_4 : BitVec 1 := llvmIcmpEq v_3 0#32
  if v_4 == 1#1 then bb_12 v_0 else bb_5 v_0 v_3

/-- Extracted directly from Clang LLVM IR of `@wrap_sar64` (`llvm_extract_harness.c`). -/
def llvm_wrap_sar64 (v_0 : BitVec 64) (v_1 : BitVec 32) : BitVec 64 :=
  let bb_14 (v_15 : BitVec 64) : BitVec 64 :=
    v_15
  let bb_5 (v_0 : BitVec 64) (v_3 : BitVec 32) : BitVec 64 :=
    let v_6 : BitVec 64 := llvmZext 64 v_3
    let v_7 : BitVec 64 := llvmLshr v_0 v_6
    let v_8 : BitVec 32 := llvmSub 64#32 v_3
    let v_9 : BitVec 64 := llvmZext 64 v_8
    let v_10 : BitVec 64 := llvmShl 18446744073709551615#64 v_9
    let v_11 : BitVec 1 := llvmIcmpSlt v_0 0#64
    let v_12 : BitVec 64 := llvmSelect v_11 v_10 0#64
    let v_13 : BitVec 64 := llvmOr v_12 v_7
    bb_14 v_13
  let v_3 : BitVec 32 := llvmAnd v_1 63#32
  let v_4 : BitVec 1 := llvmIcmpEq v_3 0#32
  if v_4 == 1#1 then bb_14 v_0 else bb_5 v_0 v_3

/-- Extracted directly from Clang LLVM IR of `@wrap_bswap16` (`llvm_extract_harness.c`). -/
def llvm_wrap_bswap16 (v_0 : BitVec 16) : BitVec 16 :=
  let v_2 : BitVec 16 := llvmBswap16 v_0
  v_2

/-- Extracted directly from Clang LLVM IR of `@wrap_bswap32` (`llvm_extract_harness.c`). -/
def llvm_wrap_bswap32 (v_0 : BitVec 32) : BitVec 32 :=
  let v_2 : BitVec 32 := llvmBswap32 v_0
  v_2

/-- Extracted directly from Clang LLVM IR of `@wrap_bswap64` (`llvm_extract_harness.c`). -/
def llvm_wrap_bswap64 (v_0 : BitVec 64) : BitVec 64 :=
  let v_2 : BitVec 64 := llvmBswap64 v_0
  v_2

/-- Extracted directly from Clang LLVM IR of `@wrap_eval_cond` (`llvm_extract_harness.c`). -/
def llvm_wrap_eval_cond (v_0 : BitVec 8) (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
  let bb_57 (v_58 : BitVec 1) : BitVec 32 :=
    let v_59 : BitVec 32 := llvmZext 32 v_58
    v_59
  let bb_34 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_35 : BitVec 1 := llvmIcmpEq v_1 v_2
    bb_57 v_35
  let bb_36 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_37 : BitVec 1 := llvmIcmpUgt v_1 v_2
    bb_57 v_37
  let bb_38 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_39 : BitVec 1 := llvmIcmpUge v_1 v_2
    bb_57 v_39
  let bb_40 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_41 : BitVec 64 := llvmAnd v_2 v_1
    let v_42 : BitVec 1 := llvmIcmpNe v_41 0#64
    bb_57 v_42
  let bb_43 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_44 : BitVec 1 := llvmIcmpNe v_1 v_2
    bb_57 v_44
  let bb_45 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_46 : BitVec 1 := llvmIcmpSgt v_1 v_2
    bb_57 v_46
  let bb_47 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_48 : BitVec 1 := llvmIcmpSge v_1 v_2
    bb_57 v_48
  let bb_49 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_50 : BitVec 1 := llvmIcmpUlt v_1 v_2
    bb_57 v_50
  let bb_51 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_52 : BitVec 1 := llvmIcmpUle v_1 v_2
    bb_57 v_52
  let bb_53 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_54 : BitVec 1 := llvmIcmpSlt v_1 v_2
    bb_57 v_54
  let bb_55 (v_1 : BitVec 64) (v_2 : BitVec 64) : BitVec 32 :=
    let v_56 : BitVec 1 := llvmIcmpSle v_1 v_2
    bb_57 v_56
  let bb_33 (v_1 : BitVec 64) (v_2 : BitVec 64) (v_4 : BitVec 8) : BitVec 32 :=
    (if v_4 == 0#8 then bb_34 v_1 v_2 else (if v_4 == 1#8 then bb_36 v_1 v_2 else (if v_4 == 2#8 then bb_38 v_1 v_2 else (if v_4 == 3#8 then bb_40 v_1 v_2 else (if v_4 == 4#8 then bb_43 v_1 v_2 else (if v_4 == 5#8 then bb_45 v_1 v_2 else (if v_4 == 6#8 then bb_47 v_1 v_2 else (if v_4 == 7#8 then bb_49 v_1 v_2 else (if v_4 == 8#8 then bb_51 v_1 v_2 else (if v_4 == 9#8 then bb_53 v_1 v_2 else (if v_4 == 10#8 then bb_55 v_1 v_2 else bb_57 0#1)))))))))))
  let bb_10 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_11 : BitVec 1 := llvmIcmpEq v_8 v_9
    bb_57 v_11
  let bb_12 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_13 : BitVec 1 := llvmIcmpUgt v_8 v_9
    bb_57 v_13
  let bb_14 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_15 : BitVec 1 := llvmIcmpUge v_8 v_9
    bb_57 v_15
  let bb_16 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_17 : BitVec 32 := llvmAnd v_9 v_8
    let v_18 : BitVec 1 := llvmIcmpNe v_17 0#32
    bb_57 v_18
  let bb_19 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_20 : BitVec 1 := llvmIcmpNe v_8 v_9
    bb_57 v_20
  let bb_21 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_22 : BitVec 1 := llvmIcmpSgt v_8 v_9
    bb_57 v_22
  let bb_23 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_24 : BitVec 1 := llvmIcmpSge v_8 v_9
    bb_57 v_24
  let bb_25 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_26 : BitVec 1 := llvmIcmpUlt v_8 v_9
    bb_57 v_26
  let bb_27 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_28 : BitVec 1 := llvmIcmpUle v_8 v_9
    bb_57 v_28
  let bb_29 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_30 : BitVec 1 := llvmIcmpSlt v_8 v_9
    bb_57 v_30
  let bb_31 (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 :=
    let v_32 : BitVec 1 := llvmIcmpSle v_8 v_9
    bb_57 v_32
  let bb_7 (v_1 : BitVec 64) (v_2 : BitVec 64) (v_4 : BitVec 8) : BitVec 32 :=
    let v_8 : BitVec 32 := llvmTrunc 32 v_1
    let v_9 : BitVec 32 := llvmTrunc 32 v_2
    (if v_4 == 0#8 then bb_10 v_8 v_9 else (if v_4 == 1#8 then bb_12 v_8 v_9 else (if v_4 == 2#8 then bb_14 v_8 v_9 else (if v_4 == 3#8 then bb_16 v_8 v_9 else (if v_4 == 4#8 then bb_19 v_8 v_9 else (if v_4 == 5#8 then bb_21 v_8 v_9 else (if v_4 == 6#8 then bb_23 v_8 v_9 else (if v_4 == 7#8 then bb_25 v_8 v_9 else (if v_4 == 8#8 then bb_27 v_8 v_9 else (if v_4 == 9#8 then bb_29 v_8 v_9 else (if v_4 == 10#8 then bb_31 v_8 v_9 else bb_57 0#1)))))))))))
  let v_4 : BitVec 8 := llvmAnd v_0 15#8
  let v_5 : BitVec 8 := llvmAnd v_0 16#8
  let v_6 : BitVec 1 := llvmIcmpEq v_5 0#8
  if v_6 == 1#1 then bb_33 v_1 v_2 v_4 else bb_7 v_1 v_2 v_4

/-- Extracted directly from Clang LLVM IR of `@wrap_udiv32_apply` (`llvm_extract_harness.c`). -/
def llvm_wrap_udiv32_apply (v_0 : BitVec 32) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 :=
  let v_5 : BitVec 64 := llvmZext 64 v_1
  let v_6 : BitVec 64 := llvmZext 64 v_0
  let v_7 : BitVec 64 := llvmMul v_5 v_6
  let v_8 : BitVec 64 := llvmLshr v_7 32#64
  let v_9 : BitVec 32 := llvmTrunc 32 v_8
  let v_10 : BitVec 1 := llvmIcmpEq v_3 0#8
  let v_11 : BitVec 32 := llvmZext 32 v_2
  let v_12 : BitVec 32 := llvmSub v_0 v_9
  let v_13 : BitVec 32 := llvmLshr v_12 1#32
  let v_14 : BitVec 32 := llvmSelect v_10 0#32 v_13
  let v_15 : BitVec 32 := llvmAdd v_14 v_9
  let v_16 : BitVec 32 := llvmLshr v_15 v_11
  v_16

/-- Extracted directly from Clang LLVM IR of `@wrap_udiv64_apply` (`llvm_extract_harness.c`). -/
def llvm_wrap_udiv64_apply (v_0 : BitVec 64) (v_1 : BitVec 64) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 64 :=
  let v_5 : BitVec 128 := llvmZext 128 v_0
  let v_6 : BitVec 128 := llvmZext 128 v_1
  let v_7 : BitVec 128 := llvmMul v_6 v_5
  let v_8 : BitVec 128 := llvmLshr v_7 64#128
  let v_9 : BitVec 64 := llvmTrunc 64 v_8
  let v_10 : BitVec 1 := llvmIcmpEq v_3 0#8
  let v_11 : BitVec 64 := llvmSub v_0 v_9
  let v_12 : BitVec 64 := llvmLshr v_11 1#64
  let v_13 : BitVec 64 := llvmSelect v_10 0#64 v_12
  let v_14 : BitVec 64 := llvmAdd v_13 v_9
  let v_15 : BitVec 64 := llvmZext 64 v_2
  let v_16 : BitVec 64 := llvmLshr v_14 v_15
  v_16

/-- Extracted directly from Clang LLVM IR of `@wrap_sat_add_i64` (`llvm_extract_harness.c`). -/
def llvm_wrap_sat_add_i64 (v_0 : BitVec 64) (v_1 : BitVec 64) : BitVec 64 :=
  let bb_14 (v_15 : BitVec 64) : BitVec 64 :=
    v_15
  let bb_7 (v_0 : BitVec 64) (v_1 : BitVec 64) : BitVec 64 :=
    let v_8 : BitVec 1 := llvmIcmpSlt v_1 0#64
    let v_9 : BitVec 64 := llvmSub 9223372036854775808#64 v_1
    let v_10 : BitVec 1 := llvmIcmpSlt v_0 v_9
    let v_11 : BitVec 1 := llvmSelect v_8 v_10 0#1
    let v_12 : BitVec 64 := llvmAdd v_1 v_0
    let v_13 : BitVec 64 := llvmSelect v_11 9223372036854775808#64 v_12
    bb_14 v_13
  let v_3 : BitVec 1 := llvmIcmpSgt v_1 0#64
  let v_4 : BitVec 64 := llvmSub 9223372036854775807#64 v_1
  let v_5 : BitVec 1 := llvmIcmpSgt v_0 v_4
  let v_6 : BitVec 1 := llvmSelect v_3 v_5 0#1
  if v_6 == 1#1 then bb_14 9223372036854775807#64 else bb_7 v_0 v_1

/-- Extracted directly from Clang LLVM IR of `@wrap_mix64` (`llvm_extract_harness.c`). -/
def llvm_wrap_mix64 (v_0 : BitVec 64) : BitVec 64 :=
  let v_2 : BitVec 64 := llvmLshr v_0 30#64
  let v_3 : BitVec 64 := llvmXor v_2 v_0
  let v_4 : BitVec 64 := llvmMul v_3 13787848793156543929#64
  let v_5 : BitVec 64 := llvmLshr v_4 27#64
  let v_6 : BitVec 64 := llvmXor v_5 v_4
  let v_7 : BitVec 64 := llvmMul v_6 10723151780598845931#64
  let v_8 : BitVec 64 := llvmLshr v_7 31#64
  let v_9 : BitVec 64 := llvmXor v_8 v_7
  v_9

/-- Extracted directly from Clang LLVM IR of `@wrap_prog_sig_rev` (`llvm_extract_harness.c`). -/
def llvm_wrap_prog_sig_rev (v_0 : BitVec 64) (v_1 : BitVec 32) : BitVec 64 :=
  let v_3 : BitVec 64 := llvmAnd v_0 4611686018427387903#64
  let v_4 : BitVec 1 := llvmIcmpEq v_1 0#32
  let v_5 : BitVec 64 := llvmSelect v_4 0#64 9223372036854775808#64
  let v_6 : BitVec 64 := llvmOr v_3 v_5
  let v_7 : BitVec 64 := llvmOr v_6 4611686018427387904#64
  v_7

/-- Extracted directly from Clang LLVM IR of `@wrap_prog_sig_from_hash` (`llvm_extract_harness.c`). -/
def llvm_wrap_prog_sig_from_hash (v_0 : BitVec 64) (v_1 : BitVec 32) : BitVec 64 :=
  let v_3 : BitVec 64 := llvmAnd v_0 4611686018427387903#64
  let v_4 : BitVec 64 := llvmUmax v_3 1#64
  let v_5 : BitVec 1 := llvmIcmpEq v_1 0#32
  let v_6 : BitVec 64 := llvmSelect v_5 0#64 9223372036854775808#64
  let v_7 : BitVec 64 := llvmOr v_6 v_4
  v_7

/-- Extracted directly from Clang LLVM IR of `@wrap_cond_to_x86_cc` (`llvm_extract_harness.c`). -/
def llvm_wrap_cond_to_x86_cc (v_0 : BitVec 8) : BitVec 8 :=
  let bb_11 (v_12 : BitVec 8) : BitVec 8 :=
    v_12
  let bb_10 : BitVec 8 :=
    bb_11 133#8
  let bb_9 : BitVec 8 :=
    bb_11 142#8
  let bb_2 : BitVec 8 :=
    bb_11 135#8
  let bb_3 : BitVec 8 :=
    bb_11 131#8
  let bb_4 : BitVec 8 :=
    bb_11 130#8
  let bb_5 : BitVec 8 :=
    bb_11 134#8
  let bb_6 : BitVec 8 :=
    bb_11 143#8
  let bb_7 : BitVec 8 :=
    bb_11 141#8
  let bb_8 : BitVec 8 :=
    bb_11 140#8
  (if v_0 == 0#8 then bb_11 132#8 else (if v_0 == 10#8 then bb_9 else (if v_0 == 1#8 then bb_2 else (if v_0 == 2#8 then bb_3 else (if v_0 == 7#8 then bb_4 else (if v_0 == 8#8 then bb_5 else (if v_0 == 5#8 then bb_6 else (if v_0 == 6#8 then bb_7 else (if v_0 == 9#8 then bb_8 else bb_10)))))))))

/-- Extracted directly from Clang LLVM IR of `@wrap_fits_i8` (`llvm_extract_harness.c`). -/
def llvm_wrap_fits_i8 (v_0 : BitVec 64) : BitVec 32 :=
  let v_2 : BitVec 64 := llvmAdd v_0 128#64
  let v_3 : BitVec 1 := llvmIcmpUlt v_2 256#64
  let v_4 : BitVec 32 := llvmZext 32 v_3
  v_4

/-- Extracted directly from Clang LLVM IR of `@wrap_fits_i32_u64` (`llvm_extract_harness.c`). -/
def llvm_wrap_fits_i32_u64 (v_0 : BitVec 64) : BitVec 32 :=
  let v_2 : BitVec 64 := llvmAdd v_0 2147483648#64
  let v_3 : BitVec 1 := llvmIcmpUlt v_2 4294967296#64
  let v_4 : BitVec 32 := llvmZext 32 v_3
  v_4

/-- Extracted directly from Clang LLVM IR of `@wrap_guest_reg_map` (`llvm_extract_harness.c`). -/
def llvm_wrap_guest_reg_map (v_0 : BitVec 8) : BitVec 8 :=
  let bb_7 (v_8 : BitVec 8) : BitVec 8 :=
    v_8
  let bb_3 (v_0 : BitVec 8) : BitVec 8 :=
    let v_4 : BitVec 64 := llvmZext 64 v_0
    let v_6 : BitVec 8 := llvmLoadConstByte llvm_global_fd_recomp_x86_reg_map v_4
    bb_7 v_6
  let v_2 : BitVec 1 := llvmIcmpUlt v_0 11#8
  if v_2 == 1#1 then bb_3 v_0 else bb_7 255#8

/-- Extracted directly from Clang LLVM IR of `@wrap_op_writes_dst` (`llvm_extract_harness.c`). -/
def llvm_wrap_op_writes_dst (v_0 : BitVec 8) : BitVec 32 :=
  let bb_3 (v_4 : BitVec 32) : BitVec 32 :=
    v_4
  let bb_2 : BitVec 32 :=
    bb_3 1#32
  (if v_0 == 0#8 then bb_3 0#32 else (if v_0 == 56#8 then bb_3 0#32 else (if v_0 == 57#8 then bb_3 0#32 else (if v_0 == 58#8 then bb_3 0#32 else (if v_0 == 59#8 then bb_3 0#32 else (if v_0 == 60#8 then bb_3 0#32 else (if v_0 == 61#8 then bb_3 0#32 else (if v_0 == 62#8 then bb_3 0#32 else (if v_0 == 63#8 then bb_3 0#32 else (if v_0 == 64#8 then bb_3 0#32 else (if v_0 == 65#8 then bb_3 0#32 else bb_2)))))))))))

/-- Extracted directly from Clang LLVM IR of `@wrap_op_can_fault` (`llvm_extract_harness.c`). -/
def llvm_wrap_op_can_fault (v_0 : BitVec 8) : BitVec 32 :=
  let bb_3 (v_4 : BitVec 32) : BitVec 32 :=
    v_4
  let bb_2 : BitVec 32 :=
    bb_3 0#32
  (if v_0 == 10#8 then bb_3 1#32 else (if v_0 == 11#8 then bb_3 1#32 else (if v_0 == 12#8 then bb_3 1#32 else (if v_0 == 13#8 then bb_3 1#32 else (if v_0 == 33#8 then bb_3 1#32 else (if v_0 == 34#8 then bb_3 1#32 else (if v_0 == 35#8 then bb_3 1#32 else (if v_0 == 36#8 then bb_3 1#32 else (if v_0 == 55#8 then bb_3 1#32 else (if v_0 == 56#8 then bb_3 1#32 else (if v_0 == 57#8 then bb_3 1#32 else (if v_0 == 60#8 then bb_3 1#32 else (if v_0 == 61#8 then bb_3 1#32 else (if v_0 == 62#8 then bb_3 1#32 else (if v_0 == 63#8 then bb_3 1#32 else (if v_0 == 64#8 then bb_3 1#32 else (if v_0 == 65#8 then bb_3 1#32 else bb_2)))))))))))))))))

/-- Extracted directly from Clang LLVM IR of `@wrap_op_is_terminator` (`llvm_extract_harness.c`). -/
def llvm_wrap_op_is_terminator (v_0 : BitVec 8) : BitVec 32 :=
  let v_2 : BitVec 8 := llvmAdd v_0 198#8
  let v_3 : BitVec 1 := llvmIcmpUlt v_2 8#8
  let v_4 : BitVec 32 := llvmZext 32 v_3
  v_4

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_mov_rr64` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_mov_rr64 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_35 (buf : LlvmByteBuf) (v_36 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_36, buf)
  let bb_26 (buf : LlvmByteBuf) (v_2 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 1) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_27 : BitVec 8 := llvmShl v_3 3#8
    let v_28 : BitVec 8 := llvmAnd v_2 7#8
    let v_29 : BitVec 8 := llvmOr v_27 v_28
    let v_30 : BitVec 8 := llvmOr v_29 192#8
    let v_31 : BitVec 32 := llvmAdd v_23 1#32
    let v_32 : BitVec 64 := llvmZext 64 v_23
    let buf : LlvmByteBuf := llvmStoreByte buf v_32 v_30
    let v_34 : BitVec 32 := llvmSelect v_24 v_31 4294967295#32
    bb_35 buf v_34
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_25 : BitVec 1 := llvmIcmpUlt v_23 v_1
    if v_25 == 1#1 then bb_26 buf v_2 v_23 v_24 v_3 else bb_35 buf 4294967295#32
  let bb_18 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_16 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_7 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_19 : BitVec 32 := llvmAdd v_16 1#32
    let v_20 : BitVec 64 := llvmZext 64 v_16
    let buf : LlvmByteBuf := llvmStoreByte buf v_20 137#8
    bb_22 buf v_1 v_2 v_3 v_19 v_7
  let bb_15 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_7 : BitVec 1) (v_16 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 1 := llvmIcmpUlt v_16 v_1
    if v_17 == 1#1 then bb_18 buf v_1 v_16 v_2 v_3 v_7 else bb_22 buf v_1 v_2 v_3 v_16 0#1
  let bb_8 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_7 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_9 : BitVec 8 := llvmLshr v_2 3#8
    let v_10 : BitVec 8 := llvmAnd v_9 1#8
    let v_11 : BitVec 8 := llvmLshr v_3 1#8
    let v_12 : BitVec 8 := llvmAnd v_11 4#8
    let v_13 : BitVec 8 := llvmOr v_10 v_12
    let v_14 : BitVec 8 := llvmOr v_13 72#8
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_14
    bb_15 buf v_1 v_2 v_3 v_7 1#32
  let bb_6 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_7 : BitVec 1 := llvmIcmpNe v_1 0#32
    if v_7 == 1#1 then bb_8 buf v_1 v_2 v_3 v_7 else bb_15 buf v_1 v_2 v_3 v_7 0#32
  let v_5 : BitVec 1 := llvmIcmpEq v_2 v_3
  if v_5 == 1#1 then bb_35 buf 0#32 else bb_6 buf v_1 v_2 v_3

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_mov_rr32` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_mov_rr32 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_36 (buf : LlvmByteBuf) (v_37 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_37, buf)
  let bb_27 (buf : LlvmByteBuf) (v_2 : BitVec 8) (v_24 : BitVec 32) (v_25 : BitVec 1) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_28 : BitVec 8 := llvmShl v_3 3#8
    let v_29 : BitVec 8 := llvmAnd v_2 7#8
    let v_30 : BitVec 8 := llvmOr v_28 v_29
    let v_31 : BitVec 8 := llvmOr v_30 192#8
    let v_32 : BitVec 32 := llvmAdd v_24 1#32
    let v_33 : BitVec 64 := llvmZext 64 v_24
    let buf : LlvmByteBuf := llvmStoreByte buf v_33 v_31
    let v_35 : BitVec 32 := llvmSelect v_25 v_32 4294967295#32
    bb_36 buf v_35
  let bb_23 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_24 : BitVec 32) (v_25 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_26 : BitVec 1 := llvmIcmpUlt v_24 v_1
    if v_26 == 1#1 then bb_27 buf v_2 v_24 v_25 v_3 else bb_36 buf 4294967295#32
  let bb_19 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_16 : BitVec 32) (v_17 : BitVec 1) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_20 : BitVec 32 := llvmAdd v_16 1#32
    let v_21 : BitVec 64 := llvmZext 64 v_16
    let buf : LlvmByteBuf := llvmStoreByte buf v_21 137#8
    bb_23 buf v_1 v_2 v_3 v_20 v_17
  let bb_15 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_16 : BitVec 32) (v_17 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_18 : BitVec 1 := llvmIcmpUlt v_16 v_1
    if v_18 == 1#1 then bb_19 buf v_1 v_16 v_17 v_2 v_3 else bb_23 buf v_1 v_2 v_3 v_16 0#1
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_10 : BitVec 8) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_10
    bb_15 buf v_1 v_2 v_3 1#32 1#1
  let bb_12 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_10 : BitVec 8) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_13 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_13 == 1#1 then bb_15 buf v_1 v_2 v_3 0#32 0#1 else bb_14 buf v_1 v_10 v_2 v_3
  let v_5 : BitVec 8 := llvmLshr v_2 3#8
  let v_6 : BitVec 8 := llvmAnd v_5 1#8
  let v_7 : BitVec 8 := llvmLshr v_3 1#8
  let v_8 : BitVec 8 := llvmAnd v_7 4#8
  let v_9 : BitVec 8 := llvmOr v_8 v_6
  let v_10 : BitVec 8 := llvmOr v_9 64#8
  let v_11 : BitVec 1 := llvmIcmpEq v_9 0#8
  if v_11 == 1#1 then bb_15 buf v_1 v_2 v_3 0#32 1#1 else bb_12 buf v_1 v_10 v_2 v_3

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_mov_ri64` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_mov_ri64 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
  let bb_253 (buf : LlvmByteBuf) (v_254 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_254, buf)
  let bb_244 (buf : LlvmByteBuf) (v_245 : BitVec 32) (v_246 : BitVec 8) (v_247 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_248 : BitVec 32 := llvmAdd v_245 1#32
    let v_249 : BitVec 64 := llvmZext 64 v_245
    let buf : LlvmByteBuf := llvmStoreByte buf v_249 v_246
    let v_251 : BitVec 1 := llvmIcmpEq v_247 0#32
    let v_252 : BitVec 32 := llvmSelect v_251 v_248 4294967295#32
    bb_253 buf v_252
  let bb_29 (buf : LlvmByteBuf) (v_2 : BitVec 8) (v_26 : BitVec 32) (v_27 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_30 : BitVec 8 := llvmShl v_2 3#8
    let v_31 : BitVec 8 := llvmAnd v_2 7#8
    let v_32 : BitVec 8 := llvmOr v_30 v_31
    let v_33 : BitVec 8 := llvmOr v_32 192#8
    bb_244 buf v_26 v_33 v_27
  let bb_25 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_26 : BitVec 32) (v_27 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_28 : BitVec 1 := llvmIcmpUlt v_26 v_1
    if v_28 == 1#1 then bb_29 buf v_2 v_26 v_27 else bb_253 buf 4294967295#32
  let bb_21 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_18 : BitVec 32) (v_19 : BitVec 32) (v_2 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_22 : BitVec 32 := llvmAdd v_18 1#32
    let v_23 : BitVec 64 := llvmZext 64 v_18
    let buf : LlvmByteBuf := llvmStoreByte buf v_23 49#8
    bb_25 buf v_1 v_2 v_22 v_19
  let bb_17 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_18 : BitVec 32) (v_19 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_20 : BitVec 1 := llvmIcmpUlt v_18 v_1
    if v_20 == 1#1 then bb_21 buf v_1 v_18 v_19 v_2 else bb_25 buf v_1 v_2 v_18 1#32
  let bb_16 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_12 : BitVec 8) (v_2 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_12
    bb_17 buf v_1 v_2 1#32 0#32
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_12 : BitVec 8) (v_2 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_15 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_15 == 1#1 then bb_17 buf v_1 v_2 0#32 1#32 else bb_16 buf v_1 v_12 v_2
  let bb_6 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_7 : BitVec 8 := llvmLshr v_2 3#8
    let v_8 : BitVec 8 := llvmAnd v_7 1#8
    let v_9 : BitVec 8 := llvmLshr v_2 1#8
    let v_10 : BitVec 8 := llvmAnd v_9 4#8
    let v_11 : BitVec 8 := llvmOr v_10 v_8
    let v_12 : BitVec 8 := llvmOr v_11 64#8
    let v_13 : BitVec 1 := llvmIcmpEq v_11 0#8
    if v_13 == 1#1 then bb_17 buf v_1 v_2 0#32 0#32 else bb_14 buf v_1 v_12 v_2
  let bb_87 (buf : LlvmByteBuf) (v_3 : BitVec 64) (v_84 : BitVec 32) (v_85 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_88 : BitVec 64 := llvmLshr v_3 24#64
    let v_89 : BitVec 8 := llvmTrunc 8 v_88
    bb_244 buf v_84 v_89 v_85
  let bb_83 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_84 : BitVec 32) (v_85 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_86 : BitVec 1 := llvmIcmpUlt v_84 v_1
    if v_86 == 1#1 then bb_87 buf v_3 v_84 v_85 else bb_253 buf 4294967295#32
  let bb_77 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_74 : BitVec 32) (v_75 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_78 : BitVec 64 := llvmLshr v_3 16#64
    let v_79 : BitVec 8 := llvmTrunc 8 v_78
    let v_80 : BitVec 32 := llvmAdd v_74 1#32
    let v_81 : BitVec 64 := llvmZext 64 v_74
    let buf : LlvmByteBuf := llvmStoreByte buf v_81 v_79
    bb_83 buf v_1 v_3 v_80 v_75
  let bb_73 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_74 : BitVec 32) (v_75 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_76 : BitVec 1 := llvmIcmpUlt v_74 v_1
    if v_76 == 1#1 then bb_77 buf v_1 v_3 v_74 v_75 else bb_83 buf v_1 v_3 v_74 1#32
  let bb_67 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_64 : BitVec 32) (v_65 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_68 : BitVec 64 := llvmLshr v_3 8#64
    let v_69 : BitVec 8 := llvmTrunc 8 v_68
    let v_70 : BitVec 32 := llvmAdd v_64 1#32
    let v_71 : BitVec 64 := llvmZext 64 v_64
    let buf : LlvmByteBuf := llvmStoreByte buf v_71 v_69
    bb_73 buf v_1 v_3 v_70 v_65
  let bb_63 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_64 : BitVec 32) (v_65 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_66 : BitVec 1 := llvmIcmpUlt v_64 v_1
    if v_66 == 1#1 then bb_67 buf v_1 v_3 v_64 v_65 else bb_73 buf v_1 v_3 v_64 1#32
  let bb_58 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_55 : BitVec 32) (v_56 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_59 : BitVec 8 := llvmTrunc 8 v_3
    let v_60 : BitVec 32 := llvmAdd v_55 1#32
    let v_61 : BitVec 64 := llvmZext 64 v_55
    let buf : LlvmByteBuf := llvmStoreByte buf v_61 v_59
    bb_63 buf v_1 v_3 v_60 v_56
  let bb_54 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_55 : BitVec 32) (v_56 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_57 : BitVec 1 := llvmIcmpUlt v_55 v_1
    if v_57 == 1#1 then bb_58 buf v_1 v_3 v_55 v_56 else bb_63 buf v_1 v_3 v_55 1#32
  let bb_48 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_45 : BitVec 32) (v_46 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_49 : BitVec 8 := llvmAnd v_2 7#8
    let v_50 : BitVec 8 := llvmOr v_49 184#8
    let v_51 : BitVec 32 := llvmAdd v_45 1#32
    let v_52 : BitVec 64 := llvmZext 64 v_45
    let buf : LlvmByteBuf := llvmStoreByte buf v_52 v_50
    bb_54 buf v_1 v_3 v_51 v_46
  let bb_44 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_45 : BitVec 32) (v_46 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_47 : BitVec 1 := llvmIcmpUlt v_45 v_1
    if v_47 == 1#1 then bb_48 buf v_1 v_2 v_3 v_45 v_46 else bb_54 buf v_1 v_3 v_45 1#32
  let bb_43 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_39 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_39
    bb_44 buf v_1 v_2 v_3 1#32 0#32
  let bb_41 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_39 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_42 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_42 == 1#1 then bb_44 buf v_1 v_2 v_3 0#32 1#32 else bb_43 buf v_1 v_2 v_3 v_39
  let bb_36 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_37 : BitVec 8 := llvmLshr v_2 3#8
    let v_38 : BitVec 8 := llvmAnd v_37 1#8
    let v_39 : BitVec 8 := llvmOr v_38 64#8
    let v_40 : BitVec 1 := llvmIcmpEq v_38 0#8
    if v_40 == 1#1 then bb_44 buf v_1 v_2 v_3 0#32 0#32 else bb_41 buf v_1 v_2 v_3 v_39
  let bb_241 (buf : LlvmByteBuf) (v_238 : BitVec 32) (v_239 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_242 : BitVec 64 := llvmLshr v_3 56#64
    let v_243 : BitVec 8 := llvmTrunc 8 v_242
    bb_244 buf v_238 v_243 v_239
  let bb_237 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_238 : BitVec 32) (v_239 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_240 : BitVec 1 := llvmIcmpUlt v_238 v_1
    if v_240 == 1#1 then bb_241 buf v_238 v_239 v_3 else bb_253 buf 4294967295#32
  let bb_231 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_228 : BitVec 32) (v_229 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_232 : BitVec 64 := llvmLshr v_3 48#64
    let v_233 : BitVec 8 := llvmTrunc 8 v_232
    let v_234 : BitVec 32 := llvmAdd v_228 1#32
    let v_235 : BitVec 64 := llvmZext 64 v_228
    let buf : LlvmByteBuf := llvmStoreByte buf v_235 v_233
    bb_237 buf v_1 v_3 v_234 v_229
  let bb_227 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_228 : BitVec 32) (v_229 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_230 : BitVec 1 := llvmIcmpUlt v_228 v_1
    if v_230 == 1#1 then bb_231 buf v_1 v_228 v_229 v_3 else bb_237 buf v_1 v_3 v_228 1#32
  let bb_221 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_218 : BitVec 32) (v_219 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_222 : BitVec 64 := llvmLshr v_3 40#64
    let v_223 : BitVec 8 := llvmTrunc 8 v_222
    let v_224 : BitVec 32 := llvmAdd v_218 1#32
    let v_225 : BitVec 64 := llvmZext 64 v_218
    let buf : LlvmByteBuf := llvmStoreByte buf v_225 v_223
    bb_227 buf v_1 v_3 v_224 v_219
  let bb_217 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_218 : BitVec 32) (v_219 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_220 : BitVec 1 := llvmIcmpUlt v_218 v_1
    if v_220 == 1#1 then bb_221 buf v_1 v_218 v_219 v_3 else bb_227 buf v_1 v_3 v_218 1#32
  let bb_211 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_208 : BitVec 32) (v_209 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_212 : BitVec 64 := llvmLshr v_3 32#64
    let v_213 : BitVec 8 := llvmTrunc 8 v_212
    let v_214 : BitVec 32 := llvmAdd v_208 1#32
    let v_215 : BitVec 64 := llvmZext 64 v_208
    let buf : LlvmByteBuf := llvmStoreByte buf v_215 v_213
    bb_217 buf v_1 v_3 v_214 v_209
  let bb_207 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_208 : BitVec 32) (v_209 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_210 : BitVec 1 := llvmIcmpUlt v_208 v_1
    if v_210 == 1#1 then bb_211 buf v_1 v_208 v_209 v_3 else bb_217 buf v_1 v_3 v_208 1#32
  let bb_201 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_198 : BitVec 32) (v_199 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_202 : BitVec 64 := llvmLshr v_3 24#64
    let v_203 : BitVec 8 := llvmTrunc 8 v_202
    let v_204 : BitVec 32 := llvmAdd v_198 1#32
    let v_205 : BitVec 64 := llvmZext 64 v_198
    let buf : LlvmByteBuf := llvmStoreByte buf v_205 v_203
    bb_207 buf v_1 v_3 v_204 v_199
  let bb_197 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_198 : BitVec 32) (v_199 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_200 : BitVec 1 := llvmIcmpUlt v_198 v_1
    if v_200 == 1#1 then bb_201 buf v_1 v_198 v_199 v_3 else bb_207 buf v_1 v_3 v_198 1#32
  let bb_191 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_188 : BitVec 32) (v_189 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_192 : BitVec 64 := llvmLshr v_3 16#64
    let v_193 : BitVec 8 := llvmTrunc 8 v_192
    let v_194 : BitVec 32 := llvmAdd v_188 1#32
    let v_195 : BitVec 64 := llvmZext 64 v_188
    let buf : LlvmByteBuf := llvmStoreByte buf v_195 v_193
    bb_197 buf v_1 v_3 v_194 v_189
  let bb_187 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_188 : BitVec 32) (v_189 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_190 : BitVec 1 := llvmIcmpUlt v_188 v_1
    if v_190 == 1#1 then bb_191 buf v_1 v_188 v_189 v_3 else bb_197 buf v_1 v_3 v_188 1#32
  let bb_181 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_178 : BitVec 32) (v_179 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_182 : BitVec 64 := llvmLshr v_3 8#64
    let v_183 : BitVec 8 := llvmTrunc 8 v_182
    let v_184 : BitVec 32 := llvmAdd v_178 1#32
    let v_185 : BitVec 64 := llvmZext 64 v_178
    let buf : LlvmByteBuf := llvmStoreByte buf v_185 v_183
    bb_187 buf v_1 v_3 v_184 v_179
  let bb_177 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_178 : BitVec 32) (v_179 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_180 : BitVec 1 := llvmIcmpUlt v_178 v_1
    if v_180 == 1#1 then bb_181 buf v_1 v_178 v_179 v_3 else bb_187 buf v_1 v_3 v_178 1#32
  let bb_172 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_169 : BitVec 32) (v_170 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_173 : BitVec 8 := llvmTrunc 8 v_3
    let v_174 : BitVec 32 := llvmAdd v_169 1#32
    let v_175 : BitVec 64 := llvmZext 64 v_169
    let buf : LlvmByteBuf := llvmStoreByte buf v_175 v_173
    bb_177 buf v_1 v_3 v_174 v_170
  let bb_168 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_169 : BitVec 32) (v_170 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_171 : BitVec 1 := llvmIcmpUlt v_169 v_1
    if v_171 == 1#1 then bb_172 buf v_1 v_169 v_170 v_3 else bb_177 buf v_1 v_3 v_169 1#32
  let bb_162 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_159 : BitVec 32) (v_160 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_163 : BitVec 8 := llvmAnd v_2 7#8
    let v_164 : BitVec 8 := llvmOr v_163 184#8
    let v_165 : BitVec 32 := llvmAdd v_159 1#32
    let v_166 : BitVec 64 := llvmZext 64 v_159
    let buf : LlvmByteBuf := llvmStoreByte buf v_166 v_164
    bb_168 buf v_1 v_3 v_165 v_160
  let bb_158 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_159 : BitVec 32) (v_160 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_161 : BitVec 1 := llvmIcmpUlt v_159 v_1
    if v_161 == 1#1 then bb_162 buf v_1 v_159 v_160 v_2 v_3 else bb_168 buf v_1 v_3 v_159 1#32
  let bb_154 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_155 : BitVec 8 := llvmLshr v_2 3#8
    let v_156 : BitVec 8 := llvmAnd v_155 1#8
    let v_157 : BitVec 8 := llvmOr v_156 72#8
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_157
    bb_158 buf v_1 v_2 v_3 1#32 0#32
  let bb_153 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_93 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    if v_93 == 1#1 then bb_158 buf v_1 v_2 v_3 0#32 1#32 else bb_154 buf v_1 v_2 v_3
  let bb_150 (buf : LlvmByteBuf) (v_147 : BitVec 32) (v_148 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_151 : BitVec 64 := llvmLshr v_3 24#64
    let v_152 : BitVec 8 := llvmTrunc 8 v_151
    bb_244 buf v_147 v_152 v_148
  let bb_146 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_147 : BitVec 32) (v_148 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_149 : BitVec 1 := llvmIcmpUlt v_147 v_1
    if v_149 == 1#1 then bb_150 buf v_147 v_148 v_3 else bb_253 buf 4294967295#32
  let bb_140 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_137 : BitVec 32) (v_138 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_141 : BitVec 64 := llvmLshr v_3 16#64
    let v_142 : BitVec 8 := llvmTrunc 8 v_141
    let v_143 : BitVec 32 := llvmAdd v_137 1#32
    let v_144 : BitVec 64 := llvmZext 64 v_137
    let buf : LlvmByteBuf := llvmStoreByte buf v_144 v_142
    bb_146 buf v_1 v_3 v_143 v_138
  let bb_136 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_137 : BitVec 32) (v_138 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_139 : BitVec 1 := llvmIcmpUlt v_137 v_1
    if v_139 == 1#1 then bb_140 buf v_1 v_137 v_138 v_3 else bb_146 buf v_1 v_3 v_137 1#32
  let bb_130 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_127 : BitVec 32) (v_128 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_131 : BitVec 64 := llvmLshr v_3 8#64
    let v_132 : BitVec 8 := llvmTrunc 8 v_131
    let v_133 : BitVec 32 := llvmAdd v_127 1#32
    let v_134 : BitVec 64 := llvmZext 64 v_127
    let buf : LlvmByteBuf := llvmStoreByte buf v_134 v_132
    bb_136 buf v_1 v_3 v_133 v_128
  let bb_126 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_127 : BitVec 32) (v_128 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_129 : BitVec 1 := llvmIcmpUlt v_127 v_1
    if v_129 == 1#1 then bb_130 buf v_1 v_127 v_128 v_3 else bb_136 buf v_1 v_3 v_127 1#32
  let bb_121 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_118 : BitVec 32) (v_119 : BitVec 32) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_122 : BitVec 8 := llvmTrunc 8 v_3
    let v_123 : BitVec 32 := llvmAdd v_118 1#32
    let v_124 : BitVec 64 := llvmZext 64 v_118
    let buf : LlvmByteBuf := llvmStoreByte buf v_124 v_122
    bb_126 buf v_1 v_3 v_123 v_119
  let bb_117 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 64) (v_118 : BitVec 32) (v_119 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_120 : BitVec 1 := llvmIcmpUlt v_118 v_1
    if v_120 == 1#1 then bb_121 buf v_1 v_118 v_119 v_3 else bb_126 buf v_1 v_3 v_118 1#32
  let bb_111 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_108 : BitVec 32) (v_109 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_112 : BitVec 8 := llvmAnd v_2 7#8
    let v_113 : BitVec 8 := llvmOr v_112 192#8
    let v_114 : BitVec 32 := llvmAdd v_108 1#32
    let v_115 : BitVec 64 := llvmZext 64 v_108
    let buf : LlvmByteBuf := llvmStoreByte buf v_115 v_113
    bb_117 buf v_1 v_3 v_114 v_109
  let bb_107 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_108 : BitVec 32) (v_109 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_110 : BitVec 1 := llvmIcmpUlt v_108 v_1
    if v_110 == 1#1 then bb_111 buf v_1 v_108 v_109 v_2 v_3 else bb_117 buf v_1 v_3 v_108 1#32
  let bb_103 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_100 : BitVec 32) (v_101 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_104 : BitVec 32 := llvmAdd v_100 1#32
    let v_105 : BitVec 64 := llvmZext 64 v_100
    let buf : LlvmByteBuf := llvmStoreByte buf v_105 199#8
    bb_107 buf v_1 v_2 v_3 v_104 v_101
  let bb_99 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_100 : BitVec 32) (v_101 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_102 : BitVec 1 := llvmIcmpUlt v_100 v_1
    if v_102 == 1#1 then bb_103 buf v_1 v_100 v_101 v_2 v_3 else bb_107 buf v_1 v_2 v_3 v_100 1#32
  let bb_95 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_96 : BitVec 8 := llvmLshr v_2 3#8
    let v_97 : BitVec 8 := llvmAnd v_96 1#8
    let v_98 : BitVec 8 := llvmOr v_97 72#8
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_98
    bb_99 buf v_1 v_2 v_3 1#32 0#32
  let bb_94 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) (v_93 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    if v_93 == 1#1 then bb_99 buf v_1 v_2 v_3 0#32 1#32 else bb_95 buf v_1 v_2 v_3
  let bb_90 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_91 : BitVec 64 := llvmAdd v_3 18446744071562067968#64
    let v_92 : BitVec 1 := llvmIcmpUlt v_91 18446744069414584320#64
    let v_93 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_92 == 1#1 then bb_153 buf v_1 v_2 v_3 v_93 else bb_94 buf v_1 v_2 v_3 v_93
  let bb_34 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_35 : BitVec 1 := llvmIcmpUlt v_3 4294967296#64
    if v_35 == 1#1 then bb_36 buf v_1 v_2 v_3 else bb_90 buf v_1 v_2 v_3
  let v_5 : BitVec 1 := llvmIcmpEq v_3 0#64
  if v_5 == 1#1 then bb_6 buf v_1 v_2 else bb_34 buf v_1 v_2 v_3

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_alu_rr` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_alu_rr (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_42 (buf : LlvmByteBuf) (v_43 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_43, buf)
  let bb_33 (buf : LlvmByteBuf) (v_30 : BitVec 32) (v_31 : BitVec 1) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_34 : BitVec 8 := llvmShl v_5 3#8
    let v_35 : BitVec 8 := llvmAnd v_4 7#8
    let v_36 : BitVec 8 := llvmOr v_34 v_35
    let v_37 : BitVec 8 := llvmOr v_36 192#8
    let v_38 : BitVec 32 := llvmAdd v_30 1#32
    let v_39 : BitVec 64 := llvmZext 64 v_30
    let buf : LlvmByteBuf := llvmStoreByte buf v_39 v_37
    let v_41 : BitVec 32 := llvmSelect v_31 v_38 4294967295#32
    bb_42 buf v_41
  let bb_29 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 8) (v_5 : BitVec 8) (v_30 : BitVec 32) (v_31 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_32 : BitVec 1 := llvmIcmpUlt v_30 v_1
    if v_32 == 1#1 then bb_33 buf v_30 v_31 v_4 v_5 else bb_42 buf 4294967295#32
  let bb_23 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_20 : BitVec 32) (v_21 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_24 : BitVec 8 := llvmShl v_3 3#8
    let v_25 : BitVec 8 := llvmOr v_24 1#8
    let v_26 : BitVec 32 := llvmAdd v_20 1#32
    let v_27 : BitVec 64 := llvmZext 64 v_20
    let buf : LlvmByteBuf := llvmStoreByte buf v_27 v_25
    bb_29 buf v_1 v_4 v_5 v_26 v_21
  let bb_19 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) (v_20 : BitVec 32) (v_21 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_22 : BitVec 1 := llvmIcmpUlt v_20 v_1
    if v_22 == 1#1 then bb_23 buf v_1 v_20 v_21 v_3 v_4 v_5 else bb_29 buf v_1 v_4 v_5 v_20 0#1
  let bb_18 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_14 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_14
    bb_19 buf v_1 v_3 v_4 v_5 1#32 1#1
  let bb_16 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_14 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_17 == 1#1 then bb_19 buf v_1 v_3 v_4 v_5 0#32 0#1 else bb_18 buf v_1 v_14 v_3 v_4 v_5
  let v_7 : BitVec 8 := llvmLshr v_4 3#8
  let v_8 : BitVec 8 := llvmAnd v_7 1#8
  let v_9 : BitVec 1 := llvmIcmpEq v_2 0#32
  let v_10 : BitVec 8 := llvmSelect v_9 64#8 72#8
  let v_11 : BitVec 8 := llvmLshr v_5 1#8
  let v_12 : BitVec 8 := llvmAnd v_11 4#8
  let v_13 : BitVec 8 := llvmOr v_8 v_10
  let v_14 : BitVec 8 := llvmOr v_13 v_12
  let v_15 : BitVec 1 := llvmIcmpEq v_14 64#8
  if v_15 == 1#1 then bb_19 buf v_1 v_3 v_4 v_5 0#32 1#1 else bb_16 buf v_1 v_14 v_3 v_4 v_5

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_alu_ri32` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_alu_ri32 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
  let bb_106 (buf : LlvmByteBuf) (v_107 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_107, buf)
  let bb_96 (buf : LlvmByteBuf) (v_97 : BitVec 32) (v_98 : BitVec 32) (v_99 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_100 : BitVec 8 := llvmTrunc 8 v_97
    let v_101 : BitVec 32 := llvmAdd v_98 1#32
    let v_102 : BitVec 64 := llvmZext 64 v_98
    let buf : LlvmByteBuf := llvmStoreByte buf v_102 v_100
    let v_104 : BitVec 1 := llvmIcmpEq v_99 0#32
    let v_105 : BitVec 32 := llvmSelect v_104 v_101 4294967295#32
    bb_106 buf v_105
  let bb_94 (buf : LlvmByteBuf) (v_5 : BitVec 32) (v_91 : BitVec 32) (v_92 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_95 : BitVec 32 := llvmLshr v_5 24#32
    bb_96 buf v_95 v_91 v_92
  let bb_90 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 32) (v_91 : BitVec 32) (v_92 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_93 : BitVec 1 := llvmIcmpUlt v_91 v_1
    if v_93 == 1#1 then bb_94 buf v_5 v_91 v_92 else bb_106 buf 4294967295#32
  let bb_84 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 32) (v_81 : BitVec 32) (v_82 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_85 : BitVec 32 := llvmLshr v_5 16#32
    let v_86 : BitVec 8 := llvmTrunc 8 v_85
    let v_87 : BitVec 32 := llvmAdd v_81 1#32
    let v_88 : BitVec 64 := llvmZext 64 v_81
    let buf : LlvmByteBuf := llvmStoreByte buf v_88 v_86
    bb_90 buf v_1 v_5 v_87 v_82
  let bb_80 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 32) (v_81 : BitVec 32) (v_82 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_83 : BitVec 1 := llvmIcmpUlt v_81 v_1
    if v_83 == 1#1 then bb_84 buf v_1 v_5 v_81 v_82 else bb_90 buf v_1 v_5 v_81 1#32
  let bb_74 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 32) (v_71 : BitVec 32) (v_72 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_75 : BitVec 32 := llvmLshr v_5 8#32
    let v_76 : BitVec 8 := llvmTrunc 8 v_75
    let v_77 : BitVec 32 := llvmAdd v_71 1#32
    let v_78 : BitVec 64 := llvmZext 64 v_71
    let buf : LlvmByteBuf := llvmStoreByte buf v_78 v_76
    bb_80 buf v_1 v_5 v_77 v_72
  let bb_70 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 32) (v_71 : BitVec 32) (v_72 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_73 : BitVec 1 := llvmIcmpUlt v_71 v_1
    if v_73 == 1#1 then bb_74 buf v_1 v_5 v_71 v_72 else bb_80 buf v_1 v_5 v_71 1#32
  let bb_65 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 32) (v_62 : BitVec 32) (v_63 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_66 : BitVec 8 := llvmTrunc 8 v_5
    let v_67 : BitVec 32 := llvmAdd v_62 1#32
    let v_68 : BitVec 64 := llvmZext 64 v_62
    let buf : LlvmByteBuf := llvmStoreByte buf v_68 v_66
    bb_70 buf v_1 v_5 v_67 v_63
  let bb_61 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 32) (v_62 : BitVec 32) (v_63 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_64 : BitVec 1 := llvmIcmpUlt v_62 v_1
    if v_64 == 1#1 then bb_65 buf v_1 v_5 v_62 v_63 else bb_70 buf v_1 v_5 v_62 1#32
  let bb_53 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) (v_50 : BitVec 32) (v_51 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_54 : BitVec 8 := llvmShl v_3 3#8
    let v_55 : BitVec 8 := llvmAnd v_4 7#8
    let v_56 : BitVec 8 := llvmOr v_55 v_54
    let v_57 : BitVec 8 := llvmOr v_56 192#8
    let v_58 : BitVec 32 := llvmAdd v_50 1#32
    let v_59 : BitVec 64 := llvmZext 64 v_50
    let buf : LlvmByteBuf := llvmStoreByte buf v_59 v_57
    bb_61 buf v_1 v_5 v_58 v_51
  let bb_49 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) (v_50 : BitVec 32) (v_51 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_52 : BitVec 1 := llvmIcmpUlt v_50 v_1
    if v_52 == 1#1 then bb_53 buf v_1 v_3 v_4 v_5 v_50 v_51 else bb_61 buf v_1 v_5 v_50 1#32
  let bb_45 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_46 : BitVec 32 := llvmAdd v_17 1#32
    let v_47 : BitVec 64 := llvmZext 64 v_17
    let buf : LlvmByteBuf := llvmStoreByte buf v_47 129#8
    bb_49 buf v_1 v_3 v_4 v_5 v_46 v_18
  let bb_44 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) (v_22 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_22 == 1#1 then bb_45 buf v_1 v_17 v_18 v_3 v_4 v_5 else bb_49 buf v_1 v_3 v_4 v_5 v_17 1#32
  let bb_40 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 32) (v_41 : BitVec 32) (v_42 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_43 : BitVec 1 := llvmIcmpUlt v_41 v_1
    if v_43 == 1#1 then bb_96 buf v_5 v_41 v_42 else bb_106 buf 4294967295#32
  let bb_32 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_29 : BitVec 32) (v_3 : BitVec 8) (v_30 : BitVec 32) (v_4 : BitVec 8) (v_5 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_33 : BitVec 8 := llvmShl v_3 3#8
    let v_34 : BitVec 8 := llvmAnd v_4 7#8
    let v_35 : BitVec 8 := llvmOr v_34 v_33
    let v_36 : BitVec 8 := llvmOr v_35 192#8
    let v_37 : BitVec 32 := llvmAdd v_29 1#32
    let v_38 : BitVec 64 := llvmZext 64 v_29
    let buf : LlvmByteBuf := llvmStoreByte buf v_38 v_36
    bb_40 buf v_1 v_5 v_37 v_30
  let bb_28 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) (v_29 : BitVec 32) (v_30 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_31 : BitVec 1 := llvmIcmpUlt v_29 v_1
    if v_31 == 1#1 then bb_32 buf v_1 v_29 v_3 v_30 v_4 v_5 else bb_40 buf v_1 v_5 v_29 1#32
  let bb_24 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_25 : BitVec 32 := llvmAdd v_17 1#32
    let v_26 : BitVec 64 := llvmZext 64 v_17
    let buf : LlvmByteBuf := llvmStoreByte buf v_26 131#8
    bb_28 buf v_1 v_3 v_4 v_5 v_25 v_18
  let bb_23 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) (v_22 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_22 == 1#1 then bb_24 buf v_1 v_17 v_18 v_3 v_4 v_5 else bb_28 buf v_1 v_3 v_4 v_5 v_17 1#32
  let bb_16 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_19 : BitVec 64 := llvmSext 64 v_5
    let v_20 : BitVec 64 := llvmAdd v_19 18446744073709551488#64
    let v_21 : BitVec 1 := llvmIcmpUlt v_20 18446744073709551360#64
    let v_22 : BitVec 1 := llvmIcmpUlt v_17 v_1
    if v_21 == 1#1 then bb_44 buf v_1 v_17 v_18 v_22 v_3 v_4 v_5 else bb_23 buf v_1 v_17 v_18 v_22 v_3 v_4 v_5
  let bb_15 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_11 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_11
    bb_16 buf v_1 v_3 v_4 v_5 1#32 0#32
  let bb_13 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_11 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_14 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_14 == 1#1 then bb_16 buf v_1 v_3 v_4 v_5 0#32 1#32 else bb_15 buf v_1 v_11 v_3 v_4 v_5
  let v_7 : BitVec 8 := llvmLshr v_4 3#8
  let v_8 : BitVec 8 := llvmAnd v_7 1#8
  let v_9 : BitVec 1 := llvmIcmpEq v_2 0#32
  let v_10 : BitVec 8 := llvmSelect v_9 64#8 72#8
  let v_11 : BitVec 8 := llvmOr v_8 v_10
  let v_12 : BitVec 1 := llvmIcmpEq v_11 64#8
  if v_12 == 1#1 then bb_16 buf v_1 v_3 v_4 v_5 0#32 0#32 else bb_13 buf v_1 v_11 v_3 v_4 v_5

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_alu_ri64` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_alu_ri64 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
  let bb_293 (buf : LlvmByteBuf) (v_294 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_294, buf)
  let bb_284 (buf : LlvmByteBuf) (v_285 : BitVec 32) (v_286 : BitVec 8) (v_287 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_288 : BitVec 32 := llvmAdd v_285 1#32
    let v_289 : BitVec 64 := llvmZext 64 v_285
    let buf : LlvmByteBuf := llvmStoreByte buf v_289 v_286
    let v_291 : BitVec 1 := llvmIcmpEq v_287 0#32
    let v_292 : BitVec 32 := llvmSelect v_291 v_288 4294967295#32
    bb_293 buf v_292
  let bb_282 (buf : LlvmByteBuf) (v_279 : BitVec 32) (v_280 : BitVec 32) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_283 : BitVec 8 := llvmOr v_3 248#8
    bb_284 buf v_279 v_283 v_280
  let bb_278 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_279 : BitVec 32) (v_280 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_281 : BitVec 1 := llvmIcmpUlt v_279 v_1
    if v_281 == 1#1 then bb_282 buf v_279 v_280 v_3 else bb_293 buf 4294967295#32
  let bb_272 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_269 : BitVec 32) (v_270 : BitVec 32) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_273 : BitVec 8 := llvmShl v_2 3#8
    let v_274 : BitVec 8 := llvmOr v_273 1#8
    let v_275 : BitVec 32 := llvmAdd v_269 1#32
    let v_276 : BitVec 64 := llvmZext 64 v_269
    let buf : LlvmByteBuf := llvmStoreByte buf v_276 v_274
    bb_278 buf v_1 v_3 v_275 v_270
  let bb_268 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_269 : BitVec 32) (v_270 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_271 : BitVec 1 := llvmIcmpUlt v_269 v_1
    if v_271 == 1#1 then bb_272 buf v_1 v_2 v_269 v_270 v_3 else bb_278 buf v_1 v_3 v_269 1#32
  let bb_261 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_258 : BitVec 32) (v_259 : BitVec 32) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_262 : BitVec 8 := llvmLshr v_3 3#8
    let v_263 : BitVec 8 := llvmAnd v_262 1#8
    let v_264 : BitVec 8 := llvmOr v_263 76#8
    let v_265 : BitVec 32 := llvmAdd v_258 1#32
    let v_266 : BitVec 64 := llvmZext 64 v_258
    let buf : LlvmByteBuf := llvmStoreByte buf v_266 v_264
    bb_268 buf v_1 v_2 v_3 v_265 v_259
  let bb_257 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_258 : BitVec 32) (v_259 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_260 : BitVec 1 := llvmIcmpUlt v_258 v_1
    if v_260 == 1#1 then bb_261 buf v_1 v_2 v_258 v_259 v_3 else bb_268 buf v_1 v_2 v_3 v_258 1#32
  let bb_250 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_251 : BitVec 32) (v_252 : BitVec 8) (v_253 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_254 : BitVec 32 := llvmAdd v_251 1#32
    let v_255 : BitVec 64 := llvmZext 64 v_251
    let buf : LlvmByteBuf := llvmStoreByte buf v_255 v_252
    bb_257 buf v_1 v_2 v_3 v_254 v_253
  let bb_111 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_112 : BitVec 32) (v_113 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_114 : BitVec 1 := llvmIcmpUlt v_112 v_1
    if v_114 == 1#1 then bb_250 buf v_1 v_2 v_3 v_112 255#8 v_113 else bb_257 buf v_1 v_2 v_3 v_112 1#32
  let bb_107 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_104 : BitVec 32) (v_105 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_108 : BitVec 32 := llvmAdd v_104 1#32
    let v_109 : BitVec 64 := llvmZext 64 v_104
    let buf : LlvmByteBuf := llvmStoreByte buf v_109 49#8
    bb_111 buf v_1 v_2 v_3 v_108 v_105
  let bb_103 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_104 : BitVec 32) (v_105 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_106 : BitVec 1 := llvmIcmpUlt v_104 v_1
    if v_106 == 1#1 then bb_107 buf v_1 v_104 v_105 v_2 v_3 else bb_111 buf v_1 v_2 v_3 v_104 1#32
  let bb_102 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 69#8
    bb_103 buf v_1 v_2 v_3 1#32 0#32
  let bb_100 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_101 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_101 == 1#1 then bb_103 buf v_1 v_2 v_3 0#32 1#32 else bb_102 buf v_1 v_2 v_3
  let bb_161 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_158 : BitVec 32) (v_159 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_162 : BitVec 64 := llvmLshr v_4 24#64
    let v_163 : BitVec 8 := llvmTrunc 8 v_162
    bb_250 buf v_1 v_2 v_3 v_158 v_163 v_159
  let bb_157 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_158 : BitVec 32) (v_159 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_160 : BitVec 1 := llvmIcmpUlt v_158 v_1
    if v_160 == 1#1 then bb_161 buf v_1 v_158 v_159 v_2 v_3 v_4 else bb_257 buf v_1 v_2 v_3 v_158 1#32
  let bb_151 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_148 : BitVec 32) (v_149 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_152 : BitVec 64 := llvmLshr v_4 16#64
    let v_153 : BitVec 8 := llvmTrunc 8 v_152
    let v_154 : BitVec 32 := llvmAdd v_148 1#32
    let v_155 : BitVec 64 := llvmZext 64 v_148
    let buf : LlvmByteBuf := llvmStoreByte buf v_155 v_153
    bb_157 buf v_1 v_2 v_3 v_4 v_154 v_149
  let bb_147 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_148 : BitVec 32) (v_149 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_150 : BitVec 1 := llvmIcmpUlt v_148 v_1
    if v_150 == 1#1 then bb_151 buf v_1 v_148 v_149 v_2 v_3 v_4 else bb_157 buf v_1 v_2 v_3 v_4 v_148 1#32
  let bb_141 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_138 : BitVec 32) (v_139 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_142 : BitVec 64 := llvmLshr v_4 8#64
    let v_143 : BitVec 8 := llvmTrunc 8 v_142
    let v_144 : BitVec 32 := llvmAdd v_138 1#32
    let v_145 : BitVec 64 := llvmZext 64 v_138
    let buf : LlvmByteBuf := llvmStoreByte buf v_145 v_143
    bb_147 buf v_1 v_2 v_3 v_4 v_144 v_139
  let bb_137 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_138 : BitVec 32) (v_139 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_140 : BitVec 1 := llvmIcmpUlt v_138 v_1
    if v_140 == 1#1 then bb_141 buf v_1 v_138 v_139 v_2 v_3 v_4 else bb_147 buf v_1 v_2 v_3 v_4 v_138 1#32
  let bb_132 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_129 : BitVec 32) (v_130 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_133 : BitVec 8 := llvmTrunc 8 v_4
    let v_134 : BitVec 32 := llvmAdd v_129 1#32
    let v_135 : BitVec 64 := llvmZext 64 v_129
    let buf : LlvmByteBuf := llvmStoreByte buf v_135 v_133
    bb_137 buf v_1 v_2 v_3 v_4 v_134 v_130
  let bb_128 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_129 : BitVec 32) (v_130 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_131 : BitVec 1 := llvmIcmpUlt v_129 v_1
    if v_131 == 1#1 then bb_132 buf v_1 v_129 v_130 v_2 v_3 v_4 else bb_137 buf v_1 v_2 v_3 v_4 v_129 1#32
  let bb_124 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_121 : BitVec 32) (v_122 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_125 : BitVec 32 := llvmAdd v_121 1#32
    let v_126 : BitVec 64 := llvmZext 64 v_121
    let buf : LlvmByteBuf := llvmStoreByte buf v_126 191#8
    bb_128 buf v_1 v_2 v_3 v_4 v_125 v_122
  let bb_120 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_121 : BitVec 32) (v_122 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_123 : BitVec 1 := llvmIcmpUlt v_121 v_1
    if v_123 == 1#1 then bb_124 buf v_1 v_121 v_122 v_2 v_3 v_4 else bb_128 buf v_1 v_2 v_3 v_4 v_121 1#32
  let bb_119 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 65#8
    bb_120 buf v_1 v_2 v_3 v_4 1#32 0#32
  let bb_118 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_117 : BitVec 1) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    if v_117 == 1#1 then bb_120 buf v_1 v_2 v_3 v_4 0#32 1#32 else bb_119 buf v_1 v_2 v_3 v_4
  let bb_247 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_244 : BitVec 32) (v_245 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_248 : BitVec 64 := llvmLshr v_4 56#64
    let v_249 : BitVec 8 := llvmTrunc 8 v_248
    bb_250 buf v_1 v_2 v_3 v_244 v_249 v_245
  let bb_243 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_244 : BitVec 32) (v_245 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_246 : BitVec 1 := llvmIcmpUlt v_244 v_1
    if v_246 == 1#1 then bb_247 buf v_1 v_2 v_244 v_245 v_3 v_4 else bb_257 buf v_1 v_2 v_3 v_244 1#32
  let bb_237 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_234 : BitVec 32) (v_235 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_238 : BitVec 64 := llvmLshr v_4 48#64
    let v_239 : BitVec 8 := llvmTrunc 8 v_238
    let v_240 : BitVec 32 := llvmAdd v_234 1#32
    let v_241 : BitVec 64 := llvmZext 64 v_234
    let buf : LlvmByteBuf := llvmStoreByte buf v_241 v_239
    bb_243 buf v_1 v_2 v_3 v_4 v_240 v_235
  let bb_233 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_234 : BitVec 32) (v_235 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_236 : BitVec 1 := llvmIcmpUlt v_234 v_1
    if v_236 == 1#1 then bb_237 buf v_1 v_2 v_234 v_235 v_3 v_4 else bb_243 buf v_1 v_2 v_3 v_4 v_234 1#32
  let bb_227 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_224 : BitVec 32) (v_225 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_228 : BitVec 64 := llvmLshr v_4 40#64
    let v_229 : BitVec 8 := llvmTrunc 8 v_228
    let v_230 : BitVec 32 := llvmAdd v_224 1#32
    let v_231 : BitVec 64 := llvmZext 64 v_224
    let buf : LlvmByteBuf := llvmStoreByte buf v_231 v_229
    bb_233 buf v_1 v_2 v_3 v_4 v_230 v_225
  let bb_223 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_224 : BitVec 32) (v_225 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_226 : BitVec 1 := llvmIcmpUlt v_224 v_1
    if v_226 == 1#1 then bb_227 buf v_1 v_2 v_224 v_225 v_3 v_4 else bb_233 buf v_1 v_2 v_3 v_4 v_224 1#32
  let bb_217 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_214 : BitVec 32) (v_215 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_218 : BitVec 64 := llvmLshr v_4 32#64
    let v_219 : BitVec 8 := llvmTrunc 8 v_218
    let v_220 : BitVec 32 := llvmAdd v_214 1#32
    let v_221 : BitVec 64 := llvmZext 64 v_214
    let buf : LlvmByteBuf := llvmStoreByte buf v_221 v_219
    bb_223 buf v_1 v_2 v_3 v_4 v_220 v_215
  let bb_213 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_214 : BitVec 32) (v_215 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_216 : BitVec 1 := llvmIcmpUlt v_214 v_1
    if v_216 == 1#1 then bb_217 buf v_1 v_2 v_214 v_215 v_3 v_4 else bb_223 buf v_1 v_2 v_3 v_4 v_214 1#32
  let bb_207 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_204 : BitVec 32) (v_205 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_208 : BitVec 64 := llvmLshr v_4 24#64
    let v_209 : BitVec 8 := llvmTrunc 8 v_208
    let v_210 : BitVec 32 := llvmAdd v_204 1#32
    let v_211 : BitVec 64 := llvmZext 64 v_204
    let buf : LlvmByteBuf := llvmStoreByte buf v_211 v_209
    bb_213 buf v_1 v_2 v_3 v_4 v_210 v_205
  let bb_203 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_204 : BitVec 32) (v_205 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_206 : BitVec 1 := llvmIcmpUlt v_204 v_1
    if v_206 == 1#1 then bb_207 buf v_1 v_2 v_204 v_205 v_3 v_4 else bb_213 buf v_1 v_2 v_3 v_4 v_204 1#32
  let bb_197 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_194 : BitVec 32) (v_195 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_198 : BitVec 64 := llvmLshr v_4 16#64
    let v_199 : BitVec 8 := llvmTrunc 8 v_198
    let v_200 : BitVec 32 := llvmAdd v_194 1#32
    let v_201 : BitVec 64 := llvmZext 64 v_194
    let buf : LlvmByteBuf := llvmStoreByte buf v_201 v_199
    bb_203 buf v_1 v_2 v_3 v_4 v_200 v_195
  let bb_193 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_194 : BitVec 32) (v_195 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_196 : BitVec 1 := llvmIcmpUlt v_194 v_1
    if v_196 == 1#1 then bb_197 buf v_1 v_194 v_195 v_2 v_3 v_4 else bb_203 buf v_1 v_2 v_3 v_4 v_194 1#32
  let bb_187 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_184 : BitVec 32) (v_185 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_188 : BitVec 64 := llvmLshr v_4 8#64
    let v_189 : BitVec 8 := llvmTrunc 8 v_188
    let v_190 : BitVec 32 := llvmAdd v_184 1#32
    let v_191 : BitVec 64 := llvmZext 64 v_184
    let buf : LlvmByteBuf := llvmStoreByte buf v_191 v_189
    bb_193 buf v_1 v_2 v_3 v_4 v_190 v_185
  let bb_183 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_184 : BitVec 32) (v_185 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_186 : BitVec 1 := llvmIcmpUlt v_184 v_1
    if v_186 == 1#1 then bb_187 buf v_1 v_184 v_185 v_2 v_3 v_4 else bb_193 buf v_1 v_2 v_3 v_4 v_184 1#32
  let bb_178 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_175 : BitVec 32) (v_176 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_179 : BitVec 8 := llvmTrunc 8 v_4
    let v_180 : BitVec 32 := llvmAdd v_175 1#32
    let v_181 : BitVec 64 := llvmZext 64 v_175
    let buf : LlvmByteBuf := llvmStoreByte buf v_181 v_179
    bb_183 buf v_1 v_2 v_3 v_4 v_180 v_176
  let bb_174 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_175 : BitVec 32) (v_176 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_177 : BitVec 1 := llvmIcmpUlt v_175 v_1
    if v_177 == 1#1 then bb_178 buf v_1 v_175 v_176 v_2 v_3 v_4 else bb_183 buf v_1 v_2 v_3 v_4 v_175 1#32
  let bb_170 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_167 : BitVec 32) (v_168 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_171 : BitVec 32 := llvmAdd v_167 1#32
    let v_172 : BitVec 64 := llvmZext 64 v_167
    let buf : LlvmByteBuf := llvmStoreByte buf v_172 191#8
    bb_174 buf v_1 v_2 v_3 v_4 v_171 v_168
  let bb_166 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_167 : BitVec 32) (v_168 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_169 : BitVec 1 := llvmIcmpUlt v_167 v_1
    if v_169 == 1#1 then bb_170 buf v_1 v_167 v_168 v_2 v_3 v_4 else bb_174 buf v_1 v_2 v_3 v_4 v_167 1#32
  let bb_165 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 73#8
    bb_166 buf v_1 v_2 v_3 v_4 1#32 0#32
  let bb_164 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_117 : BitVec 1) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    if v_117 == 1#1 then bb_166 buf v_1 v_2 v_3 v_4 0#32 1#32 else bb_165 buf v_1 v_2 v_3 v_4
  let bb_115 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_116 : BitVec 1 := llvmIcmpUlt v_4 4294967296#64
    let v_117 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_116 == 1#1 then bb_118 buf v_1 v_117 v_2 v_3 v_4 else bb_164 buf v_1 v_117 v_2 v_3 v_4
  let bb_98 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_99 : BitVec 1 := llvmIcmpEq v_4 0#64
    if v_99 == 1#1 then bb_100 buf v_1 v_2 v_3 else bb_115 buf v_1 v_2 v_3 v_4
  let bb_95 (buf : LlvmByteBuf) (v_4 : BitVec 64) (v_92 : BitVec 32) (v_93 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_96 : BitVec 64 := llvmLshr v_4 24#64
    let v_97 : BitVec 8 := llvmTrunc 8 v_96
    bb_284 buf v_92 v_97 v_93
  let bb_91 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 64) (v_92 : BitVec 32) (v_93 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_94 : BitVec 1 := llvmIcmpUlt v_92 v_1
    if v_94 == 1#1 then bb_95 buf v_4 v_92 v_93 else bb_293 buf 4294967295#32
  let bb_85 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 64) (v_82 : BitVec 32) (v_83 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_86 : BitVec 64 := llvmLshr v_4 16#64
    let v_87 : BitVec 8 := llvmTrunc 8 v_86
    let v_88 : BitVec 32 := llvmAdd v_82 1#32
    let v_89 : BitVec 64 := llvmZext 64 v_82
    let buf : LlvmByteBuf := llvmStoreByte buf v_89 v_87
    bb_91 buf v_1 v_4 v_88 v_83
  let bb_81 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 64) (v_82 : BitVec 32) (v_83 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_84 : BitVec 1 := llvmIcmpUlt v_82 v_1
    if v_84 == 1#1 then bb_85 buf v_1 v_4 v_82 v_83 else bb_91 buf v_1 v_4 v_82 1#32
  let bb_75 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 64) (v_72 : BitVec 32) (v_73 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_76 : BitVec 64 := llvmLshr v_4 8#64
    let v_77 : BitVec 8 := llvmTrunc 8 v_76
    let v_78 : BitVec 32 := llvmAdd v_72 1#32
    let v_79 : BitVec 64 := llvmZext 64 v_72
    let buf : LlvmByteBuf := llvmStoreByte buf v_79 v_77
    bb_81 buf v_1 v_4 v_78 v_73
  let bb_71 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 64) (v_72 : BitVec 32) (v_73 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_74 : BitVec 1 := llvmIcmpUlt v_72 v_1
    if v_74 == 1#1 then bb_75 buf v_1 v_4 v_72 v_73 else bb_81 buf v_1 v_4 v_72 1#32
  let bb_66 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 64) (v_63 : BitVec 32) (v_64 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_67 : BitVec 8 := llvmTrunc 8 v_4
    let v_68 : BitVec 32 := llvmAdd v_63 1#32
    let v_69 : BitVec 64 := llvmZext 64 v_63
    let buf : LlvmByteBuf := llvmStoreByte buf v_69 v_67
    bb_71 buf v_1 v_4 v_68 v_64
  let bb_62 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 64) (v_63 : BitVec 32) (v_64 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_65 : BitVec 1 := llvmIcmpUlt v_63 v_1
    if v_65 == 1#1 then bb_66 buf v_1 v_4 v_63 v_64 else bb_71 buf v_1 v_4 v_63 1#32
  let bb_54 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_51 : BitVec 32) (v_52 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_55 : BitVec 8 := llvmShl v_2 3#8
    let v_56 : BitVec 8 := llvmAnd v_3 7#8
    let v_57 : BitVec 8 := llvmOr v_56 v_55
    let v_58 : BitVec 8 := llvmOr v_57 192#8
    let v_59 : BitVec 32 := llvmAdd v_51 1#32
    let v_60 : BitVec 64 := llvmZext 64 v_51
    let buf : LlvmByteBuf := llvmStoreByte buf v_60 v_58
    bb_62 buf v_1 v_4 v_59 v_52
  let bb_50 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_51 : BitVec 32) (v_52 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_53 : BitVec 1 := llvmIcmpUlt v_51 v_1
    if v_53 == 1#1 then bb_54 buf v_1 v_2 v_3 v_4 v_51 v_52 else bb_62 buf v_1 v_4 v_51 1#32
  let bb_46 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_47 : BitVec 32 := llvmAdd v_15 1#32
    let v_48 : BitVec 64 := llvmZext 64 v_15
    let buf : LlvmByteBuf := llvmStoreByte buf v_48 129#8
    bb_50 buf v_1 v_2 v_3 v_4 v_47 v_16
  let bb_45 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) (v_2 : BitVec 8) (v_21 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    if v_21 == 1#1 then bb_46 buf v_1 v_15 v_16 v_2 v_3 v_4 else bb_50 buf v_1 v_2 v_3 v_4 v_15 1#32
  let bb_43 (buf : LlvmByteBuf) (v_4 : BitVec 64) (v_40 : BitVec 32) (v_41 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_44 : BitVec 8 := llvmTrunc 8 v_4
    bb_284 buf v_40 v_44 v_41
  let bb_39 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 64) (v_40 : BitVec 32) (v_41 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_42 : BitVec 1 := llvmIcmpUlt v_40 v_1
    if v_42 == 1#1 then bb_43 buf v_4 v_40 v_41 else bb_293 buf 4294967295#32
  let bb_31 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_28 : BitVec 32) (v_29 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_32 : BitVec 8 := llvmShl v_2 3#8
    let v_33 : BitVec 8 := llvmAnd v_3 7#8
    let v_34 : BitVec 8 := llvmOr v_33 v_32
    let v_35 : BitVec 8 := llvmOr v_34 192#8
    let v_36 : BitVec 32 := llvmAdd v_28 1#32
    let v_37 : BitVec 64 := llvmZext 64 v_28
    let buf : LlvmByteBuf := llvmStoreByte buf v_37 v_35
    bb_39 buf v_1 v_4 v_36 v_29
  let bb_27 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_28 : BitVec 32) (v_29 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_30 : BitVec 1 := llvmIcmpUlt v_28 v_1
    if v_30 == 1#1 then bb_31 buf v_1 v_2 v_28 v_29 v_3 v_4 else bb_39 buf v_1 v_4 v_28 1#32
  let bb_23 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_24 : BitVec 32 := llvmAdd v_15 1#32
    let v_25 : BitVec 64 := llvmZext 64 v_15
    let buf : LlvmByteBuf := llvmStoreByte buf v_25 131#8
    bb_27 buf v_1 v_2 v_3 v_4 v_24 v_16
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) (v_2 : BitVec 8) (v_21 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    if v_21 == 1#1 then bb_23 buf v_1 v_15 v_16 v_2 v_3 v_4 else bb_27 buf v_1 v_2 v_3 v_4 v_15 1#32
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) (v_15 : BitVec 32) (v_16 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 64 := llvmShl v_4 32#64
    let v_18 : BitVec 64 := llvmAshr v_17 32#64
    let v_19 : BitVec 64 := llvmAdd v_18 18446744073709551488#64
    let v_20 : BitVec 1 := llvmIcmpUlt v_19 18446744073709551360#64
    let v_21 : BitVec 1 := llvmIcmpUlt v_15 v_1
    if v_20 == 1#1 then bb_45 buf v_1 v_15 v_16 v_2 v_21 v_3 v_4 else bb_22 buf v_1 v_15 v_16 v_2 v_21 v_3 v_4
  let bb_10 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_11 : BitVec 8 := llvmLshr v_3 3#8
    let v_12 : BitVec 8 := llvmAnd v_11 1#8
    let v_13 : BitVec 8 := llvmOr v_12 72#8
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_13
    bb_14 buf v_1 v_2 v_3 v_4 1#32 0#32
  let bb_8 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 64) : BitVec 32 × LlvmByteBuf :=
    let v_9 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_9 == 1#1 then bb_14 buf v_1 v_2 v_3 v_4 0#32 1#32 else bb_10 buf v_1 v_2 v_3 v_4
  let v_6 : BitVec 64 := llvmAdd v_4 18446744071562067968#64
  let v_7 : BitVec 1 := llvmIcmpUlt v_6 18446744069414584320#64
  if v_7 == 1#1 then bb_98 buf v_1 v_2 v_3 v_4 else bb_8 buf v_1 v_2 v_3 v_4

/-- Extracted directly from Clang LLVM IR of `@wrap_patch_rel32_check` (`llvm_extract_harness.c`). -/
def llvm_wrap_patch_rel32_check (v_0 : BitVec 64) (v_1 : BitVec 64) : BitVec 32 :=
  let v_3 : BitVec 64 := llvmSub v_1 v_0
  let v_4 : BitVec 64 := llvmAdd v_3 18446744071562067964#64
  let v_5 : BitVec 1 := llvmIcmpUlt v_4 18446744069414584320#64
  let v_6 : BitVec 32 := llvmSext 32 v_5
  v_6

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_shift_ri` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_shift_ri (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_65 (buf : LlvmByteBuf) (v_66 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_66, buf)
  let bb_56 (buf : LlvmByteBuf) (v_57 : BitVec 32) (v_58 : BitVec 8) (v_59 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_60 : BitVec 32 := llvmAdd v_57 1#32
    let v_61 : BitVec 64 := llvmZext 64 v_57
    let buf : LlvmByteBuf := llvmStoreByte buf v_61 v_58
    let v_63 : BitVec 1 := llvmIcmpEq v_59 0#32
    let v_64 : BitVec 32 := llvmSelect v_63 v_60 4294967295#32
    bb_65 buf v_64
  let bb_30 (buf : LlvmByteBuf) (v_27 : BitVec 32) (v_28 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_31 : BitVec 8 := llvmShl v_3 3#8
    let v_32 : BitVec 8 := llvmAnd v_4 7#8
    let v_33 : BitVec 8 := llvmOr v_32 v_31
    let v_34 : BitVec 8 := llvmOr v_33 192#8
    bb_56 buf v_27 v_34 v_28
  let bb_26 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_27 : BitVec 32) (v_28 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_29 : BitVec 1 := llvmIcmpUlt v_27 v_1
    if v_29 == 1#1 then bb_30 buf v_27 v_28 v_3 v_4 else bb_65 buf 4294967295#32
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_23 : BitVec 32 := llvmAdd v_17 1#32
    let v_24 : BitVec 64 := llvmZext 64 v_17
    let buf : LlvmByteBuf := llvmStoreByte buf v_24 209#8
    bb_26 buf v_1 v_3 v_4 v_23 v_18
  let bb_21 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) (v_20 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    if v_20 == 1#1 then bb_22 buf v_1 v_17 v_18 v_3 v_4 else bb_26 buf v_1 v_3 v_4 v_17 1#32
  let bb_52 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_5 : BitVec 8) (v_53 : BitVec 32) (v_54 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_55 : BitVec 1 := llvmIcmpUlt v_53 v_1
    if v_55 == 1#1 then bb_56 buf v_53 v_5 v_54 else bb_65 buf 4294967295#32
  let bb_44 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_41 : BitVec 32) (v_42 : BitVec 32) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_45 : BitVec 8 := llvmShl v_3 3#8
    let v_46 : BitVec 8 := llvmAnd v_4 7#8
    let v_47 : BitVec 8 := llvmOr v_46 v_45
    let v_48 : BitVec 8 := llvmOr v_47 192#8
    let v_49 : BitVec 32 := llvmAdd v_41 1#32
    let v_50 : BitVec 64 := llvmZext 64 v_41
    let buf : LlvmByteBuf := llvmStoreByte buf v_50 v_48
    bb_52 buf v_1 v_5 v_49 v_42
  let bb_40 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) (v_41 : BitVec 32) (v_42 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_43 : BitVec 1 := llvmIcmpUlt v_41 v_1
    if v_43 == 1#1 then bb_44 buf v_1 v_3 v_4 v_41 v_42 v_5 else bb_52 buf v_1 v_5 v_41 1#32
  let bb_36 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_37 : BitVec 32 := llvmAdd v_17 1#32
    let v_38 : BitVec 64 := llvmZext 64 v_17
    let buf : LlvmByteBuf := llvmStoreByte buf v_38 193#8
    bb_40 buf v_1 v_3 v_4 v_5 v_37 v_18
  let bb_35 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_17 : BitVec 32) (v_18 : BitVec 32) (v_20 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    if v_20 == 1#1 then bb_36 buf v_1 v_17 v_18 v_3 v_4 v_5 else bb_40 buf v_1 v_3 v_4 v_5 v_17 1#32
  let bb_16 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) (v_17 : BitVec 32) (v_18 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_19 : BitVec 1 := llvmIcmpEq v_5 1#8
    let v_20 : BitVec 1 := llvmIcmpUlt v_17 v_1
    if v_19 == 1#1 then bb_21 buf v_1 v_17 v_18 v_20 v_3 v_4 else bb_35 buf v_1 v_17 v_18 v_20 v_3 v_4 v_5
  let bb_15 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_11 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_11
    bb_16 buf v_1 v_3 v_4 v_5 1#32 0#32
  let bb_13 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_11 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_5 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_14 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_14 == 1#1 then bb_16 buf v_1 v_3 v_4 v_5 0#32 1#32 else bb_15 buf v_1 v_11 v_3 v_4 v_5
  let v_7 : BitVec 8 := llvmLshr v_4 3#8
  let v_8 : BitVec 8 := llvmAnd v_7 1#8
  let v_9 : BitVec 1 := llvmIcmpEq v_2 0#32
  let v_10 : BitVec 8 := llvmSelect v_9 64#8 72#8
  let v_11 : BitVec 8 := llvmOr v_8 v_10
  let v_12 : BitVec 1 := llvmIcmpEq v_11 64#8
  if v_12 == 1#1 then bb_16 buf v_1 v_3 v_4 v_5 0#32 0#32 else bb_13 buf v_1 v_11 v_3 v_4 v_5

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_shift_cl` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_shift_cl (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_36 (buf : LlvmByteBuf) (v_37 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_37, buf)
  let bb_27 (buf : LlvmByteBuf) (v_24 : BitVec 32) (v_25 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_28 : BitVec 8 := llvmShl v_3 3#8
    let v_29 : BitVec 8 := llvmAnd v_4 7#8
    let v_30 : BitVec 8 := llvmOr v_29 v_28
    let v_31 : BitVec 8 := llvmOr v_30 192#8
    let v_32 : BitVec 32 := llvmAdd v_24 1#32
    let v_33 : BitVec 64 := llvmZext 64 v_24
    let buf : LlvmByteBuf := llvmStoreByte buf v_33 v_31
    let v_35 : BitVec 32 := llvmSelect v_25 v_32 4294967295#32
    bb_36 buf v_35
  let bb_23 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_24 : BitVec 32) (v_25 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_26 : BitVec 1 := llvmIcmpUlt v_24 v_1
    if v_26 == 1#1 then bb_27 buf v_24 v_25 v_3 v_4 else bb_36 buf 4294967295#32
  let bb_19 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_16 : BitVec 32) (v_17 : BitVec 1) (v_3 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_20 : BitVec 32 := llvmAdd v_16 1#32
    let v_21 : BitVec 64 := llvmZext 64 v_16
    let buf : LlvmByteBuf := llvmStoreByte buf v_21 211#8
    bb_23 buf v_1 v_3 v_4 v_20 v_17
  let bb_15 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_4 : BitVec 8) (v_16 : BitVec 32) (v_17 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_18 : BitVec 1 := llvmIcmpUlt v_16 v_1
    if v_18 == 1#1 then bb_19 buf v_1 v_16 v_17 v_3 v_4 else bb_23 buf v_1 v_3 v_4 v_16 0#1
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_10 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_10
    bb_15 buf v_1 v_3 v_4 1#32 1#1
  let bb_12 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_10 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_13 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_13 == 1#1 then bb_15 buf v_1 v_3 v_4 0#32 0#1 else bb_14 buf v_1 v_10 v_3 v_4
  let v_6 : BitVec 8 := llvmLshr v_4 3#8
  let v_7 : BitVec 8 := llvmAnd v_6 1#8
  let v_8 : BitVec 1 := llvmIcmpEq v_2 0#32
  let v_9 : BitVec 8 := llvmSelect v_8 64#8 72#8
  let v_10 : BitVec 8 := llvmOr v_7 v_9
  let v_11 : BitVec 1 := llvmIcmpEq v_10 64#8
  if v_11 == 1#1 then bb_15 buf v_1 v_3 v_4 0#32 1#1 else bb_12 buf v_1 v_10 v_3 v_4

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_neg_r` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_neg_r (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 32) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_33 (buf : LlvmByteBuf) (v_34 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_34, buf)
  let bb_26 (buf : LlvmByteBuf) (v_23 : BitVec 32) (v_24 : BitVec 1) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_27 : BitVec 8 := llvmAnd v_3 7#8
    let v_28 : BitVec 8 := llvmOr v_27 216#8
    let v_29 : BitVec 32 := llvmAdd v_23 1#32
    let v_30 : BitVec 64 := llvmZext 64 v_23
    let buf : LlvmByteBuf := llvmStoreByte buf v_30 v_28
    let v_32 : BitVec 32 := llvmSelect v_24 v_29 4294967295#32
    bb_33 buf v_32
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_25 : BitVec 1 := llvmIcmpUlt v_23 v_1
    if v_25 == 1#1 then bb_26 buf v_23 v_24 v_3 else bb_33 buf 4294967295#32
  let bb_18 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 1) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_19 : BitVec 32 := llvmAdd v_15 1#32
    let v_20 : BitVec 64 := llvmZext 64 v_15
    let buf : LlvmByteBuf := llvmStoreByte buf v_20 247#8
    bb_22 buf v_1 v_3 v_19 v_16
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_15 : BitVec 32) (v_16 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 1 := llvmIcmpUlt v_15 v_1
    if v_17 == 1#1 then bb_18 buf v_1 v_15 v_16 v_3 else bb_22 buf v_1 v_3 v_15 0#1
  let bb_13 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_9 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_9
    bb_14 buf v_1 v_3 1#32 1#1
  let bb_11 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_9 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_12 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_12 == 1#1 then bb_14 buf v_1 v_3 0#32 0#1 else bb_13 buf v_1 v_3 v_9
  let v_5 : BitVec 8 := llvmLshr v_3 3#8
  let v_6 : BitVec 8 := llvmAnd v_5 1#8
  let v_7 : BitVec 1 := llvmIcmpEq v_2 0#32
  let v_8 : BitVec 8 := llvmSelect v_7 64#8 72#8
  let v_9 : BitVec 8 := llvmOr v_6 v_8
  let v_10 : BitVec 1 := llvmIcmpEq v_9 64#8
  if v_10 == 1#1 then bb_14 buf v_1 v_3 0#32 1#1 else bb_11 buf v_1 v_3 v_9

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_bswap` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_bswap (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 32) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_33 (buf : LlvmByteBuf) (v_34 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_34, buf)
  let bb_26 (buf : LlvmByteBuf) (v_23 : BitVec 32) (v_24 : BitVec 1) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_27 : BitVec 8 := llvmAnd v_3 7#8
    let v_28 : BitVec 8 := llvmOr v_27 200#8
    let v_29 : BitVec 32 := llvmAdd v_23 1#32
    let v_30 : BitVec 64 := llvmZext 64 v_23
    let buf : LlvmByteBuf := llvmStoreByte buf v_30 v_28
    let v_32 : BitVec 32 := llvmSelect v_24 v_29 4294967295#32
    bb_33 buf v_32
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_25 : BitVec 1 := llvmIcmpUlt v_23 v_1
    if v_25 == 1#1 then bb_26 buf v_23 v_24 v_3 else bb_33 buf 4294967295#32
  let bb_18 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 1) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_19 : BitVec 32 := llvmAdd v_15 1#32
    let v_20 : BitVec 64 := llvmZext 64 v_15
    let buf : LlvmByteBuf := llvmStoreByte buf v_20 15#8
    bb_22 buf v_1 v_3 v_19 v_16
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_15 : BitVec 32) (v_16 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 1 := llvmIcmpUlt v_15 v_1
    if v_17 == 1#1 then bb_18 buf v_1 v_15 v_16 v_3 else bb_22 buf v_1 v_3 v_15 0#1
  let bb_13 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_9 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_9
    bb_14 buf v_1 v_3 1#32 1#1
  let bb_11 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_9 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_12 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_12 == 1#1 then bb_14 buf v_1 v_3 0#32 0#1 else bb_13 buf v_1 v_3 v_9
  let v_5 : BitVec 8 := llvmLshr v_3 3#8
  let v_6 : BitVec 8 := llvmAnd v_5 1#8
  let v_7 : BitVec 1 := llvmIcmpEq v_2 0#32
  let v_8 : BitVec 8 := llvmSelect v_7 64#8 72#8
  let v_9 : BitVec 8 := llvmOr v_6 v_8
  let v_10 : BitVec 1 := llvmIcmpEq v_9 64#8
  if v_10 == 1#1 then bb_14 buf v_1 v_3 0#32 1#1 else bb_11 buf v_1 v_3 v_9

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_rol16` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_rol16 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_48 (buf : LlvmByteBuf) (v_49 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    (v_49, buf)
  let bb_43 (buf : LlvmByteBuf) (v_3 : BitVec 8) (v_40 : BitVec 32) (v_41 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_44 : BitVec 32 := llvmAdd v_40 1#32
    let v_45 : BitVec 64 := llvmZext 64 v_40
    let buf : LlvmByteBuf := llvmStoreByte buf v_45 v_3
    let v_47 : BitVec 32 := llvmSelect v_41 v_44 4294967295#32
    bb_48 buf v_47
  let bb_39 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 8) (v_40 : BitVec 32) (v_41 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_42 : BitVec 1 := llvmIcmpUlt v_40 v_1
    if v_42 == 1#1 then bb_43 buf v_3 v_40 v_41 else bb_48 buf 4294967295#32
  let bb_33 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_30 : BitVec 32) (v_31 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_34 : BitVec 8 := llvmAnd v_2 7#8
    let v_35 : BitVec 8 := llvmOr v_34 192#8
    let v_36 : BitVec 32 := llvmAdd v_30 1#32
    let v_37 : BitVec 64 := llvmZext 64 v_30
    let buf : LlvmByteBuf := llvmStoreByte buf v_37 v_35
    bb_39 buf v_1 v_3 v_36 v_31
  let bb_29 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_30 : BitVec 32) (v_31 : BitVec 1) : BitVec 32 × LlvmByteBuf :=
    let v_32 : BitVec 1 := llvmIcmpUlt v_30 v_1
    if v_32 == 1#1 then bb_33 buf v_1 v_2 v_3 v_30 v_31 else bb_39 buf v_1 v_3 v_30 0#1
  let bb_24 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_21 : BitVec 32) (v_22 : BitVec 32) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_25 : BitVec 32 := llvmAdd v_21 1#32
    let v_26 : BitVec 64 := llvmZext 64 v_21
    let buf : LlvmByteBuf := llvmStoreByte buf v_26 193#8
    let v_28 : BitVec 1 := llvmIcmpEq v_22 0#32
    bb_29 buf v_1 v_2 v_3 v_25 v_28
  let bb_20 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_21 : BitVec 32) (v_22 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_23 : BitVec 1 := llvmIcmpUlt v_21 v_1
    if v_23 == 1#1 then bb_24 buf v_1 v_2 v_21 v_22 v_3 else bb_29 buf v_1 v_2 v_3 v_21 0#1
  let bb_16 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_12 : BitVec 8) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 32 := llvmAdd v_8 1#32
    let v_18 : BitVec 64 := llvmZext 64 v_8
    let buf : LlvmByteBuf := llvmStoreByte buf v_18 v_12
    bb_20 buf v_1 v_2 v_3 v_17 v_9
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_12 : BitVec 8) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_15 : BitVec 1 := llvmIcmpUlt v_8 v_1
    if v_15 == 1#1 then bb_16 buf v_1 v_12 v_2 v_3 v_8 v_9 else bb_20 buf v_1 v_2 v_3 v_8 1#32
  let bb_7 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_8 : BitVec 32) (v_9 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_10 : BitVec 8 := llvmLshr v_2 3#8
    let v_11 : BitVec 8 := llvmAnd v_10 1#8
    let v_12 : BitVec 8 := llvmOr v_11 64#8
    let v_13 : BitVec 1 := llvmIcmpEq v_11 0#8
    if v_13 == 1#1 then bb_20 buf v_1 v_2 v_3 v_8 v_9 else bb_14 buf v_1 v_12 v_2 v_3 v_8 v_9
  let bb_6 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 102#8
    bb_7 buf v_1 v_2 v_3 1#32 0#32
  let v_5 : BitVec 1 := llvmIcmpEq v_1 0#32
  if v_5 == 1#1 then bb_7 buf v_1 v_2 v_3 0#32 1#32 else bb_6 buf v_1 v_2 v_3

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_lea_disp` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_lea_disp (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
  let bb_105 (buf : LlvmByteBuf) (v_106 : BitVec 32) (v_107 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_108 : BitVec 1 := llvmIcmpEq v_107 0#32
    let v_109 : BitVec 32 := llvmSelect v_108 v_106 4294967295#32
    (v_109, buf)
  let bb_97 (buf : LlvmByteBuf) (v_98 : BitVec 32) (v_99 : BitVec 32) (v_100 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_101 : BitVec 8 := llvmTrunc 8 v_98
    let v_102 : BitVec 32 := llvmAdd v_99 1#32
    let v_103 : BitVec 64 := llvmZext 64 v_99
    let buf : LlvmByteBuf := llvmStoreByte buf v_103 v_101
    bb_105 buf v_102 v_100
  let bb_61 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_62 : BitVec 1 := llvmIcmpUlt v_59 v_1
    if v_62 == 1#1 then bb_97 buf v_4 v_59 v_60 else bb_105 buf v_59 1#32
  let bb_95 (buf : LlvmByteBuf) (v_4 : BitVec 32) (v_92 : BitVec 32) (v_93 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_96 : BitVec 32 := llvmLshr v_4 24#32
    bb_97 buf v_96 v_92 v_93
  let bb_91 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_92 : BitVec 32) (v_93 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_94 : BitVec 1 := llvmIcmpUlt v_92 v_1
    if v_94 == 1#1 then bb_95 buf v_4 v_92 v_93 else bb_105 buf v_92 1#32
  let bb_85 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_82 : BitVec 32) (v_83 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_86 : BitVec 32 := llvmLshr v_4 16#32
    let v_87 : BitVec 8 := llvmTrunc 8 v_86
    let v_88 : BitVec 32 := llvmAdd v_82 1#32
    let v_89 : BitVec 64 := llvmZext 64 v_82
    let buf : LlvmByteBuf := llvmStoreByte buf v_89 v_87
    bb_91 buf v_1 v_4 v_88 v_83
  let bb_81 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_82 : BitVec 32) (v_83 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_84 : BitVec 1 := llvmIcmpUlt v_82 v_1
    if v_84 == 1#1 then bb_85 buf v_1 v_4 v_82 v_83 else bb_91 buf v_1 v_4 v_82 1#32
  let bb_75 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_72 : BitVec 32) (v_73 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_76 : BitVec 32 := llvmLshr v_4 8#32
    let v_77 : BitVec 8 := llvmTrunc 8 v_76
    let v_78 : BitVec 32 := llvmAdd v_72 1#32
    let v_79 : BitVec 64 := llvmZext 64 v_72
    let buf : LlvmByteBuf := llvmStoreByte buf v_79 v_77
    bb_81 buf v_1 v_4 v_78 v_73
  let bb_71 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_72 : BitVec 32) (v_73 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_74 : BitVec 1 := llvmIcmpUlt v_72 v_1
    if v_74 == 1#1 then bb_75 buf v_1 v_4 v_72 v_73 else bb_81 buf v_1 v_4 v_72 1#32
  let bb_66 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_67 : BitVec 8 := llvmTrunc 8 v_4
    let v_68 : BitVec 32 := llvmAdd v_59 1#32
    let v_69 : BitVec 64 := llvmZext 64 v_59
    let buf : LlvmByteBuf := llvmStoreByte buf v_69 v_67
    bb_71 buf v_1 v_4 v_68 v_60
  let bb_64 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_65 : BitVec 1 := llvmIcmpUlt v_59 v_1
    if v_65 == 1#1 then bb_66 buf v_1 v_4 v_59 v_60 else bb_71 buf v_1 v_4 v_59 1#32
  let bb_63 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_37 == 1#1 then bb_64 buf v_1 v_4 v_59 v_60 else bb_105 buf v_59 v_60
  let bb_58 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_36 == 1#1 then bb_61 buf v_1 v_4 v_59 v_60 else bb_63 buf v_1 v_37 v_4 v_59 v_60
  let bb_54 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_55 : BitVec 32 := llvmAdd v_49 1#32
    let v_56 : BitVec 64 := llvmZext 64 v_49
    let buf : LlvmByteBuf := llvmStoreByte buf v_56 36#8
    bb_58 buf v_1 v_36 v_37 v_4 v_55 v_50
  let bb_52 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_53 : BitVec 1 := llvmIcmpUlt v_49 v_1
    if v_53 == 1#1 then bb_54 buf v_1 v_36 v_37 v_4 v_49 v_50 else bb_58 buf v_1 v_36 v_37 v_4 v_49 1#32
  let bb_48 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_25 : BitVec 8) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_51 : BitVec 1 := llvmIcmpEq v_25 4#8
    if v_51 == 1#1 then bb_52 buf v_1 v_36 v_37 v_4 v_49 v_50 else bb_58 buf v_1 v_36 v_37 v_4 v_49 v_50
  let bb_40 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_38 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_41 : BitVec 8 := llvmShl v_2 3#8
    let v_42 : BitVec 8 := llvmAnd v_41 56#8
    let v_43 : BitVec 8 := llvmOr v_42 v_38
    let v_44 : BitVec 8 := llvmOr v_43 v_25
    let v_45 : BitVec 32 := llvmAdd v_23 1#32
    let v_46 : BitVec 64 := llvmZext 64 v_23
    let buf : LlvmByteBuf := llvmStoreByte buf v_46 v_44
    bb_48 buf v_1 v_25 v_36 v_37 v_4 v_45 v_24
  let bb_35 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_4 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_38 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_39 : BitVec 1 := llvmIcmpUlt v_23 v_1
    if v_39 == 1#1 then bb_40 buf v_1 v_2 v_23 v_24 v_25 v_36 v_37 v_38 v_4 else bb_48 buf v_1 v_25 v_36 v_37 v_4 v_23 1#32
  let bb_29 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_30 : BitVec 64 := llvmSext 64 v_4
    let v_31 : BitVec 64 := llvmAdd v_30 18446744073709551488#64
    let v_32 : BitVec 1 := llvmIcmpUlt v_31 18446744073709551360#64
    let v_33 : BitVec 1 := llvmXor v_32 1#1
    let v_34 : BitVec 8 := llvmSelect v_32 128#8 64#8
    bb_35 buf v_1 v_2 v_23 v_24 v_25 v_4 v_33 v_32 v_34
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) (v_23 : BitVec 32) (v_24 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_25 : BitVec 8 := llvmAnd v_3 7#8
    let v_26 : BitVec 1 := llvmIcmpEq v_4 0#32
    let v_27 : BitVec 1 := llvmIcmpNe v_25 5#8
    let v_28 : BitVec 1 := llvmAnd v_26 v_27
    if v_28 == 1#1 then bb_35 buf v_1 v_2 v_23 v_24 v_25 v_4 0#1 0#1 0#8 else bb_29 buf v_1 v_2 v_23 v_24 v_25 v_4
  let bb_18 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_19 : BitVec 32 := llvmAdd v_15 1#32
    let v_20 : BitVec 64 := llvmZext 64 v_15
    let buf : LlvmByteBuf := llvmStoreByte buf v_20 141#8
    bb_22 buf v_1 v_2 v_3 v_4 v_19 v_16
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 1 := llvmIcmpUlt v_15 v_1
    if v_17 == 1#1 then bb_18 buf v_1 v_15 v_16 v_2 v_3 v_4 else bb_22 buf v_1 v_2 v_3 v_4 v_15 1#32
  let bb_7 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_8 : BitVec 8 := llvmLshr v_3 3#8
    let v_9 : BitVec 8 := llvmAnd v_8 1#8
    let v_10 : BitVec 8 := llvmLshr v_2 1#8
    let v_11 : BitVec 8 := llvmAnd v_10 4#8
    let v_12 : BitVec 8 := llvmOr v_11 v_9
    let v_13 : BitVec 8 := llvmOr v_12 72#8
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_13
    bb_14 buf v_1 v_2 v_3 v_4 1#32 0#32
  let v_6 : BitVec 1 := llvmIcmpEq v_1 0#32
  if v_6 == 1#1 then bb_14 buf v_1 v_2 v_3 v_4 0#32 1#32 else bb_7 buf v_1 v_2 v_3 v_4

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_st8` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_st8 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_109 (buf : LlvmByteBuf) (v_110 : BitVec 32) (v_111 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_112 : BitVec 1 := llvmIcmpEq v_111 0#32
    let v_113 : BitVec 32 := llvmSelect v_112 v_110 4294967295#32
    (v_113, buf)
  let bb_101 (buf : LlvmByteBuf) (v_102 : BitVec 32) (v_103 : BitVec 32) (v_104 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_105 : BitVec 8 := llvmTrunc 8 v_102
    let v_106 : BitVec 32 := llvmAdd v_103 1#32
    let v_107 : BitVec 64 := llvmZext 64 v_103
    let buf : LlvmByteBuf := llvmStoreByte buf v_107 v_105
    bb_109 buf v_106 v_104
  let bb_65 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_63 : BitVec 32) (v_64 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_66 : BitVec 1 := llvmIcmpUlt v_63 v_1
    if v_66 == 1#1 then bb_101 buf v_3 v_63 v_64 else bb_109 buf v_63 1#32
  let bb_99 (buf : LlvmByteBuf) (v_3 : BitVec 32) (v_96 : BitVec 32) (v_97 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_100 : BitVec 32 := llvmLshr v_3 24#32
    bb_101 buf v_100 v_96 v_97
  let bb_95 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_96 : BitVec 32) (v_97 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_98 : BitVec 1 := llvmIcmpUlt v_96 v_1
    if v_98 == 1#1 then bb_99 buf v_3 v_96 v_97 else bb_109 buf v_96 1#32
  let bb_89 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_86 : BitVec 32) (v_87 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_90 : BitVec 32 := llvmLshr v_3 16#32
    let v_91 : BitVec 8 := llvmTrunc 8 v_90
    let v_92 : BitVec 32 := llvmAdd v_86 1#32
    let v_93 : BitVec 64 := llvmZext 64 v_86
    let buf : LlvmByteBuf := llvmStoreByte buf v_93 v_91
    bb_95 buf v_1 v_3 v_92 v_87
  let bb_85 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_86 : BitVec 32) (v_87 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_88 : BitVec 1 := llvmIcmpUlt v_86 v_1
    if v_88 == 1#1 then bb_89 buf v_1 v_3 v_86 v_87 else bb_95 buf v_1 v_3 v_86 1#32
  let bb_79 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_76 : BitVec 32) (v_77 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_80 : BitVec 32 := llvmLshr v_3 8#32
    let v_81 : BitVec 8 := llvmTrunc 8 v_80
    let v_82 : BitVec 32 := llvmAdd v_76 1#32
    let v_83 : BitVec 64 := llvmZext 64 v_76
    let buf : LlvmByteBuf := llvmStoreByte buf v_83 v_81
    bb_85 buf v_1 v_3 v_82 v_77
  let bb_75 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_76 : BitVec 32) (v_77 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_78 : BitVec 1 := llvmIcmpUlt v_76 v_1
    if v_78 == 1#1 then bb_79 buf v_1 v_3 v_76 v_77 else bb_85 buf v_1 v_3 v_76 1#32
  let bb_70 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_63 : BitVec 32) (v_64 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_71 : BitVec 8 := llvmTrunc 8 v_3
    let v_72 : BitVec 32 := llvmAdd v_63 1#32
    let v_73 : BitVec 64 := llvmZext 64 v_63
    let buf : LlvmByteBuf := llvmStoreByte buf v_73 v_71
    bb_75 buf v_1 v_3 v_72 v_64
  let bb_68 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_63 : BitVec 32) (v_64 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_69 : BitVec 1 := llvmIcmpUlt v_63 v_1
    if v_69 == 1#1 then bb_70 buf v_1 v_3 v_63 v_64 else bb_75 buf v_1 v_3 v_63 1#32
  let bb_67 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_41 : BitVec 1) (v_63 : BitVec 32) (v_64 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_41 == 1#1 then bb_68 buf v_1 v_3 v_63 v_64 else bb_109 buf v_63 v_64
  let bb_62 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_40 : BitVec 1) (v_41 : BitVec 1) (v_63 : BitVec 32) (v_64 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_40 == 1#1 then bb_65 buf v_1 v_3 v_63 v_64 else bb_67 buf v_1 v_3 v_41 v_63 v_64
  let bb_58 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_40 : BitVec 1) (v_41 : BitVec 1) (v_53 : BitVec 32) (v_54 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_59 : BitVec 32 := llvmAdd v_53 1#32
    let v_60 : BitVec 64 := llvmZext 64 v_53
    let buf : LlvmByteBuf := llvmStoreByte buf v_60 36#8
    bb_62 buf v_1 v_3 v_40 v_41 v_59 v_54
  let bb_56 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_40 : BitVec 1) (v_41 : BitVec 1) (v_53 : BitVec 32) (v_54 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_57 : BitVec 1 := llvmIcmpUlt v_53 v_1
    if v_57 == 1#1 then bb_58 buf v_1 v_3 v_40 v_41 v_53 v_54 else bb_62 buf v_1 v_3 v_40 v_41 v_53 1#32
  let bb_52 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_29 : BitVec 8) (v_3 : BitVec 32) (v_40 : BitVec 1) (v_41 : BitVec 1) (v_53 : BitVec 32) (v_54 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_55 : BitVec 1 := llvmIcmpEq v_29 4#8
    if v_55 == 1#1 then bb_56 buf v_1 v_3 v_40 v_41 v_53 v_54 else bb_62 buf v_1 v_3 v_40 v_41 v_53 v_54
  let bb_44 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_27 : BitVec 32) (v_28 : BitVec 32) (v_29 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) (v_40 : BitVec 1) (v_41 : BitVec 1) (v_42 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_45 : BitVec 8 := llvmShl v_4 3#8
    let v_46 : BitVec 8 := llvmAnd v_45 56#8
    let v_47 : BitVec 8 := llvmOr v_46 v_42
    let v_48 : BitVec 8 := llvmOr v_47 v_29
    let v_49 : BitVec 32 := llvmAdd v_27 1#32
    let v_50 : BitVec 64 := llvmZext 64 v_27
    let buf : LlvmByteBuf := llvmStoreByte buf v_50 v_48
    bb_52 buf v_1 v_29 v_3 v_40 v_41 v_49 v_28
  let bb_39 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_27 : BitVec 32) (v_28 : BitVec 32) (v_29 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) (v_40 : BitVec 1) (v_41 : BitVec 1) (v_42 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_43 : BitVec 1 := llvmIcmpUlt v_27 v_1
    if v_43 == 1#1 then bb_44 buf v_1 v_27 v_28 v_29 v_3 v_4 v_40 v_41 v_42 else bb_52 buf v_1 v_29 v_3 v_40 v_41 v_27 1#32
  let bb_33 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_27 : BitVec 32) (v_28 : BitVec 32) (v_29 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_34 : BitVec 64 := llvmSext 64 v_3
    let v_35 : BitVec 64 := llvmAdd v_34 18446744073709551488#64
    let v_36 : BitVec 1 := llvmIcmpUlt v_35 18446744073709551360#64
    let v_37 : BitVec 1 := llvmXor v_36 1#1
    let v_38 : BitVec 8 := llvmSelect v_36 128#8 64#8
    bb_39 buf v_1 v_27 v_28 v_29 v_3 v_4 v_37 v_36 v_38
  let bb_26 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) (v_27 : BitVec 32) (v_28 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_29 : BitVec 8 := llvmAnd v_2 7#8
    let v_30 : BitVec 1 := llvmIcmpEq v_3 0#32
    let v_31 : BitVec 1 := llvmIcmpNe v_29 5#8
    let v_32 : BitVec 1 := llvmAnd v_30 v_31
    if v_32 == 1#1 then bb_39 buf v_1 v_27 v_28 v_29 v_3 v_4 0#1 0#1 0#8 else bb_33 buf v_1 v_27 v_28 v_29 v_3 v_4
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_19 : BitVec 32) (v_2 : BitVec 8) (v_20 : BitVec 32) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_23 : BitVec 32 := llvmAdd v_19 1#32
    let v_24 : BitVec 64 := llvmZext 64 v_19
    let buf : LlvmByteBuf := llvmStoreByte buf v_24 136#8
    bb_26 buf v_1 v_2 v_3 v_4 v_23 v_20
  let bb_18 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) (v_19 : BitVec 32) (v_20 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_21 : BitVec 1 := llvmIcmpUlt v_19 v_1
    if v_21 == 1#1 then bb_22 buf v_1 v_19 v_2 v_20 v_3 v_4 else bb_26 buf v_1 v_2 v_3 v_4 v_19 1#32
  let bb_17 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_12 : BitVec 8) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_12
    bb_18 buf v_1 v_2 v_3 v_4 1#32 0#32
  let bb_15 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_12 : BitVec 8) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_16 : BitVec 1 := llvmIcmpEq v_1 0#32
    if v_16 == 1#1 then bb_18 buf v_1 v_2 v_3 v_4 0#32 1#32 else bb_17 buf v_1 v_12 v_2 v_3 v_4
  let v_6 : BitVec 1 := llvmIcmpUgt v_4 3#8
  let v_7 : BitVec 8 := llvmLshr v_2 3#8
  let v_8 : BitVec 8 := llvmAnd v_7 1#8
  let v_9 : BitVec 8 := llvmLshr v_4 1#8
  let v_10 : BitVec 8 := llvmAnd v_9 4#8
  let v_11 : BitVec 8 := llvmOr v_10 v_8
  let v_12 : BitVec 8 := llvmOr v_11 64#8
  let v_13 : BitVec 1 := llvmIcmpNe v_11 0#8
  let v_14 : BitVec 1 := llvmSelect v_6 1#1 v_13
  if v_14 == 1#1 then bb_15 buf v_1 v_12 v_2 v_3 v_4 else bb_18 buf v_1 v_2 v_3 v_4 0#32 0#32

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_ld64` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_ld64 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
  let bb_105 (buf : LlvmByteBuf) (v_106 : BitVec 32) (v_107 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_108 : BitVec 1 := llvmIcmpEq v_107 0#32
    let v_109 : BitVec 32 := llvmSelect v_108 v_106 4294967295#32
    (v_109, buf)
  let bb_97 (buf : LlvmByteBuf) (v_98 : BitVec 32) (v_99 : BitVec 32) (v_100 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_101 : BitVec 8 := llvmTrunc 8 v_98
    let v_102 : BitVec 32 := llvmAdd v_99 1#32
    let v_103 : BitVec 64 := llvmZext 64 v_99
    let buf : LlvmByteBuf := llvmStoreByte buf v_103 v_101
    bb_105 buf v_102 v_100
  let bb_61 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_62 : BitVec 1 := llvmIcmpUlt v_59 v_1
    if v_62 == 1#1 then bb_97 buf v_4 v_59 v_60 else bb_105 buf v_59 1#32
  let bb_95 (buf : LlvmByteBuf) (v_4 : BitVec 32) (v_92 : BitVec 32) (v_93 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_96 : BitVec 32 := llvmLshr v_4 24#32
    bb_97 buf v_96 v_92 v_93
  let bb_91 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_92 : BitVec 32) (v_93 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_94 : BitVec 1 := llvmIcmpUlt v_92 v_1
    if v_94 == 1#1 then bb_95 buf v_4 v_92 v_93 else bb_105 buf v_92 1#32
  let bb_85 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_82 : BitVec 32) (v_83 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_86 : BitVec 32 := llvmLshr v_4 16#32
    let v_87 : BitVec 8 := llvmTrunc 8 v_86
    let v_88 : BitVec 32 := llvmAdd v_82 1#32
    let v_89 : BitVec 64 := llvmZext 64 v_82
    let buf : LlvmByteBuf := llvmStoreByte buf v_89 v_87
    bb_91 buf v_1 v_4 v_88 v_83
  let bb_81 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_82 : BitVec 32) (v_83 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_84 : BitVec 1 := llvmIcmpUlt v_82 v_1
    if v_84 == 1#1 then bb_85 buf v_1 v_4 v_82 v_83 else bb_91 buf v_1 v_4 v_82 1#32
  let bb_75 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_72 : BitVec 32) (v_73 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_76 : BitVec 32 := llvmLshr v_4 8#32
    let v_77 : BitVec 8 := llvmTrunc 8 v_76
    let v_78 : BitVec 32 := llvmAdd v_72 1#32
    let v_79 : BitVec 64 := llvmZext 64 v_72
    let buf : LlvmByteBuf := llvmStoreByte buf v_79 v_77
    bb_81 buf v_1 v_4 v_78 v_73
  let bb_71 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_72 : BitVec 32) (v_73 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_74 : BitVec 1 := llvmIcmpUlt v_72 v_1
    if v_74 == 1#1 then bb_75 buf v_1 v_4 v_72 v_73 else bb_81 buf v_1 v_4 v_72 1#32
  let bb_66 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_67 : BitVec 8 := llvmTrunc 8 v_4
    let v_68 : BitVec 32 := llvmAdd v_59 1#32
    let v_69 : BitVec 64 := llvmZext 64 v_59
    let buf : LlvmByteBuf := llvmStoreByte buf v_69 v_67
    bb_71 buf v_1 v_4 v_68 v_60
  let bb_64 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_65 : BitVec 1 := llvmIcmpUlt v_59 v_1
    if v_65 == 1#1 then bb_66 buf v_1 v_4 v_59 v_60 else bb_71 buf v_1 v_4 v_59 1#32
  let bb_63 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_37 == 1#1 then bb_64 buf v_1 v_4 v_59 v_60 else bb_105 buf v_59 v_60
  let bb_58 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_36 == 1#1 then bb_61 buf v_1 v_4 v_59 v_60 else bb_63 buf v_1 v_37 v_4 v_59 v_60
  let bb_54 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_55 : BitVec 32 := llvmAdd v_49 1#32
    let v_56 : BitVec 64 := llvmZext 64 v_49
    let buf : LlvmByteBuf := llvmStoreByte buf v_56 36#8
    bb_58 buf v_1 v_36 v_37 v_4 v_55 v_50
  let bb_52 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_53 : BitVec 1 := llvmIcmpUlt v_49 v_1
    if v_53 == 1#1 then bb_54 buf v_1 v_36 v_37 v_4 v_49 v_50 else bb_58 buf v_1 v_36 v_37 v_4 v_49 1#32
  let bb_48 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_25 : BitVec 8) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_4 : BitVec 32) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_51 : BitVec 1 := llvmIcmpEq v_25 4#8
    if v_51 == 1#1 then bb_52 buf v_1 v_36 v_37 v_4 v_49 v_50 else bb_58 buf v_1 v_36 v_37 v_4 v_49 v_50
  let bb_40 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_38 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_41 : BitVec 8 := llvmShl v_2 3#8
    let v_42 : BitVec 8 := llvmAnd v_41 56#8
    let v_43 : BitVec 8 := llvmOr v_42 v_38
    let v_44 : BitVec 8 := llvmOr v_43 v_25
    let v_45 : BitVec 32 := llvmAdd v_23 1#32
    let v_46 : BitVec 64 := llvmZext 64 v_23
    let buf : LlvmByteBuf := llvmStoreByte buf v_46 v_44
    bb_48 buf v_1 v_25 v_36 v_37 v_4 v_45 v_24
  let bb_35 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_4 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_38 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_39 : BitVec 1 := llvmIcmpUlt v_23 v_1
    if v_39 == 1#1 then bb_40 buf v_1 v_2 v_23 v_24 v_25 v_36 v_37 v_38 v_4 else bb_48 buf v_1 v_25 v_36 v_37 v_4 v_23 1#32
  let bb_29 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_30 : BitVec 64 := llvmSext 64 v_4
    let v_31 : BitVec 64 := llvmAdd v_30 18446744073709551488#64
    let v_32 : BitVec 1 := llvmIcmpUlt v_31 18446744073709551360#64
    let v_33 : BitVec 1 := llvmXor v_32 1#1
    let v_34 : BitVec 8 := llvmSelect v_32 128#8 64#8
    bb_35 buf v_1 v_2 v_23 v_24 v_25 v_4 v_33 v_32 v_34
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) (v_23 : BitVec 32) (v_24 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_25 : BitVec 8 := llvmAnd v_3 7#8
    let v_26 : BitVec 1 := llvmIcmpEq v_4 0#32
    let v_27 : BitVec 1 := llvmIcmpNe v_25 5#8
    let v_28 : BitVec 1 := llvmAnd v_26 v_27
    if v_28 == 1#1 then bb_35 buf v_1 v_2 v_23 v_24 v_25 v_4 0#1 0#1 0#8 else bb_29 buf v_1 v_2 v_23 v_24 v_25 v_4
  let bb_18 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_19 : BitVec 32 := llvmAdd v_15 1#32
    let v_20 : BitVec 64 := llvmZext 64 v_15
    let buf : LlvmByteBuf := llvmStoreByte buf v_20 139#8
    bb_22 buf v_1 v_2 v_3 v_4 v_19 v_16
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 1 := llvmIcmpUlt v_15 v_1
    if v_17 == 1#1 then bb_18 buf v_1 v_15 v_16 v_2 v_3 v_4 else bb_22 buf v_1 v_2 v_3 v_4 v_15 1#32
  let bb_7 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 8) (v_4 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_8 : BitVec 8 := llvmLshr v_3 3#8
    let v_9 : BitVec 8 := llvmAnd v_8 1#8
    let v_10 : BitVec 8 := llvmLshr v_2 1#8
    let v_11 : BitVec 8 := llvmAnd v_10 4#8
    let v_12 : BitVec 8 := llvmOr v_11 v_9
    let v_13 : BitVec 8 := llvmOr v_12 72#8
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_13
    bb_14 buf v_1 v_2 v_3 v_4 1#32 0#32
  let v_6 : BitVec 1 := llvmIcmpEq v_1 0#32
  if v_6 == 1#1 then bb_14 buf v_1 v_2 v_3 v_4 0#32 1#32 else bb_7 buf v_1 v_2 v_3 v_4

/-- Extracted directly from Clang LLVM IR of `@wrap_emit_st64` (`llvm_extract_harness.c`). -/
def llvm_wrap_emit_st64 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
  let bb_105 (buf : LlvmByteBuf) (v_106 : BitVec 32) (v_107 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_108 : BitVec 1 := llvmIcmpEq v_107 0#32
    let v_109 : BitVec 32 := llvmSelect v_108 v_106 4294967295#32
    (v_109, buf)
  let bb_97 (buf : LlvmByteBuf) (v_98 : BitVec 32) (v_99 : BitVec 32) (v_100 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_101 : BitVec 8 := llvmTrunc 8 v_98
    let v_102 : BitVec 32 := llvmAdd v_99 1#32
    let v_103 : BitVec 64 := llvmZext 64 v_99
    let buf : LlvmByteBuf := llvmStoreByte buf v_103 v_101
    bb_105 buf v_102 v_100
  let bb_61 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_62 : BitVec 1 := llvmIcmpUlt v_59 v_1
    if v_62 == 1#1 then bb_97 buf v_3 v_59 v_60 else bb_105 buf v_59 1#32
  let bb_95 (buf : LlvmByteBuf) (v_3 : BitVec 32) (v_92 : BitVec 32) (v_93 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_96 : BitVec 32 := llvmLshr v_3 24#32
    bb_97 buf v_96 v_92 v_93
  let bb_91 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_92 : BitVec 32) (v_93 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_94 : BitVec 1 := llvmIcmpUlt v_92 v_1
    if v_94 == 1#1 then bb_95 buf v_3 v_92 v_93 else bb_105 buf v_92 1#32
  let bb_85 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_82 : BitVec 32) (v_83 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_86 : BitVec 32 := llvmLshr v_3 16#32
    let v_87 : BitVec 8 := llvmTrunc 8 v_86
    let v_88 : BitVec 32 := llvmAdd v_82 1#32
    let v_89 : BitVec 64 := llvmZext 64 v_82
    let buf : LlvmByteBuf := llvmStoreByte buf v_89 v_87
    bb_91 buf v_1 v_3 v_88 v_83
  let bb_81 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_82 : BitVec 32) (v_83 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_84 : BitVec 1 := llvmIcmpUlt v_82 v_1
    if v_84 == 1#1 then bb_85 buf v_1 v_3 v_82 v_83 else bb_91 buf v_1 v_3 v_82 1#32
  let bb_75 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_72 : BitVec 32) (v_73 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_76 : BitVec 32 := llvmLshr v_3 8#32
    let v_77 : BitVec 8 := llvmTrunc 8 v_76
    let v_78 : BitVec 32 := llvmAdd v_72 1#32
    let v_79 : BitVec 64 := llvmZext 64 v_72
    let buf : LlvmByteBuf := llvmStoreByte buf v_79 v_77
    bb_81 buf v_1 v_3 v_78 v_73
  let bb_71 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_72 : BitVec 32) (v_73 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_74 : BitVec 1 := llvmIcmpUlt v_72 v_1
    if v_74 == 1#1 then bb_75 buf v_1 v_3 v_72 v_73 else bb_81 buf v_1 v_3 v_72 1#32
  let bb_66 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_67 : BitVec 8 := llvmTrunc 8 v_3
    let v_68 : BitVec 32 := llvmAdd v_59 1#32
    let v_69 : BitVec 64 := llvmZext 64 v_59
    let buf : LlvmByteBuf := llvmStoreByte buf v_69 v_67
    bb_71 buf v_1 v_3 v_68 v_60
  let bb_64 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_65 : BitVec 1 := llvmIcmpUlt v_59 v_1
    if v_65 == 1#1 then bb_66 buf v_1 v_3 v_59 v_60 else bb_71 buf v_1 v_3 v_59 1#32
  let bb_63 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_37 : BitVec 1) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_37 == 1#1 then bb_64 buf v_1 v_3 v_59 v_60 else bb_105 buf v_59 v_60
  let bb_58 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_59 : BitVec 32) (v_60 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    if v_36 == 1#1 then bb_61 buf v_1 v_3 v_59 v_60 else bb_63 buf v_1 v_3 v_37 v_59 v_60
  let bb_54 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_55 : BitVec 32 := llvmAdd v_49 1#32
    let v_56 : BitVec 64 := llvmZext 64 v_49
    let buf : LlvmByteBuf := llvmStoreByte buf v_56 36#8
    bb_58 buf v_1 v_3 v_36 v_37 v_55 v_50
  let bb_52 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_3 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_53 : BitVec 1 := llvmIcmpUlt v_49 v_1
    if v_53 == 1#1 then bb_54 buf v_1 v_3 v_36 v_37 v_49 v_50 else bb_58 buf v_1 v_3 v_36 v_37 v_49 1#32
  let bb_48 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_25 : BitVec 8) (v_3 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_49 : BitVec 32) (v_50 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_51 : BitVec 1 := llvmIcmpEq v_25 4#8
    if v_51 == 1#1 then bb_52 buf v_1 v_3 v_36 v_37 v_49 v_50 else bb_58 buf v_1 v_3 v_36 v_37 v_49 v_50
  let bb_40 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_3 : BitVec 32) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_38 : BitVec 8) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_41 : BitVec 8 := llvmShl v_4 3#8
    let v_42 : BitVec 8 := llvmAnd v_41 56#8
    let v_43 : BitVec 8 := llvmOr v_42 v_38
    let v_44 : BitVec 8 := llvmOr v_43 v_25
    let v_45 : BitVec 32 := llvmAdd v_23 1#32
    let v_46 : BitVec 64 := llvmZext 64 v_23
    let buf : LlvmByteBuf := llvmStoreByte buf v_46 v_44
    bb_48 buf v_1 v_25 v_3 v_36 v_37 v_45 v_24
  let bb_35 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) (v_36 : BitVec 1) (v_37 : BitVec 1) (v_38 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_39 : BitVec 1 := llvmIcmpUlt v_23 v_1
    if v_39 == 1#1 then bb_40 buf v_1 v_23 v_24 v_25 v_3 v_36 v_37 v_38 v_4 else bb_48 buf v_1 v_25 v_3 v_36 v_37 v_23 1#32
  let bb_29 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_23 : BitVec 32) (v_24 : BitVec 32) (v_25 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_30 : BitVec 64 := llvmSext 64 v_3
    let v_31 : BitVec 64 := llvmAdd v_30 18446744073709551488#64
    let v_32 : BitVec 1 := llvmIcmpUlt v_31 18446744073709551360#64
    let v_33 : BitVec 1 := llvmXor v_32 1#1
    let v_34 : BitVec 8 := llvmSelect v_32 128#8 64#8
    bb_35 buf v_1 v_23 v_24 v_25 v_3 v_4 v_33 v_32 v_34
  let bb_22 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) (v_23 : BitVec 32) (v_24 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_25 : BitVec 8 := llvmAnd v_2 7#8
    let v_26 : BitVec 1 := llvmIcmpEq v_3 0#32
    let v_27 : BitVec 1 := llvmIcmpNe v_25 5#8
    let v_28 : BitVec 1 := llvmAnd v_26 v_27
    if v_28 == 1#1 then bb_35 buf v_1 v_23 v_24 v_25 v_3 v_4 0#1 0#1 0#8 else bb_29 buf v_1 v_23 v_24 v_25 v_3 v_4
  let bb_18 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_15 : BitVec 32) (v_16 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_19 : BitVec 32 := llvmAdd v_15 1#32
    let v_20 : BitVec 64 := llvmZext 64 v_15
    let buf : LlvmByteBuf := llvmStoreByte buf v_20 137#8
    bb_22 buf v_1 v_2 v_3 v_4 v_19 v_16
  let bb_14 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) (v_15 : BitVec 32) (v_16 : BitVec 32) : BitVec 32 × LlvmByteBuf :=
    let v_17 : BitVec 1 := llvmIcmpUlt v_15 v_1
    if v_17 == 1#1 then bb_18 buf v_1 v_15 v_16 v_2 v_3 v_4 else bb_22 buf v_1 v_2 v_3 v_4 v_15 1#32
  let bb_7 (buf : LlvmByteBuf) (v_1 : BitVec 32) (v_2 : BitVec 8) (v_3 : BitVec 32) (v_4 : BitVec 8) : BitVec 32 × LlvmByteBuf :=
    let v_8 : BitVec 8 := llvmLshr v_2 3#8
    let v_9 : BitVec 8 := llvmAnd v_8 1#8
    let v_10 : BitVec 8 := llvmLshr v_4 1#8
    let v_11 : BitVec 8 := llvmAnd v_10 4#8
    let v_12 : BitVec 8 := llvmOr v_9 v_11
    let v_13 : BitVec 8 := llvmOr v_12 72#8
    let buf : LlvmByteBuf := llvmStoreByte buf 0#64 v_13
    bb_14 buf v_1 v_2 v_3 v_4 1#32 0#32
  let v_6 : BitVec 1 := llvmIcmpEq v_1 0#32
  if v_6 == 1#1 then bb_14 buf v_1 v_2 v_3 v_4 0#32 1#32 else bb_7 buf v_1 v_2 v_3 v_4

end SbpfRecomp.Llvm
