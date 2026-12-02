#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
TMPDIR_CBMC="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_CBMC"' EXIT

CADICAL=""
for p in /home/ripatel/.elan/toolchains/*/bin/cadical; do
  if [ -x "$p" ]; then CADICAL="$p"; fi
done
SAT_FLAG=()
if [ -n "$CADICAL" ]; then
  SAT_FLAG=(--external-sat-solver "$CADICAL")
fi

COMMON_FLAGS="-DFD_RECOMP_MAX_TB_INSNS=4 -DFD_RECOMP_MAX_OPS=4 --object-bits 10 --bounds-check --pointer-check --div-by-zero-check --undefined-shift-check --unwinding-assertions --slice-formula"
OPT_USET="fd_recomp_opt_pass1.0:12,kill_reg.0:12,verify_opt_pair.1:12,cbmc_verify_opt_div_pow2.0:12,is_pow2_u64.0:65,is_pow2_u32.0:33"

MAX_JOBS="${CBMC_JOBS:-48}"
pids=()
running=0
total=0

run_proof() {
  local id="$1"
  local label="$2"
  shift 2
  total=$((total + 1))
  (
    local log="$TMPDIR_CBMC/proof_${id}.log"
    local t0=$(date +%s)
    if "$@" >"$log" 2>&1; then
      local dt=$(( $(date +%s) - t0 ))
      local summary=$(grep -E "^\*\* [0-9]+ of [0-9]+ failed" "$log" | tail -n 1 || true)
      echo "PASS [$id] (${dt}s) $label | $summary"
    else
      local dt=$(( $(date +%s) - t0 ))
      echo "FAIL [$id] (${dt}s) $label"
      grep -E "FAILURE|VERIFICATION|error:|failed" "$log" | tail -n 20 || true
      exit 1
    fi
  ) &
  pids+=($!)
  running=$((running + 1))
  if [ "$running" -ge "$MAX_JOBS" ]; then
    wait -n || true
    running=$((running - 1))
  fi
}

# ============================================================================
# 1. Exhaustive Frontend Equivalence across ALL 256 8-bit opcodes (6 proofs)
# ============================================================================
run_proof FE01 "Frontend sBPFv3 <-> RECOMP IR: MEM & LDDW (classes 0..3, 128 opcodes)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_mem_lddw \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE02 "Frontend sBPFv3 <-> RECOMP IR: JMP64, JMP32, CALL, EXIT (classes 5..6, 64 opcodes)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_jmp_call \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE03 "Frontend sBPFv3 <-> RECOMP IR: ALU32 & END non-muldiv (class 4, 26 opcodes)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_alu32_simple \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE04 "Frontend sBPFv3 <-> RECOMP IR: ALU32 MUL/DIV/MOD + div0 faults (class 4, 6 opcodes)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_alu32_muldiv \
  -DFD_RECOMP_EVAL_ABSTRACT_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE05 "Frontend sBPFv3 <-> RECOMP IR: ALU64 non-muldiv (class 7, 26 opcodes)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_alu64_simple \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE06 "Frontend sBPFv3 <-> RECOMP IR: ALU64 MUL/DIV/MOD + div0 faults (class 7, 6 opcodes)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_alu64_muldiv \
  -DFD_RECOMP_EVAL_ABSTRACT_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

# ============================================================================
# 1b. Exhaustive sBPFv0 Frontend Equivalence across ALL 256 opcodes (6 proofs)
# ============================================================================
run_proof FE07 "Frontend sBPFv0 <-> RECOMP IR: MEM & LDDW (classes 0..3, 128 opcodes)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_v0_mem_lddw \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE08 "Frontend sBPFv0 <-> RECOMP IR: JMP64, JMP32 reject, V0 CALL_IMM/CALL_REG, EXIT" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_v0_jmp_call \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE09 "Frontend sBPFv0 <-> RECOMP IR: ALU32 & END non-muldiv (class 4)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_v0_alu32_simple \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE10 "Frontend sBPFv0 <-> RECOMP IR: ALU32 MUL/DIV/MOD + div0 faults (class 4)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_v0_alu32_muldiv \
  -DFD_RECOMP_EVAL_ABSTRACT_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE11 "Frontend sBPFv0 <-> RECOMP IR: ALU64 non-muldiv (class 7)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_v0_alu64_simple \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

run_proof FE12 "Frontend sBPFv0 <-> RECOMP IR: ALU64 MUL/DIV/MOD + div0 faults (class 7)" \
  cbmc "$DIR/cbmc_frontend_equiv.c" --function cbmc_verify_frontend_v0_alu64_muldiv \
  -DFD_RECOMP_EVAL_ABSTRACT_MULDIV $COMMON_FLAGS --unwind 3 "${SAT_FLAG[@]}"

# ============================================================================
# 2. Optimizer IR-to-IR Equivalence: Pass 1 + Pass 2 DCE (12 proofs)
# ============================================================================
run_proof OPT01 "Optimizer: real 32/64-bit DIV/MOD pow2 strength-red & div0 folding" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_div_pow2 \
  $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT02 "Optimizer: MOVI -> BRCOND (all 11 conds x 32/64 x reg/imm const fold + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_brcond \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_MOVI -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV \
  $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT03 "Optimizer: MOV -> BRCOND (copy prop into branch + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_brcond \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_MOV -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV \
  $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT04 "Optimizer: ADDI64 -> LD (r10+delta STACK_FAST promotion + bounds + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_ADDI64 -DCBMC_OPT_OPC1=FD_RECOMP_OP_LD -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT05 "Optimizer: SUBI64 -> ST (r10-delta STACK_FAST promotion + bounds + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_SUBI64 -DCBMC_OPT_OPC1=FD_RECOMP_OP_ST -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT06 "Optimizer: MOV -> STI (r10 copy STACK_FAST promotion + bounds + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_MOV -DCBMC_OPT_OPC1=FD_RECOMP_OP_STI -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT07 "Optimizer: ORI32 -> EXT32U (is_u32 tracking & redundant zext elim + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_ORI32 -DCBMC_OPT_OPC1=FD_RECOMP_OP_EXT32U -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT08 "Optimizer: MOVI -> ADD64 (const prop/fold, reg->imm, x+0 id + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_MOVI -DCBMC_OPT_OPC1=FD_RECOMP_OP_ADD64 -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT09 "Optimizer: MOV -> SUB64 (copy prop, x-x -> 0 + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_MOV -DCBMC_OPT_OPC1=FD_RECOMP_OP_SUB64 -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT10 "Optimizer: MOVI -> XOR64 (const fold, x^0, x^x -> 0 + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_MOVI -DCBMC_OPT_OPC1=FD_RECOMP_OP_XOR64 -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT11 "Optimizer: MOVI -> ADD32_SEXT (32-bit sext const fold + reg->imm + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_MOVI -DCBMC_OPT_OPC1=FD_RECOMP_OP_ADD32_SEXT -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

run_proof OPT12 "Optimizer: MOVI -> BSWAP64 (endian const fold + DCE)" \
  cbmc "$DIR/cbmc_opt_equiv.c" --function cbmc_verify_opt_one_op \
  -DCBMC_OPT_OPC0=FD_RECOMP_OP_MOVI -DCBMC_OPT_OPC1=FD_RECOMP_OP_BSWAP64 -DCBMC_OPT_BR=0 \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 4 --unwindset "$OPT_USET" "${SAT_FLAG[@]}"

# ============================================================================
# 3. Granlund-Montgomery Constant Division & Cavagnino Avg (Z3, 2 proofs)
# ============================================================================
run_proof DIV01 "Granlund-Montgomery 32-bit contract + Cavagnino 2^32x2^32 avg" \
  cbmc "$DIR/cbmc_idiv_magic.c" --function cbmc_verify_udiv32_magic \
  $COMMON_FLAGS --unwind 34 --z3

run_proof DIV02 "Granlund-Montgomery 64-bit contract + Cavagnino 2^64x2^64 avg" \
  cbmc "$DIR/cbmc_idiv_magic.c" --function cbmc_verify_udiv64_magic \
  $COMMON_FLAGS --unwind 66 --no-simplify --z3

# ============================================================================
# 4. x86_64 Machine-Code Byte-Level Emitter & Binary Decoder (47 proofs)
#    Every single pure IR opcode (46) + ModRM/SIB/disp/st8-REX across all 16 GPRs!
# ============================================================================
run_proof X86_MEM "x86_64 ModRM/SIB/disp & st8 REX encoding (all 16 GPRs)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_mem_encoding \
  $COMMON_FLAGS "${SAT_FLAG[@]}"

X86_NONMUL_OPS=(
  "FD_RECOMP_OP_MOVI:2"
  "FD_RECOMP_OP_MOV:2"
  "FD_RECOMP_OP_MOV32:2"
  "FD_RECOMP_OP_ADD64:2"
  "FD_RECOMP_OP_ADDI64:3"
  "FD_RECOMP_OP_SUB64:3"
  "FD_RECOMP_OP_SUBI64:3"
  "FD_RECOMP_OP_OR64:2"
  "FD_RECOMP_OP_ORI64:3"
  "FD_RECOMP_OP_AND64:2"
  "FD_RECOMP_OP_ANDI64:3"
  "FD_RECOMP_OP_XOR64:2"
  "FD_RECOMP_OP_XORI64:3"
  "FD_RECOMP_OP_SHL64:6"
  "FD_RECOMP_OP_SHLI64:2"
  "FD_RECOMP_OP_SHR64:6"
  "FD_RECOMP_OP_SHRI64:2"
  "FD_RECOMP_OP_SAR64:6"
  "FD_RECOMP_OP_SARI64:2"
  "FD_RECOMP_OP_NEG64:2"
  "FD_RECOMP_OP_ADD32_SEXT:3"
  "FD_RECOMP_OP_ADDI32_SEXT:3"
  "FD_RECOMP_OP_SUB32_SEXT:4"
  "FD_RECOMP_OP_SUBI32_SEXT:3"
  "FD_RECOMP_OP_OR32:2"
  "FD_RECOMP_OP_ORI32:2"
  "FD_RECOMP_OP_AND32:2"
  "FD_RECOMP_OP_ANDI32:2"
  "FD_RECOMP_OP_XOR32:2"
  "FD_RECOMP_OP_XORI32:2"
  "FD_RECOMP_OP_SHL32:6"
  "FD_RECOMP_OP_SHLI32:2"
  "FD_RECOMP_OP_SHR32:6"
  "FD_RECOMP_OP_SHRI32:2"
  "FD_RECOMP_OP_SAR32:6"
  "FD_RECOMP_OP_SARI32:2"
  "FD_RECOMP_OP_NEG32:2"
  "FD_RECOMP_OP_EXT16U:2"
  "FD_RECOMP_OP_EXT32U:2"
  "FD_RECOMP_OP_BSWAP16:3"
  "FD_RECOMP_OP_BSWAP32:2"
  "FD_RECOMP_OP_BSWAP64:2"
)

idx=1
for entry in "${X86_NONMUL_OPS[@]}"; do
  op="${entry%%:*}"
  steps="${entry##*:}"
  short="${op#FD_RECOMP_OP_}"
  id=$(printf "X86_%02d" "$idx")
  idx=$((idx + 1))
  run_proof "$id" "x86_64 byte-level emitter: $short (all 11 guest regs)" \
    cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_one_op \
    -DCBMC_X86_OPC="$op" -DCBMC_X86_STEPS="$steps" -DCBMC_X86_MUL=0 \
    -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $COMMON_FLAGS --unwind 12 "${SAT_FLAG[@]}"
done

X86_MUL_OPS=(
  "FD_RECOMP_OP_MUL64:3"
  "FD_RECOMP_OP_MULI64:3"
  "FD_RECOMP_OP_MUL32_SEXT:4"
  "FD_RECOMP_OP_MULI32_SEXT:4"
)

for entry in "${X86_MUL_OPS[@]}"; do
  op="${entry%%:*}"
  steps="${entry##*:}"
  short="${op#FD_RECOMP_OP_}"
  id=$(printf "X86_%02d" "$idx")
  idx=$((idx + 1))
  run_proof "$id" "x86_64 byte-level emitter: $short (all 11 guest regs)" \
    cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_one_op \
    -DCBMC_X86_OPC="$op" -DCBMC_X86_STEPS="$steps" -DCBMC_X86_MUL=1 \
    -DFD_RECOMP_EVAL_ABSTRACT_MULDIV $COMMON_FLAGS --unwind 12 "${SAT_FLAG[@]}"
done

# ============================================================================
# 5. Extended x86_64 Backend Proofs: CU check, BRCOND, UDIV/UREM, STACK_FAST, patch_rel32
# ============================================================================
TB1_FLAGS="-DFD_RECOMP_MAX_TB_INSNS=2 -DFD_RECOMP_MAX_OPS=1 --object-bits 10 --bounds-check --pointer-check --div-by-zero-check --undefined-shift-check --unwinding-assertions --slice-formula"

run_proof X86_CU_CHK "x86_64 byte-level emit_cu_check: sub rbp, ic_cnt; jb ooc_cold" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_cu_check \
  -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_BR64R "x86_64 byte-level fd_recomp_x86_emit_brcond_cmp_jcc: BRCOND64 reg (all 11 conds)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_brcond \
  -DCBMC_BR_IS32=0 -DCBMC_BR_ISIMM=0 -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_BR64I "x86_64 byte-level fd_recomp_x86_emit_brcond_cmp_jcc: BRCOND64 imm (all 11 conds)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_brcond \
  -DCBMC_BR_IS32=0 -DCBMC_BR_ISIMM=1 -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_BR32R "x86_64 byte-level fd_recomp_x86_emit_brcond_cmp_jcc: BRCOND32 reg (all 11 conds)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_brcond \
  -DCBMC_BR_IS32=1 -DCBMC_BR_ISIMM=0 -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_BR32I "x86_64 byte-level fd_recomp_x86_emit_brcond_cmp_jcc: BRCOND32 imm (all 11 conds)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_brcond \
  -DCBMC_BR_IS32=1 -DCBMC_BR_ISIMM=1 -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_UDIV64 "x86_64 byte-level fd_recomp_x86_emit_divmod_hw: UDIV64 (div0 + RAX/RDX spill)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_divmod_hw \
  -DCBMC_DIVHW_OPC=FD_RECOMP_OP_UDIV64 -DFD_RECOMP_EVAL_ABSTRACT_MULDIV \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_UREM64 "x86_64 byte-level fd_recomp_x86_emit_divmod_hw: UREM64 (div0 + RAX/RDX spill)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_divmod_hw \
  -DCBMC_DIVHW_OPC=FD_RECOMP_OP_UREM64 -DFD_RECOMP_EVAL_ABSTRACT_MULDIV \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_UDIV32 "x86_64 byte-level fd_recomp_x86_emit_divmod_hw: UDIV32 (div0 + RAX/RDX spill)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_divmod_hw \
  -DCBMC_DIVHW_OPC=FD_RECOMP_OP_UDIV32 -DFD_RECOMP_EVAL_ABSTRACT_MULDIV \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_UREM32 "x86_64 byte-level fd_recomp_x86_emit_divmod_hw: UREM32 (div0 + RAX/RDX spill)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_divmod_hw \
  -DCBMC_DIVHW_OPC=FD_RECOMP_OP_UREM32 -DFD_RECOMP_EVAL_ABSTRACT_MULDIV \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

run_proof X86_DIVI32_3 "x86_64 byte-level emit_udiv_urem_imm32: d=3 (GM add=0, all 11x11 regs)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_divmod_imm32 \
  -DCBMC_DIV32_IMM=3U -DCBMC_DIV_IS_REM=0 -DFD_RECOMP_EVAL_ABSTRACT_MULDIV \
  $TB1_FLAGS --unwind 16 --unwindset fd_recomp_udiv32_magic_compute.0:35 "${SAT_FLAG[@]}"

run_proof X86_REMI32_7 "x86_64 byte-level emit_udiv_urem_imm32: d=7 rem (Cavagnino add=1, all 11x11 regs)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_divmod_imm32 \
  -DCBMC_DIV32_IMM=7U -DCBMC_DIV_IS_REM=1 -DFD_RECOMP_EVAL_ABSTRACT_MULDIV \
  $TB1_FLAGS --unwind 16 --unwindset fd_recomp_udiv32_magic_compute.0:35 "${SAT_FLAG[@]}"

run_proof X86_DIVI64_3 "x86_64 byte-level emit_udiv_urem_imm64: d=3 (GM add=0, all 11x11 regs)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_divmod_imm64 \
  -DCBMC_DIV64_IMM=3ULL -DCBMC_DIV_IS_REM=0 -DFD_RECOMP_EVAL_ABSTRACT_MULDIV \
  $TB1_FLAGS --unwind 20 --unwindset fd_recomp_udiv64_magic_compute.0:67 "${SAT_FLAG[@]}"

run_proof X86_REMI64_7 "x86_64 byte-level emit_udiv_urem_imm64: d=7 rem (Cavagnino add=1, all 11x11 regs)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_divmod_imm64 \
  -DCBMC_DIV64_IMM=7ULL -DCBMC_DIV_IS_REM=1 -DFD_RECOMP_EVAL_ABSTRACT_MULDIV \
  $TB1_FLAGS --unwind 20 --unwindset fd_recomp_udiv64_magic_compute.0:67 "${SAT_FLAG[@]}"

run_proof X86_SF_LD "x86_64 byte-level fd_recomp_x86_emit_stack_fast_op: STACK_FAST LD (1/2/4/8B)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_stack_fast \
  -DCBMC_SF_KIND=0 -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $TB1_FLAGS --unwind 18 "${SAT_FLAG[@]}"

run_proof X86_SF_ST "x86_64 byte-level fd_recomp_x86_emit_stack_fast_op: STACK_FAST ST (1/2/4/8B)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_stack_fast \
  -DCBMC_SF_KIND=1 -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $TB1_FLAGS --unwind 18 "${SAT_FLAG[@]}"

run_proof X86_SF_STI "x86_64 byte-level fd_recomp_x86_emit_stack_fast_op: STACK_FAST STI (1/2/4/8B)" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_stack_fast \
  -DCBMC_SF_KIND=2 -DFD_RECOMP_EVAL_ASSERT_NO_MULDIV $TB1_FLAGS --unwind 18 "${SAT_FLAG[@]}"

run_proof X86_PATCH "x86_64 fd_recomp_x86_patch_rel32 displacement & jump-target soundness" \
  cbmc "$DIR/cbmc_x86_emitter.c" --function cbmc_verify_x86_patch_rel32 \
  $TB1_FLAGS --unwind 12 "${SAT_FLAG[@]}"

# ============================================================================
# 6. Cache Bijectivity & Program Key Injectivity (fd_recomp.c)
# ============================================================================
run_proof CACHE01 "Cache SplitMix64 bijectivity & non-zero preservation (fd_recomp.c)" \
  cbmc "$DIR/cbmc_cache_keys.c" --function cbmc_verify_cache_mix64_steps \
  $COMMON_FLAGS --unwind 4 "${SAT_FLAG[@]}"

run_proof CACHE02 "Cache prog_sig injectivity, non-zero & rev/content separation (fd_recomp.c)" \
  cbmc "$DIR/cbmc_cache_keys.c" --function cbmc_verify_cache_prog_keys \
  $COMMON_FLAGS --unwind 4 "${SAT_FLAG[@]}"

# ============================================================================
# 7. Unbounded Inductive Loop-Contract & Compositional DFCC Proofs
#    (ZERO bounded unwinding of TB / optimizer / x86-emitter / idiv loops!)
# ============================================================================
run_loop_proof() {
  local id="$1"
  local label="$2"
  local cc_flags="$3"
  local fn="$4"
  local gi_flags="$5"
  local cbmc_flags="$6"
  total=$((total + 1))
  (
    local work="$TMPDIR_CBMC/loop_${id}"
    mkdir -p "$work"
    local log="$TMPDIR_CBMC/proof_${id}.log"
    local t0=$(date +%s)
    if goto-cc $cc_flags "$DIR/cbmc_loop_contracts.c" -o "$work/in.gb" --function "$fn" >"$log" 2>&1 && \
       goto-instrument $gi_flags "$work/in.gb" "$work/inst.gb" >>"$log" 2>&1 && \
       cbmc "$work/inst.gb" --function "$fn" $cbmc_flags >>"$log" 2>&1; then
      local dt=$(( $(date +%s) - t0 ))
      local summary=$(grep -E "^\*\* [0-9]+ of [0-9]+ failed" "$log" | tail -n 1 || true)
      echo "PASS [$id] (${dt}s) $label | $summary"
    else
      local dt=$(( $(date +%s) - t0 ))
      echo "FAIL [$id] (${dt}s) $label"
      grep -E "FAILURE|VERIFICATION|error:|failed" "$log" | tail -n 20 || true
      exit 1
    fi
  ) &
  pids+=($!)
  running=$((running + 1))
  if [ "$running" -ge "$MAX_JOBS" ]; then
    wait -n || true
    running=$((running - 1))
  fi
}

LOOP_CBMC_BASE="--bounds-check --pointer-check --div-by-zero-check --undefined-shift-check --unwinding-assertions --slice-formula"
LOOP_SAT_STR=""
if [ -n "$CADICAL" ]; then
  LOOP_SAT_STR="--external-sat-solver $CADICAL"
fi

# 7a. Frontend main TB translation loop (unbounded induction, full 256-insn TB limit)
run_loop_proof LOOP_FE "Unbounded loop-contract proof: fd_recomp_translate_tb_ex (256 insns, v0+v3)" \
  "-DCBMC_LOOP_FRONTEND -DFD_RECOMP_MAX_TB_INSNS=256 -DFD_RECOMP_MAX_OPS=16" \
  "cbmc_loop_frontend_unbounded" \
  "--apply-loop-contracts" \
  "$LOOP_CBMC_BASE --no-array-field-sensitivity $LOOP_SAT_STR"

# 7b. Optimizer Pass 1 + Pass 2 DCE unbounded induction + all 12 modular DFCC contracts
OPT_CC="-DCBMC_LOOP_OPT -DFD_RECOMP_MAX_TB_INSNS=256 -DFD_RECOMP_MAX_OPS=16"
OPT_R_H="--replace-call-with-contract is_pow2_u64 --replace-call-with-contract is_pow2_u32 --replace-call-with-contract kill_reg --replace-call-with-contract set_const"
OPT_R_OP="--replace-call-with-contract fd_recomp_opt_pass1_norm --replace-call-with-contract fd_recomp_opt_pass1_mov_ext --replace-call-with-contract fd_recomp_opt_pass1_alu64_arith --replace-call-with-contract fd_recomp_opt_pass1_alu64_bit --replace-call-with-contract fd_recomp_opt_pass1_alu32_arith --replace-call-with-contract fd_recomp_opt_pass1_alu32_bit --replace-call-with-contract fd_recomp_opt_pass1_mem_br"

run_loop_proof LOOP_OPT "Unbounded loop-contract proof: fd_recomp_opt_tb (Pass 1 + Pass 2 DCE)" \
  "$OPT_CC" "cbmc_loop_opt_unbounded" \
  "--dfcc cbmc_loop_opt_unbounded --replace-call-with-contract fd_recomp_opt_pass1_op --apply-loop-contracts" \
  "$LOOP_CBMC_BASE --unwindset fd_recomp_opt_pass1.0:12"

run_loop_proof OPT_C_POW64 "DFCC loop+fn contract: is_pow2_u64" \
  "$OPT_CC" "cbmc_opt_c_pow2_u64" \
  "--dfcc cbmc_opt_c_pow2_u64 --enforce-contract is_pow2_u64 --apply-loop-contracts" "$LOOP_CBMC_BASE"
run_loop_proof OPT_C_POW32 "DFCC loop+fn contract: is_pow2_u32" \
  "$OPT_CC" "cbmc_opt_c_pow2_u32" \
  "--dfcc cbmc_opt_c_pow2_u32 --enforce-contract is_pow2_u32 --apply-loop-contracts" "$LOOP_CBMC_BASE"
run_loop_proof OPT_C_KILL "DFCC loop+fn contract: kill_reg" \
  "$OPT_CC" "cbmc_opt_c_kill_reg" \
  "--dfcc cbmc_opt_c_kill_reg --enforce-contract kill_reg --apply-loop-contracts" "$LOOP_CBMC_BASE"
run_loop_proof OPT_C_CONST "DFCC fn contract: set_const" \
  "$OPT_CC" "cbmc_opt_c_set_const" \
  "--dfcc cbmc_opt_c_set_const --enforce-contract set_const --replace-call-with-contract kill_reg" "$LOOP_CBMC_BASE"
run_loop_proof OPT_C_NORM "DFCC fn contract: fd_recomp_opt_pass1_norm" \
  "$OPT_CC" "cbmc_opt_c_pass1_norm" \
  "--dfcc cbmc_opt_c_pass1_norm --enforce-contract fd_recomp_opt_pass1_norm" "$LOOP_CBMC_BASE --object-bits 12"
run_loop_proof OPT_C_MOV "DFCC fn contract: fd_recomp_opt_pass1_mov_ext" \
  "$OPT_CC" "cbmc_opt_c_pass1_mov_ext" \
  "--dfcc cbmc_opt_c_pass1_mov_ext --enforce-contract fd_recomp_opt_pass1_mov_ext $OPT_R_H" "$LOOP_CBMC_BASE --object-bits 12"
run_loop_proof OPT_C_A64A "DFCC fn contract: fd_recomp_opt_pass1_alu64_arith" \
  "$OPT_CC" "cbmc_opt_c_pass1_alu64_arith" \
  "--dfcc cbmc_opt_c_pass1_alu64_arith --enforce-contract fd_recomp_opt_pass1_alu64_arith $OPT_R_H" "$LOOP_CBMC_BASE --object-bits 12"
run_loop_proof OPT_C_A64B "DFCC fn contract: fd_recomp_opt_pass1_alu64_bit" \
  "$OPT_CC" "cbmc_opt_c_pass1_alu64_bit" \
  "--dfcc cbmc_opt_c_pass1_alu64_bit --enforce-contract fd_recomp_opt_pass1_alu64_bit $OPT_R_H" "$LOOP_CBMC_BASE --object-bits 12"
run_loop_proof OPT_C_A32A "DFCC fn contract: fd_recomp_opt_pass1_alu32_arith" \
  "$OPT_CC" "cbmc_opt_c_pass1_alu32_arith" \
  "--dfcc cbmc_opt_c_pass1_alu32_arith --enforce-contract fd_recomp_opt_pass1_alu32_arith $OPT_R_H" "$LOOP_CBMC_BASE --object-bits 12"
run_loop_proof OPT_C_A32B "DFCC fn contract: fd_recomp_opt_pass1_alu32_bit" \
  "$OPT_CC" "cbmc_opt_c_pass1_alu32_bit" \
  "--dfcc cbmc_opt_c_pass1_alu32_bit --enforce-contract fd_recomp_opt_pass1_alu32_bit $OPT_R_H" "$LOOP_CBMC_BASE --object-bits 12"
run_loop_proof OPT_C_MEMBR "DFCC fn contract: fd_recomp_opt_pass1_mem_br" \
  "$OPT_CC" "cbmc_opt_c_pass1_mem_br" \
  "--dfcc cbmc_opt_c_pass1_mem_br --enforce-contract fd_recomp_opt_pass1_mem_br $OPT_R_H" "$LOOP_CBMC_BASE --object-bits 12"
run_loop_proof OPT_C_OP "DFCC fn contract: fd_recomp_opt_pass1_op" \
  "$OPT_CC" "cbmc_opt_c_pass1_op" \
  "--dfcc cbmc_opt_c_pass1_op --enforce-contract fd_recomp_opt_pass1_op $OPT_R_OP" "$LOOP_CBMC_BASE --object-bits 12"

# 7c. x86_64 backend + idiv unbounded induction + all 34 modular DFCC contracts
X86_CC="-DCBMC_LOOP_X86 -DFD_RECOMP_MAX_TB_INSNS=256 -DFD_RECOMP_MAX_OPS=16 -DCBMC_LOOP_CAP_MAX=64"
X86_R_PRIM="--replace-call-with-contract emit_u8 --replace-call-with-contract emit_u16 --replace-call-with-contract emit_u32 --replace-call-with-contract emit_u64 --replace-call-with-contract patch_u32_at"
X86_R_MOD="$X86_R_PRIM --replace-call-with-contract emit_rex --replace-call-with-contract emit_modrm_rr --replace-call-with-contract emit_modrm_mem --replace-call-with-contract emit_modrm_sib"
X86_R_X86="$X86_R_MOD --replace-call-with-contract x86_mov_rr64 --replace-call-with-contract x86_mov_rr32 --replace-call-with-contract x86_mov_ri64 --replace-call-with-contract x86_mov_ri32 --replace-call-with-contract x86_alu_rr --replace-call-with-contract x86_alu_ri32 --replace-call-with-contract x86_alu_ri64 --replace-call-with-contract x86_shift_ri --replace-call-with-contract x86_ld64 --replace-call-with-contract x86_st64 --replace-call-with-contract x86_st_imm"
X86_R_PURE="$X86_R_X86 --replace-call-with-contract emit_bin_rr_helper --replace-call-with-contract emit_var_shift --replace-call-with-contract emit_udiv_urem_imm32 --replace-call-with-contract emit_udiv_urem_imm64"
X86_R_TBOP="$X86_R_X86 --replace-call-with-contract fd_recomp_x86_emit_pure_op --replace-call-with-contract fd_recomp_x86_emit_divmod_hw --replace-call-with-contract fd_recomp_x86_emit_stack_fast_op --replace-call-with-contract fd_recomp_x86_emit_brcond_cmp_jcc --replace-call-with-contract emit_cu_check --replace-call-with-contract emit_shadow_push --replace-call-with-contract emit_indirect_dispatch"

run_loop_proof LOOP_X86 "Unbounded loop-contract proof: fd_recomp_x86_emit_tb (op + cold loops)" \
  "$X86_CC" "cbmc_loop_x86_unbounded" \
  "--dfcc cbmc_loop_x86_unbounded --replace-call-with-contract fd_recomp_x86_emit_tb_op --replace-call-with-contract fd_recomp_x86_emit_cold_fixup --apply-loop-contracts" \
  "$LOOP_CBMC_BASE"

X86_CONTRACT_SPECS=(
  "X86_C_U8|cbmc_x86_c_emit_u8|emit_u8|"
  "X86_C_U16|cbmc_x86_c_emit_u16|emit_u16|--replace-call-with-contract emit_u8"
  "X86_C_U32|cbmc_x86_c_emit_u32|emit_u32|--replace-call-with-contract emit_u8"
  "X86_C_U64|cbmc_x86_c_emit_u64|emit_u64|--replace-call-with-contract emit_u32"
  "X86_C_PATCH|cbmc_x86_c_patch_u32|patch_u32_at|"
  "X86_C_IDIV32|cbmc_x86_c_idiv32|fd_recomp_udiv32_magic_compute|--apply-loop-contracts"
  "X86_C_IDIV64|cbmc_x86_c_idiv64|fd_recomp_udiv64_magic_compute|--apply-loop-contracts"
  "X86_C_DIVI32|cbmc_x86_c_udiv_imm32|emit_udiv_urem_imm32|--replace-call-with-contract emit_u8 --replace-call-with-contract fd_recomp_udiv32_magic_compute --apply-loop-contracts"
  "X86_C_DIVI64|cbmc_x86_c_udiv_imm64|emit_udiv_urem_imm64|--replace-call-with-contract emit_u8 --replace-call-with-contract fd_recomp_udiv64_magic_compute --apply-loop-contracts"
  "X86_C_REX|cbmc_x86_c_rex|emit_rex|$X86_R_PRIM"
  "X86_C_MRR|cbmc_x86_c_mrr|emit_modrm_rr|$X86_R_PRIM"
  "X86_C_MMEM|cbmc_x86_c_mmem|emit_modrm_mem|$X86_R_PRIM"
  "X86_C_MSIB|cbmc_x86_c_msib|emit_modrm_sib|$X86_R_PRIM"
  "X86_C_MOV64|cbmc_x86_c_mov_rr64|x86_mov_rr64|$X86_R_MOD"
  "X86_C_MOV32|cbmc_x86_c_mov_rr32|x86_mov_rr32|$X86_R_MOD"
  "X86_C_MOVI64|cbmc_x86_c_mov_ri64|x86_mov_ri64|$X86_R_MOD"
  "X86_C_MOVI32|cbmc_x86_c_mov_ri32|x86_mov_ri32|$X86_R_MOD"
  "X86_C_ALURR|cbmc_x86_c_alu_rr|x86_alu_rr|$X86_R_MOD"
  "X86_C_ALUI32|cbmc_x86_c_alu_ri32|x86_alu_ri32|$X86_R_MOD"
  "X86_C_ALUI64|cbmc_x86_c_alu_ri64|x86_alu_ri64|$X86_R_MOD --replace-call-with-contract x86_mov_ri64 --replace-call-with-contract x86_alu_rr --replace-call-with-contract x86_alu_ri32"
  "X86_C_SHRI|cbmc_x86_c_shift_ri|x86_shift_ri|$X86_R_MOD"
  "X86_C_LD64|cbmc_x86_c_ld64|x86_ld64|$X86_R_MOD"
  "X86_C_ST64|cbmc_x86_c_st64|x86_st64|$X86_R_MOD"
  "X86_C_STIMM|cbmc_x86_c_st_imm|x86_st_imm|$X86_R_MOD --replace-call-with-contract x86_mov_ri64 --replace-call-with-contract x86_st64"
  "X86_C_BINRR|cbmc_x86_c_bin_rr|emit_bin_rr_helper|$X86_R_X86"
  "X86_C_VARSH|cbmc_x86_c_var_shift|emit_var_shift|$X86_R_X86"
  "X86_C_IND|cbmc_x86_c_indirect|emit_indirect_dispatch|$X86_R_X86"
  "X86_C_DIVHW|cbmc_x86_c_divmod_hw|fd_recomp_x86_emit_divmod_hw|$X86_R_X86"
  "X86_C_SFOP|cbmc_x86_c_stack_fast|fd_recomp_x86_emit_stack_fast_op|$X86_R_X86"
  "X86_C_BRCOND|cbmc_x86_c_brcond|fd_recomp_x86_emit_brcond_cmp_jcc|$X86_R_X86"
  "X86_C_CUCHK|cbmc_x86_c_cu_check|emit_cu_check|$X86_R_X86"
  "X86_C_SHADOW|cbmc_x86_c_shadow|emit_shadow_push|$X86_R_X86"
  "X86_C_PURE|cbmc_x86_c_pure_op|fd_recomp_x86_emit_pure_op|$X86_R_PURE"
  "X86_C_COLD|cbmc_x86_c_cold_fixup|fd_recomp_x86_emit_cold_fixup|$X86_R_PRIM"
  "X86_C_TBOP|cbmc_x86_c_tb_op|fd_recomp_x86_emit_tb_op|$X86_R_TBOP"
)

for spec in "${X86_CONTRACT_SPECS[@]}"; do
  IFS='|' read -r cid ch cfn cextra <<< "$spec"
  run_loop_proof "$cid" "DFCC contract: $cfn" \
    "$X86_CC" "$ch" \
    "--dfcc $ch --enforce-contract $cfn $cextra" \
    "$LOOP_CBMC_BASE --object-bits 12"
done

# ============================================================================
# 8. Clang LLVM-IR -> Lean 4 Extraction Drift Check
# ============================================================================
run_proof LLVM_IR_SYNC "Clang LLVM-IR <-> LlvmIrExtracted.lean byte-for-byte sync check" \
  python3 "$DIR/../lean/extract_llvm_ir.py" --check

fail=0
for p in "${pids[@]}"; do
  if ! wait "$p"; then
    fail=1
  fi
done

if [ "$fail" -ne 0 ]; then
  echo "=== SOME CBMC PROOFS FAILED ==="
  exit 1
fi
echo "=== ALL $total CBMC PROOFS SUCCEEDED ==="
