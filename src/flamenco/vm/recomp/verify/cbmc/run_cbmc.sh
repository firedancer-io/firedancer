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
OPT_USET="fd_recomp_opt_tb.0:12,kill_reg.0:12,verify_opt_pair.1:12,cbmc_verify_opt_div_pow2.0:12,is_pow2_u64.0:65,is_pow2_u32.0:33"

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
