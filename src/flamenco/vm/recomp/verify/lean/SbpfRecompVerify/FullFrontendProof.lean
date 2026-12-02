import SbpfRecompVerify.FullSemantics
import SbpfRecompVerify.FrontendProof

/-!
# Complete Frontend Soundness Proof (sBPFv0 + sBPFv3, All 256 Opcodes, Arbitrary TB Length)

Proves 1-to-1 semantic equivalence between:
- Complete 256-opcode sBPFv0 + sBPFv3 decoder & operational semantics
  (`decodeSbpfInsn` / `execSbpfStep` / `execSbpfTB`), matching
  `src/flamenco/vm/fd_vm_interp_core.c` & `fd_vm_interp_jump_table.c`
- Our Tiny RECOMP frontend translator (`translateStep` / `translateTB`),
  matching `src/flamenco/vm/recomp/fd_recomp_frontend.c` (`fd_recomp_translate_tb_ex`)

Covers ALL 256 8-bit opcodes, BOTH `FD_SBPF_V0` and `FD_SBPF_V3`,
canonical `r10` stack-fast eligibility + `r10_clean` invalidation,
LDDW 2-word fetch, exact mid-TB and branch-exit CU/IC billing,
and arbitrary-length Translation Blocks by structural induction.
-/

namespace SbpfRecomp

/-- Destination register of any `SbpfAluInsn`. -/
def SbpfAluInsn.dst : SbpfAluInsn → RegIdx
  | .add32Imm d _  | .add32Reg d _  | .sub32Imm d _  | .sub32Reg d _
  | .mul32Imm d _  | .mul32Reg d _  | .div32Imm d _  | .div32Reg d _
  | .mod32Imm d _  | .mod32Reg d _  | .or32Imm d _   | .or32Reg d _
  | .and32Imm d _  | .and32Reg d _  | .xor32Imm d _  | .xor32Reg d _
  | .lsh32Imm d _  | .lsh32Reg d _  | .rsh32Imm d _  | .rsh32Reg d _
  | .arsh32Imm d _ | .arsh32Reg d _ | .neg32 d       | .mov32Imm d _
  | .mov32Reg d _  | .endLe d _     | .endBe d _
  | .add64Imm d _  | .add64Reg d _  | .sub64Imm d _  | .sub64Reg d _
  | .mul64Imm d _  | .mul64Reg d _  | .div64Imm d _  | .div64Reg d _
  | .mod64Imm d _  | .mod64Reg d _  | .or64Imm d _   | .or64Reg d _
  | .and64Imm d _  | .and64Reg d _  | .xor64Imm d _  | .xor64Reg d _
  | .lsh64Imm d _  | .lsh64Reg d _  | .rsh64Imm d _  | .rsh64Reg d _
  | .arsh64Imm d _ | .arsh64Reg d _ | .neg64 d       | .mov64Imm d _
  | .mov64Reg d _  | .lddw d _ _ => d

/-- Any ALU/END instruction only ever modifies `ins.dst`. -/
theorem evalSbpfAlu_preserves_other (ins : SbpfAluInsn) (rf rf' : RegFile) (r : RegIdx)
    (heval : evalSbpfAlu ins rf = .ok rf') (hne : r ≠ ins.dst) :
    rf' r = rf r := by
  cases ins <;> simp only [evalSbpfAlu, SbpfAluInsn.dst] at heval hne ⊢ <;>
    (try split at heval) <;> (try split at heval) <;> (try split at heval) <;>
    cases heval <;>
    first | rfl | exact RegFile.set_ne rf _ r _ hne

/-- Structured decoding of ALL 256 8-bit sBPF opcodes (with validated register indices `< 11`). -/
inductive DecodedSbpfInsn where
  | alu     (ins : SbpfAluInsn)
  | lddw    (dst : RegIdx) (lo : BitVec 32)
  | ld      (dst src : RegIdx) (off : Int) (sz : MemSz)
  | sti     (dst : RegIdx) (off : Int) (imm : BitVec 64) (sz : MemSz)
  | st      (dst src : RegIdx) (off : Int) (sz : MemSz)
  | ja      (off : Int)
  | jcc     (cond : BrCond) (is32 isReg : Bool) (dst src : RegIdx) (imm32 : BitVec 32) (off : Int)
  | callImm (src : RegIdx) (imm32 : BitVec 32)
  | callReg (dst : RegIdx) (imm32 : BitVec 32)
  | exit
  | invalid

/-- Exhaustive 256-opcode decoder mirroring `fd_recomp_frontend.c:88-644`. -/
def decodeSbpfInsn (w : BitVec 64) : DecodedSbpfInsn :=
  let raw := decodeRawInsn w
  if hreg : raw.dst.toNat < 11 ∧ raw.src.toNat < 11 then
    let d : RegIdx := ⟨raw.dst.toNat, hreg.1⟩
    let s : RegIdx := ⟨raw.src.toNat, hreg.2⟩
    let imm32 := raw.imm32
    let simm64 := sext32 imm32
    let off := off16ToInt raw.off16
    match raw.opcode.toNat with
    -- ALU32
    | 0x04 => .alu (.add32Imm  d imm32)
    | 0x0c => .alu (.add32Reg  d s)
    | 0x14 => .alu (.sub32Imm  d imm32)
    | 0x1c => .alu (.sub32Reg  d s)
    | 0x24 => .alu (.mul32Imm  d imm32)
    | 0x2c => .alu (.mul32Reg  d s)
    | 0x34 => .alu (.div32Imm  d imm32)
    | 0x3c => .alu (.div32Reg  d s)
    | 0x44 => .alu (.or32Imm   d imm32)
    | 0x4c => .alu (.or32Reg   d s)
    | 0x54 => .alu (.and32Imm  d imm32)
    | 0x5c => .alu (.and32Reg  d s)
    | 0x64 => .alu (.lsh32Imm  d imm32)
    | 0x6c => .alu (.lsh32Reg  d s)
    | 0x74 => .alu (.rsh32Imm  d imm32)
    | 0x7c => .alu (.rsh32Reg  d s)
    | 0x84 => .alu (.neg32     d)
    | 0x94 => .alu (.mod32Imm  d imm32)
    | 0x9c => .alu (.mod32Reg  d s)
    | 0xa4 => .alu (.xor32Imm  d imm32)
    | 0xac => .alu (.xor32Reg  d s)
    | 0xb4 => .alu (.mov32Imm  d imm32)
    | 0xbc => .alu (.mov32Reg  d s)
    | 0xc4 => .alu (.arsh32Imm d imm32)
    | 0xcc => .alu (.arsh32Reg d s)
    | 0xd4 => .alu (.endLe     d imm32)
    | 0xdc => .alu (.endBe     d imm32)
    -- ALU64
    | 0x07 => .alu (.add64Imm  d imm32)
    | 0x0f => .alu (.add64Reg  d s)
    | 0x17 => .alu (.sub64Imm  d imm32)
    | 0x1f => .alu (.sub64Reg  d s)
    | 0x27 => .alu (.mul64Imm  d imm32)
    | 0x2f => .alu (.mul64Reg  d s)
    | 0x37 => .alu (.div64Imm  d imm32)
    | 0x3f => .alu (.div64Reg  d s)
    | 0x47 => .alu (.or64Imm   d imm32)
    | 0x4f => .alu (.or64Reg   d s)
    | 0x57 => .alu (.and64Imm  d imm32)
    | 0x5f => .alu (.and64Reg  d s)
    | 0x67 => .alu (.lsh64Imm  d imm32)
    | 0x6f => .alu (.lsh64Reg  d s)
    | 0x77 => .alu (.rsh64Imm  d imm32)
    | 0x7f => .alu (.rsh64Reg  d s)
    | 0x87 => .alu (.neg64     d)
    | 0x97 => .alu (.mod64Imm  d imm32)
    | 0x9f => .alu (.mod64Reg  d s)
    | 0xa7 => .alu (.xor64Imm  d imm32)
    | 0xaf => .alu (.xor64Reg  d s)
    | 0xb7 => .alu (.mov64Imm  d imm32)
    | 0xbf => .alu (.mov64Reg  d s)
    | 0xc7 => .alu (.arsh64Imm d imm32)
    | 0xcf => .alu (.arsh64Reg d s)
    -- LDDW
    | 0x18 => .lddw d imm32
    -- Memory Loads (LDXB/H/W/DW)
    | 0x71 => .ld d s off .b1
    | 0x69 => .ld d s off .b2
    | 0x61 => .ld d s off .b4
    | 0x79 => .ld d s off .b8
    -- Memory Immediate Stores (STB/H/W/DW)
    | 0x72 => .sti d off simm64 .b1
    | 0x6a => .sti d off simm64 .b2
    | 0x62 => .sti d off simm64 .b4
    | 0x7a => .sti d off simm64 .b8
    -- Memory Register Stores (STXB/H/W/DW)
    | 0x73 => .st d s off .b1
    | 0x6b => .st d s off .b2
    | 0x63 => .st d s off .b4
    | 0x7b => .st d s off .b8
    -- JA
    | 0x05 => .ja off
    -- Conditional Jumps (JMP64 & JMP32)
    | 0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d
    | 0x55 | 0x5d | 0x65 | 0x6d | 0x75 | 0x7d | 0xa5 | 0xad
    | 0xb5 | 0xbd | 0xc5 | 0xcd | 0xd5 | 0xdd
    | 0x16 | 0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x46 | 0x4e
    | 0x56 | 0x5e | 0x66 | 0x6e | 0x76 | 0x7e | 0xa6 | 0xae
    | 0xb6 | 0xbe | 0xc6 | 0xce | 0xd6 | 0xde =>
        let is32  := (raw.opcode &&& 0x07#8) == 0x06#8
        let isReg := (raw.opcode &&& 0x08#8) != 0#8
        let mode : BitVec 4 := (raw.opcode >>> 4).truncate 4
        match sbpfJmpCondFromMode mode with
        | some cond => .jcc cond is32 isReg d s imm32 off
        | none      => .invalid
    -- CALL_IMM, CALL_REG, EXIT
    | 0x85 => .callImm s imm32
    | 0x8d => .callReg d imm32
    | 0x95 => .exit
    -- All remaining opcodes
    | _    => .invalid
  else
    .invalid

/-- Result of a single reference sBPF instruction step inside a TB. -/
inductive RefStepResult where
  | next (nextPc : BitVec 64) (st : VMState)
  | done (out : VMOutcome)

/-- Reference sBPFv0 + sBPFv3 operational semantics for ALL 256 8-bit opcodes. -/
def execSbpfStep (prog : SbpfProg) (syscalls : SyscallOracle)
    (pc : BitVec 64) (curInsn : Nat) (st : VMState) : RefStepResult :=
  if pc.toNat ≥ prog.textCnt then
    .done (billFault .execOverrun pc curInsn st)
  else
    match decodeSbpfInsn (prog.text pc.toNat) with
    | .alu ins =>
        match evalSbpfAlu ins st.rf with
        | .ok rf'      => .next (pc + 1#64) { st with rf := rf' }
        | .fault k rf' => .done (billFault k pc curInsn { st with rf := rf' })
    | .lddw d lo =>
        if pc.toNat + 1 ≥ prog.textCnt then
          .done (billFault .execOverrun (pc + 1#64) curInsn st)
        else
          let hi := ((prog.text (pc.toNat + 1)) >>> 32).truncate 32
          let val := zext32 lo ||| (zext32 hi <<< 32)
          .next (pc + 2#64) { st with rf := st.rf.set d val }
    | .ld d s off sz =>
        match st.mem.mmuLoad (st.rf s + BitVec.ofInt 64 off) sz with
        | some v => .next (pc + 1#64) { st with rf := st.rf.set d v }
        | none   => .done (billFault .accessViolation pc curInsn st)
    | .sti d off imm sz =>
        match st.mem.mmuStore (st.rf d + BitVec.ofInt 64 off) sz imm with
        | some m' => .next (pc + 1#64) { st with mem := m' }
        | none    => .done (billFault .accessViolation pc curInsn st)
    | .st d s off sz =>
        match st.mem.mmuStore (st.rf d + BitVec.ofInt 64 off) sz (st.rf s) with
        | some m' => .next (pc + 1#64) { st with mem := m' }
        | none    => .done (billFault .accessViolation pc curInsn st)
    | .ja off =>
        .done (billBranch pc curInsn st (fun st' => .cont (pc + 1#64 + BitVec.ofInt 64 off) st'))
    | .jcc cond is32 isReg d s imm32 off =>
        if is32 && prog.ver == .v0 then
          .done (billFault .unsupInsn pc curInsn st)
        else
          let fallPc := pc + 1#64
          let takePc := pc + 1#64 + BitVec.ofInt 64 off
          let cmpImm := if is32 then zext32 imm32 else sext32 imm32
          .done (billBranch pc curInsn st (fun st' =>
            let lhs := st'.rf d
            let rhs := if isReg then st'.rf s else cmpImm
            let taken := if is32 then evalCond32 cond lhs rhs else evalCond64 cond lhs rhs
            .cont (if taken then takePc else fallPc) st'))
    | .callImm s imm32 =>
        match prog.ver with
        | .v0 =>
            match prog.v0Call imm32 with
            | .syscall =>
                .done (billBranch pc curInsn st (fun st' =>
                  match syscalls imm32 pc st' with
                  | .ok st''     => .cont (pc + 1#64) st''
                  | .err st''    => .fault .syscallErr pc st''
                  | .unavailable => .fault .unsupInsn pc st'))
            | .localCall targetPc =>
                .done (billBranch pc curInsn st (fun st' =>
                  match pushShadowFrame pc st' with
                  | .error (k, st1) => .fault k pc st1
                  | .ok st''        => .cont targetPc st''))
            | .invalid =>
                .done (billBranch pc curInsn st (fun st' => .fault .unsupInsn pc st'))
        | .v3 =>
            if s.val == 1 then
              let targetL := satAddI64 pc.toInt (satAddI64 imm32.toInt 1)
              if targetL < 0 || targetL.toNat ≥ prog.textCnt then
                .done (billBranch pc curInsn st (fun st' => .fault .unsupInsn pc st'))
              else
                .done (billBranch pc curInsn st (fun st' =>
                  match pushShadowFrame pc st' with
                  | .error (k, st1) => .fault k pc st1
                  | .ok st''        => .cont (BitVec.ofNat 64 targetL.toNat) st''))
            else if s.val == 0 then
              .done (billBranch pc curInsn st (fun st' =>
                match syscalls imm32 pc st' with
                | .ok st''     => .cont (pc + 1#64) st''
                | .err st''    => .fault .syscallErr pc st''
                | .unavailable => .fault .unsupInsn pc st'))
            else
              .done (billBranch pc curInsn st (fun st' => .fault .unsupInsn pc st'))
    | .callReg d imm32 =>
        .done (billBranch pc curInsn st (fun st' =>
          let preVaddr := st'.rf d
          match pushShadowFrame pc st' with
          | .error (k, st1) => .fault k pc st1
          | .ok st''        =>
              let vaddr := match prog.ver with
                | .v3 => preVaddr
                | .v0 =>
                    let creg := (imm32 &&& 15#32).toNat
                    if hc : creg < 11 then st''.rf ⟨creg, hc⟩ else 0#64
              match checkCallRegTarget vaddr prog.textOff prog.textCnt with
              | some targetPc => .cont targetPc st''
              | none          => .fault .callOutsideText pc st''))
    | .exit =>
        .done (billBranch pc curInsn st (fun st' =>
          match popShadowFrame st' with
          | none               => .halt pc st'
          | some (retPc, st'') => .cont retPc st''))
    | .invalid =>
        .done (billFault .unsupInsn pc curInsn st)

/-- Execute a bounded TB (up to `fuel` sBPF instructions) in the reference interpreter
    WITHOUT early dispatch cutoff (matches `execSbpfTBCutoff` whenever `cu ≥ fuel + 1`). -/
def execSbpfTB (prog : SbpfProg) (syscalls : SyscallOracle)
    : BitVec 64 → Nat → Nat → VMState → VMOutcome
  | pc, 0, icSoFar, st =>
      billBranch pc icSoFar st (fun st' => .cont pc st')
  | pc, fuel + 1, icSoFar, st =>
      match execSbpfStep prog syscalls pc (icSoFar + 1) st with
      | .done out        => out
      | .next nextPc st' => execSbpfTB prog syscalls nextPc fuel (icSoFar + 1) st'

/-- Reference interpreter with the EXACT `fd_vm_interp_core.c:84,99,233,583-592`
    per-instruction dispatch cutoff `block_text_limit = min(text_cnt, pc0 + 2*cu + 1)`.
    When `pc ≥ pc0 + 2*cu + 1` while `pc < text_cnt`, execution stops immediately at
    `pc` with `sigcost` (`exceededCu`, `cu := 0`, `ic` unchanged, no further stores). -/
def execSbpfTBCutoff (prog : SbpfProg) (syscalls : SyscallOracle) (cuCutoffLimit : Nat)
    : BitVec 64 → Nat → Nat → VMState → VMOutcome
  | pc, 0, icSoFar, st =>
      billBranch pc icSoFar st (fun st' => .cont pc st')
  | pc, fuel + 1, icSoFar, st =>
      if pc.toNat ≥ min prog.textCnt cuCutoffLimit then
        if pc.toNat < prog.textCnt then
          .fault .exceededCu pc { st with cu := 0 }
        else
          billFault .execOverrun pc (icSoFar + 1) st
      else
        match execSbpfStep prog syscalls pc (icSoFar + 1) st with
        | .done out        => out
        | .next nextPc st' => execSbpfTBCutoff prog syscalls cuCutoffLimit nextPc fuel (icSoFar + 1) st'

/-- Helper: every non-terminating step in `execSbpfStep` advances `pc.toNat` by at most 2
    (1 word for normal insns, 2 words for `LDDW`). -/
theorem execSbpfStep_next_pc_le (prog : SbpfProg) (syscalls : SyscallOracle)
    (pc nextPc : BitVec 64) (curInsn : Nat) (st st' : VMState)
    (hnext : execSbpfStep prog syscalls pc curInsn st = .next nextPc st') :
    nextPc.toNat ≤ pc.toNat + 2 := by
  unfold execSbpfStep at hnext
  split at hnext
  · cases hnext
  · cases hdec : decodeSbpfInsn (prog.text pc.toNat) <;> simp only [hdec] at hnext
    case alu ins =>
      cases hev : evalSbpfAlu ins st.rf <;> simp only [hev] at hnext
      · cases hnext
        have h1 : (pc + 1#64).toNat = (pc.toNat + 1) % 2^64 := by simp [BitVec.toNat_add]
        omega
      · cases hnext
    case lddw d lo =>
      split at hnext
      · cases hnext
      · cases hnext
        have h2 : (pc + 2#64).toNat = (pc.toNat + 2) % 2^64 := by simp [BitVec.toNat_add]
        omega
    case ld d s off sz =>
      cases hm : st.mem.mmuLoad (st.rf s + BitVec.ofInt 64 off) sz <;> simp only [hm] at hnext
      · cases hnext
      · cases hnext
        have h1 : (pc + 1#64).toNat = (pc.toNat + 1) % 2^64 := by simp [BitVec.toNat_add]
        omega
    case sti d off imm sz =>
      cases hm : st.mem.mmuStore (st.rf d + BitVec.ofInt 64 off) sz imm <;> simp only [hm] at hnext
      · cases hnext
      · cases hnext
        have h1 : (pc + 1#64).toNat = (pc.toNat + 1) % 2^64 := by simp [BitVec.toNat_add]
        omega
    case st d s off sz =>
      cases hm : st.mem.mmuStore (st.rf d + BitVec.ofInt 64 off) sz (st.rf s) <;> simp only [hm] at hnext
      · cases hnext
      · cases hnext
        have h1 : (pc + 1#64).toNat = (pc.toNat + 1) % 2^64 := by simp [BitVec.toNat_add]
        omega
    case ja => cases hnext
    case jcc => split at hnext <;> cases hnext
    case callImm s imm32 =>
      cases hv : prog.ver <;> simp only [hv] at hnext
      · cases hc : prog.v0Call imm32 <;> simp only [hc] at hnext <;> cases hnext
      · split at hnext
        · split at hnext <;> cases hnext
        · split at hnext <;> cases hnext
    case callReg => cases hnext
    case exit => cases hnext
    case invalid => cases hnext

/-- Whenever `pc.toNat + 2 * fuel ≤ cuCutoffLimit`, the dispatch cutoff
    `pc ≥ min(text_cnt, cuCutoffLimit)` can NEVER trigger `sigcost` early, so
    `execSbpfTBCutoff` is IDENTICAL to `execSbpfTB`! -/
theorem execSbpfTBCutoff_eq_execSbpfTB (prog : SbpfProg) (syscalls : SyscallOracle)
    (cuCutoffLimit : Nat) (pc : BitVec 64) (fuel icSoFar : Nat) (st : VMState)
    (hlim : pc.toNat + 2 * fuel ≤ cuCutoffLimit) :
    execSbpfTBCutoff prog syscalls cuCutoffLimit pc fuel icSoFar st =
      execSbpfTB prog syscalls pc fuel icSoFar st := by
  induction fuel generalizing pc icSoFar st with
  | zero =>
      rfl
  | succ fuel ih =>
      simp only [execSbpfTBCutoff, execSbpfTB]
      have hpc_lt : pc.toNat < cuCutoffLimit := by omega
      by_cases htxt : pc.toNat ≥ prog.textCnt
      · have hmin : pc.toNat ≥ min prog.textCnt cuCutoffLimit := by omega
        have hnotlt : ¬(pc.toNat < prog.textCnt) := by omega
        simp only [hmin, ↓reduceIte, hnotlt, execSbpfStep, htxt]
      · have hmin : ¬(pc.toNat ≥ min prog.textCnt cuCutoffLimit) := by omega
        simp only [hmin, ↓reduceIte]
        cases hstep : execSbpfStep prog syscalls pc (icSoFar + 1) st with
        | done out => rfl
        | next nextPc st' =>
            have hpc' := execSbpfStep_next_pc_le prog syscalls pc nextPc (icSoFar + 1) st st' hstep
            exact ih nextPc (icSoFar + 1) st' (by omega)

/-! ### Complete Executable Frontend Translator (`fd_recomp_translate_tb_ex`) -/

inductive TransStepResult where
  | cont (op : FullRecompOp) (nextPc : BitVec 64) (r10Clean' : Bool)
  | term (op : FullRecompOp)

def RecompOp.asFault? : RecompOp → Option FaultKind
  | .fault k => some k
  | _        => none

theorem RecompOp.asFault?_some {op : RecompOp} {k : FaultKind} (h : op.asFault? = some k) :
    op = .fault k := by
  cases op <;> simp [RecompOp.asFault?] at h
  rw [h]

def translateStep (prog : SbpfProg) (pc : BitVec 64) (curInsn : Nat) (r10Clean : Bool)
    : TransStepResult :=
  if pc.toNat ≥ prog.textCnt then
    .term (.faultOp .execOverrun pc curInsn)
  else
    match decodeSbpfInsn (prog.text pc.toNat) with
    | .alu ins =>
        let pop := translateAlu ins
        match pop.asFault? with
        | some k => .term (.faultOp k pc curInsn)
        | none   => .cont (.pureOp pop curInsn pc) (pc + 1#64)
                          (if ins.dst.val == 10 then false else r10Clean)
    | .lddw d lo =>
        if pc.toNat + 1 ≥ prog.textCnt then
          .term (.faultOp .execOverrun (pc + 1#64) curInsn)
        else
          let hi := ((prog.text (pc.toNat + 1)) >>> 32).truncate 32
          let val := zext32 lo ||| (zext32 hi <<< 32)
          .cont (.pureOp (.movi d val) curInsn pc) (pc + 2#64)
                (if d.val == 10 then false else r10Clean)
    | .ld d s off sz =>
        .cont (.ld d s off sz (isStackFastEligible s off sz r10Clean) curInsn pc)
              (pc + 1#64) (if d.val == 10 then false else r10Clean)
    | .sti d off imm sz =>
        .cont (.sti d off imm sz (isStackFastEligible d off sz r10Clean) curInsn pc)
              (pc + 1#64) r10Clean
    | .st d s off sz =>
        .cont (.st d s off sz (isStackFastEligible d off sz r10Clean) curInsn pc)
              (pc + 1#64) r10Clean
    | .ja off =>
        .term (.gotoTb (pc + 1#64 + BitVec.ofInt 64 off) pc curInsn)
    | .jcc cond is32 isReg d s imm32 off =>
        if is32 && prog.ver == .v0 then
          .term (.faultOp .unsupInsn pc curInsn)
        else
          let fallPc := pc + 1#64
          let takePc := pc + 1#64 + BitVec.ofInt 64 off
          let cmpImm := if is32 then zext32 imm32 else sext32 imm32
          .term (.brcond cond is32 (!isReg) d s cmpImm fallPc takePc pc curInsn)
    | .callImm s imm32 =>
        match prog.ver with
        | .v0 =>
            match prog.v0Call imm32 with
            | .syscall            => .term (.callSyscall imm32 (pc + 1#64) pc curInsn)
            | .localCall targetPc => .term (.callLocal targetPc pc curInsn)
            | .invalid            => .term (.faultBr .unsupInsn pc curInsn)
        | .v3 =>
            if s.val == 1 then
              let targetL := satAddI64 pc.toInt (satAddI64 imm32.toInt 1)
              if targetL < 0 || targetL.toNat ≥ prog.textCnt then
                .term (.faultBr .unsupInsn pc curInsn)
              else
                .term (.callLocal (BitVec.ofNat 64 targetL.toNat) pc curInsn)
            else if s.val == 0 then
              .term (.callSyscall imm32 (pc + 1#64) pc curInsn)
            else
              .term (.faultBr .unsupInsn pc curInsn)
    | .callReg d imm32 =>
        match prog.ver with
        | .v3 => .term (.callReg d .v3PrePush pc curInsn)
        | .v0 =>
            let creg := (imm32 &&& 15#32).toNat
            if hc : creg < 11 then
              .term (.callReg ⟨creg, hc⟩ .v0PostPush pc curInsn)
            else
              .term (.callReg ⟨0, by omega⟩ .v0PostPushZero pc curInsn)
    | .exit    => .term (.exit pc curInsn)
    | .invalid => .term (.faultOp .unsupInsn pc curInsn)

def translateOps (prog : SbpfProg)
    : BitVec 64 → Nat → Nat → Bool → List FullRecompOp
  | pc, 0, icSoFar, _ =>
      [.gotoTb pc pc icSoFar]
  | pc, fuel + 1, icSoFar, r10Clean =>
      match translateStep prog pc (icSoFar + 1) r10Clean with
      | .term op => [op]
      | .cont op nextPc r10Clean' =>
          op :: translateOps prog nextPc fuel (icSoFar + 1) r10Clean'

def translateTB (prog : SbpfProg) (startPc : BitVec 64) (allowStackFast : Bool) (fuel : Nat)
    : FullRecompTB :=
  { startPc        := startPc
    icCnt          := fuel
    allowStackFast := allowStackFast
    ops            := translateOps prog startPc fuel 0 allowStackFast }

/-! ### Master Single-Step Soundness Theorem (ALL 256 Opcodes × sBPFv0 & sBPFv3) -/

private theorem r10_ne_of_guard {d : RegIdx} {r10Clean : Bool}
    (h : (if d.val == 10 then false else r10Clean) = true) :
    (⟨10, by omega⟩ : RegIdx) ≠ d ∧ r10Clean = true := by
  by_cases hd : d.val == 10
  · simp [hd] at h
  · simp only [hd, Bool.false_eq_true, ↓reduceIte] at h
    refine ⟨?_, h⟩
    intro heq
    have : d.val = 10 := by rw [← heq]
    simp [this] at hd

theorem frontend_step_sound (prog : SbpfProg) (syscalls : SyscallOracle)
    (pc : BitVec 64) (curInsn : Nat) (r10Clean : Bool) (st : VMState)
    (hcoh : r10Clean = true → StackCoherent (st.rf ⟨10, by omega⟩) st.mem) :
    match translateStep prog pc curInsn r10Clean with
    | .term op =>
        ∃ out,
          execSbpfStep prog syscalls pc curInsn st = .done out ∧
          evalFullRecompOp prog syscalls op st = .error out
    | .cont op nextPc r10Clean' =>
        match evalFullRecompOp prog syscalls op st with
        | .ok st' =>
            execSbpfStep prog syscalls pc curInsn st = .next nextPc st' ∧
            (r10Clean' = true → StackCoherent (st'.rf ⟨10, by omega⟩) st'.mem)
        | .error out =>
            execSbpfStep prog syscalls pc curInsn st = .done out := by
  unfold translateStep execSbpfStep
  by_cases hpc : pc.toNat ≥ prog.textCnt
  · simp only [hpc, ↓reduceIte]
    exact ⟨_, rfl, rfl⟩
  · simp only [hpc, ↓reduceIte]
    cases hdec : decodeSbpfInsn (prog.text pc.toNat) with
    | alu ins =>
        have hsim := frontend_alu_sound ins st.rf
        dsimp only []
        cases hf : (translateAlu ins).asFault? with
        | some k =>
            have hpop := RecompOp.asFault?_some hf
            rw [hpop] at hsim
            simp only [evalRecompOp] at hsim
            rw [← hsim]
            exact ⟨_, rfl, rfl⟩
        | none =>
            simp only [evalFullRecompOp, hsim]
            cases hev : evalSbpfAlu ins st.rf with
            | fault k rf' => rfl
            | ok rf' =>
                refine ⟨rfl, fun hr => ?_⟩
                obtain ⟨hne, hr10⟩ := r10_ne_of_guard hr
                have hr10eq := evalSbpfAlu_preserves_other ins st.rf rf' ⟨10, by omega⟩ hev hne
                simpa only [hr10eq] using hcoh hr10
    | lddw d lo =>
        by_cases hoob : pc.toNat + 1 ≥ prog.textCnt
        · simp only [hoob, ↓reduceIte]
          exact ⟨_, rfl, rfl⟩
        · simp only [hoob, ↓reduceIte, evalFullRecompOp, evalRecompOp]
          refine ⟨trivial, fun hr => ?_⟩
          obtain ⟨hne, hr10⟩ := r10_ne_of_guard hr
          simpa only [RegFile.set_ne st.rf d ⟨10, by omega⟩ _ hne] using hcoh hr10
    | ld d s off sz =>
        dsimp only [evalFullRecompOp]
        by_cases hsf : isStackFastEligible s off sz r10Clean = true
        · simp only [hsf, ↓reduceIte]
          simp only [isStackFastEligible, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hsf
          obtain ⟨⟨⟨hr10c, hs10⟩, hlo⟩, hhi⟩ := hsf
          have hseq : s = ⟨10, by omega⟩ := Fin.ext hs10
          have htr := hcoh hr10c off sz false hlo hhi
          simp only [MemState.mmuLoad, MemState.stackLoad, hseq, htr, Option.map_some]
          refine ⟨trivial, fun hr => ?_⟩
          obtain ⟨hne, _⟩ := r10_ne_of_guard hr
          simpa only [RegFile.set_ne st.rf d ⟨10, by omega⟩ _ hne] using hcoh hr10c
        · simp only [hsf, Bool.false_eq_true, ↓reduceIte]
          cases hml : st.mem.mmuLoad (st.rf s + BitVec.ofInt 64 off) sz with
          | none   => rfl
          | some v =>
              refine ⟨rfl, fun hr => ?_⟩
              obtain ⟨hne, hr10⟩ := r10_ne_of_guard hr
              simpa only [RegFile.set_ne st.rf d ⟨10, by omega⟩ v hne] using hcoh hr10
    | sti d off imm sz =>
        dsimp only [evalFullRecompOp]
        by_cases hsf : isStackFastEligible d off sz r10Clean = true
        · simp only [hsf, ↓reduceIte]
          simp only [isStackFastEligible, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hsf
          obtain ⟨⟨⟨hr10c, hd10⟩, hlo⟩, hhi⟩ := hsf
          have hdeq : d = ⟨10, by omega⟩ := Fin.ext hd10
          have htr := hcoh hr10c off sz true hlo hhi
          simp only [MemState.mmuStore, MemState.stackStore, hdeq, htr, Option.map_some]
          exact ⟨trivial, fun _ => (hcoh hr10c).write_ram⟩
        · simp only [hsf, Bool.false_eq_true, ↓reduceIte]
          simp only [MemState.mmuStore]
          cases htr : st.mem.mmuTranslate (st.rf d + BitVec.ofInt 64 off) sz true with
          | none    => rfl
          | some ha => exact ⟨rfl, fun hr => (hcoh hr).write_ram⟩
    | st d s off sz =>
        dsimp only [evalFullRecompOp]
        by_cases hsf : isStackFastEligible d off sz r10Clean = true
        · simp only [hsf, ↓reduceIte]
          simp only [isStackFastEligible, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hsf
          obtain ⟨⟨⟨hr10c, hd10⟩, hlo⟩, hhi⟩ := hsf
          have hdeq : d = ⟨10, by omega⟩ := Fin.ext hd10
          have htr := hcoh hr10c off sz true hlo hhi
          simp only [MemState.mmuStore, MemState.stackStore, hdeq, htr, Option.map_some]
          exact ⟨trivial, fun _ => (hcoh hr10c).write_ram⟩
        · simp only [hsf, Bool.false_eq_true, ↓reduceIte]
          simp only [MemState.mmuStore]
          cases htr : st.mem.mmuTranslate (st.rf d + BitVec.ofInt 64 off) sz true with
          | none    => rfl
          | some ha => exact ⟨rfl, fun hr => (hcoh hr).write_ram⟩
    | ja off =>
        exact ⟨_, rfl, rfl⟩
    | jcc cond is32 isReg d s imm32 off =>
        by_cases hv : (is32 && prog.ver == .v0) = true
        · simp only [hv, ↓reduceIte]
          exact ⟨_, rfl, rfl⟩
        · simp only [hv, Bool.false_eq_true, ↓reduceIte]
          cases isReg <;> exact ⟨_, rfl, rfl⟩
    | callImm s imm32 =>
        dsimp only []
        cases prog.ver with
        | v0 =>
            dsimp only []
            cases prog.v0Call imm32 <;> exact ⟨_, rfl, rfl⟩
        | v3 =>
            dsimp only []
            by_cases hs1 : (s.val == 1) = true
            · simp only [hs1, ↓reduceIte]
              by_cases hoob : (satAddI64 pc.toInt (satAddI64 imm32.toInt 1) < 0 ||
                               (satAddI64 pc.toInt (satAddI64 imm32.toInt 1)).toNat ≥ prog.textCnt) = true
              · simp only [hoob, ↓reduceIte]; exact ⟨_, rfl, rfl⟩
              · simp only [hoob, Bool.false_eq_true, ↓reduceIte]; exact ⟨_, rfl, rfl⟩
            · simp only [hs1, Bool.false_eq_true, ↓reduceIte]
              by_cases hs0 : (s.val == 0) = true
              · simp only [hs0, ↓reduceIte]; exact ⟨_, rfl, rfl⟩
              · simp only [hs0, Bool.false_eq_true, ↓reduceIte]; exact ⟨_, rfl, rfl⟩
    | callReg d imm32 =>
        dsimp only []
        cases prog.ver with
        | v3 => exact ⟨_, rfl, rfl⟩
        | v0 =>
            dsimp only []
            by_cases hcr : (imm32 &&& 15#32).toNat < 11
            · simp only [hcr, ↓reduceDIte, evalFullRecompOp]; exact ⟨_, rfl, rfl⟩
            · simp only [hcr, ↓reduceDIte, evalFullRecompOp]; exact ⟨_, rfl, rfl⟩
    | exit =>
        exact ⟨_, rfl, rfl⟩
    | invalid =>
        exact ⟨_, rfl, rfl⟩

/-! ### Master Unbounded Translation Block Frontend Theorem -/

theorem frontend_ops_sound (prog : SbpfProg) (syscalls : SyscallOracle)
    (pc : BitVec 64) (fuel icSoFar : Nat) (r10Clean : Bool) (st : VMState)
    (hcoh : r10Clean = true → StackCoherent (st.rf ⟨10, by omega⟩) st.mem) :
    evalFullRecompOps prog syscalls (translateOps prog pc fuel icSoFar r10Clean) st =
      .error (execSbpfTB prog syscalls pc fuel icSoFar st) := by
  induction fuel generalizing pc icSoFar r10Clean st with
  | zero =>
      simp [translateOps, evalFullRecompOps, evalFullRecompOp, execSbpfTB]
  | succ fuel ih =>
      simp only [translateOps, execSbpfTB]
      have hstep := frontend_step_sound prog syscalls pc (icSoFar + 1) r10Clean st hcoh
      cases htr : translateStep prog pc (icSoFar + 1) r10Clean with
      | term op =>
          rw [htr] at hstep
          obtain ⟨out, href, heval⟩ := hstep
          simp [evalFullRecompOps, heval, href]
      | cont op nextPc r10Clean' =>
          rw [htr] at hstep
          dsimp only [] at hstep
          simp only [evalFullRecompOps]
          cases hev : evalFullRecompOp prog syscalls op st with
          | error out =>
              rw [hev] at hstep
              dsimp only [] at hstep
              simp [hstep]
          | ok st' =>
              rw [hev] at hstep
              dsimp only [] at hstep
              obtain ⟨href, hcoh'⟩ := hstep
              rw [href]
              exact ih nextPc (icSoFar + 1) r10Clean' st' hcoh'

/-- **End-to-End Frontend Soundness Theorem (sBPFv0 + sBPFv3, All 256 Opcodes, Any TB Length)**:
    For ANY sBPFv0 or sBPFv3 program `prog`, ANY starting `startPc`, ANY TB instruction budget
    `fuel`, and ANY initial `VMState` satisfying canonical stack coherence when `allowStackFast`
    is set, executing the translated RECOMP IR TB produces the EXACT same `VMOutcome` (registers,
    RAM, shadow call frames, CU, IC, next PC, halt/fault status) as the reference sBPF interpreter. -/
theorem frontend_tb_sound (prog : SbpfProg) (syscalls : SyscallOracle)
    (startPc : BitVec 64) (allowStackFast : Bool) (fuel : Nat) (st : VMState)
    (hcoh : allowStackFast = true → StackCoherent (st.rf ⟨10, by omega⟩) st.mem) :
    evalFullRecompTB prog syscalls (translateTB prog startPc allowStackFast fuel) st =
      execSbpfTB prog syscalls startPc fuel 0 st := by
  simp [evalFullRecompTB, translateTB, frontend_ops_sound prog syscalls startPc fuel 0 allowStackFast st hcoh]

end SbpfRecomp
