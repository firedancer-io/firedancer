import SbpfRecompVerify.SbpfV3
import SbpfRecompVerify.RecompIr

/-!
# Complete Operational Semantics of sBPFv0 + sBPFv3 and Full RECOMP IR

Covers ALL 256 8-bit opcodes (ALU32, ALU64, LDDW, END_LE/BE, LDX/STX/ST
for 1/2/4/8 bytes, JA, JMP64, JMP32, CALL_IMM v0/v3, CALL_REG v0/v3, EXIT),
full VM state (11 guest registers, concrete byte-addressable RAM + MMU,
canonical stack frame pointer `frameHaddr`, shadow call stack, compute units,
instruction counter, PC), and the complete Tiny RECOMP IR matching
`src/flamenco/vm/recomp/fd_recomp_ir.h` and `src/flamenco/vm/fd_vm_interp_core.c` 1-to-1.
-/

namespace SbpfRecomp

/-- Supported sBPF ISA versions in our JIT (`FD_SBPF_V0` and `FD_SBPF_V3`). -/
inductive SbpfVersion where
  | v0
  | v3
  deriving DecidableEq, Repr

/-- Memory access width (`log2_sz ∈ {0, 1, 2, 3}` -> 1, 2, 4, 8 bytes). -/
inductive MemSz where
  | b1 | b2 | b4 | b8
  deriving DecidableEq, Repr

def MemSz.bytes : MemSz → Nat
  | .b1 => 1
  | .b2 => 2
  | .b4 => 4
  | .b8 => 8

def MemSz.bytesI32 : MemSz → Int
  | .b1 => 1
  | .b2 => 2
  | .b4 => 4
  | .b8 => 8

/-- Signed 64-bit saturating addition (mirrors `recomp_sat_add_i64` / `fd_long_sat_add`). -/
def satAddI64 (a b : Int) : Int :=
  let lo : Int := -(2 ^ 63)
  let hi : Int := (2 ^ 63) - 1
  let s := a + b
  if s > hi then hi else if s < lo then lo else s

/-- Shadow call frame saved on `CALL_LOCAL` / `CALL_REG` and restored on `EXIT`. -/
structure ShadowFrame where
  r6  : BitVec 64
  r7  : BitVec 64
  r8  : BitVec 64
  r9  : BitVec 64
  r10 : BitVec 64
  pc  : BitVec 64
  deriving DecidableEq

/-- Concrete little-endian byte-addressable RAM. -/
abbrev ByteMem := BitVec 64 → BitVec 8

/-- Read 1, 2, 4, or 8 little-endian bytes from `ram` (zero-extended to 64 bits). -/
def readBytes (ram : ByteMem) (addr : BitVec 64) : MemSz → BitVec 64
  | .b1 => (ram addr).zeroExtend 64
  | .b2 =>
      let b0 := (ram addr).zeroExtend 64
      let b1 := (ram (addr + 1#64)).zeroExtend 64
      b0 ||| (b1 <<< 8)
  | .b4 =>
      let b0 := (ram addr).zeroExtend 64
      let b1 := (ram (addr + 1#64)).zeroExtend 64
      let b2 := (ram (addr + 2#64)).zeroExtend 64
      let b3 := (ram (addr + 3#64)).zeroExtend 64
      b0 ||| (b1 <<< 8) ||| (b2 <<< 16) ||| (b3 <<< 24)
  | .b8 =>
      let b0 := (ram addr).zeroExtend 64
      let b1 := (ram (addr + 1#64)).zeroExtend 64
      let b2 := (ram (addr + 2#64)).zeroExtend 64
      let b3 := (ram (addr + 3#64)).zeroExtend 64
      let b4 := (ram (addr + 4#64)).zeroExtend 64
      let b5 := (ram (addr + 5#64)).zeroExtend 64
      let b6 := (ram (addr + 6#64)).zeroExtend 64
      let b7 := (ram (addr + 7#64)).zeroExtend 64
      b0 ||| (b1 <<< 8) ||| (b2 <<< 16) ||| (b3 <<< 24) |||
      (b4 <<< 32) ||| (b5 <<< 40) ||| (b6 <<< 48) ||| (b7 <<< 56)

/-- Write a single byte at `addr`. -/
def writeByte (ram : ByteMem) (addr : BitVec 64) (b : BitVec 8) : ByteMem :=
  fun a => if a == addr then b else ram a

/-- Write 1, 2, 4, or 8 little-endian bytes of `v` at `addr`. -/
def writeBytes (ram : ByteMem) (addr : BitVec 64) (sz : MemSz) (v : BitVec 64) : ByteMem :=
  match sz with
  | .b1 =>
      writeByte ram addr (v.truncate 8)
  | .b2 =>
      let r0 := writeByte ram addr (v.truncate 8)
      writeByte r0 (addr + 1#64) ((v >>> 8).truncate 8)
  | .b4 =>
      let r0 := writeByte ram addr (v.truncate 8)
      let r1 := writeByte r0 (addr + 1#64) ((v >>> 8).truncate 8)
      let r2 := writeByte r1 (addr + 2#64) ((v >>> 16).truncate 8)
      writeByte r2 (addr + 3#64) ((v >>> 24).truncate 8)
  | .b8 =>
      let r0 := writeByte ram addr (v.truncate 8)
      let r1 := writeByte r0 (addr + 1#64) ((v >>> 8).truncate 8)
      let r2 := writeByte r1 (addr + 2#64) ((v >>> 16).truncate 8)
      let r3 := writeByte r2 (addr + 3#64) ((v >>> 24).truncate 8)
      let r4 := writeByte r3 (addr + 4#64) ((v >>> 32).truncate 8)
      let r5 := writeByte r4 (addr + 5#64) ((v >>> 40).truncate 8)
      let r6 := writeByte r5 (addr + 6#64) ((v >>> 48).truncate 8)
      writeByte r6 (addr + 7#64) ((v >>> 56).truncate 8)

/-- VM memory state: shared flat little-endian RAM, MMU translation table, and
    cached host pointer to the top of the current canonical stack frame
    (`&vm->stack[0] + (frame_cnt + 1) * 4096`). -/
structure MemState where
  ram          : ByteMem
  mmuTranslate : BitVec 64 → MemSz → Bool → Option (BitVec 64)
  frameHaddr   : BitVec 64

def MemState.mmuLoad (m : MemState) (vaddr : BitVec 64) (sz : MemSz) : Option (BitVec 64) :=
  (m.mmuTranslate vaddr sz false).map (fun ha => readBytes m.ram ha sz)

def MemState.mmuStore (m : MemState) (vaddr : BitVec 64) (sz : MemSz) (v : BitVec 64)
    : Option MemState :=
  (m.mmuTranslate vaddr sz true).map (fun ha => { m with ram := writeBytes m.ram ha sz v })

def MemState.stackLoad (m : MemState) (off : Int) (sz : MemSz) : BitVec 64 :=
  readBytes m.ram (m.frameHaddr + BitVec.ofInt 64 off) sz

def MemState.stackStore (m : MemState) (off : Int) (sz : MemSz) (v : BitVec 64) : MemState :=
  { m with ram := writeBytes m.ram (m.frameHaddr + BitVec.ofInt 64 off) sz v }

/-- Canonical stack-frame coherence invariant:
    whenever `r10` is canonical (`STACK_START + (frame_cnt + 1) * 4096`) and the
    current frame has been zero-initialized (`stub_stack_grow`), translating any
    in-frame address `r10 + off` (`off ∈ [-4096, -sz]`) succeeds and maps directly
    to `frameHaddr + off` for both loads and stores. -/
def StackCoherent (r10 : BitVec 64) (m : MemState) : Prop :=
  ∀ (off : Int) (sz : MemSz) (isWrite : Bool),
    -4096 ≤ off → off + sz.bytesI32 ≤ 0 →
    m.mmuTranslate (r10 + BitVec.ofInt 64 off) sz isWrite =
      some (m.frameHaddr + BitVec.ofInt 64 off)

theorem StackCoherent.write_ram {r10 : BitVec 64} {m : MemState} {ram' : ByteMem}
    (h : StackCoherent r10 m) :
    StackCoherent r10 { m with ram := ram' } :=
  h

/-- Result of resolving a dynamic sBPFv0 `CALL_IMM` target (mirrors `v0_call_fn`). -/
inductive V0CallTarget where
  | syscall
  | localCall (targetPc : BitVec 64)
  | invalid
  deriving DecidableEq, Repr

/-- Immutable program image & environment metadata. -/
structure SbpfProg where
  ver      : SbpfVersion
  text     : Nat → BitVec 64
  textCnt  : Nat
  textOff  : BitVec 64
  v0Call   : BitVec 32 → V0CallTarget

/-- Full sBPF VM execution state. -/
structure VMState where
  rf       : RegFile
  mem      : MemState
  shadow   : List ShadowFrame
  frameCnt : Nat
  cu       : Nat
  ic       : Nat

/-- Result of invoking an external syscall (`fd_vm_interp_core.c:60-76` /
    `fd_recomp_helper_syscall` in `fd_recomp.c:135-145`):
    - `unavailable`: hash is not registered in `vm->syscall_set` (faults with
      `unsupInsn`, leaving pre-call state unchanged)
    - `ok st'`: syscall succeeded with updated registers, memory, and remaining CU
    - `err st'`: syscall failed, preserving partial state changes and consumed CU
      (with `cu = 0` on compute-budget exhaustion) and faulting with `syscallErr`. -/
inductive SyscallResult where
  | unavailable
  | ok  (st : VMState)
  | err (st : VMState)

/-- External syscall oracle: given `(hash, pc, st)` returns `SyscallResult`. -/
abbrev SyscallOracle := BitVec 32 → BitVec 64 → VMState → SyscallResult

/-- Outcome of executing a single sBPF instruction or an entire Translation Block. -/
inductive VMOutcome where
  | cont  (nextPc : BitVec 64) (st : VMState)
  | halt  (exitPc : BitVec 64) (st : VMState)
  | fault (k : FaultKind) (faultPc : BitVec 64) (st : VMState)

/-- Exact `INTERP_FAULT` CU/IC billing rule (matches `fd_vm_interp_core.c` and
    `stub_fault` in `fd_recomp_x86.c`). -/
def billFault (k : FaultKind) (faultPc : BitVec 64) (delta : Nat) (st : VMState) : VMOutcome :=
  let ic' := st.ic + delta
  if delta > st.cu then
    .fault .exceededCu faultPc { st with ic := ic', cu := 0 }
  else
    .fault k faultPc { st with ic := ic', cu := st.cu - delta }

/-- Exact branch-exit CU/IC billing rule (`INTERP_BRANCH_END` / `emit_cu_check`). -/
def billBranch (termPc : BitVec 64) (delta : Nat) (st : VMState)
    (onOk : VMState → VMOutcome) : VMOutcome :=
  let ic' := st.ic + delta
  if delta > st.cu then
    .fault .exceededCu termPc { st with ic := ic', cu := 0 }
  else
    onOk { st with ic := ic', cu := st.cu - delta }

/-- Push a shadow frame (`INTERP_STACK_PUSH` / `emit_shadow_push`), saving `r6..r10`
    and `callPc` and incrementing `frameCnt` BEFORE checking `frameCnt' ≥ 64`.
    On overflow (`frameCnt' ≥ 64`), returns `.error (.callDepth, st1)` carrying the
    updated shadow stack and incremented `frameCnt` (matching `fd_vm_interp_core.c:159-170`
    and `emit_shadow_push` in `fd_recomp_x86.c`).  On success, also advances `r10`
    and `frameHaddr` by `4096`. -/
def pushShadowFrame (callPc : BitVec 64) (st : VMState) : Except (FaultKind × VMState) VMState :=
  let fr : ShadowFrame := {
    r6  := st.rf ⟨6, by omega⟩
    r7  := st.rf ⟨7, by omega⟩
    r8  := st.rf ⟨8, by omega⟩
    r9  := st.rf ⟨9, by omega⟩
    r10 := st.rf ⟨10, by omega⟩
    pc  := callPc
  }
  let fc' := st.frameCnt + 1
  let st1 := { st with shadow := fr :: st.shadow, frameCnt := fc' }
  if fc' ≥ 64 then
    .error (.callDepth, st1)
  else
    let r10' := st1.rf ⟨10, by omega⟩ + 4096#64
    let mem' := { st1.mem with frameHaddr := st1.mem.frameHaddr + 4096#64 }
    .ok { st1 with rf := st1.rf.set ⟨10, by omega⟩ r10', mem := mem' }

/-- Pop a shadow frame (`EXIT`), returning `(retPc, st')` or `none` if root frame. -/
def popShadowFrame (st : VMState) : Option (BitVec 64 × VMState) :=
  match st.shadow with
  | [] => none
  | fr :: rest =>
      let rf1 := st.rf.set ⟨6, by omega⟩ fr.r6
      let rf2 := rf1.set ⟨7, by omega⟩ fr.r7
      let rf3 := rf2.set ⟨8, by omega⟩ fr.r8
      let rf4 := rf3.set ⟨9, by omega⟩ fr.r9
      let rf5 := rf4.set ⟨10, by omega⟩ fr.r10
      let mem' := { st.mem with frameHaddr := st.mem.frameHaddr - 4096#64 }
      some (fr.pc + 1#64, { st with rf := rf5, mem := mem', shadow := rest, frameCnt := st.frameCnt - 1 })

/-- Decode raw 64-bit sBPF instruction fields (mirrors `fd_recomp_frontend.c:88-93`). -/
structure RawInsn where
  opcode : BitVec 8
  dst    : BitVec 4
  src    : BitVec 4
  off16  : BitVec 16
  imm32  : BitVec 32
  deriving DecidableEq

def decodeRawInsn (w : BitVec 64) : RawInsn :=
  { opcode := w.truncate 8
    dst    := (w >>> 8).truncate 4
    src    := (w >>> 12).truncate 4
    off16  := (w >>> 16).truncate 16
    imm32  := (w >>> 32).truncate 32 }

/-- Map sBPF JMP high nibble (`mode = opcode >> 4`) to `BrCond`. -/
def sbpfJmpCondFromMode (mode : BitVec 4) : Option BrCond :=
  match mode.toNat with
  | 0x1 => some .eq
  | 0x2 => some .gt
  | 0x3 => some .ge
  | 0x4 => some .jset
  | 0x5 => some .ne
  | 0x6 => some .sgt
  | 0x7 => some .sge
  | 0xA => some .lt
  | 0xB => some .le
  | 0xC => some .slt
  | 0xD => some .sle
  | _   => none

/-- Canonical stack-fast eligibility check (mirrors `is_stack_fast_eligible` in
    `fd_recomp_frontend.c:47-51`). -/
def isStackFastEligible (base : RegIdx) (off : Int) (sz : MemSz) (r10Clean : Bool) : Bool :=
  r10Clean && (base.val == 10) && (-4096 ≤ off) && (off + sz.bytesI32 ≤ 0)

/-- Sign-extend a 16-bit offset to a signed `Int`. -/
def off16ToInt (o : BitVec 16) : Int := o.toInt

/-- Evaluate a `CALL_REG` target vaddr check (mirrors `fd_vm_interp_core.c:417-420`
    and `fd_recomp_x86.c:1630-1639`). -/
def checkCallRegTarget (vaddr textOff : BitVec 64) (textCnt : Nat) : Option (BitVec 64) :=
  let region := vaddr >>> 32
  let off32  := zext32 (vaddr.truncate 32)
  let targetPc := (off32 - textOff) >>> 3
  if region == 1#64 && targetPc.toNat < textCnt then
    some targetPc
  else
    none

/-! ### Complete Full RECOMP IR (All ~60 Opcodes) -/

/-- `CALL_REG` operand mode (matches `op->flags` in `fd_recomp_frontend.c:602-614`). -/
inductive CallRegMode where
  | v3PrePush        -- flags == 0: read `src0` BEFORE shadow push
  | v0PostPush       -- flags == 1: read `src0` AFTER shadow push
  | v0PostPushZero   -- flags == 2: `imm & 15 >= 11` -> vaddr = 0 after push (always faults)
  deriving DecidableEq, Repr

/-- Complete RECOMP IR instruction covering pure ops, memory ops, and TB terminators
    (matches `fd_recomp_op_t` in `src/flamenco/vm/recomp/fd_recomp_ir.h` 1-to-1). -/
inductive FullRecompOp where
  | pureOp      (op : RecompOp) (insnIdx : Nat) (pc : BitVec 64)
  | ld          (dst base : RegIdx) (off : Int) (sz : MemSz) (stackFast : Bool) (insnIdx : Nat) (pc : BitVec 64)
  | st          (base src : RegIdx) (off : Int) (sz : MemSz) (stackFast : Bool) (insnIdx : Nat) (pc : BitVec 64)
  | sti         (base : RegIdx) (off : Int) (imm : BitVec 64) (sz : MemSz) (stackFast : Bool) (insnIdx : Nat) (pc : BitVec 64)
  -- Terminators
  | gotoTb      (targetPc : BitVec 64) (termPc : BitVec 64) (icCnt : Nat)
  | brcond      (cond : BrCond) (is32 isImm : Bool) (src0 src1 : RegIdx) (imm : BitVec 64)
                (fallPc takePc termPc : BitVec 64) (icCnt : Nat)
  | callLocal   (targetPc callPc : BitVec 64) (icCnt : Nat)
  | callSyscall (hash : BitVec 32) (fallPc callPc : BitVec 64) (icCnt : Nat)
  | callReg     (src0 : RegIdx) (mode : CallRegMode) (callPc : BitVec 64) (icCnt : Nat)
  | exit        (exitPc : BitVec 64) (icCnt : Nat)
  | faultOp     (k : FaultKind) (faultPc : BitVec 64) (insnIdx : Nat)
  | faultBr     (k : FaultKind) (faultPc : BitVec 64) (icCnt : Nat)

/-- Full Translation Block IR structure (mirrors `fd_recomp_ir_t`). -/
structure FullRecompTB where
  startPc        : BitVec 64
  icCnt          : Nat
  allowStackFast : Bool
  ops            : List FullRecompOp

/-- Evaluate a single non-terminating or terminating `FullRecompOp` in a TB context. -/
def evalFullRecompOp (prog : SbpfProg) (syscalls : SyscallOracle)
    (op : FullRecompOp) (st : VMState) : Except VMOutcome VMState :=
  match op with
  | .pureOp pop insnIdx pc =>
      match evalRecompOp pop st.rf with
      | .ok rf' => .ok { st with rf := rf' }
      | .fault k rf' => .error (billFault k pc insnIdx { st with rf := rf' })
  | .ld dst base off sz stackFast insnIdx pc =>
      if stackFast then
        let v := st.mem.stackLoad off sz
        .ok { st with rf := st.rf.set dst v }
      else
        let vaddr := st.rf base + BitVec.ofInt 64 off
        match st.mem.mmuLoad vaddr sz with
        | some v => .ok { st with rf := st.rf.set dst v }
        | none   => .error (billFault .accessViolation pc insnIdx st)
  | .st base src off sz stackFast insnIdx pc =>
      let v := st.rf src
      if stackFast then
        .ok { st with mem := st.mem.stackStore off sz v }
      else
        let vaddr := st.rf base + BitVec.ofInt 64 off
        match st.mem.mmuStore vaddr sz v with
        | some m' => .ok { st with mem := m' }
        | none    => .error (billFault .accessViolation pc insnIdx st)
  | .sti base off imm sz stackFast insnIdx pc =>
      if stackFast then
        .ok { st with mem := st.mem.stackStore off sz imm }
      else
        let vaddr := st.rf base + BitVec.ofInt 64 off
        match st.mem.mmuStore vaddr sz imm with
        | some m' => .ok { st with mem := m' }
        | none    => .error (billFault .accessViolation pc insnIdx st)
  | .gotoTb targetPc termPc icCnt =>
      .error (billBranch termPc icCnt st (fun st' => .cont targetPc st'))
  | .brcond cond is32 isImm src0 src1 imm fallPc takePc termPc icCnt =>
      .error (billBranch termPc icCnt st (fun st' =>
        let lhs := st'.rf src0
        let rhs := if isImm then imm else st'.rf src1
        let taken := if is32 then evalCond32 cond lhs rhs else evalCond64 cond lhs rhs
        .cont (if taken then takePc else fallPc) st'))
  | .callLocal targetPc callPc icCnt =>
      .error (billBranch callPc icCnt st (fun st' =>
        match pushShadowFrame callPc st' with
        | .error (k, st1) => .fault k callPc st1
        | .ok st''        => .cont targetPc st''))
  | .callSyscall hash fallPc callPc icCnt =>
      .error (billBranch callPc icCnt st (fun st' =>
        match syscalls hash callPc st' with
        | .ok st''     => .cont fallPc st''
        | .err st''    => .fault .syscallErr callPc st''
        | .unavailable => .fault .unsupInsn callPc st'))
  | .callReg src0 mode callPc icCnt =>
      .error (billBranch callPc icCnt st (fun st' =>
        let preVaddr := st'.rf src0
        match pushShadowFrame callPc st' with
        | .error (k, st1) => .fault k callPc st1
        | .ok st''        =>
            let vaddr := match mode with
              | .v3PrePush      => preVaddr
              | .v0PostPush     => st''.rf src0
              | .v0PostPushZero => 0#64
            match checkCallRegTarget vaddr prog.textOff prog.textCnt with
            | some targetPc => .cont targetPc st''
            | none          => .fault .callOutsideText callPc st''))
  | .exit exitPc icCnt =>
      .error (billBranch exitPc icCnt st (fun st' =>
        match popShadowFrame st' with
        | none               => .halt exitPc st'
        | some (retPc, st'') => .cont retPc st''))
  | .faultOp k faultPc insnIdx =>
      .error (billFault k faultPc insnIdx st)
  | .faultBr k faultPc icCnt =>
      .error (billBranch faultPc icCnt st (fun st' => .fault k faultPc st'))

/-- Execute a list of `FullRecompOp`s sequentially until a terminator or fault. -/
def evalFullRecompOps (prog : SbpfProg) (syscalls : SyscallOracle)
    : List FullRecompOp → VMState → Except VMOutcome VMState
  | [], st => .ok st
  | op :: rest, st =>
      match evalFullRecompOp prog syscalls op st with
      | .ok st'    => evalFullRecompOps prog syscalls rest st'
      | .error out => .error out

theorem evalFullRecompOps_append (prog : SbpfProg) (syscalls : SyscallOracle)
    (xs ys : List FullRecompOp) (st : VMState) :
    evalFullRecompOps prog syscalls (xs ++ ys) st =
      match evalFullRecompOps prog syscalls xs st with
      | .ok st'    => evalFullRecompOps prog syscalls ys st'
      | .error out => .error out := by
  induction xs generalizing st with
  | nil => rfl
  | cons x xs ih =>
      simp only [List.cons_append, evalFullRecompOps]
      cases evalFullRecompOp prog syscalls x st with
      | ok st'    => exact ih st'
      | error out => rfl

/-- Evaluate a well-formed `FullRecompTB` (terminated by a terminator op). -/
def evalFullRecompTB (prog : SbpfProg) (syscalls : SyscallOracle)
    (tb : FullRecompTB) (st : VMState) : VMOutcome :=
  match evalFullRecompOps prog syscalls tb.ops st with
  | .error out => out
  | .ok st'    => .cont tb.startPc st'

end SbpfRecomp
