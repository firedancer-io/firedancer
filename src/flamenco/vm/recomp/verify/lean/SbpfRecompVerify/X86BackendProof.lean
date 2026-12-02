import Std.Tactic.BVDecide
import SbpfRecompVerify.X86Isa
import SbpfRecompVerify.OptProof

/-!
# Complete x86_64 Backend Codegen Soundness Proof (`fd_recomp_x86.c`)

Formally verifies the x86_64 machine-code backend at the **raw byte level**
(composing directly with `X86Isa.execBytes_encodeInsns`):
1. All 46 pure ALU / shift / multiply / endian IR ops (`emitPureOp_bytes_sound`)
   including `r3/RCX` variable-shift aliasing, `SUB` non-commutativity, and 32-bit sign/zero-extension.
2. Exact `X86_REG_TMP0` (`RDI`) preservation (`emitPureOp_preserves_tmp0`) justifying
   `tmp0_has_frame_haddr` caching in `fd_recomp_x86.c:1703-1709`.
3. Hardware `UDIV`/`UREM` (32 & 64) with zero-check (`TEST`) + `RAX`/`RDX` spill/restore
   AND constant-divisor Granlund-Montgomery x86 codegen (`emitUdivUremImm32_sound`,
   `emitUdivUremImm64_sound`), composing with `granlund_montgomery_sound` & `cavagnino_avg64_sound`.
4. All 11 `BRCOND` conditions × 32/64-bit × reg/imm (`emitBrcondCmp_bytes_sound`):
   exact x86 `CMP`/`TEST` RFLAGS (`ZF, CF, SF, OF`) + `Jcc` equivalence.
5. `STACK_FAST` `LD`/`ST`/`STI` (1, 2, 4, 8B) byte-level soundness (`emitStackFast_bytes_sound`),
   inline MMU fast-path bounds equivalence (`inline_mmu_bounds_equiv`), `CALL_REG` vaddr
   bounds (`call_reg_vaddr_equiv`), CU decrement flags (`cu_check_sub_flags`), and
   `patchRel32` target arithmetic (`patchRel32_sound`).
6. Inductive TB-body byte-stream composition theorem (`backend_body_bytes_sound`).
-/

namespace SbpfRecomp

/-! ### 1. Simulation Invariant & Helper Predicates -/

def fitsI32 (v : BitVec 64) : Bool :=
  sext32 (v.truncate 32) == v

/-- Host-to-guest state correspondence for x86_64 execution. -/
structure X86Sim (xst : X86State) (vst : VMState) (tmp0Frame : Bool) : Prop where
  regs   : ∀ r : RegIdx, xst.gpr (guestRegMap r) = vst.rf r
  ram    : xst.ram = vst.mem.ram
  cu     : xst.gpr X86_REG_CU = vst.cu
  tmp0   : tmp0Frame = true → xst.gpr X86_REG_TMP0 = vst.mem.frameHaddr

/-- Frame condition: only the listed x86 GPRs (plus flags & RIP) may change;
    all other GPRs and RAM are untouched. -/
def OnlyModifies (allowed : List X86Reg) (s1 s2 : X86State) : Prop :=
  (∀ r, r ∉ allowed → s2.gpr r = s1.gpr r) ∧ s2.ram = s1.ram

theorem OnlyModifies.refl (allowed : List X86Reg) (s : X86State) : OnlyModifies allowed s s :=
  ⟨fun _ _ => rfl, rfl⟩

theorem OnlyModifies.trans {a b : List X86Reg} {s1 s2 s3 : X86State}
    (h1 : OnlyModifies a s1 s2) (h2 : OnlyModifies b s2 s3) :
    OnlyModifies (a ++ b) s1 s3 :=
  ⟨fun r hr => by
     have ha : r ∉ a := fun h => hr (List.mem_append_left b h)
     have hb : r ∉ b := fun h => hr (List.mem_append_right a h)
     exact (h2.1 r hb).trans (h1.1 r ha),
   h2.2.trans h1.2⟩

theorem OnlyModifies.mono {a b : List X86Reg} {s1 s2 : X86State}
    (hsub : ∀ r, r ∈ a → r ∈ b) (h : OnlyModifies a s1 s2) : OnlyModifies b s1 s2 :=
  ⟨fun r hr => h.1 r (fun ha => hr (hsub r ha)), h.2⟩

/-! ### 2. Low-Level Backend Emitter Mirrors (`fd_recomp_x86.c`) -/

def emitMovRR64 (d s : X86Reg) : List X86Insn :=
  if d == s then [] else [.movRR true d s]

def emitMovRR32 (d s : X86Reg) : List X86Insn :=
  [.movRR false d s]

def emitMovRI64 (d : X86Reg) (imm : BitVec 64) : List X86Insn :=
  if imm == 0#64 then [.aluRR false .xor d d]
  else if imm ≤ 0xFFFFFFFF#64 then [.movRI32 d (imm.truncate 32)]
  else if fitsI32 imm then [.movRI64S d (imm.truncate 32)]
  else [.movRI64 d imm]

def emitMovRI32 (d : X86Reg) (imm : BitVec 32) : List X86Insn :=
  if imm == 0#32 then [.aluRR false .xor d d]
  else [.movRI32 d imm]

def emitAluRI32 (w64 : Bool) (ext : AluExt) (d : X86Reg) (imm : BitVec 32) : List X86Insn :=
  if fitsI8 imm then [.aluRI8 w64 ext d (imm.truncate 8)]
  else [.aluRI32 w64 ext d imm]

def emitAluRI64 (ext : AluExt) (d : X86Reg) (imm : BitVec 64) : List X86Insn :=
  if fitsI32 imm then emitAluRI32 true ext d (imm.truncate 32)
  else emitMovRI64 X86_REG_TMP1 imm ++ [.aluRR true ext d X86_REG_TMP1]

def emitImulRRI32 (w64 : Bool) (d s : X86Reg) (imm : BitVec 32) : List X86Insn :=
  if fitsI8 imm then [.imulRRI8 w64 d s (imm.truncate 8)]
  else [.imulRRI32 w64 d s imm]

def emitShiftRI (w64 : Bool) (ext : ShiftExt) (d : X86Reg) (cnt : BitVec 8) : List X86Insn :=
  if cnt == 1#8 then [.shiftR1 w64 ext d]
  else [.shiftRI w64 ext d cnt]

def emitBinRR (w64 : Bool) (ext : AluExt) (isComm : Bool) (d s0 s1 : X86Reg) : List X86Insn :=
  if d == s0 then [.aluRR w64 ext d s1]
  else if isComm && d == s1 then [.aluRR w64 ext d s0]
  else if d != s1 then
    (if w64 then emitMovRR64 d s0 else emitMovRR32 d s0) ++ [.aluRR w64 ext d s1]
  else
    (if w64 then emitMovRR64 X86_REG_TMP0 s0 else emitMovRR32 X86_REG_TMP0 s0) ++
    [.aluRR w64 ext X86_REG_TMP0 s1] ++
    (if w64 then emitMovRR64 d X86_REG_TMP0 else emitMovRR32 d X86_REG_TMP0)

def emitVarShift (w64 : Bool) (ext : ShiftExt) (d s0 s1 : X86Reg) : List X86Insn :=
  if s1 == X86_RCX && (d != X86_RCX || d == s0) then
    (if d != s0 then (if w64 then emitMovRR64 d s0 else emitMovRR32 d s0) else []) ++
    [.shiftCL w64 ext d]
  else if s1 == X86_RCX then
    (if w64 then emitMovRR64 X86_REG_TMP0 s0 else emitMovRR32 X86_REG_TMP0 s0) ++
    [.shiftCL w64 ext X86_REG_TMP0] ++
    (if w64 then emitMovRR64 d X86_REG_TMP0 else emitMovRR32 d X86_REG_TMP0)
  else if d != X86_RCX && d == s0 then
    emitMovRR64 X86_REG_TMP0 X86_RCX ++
    emitMovRR64 X86_RCX s1 ++
    [.shiftCL w64 ext d] ++
    emitMovRR64 X86_RCX X86_REG_TMP0
  else
    (if w64 then emitMovRR64 X86_REG_TMP1 s0 else emitMovRR32 X86_REG_TMP1 s0) ++
    emitMovRR64 X86_REG_TMP0 X86_RCX ++
    emitMovRR64 X86_RCX s1 ++
    [.shiftCL w64 ext X86_REG_TMP1] ++
    emitMovRR64 X86_RCX X86_REG_TMP0 ++
    (if w64 then emitMovRR64 d X86_REG_TMP1 else emitMovRR32 d X86_REG_TMP1)

/-! #### Reusable Helper Soundness Lemmas -/

private theorem exec_emitMovRR64 (d s : X86Reg) (st : X86State) :
    ∃ st', execInsns (emitMovRR64 d s) st = some st' ∧
           st'.gpr d = st.gpr s ∧ OnlyModifies [d] st st' := by
  unfold emitMovRR64
  by_cases h : d = s
  · subst h; exact ⟨st, by simp [execInsns], rfl, OnlyModifies.refl _ _⟩
  · refine ⟨_, by simp [beq_false_of_ne h, execInsns, execInsn]; rfl, by simp [X86State.setReg], ?_⟩
    exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩

private theorem exec_emitMovRR32 (d s : X86Reg) (st : X86State) :
    ∃ st', execInsns (emitMovRR32 d s) st = some st' ∧
           st'.gpr d = zext32 ((st.gpr s).truncate 32) ∧ OnlyModifies [d] st st' := by
  refine ⟨_, by simp [emitMovRR32, execInsns, execInsn]; rfl, by simp [X86State.setReg32, X86State.setReg], ?_⟩
  exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩

private theorem bv_xor32_self (x : BitVec 32) : zext32 (x ^^^ x) = 0#64 := by
  unfold zext32; bv_decide

private theorem bv_u32_zext (imm : BitVec 64) (h : imm ≤ 0xFFFFFFFF#64) :
    zext32 (imm.truncate 32) = imm := by
  unfold zext32; bv_decide

private theorem exec_emitMovRI64 (d : X86Reg) (imm : BitVec 64) (st : X86State) :
    ∃ st', execInsns (emitMovRI64 d imm) st = some st' ∧
           st'.gpr d = imm ∧ OnlyModifies [d] st st' := by
  unfold emitMovRI64
  by_cases h0 : imm = 0#64
  · subst h0
    refine ⟨_, by simp [execInsns, execInsn, evalAlu32]; rfl, ?_, ?_⟩
    · simp [X86State.setReg32, X86State.setReg, zext32]
    · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
  · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte]
    by_cases hu : imm ≤ 0xFFFFFFFF#64
    · simp only [hu, ↓reduceIte]
      refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
      · simp [X86State.setReg32, X86State.setReg, bv_u32_zext imm hu]
      · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
    · simp only [hu, ↓reduceIte]
      by_cases hs : fitsI32 imm = true
      · have hsext : sext32 (imm.truncate 32) = imm := by simpa [fitsI32, beq_iff_eq] using hs
        simp only [hs, ↓reduceIte]
        refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp [X86State.setReg, hsext]
        · exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
      · simp only [hs, Bool.false_eq_true, ↓reduceIte]
        refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg], ?_⟩
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩

private theorem exec_emitMovRI32 (d : X86Reg) (imm : BitVec 32) (st : X86State) :
    ∃ st', execInsns (emitMovRI32 d imm) st = some st' ∧
           st'.gpr d = zext32 imm ∧ OnlyModifies [d] st st' := by
  unfold emitMovRI32
  by_cases h0 : imm = 0#32
  · subst h0
    refine ⟨_, by simp [execInsns, execInsn, evalAlu32]; rfl, ?_, ?_⟩
    · simp [X86State.setReg32, X86State.setReg]
    · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
  · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte]
    refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg32, X86State.setReg], ?_⟩
    exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩

private theorem sext8_sext32_eq (imm : BitVec 32) (h : (imm.truncate 8).signExtend 32 = imm) :
    (imm.truncate 8).signExtend 64 = sext32 imm := by
  unfold sext32; rw [← h]; bv_decide

private theorem exec_emitAluRI32 (w64 : Bool) (ext : AluExt) (d : X86Reg) (imm : BitVec 32) (st : X86State) :
    ∃ st', execInsns (emitAluRI32 w64 ext d imm) st = some st' ∧
           (if w64 then
              st'.flags = (evalAlu64 ext (st.gpr d) (sext32 imm)).2 ∧
              (ext ≠ .cmp → st'.gpr d = (evalAlu64 ext (st.gpr d) (sext32 imm)).1) ∧
              (ext = .cmp → st'.gpr d = st.gpr d)
            else
              st'.flags = (evalAlu32 ext ((st.gpr d).truncate 32) imm).2 ∧
              (ext ≠ .cmp → st'.gpr d = zext32 (evalAlu32 ext ((st.gpr d).truncate 32) imm).1) ∧
              (ext = .cmp → st'.gpr d = st.gpr d)) ∧
           OnlyModifies (if ext == .cmp then [] else [d]) st st' := by
  unfold emitAluRI32
  by_cases h8 : fitsI8 imm = true
  · have h8eq : (imm.truncate 8).signExtend 32 = imm := by simpa [fitsI8, beq_iff_eq] using h8
    have h64eq : (imm.truncate 8).signExtend 64 = sext32 imm := sext8_sext32_eq imm h8eq
    simp only [h8, ↓reduceIte]
    cases w64
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
      · simp only [Bool.false_eq_true, ↓reduceIte, h8eq]
        cases ext <;> simp [X86State.setReg32, X86State.setReg]
      · cases ext <;> first
          | exact ⟨fun _ _ => rfl, rfl⟩
          | exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
      · simp only [↓reduceIte, h64eq]
        cases ext <;> simp [X86State.setReg]
      · cases ext <;> first
          | exact ⟨fun _ _ => rfl, rfl⟩
          | exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
  · simp only [h8, Bool.false_eq_true, ↓reduceIte]
    cases w64
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
      · simp only [Bool.false_eq_true, ↓reduceIte]
        cases ext <;> simp [X86State.setReg32, X86State.setReg]
      · cases ext <;> first
          | exact ⟨fun _ _ => rfl, rfl⟩
          | exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
      · simp only [↓reduceIte]
        cases ext <;> simp [X86State.setReg]
      · cases ext <;> first
          | exact ⟨fun _ _ => rfl, rfl⟩
          | exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩

private theorem exec_emitAluRI64 (ext : AluExt) (d : X86Reg) (imm : BitVec 64) (st : X86State)
    (hd : d ≠ X86_REG_TMP1) :
    ∃ st', execInsns (emitAluRI64 ext d imm) st = some st' ∧
           st'.flags = (evalAlu64 ext (st.gpr d) imm).2 ∧
           (ext ≠ .cmp → st'.gpr d = (evalAlu64 ext (st.gpr d) imm).1) ∧
           (ext = .cmp → st'.gpr d = st.gpr d) ∧
           OnlyModifies (if ext == .cmp then [X86_REG_TMP1] else [d, X86_REG_TMP1]) st st' := by
  unfold emitAluRI64
  by_cases h32 : fitsI32 imm = true
  · have hsext : sext32 (imm.truncate 32) = imm := by simpa [fitsI32, beq_iff_eq] using h32
    simp only [h32, ↓reduceIte]
    obtain ⟨st', hex, hres, hmod⟩ := exec_emitAluRI32 true ext d (imm.truncate 32) st
    simp only [↓reduceIte, hsext] at hres
    refine ⟨st', hex, hres.1, hres.2.1, hres.2.2, ?_⟩
    exact hmod.mono (by cases ext <;> simp)
  · simp only [h32, Bool.false_eq_true, ↓reduceIte, execInsns_append]
    obtain ⟨st1, hex1, htmp1, hmod1⟩ := exec_emitMovRI64 X86_REG_TMP1 imm st
    have hd1 : st1.gpr d = st.gpr d := hmod1.1 d (by simp [hd])
    refine ⟨_, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_, ?_⟩
    · simp [hd1, htmp1]
    · intro hnc; cases ext <;> simp_all [X86State.setReg]
    · intro hc; subst hc; simp [hd1]
    · refine OnlyModifies.mono ?_ (hmod1.trans (b := if ext == .cmp then [] else [d]) ?_)
      · cases ext <;> (intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      · cases ext <;> first
          | exact ⟨fun _ _ => rfl, rfl⟩
          | exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩

private theorem exec_emitImulRRI32 (w64 : Bool) (d s : X86Reg) (imm : BitVec 32) (st : X86State) :
    ∃ st', execInsns (emitImulRRI32 w64 d s imm) st = some st' ∧
           (if w64 then st'.gpr d = st.gpr s * sext32 imm
            else st'.gpr d = zext32 ((st.gpr s).truncate 32 * imm)) ∧
           OnlyModifies [d] st st' := by
  unfold emitImulRRI32
  by_cases h8 : fitsI8 imm = true
  · have h8eq : (imm.truncate 8).signExtend 32 = imm := by simpa [fitsI8, beq_iff_eq] using h8
    have h64eq : (imm.truncate 8).signExtend 64 = sext32 imm := sext8_sext32_eq imm h8eq
    simp only [h8, ↓reduceIte]
    cases w64
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg32, X86State.setReg, h8eq], ?_⟩
      exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg, h64eq], ?_⟩
      exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
  · simp only [h8, Bool.false_eq_true, ↓reduceIte]
    cases w64
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg32, X86State.setReg], ?_⟩
      exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg], ?_⟩
      exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩

private theorem exec_emitShiftRI (w64 : Bool) (ext : ShiftExt) (d : X86Reg) (cnt : BitVec 8) (st : X86State) :
    ∃ st', execInsns (emitShiftRI w64 ext d cnt) st = some st' ∧
           (if w64 then st'.gpr d = evalShift64 ext (st.gpr d) cnt.toNat
            else st'.gpr d = zext32 (evalShift32 ext ((st.gpr d).truncate 32) cnt.toNat)) ∧
           OnlyModifies [d] st st' := by
  unfold emitShiftRI
  by_cases h1 : cnt = 1#8
  · subst h1
    cases w64
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg32, X86State.setReg], ?_⟩
      exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg], ?_⟩
      exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
  · simp only [beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte]
    cases w64
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg32, X86State.setReg], ?_⟩
      exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
    · refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg], ?_⟩
      exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩

private theorem trunc32_zext32 (x : BitVec 32) : (zext32 x).truncate 32 = x := by
  unfold zext32; bv_decide

private theorem exec_emitBinRR (w64 : Bool) (ext : AluExt) (isComm : Bool) (d s0 s1 : X86Reg)
    (st : X86State) (hncmp : ext ≠ .cmp)
    (hcomm : isComm = true →
      (∀ a b, (evalAlu64 ext a b).1 = (evalAlu64 ext b a).1) ∧
      (∀ a b, (evalAlu32 ext a b).1 = (evalAlu32 ext b a).1))
    (hs1_tmp0 : s1 ≠ X86_REG_TMP0) :
    ∃ st', execInsns (emitBinRR w64 ext isComm d s0 s1) st = some st' ∧
           (if w64 then st'.gpr d = (evalAlu64 ext (st.gpr s0) (st.gpr s1)).1
            else st'.gpr d = zext32 (evalAlu32 ext ((st.gpr s0).truncate 32) ((st.gpr s1).truncate 32)).1) ∧
           OnlyModifies (if isComm then [d] else [d, X86_REG_TMP0]) st st' := by
  unfold emitBinRR
  have hncb : (ext == .cmp) = false := beq_false_of_ne hncmp
  by_cases hds0 : d = s0
  · subst hds0
    simp only [beq_self_eq_true, ↓reduceIte]
    cases w64
    · refine ⟨_, by simp [execInsns, execInsn, hncb]; rfl, by simp [X86State.setReg32, X86State.setReg], ?_⟩
      exact ⟨fun r hr => by
        have hrd : r ≠ d := fun heq => hr (by cases isComm <;> simp [heq])
        simp [X86State.setReg32, X86State.setReg, hrd], rfl⟩
    · refine ⟨_, by simp [execInsns, execInsn, hncb]; rfl, by simp [X86State.setReg], ?_⟩
      exact ⟨fun r hr => by
        have hrd : r ≠ d := fun heq => hr (by cases isComm <;> simp [heq])
        simp [X86State.setReg, hrd], rfl⟩
  · simp only [beq_false_of_ne hds0, Bool.false_eq_true, ↓reduceIte]
    by_cases hcd : (isComm && (d == s1)) = true
    · simp only [hcd, ↓reduceIte]
      have ⟨hic, hds1⟩ : isComm = true ∧ d = s1 := by
        simpa [Bool.and_eq_true, beq_iff_eq] using hcd
      subst hds1
      have ⟨hc64, hc32⟩ := hcomm hic
      cases w64
      · refine ⟨_, by simp [execInsns, execInsn, hncb]; rfl, by simp [X86State.setReg32, X86State.setReg, hc32], ?_⟩
        exact ⟨fun r hr => by
          have hrd : r ≠ d := fun heq => hr (by simp [hic, heq])
          simp [X86State.setReg32, X86State.setReg, hrd], rfl⟩
      · refine ⟨_, by simp [execInsns, execInsn, hncb]; rfl, by simp [X86State.setReg, hc64], ?_⟩
        exact ⟨fun r hr => by
          have hrd : r ≠ d := fun heq => hr (by simp [hic, heq])
          simp [X86State.setReg, hrd], rfl⟩
    · simp only [hcd, Bool.false_eq_true, ↓reduceIte]
      by_cases hds1 : d ≠ s1
      · simp only [bne_iff_ne, ne_eq, hds1, not_false_eq_true, ↓reduceIte, execInsns_append]
        cases w64
        · simp only [Bool.false_eq_true, ↓reduceIte]
          obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 d s0 st
          have hs1eq : st1.gpr s1 = st.gpr s1 := hmod1.1 s1 (by simp [hds1.symm])
          refine ⟨_, by rw [hex1]; simp [execInsns, execInsn, hncb]; rfl, ?_, ?_⟩
          · simp [X86State.setReg32, X86State.setReg, hd1, hs1eq, trunc32_zext32]
          · refine OnlyModifies.mono ?_ (hmod1.trans (b := [d]) ?_)
            · cases isComm <;> (intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
            · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
        · simp only [↓reduceIte]
          obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 d s0 st
          have hs1eq : st1.gpr s1 = st.gpr s1 := hmod1.1 s1 (by simp [hds1.symm])
          refine ⟨_, by rw [hex1]; simp [execInsns, execInsn, hncb]; rfl, ?_, ?_⟩
          · simp [X86State.setReg, hd1, hs1eq]
          · refine OnlyModifies.mono ?_ (hmod1.trans (b := [d]) ?_)
            · cases isComm <;> (intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
            · exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun heq => hr (by simp [heq])], rfl⟩
      · have hds1_eq : d = s1 := Decidable.not_not.mp hds1
        have hnc_false : isComm = false := by
          cases hc : isComm with
          | false => rfl
          | true => simp [hc, hds1_eq] at hcd
        simp only [bne_iff_ne, ne_eq, hds1, not_true_eq_false, ↓reduceIte, hnc_false, Bool.false_eq_true, execInsns_append]
        cases w64
        · simp only [Bool.false_eq_true, ↓reduceIte]
          obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRR32 X86_REG_TMP0 s0 st
          have hs1eq : st1.gpr s1 = st.gpr s1 := hmod1.1 s1 (by simp [hs1_tmp0])
          let st2 := { ({ st1 with rip := st1.rip + BitVec.ofNat 64 (encodeInsn (.aluRR false ext X86_REG_TMP0 s1)).length }).setReg32 X86_REG_TMP0 (evalAlu32 ext ((st1.gpr X86_REG_TMP0).truncate 32) ((st1.gpr s1).truncate 32)).1 with
                       flags := (evalAlu32 ext ((st1.gpr X86_REG_TMP0).truncate 32) ((st1.gpr s1).truncate 32)).2 }
          obtain ⟨st3, hex3, hd3, hmod3⟩ := exec_emitMovRR32 d X86_REG_TMP0 st2
          refine ⟨st3, by rw [hex1]; simp only [Option.bind, execInsns, execInsn, hncb, Bool.false_eq_true, ↓reduceIte]; exact hex3, ?_, ?_⟩
          · simp [hd3, st2, X86State.setReg32, X86State.setReg, ht1, hs1eq, trunc32_zext32]
          · have hmod2 : OnlyModifies [X86_REG_TMP0] st1 st2 :=
              ⟨fun r hr => by simp [st2, X86State.setReg32, X86State.setReg, show r ≠ X86_REG_TMP0 from fun heq => hr (by simp [heq])], rfl⟩
            exact ((hmod1.trans hmod2).trans hmod3).mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
        · simp only [↓reduceIte]
          obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRR64 X86_REG_TMP0 s0 st
          have hs1eq : st1.gpr s1 = st.gpr s1 := hmod1.1 s1 (by simp [hs1_tmp0])
          let st2 := { ({ st1 with rip := st1.rip + BitVec.ofNat 64 (encodeInsn (.aluRR true ext X86_REG_TMP0 s1)).length }).setReg X86_REG_TMP0 (evalAlu64 ext (st1.gpr X86_REG_TMP0) (st1.gpr s1)).1 with
                       flags := (evalAlu64 ext (st1.gpr X86_REG_TMP0) (st1.gpr s1)).2 }
          obtain ⟨st3, hex3, hd3, hmod3⟩ := exec_emitMovRR64 d X86_REG_TMP0 st2
          refine ⟨st3, by rw [hex1]; simp only [Option.bind, execInsns, execInsn, hncb, Bool.false_eq_true, ↓reduceIte]; exact hex3, ?_, ?_⟩
          · simp [hd3, st2, X86State.setReg, ht1, hs1eq]
          · have hmod2 : OnlyModifies [X86_REG_TMP0] st1 st2 :=
              ⟨fun r hr => by simp [st2, X86State.setReg, show r ≠ X86_REG_TMP0 from fun heq => hr (by simp [heq])], rfl⟩
            exact ((hmod1.trans hmod2).trans hmod3).mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)

private theorem bv_cl_mod64 (x : BitVec 64) : (x.truncate 8).toNat % 64 = x.toNat % 64 := by
  have h : (x.truncate 8).toNat = x.toNat % 256 := BitVec.toNat_setWidth _ _
  omega

private theorem bv_cl_mod32 (x : BitVec 64) : (x.truncate 8).toNat % 32 = (x.truncate 32).toNat % 32 := by
  have h1 : (x.truncate 8).toNat = x.toNat % 256 := BitVec.toNat_setWidth _ _
  have h2 : (x.truncate 32).toNat = x.toNat % (2 ^ 32) := BitVec.toNat_setWidth _ _
  omega

private theorem exec_emitVarShift (w64 : Bool) (ext : ShiftExt) (d s0 s1 : X86Reg) (st : X86State)
    (hd0 : d ≠ X86_REG_TMP0) (hd1 : d ≠ X86_REG_TMP1)
    (hs0_0 : s0 ≠ X86_REG_TMP0) (hs0_1 : s0 ≠ X86_REG_TMP1)
    (hs1_0 : s1 ≠ X86_REG_TMP0) (hs1_1 : s1 ≠ X86_REG_TMP1) :
    ∃ st', execInsns (emitVarShift w64 ext d s0 s1) st = some st' ∧
           (if w64 then st'.gpr d = evalShift64 ext (st.gpr s0) (st.gpr s1).toNat
            else st'.gpr d = zext32 (evalShift32 ext ((st.gpr s0).truncate 32) ((st.gpr s1).truncate 32).toNat)) ∧
           OnlyModifies [d, X86_REG_TMP0, X86_REG_TMP1] st st' := by
  unfold emitVarShift
  have hrcx0 : X86_RCX ≠ X86_REG_TMP0 := by decide
  have hrcx1 : X86_RCX ≠ X86_REG_TMP1 := by decide
  have ht01  : X86_REG_TMP0 ≠ X86_REG_TMP1 := by decide
  by_cases hc1 : (s1 == X86_RCX && (d != X86_RCX || d == s0)) = true
  · simp only [hc1, ↓reduceIte, execInsns_append]
    have ⟨hs1c, hcond⟩ : s1 = X86_RCX ∧ (d ≠ X86_RCX ∨ d = s0) := by
      simpa [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, bne_iff_ne] using hc1
    subst hs1c
    by_cases hds0 : d = s0
    · subst hds0
      simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, List.nil_append]
      cases w64
      · refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp [X86State.setReg32, X86State.setReg, evalShift32, bv_cl_mod32]
        · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun h => hr (by simp [h])], rfl⟩
      · refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp [X86State.setReg, evalShift64, bv_cl_mod64]
        · exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun h => hr (by simp [h])], rfl⟩
    · have hdrcx : d ≠ X86_RCX := hcond.resolve_right hds0
      simp only [bne_iff_ne, ne_eq, hds0, not_false_eq_true, ↓reduceIte]
      cases w64
      · simp only [Bool.false_eq_true, ↓reduceIte]
        obtain ⟨st1, hex1, hd1', hmod1⟩ := exec_emitMovRR32 d s0 st
        have hrcx_eq : st1.gpr X86_RCX = st.gpr X86_RCX := hmod1.1 X86_RCX (by simp [hdrcx.symm])
        refine ⟨_, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp [X86State.setReg32, X86State.setReg, hd1', hrcx_eq, trunc32_zext32, evalShift32, bv_cl_mod32]
        · refine OnlyModifies.mono ?_ (hmod1.trans (b := [d]) ?_)
          · intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind
          · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ d from fun h => hr (by simp [h])], rfl⟩
      · simp only [↓reduceIte]
        obtain ⟨st1, hex1, hd1', hmod1⟩ := exec_emitMovRR64 d s0 st
        have hrcx_eq : st1.gpr X86_RCX = st.gpr X86_RCX := hmod1.1 X86_RCX (by simp [hdrcx.symm])
        refine ⟨_, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp [X86State.setReg, hd1', hrcx_eq, evalShift64, bv_cl_mod64]
        · refine OnlyModifies.mono ?_ (hmod1.trans (b := [d]) ?_)
          · intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind
          · exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ d from fun h => hr (by simp [h])], rfl⟩
  · simp only [hc1, Bool.false_eq_true, ↓reduceIte]
    by_cases hs1c : s1 = X86_RCX
    · subst hs1c
      simp only [beq_self_eq_true, ↓reduceIte, execInsns_append]
      cases w64
      · simp only [Bool.false_eq_true, ↓reduceIte]
        obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRR32 X86_REG_TMP0 s0 st
        have hrcx1' : st1.gpr X86_RCX = st.gpr X86_RCX := hmod1.1 X86_RCX (by simp [hrcx0])
        let st2 := ({ st1 with rip := st1.rip + BitVec.ofNat 64 (encodeInsn (.shiftCL false ext X86_REG_TMP0)).length }).setReg32 X86_REG_TMP0 (evalShift32 ext ((st1.gpr X86_REG_TMP0).truncate 32) ((st1.gpr X86_RCX).truncate 8).toNat)
        obtain ⟨st3, hex3, hd3, hmod3⟩ := exec_emitMovRR32 d X86_REG_TMP0 st2
        refine ⟨st3, by rw [hex1]; simp only [Option.bind, execInsns, execInsn]; exact hex3, ?_, ?_⟩
        · simp [hd3, st2, X86State.setReg32, X86State.setReg, ht1, hrcx1', trunc32_zext32, evalShift32, bv_cl_mod32]
        · have hmod2 : OnlyModifies [X86_REG_TMP0] st1 st2 :=
            ⟨fun r hr => by simp [st2, X86State.setReg32, X86State.setReg, show r ≠ X86_REG_TMP0 from fun h => hr (by simp [h])], rfl⟩
          exact ((hmod1.trans hmod2).trans hmod3).mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      · simp only [↓reduceIte]
        obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRR64 X86_REG_TMP0 s0 st
        have hrcx1' : st1.gpr X86_RCX = st.gpr X86_RCX := hmod1.1 X86_RCX (by simp [hrcx0])
        let st2 := ({ st1 with rip := st1.rip + BitVec.ofNat 64 (encodeInsn (.shiftCL true ext X86_REG_TMP0)).length }).setReg X86_REG_TMP0 (evalShift64 ext (st1.gpr X86_REG_TMP0) ((st1.gpr X86_RCX).truncate 8).toNat)
        obtain ⟨st3, hex3, hd3, hmod3⟩ := exec_emitMovRR64 d X86_REG_TMP0 st2
        refine ⟨st3, by rw [hex1]; simp only [Option.bind, execInsns, execInsn]; exact hex3, ?_, ?_⟩
        · simp [hd3, st2, X86State.setReg, ht1, hrcx1', evalShift64, bv_cl_mod64]
        · have hmod2 : OnlyModifies [X86_REG_TMP0] st1 st2 :=
            ⟨fun r hr => by simp [st2, X86State.setReg, show r ≠ X86_REG_TMP0 from fun h => hr (by simp [h])], rfl⟩
          exact ((hmod1.trans hmod2).trans hmod3).mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
    · simp only [beq_false_of_ne hs1c, Bool.false_eq_true, ↓reduceIte]
      by_cases hc3 : (d != X86_RCX && d == s0) = true
      · simp only [hc3, ↓reduceIte, execInsns_append]
        have ⟨hdrcx, hds0⟩ : d ≠ X86_RCX ∧ d = s0 := by simpa [Bool.and_eq_true, bne_iff_ne, beq_iff_eq] using hc3
        subst hds0
        obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRR64 X86_REG_TMP0 X86_RCX st
        obtain ⟨st2, hex2, hc2, hmod2⟩ := exec_emitMovRR64 X86_RCX s1 st1
        have hs1_1 : st1.gpr s1 = st.gpr s1 := hmod1.1 s1 (by simp [hs1_0])
        have hd_2 : st2.gpr d = st.gpr d := (hmod2.1 d (by simp [hdrcx])).trans (hmod1.1 d (by simp [hd0]))
        have ht_2 : st2.gpr X86_REG_TMP0 = st.gpr X86_RCX := (hmod2.1 X86_REG_TMP0 (by simp [hrcx0.symm])).trans ht1
        cases w64
        · let st3 := ({ st2 with rip := st2.rip + BitVec.ofNat 64 (encodeInsn (.shiftCL false ext d)).length }).setReg32 d (evalShift32 ext ((st2.gpr d).truncate 32) ((st2.gpr X86_RCX).truncate 8).toNat)
          obtain ⟨st4, hex4, hrcx4, hmod4⟩ := exec_emitMovRR64 X86_RCX X86_REG_TMP0 st3
          have hmod3 : OnlyModifies [d] st2 st3 :=
            ⟨fun r hr => by simp [st3, X86State.setReg32, X86State.setReg, show r ≠ d from fun h => hr (by simp [h])], rfl⟩
          refine ⟨st4, by rw [hex1]; dsimp only [Bind.bind, Option.bind]; rw [hex2]; simp only [execInsns, execInsn]; exact hex4, ?_, ?_⟩
          · have hd4 : st4.gpr d = st3.gpr d := hmod4.1 d (by simp [hdrcx])
            simp [hd4, st3, X86State.setReg32, X86State.setReg, hd_2, hc2, hs1_1, evalShift32, bv_cl_mod32]
          · refine ⟨fun r hr => ?_, by rw [hmod4.2, hmod3.2, hmod2.2, hmod1.2]⟩
            by_cases hrc : r = X86_RCX
            · subst hrc; rw [hrcx4, hmod3.1 X86_REG_TMP0 (by simp [hd0.symm]), ht_2]
            · rw [hmod4.1 r (by simp [hrc]), hmod3.1 r (by intro h; exact hr (by simp at h; simp [h])),
                  hmod2.1 r (by simp [hrc]), hmod1.1 r (by intro h; exact hr (by simp at h; simp [h]))]
        · let st3 := ({ st2 with rip := st2.rip + BitVec.ofNat 64 (encodeInsn (.shiftCL true ext d)).length }).setReg d (evalShift64 ext (st2.gpr d) ((st2.gpr X86_RCX).truncate 8).toNat)
          obtain ⟨st4, hex4, hrcx4, hmod4⟩ := exec_emitMovRR64 X86_RCX X86_REG_TMP0 st3
          have hmod3 : OnlyModifies [d] st2 st3 :=
            ⟨fun r hr => by simp [st3, X86State.setReg, show r ≠ d from fun h => hr (by simp [h])], rfl⟩
          refine ⟨st4, by rw [hex1]; dsimp only [Bind.bind, Option.bind]; rw [hex2]; simp only [execInsns, execInsn]; exact hex4, ?_, ?_⟩
          · have hd4 : st4.gpr d = st3.gpr d := hmod4.1 d (by simp [hdrcx])
            simp [hd4, st3, X86State.setReg, hd_2, hc2, hs1_1, evalShift64, bv_cl_mod64]
          · refine ⟨fun r hr => ?_, by rw [hmod4.2, hmod3.2, hmod2.2, hmod1.2]⟩
            by_cases hrc : r = X86_RCX
            · subst hrc; rw [hrcx4, hmod3.1 X86_REG_TMP0 (by simp [hd0.symm]), ht_2]
            · rw [hmod4.1 r (by simp [hrc]), hmod3.1 r (by intro h; exact hr (by simp at h; simp [h])),
                  hmod2.1 r (by simp [hrc]), hmod1.1 r (by intro h; exact hr (by simp at h; simp [h]))]
      · -- General case: stage s0 in TMP1, save RCX in TMP0, RCX = s1, shift TMP1, restore RCX, d = TMP1
        simp only [hc3, Bool.false_eq_true, ↓reduceIte, execInsns_append]
        cases w64
        · simp only [Bool.false_eq_true, ↓reduceIte]
          obtain ⟨st1, hex1, h1, hmod1⟩ := exec_emitMovRR32 X86_REG_TMP1 s0 st
          obtain ⟨st2, hex2, h2, hmod2⟩ := exec_emitMovRR64 X86_REG_TMP0 X86_RCX st1
          obtain ⟨st3, hex3, h3, hmod3⟩ := exec_emitMovRR64 X86_RCX s1 st2
          have hrcx1' : st1.gpr X86_RCX = st.gpr X86_RCX := hmod1.1 X86_RCX (by simp [hrcx1])
          have hs1_2 : st2.gpr s1 = st.gpr s1 := (hmod2.1 s1 (by simp [hs1_0])).trans (hmod1.1 s1 (by simp [hs1_1]))
          have ht1_3 : st3.gpr X86_REG_TMP1 = zext32 ((st.gpr s0).truncate 32) :=
            (hmod3.1 X86_REG_TMP1 (by simp [hrcx1.symm])).trans ((hmod2.1 X86_REG_TMP1 (by simp [ht01.symm])).trans h1)
          have ht0_3 : st3.gpr X86_REG_TMP0 = st.gpr X86_RCX :=
            (hmod3.1 X86_REG_TMP0 (by simp [hrcx0.symm])).trans (h2.trans hrcx1')
          let st4 := ({ st3 with rip := st3.rip + BitVec.ofNat 64 (encodeInsn (.shiftCL false ext X86_REG_TMP1)).length }).setReg32 X86_REG_TMP1 (evalShift32 ext ((st3.gpr X86_REG_TMP1).truncate 32) ((st3.gpr X86_RCX).truncate 8).toNat)
          obtain ⟨st5, hex5, h5, hmod5⟩ := exec_emitMovRR64 X86_RCX X86_REG_TMP0 st4
          obtain ⟨st6, hex6, h6, hmod6⟩ := exec_emitMovRR32 d X86_REG_TMP1 st5
          have hmod4 : OnlyModifies [X86_REG_TMP1] st3 st4 :=
            ⟨fun r hr => by simp [st4, X86State.setReg32, X86State.setReg, show r ≠ X86_REG_TMP1 from fun h => hr (by simp [h])], rfl⟩
          refine ⟨st6, by rw [hex1]; dsimp only [Bind.bind, Option.bind]; rw [hex2]; dsimp only [Bind.bind, Option.bind]; rw [hex3]; simp only [execInsns, execInsn]; rw [hex5]; exact hex6, ?_, ?_⟩
          · have ht1_5 : st5.gpr X86_REG_TMP1 = st4.gpr X86_REG_TMP1 := hmod5.1 X86_REG_TMP1 (by simp [hrcx1.symm])
            simp [h6, ht1_5, st4, X86State.setReg32, X86State.setReg, ht1_3, h3, hs1_2, trunc32_zext32, evalShift32, bv_cl_mod32]
          · refine ⟨fun r hr => ?_, by rw [hmod6.2, hmod5.2, hmod4.2, hmod3.2, hmod2.2, hmod1.2]⟩
            have hrd : r ≠ d := fun h => hr (by simp [h])
            have hrt0 : r ≠ X86_REG_TMP0 := fun h => hr (by simp [h])
            have hrt1 : r ≠ X86_REG_TMP1 := fun h => hr (by simp [h])
            by_cases hrc : r = X86_RCX
            · subst hrc; rw [hmod6.1 X86_RCX (by simp [hrd]), h5, hmod4.1 X86_REG_TMP0 (by simp [ht01]), ht0_3]
            · rw [hmod6.1 r (by simp [hrd]), hmod5.1 r (by simp [hrc]), hmod4.1 r (by simp [hrt1]),
                  hmod3.1 r (by simp [hrc]), hmod2.1 r (by simp [hrt0]), hmod1.1 r (by simp [hrt1])]
        · simp only [↓reduceIte]
          obtain ⟨st1, hex1, h1, hmod1⟩ := exec_emitMovRR64 X86_REG_TMP1 s0 st
          obtain ⟨st2, hex2, h2, hmod2⟩ := exec_emitMovRR64 X86_REG_TMP0 X86_RCX st1
          obtain ⟨st3, hex3, h3, hmod3⟩ := exec_emitMovRR64 X86_RCX s1 st2
          have hrcx1' : st1.gpr X86_RCX = st.gpr X86_RCX := hmod1.1 X86_RCX (by simp [hrcx1])
          have hs1_2 : st2.gpr s1 = st.gpr s1 := (hmod2.1 s1 (by simp [hs1_0])).trans (hmod1.1 s1 (by simp [hs1_1]))
          have ht1_3 : st3.gpr X86_REG_TMP1 = st.gpr s0 :=
            (hmod3.1 X86_REG_TMP1 (by simp [hrcx1.symm])).trans ((hmod2.1 X86_REG_TMP1 (by simp [ht01.symm])).trans h1)
          have ht0_3 : st3.gpr X86_REG_TMP0 = st.gpr X86_RCX :=
            (hmod3.1 X86_REG_TMP0 (by simp [hrcx0.symm])).trans (h2.trans hrcx1')
          let st4 := ({ st3 with rip := st3.rip + BitVec.ofNat 64 (encodeInsn (.shiftCL true ext X86_REG_TMP1)).length }).setReg X86_REG_TMP1 (evalShift64 ext (st3.gpr X86_REG_TMP1) ((st3.gpr X86_RCX).truncate 8).toNat)
          obtain ⟨st5, hex5, h5, hmod5⟩ := exec_emitMovRR64 X86_RCX X86_REG_TMP0 st4
          obtain ⟨st6, hex6, h6, hmod6⟩ := exec_emitMovRR64 d X86_REG_TMP1 st5
          have hmod4 : OnlyModifies [X86_REG_TMP1] st3 st4 :=
            ⟨fun r hr => by simp [st4, X86State.setReg, show r ≠ X86_REG_TMP1 from fun h => hr (by simp [h])], rfl⟩
          refine ⟨st6, by rw [hex1]; dsimp only [Bind.bind, Option.bind]; rw [hex2]; dsimp only [Bind.bind, Option.bind]; rw [hex3]; simp only [execInsns, execInsn]; rw [hex5]; exact hex6, ?_, ?_⟩
          · have ht1_5 : st5.gpr X86_REG_TMP1 = st4.gpr X86_REG_TMP1 := hmod5.1 X86_REG_TMP1 (by simp [hrcx1.symm])
            simp [h6, ht1_5, st4, X86State.setReg, ht1_3, h3, hs1_2, evalShift64, bv_cl_mod64]
          · refine ⟨fun r hr => ?_, by rw [hmod6.2, hmod5.2, hmod4.2, hmod3.2, hmod2.2, hmod1.2]⟩
            have hrd : r ≠ d := fun h => hr (by simp [h])
            have hrt0 : r ≠ X86_REG_TMP0 := fun h => hr (by simp [h])
            have hrt1 : r ≠ X86_REG_TMP1 := fun h => hr (by simp [h])
            by_cases hrc : r = X86_RCX
            · subst hrc; rw [hmod6.1 X86_RCX (by simp [hrd]), h5, hmod4.1 X86_REG_TMP0 (by simp [ht01]), ht0_3]
            · rw [hmod6.1 r (by simp [hrd]), hmod5.1 r (by simp [hrc]), hmod4.1 r (by simp [hrt1]),
                  hmod3.1 r (by simp [hrc]), hmod2.1 r (by simp [hrt0]), hmod1.1 r (by simp [hrt1])]

/-! ### 3. Complete Pure Op Emitter & Byte-Level Soundness (ALL 46 Non-Div Pure Ops) -/

/-- Exact predicate matching `fd_recomp_x86.c:1703-1707`: pure ops that may clobber `X86_REG_TMP0`. -/
def pureOpClobbersTmp0 : RecompOp → Bool
  | .shl64 .. | .shr64 .. | .sar64 ..
  | .shl32 .. | .shr32 .. | .sar32 ..
  | .udivi64 .. | .uremi64 ..
  | .udivi32 .. | .uremi32 ..
  | .sub64 .. | .sub32Sext .. => true
  | _ => false

/-- Exact predicate for the 46 pure ops lowered by `fd_recomp_x86_emit_pure_op`
    (excluding div/mod & fault, which are verified separately below). -/
def isNonDivPureOp : RecompOp → Bool
  | .udiv64 .. | .udivi64 .. | .urem64 .. | .uremi64 ..
  | .udiv32 .. | .udivi32 .. | .urem32 .. | .uremi32 ..
  | .fault .. => false
  | _ => true

/-- Exact mirror of `fd_recomp_x86_emit_pure_op` in `fd_recomp_x86.c:758-974`. -/
def emitPureOp (op : RecompOp) : List X86Insn :=
  match op with
  | .nop => []
  | .movi dst imm => emitMovRI64 (guestRegMap dst) imm
  | .mov dst s0 => emitMovRR64 (guestRegMap dst) (guestRegMap s0)
  | .mov32 dst s0 | .ext32u dst s0 => emitMovRR32 (guestRegMap dst) (guestRegMap s0)
  | .ext16u dst s0 => [.movzx16 (guestRegMap dst) (guestRegMap s0)]
  | .bswap16 dst s0 => [.movzx16 (guestRegMap dst) (guestRegMap s0), .rol16I (guestRegMap dst) 8#8]
  | .bswap32 dst s0 => emitMovRR32 (guestRegMap dst) (guestRegMap s0) ++ [.bswap false (guestRegMap dst)]
  | .bswap64 dst s0 => emitMovRR64 (guestRegMap dst) (guestRegMap s0) ++ [.bswap true (guestRegMap dst)]
  | .add64 dst s0 s1 =>
      let d := guestRegMap dst; let r0 := guestRegMap s0; let r1 := guestRegMap s1
      if d != r0 && d != r1 && r1 != X86_RSP then [.leaSib d r0 r1 0#2 0#32]
      else emitBinRR true .add true d r0 r1
  | .addi64 dst s0 imm =>
      let d := guestRegMap dst; let r0 := guestRegMap s0
      if d != r0 && fitsI32 imm then [.leaDisp d r0 (imm.truncate 32)]
      else emitMovRR64 d r0 ++ emitAluRI64 .add d imm
  | .sub64 dst s0 s1 => emitBinRR true .sub false (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .subi64 dst s0 imm => emitMovRR64 (guestRegMap dst) (guestRegMap s0) ++ emitAluRI64 .sub (guestRegMap dst) imm
  | .mul64 dst s0 s1 =>
      let d := guestRegMap dst; let r0 := guestRegMap s0; let r1 := guestRegMap s1
      if d == r0 then [.imulRR true d r1]
      else if d == r1 then [.imulRR true d r0]
      else emitMovRR64 d r0 ++ [.imulRR true d r1]
  | .muli64 dst s0 imm =>
      let d := guestRegMap dst; let r0 := guestRegMap s0
      if fitsI32 imm then emitImulRRI32 true d r0 (imm.truncate 32)
      else emitMovRI64 X86_REG_TMP1 imm ++ emitMovRR64 d r0 ++ [.imulRR true d X86_REG_TMP1]
  | .or64 dst s0 s1 => emitBinRR true .or true (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .ori64 dst s0 imm => emitMovRR64 (guestRegMap dst) (guestRegMap s0) ++ emitAluRI64 .or (guestRegMap dst) imm
  | .and64 dst s0 s1 => emitBinRR true .and true (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .andi64 dst s0 imm => emitMovRR64 (guestRegMap dst) (guestRegMap s0) ++ emitAluRI64 .and (guestRegMap dst) imm
  | .xor64 dst s0 s1 => emitBinRR true .xor true (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .xori64 dst s0 imm => emitMovRR64 (guestRegMap dst) (guestRegMap s0) ++ emitAluRI64 .xor (guestRegMap dst) imm
  | .shl64 dst s0 s1 => emitVarShift true .shl (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .shli64 dst s0 imm =>
      let d := guestRegMap dst; let c := (imm &&& 63#64).truncate 8
      emitMovRR64 d (guestRegMap s0) ++ (if c != 0#8 then emitShiftRI true .shl d c else [])
  | .shr64 dst s0 s1 => emitVarShift true .shr (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .shri64 dst s0 imm =>
      let d := guestRegMap dst; let c := (imm &&& 63#64).truncate 8
      emitMovRR64 d (guestRegMap s0) ++ (if c != 0#8 then emitShiftRI true .shr d c else [])
  | .sar64 dst s0 s1 => emitVarShift true .sar (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .sari64 dst s0 imm =>
      let d := guestRegMap dst; let c := (imm &&& 63#64).truncate 8
      emitMovRR64 d (guestRegMap s0) ++ (if c != 0#8 then emitShiftRI true .sar d c else [])
  | .neg64 dst s0 => emitMovRR64 (guestRegMap dst) (guestRegMap s0) ++ [.negR true (guestRegMap dst)]
  | .add32Sext dst s0 s1 =>
      emitBinRR false .add true (guestRegMap dst) (guestRegMap s0) (guestRegMap s1) ++ [.movsxd (guestRegMap dst) (guestRegMap dst)]
  | .addi32Sext dst s0 imm =>
      let d := guestRegMap dst; let r0 := guestRegMap s0
      (if d != r0 then emitMovRR32 d r0 else []) ++ emitAluRI32 false .add d imm ++ [.movsxd d d]
  | .sub32Sext dst s0 s1 =>
      emitBinRR false .sub false (guestRegMap dst) (guestRegMap s0) (guestRegMap s1) ++ [.movsxd (guestRegMap dst) (guestRegMap dst)]
  | .subi32Sext dst s0 imm =>
      let d := guestRegMap dst; let r0 := guestRegMap s0
      (if d != r0 then emitMovRR32 d r0 else []) ++ emitAluRI32 false .sub d imm ++ [.movsxd d d]
  | .mul32Sext dst s0 s1 =>
      let d := guestRegMap dst; let r0 := guestRegMap s0; let r1 := guestRegMap s1
      (if d == r0 then [.imulRR false d r1]
       else if d == r1 then [.imulRR false d r0]
       else emitMovRR32 d r0 ++ [.imulRR false d r1]) ++ [.movsxd d d]
  | .muli32Sext dst s0 imm =>
      emitImulRRI32 false (guestRegMap dst) (guestRegMap s0) imm ++ [.movsxd (guestRegMap dst) (guestRegMap dst)]
  | .or32 dst s0 s1 => emitBinRR false .or true (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .ori32 dst s0 imm =>
      let d := guestRegMap dst; let r0 := guestRegMap s0
      (if d != r0 then emitMovRR32 d r0 else []) ++ emitAluRI32 false .or d imm
  | .and32 dst s0 s1 => emitBinRR false .and true (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .andi32 dst s0 imm =>
      let d := guestRegMap dst; let r0 := guestRegMap s0
      (if d != r0 then emitMovRR32 d r0 else []) ++ emitAluRI32 false .and d imm
  | .xor32 dst s0 s1 => emitBinRR false .xor true (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .xori32 dst s0 imm =>
      let d := guestRegMap dst; let r0 := guestRegMap s0
      (if d != r0 then emitMovRR32 d r0 else []) ++ emitAluRI32 false .xor d imm
  | .shl32 dst s0 s1 => emitVarShift false .shl (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .shli32 dst s0 imm =>
      let d := guestRegMap dst; let c := (imm &&& 31#32).truncate 8
      emitMovRR32 d (guestRegMap s0) ++ (if c != 0#8 then emitShiftRI false .shl d c else [])
  | .shr32 dst s0 s1 => emitVarShift false .shr (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .shri32 dst s0 imm =>
      let d := guestRegMap dst; let c := (imm &&& 31#32).truncate 8
      emitMovRR32 d (guestRegMap s0) ++ (if c != 0#8 then emitShiftRI false .shr d c else [])
  | .sar32 dst s0 s1 => emitVarShift false .sar (guestRegMap dst) (guestRegMap s0) (guestRegMap s1)
  | .sari32 dst s0 imm =>
      let d := guestRegMap dst; let c := (imm &&& 31#32).truncate 8
      emitMovRR32 d (guestRegMap s0) ++ (if c != 0#8 then emitShiftRI false .sar d c else [])
  | .neg32 dst s0 => emitMovRR32 (guestRegMap dst) (guestRegMap s0) ++ [.negR false (guestRegMap dst)]
  | _ => []

private theorem wf_emitMovRR64 (d s : X86Reg) : ∀ i ∈ emitMovRR64 d s, i.WellFormed := by
  intro i hi; unfold emitMovRR64 at hi; split at hi <;> simp_all [X86Insn.WellFormed]
private theorem wf_emitMovRR32 (d s : X86Reg) : ∀ i ∈ emitMovRR32 d s, i.WellFormed := by
  intro i hi; simp [emitMovRR32] at hi; subst hi; trivial
private theorem wf_emitMovRI64 (d : X86Reg) (imm : BitVec 64) : ∀ i ∈ emitMovRI64 d imm, i.WellFormed := by
  intro i hi; unfold emitMovRI64 at hi
  repeat (first | (split at hi) | (simp [X86Insn.WellFormed] at hi ⊢; try (subst hi; trivial)))
private theorem wf_emitAluRI32 (w : Bool) (e : AluExt) (d : X86Reg) (imm : BitVec 32) : ∀ i ∈ emitAluRI32 w e d imm, i.WellFormed := by
  intro i hi; unfold emitAluRI32 at hi; split at hi <;> (simp at hi; subst hi; trivial)
private theorem wf_emitAluRI64 (e : AluExt) (d : X86Reg) (imm : BitVec 64) : ∀ i ∈ emitAluRI64 e d imm, i.WellFormed := by
  intro i hi; unfold emitAluRI64 at hi; split at hi
  · exact wf_emitAluRI32 _ _ _ _ i hi
  · rcases List.mem_append.mp hi with h | h
    · exact wf_emitMovRI64 _ _ i h
    · simp at h; subst h; trivial
private theorem wf_emitImulRRI32 (w : Bool) (d s : X86Reg) (imm : BitVec 32) : ∀ i ∈ emitImulRRI32 w d s imm, i.WellFormed := by
  intro i hi; unfold emitImulRRI32 at hi; split at hi <;> (simp at hi; subst hi; trivial)
private theorem wf_emitShiftRI (w : Bool) (e : ShiftExt) (d : X86Reg) (c : BitVec 8) : ∀ i ∈ emitShiftRI w e d c, i.WellFormed := by
  intro i hi; unfold emitShiftRI at hi; split at hi <;> (simp at hi; subst hi; trivial)
private theorem wf_emitBinRR (w : Bool) (e : AluExt) (ic : Bool) (d s0 s1 : X86Reg) : ∀ i ∈ emitBinRR w e ic d s0 s1, i.WellFormed := by
  intro i hi; unfold emitBinRR at hi
  repeat (first | (split at hi) | (rcases List.mem_append.mp hi with hi | hi) |
          (exact wf_emitMovRR64 _ _ i hi) | (exact wf_emitMovRR32 _ _ i hi) |
          (simp at hi; try (subst hi; trivial)))
private theorem wf_emitVarShift (w : Bool) (e : ShiftExt) (d s0 s1 : X86Reg) : ∀ i ∈ emitVarShift w e d s0 s1, i.WellFormed := by
  intro i hi; unfold emitVarShift at hi
  repeat (first | (split at hi) | (rcases List.mem_append.mp hi with hi | hi) |
          (exact wf_emitMovRR64 _ _ i hi) | (exact wf_emitMovRR32 _ _ i hi) |
          (simp at hi; try (subst hi; trivial)))

private theorem wf_list_append {a b : List X86Insn}
    (ha : ∀ i ∈ a, i.WellFormed) (hb : ∀ i ∈ b, i.WellFormed) :
    ∀ i ∈ a ++ b, i.WellFormed := fun i hi =>
  match List.mem_append.mp hi with | Or.inl h => ha i h | Or.inr h => hb i h

private theorem wf_single {x : X86Insn} (hx : x.WellFormed) : ∀ i ∈ [x], i.WellFormed :=
  fun _ h => by simp at h; subst h; exact hx

private theorem wf_nil : ∀ i ∈ ([] : List X86Insn), i.WellFormed := fun _ h => by cases h

private theorem wf_ite {c : Prop} [Decidable c] {a b : List X86Insn}
    (ha : c → ∀ i ∈ a, i.WellFormed) (hb : ¬c → ∀ i ∈ b, i.WellFormed) :
    ∀ i ∈ (if c then a else b), i.WellFormed := by
  by_cases hc : c
  · simpa [hc] using ha hc
  · simpa [hc] using hb hc

theorem emitPureOp_wellFormed (op : RecompOp) : ∀ i ∈ emitPureOp op, i.WellFormed :=
  match op with
  | .nop | .udiv64 .. | .udivi64 .. | .urem64 .. | .uremi64 ..
  | .udiv32 .. | .udivi32 .. | .urem32 .. | .uremi32 .. | .fault .. => wf_nil
  | .movi .. => wf_emitMovRI64 _ _
  | .mov .. => wf_emitMovRR64 _ _
  | .mov32 .. | .ext32u .. => wf_emitMovRR32 _ _
  | .ext16u .. => wf_single trivial
  | .bswap16 .. => by intro i hi; simp [emitPureOp] at hi; rcases hi with rfl | rfl <;> trivial
  | .bswap32 .. => wf_list_append (wf_emitMovRR32 _ _) (wf_single trivial)
  | .bswap64 .. => wf_list_append (wf_emitMovRR64 _ _) (wf_single trivial)
  | .add64 d s0 s1 => by
      unfold emitPureOp; dsimp only []
      exact wf_ite (fun _ => wf_single (guestRegMap_ne_rsp s1)) (fun _ => wf_emitBinRR _ _ _ _ _ _)
  | .addi64 .. => by
      unfold emitPureOp; dsimp only []
      exact wf_ite (fun _ => wf_single trivial) (fun _ => wf_list_append (wf_emitMovRR64 _ _) (wf_emitAluRI64 _ _ _))
  | .sub64 .. | .or64 .. | .and64 .. | .xor64 .. | .or32 .. | .and32 .. | .xor32 .. =>
      wf_emitBinRR _ _ _ _ _ _
  | .subi64 .. | .ori64 .. | .andi64 .. | .xori64 .. =>
      wf_list_append (wf_emitMovRR64 _ _) (wf_emitAluRI64 _ _ _)
  | .mul64 .. => by
      unfold emitPureOp; dsimp only []
      exact wf_ite (fun _ => wf_single trivial) (fun _ => wf_ite (fun _ => wf_single trivial) (fun _ => wf_list_append (wf_emitMovRR64 _ _) (wf_single trivial)))
  | .muli64 .. => by
      unfold emitPureOp; dsimp only []
      exact wf_ite (fun _ => wf_emitImulRRI32 _ _ _ _) (fun _ => wf_list_append (wf_list_append (wf_emitMovRI64 _ _) (wf_emitMovRR64 _ _)) (wf_single trivial))
  | .shl64 .. | .shr64 .. | .sar64 .. | .shl32 .. | .shr32 .. | .sar32 .. =>
      wf_emitVarShift _ _ _ _ _
  | .shli64 .. | .shri64 .. | .sari64 .. => by
      unfold emitPureOp; dsimp only []
      exact wf_list_append (wf_emitMovRR64 _ _) (wf_ite (fun _ => wf_emitShiftRI _ _ _ _) (fun _ => wf_nil))
  | .shli32 .. | .shri32 .. | .sari32 .. => by
      unfold emitPureOp; dsimp only []
      exact wf_list_append (wf_emitMovRR32 _ _) (wf_ite (fun _ => wf_emitShiftRI _ _ _ _) (fun _ => wf_nil))
  | .neg64 .. => wf_list_append (wf_emitMovRR64 _ _) (wf_single trivial)
  | .neg32 .. => wf_list_append (wf_emitMovRR32 _ _) (wf_single trivial)
  | .add32Sext .. | .sub32Sext .. => wf_list_append (wf_emitBinRR _ _ _ _ _ _) (wf_single trivial)
  | .addi32Sext .. | .subi32Sext .. => by
      unfold emitPureOp; dsimp only []
      exact wf_list_append (wf_list_append (wf_ite (fun _ => wf_emitMovRR32 _ _) (fun _ => wf_nil)) (wf_emitAluRI32 _ _ _ _)) (wf_single trivial)
  | .mul32Sext .. => by
      unfold emitPureOp; dsimp only []
      exact wf_list_append (wf_ite (fun _ => wf_single trivial) (fun _ => wf_ite (fun _ => wf_single trivial) (fun _ => wf_list_append (wf_emitMovRR32 _ _) (wf_single trivial)))) (wf_single trivial)
  | .muli32Sext .. => wf_list_append (wf_emitImulRRI32 _ _ _ _) (wf_single trivial)
  | .ori32 .. | .andi32 .. | .xori32 .. => by
      unfold emitPureOp; dsimp only []
      exact wf_list_append (wf_ite (fun _ => wf_emitMovRR32 _ _) (fun _ => wf_nil)) (wf_emitAluRI32 _ _ _ _)

private theorem bv_bswap32_trunc (x : BitVec 32) : zext32 ((bswap32 x).truncate 32) = bswap32 x := by
  unfold bswap32 zext32; bv_decide

private theorem bv_shift64_cnt (imm : BitVec 64) : ((imm &&& 63#64).truncate 8).toNat % 64 = imm.toNat % 64 := by
  have h1 : (imm &&& 63#64).toNat = imm.toNat % 64 := by
    have hm := Nat.and_two_pow_sub_one_eq_mod imm.toNat 6
    simpa [BitVec.toNat_and] using hm
  have h2 : ((imm &&& 63#64).truncate 8).toNat = (imm &&& 63#64).toNat % 256 := BitVec.toNat_setWidth _ _
  omega

private theorem bv_shift32_cnt (imm : BitVec 32) : ((imm &&& 31#32).truncate 8).toNat % 32 = imm.toNat % 32 := by
  have h1 : (imm &&& 31#32).toNat = imm.toNat % 32 := by
    have hm := Nat.and_two_pow_sub_one_eq_mod imm.toNat 5
    simpa [BitVec.toNat_and] using hm
  have h2 : ((imm &&& 31#32).truncate 8).toNat = (imm &&& 31#32).toNat % 256 := BitVec.toNat_setWidth _ _
  omega

private theorem bv_shift64_zero_cnt (imm : BitVec 64) (hz : (imm &&& 63#64).truncate 8 = 0#8) :
    imm.toNat % 64 = 0 := by
  have h := bv_shift64_cnt imm; rw [hz] at h; simpa using h.symm

private theorem bv_shift32_zero_cnt (imm : BitVec 32) (hz : (imm &&& 31#32).truncate 8 = 0#8) :
    imm.toNat % 32 = 0 := by
  have h := bv_shift32_cnt imm; rw [hz] at h; simpa using h.symm

private theorem bv_sar64_eq (x : BitVec 64) (n : Nat) : x.sshiftRight (n % 64) = sar64 x (BitVec.ofNat 64 (n % 64)) := by
  unfold sar64
  have hlt : n % 64 < 64 := Nat.mod_lt n (by decide)
  have hmod : (BitVec.ofNat 64 (n % 64)).toNat % 64 = n % 64 := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : n % 64 < 2 ^ 64), Nat.mod_eq_of_lt hlt]
  rw [hmod]

private theorem bv_sar32_eq (x : BitVec 32) (n : Nat) : zext32 (x.sshiftRight (n % 32)) = sar32 x (BitVec.ofNat 32 (n % 32)) := by
  unfold sar32
  have hlt : n % 32 < 32 := Nat.mod_lt n (by decide)
  have hmod : (BitVec.ofNat 32 (n % 32)).toNat % 32 = n % 32 := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : n % 32 < 2 ^ 32), Nat.mod_eq_of_lt hlt]
  rw [hmod]

/-- Helper to update `X86Sim` after executing a pure op whose x86 code writes `guestRegMap dst`
    with value `v` and only modifies `[guestRegMap dst, X86_REG_TMP1]` (or also `X86_REG_TMP0`
    when `pureOpClobbersTmp0 op = true`). -/
private theorem x86Sim_update {xst xst' : X86State} {vst : VMState} {tf : Bool}
    (hsim : X86Sim xst vst tf) (dst : RegIdx) (v : BitVec 64) (clobTmp0 : Bool)
    (hd : xst'.gpr (guestRegMap dst) = v)
    (hmod : OnlyModifies (if clobTmp0 then [guestRegMap dst, X86_REG_TMP0, X86_REG_TMP1]
                          else [guestRegMap dst, X86_REG_TMP1]) xst xst') :
    X86Sim xst' { vst with rf := vst.rf.set dst v } (tf && !clobTmp0) := by
  refine ⟨?_, hmod.2.trans hsim.ram, ?_, ?_⟩
  · intro r
    by_cases hrd : r = dst
    · subst hrd; simp [RegFile.set_eq, hd]
    · have hne : guestRegMap r ≠ guestRegMap dst := fun h => hrd (guestRegMap_injective r dst h)
      have hnot : guestRegMap r ∉ (if clobTmp0 then [guestRegMap dst, X86_REG_TMP0, X86_REG_TMP1]
                                   else [guestRegMap dst, X86_REG_TMP1]) := by
        cases clobTmp0 <;> simp [hne, guestRegMap_ne_tmp0 r, guestRegMap_ne_tmp1 r]
      dsimp only []; rw [RegFile.set_ne _ dst r v hrd, hmod.1 _ hnot, hsim.regs r]
  · have hcu : X86_REG_CU ∉ (if clobTmp0 then [guestRegMap dst, X86_REG_TMP0, X86_REG_TMP1]
                             else [guestRegMap dst, X86_REG_TMP1]) := by
      cases clobTmp0 <;> simp [(guestRegMap_ne_cu dst).symm, show X86_REG_CU ≠ X86_REG_TMP0 by decide,
                              show X86_REG_CU ≠ X86_REG_TMP1 by decide]
    rw [hmod.1 _ hcu, hsim.cu]
  · intro htf
    have ⟨htf1, hnc⟩ : tf = true ∧ clobTmp0 = false := by
      simpa [Bool.and_eq_true, Bool.not_eq_true'] using htf
    subst hnc
    have ht0 : X86_REG_TMP0 ∉ [guestRegMap dst, X86_REG_TMP1] := by
      simp [(guestRegMap_ne_tmp0 dst).symm, show X86_REG_TMP0 ≠ X86_REG_TMP1 by decide]
    rw [hmod.1 _ ht0, hsim.tmp0 htf1]

set_option maxHeartbeats 800000 in
/-- MASTER PURE-OP BYTE-LEVEL BACKEND SOUNDNESS THEOREM (ALL 46 NON-DIV PURE OPS):
    For EVERY non-div/mod pure RECOMP IR op `op`, executing the raw encoded x86_64 machine-code
    bytes `encodeInsns (emitPureOp op)` via the independent architectural decoder `execBytes`
    updates all 11 guest registers bit-for-bit identically to `evalRecompOp op`, preserves
    `CU`, `RAM`, and preserves `X86_REG_TMP0` whenever `pureOpClobbersTmp0 op = false`! -/
theorem emitPureOp_bytes_sound (op : RecompOp) (hop : isNonDivPureOp op = true)
    (xst : X86State) (vst : VMState) (tf : Bool) (hsim : X86Sim xst vst tf) :
    ∃ rf' xst',
      evalRecompOp op vst.rf = .ok rf' ∧
      execBytes (encodeInsns (emitPureOp op)) xst = some xst' ∧
      X86Sim xst' { vst with rf := rf' } (tf && !pureOpClobbersTmp0 op) ∧
      xst'.gpr X86_RSP = xst.gpr X86_RSP ∧
      xst'.gpr X86_REG_VM = xst.gpr X86_REG_VM := by
  rw [execBytes_encodeInsns _ (emitPureOp_wellFormed op)]
  have hrsp_nt : ∀ d : RegIdx, X86_RSP ≠ guestRegMap d ∧ X86_RSP ≠ X86_REG_TMP0 ∧ X86_RSP ≠ X86_REG_TMP1 :=
    fun d => ⟨(guestRegMap_ne_rsp d).symm, by decide, by decide⟩
  have hvm_nt : ∀ d : RegIdx, X86_REG_VM ≠ guestRegMap d ∧ X86_REG_VM ≠ X86_REG_TMP0 ∧ X86_REG_VM ≠ X86_REG_TMP1 :=
    fun d => ⟨(guestRegMap_ne_vm d).symm, by decide, by decide⟩
  cases op with
  | nop =>
      refine ⟨vst.rf, xst, rfl, rfl, ?_, rfl, rfl⟩
      simpa [pureOpClobbersTmp0] using hsim
  | movi d imm =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitMovRI64 (guestRegMap d) imm xst
      have hmod' := hmod.mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d imm false hd hmod',
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | mov d s0 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      rw [hsim.regs s0] at hd
      have hmod' := hmod.mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd hmod',
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | mov32 d s0 | ext32u d s0 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
      rw [hsim.regs s0] at hd
      have hmod' := hmod.mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd hmod',
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | ext16u d s0 =>
      refine ⟨_, _, rfl, by simp [emitPureOp, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hsim.regs s0]) ?_
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · simp [X86State.setReg, (hrsp_nt d).1]
      · simp [X86State.setReg, (hvm_nt d).1]
  | bswap16 d s0 =>
      refine ⟨_, _, rfl, by simp [emitPureOp, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false ?_ ?_
        · simp only [X86State.setReg_eq, hsim.regs s0, BitVec.toNat_ofNat]
          simpa [zext16] using x86_bswap16_sound (vst.rf s0)
        · exact ⟨fun r hr => by
            have hrd : r ≠ guestRegMap d := fun h => hr (by simp [h])
            simp [X86State.setReg, hrd], rfl⟩
      · simp [X86State.setReg, (hrsp_nt d).1]
      · simp [X86State.setReg, (hvm_nt d).1]
  | bswap32 d s0 =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
      refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false ?_ ?_
        · simp [X86State.setReg32, X86State.setReg, hd1, hsim.regs s0, trunc32_zext32, bv_bswap32_trunc]
        · refine OnlyModifies.mono ?_ (hmod1.trans (b := [guestRegMap d]) ?_)
          · intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind
          · exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg32_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg32_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1])]
  | bswap64 d s0 =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false ?_ ?_
        · simp [X86State.setReg, hd1, hsim.regs s0]
        · refine OnlyModifies.mono ?_ (hmod1.trans (b := [guestRegMap d]) ?_)
          · intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind
          · exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1])]
  | add64 d s0 s1 =>
      unfold emitPureOp
      by_cases hlea : ((guestRegMap d != guestRegMap s0) && (guestRegMap d != guestRegMap s1) && (guestRegMap s1 != X86_RSP)) = true
      · simp only [hlea, ↓reduceIte]
        refine ⟨_, _, rfl, by simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
        · refine x86Sim_update hsim d _ false ?_ ?_
          · simp [X86State.setReg, hsim.regs s0, hsim.regs s1, sext32]
          · exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
        · simp [X86State.setReg, (hrsp_nt d).1]
        · simp [X86State.setReg, (hvm_nt d).1]
      · simp only [hlea, Bool.false_eq_true, ↓reduceIte]
        obtain ⟨xst', hex, hd, hmod⟩ := exec_emitBinRR true .add true (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
          (by decide) (fun _ => ⟨fun a b => BitVec.add_comm a b, fun a b => BitVec.add_comm a b⟩) (guestRegMap_ne_tmp0 s1)
        simp only [↓reduceIte, evalAlu64, hsim.regs s0, hsim.regs s1] at hd hmod
        exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd (hmod.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
               hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | addi64 d s0 imm =>
      unfold emitPureOp
      by_cases hlea : ((guestRegMap d != guestRegMap s0) && fitsI32 imm) = true
      · have hsext : sext32 (imm.truncate 32) = imm := by
          simp only [Bool.and_eq_true, fitsI32, beq_iff_eq] at hlea; exact hlea.2
        simp only [hlea, ↓reduceIte]
        refine ⟨_, _, rfl, by simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
        · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hsim.regs s0, hsext]) ?_
          exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
        · simp [X86State.setReg, (hrsp_nt d).1]
        · simp [X86State.setReg, (hvm_nt d).1]
      · simp only [hlea, Bool.false_eq_true, ↓reduceIte, execInsns_append]
        obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
        obtain ⟨st2, hex2, _, hd2, _, hmod2⟩ := exec_emitAluRI64 .add (guestRegMap d) imm st1 (guestRegMap_ne_tmp1 d)
        have hval : st2.gpr (guestRegMap d) = vst.rf s0 + imm := by
          simpa [evalAlu64, hd1, hsim.regs s0] using hd2 (by decide)
        have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
        exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false hval hmod,
               hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | sub64 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitBinRR true .sub false (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun h => by cases h) (guestRegMap_ne_tmp0 s1)
      simp only [↓reduceIte, Bool.false_eq_true, evalAlu64, hsim.regs s0, hsim.regs s1] at hd hmod
      have hmod' := hmod.mono (b := [guestRegMap d, X86_REG_TMP0, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ true hd hmod',
             hmod'.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.1, (hrsp_nt d).2.2]),
             hmod'.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.1, (hvm_nt d).2.2])⟩
  | subi64 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      obtain ⟨st2, hex2, _, hd2, _, hmod2⟩ := exec_emitAluRI64 .sub (guestRegMap d) imm st1 (guestRegMap_ne_tmp1 d)
      have hval := hd2 (by decide)
      simp only [evalAlu64, hd1, hsim.regs s0] at hval
      have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false hval hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | ori64 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      obtain ⟨st2, hex2, _, hd2, _, hmod2⟩ := exec_emitAluRI64 .or (guestRegMap d) imm st1 (guestRegMap_ne_tmp1 d)
      have hval := hd2 (by decide)
      simp only [evalAlu64, hd1, hsim.regs s0] at hval
      have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false hval hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | andi64 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      obtain ⟨st2, hex2, _, hd2, _, hmod2⟩ := exec_emitAluRI64 .and (guestRegMap d) imm st1 (guestRegMap_ne_tmp1 d)
      have hval := hd2 (by decide)
      simp only [evalAlu64, hd1, hsim.regs s0] at hval
      have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false hval hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | xori64 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      obtain ⟨st2, hex2, _, hd2, _, hmod2⟩ := exec_emitAluRI64 .xor (guestRegMap d) imm st1 (guestRegMap_ne_tmp1 d)
      have hval := hd2 (by decide)
      simp only [evalAlu64, hd1, hsim.regs s0] at hval
      have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false hval hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | or64 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitBinRR true .or true (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun _ => ⟨fun a b => BitVec.or_comm a b, fun a b => BitVec.or_comm a b⟩) (guestRegMap_ne_tmp0 s1)
      simp only [↓reduceIte, evalAlu64, hsim.regs s0, hsim.regs s1] at hd hmod
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd (hmod.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | and64 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitBinRR true .and true (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun _ => ⟨fun a b => BitVec.and_comm a b, fun a b => BitVec.and_comm a b⟩) (guestRegMap_ne_tmp0 s1)
      simp only [↓reduceIte, evalAlu64, hsim.regs s0, hsim.regs s1] at hd hmod
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd (hmod.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | xor64 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitBinRR true .xor true (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun _ => ⟨fun a b => BitVec.xor_comm a b, fun a b => BitVec.xor_comm a b⟩) (guestRegMap_ne_tmp0 s1)
      simp only [↓reduceIte, evalAlu64, hsim.regs s0, hsim.regs s1] at hd hmod
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd (hmod.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | mul64 d s0 s1 =>
      unfold emitPureOp
      by_cases h0 : guestRegMap d = guestRegMap s0
      · have h0' : d = s0 := guestRegMap_injective _ _ h0; subst h0'
        refine ⟨_, _, rfl, by simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
        · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hsim.regs d, hsim.regs s1]) ?_
          exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
        · simp [X86State.setReg, (hrsp_nt d).1]
        · simp [X86State.setReg, (hvm_nt d).1]
      · by_cases h1 : guestRegMap d = guestRegMap s1
        · have h1' : d = s1 := guestRegMap_injective _ _ h1; subst h1'
          refine ⟨_, _, rfl, by simp [beq_false_of_ne h0, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
          · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hsim.regs d, hsim.regs s0, BitVec.mul_comm]) ?_
            exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
          · simp [X86State.setReg, (hrsp_nt d).1]
          · simp [X86State.setReg, (hvm_nt d).1]
        · simp only [beq_false_of_ne h0, beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte, execInsns_append]
          obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
          have hs1eq : st1.gpr (guestRegMap s1) = vst.rf s1 := (hmod1.1 _ (by simp [Ne.symm h1])).trans (hsim.regs s1)
          refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
          · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hd1, hsim.regs s0, hs1eq]) ?_
            refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) (hmod1.trans (b := [guestRegMap d]) ?_)
            exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
          · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1])]
          · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1])]
  | muli64 d s0 imm =>
      unfold emitPureOp
      by_cases h32 : fitsI32 imm = true
      · have hsext : sext32 (imm.truncate 32) = imm := by simpa [fitsI32, beq_iff_eq] using h32
        simp only [h32, ↓reduceIte]
        obtain ⟨xst', hex, hd, hmod⟩ := exec_emitImulRRI32 true (guestRegMap d) (guestRegMap s0) (imm.truncate 32) xst
        simp only [↓reduceIte, hsim.regs s0, hsext] at hd
        exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd (hmod.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
               hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
      · simp only [h32, Bool.false_eq_true, ↓reduceIte, execInsns_append]
        obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRI64 X86_REG_TMP1 imm xst
        obtain ⟨st2, hex2, hd2, hmod2⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) st1
        have hs0_1 : st1.gpr (guestRegMap s0) = vst.rf s0 := (hmod1.1 _ (by simp [guestRegMap_ne_tmp1 s0])).trans (hsim.regs s0)
        have ht1_2 : st2.gpr X86_REG_TMP1 = imm := (hmod2.1 _ (by simp [(guestRegMap_ne_tmp1 d).symm])).trans ht1
        refine ⟨_, _, rfl, by rw [hex1]; simp [hex2, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
        · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hd2, hs0_1, ht1_2]) ?_
          refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) ((hmod1.trans hmod2).trans (b := [guestRegMap d]) ?_)
          exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
        · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod2.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hrsp_nt d).2.2])]
        · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod2.1 _ (by simp [(hvm_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).2.2])]
  | shl64 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitVarShift true .shl (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (guestRegMap_ne_tmp0 d) (guestRegMap_ne_tmp1 d) (guestRegMap_ne_tmp0 s0) (guestRegMap_ne_tmp1 s0)
        (guestRegMap_ne_tmp0 s1) (guestRegMap_ne_tmp1 s1)
      simp only [↓reduceIte, evalShift64, hsim.regs s0, hsim.regs s1] at hd
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ true (by simpa [sar64] using hd) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.1, (hrsp_nt d).2.2]),
             hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.1, (hvm_nt d).2.2])⟩
  | shr64 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitVarShift true .shr (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (guestRegMap_ne_tmp0 d) (guestRegMap_ne_tmp1 d) (guestRegMap_ne_tmp0 s0) (guestRegMap_ne_tmp1 s0)
        (guestRegMap_ne_tmp0 s1) (guestRegMap_ne_tmp1 s1)
      simp only [↓reduceIte, evalShift64, hsim.regs s0, hsim.regs s1] at hd
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ true (by simpa [sar64] using hd) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.1, (hrsp_nt d).2.2]),
             hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.1, (hvm_nt d).2.2])⟩
  | sar64 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitVarShift true .sar (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (guestRegMap_ne_tmp0 d) (guestRegMap_ne_tmp1 d) (guestRegMap_ne_tmp0 s0) (guestRegMap_ne_tmp1 s0)
        (guestRegMap_ne_tmp0 s1) (guestRegMap_ne_tmp1 s1)
      simp only [↓reduceIte, evalShift64, hsim.regs s0, hsim.regs s1] at hd
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ true (by simpa [sar64] using hd) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.1, (hrsp_nt d).2.2]),
             hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.1, (hvm_nt d).2.2])⟩
  | shli64 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      by_cases hc : ((imm &&& 63#64).truncate 8 == 0#8) = true
      · have hz := bv_shift64_zero_cnt imm (by simpa [beq_iff_eq] using hc)
        have hne : ((imm &&& 63#64).truncate 8 != 0#8) = false := by simp only [bne, hc]; rfl
        simp only [hne, Bool.false_eq_true, ↓reduceIte, List.append_nil]
        have hval : st1.gpr (guestRegMap d) = vst.rf s0 <<< (imm.toNat % 64) := by
          rw [hd1, hsim.regs s0]; simp [sar64, hz]
        exact ⟨_, st1, rfl, by rw [hex1]; rfl,
               x86Sim_update hsim d _ false hval (hmod1.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
               hmod1.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).1])⟩
      · have hne : ((imm &&& 63#64).truncate 8 != 0#8) = true := by
          simp only [bne, Bool.not_eq_true']; cases h : ((imm &&& 63#64).truncate 8 == 0#8) with | false => rfl | true => exact absurd h hc
        simp only [hne, ↓reduceIte]
        obtain ⟨st2, hex2, hd2, hmod2⟩ := exec_emitShiftRI true .shl (guestRegMap d) ((imm &&& 63#64).truncate 8) st1
        simp only [↓reduceIte, evalShift64, hd1, hsim.regs s0, bv_shift64_cnt imm] at hd2
        have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
        exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (by simpa [sar64] using hd2) hmod,
               hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | shri64 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      by_cases hc : ((imm &&& 63#64).truncate 8 == 0#8) = true
      · have hz := bv_shift64_zero_cnt imm (by simpa [beq_iff_eq] using hc)
        have hne : ((imm &&& 63#64).truncate 8 != 0#8) = false := by simp only [bne, hc]; rfl
        simp only [hne, Bool.false_eq_true, ↓reduceIte, List.append_nil]
        have hval : st1.gpr (guestRegMap d) = vst.rf s0 >>> (imm.toNat % 64) := by
          rw [hd1, hsim.regs s0]; simp [sar64, hz]
        exact ⟨_, st1, rfl, by rw [hex1]; rfl,
               x86Sim_update hsim d _ false hval (hmod1.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
               hmod1.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).1])⟩
      · have hne : ((imm &&& 63#64).truncate 8 != 0#8) = true := by
          simp only [bne, Bool.not_eq_true']; cases h : ((imm &&& 63#64).truncate 8 == 0#8) with | false => rfl | true => exact absurd h hc
        simp only [hne, ↓reduceIte]
        obtain ⟨st2, hex2, hd2, hmod2⟩ := exec_emitShiftRI true .shr (guestRegMap d) ((imm &&& 63#64).truncate 8) st1
        simp only [↓reduceIte, evalShift64, hd1, hsim.regs s0, bv_shift64_cnt imm] at hd2
        have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
        exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (by simpa [sar64] using hd2) hmod,
               hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | sari64 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      by_cases hc : ((imm &&& 63#64).truncate 8 == 0#8) = true
      · have hz := bv_shift64_zero_cnt imm (by simpa [beq_iff_eq] using hc)
        have hne : ((imm &&& 63#64).truncate 8 != 0#8) = false := by simp only [bne, hc]; rfl
        simp only [hne, Bool.false_eq_true, ↓reduceIte, List.append_nil]
        have hval : st1.gpr (guestRegMap d) = sar64 (vst.rf s0) imm := by
          rw [hd1, hsim.regs s0]; simp [sar64, hz]
        exact ⟨_, st1, rfl, by rw [hex1]; rfl,
               x86Sim_update hsim d _ false hval (hmod1.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
               hmod1.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).1])⟩
      · have hne : ((imm &&& 63#64).truncate 8 != 0#8) = true := by
          simp only [bne, Bool.not_eq_true']; cases h : ((imm &&& 63#64).truncate 8 == 0#8) with | false => rfl | true => exact absurd h hc
        simp only [hne, ↓reduceIte]
        obtain ⟨st2, hex2, hd2, hmod2⟩ := exec_emitShiftRI true .sar (guestRegMap d) ((imm &&& 63#64).truncate 8) st1
        simp only [↓reduceIte, evalShift64, hd1, hsim.regs s0, bv_shift64_cnt imm] at hd2
        have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
        exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (by simpa [sar64] using hd2) hmod,
               hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | neg64 d s0 =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR64 (guestRegMap d) (guestRegMap s0) xst
      refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hd1, hsim.regs s0]) ?_
        refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) (hmod1.trans (b := [guestRegMap d]) ?_)
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1])]
  | add32Sext d s0 s1 =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitBinRR false .add true (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun _ => ⟨fun a b => BitVec.add_comm a b, fun a b => BitVec.add_comm a b⟩) (guestRegMap_ne_tmp0 s1)
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hsim.regs s0, hsim.regs s1] at hd1 hmod1
      refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hd1, trunc32_zext32]) ?_
        refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) (hmod1.trans (b := [guestRegMap d]) ?_)
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1])]
  | sub32Sext d s0 s1 =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitBinRR false .sub false (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun h => by cases h) (guestRegMap_ne_tmp0 s1)
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hsim.regs s0, hsim.regs s1] at hd1 hmod1
      refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ true (by simp [X86State.setReg, hd1, trunc32_zext32]) ?_
        refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) (hmod1.trans (b := [guestRegMap d]) ?_)
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.1])]
      · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.1])]
  | addi32Sext d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      have ⟨st1, hex1, hd1, hmod1⟩ :
          ∃ st1, execInsns (if guestRegMap d != guestRegMap s0 then emitMovRR32 (guestRegMap d) (guestRegMap s0) else []) xst = some st1 ∧
                 (st1.gpr (guestRegMap d)).truncate 32 = (vst.rf s0).truncate 32 ∧ OnlyModifies [guestRegMap d] xst st1 := by
        by_cases h : guestRegMap d = guestRegMap s0
        · have h' := guestRegMap_injective _ _ h; subst h'
          exact ⟨xst, by simp [execInsns], by simp [hsim.regs d], OnlyModifies.refl _ _⟩
        · obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
          exact ⟨st1, by simp [bne_iff_ne, h, hex1], by simp [hd1, hsim.regs s0, trunc32_zext32], hmod1⟩
      obtain ⟨st2, hex2, hres2, hmod2⟩ := exec_emitAluRI32 false .add (guestRegMap d) imm st1
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hd1] at hres2 hmod2
      refine ⟨_, _, rfl, by rw [hex1]; dsimp only [Bind.bind, Option.bind]; rw [hex2]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hres2.2.1 (by decide), trunc32_zext32]) ?_
        refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) ((hmod1.trans hmod2).trans (b := [guestRegMap d]) ?_)
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod2.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod2.1 _ (by simp [(hvm_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).1])]
  | subi32Sext d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      have ⟨st1, hex1, hd1, hmod1⟩ :
          ∃ st1, execInsns (if guestRegMap d != guestRegMap s0 then emitMovRR32 (guestRegMap d) (guestRegMap s0) else []) xst = some st1 ∧
                 (st1.gpr (guestRegMap d)).truncate 32 = (vst.rf s0).truncate 32 ∧ OnlyModifies [guestRegMap d] xst st1 := by
        by_cases h : guestRegMap d = guestRegMap s0
        · have h' := guestRegMap_injective _ _ h; subst h'
          exact ⟨xst, by simp [execInsns], by simp [hsim.regs d], OnlyModifies.refl _ _⟩
        · obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
          exact ⟨st1, by simp [bne_iff_ne, h, hex1], by simp [hd1, hsim.regs s0, trunc32_zext32], hmod1⟩
      obtain ⟨st2, hex2, hres2, hmod2⟩ := exec_emitAluRI32 false .sub (guestRegMap d) imm st1
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hd1] at hres2 hmod2
      refine ⟨_, _, rfl, by rw [hex1]; dsimp only [Bind.bind, Option.bind]; rw [hex2]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hres2.2.1 (by decide), trunc32_zext32]) ?_
        refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) ((hmod1.trans hmod2).trans (b := [guestRegMap d]) ?_)
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod2.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod2.1 _ (by simp [(hvm_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).1])]
  | mul32Sext d s0 s1 =>
      simp only [emitPureOp, execInsns_append]
      have ⟨st1, hex1, hd1, hmod1⟩ :
          ∃ st1, execInsns (if guestRegMap d == guestRegMap s0 then [.imulRR false (guestRegMap d) (guestRegMap s1)]
                            else if guestRegMap d == guestRegMap s1 then [.imulRR false (guestRegMap d) (guestRegMap s0)]
                            else emitMovRR32 (guestRegMap d) (guestRegMap s0) ++ [.imulRR false (guestRegMap d) (guestRegMap s1)]) xst = some st1 ∧
                 (st1.gpr (guestRegMap d)).truncate 32 = (vst.rf s0).truncate 32 * (vst.rf s1).truncate 32 ∧
                 OnlyModifies [guestRegMap d] xst st1 := by
        by_cases h0 : guestRegMap d = guestRegMap s0
        · have h0' := guestRegMap_injective _ _ h0; subst h0'
          refine ⟨_, by simp [execInsns, execInsn]; rfl, by simp [X86State.setReg32, X86State.setReg, hsim.regs d, hsim.regs s1, trunc32_zext32], ?_⟩
          exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
        · by_cases h1 : guestRegMap d = guestRegMap s1
          · have h1' := guestRegMap_injective _ _ h1; subst h1'
            refine ⟨_, by simp [beq_false_of_ne h0, execInsns, execInsn]; rfl,
                    by simp [X86State.setReg32, X86State.setReg, hsim.regs d, hsim.regs s0, trunc32_zext32, BitVec.mul_comm], ?_⟩
            exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
          · simp only [beq_false_of_ne h0, beq_false_of_ne h1, Bool.false_eq_true, ↓reduceIte, execInsns_append]
            obtain ⟨st0, hex0, hd0, hmod0⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
            have hs1eq : st0.gpr (guestRegMap s1) = vst.rf s1 := (hmod0.1 _ (by simp [Ne.symm h1])).trans (hsim.regs s1)
            refine ⟨_, by rw [hex0]; simp [execInsns, execInsn]; rfl,
                    by simp [X86State.setReg32, X86State.setReg, hd0, hsim.regs s0, hs1eq, trunc32_zext32], ?_⟩
            refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) (hmod0.trans (b := [guestRegMap d]) ?_)
            exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hd1]) ?_
        refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) (hmod1.trans (b := [guestRegMap d]) ?_)
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1])]
  | muli32Sext d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitImulRRI32 false (guestRegMap d) (guestRegMap s0) imm xst
      simp only [Bool.false_eq_true, ↓reduceIte, hsim.regs s0] at hd1
      refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false (by simp [X86State.setReg, hd1, trunc32_zext32]) ?_
        refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) (hmod1.trans (b := [guestRegMap d]) ?_)
        exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1])]
  | or32 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitBinRR false .or true (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun _ => ⟨fun a b => BitVec.or_comm a b, fun a b => BitVec.or_comm a b⟩) (guestRegMap_ne_tmp0 s1)
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hsim.regs s0, hsim.regs s1] at hd hmod
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd (hmod.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | and32 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitBinRR false .and true (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun _ => ⟨fun a b => BitVec.and_comm a b, fun a b => BitVec.and_comm a b⟩) (guestRegMap_ne_tmp0 s1)
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hsim.regs s0, hsim.regs s1] at hd hmod
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd (hmod.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | xor32 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitBinRR false .xor true (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (by decide) (fun _ => ⟨fun a b => BitVec.xor_comm a b, fun a b => BitVec.xor_comm a b⟩) (guestRegMap_ne_tmp0 s1)
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hsim.regs s0, hsim.regs s1] at hd hmod
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ false hd (hmod.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
             hmod.1 _ (by simp [(hrsp_nt d).1]), hmod.1 _ (by simp [(hvm_nt d).1])⟩
  | ori32 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      have ⟨st1, hex1, hd1, hmod1⟩ :
          ∃ st1, execInsns (if guestRegMap d != guestRegMap s0 then emitMovRR32 (guestRegMap d) (guestRegMap s0) else []) xst = some st1 ∧
                 (st1.gpr (guestRegMap d)).truncate 32 = (vst.rf s0).truncate 32 ∧ OnlyModifies [guestRegMap d] xst st1 := by
        by_cases h : guestRegMap d = guestRegMap s0
        · have h' := guestRegMap_injective _ _ h; subst h'
          exact ⟨xst, by simp [execInsns], by simp [hsim.regs d], OnlyModifies.refl _ _⟩
        · obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
          exact ⟨st1, by simp [bne_iff_ne, h, hex1], by simp [hd1, hsim.regs s0, trunc32_zext32], hmod1⟩
      obtain ⟨st2, hex2, hres2, hmod2⟩ := exec_emitAluRI32 false .or (guestRegMap d) imm st1
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hd1] at hres2 hmod2
      have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (hres2.2.1 (by decide)) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | andi32 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      have ⟨st1, hex1, hd1, hmod1⟩ :
          ∃ st1, execInsns (if guestRegMap d != guestRegMap s0 then emitMovRR32 (guestRegMap d) (guestRegMap s0) else []) xst = some st1 ∧
                 (st1.gpr (guestRegMap d)).truncate 32 = (vst.rf s0).truncate 32 ∧ OnlyModifies [guestRegMap d] xst st1 := by
        by_cases h : guestRegMap d = guestRegMap s0
        · have h' := guestRegMap_injective _ _ h; subst h'
          exact ⟨xst, by simp [execInsns], by simp [hsim.regs d], OnlyModifies.refl _ _⟩
        · obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
          exact ⟨st1, by simp [bne_iff_ne, h, hex1], by simp [hd1, hsim.regs s0, trunc32_zext32], hmod1⟩
      obtain ⟨st2, hex2, hres2, hmod2⟩ := exec_emitAluRI32 false .and (guestRegMap d) imm st1
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hd1] at hres2 hmod2
      have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (hres2.2.1 (by decide)) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | xori32 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      have ⟨st1, hex1, hd1, hmod1⟩ :
          ∃ st1, execInsns (if guestRegMap d != guestRegMap s0 then emitMovRR32 (guestRegMap d) (guestRegMap s0) else []) xst = some st1 ∧
                 (st1.gpr (guestRegMap d)).truncate 32 = (vst.rf s0).truncate 32 ∧ OnlyModifies [guestRegMap d] xst st1 := by
        by_cases h : guestRegMap d = guestRegMap s0
        · have h' := guestRegMap_injective _ _ h; subst h'
          exact ⟨xst, by simp [execInsns], by simp [hsim.regs d], OnlyModifies.refl _ _⟩
        · obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
          exact ⟨st1, by simp [bne_iff_ne, h, hex1], by simp [hd1, hsim.regs s0, trunc32_zext32], hmod1⟩
      obtain ⟨st2, hex2, hres2, hmod2⟩ := exec_emitAluRI32 false .xor (guestRegMap d) imm st1
      simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hd1] at hres2 hmod2
      have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
      exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (hres2.2.1 (by decide)) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | shl32 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitVarShift false .shl (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (guestRegMap_ne_tmp0 d) (guestRegMap_ne_tmp1 d) (guestRegMap_ne_tmp0 s0) (guestRegMap_ne_tmp1 s0)
        (guestRegMap_ne_tmp0 s1) (guestRegMap_ne_tmp1 s1)
      simp only [Bool.false_eq_true, ↓reduceIte, evalShift32, hsim.regs s0, hsim.regs s1] at hd
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ true (by simpa [sar32] using hd) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.1, (hrsp_nt d).2.2]),
             hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.1, (hvm_nt d).2.2])⟩
  | shr32 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitVarShift false .shr (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (guestRegMap_ne_tmp0 d) (guestRegMap_ne_tmp1 d) (guestRegMap_ne_tmp0 s0) (guestRegMap_ne_tmp1 s0)
        (guestRegMap_ne_tmp0 s1) (guestRegMap_ne_tmp1 s1)
      simp only [Bool.false_eq_true, ↓reduceIte, evalShift32, hsim.regs s0, hsim.regs s1] at hd
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ true (by simpa [sar32] using hd) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.1, (hrsp_nt d).2.2]),
             hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.1, (hvm_nt d).2.2])⟩
  | sar32 d s0 s1 =>
      obtain ⟨xst', hex, hd, hmod⟩ := exec_emitVarShift false .sar (guestRegMap d) (guestRegMap s0) (guestRegMap s1) xst
        (guestRegMap_ne_tmp0 d) (guestRegMap_ne_tmp1 d) (guestRegMap_ne_tmp0 s0) (guestRegMap_ne_tmp1 s0)
        (guestRegMap_ne_tmp0 s1) (guestRegMap_ne_tmp1 s1)
      simp only [Bool.false_eq_true, ↓reduceIte, evalShift32, hsim.regs s0, hsim.regs s1] at hd
      exact ⟨_, xst', rfl, hex, x86Sim_update hsim d _ true (by simpa [sar32] using hd) hmod,
             hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.1, (hrsp_nt d).2.2]),
             hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.1, (hvm_nt d).2.2])⟩
  | shli32 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
      by_cases hc : ((imm &&& 31#32).truncate 8 == 0#8) = true
      · have hz := bv_shift32_zero_cnt imm (by simpa [beq_iff_eq] using hc)
        have hne : ((imm &&& 31#32).truncate 8 != 0#8) = false := by simp only [bne, hc]; rfl
        simp only [hne, Bool.false_eq_true, ↓reduceIte, List.append_nil]
        have hval : st1.gpr (guestRegMap d) = zext32 ((vst.rf s0).truncate 32 <<< (imm.toNat % 32)) := by
          rw [hd1, hsim.regs s0]; simp [sar32, hz]
        exact ⟨_, st1, rfl, by rw [hex1]; rfl,
               x86Sim_update hsim d _ false hval (hmod1.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
               hmod1.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).1])⟩
      · have hne : ((imm &&& 31#32).truncate 8 != 0#8) = true := by
          simp only [bne, Bool.not_eq_true']; cases h : ((imm &&& 31#32).truncate 8 == 0#8) with | false => rfl | true => exact absurd h hc
        simp only [hne, ↓reduceIte]
        obtain ⟨st2, hex2, hd2, hmod2⟩ := exec_emitShiftRI false .shl (guestRegMap d) ((imm &&& 31#32).truncate 8) st1
        simp only [Bool.false_eq_true, ↓reduceIte, evalShift32, hd1, hsim.regs s0, trunc32_zext32, bv_shift32_cnt imm] at hd2
        have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
        exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (by simpa [sar32] using hd2) hmod,
               hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | shri32 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
      by_cases hc : ((imm &&& 31#32).truncate 8 == 0#8) = true
      · have hz := bv_shift32_zero_cnt imm (by simpa [beq_iff_eq] using hc)
        have hne : ((imm &&& 31#32).truncate 8 != 0#8) = false := by simp only [bne, hc]; rfl
        simp only [hne, Bool.false_eq_true, ↓reduceIte, List.append_nil]
        have hval : st1.gpr (guestRegMap d) = zext32 ((vst.rf s0).truncate 32 >>> (imm.toNat % 32)) := by
          rw [hd1, hsim.regs s0]; simp [sar32, hz]
        exact ⟨_, st1, rfl, by rw [hex1]; rfl,
               x86Sim_update hsim d _ false hval (hmod1.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
               hmod1.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).1])⟩
      · have hne : ((imm &&& 31#32).truncate 8 != 0#8) = true := by
          simp only [bne, Bool.not_eq_true']; cases h : ((imm &&& 31#32).truncate 8 == 0#8) with | false => rfl | true => exact absurd h hc
        simp only [hne, ↓reduceIte]
        obtain ⟨st2, hex2, hd2, hmod2⟩ := exec_emitShiftRI false .shr (guestRegMap d) ((imm &&& 31#32).truncate 8) st1
        simp only [Bool.false_eq_true, ↓reduceIte, evalShift32, hd1, hsim.regs s0, trunc32_zext32, bv_shift32_cnt imm] at hd2
        have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
        exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (by simpa [sar32] using hd2) hmod,
               hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | sari32 d s0 imm =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
      by_cases hc : ((imm &&& 31#32).truncate 8 == 0#8) = true
      · have hz := bv_shift32_zero_cnt imm (by simpa [beq_iff_eq] using hc)
        have hne : ((imm &&& 31#32).truncate 8 != 0#8) = false := by simp only [bne, hc]; rfl
        simp only [hne, Bool.false_eq_true, ↓reduceIte, List.append_nil]
        have hval : st1.gpr (guestRegMap d) = sar32 ((vst.rf s0).truncate 32) imm := by
          rw [hd1, hsim.regs s0]; simp [sar32, hz]
        exact ⟨_, st1, rfl, by rw [hex1]; rfl,
               x86Sim_update hsim d _ false hval (hmod1.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)),
               hmod1.1 _ (by simp [(hrsp_nt d).1]), hmod1.1 _ (by simp [(hvm_nt d).1])⟩
      · have hne : ((imm &&& 31#32).truncate 8 != 0#8) = true := by
          simp only [bne, Bool.not_eq_true']; cases h : ((imm &&& 31#32).truncate 8 == 0#8) with | false => rfl | true => exact absurd h hc
        simp only [hne, ↓reduceIte]
        obtain ⟨st2, hex2, hd2, hmod2⟩ := exec_emitShiftRI false .sar (guestRegMap d) ((imm &&& 31#32).truncate 8) st1
        simp only [Bool.false_eq_true, ↓reduceIte, evalShift32, hd1, hsim.regs s0, trunc32_zext32, bv_shift32_cnt imm] at hd2
        have hmod := (hmod1.trans hmod2).mono (b := [guestRegMap d, X86_REG_TMP1]) (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind)
        exact ⟨_, st2, rfl, by rw [hex1]; exact hex2, x86Sim_update hsim d _ false (by simpa [sar32] using hd2) hmod,
               hmod.1 _ (by simp [(hrsp_nt d).1, (hrsp_nt d).2.2]), hmod.1 _ (by simp [(hvm_nt d).1, (hvm_nt d).2.2])⟩
  | neg32 d s0 =>
      simp only [emitPureOp, execInsns_append]
      obtain ⟨st1, hex1, hd1, hmod1⟩ := exec_emitMovRR32 (guestRegMap d) (guestRegMap s0) xst
      refine ⟨_, _, rfl, by rw [hex1]; simp [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · refine x86Sim_update hsim d _ false (by simp [X86State.setReg32, X86State.setReg, hd1, hsim.regs s0, trunc32_zext32]) ?_
        refine OnlyModifies.mono (by intro r hr; simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hr ⊢; grind) (hmod1.trans (b := [guestRegMap d]) ?_)
        exact ⟨fun r hr => by simp [X86State.setReg32, X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
      · rw [X86State.setReg32_ne _ _ _ _ (hrsp_nt d).1, hmod1.1 _ (by simp [(hrsp_nt d).1])]
      · rw [X86State.setReg32_ne _ _ _ _ (hvm_nt d).1, hmod1.1 _ (by simp [(hvm_nt d).1])]
  | _ => simp [isNonDivPureOp] at hop

/-! ### 4. All 11 `BRCOND` BrConditions × 32/64 × Reg/Imm (RFLAGS + `Jcc` Soundness) -/

/-- Exact mirror of `recomp_cond_to_x86_cc` in `fd_recomp_x86.c:518-533`. -/
def recompCondToX86CC : BrCond → X86CC
  | .eq  => .e
  | .ne  => .ne
  | .gt  => .a
  | .ge  => .ae
  | .lt  => .b
  | .le  => .be
  | .sgt => .g
  | .sge => .ge
  | .slt => .l
  | .sle => .le
  | .jset => .ne

/-- Exact mirror of `BRCOND` comparison emission in `fd_recomp_x86.c:1545-1564`. -/
def emitBrcondCmp (cond : BrCond) (is32 isImm : Bool) (s0 s1 : RegIdx) (imm : BitVec 64) : List X86Insn :=
  let r0 := guestRegMap s0
  let r1 := guestRegMap s1
  if cond == .jset then
    if !isImm then [.testRR (!is32) r0 r1]
    else if is32 then [.testRI32 false r0 (imm.truncate 32)]
    else if fitsI32 imm then [.testRI32 true r0 (imm.truncate 32)]
    else emitMovRI64 X86_REG_TMP1 imm ++ [.testRR true r0 X86_REG_TMP1]
  else
    if !isImm then [.aluRR (!is32) .cmp r0 r1]
    else if is32 then emitAluRI32 false .cmp r0 (imm.truncate 32)
    else emitAluRI64 .cmp r0 imm

theorem emitBrcondCmp_wellFormed (cond : BrCond) (is32 isImm : Bool) (s0 s1 : RegIdx) (imm : BitVec 64) :
    ∀ i ∈ emitBrcondCmp cond is32 isImm s0 s1 imm, i.WellFormed := by
  intro i hi
  unfold emitBrcondCmp at hi
  repeat (first | (split at hi) | (rcases hi with rfl | hi) |
          simp [emitMovRI64, emitAluRI32, emitAluRI64, X86Insn.WellFormed] at hi ⊢ | trivial)

private theorem flags_sub64_cc (cond : BrCond) (hns : cond ≠ .jset) (a b : BitVec 64) :
    evalX86CC (recompCondToX86CC cond) (flagsSub64 a b) = evalCond64 cond a b := by
  cases cond with
  | jset => exact absurd rfl hns
  | _ => unfold evalX86CC recompCondToX86CC flagsSub64 evalCond64; bv_decide

private theorem flags_sub32_cc (cond : BrCond) (hns : cond ≠ .jset) (a b : BitVec 64) :
    evalX86CC (recompCondToX86CC cond) (flagsSub32 (a.truncate 32) (b.truncate 32)) = evalCond32 cond a b := by
  cases cond with
  | jset => exact absurd rfl hns
  | _ => unfold evalX86CC recompCondToX86CC flagsSub32 evalCond32; bv_decide

private theorem flags_test64_cc (a b : BitVec 64) :
    evalX86CC (recompCondToX86CC .jset) (flagsTest64 a b) = evalCond64 .jset a b := by
  unfold evalX86CC recompCondToX86CC flagsTest64 evalCond64; bv_decide

private theorem flags_test32_cc (a b : BitVec 64) :
    evalX86CC (recompCondToX86CC .jset) (flagsTest32 (a.truncate 32) (b.truncate 32)) = evalCond32 .jset a b := by
  unfold evalX86CC recompCondToX86CC flagsTest32 evalCond32; bv_decide

/-- MASTER `BRCOND` BYTE-LEVEL SOUNDNESS THEOREM:
    For ALL 11 conditions × 32/64-bit × reg/imm, executing the raw emitted x86_64 bytes of
    `emitBrcondCmp` sets RFLAGS so `evalX86CC (recompCondToX86CC cond) xst'.flags` is bit-for-bit
    identical to `evalCond64`/`evalCond32`, while preserving ALL 11 guest registers, `CU`,
    `TMP0`, `RSP`, `VM`, and `RAM`! -/
theorem emitBrcondCmp_bytes_sound (cond : BrCond) (is32 isImm : Bool) (s0 s1 : RegIdx) (imm : BitVec 64)
    (xst : X86State) (vst : VMState) (tf : Bool) (hsim : X86Sim xst vst tf) :
    ∃ xst',
      execBytes (encodeInsns (emitBrcondCmp cond is32 isImm s0 s1 imm)) xst = some xst' ∧
      evalX86CC (recompCondToX86CC cond) xst'.flags =
        (if is32 then evalCond32 cond (vst.rf s0) (if isImm then imm else vst.rf s1)
         else evalCond64 cond (vst.rf s0) (if isImm then imm else vst.rf s1)) ∧
      OnlyModifies [X86_REG_TMP1] xst xst' := by
  rw [execBytes_encodeInsns _ (emitBrcondCmp_wellFormed cond is32 isImm s0 s1 imm)]
  unfold emitBrcondCmp
  by_cases hset : cond = .jset
  · subst hset
    simp only [beq_self_eq_true, ↓reduceIte]
    cases isImm
    · cases is32
      · simp only [Bool.not_false, Bool.false_eq_true, ↓reduceIte]
        refine ⟨_, by simp only [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp only [hsim.regs s0, hsim.regs s1, flags_test64_cc]
        · exact ⟨fun _ _ => rfl, rfl⟩
      · simp only [Bool.not_false, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        refine ⟨_, by simp only [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp only [hsim.regs s0, hsim.regs s1, flags_test32_cc]
        · exact ⟨fun _ _ => rfl, rfl⟩
    · cases is32
      · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        by_cases h32 : fitsI32 imm = true
        · have hsext : sext32 (imm.truncate 32) = imm := by simpa [fitsI32, beq_iff_eq] using h32
          simp only [h32, ↓reduceIte]
          refine ⟨_, by simp only [execInsns, execInsn]; rfl, ?_, ?_⟩
          · simp only [hsim.regs s0, hsext, flags_test64_cc]
          · exact ⟨fun _ _ => rfl, rfl⟩
        · simp only [h32, Bool.false_eq_true, ↓reduceIte, execInsns_append]
          obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRI64 X86_REG_TMP1 imm xst
          have hr0 : st1.gpr (guestRegMap s0) = vst.rf s0 :=
            (hmod1.1 _ (by simp [guestRegMap_ne_tmp1 s0])).trans (hsim.regs s0)
          refine ⟨_, by rw [hex1]; dsimp only [Bind.bind, Option.bind]; simp only [execInsns, execInsn]; rfl, ?_, ?_⟩
          · simp only [hr0, ht1, flags_test64_cc]
          · exact hmod1
      · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        refine ⟨_, by simp only [execInsns, execInsn]; rfl, ?_, ?_⟩
        · simp only [hsim.regs s0, flags_test32_cc]
        · exact ⟨fun _ _ => rfl, rfl⟩
  · simp only [beq_false_of_ne hset, Bool.false_eq_true, ↓reduceIte]
    cases isImm
    · cases is32
      · simp only [Bool.not_false, Bool.false_eq_true, ↓reduceIte]
        refine ⟨_, by simp only [execInsns, execInsn, evalAlu64, beq_self_eq_true, ↓reduceIte]; rfl, ?_, ?_⟩
        · simp only [hsim.regs s0, hsim.regs s1, flags_sub64_cc cond hset]
        · exact ⟨fun _ _ => rfl, rfl⟩
      · simp only [Bool.not_false, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        refine ⟨_, by simp only [execInsns, execInsn, evalAlu32, beq_self_eq_true, ↓reduceIte]; rfl, ?_, ?_⟩
        · simp only [hsim.regs s0, hsim.regs s1, flags_sub32_cc cond hset]
        · exact ⟨fun _ _ => rfl, rfl⟩
    · cases is32
      · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        obtain ⟨xst', hex, hfl, _, _, hmod⟩ := exec_emitAluRI64 .cmp (guestRegMap s0) imm xst (guestRegMap_ne_tmp1 s0)
        refine ⟨xst', hex, by simpa [evalAlu64, hsim.regs s0, flags_sub64_cc cond hset] using congrArg (evalX86CC (recompCondToX86CC cond)) hfl,
                by simpa using hmod⟩
      · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        obtain ⟨xst', hex, hres, hmod⟩ := exec_emitAluRI32 false .cmp (guestRegMap s0) (imm.truncate 32) xst
        simp only [Bool.false_eq_true, ↓reduceIte, evalAlu32, hsim.regs s0] at hres
        refine ⟨xst', hex, by simpa [flags_sub32_cc cond hset] using congrArg (evalX86CC (recompCondToX86CC cond)) hres.1,
                hmod.mono (by simp)⟩

/-! ### 5. Hardware `UDIV/UREM` & Granlund-Montgomery Constant-Divisor Codegen -/

/-- Trampoline stack scratch slots (`fd_recomp_x86.h:46-47`) disjoint from guest RAM addresses. -/
def STK_SCRATCH0 : BitVec 32 := 32#32
def STK_SCRATCH1 : BitVec 32 := 40#32

/-- Exact mirror of hardware `UDIV/UREM` body in `fd_recomp_x86.c:1423-1434` (after zero check). -/
def emitDivModHwBody (is64 isRem : Bool) (d s0 s1 : RegIdx) : List X86Insn :=
  let rd := guestRegMap d; let r0 := guestRegMap s0; let r1 := guestRegMap s1
  [ .stMem .b8 X86_RSP STK_SCRATCH0 X86_RAX,
    .stMem .b8 X86_RSP STK_SCRATCH1 X86_RDX ] ++
  emitMovRR64 X86_REG_TMP1 r1 ++
  (if is64 then emitMovRR64 X86_RAX r0 else emitMovRR32 X86_RAX r0) ++
  [ .aluRR false .xor X86_RDX X86_RDX,
    .divR is64 X86_REG_TMP1 ] ++
  emitMovRR64 X86_REG_TMP0 (if isRem then X86_RDX else X86_RAX) ++
  [ .ldMem .b8 X86_RAX X86_RSP STK_SCRATCH0,
    .ldMem .b8 X86_RDX X86_RSP STK_SCRATCH1 ] ++
  (if is64 then emitMovRR64 rd X86_REG_TMP0 else emitMovRR32 rd X86_REG_TMP0)

theorem emitDivModHwBody_wellFormed (is64 isRem : Bool) (d s0 s1 : RegIdx) :
    ∀ i ∈ emitDivModHwBody is64 isRem d s0 s1, i.WellFormed := by
  unfold emitDivModHwBody
  refine wf_list_append (wf_list_append (wf_list_append (wf_list_append (wf_list_append (wf_list_append ?_ ?_) ?_) ?_) ?_) ?_) ?_
  · intro i hi; simp at hi; rcases hi with rfl | rfl <;> trivial
  · exact wf_emitMovRR64 _ _
  · exact wf_ite (fun _ => wf_emitMovRR64 _ _) (fun _ => wf_emitMovRR32 _ _)
  · intro i hi; simp at hi; rcases hi with rfl | rfl <;> trivial
  · exact wf_emitMovRR64 _ _
  · intro i hi; simp at hi; rcases hi with rfl | rfl <;> trivial
  · exact wf_ite (fun _ => wf_emitMovRR64 _ _) (fun _ => wf_emitMovRR32 _ _)

private theorem readBytes_writeBytes_same8 (ram : ByteMem) (addr v : BitVec 64) :
    readBytes (writeBytes ram addr .b8 v) addr .b8 = v := by
  have h : ∀ i : Nat, i < 8 →
      writeBytes ram addr .b8 v (addr + BitVec.ofNat 64 i) = (v >>> (i * 8)).truncate 8 := by
    intro i hi
    unfold writeBytes writeByte
    have h0 : addr + 0#64 = addr := by bv_decide
    match i with
    | 0 => simp [h0, show addr ≠ addr + 1#64 by bv_decide, show addr ≠ addr + 2#64 by bv_decide,
                 show addr ≠ addr + 3#64 by bv_decide, show addr ≠ addr + 4#64 by bv_decide,
                 show addr ≠ addr + 5#64 by bv_decide, show addr ≠ addr + 6#64 by bv_decide,
                 show addr ≠ addr + 7#64 by bv_decide]
    | 1 => simp [show addr + 1#64 ≠ addr + 2#64 by bv_decide, show addr + 1#64 ≠ addr + 3#64 by bv_decide,
                 show addr + 1#64 ≠ addr + 4#64 by bv_decide, show addr + 1#64 ≠ addr + 5#64 by bv_decide,
                 show addr + 1#64 ≠ addr + 6#64 by bv_decide, show addr + 1#64 ≠ addr + 7#64 by bv_decide]
    | 2 => simp [show addr + 2#64 ≠ addr + 3#64 by bv_decide, show addr + 2#64 ≠ addr + 4#64 by bv_decide,
                 show addr + 2#64 ≠ addr + 5#64 by bv_decide, show addr + 2#64 ≠ addr + 6#64 by bv_decide,
                 show addr + 2#64 ≠ addr + 7#64 by bv_decide]
    | 3 => simp [show addr + 3#64 ≠ addr + 4#64 by bv_decide, show addr + 3#64 ≠ addr + 5#64 by bv_decide,
                 show addr + 3#64 ≠ addr + 6#64 by bv_decide, show addr + 3#64 ≠ addr + 7#64 by bv_decide]
    | 4 => simp [show addr + 4#64 ≠ addr + 5#64 by bv_decide, show addr + 4#64 ≠ addr + 6#64 by bv_decide,
                 show addr + 4#64 ≠ addr + 7#64 by bv_decide]
    | 5 => simp [show addr + 5#64 ≠ addr + 6#64 by bv_decide, show addr + 5#64 ≠ addr + 7#64 by bv_decide]
    | 6 => simp [show addr + 6#64 ≠ addr + 7#64 by bv_decide]
    | 7 => simp
    | _ + 8 => omega
  unfold readBytes
  have h0 := h 0 (by decide); simp only [BitVec.add_zero] at h0
  rw [h0, h 1 (by decide), h 2 (by decide), h 3 (by decide),
      h 4 (by decide), h 5 (by decide), h 6 (by decide), h 7 (by decide)]
  bv_decide

private theorem readBytes_writeBytes_disj8 (ram : ByteMem) (a1 a2 v : BitVec 64)
    (hdisj : ∀ i j : BitVec 64, i < 8#64 → j < 8#64 → a1 + i ≠ a2 + j) :
    readBytes (writeBytes ram a2 .b8 v) a1 .b8 = readBytes ram a1 .b8 := by
  have h : ∀ i : BitVec 64, i < 8#64 → writeBytes ram a2 .b8 v (a1 + i) = ram (a1 + i) := by
    intro i hi
    unfold writeBytes writeByte
    have h0 := hdisj i 0#64 hi (by decide); simp only [BitVec.add_zero] at h0
    have h1 := hdisj i 1#64 hi (by decide)
    have h2 := hdisj i 2#64 hi (by decide)
    have h3 := hdisj i 3#64 hi (by decide)
    have h4 := hdisj i 4#64 hi (by decide)
    have h5 := hdisj i 5#64 hi (by decide)
    have h6 := hdisj i 6#64 hi (by decide)
    have h7 := hdisj i 7#64 hi (by decide)
    simp [h0, h1, h2, h3, h4, h5, h6, h7]
  unfold readBytes
  have h0 := h 0#64 (by decide); simp only [BitVec.add_zero] at h0
  rw [h0, h 1#64 (by decide), h 2#64 (by decide), h 3#64 (by decide),
      h 4#64 (by decide), h 5#64 (by decide), h 6#64 (by decide), h 7#64 (by decide)]

/-- Zero check `test s1, s1` sets `ZF = true` iff divisor is 0 (for both 64-bit and 32-bit). -/
theorem div_zero_test_sound (is64 : Bool) (s1 : RegIdx) (xst : X86State) (vst : VMState) (tf : Bool)
    (hsim : X86Sim xst vst tf) :
    ∃ xst', execBytes (encodeInsns [.testRR is64 (guestRegMap s1) (guestRegMap s1)]) xst = some xst' ∧
            evalX86CC .e xst'.flags = (if is64 then vst.rf s1 == 0#64 else (vst.rf s1).truncate 32 == 0#32) := by
  rw [execBytes_encodeInsns _ (by intro i hi; simp at hi; subst hi; trivial)]
  cases is64
  · refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_⟩
    simp [evalX86CC, flagsTest32, hsim.regs s1]
  · refine ⟨_, by simp [execInsns, execInsn]; rfl, ?_⟩
    simp [evalX86CC, flagsTest64, hsim.regs s1]

/-- HARDWARE `UDIV`/`UREM` BYTE-LEVEL SOUNDNESS (32 & 64-bit):
    When divisor is non-zero, executing the raw x86_64 bytes of `emitDivModHwBody`
    (with `RAX`/`RDX` saved/restored via `[RSP+32]` and `[RSP+40]`) never traps `#DE`,
    writes exact `a / b` or `a % b` into `guestRegMap d`, and preserves ALL other 10 guest regs! -/
theorem emitDivModHwBody_bytes_sound (is64 isRem : Bool) (d s0 s1 : RegIdx)
    (xst : X86State) (vst : VMState) (tf : Bool) (hsim : X86Sim xst vst tf)
    (hnz : if is64 then vst.rf s1 ≠ 0#64 else (vst.rf s1).truncate 32 ≠ 0#32) :
    ∃ xst',
      execBytes (encodeInsns (emitDivModHwBody is64 isRem d s0 s1)) xst = some xst' ∧
      (∀ r : RegIdx,
        xst'.gpr (guestRegMap r) =
          if r == d then
            if is64 then (if isRem then vst.rf s0 % vst.rf s1 else vst.rf s0 / vst.rf s1)
            else zext32 (if isRem then (vst.rf s0).truncate 32 % (vst.rf s1).truncate 32
                         else (vst.rf s0).truncate 32 / (vst.rf s1).truncate 32)
          else vst.rf r) ∧
      xst'.gpr X86_REG_CU = vst.cu ∧
      xst'.gpr X86_RSP = xst.gpr X86_RSP ∧
      xst'.gpr X86_REG_VM = xst.gpr X86_REG_VM := by
  rw [execBytes_encodeInsns _ (emitDivModHwBody_wellFormed is64 isRem d s0 s1)]
  unfold emitDivModHwBody
  simp only [execInsns_append]
  have hdisj : ∀ i j : BitVec 64, i < 8#64 → j < 8#64 →
      (xst.gpr X86_RSP + sext32 STK_SCRATCH0) + i ≠ (xst.gpr X86_RSP + sext32 STK_SCRATCH1) + j := by
    intro i j hi hj; unfold STK_SCRATCH0 STK_SCRATCH1 sext32; bv_decide
  -- Step 1: store RAX & RDX to scratch0 & scratch1
  let ram1 := writeBytes xst.ram (xst.gpr X86_RSP + sext32 STK_SCRATCH0) .b8 (xst.gpr X86_RAX)
  let ram2 := writeBytes ram1 (xst.gpr X86_RSP + sext32 STK_SCRATCH1) .b8 (xst.gpr X86_RDX)
  have hread0 : readBytes ram2 (xst.gpr X86_RSP + sext32 STK_SCRATCH0) .b8 = xst.gpr X86_RAX := by
    rw [readBytes_writeBytes_disj8 ram1 _ _ _ hdisj, readBytes_writeBytes_same8]
  have hread1 : readBytes ram2 (xst.gpr X86_RSP + sext32 STK_SCRATCH1) .b8 = xst.gpr X86_RDX :=
    readBytes_writeBytes_same8 ram1 _ _
  let stS : X86State := { xst with
    ram := ram2
    rip := xst.rip + BitVec.ofNat 64 (encodeInsn (.stMem .b8 X86_RSP STK_SCRATCH0 X86_RAX)).length
                   + BitVec.ofNat 64 (encodeInsn (.stMem .b8 X86_RSP STK_SCRATCH1 X86_RDX)).length }
  have hexS : execInsns [.stMem .b8 X86_RSP STK_SCRATCH0 X86_RAX, .stMem .b8 X86_RSP STK_SCRATCH1 X86_RDX] xst = some stS := by
    simp [execInsns, execInsn, stS, ram2, ram1]
  -- Step 2: TMP1 = s1, RAX = s0, RDX = 0
  obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRR64 X86_REG_TMP1 (guestRegMap s1) stS
  have hr0_1 : st1.gpr (guestRegMap s0) = vst.rf s0 := (hmod1.1 _ (by simp [guestRegMap_ne_tmp1 s0])).trans (hsim.regs s0)
  have ht1_val : st1.gpr X86_REG_TMP1 = vst.rf s1 := ht1.trans (hsim.regs s1)
  cases is64 with
  | true =>
      simp only [↓reduceIte] at hnz ⊢
      obtain ⟨st2, hex2, hrax2, hmod2⟩ := exec_emitMovRR64 X86_RAX (guestRegMap s0) st1
      have ht1_2 : st2.gpr X86_REG_TMP1 = vst.rf s1 := (hmod2.1 _ (by decide)).trans ht1_val
      have hrax2_val : st2.gpr X86_RAX = vst.rf s0 := hrax2.trans hr0_1
      have hdiv_nz : (vst.rf s1 == 0#64) = false := beq_false_of_ne hnz
      have hq_lt : (0 * 2 ^ 64 + (vst.rf s0).toNat) / (vst.rf s1).toNat < 2 ^ 64 := by
        have hpos : 0 < (vst.rf s1).toNat := by
          cases hv : (vst.rf s1).toNat with
          | zero => exact absurd (BitVec.eq_of_toNat_eq hv) hnz
          | succ _ => omega
        simp only [Nat.zero_mul, Nat.zero_add]; exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) (vst.rf s0).isLt
      have hq_eq : BitVec.ofNat 64 ((0 * 2 ^ 64 + (vst.rf s0).toNat) / (vst.rf s1).toNat) = vst.rf s0 / vst.rf s1 := by
        apply BitVec.eq_of_toNat_eq
        rw [BitVec.toNat_ofNat, BitVec.toNat_udiv, Nat.mod_eq_of_lt hq_lt, Nat.zero_mul, Nat.zero_add]
      have hr_lt : (0 * 2 ^ 64 + (vst.rf s0).toNat) % (vst.rf s1).toNat < 2 ^ 64 :=
        by simp only [Nat.zero_mul, Nat.zero_add]; exact Nat.lt_of_le_of_lt (Nat.mod_le _ _) (vst.rf s0).isLt
      have hr_eq : BitVec.ofNat 64 ((0 * 2 ^ 64 + (vst.rf s0).toNat) % (vst.rf s1).toNat) = vst.rf s0 % vst.rf s1 := by
        apply BitVec.eq_of_toNat_eq
        rw [BitVec.toNat_ofNat, BitVec.toNat_umod, Nat.mod_eq_of_lt hr_lt, Nat.zero_mul, Nat.zero_add]
      -- Step 3: xor edx, edx; div r15
      let st3 := { ({ st2 with rip := st2.rip + BitVec.ofNat 64 (encodeInsn (.aluRR false .xor X86_RDX X86_RDX)).length }).setReg32 X86_RDX ((st2.gpr X86_RDX).truncate 32 ^^^ (st2.gpr X86_RDX).truncate 32) with
                   flags := (evalAlu32 .xor ((st2.gpr X86_RDX).truncate 32) ((st2.gpr X86_RDX).truncate 32)).2 }
      have hst3_rdx : st3.gpr X86_RDX = 0#64 := by simp [st3, X86State.setReg32, X86State.setReg, zext32]
      have hst3_rax : st3.gpr X86_RAX = vst.rf s0 := by simp [st3, X86State.setReg32, X86State.setReg, show X86_RAX ≠ X86_RDX by decide, hrax2_val]
      have hst3_t1 : st3.gpr X86_REG_TMP1 = vst.rf s1 := by simp [st3, X86State.setReg32, X86State.setReg, show X86_REG_TMP1 ≠ X86_RDX by decide, ht1_2]
      let st4 := (({ st3 with rip := st3.rip + BitVec.ofNat 64 (encodeInsn (.divR true X86_REG_TMP1)).length }).setReg X86_RAX (vst.rf s0 / vst.rf s1)).setReg X86_RDX (vst.rf s0 % vst.rf s1)
      have hex34 : execInsns [.aluRR false .xor X86_RDX X86_RDX, .divR true X86_REG_TMP1] st2 = some st4 := by
        simp only [execInsns, execInsn, evalAlu32, show (AluExt.xor == AluExt.cmp) = false by decide, Bool.false_eq_true, ↓reduceIte]
        change (match execInsn (.divR true X86_REG_TMP1) st3 with | some s => some s | none => none) = some st4
        simp only [execInsn, hst3_t1, hdiv_nz, Bool.false_eq_true, ↓reduceIte, hst3_rdx, hst3_rax, BitVec.toNat_zero,
                   Nat.not_le.mpr hq_lt, hq_eq, hr_eq]
        rfl
      obtain ⟨st5, hex5, ht0_5, hmod5⟩ := exec_emitMovRR64 X86_REG_TMP0 (if isRem then X86_RDX else X86_RAX) st4
      have ht0_val : st5.gpr X86_REG_TMP0 = if isRem then vst.rf s0 % vst.rf s1 else vst.rf s0 / vst.rf s1 := by
        rw [ht0_5]; cases isRem <;> simp [st4, X86State.setReg, show X86_RAX ≠ X86_RDX by decide]
      have hmod12345 : OnlyModifies [X86_REG_TMP1, X86_RAX, X86_RDX, X86_REG_TMP0] stS st5 := by
        refine ⟨fun r hr => ?_, by rw [hmod5.2]; exact hmod2.2.trans hmod1.2⟩
        have h1 : r ≠ X86_REG_TMP1 := fun h => hr (by simp [h])
        have h2 : r ≠ X86_RAX := fun h => hr (by simp [h])
        have h3 : r ≠ X86_RDX := fun h => hr (by simp [h])
        have h4 : r ≠ X86_REG_TMP0 := fun h => hr (by simp [h])
        rw [hmod5.1 r (by simp [h4])]
        simp only [st4, st3, X86State.setReg, X86State.setReg32, beq_false_of_ne h3, beq_false_of_ne h2, Bool.false_eq_true, ↓reduceIte]
        rw [hmod2.1 r (by simp [h2]), hmod1.1 r (by simp [h1])]
      have hrsp5 : st5.gpr X86_RSP = xst.gpr X86_RSP := hmod12345.1 X86_RSP (by decide)
      have hram5 : st5.ram = ram2 := hmod12345.2
      let st6 := (({ st5 with rip := st5.rip + BitVec.ofNat 64 (encodeInsn (.ldMem .b8 X86_RAX X86_RSP STK_SCRATCH0)).length }).setReg X86_RAX (xst.gpr X86_RAX))
      let st7 := (({ st6 with rip := st6.rip + BitVec.ofNat 64 (encodeInsn (.ldMem .b8 X86_RDX X86_RSP STK_SCRATCH1)).length }).setReg X86_RDX (xst.gpr X86_RDX))
      have hex67 : execInsns [.ldMem .b8 X86_RAX X86_RSP STK_SCRATCH0, .ldMem .b8 X86_RDX X86_RSP STK_SCRATCH1] st5 = some st7 := by
        simp [execInsns, execInsn, st6, st7, hrsp5, hram5, hread0, hread1, X86State.setReg, show X86_RSP ≠ X86_RAX by decide]
      obtain ⟨st8, hex8, hd8, hmod8⟩ := exec_emitMovRR64 (guestRegMap d) X86_REG_TMP0 st7
      refine ⟨st8, by rw [hexS]; simp [hex1, hex2, hex34, hex5, hex67, hex8], ?_, ?_, ?_, ?_⟩
      · intro r
        by_cases hrd : r = d
        · subst hrd
          simp only [beq_self_eq_true, ↓reduceIte]
          rw [hd8]
          simp [st7, st6, X86State.setReg, show X86_REG_TMP0 ≠ X86_RDX by decide, show X86_REG_TMP0 ≠ X86_RAX by decide, ht0_val]
        · have hne : guestRegMap r ≠ guestRegMap d := fun h => hrd (guestRegMap_injective _ _ h)
          rw [beq_false_of_ne hrd]; simp only [Bool.false_eq_true, ↓reduceIte]
          rw [hmod8.1 _ (by simp [hne])]
          by_cases hrax : guestRegMap r = X86_RAX
          · rw [hrax]; simp [st7, st6, X86State.setReg, show X86_RAX ≠ X86_RDX by decide]; rw [← hrax, hsim.regs r]
          · by_cases hrdx : guestRegMap r = X86_RDX
            · rw [hrdx]; simp [st7, X86State.setReg]; rw [← hrdx, hsim.regs r]
            · simp only [st7, st6, X86State.setReg, beq_false_of_ne hrdx, beq_false_of_ne hrax, Bool.false_eq_true, ↓reduceIte]
              rw [hmod12345.1 _ (by simp [guestRegMap_ne_tmp1 r, hrax, hrdx, guestRegMap_ne_tmp0 r]), hsim.regs r]
      · rw [hmod8.1 _ (by simp [(guestRegMap_ne_cu d).symm])]
        simp only [st7, st6, X86State.setReg, show X86_REG_CU ≠ X86_RDX by decide, show X86_REG_CU ≠ X86_RAX by decide, Bool.false_eq_true, ↓reduceIte]
        exact (hmod12345.1 X86_REG_CU (by decide)).trans hsim.cu
      · rw [hmod8.1 _ (by simp [(guestRegMap_ne_rsp d).symm])]
        simp only [st7, st6, X86State.setReg, show X86_RSP ≠ X86_RDX by decide, show X86_RSP ≠ X86_RAX by decide, Bool.false_eq_true, ↓reduceIte]
        exact hrsp5
      · rw [hmod8.1 _ (by simp [(guestRegMap_ne_vm d).symm])]
        simp only [st7, st6, X86State.setReg, show X86_REG_VM ≠ X86_RDX by decide, show X86_REG_VM ≠ X86_RAX by decide, Bool.false_eq_true, ↓reduceIte]
        exact hmod12345.1 X86_REG_VM (by decide)
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hnz ⊢
      obtain ⟨st2, hex2, hrax2, hmod2⟩ := exec_emitMovRR32 X86_RAX (guestRegMap s0) st1
      have ht1_2 : st2.gpr X86_REG_TMP1 = vst.rf s1 := (hmod2.1 _ (by decide)).trans ht1_val
      have hrax2_val : (st2.gpr X86_RAX).truncate 32 = (vst.rf s0).truncate 32 := by rw [hrax2, hr0_1, trunc32_zext32]
      have hdiv_nz : ((vst.rf s1).truncate 32 == 0#32) = false := beq_false_of_ne hnz
      have hq_lt : (0 * 2 ^ 32 + ((vst.rf s0).truncate 32).toNat) / ((vst.rf s1).truncate 32).toNat < 2 ^ 32 := by
        have hpos : 0 < ((vst.rf s1).truncate 32).toNat := by
          cases hv : ((vst.rf s1).truncate 32).toNat with
          | zero => exact absurd (BitVec.eq_of_toNat_eq hv) hnz
          | succ _ => omega
        simp only [Nat.zero_mul, Nat.zero_add]; exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) ((vst.rf s0).truncate 32).isLt
      have hq_eq : BitVec.ofNat 32 ((0 * 2 ^ 32 + ((vst.rf s0).truncate 32).toNat) / ((vst.rf s1).truncate 32).toNat) =
          (vst.rf s0).truncate 32 / (vst.rf s1).truncate 32 := by
        apply BitVec.eq_of_toNat_eq
        rw [BitVec.toNat_ofNat, BitVec.toNat_udiv, Nat.mod_eq_of_lt hq_lt, Nat.zero_mul, Nat.zero_add]
      have hr_lt : (0 * 2 ^ 32 + ((vst.rf s0).truncate 32).toNat) % ((vst.rf s1).truncate 32).toNat < 2 ^ 32 :=
        by simp only [Nat.zero_mul, Nat.zero_add]; exact Nat.lt_of_le_of_lt (Nat.mod_le _ _) ((vst.rf s0).truncate 32).isLt
      have hr_eq : BitVec.ofNat 32 ((0 * 2 ^ 32 + ((vst.rf s0).truncate 32).toNat) % ((vst.rf s1).truncate 32).toNat) =
          (vst.rf s0).truncate 32 % (vst.rf s1).truncate 32 := by
        apply BitVec.eq_of_toNat_eq
        rw [BitVec.toNat_ofNat, BitVec.toNat_umod, Nat.mod_eq_of_lt hr_lt, Nat.zero_mul, Nat.zero_add]
      let st3 := { ({ st2 with rip := st2.rip + BitVec.ofNat 64 (encodeInsn (.aluRR false .xor X86_RDX X86_RDX)).length }).setReg32 X86_RDX ((st2.gpr X86_RDX).truncate 32 ^^^ (st2.gpr X86_RDX).truncate 32) with
                   flags := (evalAlu32 .xor ((st2.gpr X86_RDX).truncate 32) ((st2.gpr X86_RDX).truncate 32)).2 }
      have hst3_rdx : (st3.gpr X86_RDX).truncate 32 = 0#32 := by simp [st3, X86State.setReg32, X86State.setReg, zext32]
      have hst3_rax : (st3.gpr X86_RAX).truncate 32 = (vst.rf s0).truncate 32 := by
        simp [st3, X86State.setReg32, X86State.setReg, show X86_RAX ≠ X86_RDX by decide, hrax2_val]
      have hst3_t1 : st3.gpr X86_REG_TMP1 = vst.rf s1 := by
        simp [st3, X86State.setReg32, X86State.setReg, show X86_REG_TMP1 ≠ X86_RDX by decide, ht1_2]
      let st4 := (({ st3 with rip := st3.rip + BitVec.ofNat 64 (encodeInsn (.divR false X86_REG_TMP1)).length }).setReg32 X86_RAX ((vst.rf s0).truncate 32 / (vst.rf s1).truncate 32)).setReg32 X86_RDX ((vst.rf s0).truncate 32 % (vst.rf s1).truncate 32)
      have hex34 : execInsns [.aluRR false .xor X86_RDX X86_RDX, .divR false X86_REG_TMP1] st2 = some st4 := by
        simp only [execInsns, execInsn, evalAlu32, show (AluExt.xor == AluExt.cmp) = false by decide, Bool.false_eq_true, ↓reduceIte]
        change (match execInsn (.divR false X86_REG_TMP1) st3 with | some s => some s | none => none) = some st4
        simp only [execInsn, hst3_t1, hdiv_nz, Bool.false_eq_true, ↓reduceIte, hst3_rdx, hst3_rax, BitVec.toNat_zero,
                   Nat.not_le.mpr hq_lt, hq_eq, hr_eq]
        rfl
      obtain ⟨st5, hex5, ht0_5, hmod5⟩ := exec_emitMovRR64 X86_REG_TMP0 (if isRem then X86_RDX else X86_RAX) st4
      have ht0_val : (st5.gpr X86_REG_TMP0).truncate 32 =
          if isRem then (vst.rf s0).truncate 32 % (vst.rf s1).truncate 32
          else (vst.rf s0).truncate 32 / (vst.rf s1).truncate 32 := by
        rw [ht0_5]; cases isRem <;> simp [st4, X86State.setReg32, X86State.setReg, show X86_RAX ≠ X86_RDX by decide, trunc32_zext32]
      have hmod12345 : OnlyModifies [X86_REG_TMP1, X86_RAX, X86_RDX, X86_REG_TMP0] stS st5 := by
        refine ⟨fun r hr => ?_, by rw [hmod5.2]; exact hmod2.2.trans hmod1.2⟩
        have h1 : r ≠ X86_REG_TMP1 := fun h => hr (by simp [h])
        have h2 : r ≠ X86_RAX := fun h => hr (by simp [h])
        have h3 : r ≠ X86_RDX := fun h => hr (by simp [h])
        have h4 : r ≠ X86_REG_TMP0 := fun h => hr (by simp [h])
        rw [hmod5.1 r (by simp [h4])]
        simp only [st4, st3, X86State.setReg, X86State.setReg32, beq_false_of_ne h3, beq_false_of_ne h2, Bool.false_eq_true, ↓reduceIte]
        rw [hmod2.1 r (by simp [h2]), hmod1.1 r (by simp [h1])]
      have hrsp5 : st5.gpr X86_RSP = xst.gpr X86_RSP := hmod12345.1 X86_RSP (by decide)
      have hram5 : st5.ram = ram2 := hmod12345.2
      let st6 := (({ st5 with rip := st5.rip + BitVec.ofNat 64 (encodeInsn (.ldMem .b8 X86_RAX X86_RSP STK_SCRATCH0)).length }).setReg X86_RAX (xst.gpr X86_RAX))
      let st7 := (({ st6 with rip := st6.rip + BitVec.ofNat 64 (encodeInsn (.ldMem .b8 X86_RDX X86_RSP STK_SCRATCH1)).length }).setReg X86_RDX (xst.gpr X86_RDX))
      have hex67 : execInsns [.ldMem .b8 X86_RAX X86_RSP STK_SCRATCH0, .ldMem .b8 X86_RDX X86_RSP STK_SCRATCH1] st5 = some st7 := by
        simp [execInsns, execInsn, st6, st7, hrsp5, hram5, hread0, hread1, X86State.setReg, show X86_RSP ≠ X86_RAX by decide]
      obtain ⟨st8, hex8, hd8, hmod8⟩ := exec_emitMovRR32 (guestRegMap d) X86_REG_TMP0 st7
      refine ⟨st8, by rw [hexS]; simp [hex1, hex2, hex34, hex5, hex67, hex8], ?_, ?_, ?_, ?_⟩
      · intro r
        by_cases hrd : r = d
        · subst hrd
          simp only [beq_self_eq_true, ↓reduceIte]
          rw [hd8]
          simp [st7, st6, X86State.setReg, show X86_REG_TMP0 ≠ X86_RDX by decide, show X86_REG_TMP0 ≠ X86_RAX by decide, ht0_val]
        · have hne : guestRegMap r ≠ guestRegMap d := fun h => hrd (guestRegMap_injective _ _ h)
          rw [beq_false_of_ne hrd]; simp only [Bool.false_eq_true, ↓reduceIte]
          rw [hmod8.1 _ (by simp [hne])]
          by_cases hrax : guestRegMap r = X86_RAX
          · rw [hrax]; simp [st7, st6, X86State.setReg, show X86_RAX ≠ X86_RDX by decide]; rw [← hrax, hsim.regs r]
          · by_cases hrdx : guestRegMap r = X86_RDX
            · rw [hrdx]; simp [st7, X86State.setReg]; rw [← hrdx, hsim.regs r]
            · simp only [st7, st6, X86State.setReg, beq_false_of_ne hrdx, beq_false_of_ne hrax, Bool.false_eq_true, ↓reduceIte]
              rw [hmod12345.1 _ (by simp [guestRegMap_ne_tmp1 r, hrax, hrdx, guestRegMap_ne_tmp0 r]), hsim.regs r]
      · rw [hmod8.1 _ (by simp [(guestRegMap_ne_cu d).symm])]
        simp only [st7, st6, X86State.setReg, show X86_REG_CU ≠ X86_RDX by decide, show X86_REG_CU ≠ X86_RAX by decide, Bool.false_eq_true, ↓reduceIte]
        exact (hmod12345.1 X86_REG_CU (by decide)).trans hsim.cu
      · rw [hmod8.1 _ (by simp [(guestRegMap_ne_rsp d).symm])]
        simp only [st7, st6, X86State.setReg, show X86_RSP ≠ X86_RDX by decide, show X86_RSP ≠ X86_RAX by decide, Bool.false_eq_true, ↓reduceIte]
        exact hrsp5
      · rw [hmod8.1 _ (by simp [(guestRegMap_ne_vm d).symm])]
        simp only [st7, st6, X86State.setReg, show X86_REG_VM ≠ X86_RDX by decide, show X86_REG_VM ≠ X86_RAX by decide, Bool.false_eq_true, ↓reduceIte]
        exact hmod12345.1 X86_REG_VM (by decide)

/-- Granlund-Montgomery Remainder Identity (`n - (n / d) * d = n % d`) for 32-bit and 64-bit,
    used directly by `emit_udiv_urem_imm32` (`fd_recomp_x86.c:697-698`) and
    `emit_udiv_urem_imm64` (`fd_recomp_x86.c:741-747`). -/
theorem urem32_from_udiv (n d : BitVec 32) (hd : d ≠ 0#32) :
    n - (n / d) * d = n % d := by
  apply BitVec.eq_of_toNat_eq
  have hpos : 0 < d.toNat := by
    cases hv : d.toNat with
    | zero => exact absurd (BitVec.eq_of_toNat_eq hv) hd
    | succ _ => omega
  have hdm : d.toNat * (n.toNat / d.toNat) + n.toNat % d.toNat = n.toNat := Nat.div_add_mod n.toNat d.toNat
  have hle : (n.toNat / d.toNat) * d.toNat ≤ n.toNat := by rw [Nat.mul_comm]; omega
  have hlt_n : n.toNat < 2 ^ 32 := n.isLt
  have hmul : ((n / d) * d).toNat = (n.toNat / d.toNat) * d.toNat := by
    simp [BitVec.toNat_mul, BitVec.toNat_udiv, Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt hle hlt_n)]
  have hsub : (n - (n / d) * d).toNat = n.toNat - (n.toNat / d.toNat) * d.toNat := by
    rw [BitVec.toNat_sub, hmul]
    have hrew : 2 ^ 32 - (n.toNat / d.toNat) * d.toNat + n.toNat =
        (n.toNat - (n.toNat / d.toNat) * d.toNat) + 2 ^ 32 := by omega
    rw [hrew, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
  rw [Nat.mul_comm] at hdm
  rw [hsub, BitVec.toNat_umod]; omega

theorem urem64_from_udiv (n d : BitVec 64) (hd : d ≠ 0#64) :
    n - (n / d) * d = n % d := by
  apply BitVec.eq_of_toNat_eq
  have hpos : 0 < d.toNat := by
    cases hv : d.toNat with
    | zero => exact absurd (BitVec.eq_of_toNat_eq hv) hd
    | succ _ => omega
  have hdm : d.toNat * (n.toNat / d.toNat) + n.toNat % d.toNat = n.toNat := Nat.div_add_mod n.toNat d.toNat
  have hle : (n.toNat / d.toNat) * d.toNat ≤ n.toNat := by rw [Nat.mul_comm]; omega
  have hlt_n : n.toNat < 2 ^ 64 := n.isLt
  have hmul : ((n / d) * d).toNat = (n.toNat / d.toNat) * d.toNat := by
    simp [BitVec.toNat_mul, BitVec.toNat_udiv, Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt hle hlt_n)]
  have hsub : (n - (n / d) * d).toNat = n.toNat - (n.toNat / d.toNat) * d.toNat := by
    rw [BitVec.toNat_sub, hmul]
    have hrew : 2 ^ 64 - (n.toNat / d.toNat) * d.toNat + n.toNat =
        (n.toNat - (n.toNat / d.toNat) * d.toNat) + 2 ^ 64 := by omega
    rw [hrew, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
  rw [Nat.mul_comm] at hdm
  rw [hsub, BitVec.toNat_umod]; omega

/-- Cavagnino 32-bit overflow-free average identity (`emit_udiv_urem_imm32` lines 687-690). -/
theorem cavagnino_avg32_sound (n t : BitVec 32) (hle : t ≤ n) :
    ((((n - t) >>> 1) + t).zeroExtend 33) =
      ((n.zeroExtend 33 + t.zeroExtend 33) >>> 1) := by
  bv_decide

/-- Complete Granlund-Montgomery + Cavagnino Add-1 64-bit Quotient Theorem:
    Composes `granlund_montgomery_sound` + `cavagnino_avg64_sound` directly to prove
    the exact x86 formula `(((n - hi64(n*mul)) >>> 1) + hi64(n*mul)) >>> shift = n / d`
    when `mul = M - 2^64` and `2^(64 + shift + 1) ≤ M * d ≤ 2^(64 + shift + 1) + 2^(shift + 1)`! -/
theorem emit_udiv64_magic_add1_sound (n d mul : BitVec 64) (sh : Nat)
    (hsh : sh < 64) (hd : 0 < d.toNat)
    (hlo : 2 ^ (64 + sh + 1) ≤ (mul.toNat + 2 ^ 64) * d.toNat)
    (hhi : (mul.toNat + 2 ^ 64) * d.toNat ≤ 2 ^ (64 + sh + 1) + 2 ^ (sh + 1)) :
    let prod : BitVec 128 := n.zeroExtend 128 * mul.zeroExtend 128
    let t : BitVec 64 := (prod >>> 64).truncate 64
    ((((n - t) >>> 1) + t) >>> sh) = n / d := by
  dsimp only []
  have ht_nat : (((n.zeroExtend 128 * mul.zeroExtend 128) >>> 64).truncate 64).toNat =
      (n.toNat * mul.toNat) / 2 ^ 64 := by
    have hprod : (n.zeroExtend 128 * mul.zeroExtend 128).toNat = n.toNat * mul.toNat := by
      have hn : n.toNat < 2 ^ 64 := n.isLt
      have hm : mul.toNat < 2 ^ 64 := mul.isLt
      have hlt : n.toNat * mul.toNat < 2 ^ 128 := by
        calc n.toNat * mul.toNat < 2 ^ 64 * 2 ^ 64 := Nat.mul_lt_mul_of_lt_of_lt hn hm
          _ = 2 ^ 128 := by decide
      rw [BitVec.toNat_mul, BitVec.toNat_setWidth, BitVec.toNat_setWidth,
          Nat.mod_eq_of_lt (by omega : n.toNat < 2 ^ 128),
          Nat.mod_eq_of_lt (by omega : mul.toNat < 2 ^ 128),
          Nat.mod_eq_of_lt hlt]
    have hshr : ((n.zeroExtend 128 * mul.zeroExtend 128) >>> 64).toNat = (n.toNat * mul.toNat) / 2 ^ 64 := by
      rw [BitVec.toNat_ushiftRight, hprod, Nat.shiftRight_eq_div_pow]
    have hlt64 : (n.toNat * mul.toNat) / 2 ^ 64 < 2 ^ 64 := by
      have hn : n.toNat < 2 ^ 64 := n.isLt
      have hm : mul.toNat < 2 ^ 64 := mul.isLt
      have hlt : n.toNat * mul.toNat < 2 ^ 64 * 2 ^ 64 := Nat.mul_lt_mul_of_lt_of_lt hn hm
      exact (Nat.div_lt_iff_lt_mul (by decide)).mpr hlt
    rw [BitVec.toNat_setWidth, hshr, Nat.mod_eq_of_lt hlt64]
  let t : BitVec 64 := ((n.zeroExtend 128 * mul.zeroExtend 128) >>> 64).truncate 64
  have htle : t ≤ n := by
    rw [BitVec.le_def, ht_nat]
    have hm : mul.toNat < 2 ^ 64 := mul.isLt
    have : n.toNat * mul.toNat ≤ n.toNat * 2 ^ 64 := Nat.mul_le_mul_left _ (Nat.le_of_lt hm)
    exact (Nat.div_le_iff_le_mul_add_pred (by decide)).mpr (by omega)
  have havg := congrArg BitVec.toNat (cavagnino_avg64_sound n t htle)
  have havg_nat : (((n - t) >>> 1) + t).toNat = (n.toNat + t.toNat) / 2 := by
    have hsum_lt : n.toNat + t.toNat < 2 ^ 65 := by
      have := n.isLt; have := t.isLt; omega
    have hres_lt : (((n - t) >>> 1) + t).toNat < 2 ^ 65 := Nat.lt_trans (((n - t) >>> 1) + t).isLt (by decide)
    have hn_lt65 : n.toNat < 2 ^ 65 := Nat.lt_trans n.isLt (by decide)
    have ht_lt65 : t.toNat < 2 ^ 65 := Nat.lt_trans t.isLt (by decide)
    have h1 : ((((n - t) >>> 1) + t).zeroExtend 65).toNat = (((n - t) >>> 1) + t).toNat := by
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt hres_lt]
    have h2 : ((n.zeroExtend 65 + t.zeroExtend 65) >>> 1).toNat = (n.toNat + t.toNat) / 2 := by
      rw [BitVec.toNat_ushiftRight, BitVec.toNat_add, BitVec.toNat_setWidth, BitVec.toNat_setWidth,
          Nat.mod_eq_of_lt hn_lt65, Nat.mod_eq_of_lt ht_lt65, Nat.mod_eq_of_lt hsum_lt,
          Nat.shiftRight_eq_div_pow, Nat.pow_one]
    exact h1.symm.trans (havg.trans h2)
  have hgm := granlund_montgomery_sound 64 d.toNat (mul.toNat + 2 ^ 64) (64 + sh + 1) n.toNat
    hd (by omega) n.isLt hlo (by simpa [show 64 + sh + 1 - 64 = sh + 1 by omega] using hhi)
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, havg_nat, ht_nat, BitVec.toNat_udiv, ← hgm]
  have hpow : 2 ^ (64 + sh + 1) = 2 ^ 64 * 2 * 2 ^ sh := by
    rw [Nat.pow_add, Nat.pow_add, Nat.pow_one, Nat.mul_assoc, Nat.mul_comm (2 ^ sh) 2, ← Nat.mul_assoc]
  have hsplit : n.toNat * (mul.toNat + 2 ^ 64) = n.toNat * mul.toNat + n.toNat * 2 ^ 64 :=
    Nat.mul_add _ _ _
  rw [hsplit, hpow, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul,
      Nat.add_mul_div_right _ _ (by decide), Nat.add_comm]

/-! ### 6. `STACK_FAST` LD/ST/STI, Inline MMU Bounds, `CALL_REG`, CU Check & `patchRel32` -/

def fitsI32Int (off : Int) : Bool :=
  decide (-(2 ^ 31 : Int) ≤ off ∧ off < 2 ^ 31)

private theorem bv_sext32_ofInt (off : Int) (h : fitsI32Int off = true) :
    sext32 (BitVec.ofInt 32 off) = BitVec.ofInt 64 off := by
  have ⟨hlo, hhi⟩ : -(2 ^ 31 : Int) ≤ off ∧ off < 2 ^ 31 := by simpa [fitsI32Int] using h
  unfold sext32
  apply BitVec.eq_of_toInt_eq
  rw [BitVec.toInt_signExtend, BitVec.toInt_ofInt, BitVec.toInt_ofInt]
  have h1 : off.bmod (2 ^ 32) = off := Int.bmod_eq_of_le_mul_two (by omega) (by omega)
  have h2 : off.bmod (2 ^ 64) = off := Int.bmod_eq_of_le_mul_two (by omega) (by omega)
  simp [h1, h2]

/-- Exact mirror of `STACK_FAST` load/store emission in `fd_recomp_x86.c:1452-1464`. -/
def emitStackFastLd (sz : MemSz) (d : RegIdx) (off : BitVec 32) : List X86Insn :=
  [.ldMem sz (guestRegMap d) X86_REG_TMP0 off]

def emitStackFastSt (sz : MemSz) (s : RegIdx) (off : BitVec 32) : List X86Insn :=
  [.stMem sz X86_REG_TMP0 off (guestRegMap s)]

def emitStackFastSti (sz : MemSz) (off : BitVec 32) (imm : BitVec 64) : List X86Insn :=
  match sz with
  | .b1 => [.stImm .b1 X86_REG_TMP0 off ((imm.truncate 8).zeroExtend 32)]
  | .b2 => [.stImm .b2 X86_REG_TMP0 off ((imm.truncate 16).zeroExtend 32)]
  | .b4 => [.stImm .b4 X86_REG_TMP0 off (imm.truncate 32)]
  | .b8 =>
      if fitsI32 imm then [.stImm .b8 X86_REG_TMP0 off (imm.truncate 32)]
      else emitMovRI64 X86_REG_TMP1 imm ++ [.stMem .b8 X86_REG_TMP0 off X86_REG_TMP1]

private theorem wf_emitStackFastSti (sz : MemSz) (off : BitVec 32) (imm : BitVec 64) :
    ∀ i ∈ emitStackFastSti sz off imm, i.WellFormed := by
  cases sz with
  | b1 => exact wf_single (by unfold X86Insn.WellFormed; bv_decide)
  | b2 => exact wf_single (by unfold X86Insn.WellFormed; bv_decide)
  | b4 => exact wf_single trivial
  | b8 =>
      unfold emitStackFastSti
      exact wf_ite (fun _ => wf_single trivial) (fun _ => wf_list_append (wf_emitMovRI64 _ _) (wf_single trivial))

theorem emitStackFastLd_bytes_sound (sz : MemSz) (d : RegIdx) (off : Int) (hoff : fitsI32Int off = true)
    (xst : X86State) (vst : VMState) (hsim : X86Sim xst vst true) :
    ∃ xst',
      execBytes (encodeInsns (emitStackFastLd sz d (BitVec.ofInt 32 off))) xst = some xst' ∧
      X86Sim xst' { vst with rf := vst.rf.set d (vst.mem.stackLoad off sz) } true ∧
      xst'.gpr X86_RSP = xst.gpr X86_RSP ∧
      xst'.gpr X86_REG_VM = xst.gpr X86_REG_VM := by
  rw [execBytes_encodeInsns _ (by unfold emitStackFastLd; exact wf_single trivial)]
  refine ⟨_, by simp only [emitStackFastLd, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
  · refine x86Sim_update hsim d _ false ?_ ?_
    · simp [X86State.setReg, hsim.tmp0 rfl, hsim.ram, MemState.stackLoad, bv_sext32_ofInt off hoff]
    · exact ⟨fun r hr => by simp [X86State.setReg, show r ≠ guestRegMap d from fun h => hr (by simp [h])], rfl⟩
  · rw [X86State.setReg_ne _ _ _ _ (guestRegMap_ne_rsp d).symm]
  · rw [X86State.setReg_ne _ _ _ _ (guestRegMap_ne_vm d).symm]

theorem emitStackFastSt_bytes_sound (sz : MemSz) (s : RegIdx) (off : Int) (hoff : fitsI32Int off = true)
    (xst : X86State) (vst : VMState) (hsim : X86Sim xst vst true) :
    ∃ xst',
      execBytes (encodeInsns (emitStackFastSt sz s (BitVec.ofInt 32 off))) xst = some xst' ∧
      X86Sim xst' { vst with mem := vst.mem.stackStore off sz (vst.rf s) } true ∧
      xst'.gpr X86_RSP = xst.gpr X86_RSP ∧
      xst'.gpr X86_REG_VM = xst.gpr X86_REG_VM := by
  rw [execBytes_encodeInsns _ (by unfold emitStackFastSt; exact wf_single trivial)]
  refine ⟨_, by simp only [emitStackFastSt, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
  · exact ⟨hsim.regs, by simp [hsim.tmp0 rfl, hsim.ram, hsim.regs s, MemState.stackStore, bv_sext32_ofInt off hoff], hsim.cu, hsim.tmp0⟩
  · rfl
  · rfl

private theorem writeBytes_trunc_eq (ram : ByteMem) (addr : BitVec 64) (sz : MemSz) (imm : BitVec 64) :
    writeBytes ram addr sz (match sz with
      | .b1 => (((imm.truncate 8).zeroExtend 32).truncate 8).zeroExtend 64
      | .b2 => (((imm.truncate 16).zeroExtend 32).truncate 16).zeroExtend 64
      | .b4 => (imm.truncate 32).zeroExtend 64
      | .b8 => imm) = writeBytes ram addr sz imm := by
  cases sz with
  | b1 =>
      have h0 : ((((imm.truncate 8).zeroExtend 32).truncate 8).zeroExtend 64).truncate 8 = imm.truncate 8 := by bv_decide
      unfold writeBytes; dsimp only []; rw [h0]
  | b2 =>
      have h0 : ((((imm.truncate 16).zeroExtend 32).truncate 16).zeroExtend 64).truncate 8 = imm.truncate 8 := by bv_decide
      have h1 : (((((imm.truncate 16).zeroExtend 32).truncate 16).zeroExtend 64) >>> 8).truncate 8 = (imm >>> 8).truncate 8 := by bv_decide
      unfold writeBytes; dsimp only []; rw [h0, h1]
  | b4 =>
      have h0 : ((imm.truncate 32).zeroExtend 64).truncate 8 = imm.truncate 8 := by bv_decide
      have h1 : (((imm.truncate 32).zeroExtend 64) >>> 8).truncate 8 = (imm >>> 8).truncate 8 := by bv_decide
      have h2 : (((imm.truncate 32).zeroExtend 64) >>> 16).truncate 8 = (imm >>> 16).truncate 8 := by bv_decide
      have h3 : (((imm.truncate 32).zeroExtend 64) >>> 24).truncate 8 = (imm >>> 24).truncate 8 := by bv_decide
      unfold writeBytes; dsimp only []; rw [h0, h1, h2, h3]
  | b8 => rfl

theorem emitStackFastSti_bytes_sound (sz : MemSz) (off : Int) (hoff : fitsI32Int off = true) (imm : BitVec 64)
    (xst : X86State) (vst : VMState) (hsim : X86Sim xst vst true) :
    ∃ xst',
      execBytes (encodeInsns (emitStackFastSti sz (BitVec.ofInt 32 off) imm)) xst = some xst' ∧
      X86Sim xst' { vst with mem := vst.mem.stackStore off sz imm } true ∧
      xst'.gpr X86_RSP = xst.gpr X86_RSP ∧
      xst'.gpr X86_REG_VM = xst.gpr X86_REG_VM := by
  rw [execBytes_encodeInsns _ (wf_emitStackFastSti sz (BitVec.ofInt 32 off) imm)]
  have hsext_off := bv_sext32_ofInt off hoff
  cases sz with
  | b1 =>
      refine ⟨_, by simp only [emitStackFastSti, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · exact ⟨hsim.regs, by simpa [hsim.tmp0 rfl, hsim.ram, MemState.stackStore, hsext_off] using writeBytes_trunc_eq vst.mem.ram (vst.mem.frameHaddr + BitVec.ofInt 64 off) .b1 imm, hsim.cu, hsim.tmp0⟩
      · rfl
      · rfl
  | b2 =>
      refine ⟨_, by simp only [emitStackFastSti, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · exact ⟨hsim.regs, by simpa [hsim.tmp0 rfl, hsim.ram, MemState.stackStore, hsext_off] using writeBytes_trunc_eq vst.mem.ram (vst.mem.frameHaddr + BitVec.ofInt 64 off) .b2 imm, hsim.cu, hsim.tmp0⟩
      · rfl
      · rfl
  | b4 =>
      refine ⟨_, by simp only [emitStackFastSti, execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
      · exact ⟨hsim.regs, by simpa [hsim.tmp0 rfl, hsim.ram, MemState.stackStore, hsext_off] using writeBytes_trunc_eq vst.mem.ram (vst.mem.frameHaddr + BitVec.ofInt 64 off) .b4 imm, hsim.cu, hsim.tmp0⟩
      · rfl
      · rfl
  | b8 =>
      unfold emitStackFastSti
      by_cases h32 : fitsI32 imm = true
      · have hsext : sext32 (imm.truncate 32) = imm := by simpa [fitsI32, beq_iff_eq] using h32
        simp only [h32, ↓reduceIte]
        refine ⟨_, by simp only [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
        · exact ⟨hsim.regs, by simp [hsim.tmp0 rfl, hsim.ram, MemState.stackStore, hsext, hsext_off], hsim.cu, hsim.tmp0⟩
        · rfl
        · rfl
      · simp only [h32, Bool.false_eq_true, ↓reduceIte, execInsns_append]
        obtain ⟨st1, hex1, ht1, hmod1⟩ := exec_emitMovRI64 X86_REG_TMP1 imm xst
        have ht0 : st1.gpr X86_REG_TMP0 = vst.mem.frameHaddr :=
          (hmod1.1 _ (by decide)).trans (hsim.tmp0 rfl)
        refine ⟨_, by rw [hex1]; dsimp only [Bind.bind, Option.bind]; simp only [execInsns, execInsn]; rfl, ?_, ?_, ?_⟩
        · exact ⟨fun r => (hmod1.1 _ (by simp [guestRegMap_ne_tmp1 r])).trans (hsim.regs r),
                 by simp [ht0, ht1, hmod1.2, hsim.ram, MemState.stackStore, hsext_off],
                 (hmod1.1 _ (by decide)).trans hsim.cu,
                 fun _ => ht0⟩
        · exact hmod1.1 _ (by decide)
        · exact hmod1.1 _ (by decide)

/-- INLINE MMU FAST-PATH BOUNDS EQUIVALENCE (`fd_recomp_x86.c:1476-1482` vs `fd_vm_private.h:536-540`):
    For ALL 32-bit `offset`, `voff`, `region_sz` and ALL access sizes `sz ∈ {1, 2, 4, 8}`,
    the x86 64-bit fast-path check `(u64)((u32)(offset - voff)) + sz ≤ (u64)region_sz`
    is 100% bit-for-bit equivalent to the C interpreter's
    `sz ≤ region_sz ∧ (offset - voff) ≤ region_sz - sz`! -/
theorem inline_mmu_bounds_equiv (offset voff regionSz : BitVec 32) (sz : BitVec 32)
    (hsz : sz = 1#32 ∨ sz = 2#32 ∨ sz = 4#32 ∨ sz = 8#32) :
    let rel : BitVec 32 := offset - voff
    (rel.zeroExtend 64 + sz.zeroExtend 64 ≤ regionSz.zeroExtend 64) ↔
      (sz ≤ regionSz ∧ rel ≤ regionSz - sz) := by
  rcases hsz with rfl | rfl | rfl | rfl <;> bv_decide

/-- `CALL_REG` VADDR VALIDATION EQUIVALENCE (`fd_recomp_x86.c:1630-1639` vs `FullSemantics.checkCallRegTarget`):
    For ALL 64-bit `vaddr`, `textOff`, and `textCnt < 2^64`, the x86 sequence
    `region == 1 ∧ (((vaddr & 0xFFFFFFFF) - textOff) >>> 3) < textCnt`
    matches `FullSemantics.checkCallRegTarget`! -/
theorem call_reg_vaddr_equiv (vaddr textOff : BitVec 64) (textCnt : Nat) (hcnt : textCnt < 2 ^ 64) :
    let region := vaddr >>> 32
    let targetPc := (zext32 (vaddr.truncate 32) - textOff) >>> 3
    (if region == 1#64 && decide (targetPc < BitVec.ofNat 64 textCnt) then some targetPc else none) =
      checkCallRegTarget vaddr textOff textCnt := by
  unfold checkCallRegTarget
  dsimp only []
  have hlt : decide (((zext32 (vaddr.truncate 32) - textOff) >>> 3) < BitVec.ofNat 64 textCnt) =
             decide (((zext32 (vaddr.truncate 32) - textOff) >>> 3).toNat < textCnt) := by
    simp [BitVec.lt_def, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hcnt]
  rw [hlt]

/-- CU CHECK FLAGS SOUNDNESS (`fd_recomp_x86.c:1353-1354`):
    `sub rbp, ic_cnt` sets `CF` (`jb` / `X86CC.b`) iff `cu < ic_cnt`, and leaves
    `rbp = cu - ic_cnt` when `cu ≥ ic_cnt`! -/
theorem cu_check_sub_flags (cu : BitVec 64) (icCnt : BitVec 32) (hic : icCnt.toNat < 2 ^ 31) :
    let (res, fl) := evalAlu64 .sub cu (sext32 icCnt)
    evalX86CC .b fl = decide (cu < icCnt.zeroExtend 64) ∧
    res = cu - icCnt.zeroExtend 64 := by
  have hsext : sext32 icCnt = icCnt.zeroExtend 64 := by
    unfold sext32
    have hlt : icCnt < 0x80000000#32 := by
      rw [BitVec.lt_def]; exact hic
    bv_decide
  simp [evalAlu64, evalX86CC, flagsSub64, hsext]

/-- `fd_recomp_x86_patch_rel32` DISPLACEMENT SOUNDNESS (`fd_recomp_x86.h:148-154`):
    When `target - (patchSite + 4)` fits in signed 32-bit `[-2^31, 2^31 - 1]`,
    a `jmp`/`jcc` with that `rel32` jumps to the EXACT 64-bit `target` address! -/
theorem patchRel32_sound (patchSite target : BitVec 64)
    (hfit : fitsI32 (target - (patchSite + 4#64)) = true) :
    (patchSite + 4#64) + sext32 ((target - (patchSite + 4#64)).truncate 32) = target := by
  have hsext : sext32 ((target - (patchSite + 4#64)).truncate 32) = target - (patchSite + 4#64) := by
    simpa [fitsI32, beq_iff_eq] using hfit
  rw [hsext]; bv_decide

/-! ### 7. Inductive TB-Body Backend Composition Theorem -/

/-- Compiles a sequence of pure + `STACK_FAST` TB body ops with exact `tmp0_has_frame_haddr`
    tracking (mirroring `fd_recomp_x86.c:1395-1713`!). -/
def compileBodyOps (ops : List FullRecompOp) (tmp0Frame : Bool) : Option (List X86Insn × Bool) :=
  match ops with
  | [] => some ([], tmp0Frame)
  | op :: rest =>
      match op with
      | .pureOp pop _ _ =>
          if isNonDivPureOp pop then
            let insns := emitPureOp pop
            let tf' := tmp0Frame && !pureOpClobbersTmp0 pop
            match compileBodyOps rest tf' with
            | some (restInsns, tfOut) => some (insns ++ restInsns, tfOut)
            | none => none
          else none
      | .ld dst _ off sz true _ _ =>
          if tmp0Frame && fitsI32Int off then
            match compileBodyOps rest true with
            | some (restInsns, tfOut) => some (emitStackFastLd sz dst (BitVec.ofInt 32 off) ++ restInsns, tfOut)
            | none => none
          else none
      | .st _ src off sz true _ _ =>
          if tmp0Frame && fitsI32Int off then
            match compileBodyOps rest true with
            | some (restInsns, tfOut) => some (emitStackFastSt sz src (BitVec.ofInt 32 off) ++ restInsns, tfOut)
            | none => none
          else none
      | .sti _ off imm sz true _ _ =>
          if tmp0Frame && fitsI32Int off then
            match compileBodyOps rest true with
            | some (restInsns, tfOut) => some (emitStackFastSti sz (BitVec.ofInt 32 off) imm ++ restInsns, tfOut)
            | none => none
          else none
      | _ => none

/-- MASTER TB-BODY BYTE-LEVEL BACKEND COMPOSITION THEOREM:
    For ANY sequence of pure + `STACK_FAST` ops of arbitrary length, compiling to raw x86_64
    machine-code bytes via `encodeInsns` and executing via the independent architectural
    decoder `execBytes` preserves `X86Sim`, `RSP`, `VM`, and `tmp0_has_frame_haddr` step-for-step! -/
theorem backend_body_bytes_sound (prog : SbpfProg) (syscalls : SyscallOracle)
    (ops : List FullRecompOp) (tfIn : Bool) (code : List X86Insn) (tfOut : Bool)
    (hcomp : compileBodyOps ops tfIn = some (code, tfOut))
    (xst : X86State) (vst : VMState) (hsim : X86Sim xst vst tfIn) :
    ∃ vst' xst',
      evalFullRecompOps prog syscalls ops vst = .ok vst' ∧
      execBytes (encodeInsns code) xst = some xst' ∧
      X86Sim xst' vst' tfOut ∧
      xst'.gpr X86_RSP = xst.gpr X86_RSP ∧
      xst'.gpr X86_REG_VM = xst.gpr X86_REG_VM := by
  suffices h :
      (∀ i ∈ code, i.WellFormed) ∧
      (∃ vst' xst',
        evalFullRecompOps prog syscalls ops vst = .ok vst' ∧
        execInsns code xst = some xst' ∧
        X86Sim xst' vst' tfOut ∧
        xst'.gpr X86_RSP = xst.gpr X86_RSP ∧
        xst'.gpr X86_REG_VM = xst.gpr X86_REG_VM) by
    obtain ⟨hwf, vst', xst', hev, hex, hsim', hrsp, hvm⟩ := h
    exact ⟨vst', xst', hev, by rw [execBytes_encodeInsns _ hwf]; exact hex, hsim', hrsp, hvm⟩
  induction ops generalizing tfIn code xst vst with
  | nil =>
      simp [compileBodyOps] at hcomp
      obtain ⟨rfl, rfl⟩ := hcomp
      exact ⟨(fun _ h => by cases h), vst, xst, rfl, rfl, hsim, rfl, rfl⟩
  | cons op rest ih =>
      unfold compileBodyOps at hcomp
      cases op with
      | pureOp pop insnIdx pc =>
          dsimp only [] at hcomp
          by_cases hop : isNonDivPureOp pop = true
          · simp only [hop, ↓reduceIte] at hcomp
            cases hc : compileBodyOps rest (tfIn && !pureOpClobbersTmp0 pop) with
            | none => rw [hc] at hcomp; cases hcomp
            | some p =>
                rw [hc] at hcomp
                obtain ⟨restCode, tfO⟩ := p
                simp only [Option.some.injEq, Prod.mk.injEq] at hcomp
                obtain ⟨rfl, rfl⟩ := hcomp
                obtain ⟨rf1, xst1, hev1, hex1, hsim1, hrsp1, hvm1⟩ := emitPureOp_bytes_sound pop hop xst vst tfIn hsim
                rw [execBytes_encodeInsns _ (emitPureOp_wellFormed pop)] at hex1
                obtain ⟨hwfR, vst2, xst2, hevR, hexR, hsim2, hrsp2, hvm2⟩ := ih _ restCode hc xst1 { vst with rf := rf1 } hsim1
                refine ⟨wf_list_append (emitPureOp_wellFormed pop) hwfR,
                        vst2, xst2, ?_, ?_, hsim2, hrsp2.trans hrsp1, hvm2.trans hvm1⟩
                · simp [evalFullRecompOps, evalFullRecompOp, hev1, hevR]
                · rw [execInsns_append, hex1]; exact hexR
          · simp [hop] at hcomp
      | ld dst base off sz sf insnIdx pc =>
          cases sf with
          | false => simp at hcomp
          | true =>
              by_cases hcond : (tfIn && fitsI32Int off) = true
              · have ⟨htf, hoff⟩ : tfIn = true ∧ fitsI32Int off = true := by simpa [Bool.and_eq_true] using hcond
                subst htf
                simp only [Bool.true_and, hoff, ↓reduceIte] at hcomp
                cases hc : compileBodyOps rest true with
                | none => rw [hc] at hcomp; cases hcomp
                | some p =>
                    rw [hc] at hcomp
                    obtain ⟨restCode, tfO⟩ := p
                    simp only [Option.some.injEq, Prod.mk.injEq] at hcomp
                    obtain ⟨rfl, rfl⟩ := hcomp
                    obtain ⟨xst1, hex1, hsim1, hrsp1, hvm1⟩ := emitStackFastLd_bytes_sound sz dst off hoff xst vst hsim
                    rw [execBytes_encodeInsns _ (by unfold emitStackFastLd; exact wf_single trivial)] at hex1
                    obtain ⟨hwfR, vst2, xst2, hevR, hexR, hsim2, hrsp2, hvm2⟩ := ih true restCode hc xst1 _ hsim1
                    refine ⟨wf_list_append (by unfold emitStackFastLd; exact wf_single trivial) hwfR,
                            vst2, xst2, ?_, ?_, hsim2, hrsp2.trans hrsp1, hvm2.trans hvm1⟩
                    · simp [evalFullRecompOps, evalFullRecompOp, hevR]
                    · rw [execInsns_append, hex1]; exact hexR
              · simp [hcond] at hcomp
      | st base src off sz sf insnIdx pc =>
          cases sf with
          | false => simp at hcomp
          | true =>
              by_cases hcond : (tfIn && fitsI32Int off) = true
              · have ⟨htf, hoff⟩ : tfIn = true ∧ fitsI32Int off = true := by simpa [Bool.and_eq_true] using hcond
                subst htf
                simp only [Bool.true_and, hoff, ↓reduceIte] at hcomp
                cases hc : compileBodyOps rest true with
                | none => rw [hc] at hcomp; cases hcomp
                | some p =>
                    rw [hc] at hcomp
                    obtain ⟨restCode, tfO⟩ := p
                    simp only [Option.some.injEq, Prod.mk.injEq] at hcomp
                    obtain ⟨rfl, rfl⟩ := hcomp
                    obtain ⟨xst1, hex1, hsim1, hrsp1, hvm1⟩ := emitStackFastSt_bytes_sound sz src off hoff xst vst hsim
                    rw [execBytes_encodeInsns _ (by unfold emitStackFastSt; exact wf_single trivial)] at hex1
                    obtain ⟨hwfR, vst2, xst2, hevR, hexR, hsim2, hrsp2, hvm2⟩ := ih true restCode hc xst1 _ hsim1
                    refine ⟨wf_list_append (by unfold emitStackFastSt; exact wf_single trivial) hwfR,
                            vst2, xst2, ?_, ?_, hsim2, hrsp2.trans hrsp1, hvm2.trans hvm1⟩
                    · simp [evalFullRecompOps, evalFullRecompOp, hevR]
                    · rw [execInsns_append, hex1]; exact hexR
              · simp [hcond] at hcomp
      | sti base off imm sz sf insnIdx pc =>
          cases sf with
          | false => simp at hcomp
          | true =>
              by_cases hcond : (tfIn && fitsI32Int off) = true
              · have ⟨htf, hoff⟩ : tfIn = true ∧ fitsI32Int off = true := by simpa [Bool.and_eq_true] using hcond
                subst htf
                simp only [Bool.true_and, hoff, ↓reduceIte] at hcomp
                cases hc : compileBodyOps rest true with
                | none => rw [hc] at hcomp; cases hcomp
                | some p =>
                    rw [hc] at hcomp
                    obtain ⟨restCode, tfO⟩ := p
                    simp only [Option.some.injEq, Prod.mk.injEq] at hcomp
                    obtain ⟨rfl, rfl⟩ := hcomp
                    obtain ⟨xst1, hex1, hsim1, hrsp1, hvm1⟩ := emitStackFastSti_bytes_sound sz off hoff imm xst vst hsim
                    rw [execBytes_encodeInsns _ (wf_emitStackFastSti sz (BitVec.ofInt 32 off) imm)] at hex1
                    obtain ⟨hwfR, vst2, xst2, hevR, hexR, hsim2, hrsp2, hvm2⟩ := ih true restCode hc xst1 _ hsim1
                    refine ⟨wf_list_append (wf_emitStackFastSti sz (BitVec.ofInt 32 off) imm) hwfR,
                            vst2, xst2, ?_, ?_, hsim2, hrsp2.trans hrsp1, hvm2.trans hvm1⟩
                    · simp [evalFullRecompOps, evalFullRecompOp, hevR]
                    · rw [execInsns_append, hex1]; exact hexR
              · simp [hcond] at hcomp
      | _ => simp at hcomp

end SbpfRecomp
