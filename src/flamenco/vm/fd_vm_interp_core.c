  /* This is the VM SBPF interpreter core.  The caller unpacks the VM
     state and then just lets execution continue into this (or jumps to
     interp_exec) to start running.  The VM will run until it halts or
     faults.  On normal termination, it will branch to interp_halt to
     exit.  Each fault has its own exit label to allow the caller to
     handle individually. */

# if defined(__GNUC__) /* -Wpedantic rejects labels as values and rejects goto *expr */
# pragma GCC diagnostic push
# pragma GCC diagnostic ignored "-Wpedantic"
# endif

# if defined(__clang__) /* Clang is differently picky about labels as values and goto *expr */
# pragma clang diagnostic push
# pragma clang diagnostic ignored "-Wpedantic"
# pragma clang diagnostic ignored "-Wgnu-label-as-value"
# endif

  /* Include the jump table */

# include "fd_vm_interp_jump_table.c"

  /* Per-instruction VM state.  High register pressure here, so only
     declare locals for essentials.  Evaluate the rest (e.g. instruction
     dst/src/off/imm fields) just in time. */

  ulong pc = vm->pc;
  ulong cu = vm->cu;

  void const * const * const version_interp_jump_table = interp_jump_table[ vm->sbpf_version ];

  ulong instr;

#define reg      (vm->reg)
#define text_cnt (vm->text_cnt)

#define INS_DST  fd_vm_instr_dst   ( instr )
#define INS_SRC  fd_vm_instr_src   ( instr )
#define REG_DST  (reg[ INS_DST ])
#define REG_SRC  (reg[ INS_SRC ])
#define INS_OFF  fd_vm_instr_offset( instr )
#define INS_IMM  fd_vm_instr_imm   ( instr )
#define INS_SIMM ((ulong)(long)(int)(instr >> 32))

#define ULONG_SHL_WRAP(a,b) ( ( a )<<( ( b )&63 ) )
#define ULONG_SHR_WRAP(a,b) ( ( a )>>( ( b )&63 ) )
#define UINT_SHL_WRAP(a,b)  ( ( a )<<( ( b )&31 ) )
#define UINT_SHR_WRAP(a,b)  ( ( a )>>( ( b )&31 ) )
#define INT_SHR_WRAP(a,b)   ( ( a )>>( ( b )&31 ) )
#define LONG_SHR_WRAP(a,b)  ( ( a )>>( ( b )&63 ) )

# define INTERP_SYSCALL_EXEC_DUMP                  \
  /* Dumping for debugging purposes */                   \
  if( FD_UNLIKELY( vm->dump_syscall_to_pb ) ) {          \
    fd_dump_vm_syscall_to_protobuf( vm, syscall->name ); \
  }

# define INTERP_SYSCALL_EXEC                                           \
  /* Setup */                                                          \
  ulong _ic_save = vm->ic;                                             \
  ulong _fc_save = vm->frame_cnt;                                      \
  vm->pc         = pc;                                                 \
  vm->cu         = cu;                                                 \
  INTERP_SYSCALL_EXEC_DUMP                                             \
  /* Execution */                                                      \
  err = syscall->func( vm, reg[1], reg[2], reg[3], reg[4], reg[5] );   \
  vm->ic         = _ic_save;                                           \
  vm->frame_cnt  = _fc_save;                                           \
  /* Error handling */                                                 \
  ulong cu_req = vm->cu;                                               \
  cu = fd_ulong_min( cu_req, cu );                                     \
  if( FD_UNLIKELY( err ) ) {                                           \
    if( err==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED ) cu = 0UL;     \
    FD_VM_TEST_ERR_EXISTS( vm );                                       \
    goto sigsyscall;                                                   \
  }

  /* All handlers share one indirect jump (interp_dispatch).  This
     concentrates the indirect target predictor's capacity on a single
     branch.  The text limit check stays in each handler (not taken), so
     reaching the dispatch costs one direct jump. */
# ifndef FD_VM_INTERP_EXE_TRACING_ENABLED
# define INTERP_NEXT                                                                                                \
  if( FD_UNLIKELY( pc>=block_text_limit ) ) goto sigtext_or_sigcost; /* Note: untaken branches don't consume BTB */ \
  goto interp_dispatch
# else
# define INTERP_NEXT goto interp_exec
# endif

# define INTERP_INSTR_BEGIN(opcode) interp_##opcode:
# define INTERP_INSTR_END           pc++; INTERP_NEXT

# ifndef FD_VM_INTERP_EXE_TRACING_ENABLED

  /* CU metering:
     The production path maintains `pc_bias = pc0 + ic_correction` as a
     single live register (for 2-word LDDW). */
  ulong pc_bias          = pc;
  ulong block_text_limit = fd_ulong_min( text_cnt, pc+cu+cu+1UL );

# define INTERP_LDDW_EXTRA pc_bias++

# define INTERP_BRANCH_BEGIN(opcode)                                                            \
  interp_##opcode: {                                                                            \
    ulong _insns = pc - pc_bias + 1UL;                                                          \
    vm->ic += _insns;                                                                           \
    if( FD_UNLIKELY( _insns>cu ) ) goto sigcost; /* Note: untaken branches don't consume BTB */ \
    cu -= _insns;                                                                               \
  }

# define INTERP_BRANCH_END                                     \
    pc++;                                                      \
    pc_bias          = pc;                                     \
    block_text_limit = fd_ulong_min( text_cnt, pc+cu+cu+1UL ); \
    INTERP_NEXT

# define INTERP_FAULT                                                                \
  do {                                                                               \
    ulong _insns = pc - pc_bias + 1UL;                                               \
    vm->ic += _insns;                                                                \
    if( FD_UNLIKELY( _insns > cu ) ) err = FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS; \
    cu -= fd_ulong_min( _insns, cu );                                                \
  } while(0)

# else /* FD_VM_INTERP_EXE_TRACING_ENABLED */

  /* Unlike prod, use two live registers to accurately report CU for
     each instruction. */
  ulong pc0              = pc;
  ulong ic_correction    = 0UL;
  ulong block_text_limit = fd_ulong_min( text_cnt, pc0+cu+cu+1UL );

# define INTERP_LDDW_EXTRA ic_correction++

# define INTERP_BRANCH_BEGIN(opcode)                                                                   \
  interp_##opcode:                                                                                     \
    ic_correction = pc - pc0 + 1UL - ic_correction;                                                    \
    vm->ic += ic_correction;                                                                           \
    if( FD_UNLIKELY( ic_correction>cu ) ) goto sigcost; /* Note: untaken branches don't consume BTB */ \
    cu -= ic_correction;                                                                               \
    ic_correction = 0UL;

# define INTERP_BRANCH_END                                      \
    pc++;                                                       \
    pc0              = pc;                                      \
    block_text_limit = fd_ulong_min( text_cnt, pc0+cu+cu+1UL ); \
    goto interp_exec

# define INTERP_FAULT                                                                       \
  do {                                                                                      \
    ic_correction = pc - pc0 + 1UL - ic_correction;                                         \
    vm->ic += ic_correction;                                                                \
    if( FD_UNLIKELY( ic_correction > cu ) ) err = FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS; \
    cu -= fd_ulong_min( ic_correction, cu );                                                \
  } while(0)

# endif

# define INTERP_STACK_PUSH                                                                                  \
  do {                                                                                                            \
    ulong _fc = vm->frame_cnt;                                                                                    \
    fd_vm_shadow_t * _sh = &vm->shadow[ _fc ];                                                                    \
    _sh->r6  = reg[6];                                                                                            \
    _sh->r7  = reg[7];                                                                                            \
    _sh->r8  = reg[8];                                                                                            \
    _sh->r9  = reg[9];                                                                                            \
    _sh->r10 = reg[10];                                                                                           \
    _sh->pc  = pc;                                                                                                \
    vm->frame_cnt = ++_fc;                                                                                        \
    if( FD_UNLIKELY( _fc>=FD_VM_STACK_FRAME_MAX ) ) goto sigstack; /* Note: untaken branches don't consume BTB */ \
    reg[10] += vm->stack_frame_sz;                                                                                \
  } while(0)

/* Memory load/store templates.  Regions 0..4 share a unified 5-slot
   inline TLB (slot 4 caches the active MRU input sub-region via
   region_voff[4] and pre-biased region_haddr[4] = haddr - voff);
   non-NULL haddr is guaranteed on the fast path. */

# define INTERP_LD(opcode, sz, ld_fn)                                                                                                \
  INTERP_INSTR_BEGIN(opcode) {                                                                                                       \
    ulong _vaddr  = REG_SRC + INS_OFF;                                                                                               \
    ulong _region = _vaddr >> 32;                                                                                                    \
    ulong _offset = (ulong)(uint)_vaddr;                                                                                             \
    ulong _haddr;                                                                                                                    \
    if( FD_LIKELY( _region<5UL && (ulong)((uint)_offset - vm->region_voff[ _region ])+(sz)<=(ulong)vm->region_ld_sz[ _region ] ) ) { \
      _haddr = vm->region_haddr[ _region ] + _offset;                                                                                \
    } else {                                                                                                                         \
      _haddr = fd_vm_mem_haddr_ld_slow( vm, _vaddr, (sz) );                                                                          \
      if( FD_UNLIKELY( !_haddr ) ) goto sigsegv;                                                                                     \
    }                                                                                                                                \
    REG_DST = ld_fn( _haddr );                                                                                                       \
  } INTERP_INSTR_END

# define INTERP_ST_IMM(opcode, sz, st_fn, val_expr)                                                                                  \
  INTERP_INSTR_BEGIN(opcode) {                                                                                                       \
    ulong _vaddr  = REG_DST + INS_OFF;                                                                                               \
    ulong _region = _vaddr >> 32;                                                                                                    \
    ulong _offset = (ulong)(uint)_vaddr;                                                                                             \
    ulong _haddr;                                                                                                                    \
    if( FD_LIKELY( _region<5UL && (ulong)((uint)_offset - vm->region_voff[ _region ])+(sz)<=(ulong)vm->region_st_sz[ _region ] ) ) { \
      _haddr = vm->region_haddr[ _region ] + _offset;                                                                                \
    } else {                                                                                                                         \
      _haddr = fd_vm_mem_haddr_st_slow( vm, _vaddr, (sz) );                                                                          \
      if( FD_UNLIKELY( !_haddr ) ) goto sigsegv;                                                                                     \
    }                                                                                                                                \
    st_fn( _haddr, (val_expr) );                                                                                                     \
  } INTERP_INSTR_END

# define INTERP_ST_REG(opcode, sz, st_fn, cast_t)                                                                                    \
  INTERP_INSTR_BEGIN(opcode) {                                                                                                       \
    ulong _vaddr  = REG_DST + INS_OFF;                                                                                               \
    ulong _region = _vaddr >> 32;                                                                                                    \
    ulong _offset = (ulong)(uint)_vaddr;                                                                                             \
    ulong _haddr;                                                                                                                    \
    if( FD_LIKELY( _region<5UL && (ulong)((uint)_offset - vm->region_voff[ _region ])+(sz)<=(ulong)vm->region_st_sz[ _region ] ) ) { \
      _haddr = vm->region_haddr[ _region ] + _offset;                                                                                \
    } else {                                                                                                                         \
      _haddr = fd_vm_mem_haddr_st_slow( vm, _vaddr, (sz) );                                                                          \
      if( FD_UNLIKELY( !_haddr ) ) goto sigsegv;                                                                                     \
    }                                                                                                                                \
    st_fn( _haddr, (cast_t)REG_SRC );                                                                                                \
  } INTERP_INSTR_END

/* Instruction that executes stmt without changing control flow */
# define INTERP_ALU(opcode, stmt) \
  INTERP_INSTR_BEGIN(opcode) { ulong * _d = &REG_DST; stmt; } INTERP_INSTR_END
/* Instruction that jumps to the immediate offset with cond is true */
# define INTERP_JMP(opcode, cond) \
  INTERP_BRANCH_BEGIN(opcode) pc += fd_ulong_if( (cond), INS_OFF, 0UL ); INTERP_BRANCH_END

  goto interp_exec;
interp_exec:
  if( FD_UNLIKELY( pc>=block_text_limit ) ) goto sigtext_or_sigcost;

# ifdef FD_VM_INTERP_EXE_TRACING_ENABLED
  fd_vm_trace_event_exe( vm->trace, pc, vm->ic + ( pc - pc0 - ic_correction ), cu, reg, text + pc, text_cnt - pc, ic_correction, vm->frame_cnt );
# else
interp_dispatch:
# endif

  instr = text[ pc ];                                /* Guaranteed in-bounds */
  goto *version_interp_jump_table[ instr & 255UL ];  /* Guaranteed in-bounds */

  /* 0x00 - 0x0f ******************************************************/

  INTERP_ALU( 0x04,     *_d = (ulong)(uint)( (int)*_d + (int)INS_IMM ) ); /* ADD_IMM        */
  INTERP_ALU( 0x04depr, *_d = (ulong)(long)( (int)*_d + (int)INS_IMM ) ); /* ADD_IMM (depr) */
  INTERP_JMP( 0x05,     1                                              ); /* JA             */
  INTERP_ALU( 0x07,     *_d += INS_SIMM                                ); /* ADD64_IMM      */
  INTERP_ALU( 0x0c,     *_d = (ulong)(uint)( (int)*_d + (int)REG_SRC ) ); /* ADD_REG        */
  INTERP_ALU( 0x0cdepr, *_d = (ulong)(long)( (int)*_d + (int)REG_SRC ) ); /* ADD_REG (depr) */
  INTERP_ALU( 0x0f,     *_d += REG_SRC                                 ); /* ADD64_REG      */

  /* 0x10 - 0x1f ******************************************************/

  INTERP_ALU( 0x14,     *_d = (ulong)(uint)( (int)INS_IMM - (int)*_d ) ); /* SUB_IMM         */
  INTERP_ALU( 0x14depr, *_d = (ulong)(long)( (int)*_d - (int)INS_IMM ) ); /* SUB_IMM (depr)  */
  INTERP_JMP( 0x15,     REG_DST==INS_SIMM                              ); /* JEQ_IMM         */
  INTERP_ALU( 0x17,     *_d = INS_SIMM - *_d                           ); /* SUB64_IMM       */
  INTERP_ALU( 0x17depr, *_d -= INS_SIMM                                ); /* SUB64_IMM(depr) */

  INTERP_INSTR_BEGIN(0x18) { /* LDDW */
    ulong * _d = &REG_DST;
    ulong   lo = (ulong)INS_IMM;
    pc++;
    INTERP_LDDW_EXTRA;
    *_d = lo | (text[ pc ] & 0xFFFFFFFF00000000UL);
  } INTERP_INSTR_END;

  INTERP_ALU( 0x1c,     *_d = (ulong)(uint)( (int)*_d - (int)REG_SRC ) ); /* SUB_REG        */
  INTERP_ALU( 0x1cdepr, *_d = (ulong)(long)( (int)*_d - (int)REG_SRC ) ); /* SUB_REG (depr) */
  INTERP_JMP( 0x1d,     REG_DST==REG_SRC                               ); /* JEQ_REG        */
  INTERP_ALU( 0x1f,     *_d -= REG_SRC                                 ); /* SUB64_REG      */

  /* 0x20 - 0x2f ******************************************************/

  INTERP_ALU   ( 0x24,     *_d = (ulong)(long)( (int)*_d * (int)INS_IMM ) ); /* MUL_IMM   */
  INTERP_JMP   ( 0x25,     REG_DST>INS_SIMM                               ); /* JGT_IMM   */
  INTERP_ST_IMM( 0x27,     sizeof(uchar), fd_vm_mem_st_1, (uchar)INS_IMM  ); /* STB       */
  INTERP_LD    ( 0x2c,     sizeof(uchar), fd_vm_mem_ld_1                  ); /* LDXB      */
  INTERP_JMP   ( 0x2d,     REG_DST>REG_SRC                                ); /* JGT_REG   */
  INTERP_ST_REG( 0x2f,     sizeof(uchar), fd_vm_mem_st_1, uchar           ); /* STXB      */
  INTERP_ALU   ( 0x27depr, *_d = (ulong)( (long)*_d * (long)INS_SIMM )    ); /* MUL64_IMM */
  INTERP_ALU   ( 0x2cdepr, *_d = (ulong)(long)( (int)*_d * (int)REG_SRC ) ); /* MUL_REG   */
  INTERP_ALU   ( 0x2fdepr, *_d *= REG_SRC                                 ); /* MUL64_REG */

  /* 0x30 - 0x3f ******************************************************/

  INTERP_ALU   ( 0x34,     *_d = (ulong)((uint)*_d / INS_IMM)                            ); /* DIV_IMM     */
  INTERP_JMP   ( 0x35,     REG_DST>=INS_SIMM                                             ); /* JGE_IMM     */
  INTERP_ALU   ( 0x36,     *_d = (ulong)(( (uint128)*_d * (uint128)(ulong)INS_IMM )>>64) ); /* UHMUL64_IMM */
  INTERP_ST_IMM( 0x37,     sizeof(ushort), fd_vm_mem_st_2, (ushort)INS_IMM               ); /* STH         */
  INTERP_LD    ( 0x3c,     sizeof(ushort), fd_vm_mem_ld_2                                ); /* LDXH        */
  INTERP_JMP   ( 0x3d,     REG_DST>=REG_SRC                                              ); /* JGE_REG     */
  INTERP_ST_REG( 0x3f,     sizeof(ushort), fd_vm_mem_st_2, ushort                        ); /* STXH        */
  INTERP_ALU   ( 0x3e,     *_d = (ulong)(( (uint128)*_d * (uint128)REG_SRC ) >> 64)      ); /* UHMUL64_REG */
  INTERP_ALU   ( 0x37depr, *_d /= INS_SIMM                                               ); /* DIV64_IMM   */
  INTERP_ALU   ( 0x3cdepr, uint  rsrc = (uint)REG_SRC;                                      /* DIV_REG     */
                           if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                           *_d = (ulong)((uint)*_d / rsrc)                               );
  INTERP_ALU   ( 0x3fdepr, ulong rsrc =       REG_SRC;                                      /* DIV64_REG   */
                           if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                           *_d /= rsrc                                                   );

  /* 0x40 - 0x4f ******************************************************/

  INTERP_ALU( 0x44, *_d = (ulong)( (uint)*_d | INS_IMM )    ); /* OR_IMM     */
  INTERP_JMP( 0x45, !!(REG_DST & INS_SIMM)                  ); /* JSET_IMM   */
  INTERP_ALU( 0x46, *_d = (ulong)( (uint)*_d / INS_IMM )    ); /* UDIV32_IMM */
  INTERP_ALU( 0x47, *_d |= INS_SIMM                         ); /* OR64_IMM   */
  INTERP_ALU( 0x4c, *_d = (ulong)(uint)( *_d | REG_SRC )    ); /* OR_REG     */
  INTERP_JMP( 0x4d, !!(REG_DST & REG_SRC)                   ); /* JSET_REG   */
  INTERP_ALU( 0x4e, uint rsrc = (uint)REG_SRC;                 /* UDIV32_REG */
                    if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                    *_d = (ulong)( (uint)*_d / rsrc )       );
  INTERP_ALU( 0x4f, *_d |= REG_SRC                          ); /* OR64_REG   */

  /* 0x50 - 0x5f ******************************************************/

  INTERP_ALU( 0x54, *_d = (ulong)( (uint)*_d & INS_IMM )    ); /* AND_IMM    */
  INTERP_JMP( 0x55, REG_DST!=INS_SIMM                       ); /* JNE_IMM    */
  INTERP_ALU( 0x56, *_d /= (ulong)INS_IMM                   ); /* UDIV64_IMM */
  INTERP_ALU( 0x57, *_d &= INS_SIMM                         ); /* AND64_IMM  */
  INTERP_ALU( 0x5c, *_d = (ulong)(uint)( *_d & REG_SRC )    ); /* AND_REG    */
  INTERP_JMP( 0x5d, REG_DST!=REG_SRC                        ); /* JNE_REG    */
  INTERP_ALU( 0x5e, ulong rsrc = REG_SRC;                      /* UDIV64_REG */
                    if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                    *_d /= rsrc                             );
  INTERP_ALU( 0x5f, *_d &= REG_SRC                          ); /* AND64_REG  */

  /* 0x60 - 0x6f ******************************************************/

  INTERP_ALU( 0x64, *_d = (ulong)UINT_SHL_WRAP ( (uint)*_d, INS_IMM ) ); /* LSH_IMM    */
  INTERP_JMP( 0x65, (long)REG_DST>(long)INS_SIMM                      ); /* JSGT_IMM   */
  INTERP_ALU( 0x66, *_d = (ulong)( (uint)*_d % INS_IMM )              ); /* UREM32_IMM */
  INTERP_ALU( 0x67, *_d =        ULONG_SHL_WRAP(       *_d, INS_IMM ) ); /* LSH64_IMM  */
  INTERP_ALU( 0x6c, *_d = (ulong)UINT_SHL_WRAP ( (uint)*_d, REG_SRC ) ); /* LSH_REG    */
  INTERP_JMP( 0x6d, (long)REG_DST>(long)REG_SRC                       ); /* JSGT_REG   */
  INTERP_ALU( 0x6e, uint rsrc = (uint)REG_SRC;                           /* UREM32_REG */
                    if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                    *_d = (ulong)( (uint)*_d % rsrc )                 );
  INTERP_ALU( 0x6f, *_d =        ULONG_SHL_WRAP(       *_d, REG_SRC ) ); /* LSH64_REG  */

  /* 0x70 - 0x7f ******************************************************/

  INTERP_ALU( 0x74, *_d = (ulong)UINT_SHR_WRAP ( (uint)*_d,       INS_IMM ) ); /* RSH_IMM    */
  INTERP_JMP( 0x75, (long)REG_DST>=(long)INS_SIMM                           ); /* JSGE_IMM   */
  INTERP_ALU( 0x76, *_d %= (ulong)INS_IMM                                   ); /* UREM64_IMM */
  INTERP_ALU( 0x77, *_d =        ULONG_SHR_WRAP(       *_d,       INS_IMM ) ); /* RSH64_IMM  */
  INTERP_ALU( 0x7c, *_d = (ulong)UINT_SHR_WRAP ( (uint)*_d, (uint)REG_SRC ) ); /* RSH_REG    */
  INTERP_JMP( 0x7d, (long)REG_DST>=(long)REG_SRC                            ); /* JSGE_REG   */
  INTERP_ALU( 0x7e, ulong rsrc = REG_SRC;                                      /* UREM64_REG */
                    if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                    *_d %= rsrc                                             );
  INTERP_ALU( 0x7f, *_d =        ULONG_SHR_WRAP(       *_d,       REG_SRC ) ); /* RSH64_REG  */

  /* 0x80-0x8f ********************************************************/

  INTERP_ALU( 0x84, *_d = (ulong)( -(uint)*_d ) ); /* NEG */

  INTERP_BRANCH_BEGIN(0x85) { /* CALL_IMM */

    /* Agave's order of checks
       (https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/interpreter.rs#L565-L572):
        1. Lookup imm hash in the syscall registry
        2. Lookup imm hash in FunctionRegistry (calldests_test is our equivalent)
        3. Push stack frame
        4. Check PC
        5. Update PC

       We do step 2 first as internal calls are the common case.  This
       is safe because the loader rejects any call destination whose
       hash collides with a syscall.  The PC check also serves as a
       bounds check for the calldests_test call, so it has to precede
       it.  The VM state matches in all ways except error code.

       Note we do the stack push before updating the pc.  This implies
       that the call stack frame gets allocated _before_ checking if the
       call target is valid.  It would be fine to switch the order
       though such would change the precise faulting semantics of
       sigtextbr and sigstack. */

    uint  imm       = INS_IMM;
    ulong target_pc = (ulong)fd_pchash_inverse( imm );
    if( FD_LIKELY( target_pc<text_cnt && fd_sbpf_calldests_test( vm->calldests, target_pc ) ) ) {
      INTERP_STACK_PUSH;
      pc = target_pc - 1UL;
    } else {
      fd_vm_syscall_t const * syscall = fd_vm_syscall_query( imm, vm->syscall_set );
      if( FD_LIKELY( syscall ) ) {
        INTERP_SYSCALL_EXEC;
      } else if( imm==0x71e3cf81U ) {
        /* Special case to handle entrypoint.
           ebpf::hash_symbol_name(b"entrypoint") = 0x71e3cf81, and
           fd_pchash_inverse( 0x71e3cf81U ) = 0xb00c380U */
        INTERP_STACK_PUSH;
        pc = vm->entry_pc - 1UL;
      } else {
        goto sigillbr; /* different return between 0x85 and 0x8d */
      }
    }
  }
  INTERP_BRANCH_END;

  /* SIMD-0178: Static syscalls (SBPF V3+)
     https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/interpreter.rs#L542-L577 */
  INTERP_BRANCH_BEGIN(0x85_static) { /* CALL_IMM (static syscalls) */
    ulong src = INS_SRC;
    uint  imm = INS_IMM;
    if( src == 1UL ) {
      long target_pc_l = fd_long_sat_add( (long)pc, fd_long_sat_add( (long)(int)imm, 1L ) );
      if( FD_UNLIKELY( target_pc_l<0L || (ulong)target_pc_l>=text_cnt ) ) goto sigillbr;
      INTERP_STACK_PUSH;
      pc = (ulong)target_pc_l - 1UL;
    } else if( src == 0UL ) {
      fd_vm_syscall_t const * syscall = fd_vm_syscall_query( imm, vm->syscall_set );
      if( FD_UNLIKELY( !syscall ) ) goto sigillbr;
      INTERP_SYSCALL_EXEC;
    } else {
      goto sigillbr;
    }
  }
  INTERP_BRANCH_END;

  INTERP_ALU   ( 0x86,     *_d = (ulong)( (uint)*_d * INS_IMM )  ); /* LMUL32_IMM */
  INTERP_ST_IMM( 0x87,     sizeof(uint), fd_vm_mem_st_4, INS_IMM ); /* STW        */
  INTERP_ALU   ( 0x87depr, *_d = -*_d                            ); /* NEG64      */
  INTERP_LD    ( 0x8c,     sizeof(uint), fd_vm_mem_ld_4          ); /* LDXW       */

  INTERP_BRANCH_BEGIN(0x8d) { /* CALL_REG */
    ulong rsrc = REG_SRC;
    ulong rdst = REG_DST;
    INTERP_STACK_PUSH;

    ulong sbpf_ver = vm->sbpf_version;
    ulong vaddr = fd_sbpf_callx_uses_src_reg_enabled( sbpf_ver ) ? rsrc
                : fd_sbpf_callx_uses_dst_reg_enabled( sbpf_ver ) ? rdst
                : reg[ INS_IMM & 15U ];

    ulong region    = vaddr >> 32;
    ulong target_pc = ((vaddr & FD_VM_OFFSET_MASK) - vm->text_off) / 8UL;
    if( FD_UNLIKELY( (region!=1UL) | (target_pc>=text_cnt) ) ) goto sigtextbr;
    pc = target_pc - 1UL;
  } INTERP_BRANCH_END;

  INTERP_ALU   ( 0x8e, *_d = (ulong)( (uint)*_d * (uint)REG_SRC ) ); /* LMUL32_REG */
  INTERP_ST_REG( 0x8f, sizeof(uint), fd_vm_mem_st_4, uint         ); /* STXW       */

  /* 0x90 - 0x9f ******************************************************/

  INTERP_ALU( 0x94, *_d = (ulong)( (uint)*_d % INS_IMM ) ); /* MOD_IMM */

  INTERP_BRANCH_BEGIN(0x95) { /* EXIT */
    ulong _fc = vm->frame_cnt;
    if( FD_UNLIKELY( !_fc ) ) goto sigexit;
    _fc--;
    vm->frame_cnt = _fc;
    fd_vm_shadow_t const * sh = &vm->shadow[ _fc ];
    reg[6]  = sh->r6;
    reg[7]  = sh->r7;
    reg[8]  = sh->r8;
    reg[9]  = sh->r9;
    reg[10] = sh->r10;
    pc      = sh->pc;
  }
  INTERP_BRANCH_END;

  INTERP_ALU   ( 0x96,     *_d *= INS_SIMM                         ); /* LMUL64_IMM */
  INTERP_ST_IMM( 0x97,     sizeof(ulong), fd_vm_mem_st_8, INS_SIMM ); /* STQ        */
  INTERP_LD    ( 0x9c,     sizeof(ulong), fd_vm_mem_ld_8           ); /* LDXQ       */
  INTERP_ALU   ( 0x9e,     *_d *= REG_SRC                          ); /* LMUL64_REG */
  INTERP_ST_REG( 0x9f,     sizeof(ulong), fd_vm_mem_st_8, ulong    ); /* STXQ       */
  INTERP_ALU   ( 0x97depr, *_d %= INS_SIMM                         ); /* MOD64_IMM  */
  INTERP_ALU   ( 0x9cdepr, uint  rsrc = (uint)REG_SRC;                /* MOD_REG    */
                           if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                           *_d = (ulong)( (uint)*_d % rsrc )       );
  INTERP_ALU   ( 0x9fdepr, ulong rsrc =       REG_SRC;                /* MOD64_REG  */
                           if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                           *_d %= rsrc                             );

  /* 0xa0 - 0xaf ******************************************************/

  INTERP_ALU( 0xa4, *_d = (ulong)( (uint)*_d ^ INS_IMM ) ); /* XOR_IMM   */
  INTERP_JMP( 0xa5, REG_DST<INS_SIMM                     ); /* JLT_IMM   */
  INTERP_ALU( 0xa7, *_d ^= INS_SIMM                      ); /* XOR64_IMM */
  INTERP_ALU( 0xac, *_d = (ulong)(uint)( *_d ^ REG_SRC ) ); /* XOR_REG   */
  INTERP_JMP( 0xad, REG_DST<REG_SRC                      ); /* JLT_REG   */
  INTERP_ALU( 0xaf, *_d ^= REG_SRC                       ); /* XOR64_REG */

  /* 0xb0 - 0xbf ******************************************************/

  INTERP_ALU( 0xb4,     *_d = (ulong)INS_IMM                                                ); /* MOV_IMM        */
  INTERP_JMP( 0xb5,     REG_DST<=INS_SIMM                                                   ); /* JLE_IMM        */
  INTERP_ALU( 0xb6,     *_d = (ulong)(( (int128)(long)*_d * (int128)(long)INS_SIMM ) >> 64) ); /* SHMUL64_IMM    */
  INTERP_ALU( 0xb7,     *_d = INS_SIMM                                                      ); /* MOV64_IMM      */
  INTERP_ALU( 0xbc,     *_d = (ulong)(long)(int)REG_SRC                                     ); /* MOV_REG        */
  INTERP_ALU( 0xbcdepr, *_d = (ulong)(uint)     REG_SRC                                     ); /* MOV_REG (depr) */
  INTERP_JMP( 0xbd,     REG_DST<=REG_SRC                                                    ); /* JLE_REG        */
  INTERP_ALU( 0xbe,     *_d = (ulong)(( (int128)(long)*_d * (int128)(long)REG_SRC ) >> 64)  ); /* SHMUL64_REG    */
  INTERP_ALU( 0xbf,     *_d = REG_SRC                                                       ); /* MOV64_REG      */

  /* 0xc0 - 0xcf ******************************************************/

  INTERP_ALU( 0xc4, *_d = (ulong)(uint)INT_SHR_WRAP ( (int) *_d,       INS_IMM ) ); /* ARSH_IMM   */
  INTERP_JMP( 0xc5, (long)REG_DST<(long)INS_SIMM                                 ); /* JSLT_IMM   */
  INTERP_ALU( 0xc6, int rdst = (int)*_d;                                            /* SDIV32_IMM */
                    int simm = (int)INS_IMM;
                    if( FD_UNLIKELY( (rdst==INT_MIN) & (simm==-1) ) ) goto sigfpeof;
                    *_d = (ulong)(uint)( rdst / simm )                           );
  INTERP_ALU( 0xc7, *_d = (ulong)      LONG_SHR_WRAP( (long)*_d,       INS_IMM ) ); /* ARSH64_IMM */
  INTERP_ALU( 0xcc, *_d = (ulong)(uint)INT_SHR_WRAP ( (int) *_d, (uint)REG_SRC ) ); /* ARSH_REG   */
  INTERP_JMP( 0xcd, (long)REG_DST<(long)REG_SRC                                  ); /* JSLT_REG   */
  INTERP_ALU( 0xce, int rsrc = (int)REG_SRC;                                        /* SDIV32_REG */
                    if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                    int rdst = (int)*_d;
                    if( FD_UNLIKELY( (rdst==INT_MIN) & (rsrc==-1) ) ) goto sigfpeof;
                    *_d = (ulong)(uint)( rdst / rsrc )                           );
  INTERP_ALU( 0xcf, *_d = (ulong)      LONG_SHR_WRAP( (long)*_d,       REG_SRC ) ); /* ARSH64_REG */

  /* 0xd0 - 0xdf ******************************************************/

  INTERP_ALU( 0xd4, switch( INS_IMM )                   {    /* END_LE     */
                    case 16U: *_d = (ushort)*_d; break;
                    case 32U: *_d = (uint)  *_d; break;
                    case 64U:                    break;
                    default: goto siginv;               } );

  INTERP_JMP( 0xd5, (long)REG_DST<=(long)INS_SIMM         ); /* JSLE_IMM   */

  INTERP_ALU( 0xd6, long rdst = (long)*_d;                   /* SDIV64_IMM */
                    long simm = (long)INS_SIMM;
                    if( FD_UNLIKELY( (rdst==LONG_MIN) & (simm==-1L) ) ) goto sigfpeof;
                    *_d = (ulong)( rdst / simm )          );

  INTERP_ALU( 0xdc, ulong rdst = *_d;
                    switch( INS_IMM )                   {    /* END_BE     */
                    case 16U: *_d = (ulong)fd_ushort_bswap( (ushort)rdst ); break;
                    case 32U: *_d = (ulong)fd_uint_bswap  ( (uint)  rdst ); break;
                    case 64U: *_d =        fd_ulong_bswap (         rdst ); break;
                    default: goto siginv;               } );

  INTERP_JMP( 0xdd, (long)REG_DST<=(long)REG_SRC          ); /* JSLE_REG   */

  INTERP_ALU( 0xde, long rsrc = (long)REG_SRC;               /* SDIV64_REG */
                    if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                    long rdst = (long)*_d;
                    if( FD_UNLIKELY( (rdst==LONG_MIN) & (rsrc==-1L) ) ) goto sigfpeof;
                    *_d = (ulong)( rdst / rsrc )          );

  /* 0xe0 - 0xef ******************************************************/

  INTERP_ALU( 0xe6, int rdst = (int)*_d;                  /* SREM32_IMM */
                    int simm = (int)INS_IMM;
                    if( FD_UNLIKELY( (rdst==INT_MIN) & (simm==-1) ) ) goto sigfpeof;
                    *_d = (ulong)(uint)( rdst % simm ) );

  INTERP_ALU( 0xee, int rsrc = (int)REG_SRC;              /* SREM32_REG */
                    if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                    int rdst = (int)*_d;
                    if( FD_UNLIKELY( (rdst==INT_MIN) & (rsrc==-1) ) ) goto sigfpeof;
                    *_d = (ulong)(uint)( rdst % rsrc ) );

  /* 0xf0 - 0xff ******************************************************/

  INTERP_ALU( 0xf6, long rdst = (long)*_d;                   /* SREM64_IMM */
                    long simm = (long)INS_SIMM;
                    if( FD_UNLIKELY( (rdst==LONG_MIN) & (simm==-1L) ) ) goto sigfpeof;
                    *_d = (ulong)( rdst % simm )          );

  INTERP_ALU( 0xf7, *_d |= (instr & 0xFFFFFFFF00000000UL) ); /* HOR64      */

  INTERP_ALU( 0xfe, long rsrc = (long)REG_SRC;               /* SREM64_REG */
                    if( FD_UNLIKELY( !rsrc ) ) goto sigfpe;
                    long rdst = (long)*_d;
                    if( FD_UNLIKELY( (rdst==LONG_MIN) & (rsrc==-1L) ) ) goto sigfpeof;
                    *_d = (ulong)( rdst % rsrc )          );

  /* SIMD-0377: JMP32
     https://github.com/anza-xyz/sbpf/blob/v0.14.4/src/interpreter.rs#L480-L501

     0x16 - 0xde ******************************************************/

  INTERP_JMP( 0x16_jmp32,    (uint)REG_DST==      INS_IMM  ); /* JEQ32_IMM  */
  INTERP_JMP( 0x1e_jmp32,    (uint)REG_DST==(uint)REG_SRC  ); /* JEQ32_REG  */
  INTERP_JMP( 0x26_jmp32,    (uint)REG_DST>       INS_IMM  ); /* JGT32_IMM  */
  INTERP_JMP( 0x2e_jmp32,    (uint)REG_DST> (uint)REG_SRC  ); /* JGT32_REG  */
  INTERP_JMP( 0x36_jmp32,    (uint)REG_DST>=      INS_IMM  ); /* JGE32_IMM  */
  INTERP_JMP( 0x3e_jmp32,    (uint)REG_DST>=(uint)REG_SRC  ); /* JGE32_REG  */
  INTERP_JMP( 0x46_jmp32, !!((uint)REG_DST &      INS_IMM) ); /* JSET32_IMM */
  INTERP_JMP( 0x4e_jmp32, !!((uint)REG_DST &(uint)REG_SRC) ); /* JSET32_REG */
  INTERP_JMP( 0x56_jmp32,    (uint)REG_DST!=      INS_IMM  ); /* JNE32_IMM  */
  INTERP_JMP( 0x5e_jmp32,    (uint)REG_DST!=(uint)REG_SRC  ); /* JNE32_REG  */
  INTERP_JMP( 0x66_jmp32,    (int) REG_DST> (int) INS_IMM  ); /* JSGT32_IMM */
  INTERP_JMP( 0x6e_jmp32,    (int) REG_DST> (int) REG_SRC  ); /* JSGT32_REG */
  INTERP_JMP( 0x76_jmp32,    (int) REG_DST>=(int) INS_IMM  ); /* JSGE32_IMM */
  INTERP_JMP( 0x7e_jmp32,    (int) REG_DST>=(int) REG_SRC  ); /* JSGE32_REG */
  INTERP_JMP( 0xa6_jmp32,    (uint)REG_DST<       INS_IMM  ); /* JLT32_IMM  */
  INTERP_JMP( 0xae_jmp32,    (uint)REG_DST< (uint)REG_SRC  ); /* JLT32_REG  */
  INTERP_JMP( 0xb6_jmp32,    (uint)REG_DST<=      INS_IMM  ); /* JLE32_IMM  */
  INTERP_JMP( 0xbe_jmp32,    (uint)REG_DST<=(uint)REG_SRC  ); /* JLE32_REG  */
  INTERP_JMP( 0xc6_jmp32,    (int) REG_DST< (int) INS_IMM  ); /* JSLT32_IMM */
  INTERP_JMP( 0xce_jmp32,    (int) REG_DST< (int) REG_SRC  ); /* JSLT32_REG */
  INTERP_JMP( 0xd6_jmp32,    (int) REG_DST<=(int) INS_IMM  ); /* JSLE32_IMM */
  INTERP_JMP( 0xde_jmp32,    (int) REG_DST<=(int) REG_SRC  ); /* JSLE32_REG */

sigtext_or_sigcost:
  if( pc<text_cnt ) goto sigcost; else goto sigtext;
sigtext:     err = FD_VM_ERR_EBPF_EXECUTION_OVERRUN;                                     INTERP_FAULT;                       goto interp_halt;
sigtextbr:   err = FD_VM_ERR_EBPF_CALL_OUTSIDE_TEXT_SEGMENT;                             /* ic current */  /* cu current */  goto interp_halt;
sigstack:    err = FD_VM_ERR_EBPF_CALL_DEPTH_EXCEEDED;                                   /* ic current */  /* cu current */  goto interp_halt;
sigill:      err = FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;                               INTERP_FAULT;                       goto interp_halt;
sigillbr:    err = FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;                               /* ic current */  /* cu current */  goto interp_halt;
siginv:      err = FD_VM_ERR_EBPF_INVALID_INSTRUCTION;                                   INTERP_FAULT;                       goto interp_halt;
sigsegv:     err = fd_vm_generate_access_violation( vm->segv_vaddr, vm->sbpf_version );  INTERP_FAULT;                       goto interp_halt;
sigcost:     err = FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS;                             /* ic current */  cu = 0UL;         goto interp_halt;
sigsyscall:  err = FD_VM_ERR_EBPF_SYSCALL_ERROR;                                         /* ic current */  /* cu current */  goto interp_halt;
sigfpe:      err = FD_VM_ERR_EBPF_DIVIDE_BY_ZERO;                                        INTERP_FAULT;                       goto interp_halt;
sigfpeof:    err = FD_VM_ERR_EBPF_DIVIDE_OVERFLOW;                                       INTERP_FAULT;                       goto interp_halt;
sigexit:     /* err current */                                                           /* ic current */  /* cu current */  goto interp_halt;

interp_halt:

  /* Pack the unpacked execution state into vm to give a precise view of
     the execution when the vm halted. */

  vm->pc = pc;
  vm->cu = cu;

# undef text_cnt
# undef reg

# undef INTERP_JMP
# undef INTERP_ALU
# undef INTERP_ST_REG
# undef INTERP_ST_IMM
# undef INTERP_LD
# undef INTERP_STACK_PUSH
# undef INTERP_FAULT
# undef INTERP_BRANCH_END
# undef INTERP_BRANCH_BEGIN
# undef INTERP_LDDW_EXTRA
# undef INTERP_INSTR_END
# undef INTERP_INSTR_BEGIN
# undef INTERP_NEXT
# undef INTERP_SYSCALL_EXEC
# undef INTERP_SYSCALL_EXEC_DUMP
# undef LONG_SHR_WRAP
# undef INT_SHR_WRAP
# undef UINT_SHR_WRAP
# undef UINT_SHL_WRAP
# undef ULONG_SHR_WRAP
# undef ULONG_SHL_WRAP
# undef INS_SIMM
# undef INS_IMM
# undef INS_OFF
# undef REG_SRC
# undef REG_DST
# undef INS_SRC
# undef INS_DST

# if defined(__clang__)
# pragma clang diagnostic pop
# endif

# if defined(__GNUC__)
# pragma GCC diagnostic pop
# endif
