MLDSA_CFLAGS_NOWARN:=$(filter-out -W%,$(filter-out -Werror,$(CPPFLAGS) $(CFLAGS)))
MLDSA_CFLAGS_NOWARN+=-DMLD_CONFIG_MULTILEVEL_BUILD -DMLD_CONFIG_NO_RANDOMIZED_API -Isrc/third_party/mldsa-native
MLDSA_C_OBJS:= \
  $(OBJDIR)/obj/third_party/mldsa-native/mldsa44_native.o \
  $(OBJDIR)/obj/third_party/mldsa-native/mldsa65_native.o \
  $(OBJDIR)/obj/third_party/mldsa-native/mldsa87_native.o
MLDSA_OBJS:=$(MLDSA_C_OBJS)

# MSan cannot track stores made by assembly
ifndef FD_HAS_MSAN
ifneq ($(FD_HAS_X86)$(FD_HAS_ARM),)
MLDSA_CFLAGS_NOWARN+=-DMLD_CONFIG_USE_NATIVE_BACKEND_ARITH -DMLD_CONFIG_USE_NATIVE_BACKEND_FIPS202
MLDSA_OBJS+=$(OBJDIR)/obj/third_party/mldsa-native/mldsa_native_asm.o
ASM_DEPFILES+=$(OBJDIR)/obj/third_party/mldsa-native/mldsa_native_asm.d
endif
endif

$(OBJDIR)/obj/third_party/mldsa-native/mldsa44_native.o : src/third_party/mldsa-native/mldsa_native.c $(OBJDIR)/.flags src/third_party/mldsa-native/Local.mk
	@$(info CC$(TAB)$(notdir $@))
	$(Q)$(CC) $(MLDSA_CFLAGS_NOWARN) -DMLD_CONFIG_PARAMETER_SET=44 -DMLD_CONFIG_MULTILEVEL_WITH_SHARED $(DEPFLAGS) -c $< -o $@ && $(DEPFIX)

$(OBJDIR)/obj/third_party/mldsa-native/mldsa65_native.o : src/third_party/mldsa-native/mldsa_native.c $(OBJDIR)/.flags src/third_party/mldsa-native/Local.mk
	@$(info CC$(TAB)$(notdir $@))
	$(Q)$(CC) $(MLDSA_CFLAGS_NOWARN) -DMLD_CONFIG_PARAMETER_SET=65 -DMLD_CONFIG_MULTILEVEL_NO_SHARED $(DEPFLAGS) -c $< -o $@ && $(DEPFIX)

$(OBJDIR)/obj/third_party/mldsa-native/mldsa87_native.o : src/third_party/mldsa-native/mldsa_native.c $(OBJDIR)/.flags src/third_party/mldsa-native/Local.mk
	@$(info CC$(TAB)$(notdir $@))
	$(Q)$(CC) $(MLDSA_CFLAGS_NOWARN) -DMLD_CONFIG_PARAMETER_SET=87 -DMLD_CONFIG_MULTILEVEL_NO_SHARED $(DEPFLAGS) -c $< -o $@ && $(DEPFIX)

$(OBJDIR)/obj/third_party/mldsa-native/mldsa_native_asm.o : src/third_party/mldsa-native/mldsa_native_asm.S $(OBJDIR)/.flags src/third_party/mldsa-native/Local.mk
	@$(info AS$(TAB)$(notdir $@))
	$(Q)$(CC) $(MLDSA_CFLAGS_NOWARN) -DMLD_CONFIG_PARAMETER_SET=44 -DMLD_CONFIG_MULTILEVEL_WITH_SHARED $(DEPFLAGS) -c $< -o $@ && $(DEPFIX)

THIRDPARTY_DEPFILES+=$(MLDSA_C_OBJS:.o=.d)

LIB_OBJS_fd_ballet+=$(MLDSA_OBJS)
$(OBJDIR)/lib/libfd_ballet.a: $(MLDSA_OBJS)
