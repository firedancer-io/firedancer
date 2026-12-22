MLKEM_CFLAGS_NOWARN:=$(filter-out -W%,$(filter-out -Werror,$(CPPFLAGS) $(CFLAGS)))
MLKEM_CFLAGS_NOWARN+=-DMLK_CONFIG_PARAMETER_SET=768 -DMLK_CONFIG_NO_RANDOMIZED_API -Isrc/third_party/mlkem-native
MLKEM_OBJS:=$(OBJDIR)/obj/third_party/mlkem-native/mlkem_native.o

# MSan cannot track stores made by assembly
ifndef FD_HAS_MSAN
ifneq ($(FD_HAS_X86)$(FD_HAS_ARM),)
MLKEM_CFLAGS_NOWARN+=-DMLK_CONFIG_USE_NATIVE_BACKEND_ARITH -DMLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
MLKEM_OBJS+=$(OBJDIR)/obj/third_party/mlkem-native/mlkem_native_asm.o
ASM_DEPFILES+=$(OBJDIR)/obj/third_party/mlkem-native/mlkem_native_asm.d
endif
endif

$(OBJDIR)/obj/third_party/mlkem-native/mlkem_native.o : src/third_party/mlkem-native/mlkem_native.c $(OBJDIR)/.flags src/third_party/mlkem-native/Local.mk
	@$(info CC$(TAB)$(notdir $@))
	$(Q)$(CC) $(MLKEM_CFLAGS_NOWARN) $(DEPFLAGS) -c $< -o $@ && $(DEPFIX)

$(OBJDIR)/obj/third_party/mlkem-native/mlkem_native_asm.o : src/third_party/mlkem-native/mlkem_native_asm.S $(OBJDIR)/.flags src/third_party/mlkem-native/Local.mk
	@$(info AS$(TAB)$(notdir $@))
	$(Q)$(CC) $(MLKEM_CFLAGS_NOWARN) $(DEPFLAGS) -c $< -o $@ && $(DEPFIX)

THIRDPARTY_DEPFILES+=$(OBJDIR)/obj/third_party/mlkem-native/mlkem_native.d

LIB_OBJS_fd_ballet+=$(MLKEM_OBJS)
$(OBJDIR)/lib/libfd_ballet.a: $(MLKEM_OBJS)
