# Compiled without project warning flags (upstream code, see README.txt).
XKCP_OBJS:=KeccakP-1600-opt64
LIB_OBJS_fd_ballet+=$(patsubst %,$(OBJDIR)/obj/third_party/xkcp/%.o,$(XKCP_OBJS))
$(OBJDIR)/lib/libfd_ballet.a: $(patsubst %,$(OBJDIR)/obj/third_party/xkcp/%.o,$(XKCP_OBJS))

XKCP_CFLAGS_NOWARN:=$(filter-out -W%,$(filter-out -Werror,$(CPPFLAGS) $(CFLAGS)))

$(OBJDIR)/obj/third_party/xkcp/%.o : src/third_party/xkcp/%.c $(OBJDIR)/.flags src/third_party/xkcp/Local.mk
	@$(info CC$(TAB)$(notdir $@))
	$(Q)$(CC) $(XKCP_CFLAGS_NOWARN) $(DEPFLAGS) -c $< -o $@ && $(DEPFIX)

THIRDPARTY_DEPFILES+=$(patsubst %,$(OBJDIR)/obj/third_party/xkcp/%.d,$(XKCP_OBJS))
