$(call add-hdrs,fd_asan.h fd_cbmc.h fd_msan.h fd_tsa.h fd_sanitize.h)
ifdef FD_HAS_HOSTED
$(call make-lib,fd_fuzz_stub)
$(call add-objs,fd_fuzz_stub,fd_fuzz_stub)
ifdef FD_HAS_HONGGFUZZ
$(call add-objs,fd_hfuzz_metrics_stubs,fd_util)
endif
endif
ifdef FD_HAS_UBSAN
# Built for CI's pointer-overflow check; not an automatic unit test
$(call make-unit-test,test_ubsan_pointer_overflow,test_ubsan_pointer_overflow,fd_util)
endif
