$(call make-lib,fd_util)
# dev/tool-only util the dev validators link: nothing firedancer needs
$(call make-lib,fd_util_extra)
# util only the ctl tools and tests link
$(call make-lib,fd_util_test)
$(call add-hdrs,fd_util_base.h fd_util.h)
$(call add-hdrs,fd_hash.h fd_hash32.h fd_hash_aes.h)
$(call add-objs,fd_hash fd_hash32 fd_hash_legacy fd_util,fd_util)
$(call add-hdrs,fd_version.h)
$(call add-objs,fd_version,fd_util)
$(call make-unit-test,test_util,test_util,fd_util)
$(call run-unit-test,test_util)

ifdef FD_HAS_HOSTED
$(call make-unit-test,test_hash32,test_hash32,fd_util)
$(call run-unit-test,test_hash32)
$(call make-unit-test,test_hash_general,test_hash_general,fd_util)
$(call run-unit-test,test_hash_general)
$(call make-unit-test,bench_hash_general,bench_hash_general,fd_util)
$(call make-unit-test,bench_hash_memcpy,bench_hash_memcpy,fd_util)
$(call make-fuzz-test,fuzz_hash,fuzz_hash,fd_util)
$(call make-unit-test,bench_hash32,bench_hash32,fd_util)
$(call make-fuzz-test,fuzz_hash32,fuzz_hash32,fd_util)
endif

ifndef FD_HAS_UBSAN
# The point of test_util_base is to diagnose compatibility of the build
# target with the FD machine model.  It does this in part by extensively
# probing the linguistic UB/IB behaviors of the target.  As such, we
# expect this test to fail by design if running under ubsan and thus
# don't bother building it if FD_HAS_UBSAN is defined.
$(call make-unit-test,test_util_base,test_util_base,fd_util)
$(call run-unit-test,test_util_base)
endif

include src/app/firedancer/version.mk
define FD_VERSION_GENERATED_H
#define FIREDANCER_COMMIT_REF_CSTR "$(shell git rev-parse --verify -q HEAD 2>/dev/null || echo 0000000000000000000000000000000000000000)"
#define FD_VERSION_MAJOR $(FD_VERSION_MAJOR)
#define FD_VERSION_MINOR $(FD_VERSION_MINOR)
#define FD_VERSION_PATCH $(FD_VERSION_PATCH)
endef
# $(file <...) requires GNU Make 4.2
ifneq ($(if $(wildcard src/util/fd_version_generated.h),$(file <src/util/fd_version_generated.h)),$(FD_VERSION_GENERATED_H))
$(file >src/util/fd_version_generated.h,$(FD_VERSION_GENERATED_H))
endif
$(OBJDIR)/info: src/util/fd_version_generated.h
$(OBJDIR)/obj/util/fd_version.o:     src/util/fd_version_generated.h
$(OBJDIR)/obj/util/fd_version.d:     src/util/fd_version_generated.h
$(OBJDIR)/obj/util/fd_version.check: src/util/fd_version_generated.h
