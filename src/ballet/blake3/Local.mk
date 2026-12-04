$(call add-hdrs,fd_blake3.h)
# FD_BLAKE3_CRC=1 (crc/Local.mk; the default) takes the fd_blake3.h API from the generated
# crc/fd_blake3_crc.c; FD_BLAKE3_CRC=0 builds the objects below.
# SVE2 builds keep the tree's blake3 (its SVE2 backend) unless FD_BLAKE3_CRC=1 is given.
ifdef FD_HAS_SVE2
FD_BLAKE3_CRC?=0
endif
FD_BLAKE3_CRC?=1
ifeq ($(FD_BLAKE3_CRC),0)
$(call add-objs,fd_blake3,fd_ballet)
$(call add-objs,fd_blake3_ref,fd_ballet)
ifdef FD_HAS_SSE
$(call add-objs,fd_blake3_sse41,fd_ballet)
endif
ifdef FD_HAS_AVX512
$(call add-objs,fd_blake3_avx512,fd_ballet)
endif
ifdef FD_HAS_AVX
$(call add-objs,fd_blake3_avx2,fd_ballet)
endif
ifdef FD_HAS_SVE2
$(call add-objs,fd_blake3_sve2,fd_ballet)
endif
endif
TEST_BLAKE3_OBJS:=test_blake3

$(call make-unit-test,test_blake3,$(TEST_BLAKE3_OBJS),$(if $(filter-out 0,$(FD_BLAKE3_CRC)),fd_ballet_test) fd_ballet fd_util)
$(call run-unit-test,test_blake3)
ifdef FD_HAS_HOSTED
$(call make-fuzz-test,fuzz_blake3,fuzz_blake3,fd_ballet fd_util)
endif
