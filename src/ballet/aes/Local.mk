$(call add-hdrs,fd_aes_base.h fd_aes_gcm.h fd_aes_gcm_ref.h)
ifdef FD_HAS_AESNI
$(call add-objs,fd_aes_base_x86,fd_ballet)
ifneq ($(and $(FD_HAS_AVX512),$(FD_HAS_GFNI)),)
$(call add-objs,fd_aes_gcm_avx10,fd_ballet)
else
$(call add-objs,fd_aes_gcm_aesni,fd_ballet)
endif
# portable backend: production only without AESNI, else exercised by test_aes
TEST_AES_OBJS:=test_aes fd_aes_base_ref fd_aes_gcm_ref fd_aes_gcm_ref_ghash
else
$(call add-objs,fd_aes_base_ref fd_aes_gcm_ref fd_aes_gcm_ref_ghash,fd_ballet)
TEST_AES_OBJS:=test_aes
endif
$(call make-unit-test,test_aes,$(TEST_AES_OBJS),fd_ballet fd_util)
$(call run-unit-test,test_aes)
