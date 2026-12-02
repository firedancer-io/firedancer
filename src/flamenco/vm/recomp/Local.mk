ifdef FD_HAS_X86
ifdef FD_HAS_HOSTED
$(call add-hdrs,fd_recomp.h fd_recomp_ir.h fd_recomp_idiv.h fd_recomp_x86.h)
$(call add-objs,fd_recomp_frontend fd_recomp_opt fd_recomp_x86 fd_recomp,fd_flamenco)

$(call make-unit-test,test_vm_recomp,test_vm_recomp,fd_flamenco_test fd_flamenco fd_ballet fd_util fd_disco,$(BLST_LIBS))
$(call run-unit-test,test_vm_recomp)
endif
endif
