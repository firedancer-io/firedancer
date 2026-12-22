$(call add-hdrs,fd_mldsa44.h)
$(call add-objs,fd_mldsa44,fd_ballet)
$(call make-unit-test,test_mldsa44,test_mldsa44,fd_ballet fd_util)
$(call run-unit-test,test_mldsa44)
