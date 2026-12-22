$(call add-hdrs,fd_mlkem768.h)
$(call add-objs,fd_mlkem768,fd_ballet)
$(call make-unit-test,test_mlkem768,test_mlkem768,fd_ballet fd_util)
$(call run-unit-test,test_mlkem768)
