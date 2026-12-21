# QUIC core library
$(call add-hdrs,fd_slow_base.h)

# QUIC wire format (frames & transport parameters)
$(call add-hdrs,fd_slow_frame.h fd_slow_tp.h)
$(call add-objs,fd_slow_frame fd_slow_tp,fd_waltz)
$(call make-unit-test,test_slow_frame,test_slow_frame,fd_waltz fd_ballet fd_util)
$(call run-unit-test,test_slow_frame)
