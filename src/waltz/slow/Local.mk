# QUIC core library
$(call add-hdrs,fd_slow_base.h)

# QUIC wire format (frames & transport parameters)
$(call add-hdrs,fd_slow_frame.h fd_slow_tp.h)
$(call add-objs,fd_slow_frame fd_slow_tp,fd_waltz)
$(call make-unit-test,test_slow_frame,test_slow_frame,fd_waltz fd_ballet fd_util)
$(call run-unit-test,test_slow_frame)

# DoS defense (stateless Retry, per-IPv4/24 HS guard)
$(call add-hdrs,fd_slow_retry.h fd_slow_ip_guard.h)
$(call add-objs,fd_slow_retry fd_slow_ip_guard,fd_waltz)
$(call make-unit-test,test_slow_retry,test_slow_retry,fd_waltz fd_ballet fd_util)
$(call make-unit-test,test_slow_ip_guard,test_slow_ip_guard,fd_waltz fd_ballet fd_util)
$(call run-unit-test,test_slow_retry)
$(call run-unit-test,test_slow_ip_guard)
