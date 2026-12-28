# QUIC core library
$(call add-hdrs,fd_slow_base.h)

# QUIC cryptography & wire format
$(call add-hdrs,fd_slow_crypto.h fd_slow_key.h fd_slow_pkt.h fd_slow_frame.h fd_slow_tp.h)
$(call add-objs,fd_slow_crypto fd_slow_key fd_slow_pkt fd_slow_frame fd_slow_tp,fd_waltz)
$(call make-unit-test,test_slow_crypto,test_slow_crypto,fd_waltz fd_ballet fd_util)
$(call make-unit-test,test_slow_pkt,test_slow_pkt,fd_waltz fd_ballet fd_util)
$(call make-unit-test,test_slow_frame,test_slow_frame,fd_waltz fd_ballet fd_util)
$(call run-unit-test,test_slow_crypto)
$(call run-unit-test,test_slow_pkt)
$(call run-unit-test,test_slow_frame)

# Fuzz targets
ifdef FD_HAS_HOSTED
$(call make-fuzz-test,fuzz_slow_crypto,fuzz_slow_crypto,fd_waltz fd_ballet fd_util)
$(call make-fuzz-test,fuzz_slow_pkt_frame,fuzz_slow_pkt_frame,fd_waltz fd_ballet fd_util)
endif
