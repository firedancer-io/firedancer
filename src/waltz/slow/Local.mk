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

# timer wheel
$(call add-hdrs,fd_wheel.h)
$(call add-objs,fd_wheel,fd_waltz)
$(call make-unit-test,test_wheel,test_wheel,fd_waltz fd_util)
$(call run-unit-test,test_wheel)

# DoS defense (stateless Retry, per-IPv4/24 HS guard, three-tier RX QoS)
$(call add-hdrs,fd_slow_retry.h fd_slow_ip_guard.h fd_slow_qos.h)
$(call add-objs,fd_slow_retry fd_slow_ip_guard fd_slow_qos,fd_waltz)
$(call make-unit-test,test_slow_retry,test_slow_retry,fd_waltz fd_ballet fd_util)
$(call make-unit-test,test_slow_ip_guard,test_slow_ip_guard,fd_waltz fd_ballet fd_util)
$(call make-unit-test,test_slow_qos,test_slow_qos,fd_waltz fd_ballet fd_util)
$(call run-unit-test,test_slow_retry)
$(call run-unit-test,test_slow_ip_guard)
$(call run-unit-test,test_slow_qos)

# QUIC recovery (ACK bitmap, inflight tracker, RFC 9002 loss/CC)
$(call add-hdrs,fd_slow_ack.h fd_slow_inflight.h fd_slow_loss.h)
$(call add-objs,fd_slow_ack fd_slow_inflight fd_slow_loss,fd_waltz)
$(call make-unit-test,test_slow_ack,test_slow_ack,fd_waltz fd_util)
$(call run-unit-test,test_slow_ack)
$(call make-unit-test,test_slow_inflight,test_slow_inflight,fd_waltz fd_util)
$(call run-unit-test,test_slow_inflight)
$(call make-unit-test,test_slow_loss,test_slow_loss,fd_waltz fd_util)
$(call run-unit-test,test_slow_loss)

# Composable QUIC primitives (TLS adapter, conn/HS primitives, zero-copy TX)
$(call add-hdrs,fd_slow_tls.h fd_slow_conn.h fd_slow_timer.h fd_slow_tx.h)
$(call add-objs,fd_slow_tls fd_slow_conn fd_slow_tx,fd_waltz)
$(call make-unit-test,test_slow,test_slow,fd_waltz fd_tls fd_ballet fd_util)
$(call run-unit-test,test_slow)
$(call make-unit-test,test_slow_conformance,test_slow_conformance,fd_waltz fd_tls fd_ballet fd_util)
$(call run-unit-test,test_slow_conformance)
$(call make-unit-test,test_slow_recovery,test_slow_recovery,fd_waltz fd_tls fd_ballet fd_util)
$(call run-unit-test,test_slow_recovery)

# Fuzz targets
ifdef FD_HAS_HOSTED
$(call make-fuzz-test,fuzz_slow_crypto,fuzz_slow_crypto,fd_waltz fd_ballet fd_util)
$(call make-fuzz-test,fuzz_slow_pkt_frame,fuzz_slow_pkt_frame,fd_waltz fd_ballet fd_util)
$(call make-fuzz-test,fuzz_slow_retry,fuzz_slow_retry,fd_waltz fd_ballet fd_util)
$(call make-fuzz-test,fuzz_slow_inflight_wheel,fuzz_slow_inflight_wheel,fd_waltz fd_util)
$(call make-fuzz-test,fuzz_slow_wire,fuzz_slow_wire,fd_waltz fd_tls fd_ballet fd_util)
$(call make-fuzz-test,fuzz_slow_actor,fuzz_slow_actor,fd_waltz fd_tls fd_ballet fd_util)
endif

# CBMC formal proofs
$(call make-proof,proof_slow,fd_slow_proofs.c,--unwind 21)
