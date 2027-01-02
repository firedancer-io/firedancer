$(call add-hdrs,fd_bundle_crank.h)
$(call add-objs,fd_bundle_crank,fd_disco,fd_flamenco)
$(call make-unit-test,test_bundle_crank,test_bundle_crank,fd_disco fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_bundle_crank)

$(call add-hdrs,fd_bundle_tile.h)
ifdef FD_HAS_HOSTED
$(call add-objs,fd_bundle_auth fd_bundle_common fd_bundle_jito fd_bundle_harmonic fd_bundle_bam fd_bam_registry,fd_disco)
$(call make-unit-test,test_bam_registry,test_bam_registry,fd_disco fd_waltz fd_tls fd_flamenco fd_tango fd_ballet fd_util)
$(call run-unit-test,test_bam_registry)
$(call make-unit-test,test_bundle_client,test_bundle_client,fd_disco fd_waltz fd_tls fd_flamenco fd_tango fd_ballet fd_util)
$(call run-unit-test,test_bundle_client)
$(call make-unit-test,test_bundle_client_wraparound,test_bundle_client_wraparound,fd_disco fd_waltz fd_tls fd_flamenco fd_tango fd_ballet fd_util)
$(call run-unit-test,test_bundle_client_wraparound)
$(call make-fuzz-test,fuzz_bundle_client,fuzz_bundle_client,fd_disco fd_waltz fd_tls fd_flamenco fd_tango fd_ballet fd_util)
$(call make-fuzz-test,fuzz_bundle_auth_resp,fuzz_bundle_auth_resp,fd_disco fd_waltz fd_tls fd_flamenco fd_tango fd_ballet fd_util)
ifdef FD_HAS_DOUBLE
$(call make-unit-test,test_bundle_tile,test_bundle_tile,fd_disco fd_waltz fd_tls fd_flamenco fd_tango fd_ballet fd_util)
$(call run-unit-test,test_bundle_tile)
endif
endif

ifdef FD_HAS_HOSTED
ifdef FD_HAS_DOUBLE
$(call add-objs,fd_bundle_tile,fd_disco)
endif
endif
