$(call add-hdrs,fd_features.h fd_features_generated.h fd_features_store.h)
$(call add-objs,fd_features fd_features_generated fd_features_store,fd_flamenco)
ifdef FD_HAS_HOSTED
$(call make-unit-test,test_features_store,test_features_store,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_features_store)
endif
