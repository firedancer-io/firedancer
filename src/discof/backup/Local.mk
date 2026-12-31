$(call add-objs,fd_snap_pool,fd_discof)
$(call add-objs,fd_ssmanifest_writer fd_txncache_writer,fd_discof)

ifdef FD_HAS_ATOMIC
$(call add-objs,fd_snapmk_tile fd_snapzp_tile fd_snaprd_tile,fd_discof)
$(call add-objs,fd_backup_cache,fd_discof)
ifdef FD_HAS_LINUX
$(call add-objs,fd_snapsv_tile,fd_discof)
$(call make-unit-test,test_snapsv,test_snapsv,fd_discof fd_disco fd_waltz fd_tango fd_ballet fd_util)
$(call run-unit-test,test_snapsv)
$(call make-unit-test,test_snapsv_tile,test_snapsv_tile,fd_discof fd_disco fd_waltz fd_tango fd_ballet fd_util)
$(call run-unit-test,test_snapsv_tile)
$(call make-fuzz-test,fuzz_snapsv,fuzz_snapsv,fd_discof fd_disco fd_waltz fd_tango fd_ballet fd_util)
endif # FD_HAS_LINUX
endif # FD_HAS_ATOMIC

ifdef FD_HAS_HOSTED
ifdef FD_HAS_INT128
$(call make-unit-test,test_snap_roundtrip,test_snap_roundtrip,fd_discof fd_flamenco_test fd_flamenco fd_tango fd_ballet fd_util fd_disco)
$(call run-unit-test,test_snap_roundtrip)
ifdef FD_HAS_ATOMIC
$(call make-unit-test,test_backup_disk,test_backup_disk,fd_discof fd_flamenco fd_tango fd_ballet fd_util fd_disco)
$(call run-unit-test,test_backup_disk)
$(call make-unit-test,test_backup_cache,test_backup_cache,fd_discof fd_flamenco fd_tango fd_ballet fd_util fd_disco)
$(call run-unit-test,test_backup_cache)
$(call make-unit-test,test_backup_loc,test_backup_loc,fd_discof fd_flamenco fd_tango fd_ballet fd_util fd_disco)
$(call run-unit-test,test_backup_loc)
$(call make-unit-test,test_snapzp_tile,test_snapzp_tile,fd_discof fd_disco fd_flamenco fd_tango fd_ballet fd_util)
$(call run-unit-test,test_snapzp_tile)
$(call make-unit-test,test_snaprd_tile,test_snaprd_tile,fd_discof fd_disco fd_flamenco fd_tango fd_ballet fd_util)
$(call run-unit-test,test_snaprd_tile)
$(call make-unit-test,test_snapmk_tile,test_snapmk_tile,fd_discof fd_disco fd_flamenco fd_tango fd_ballet fd_util)
$(call run-unit-test,test_snapmk_tile)
endif # FD_HAS_ATOMIC
endif # FD_HAS_INT128
endif # FD_HAS_HOSTED
