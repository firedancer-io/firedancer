$(call add-hdrs,fd_alut.h)

$(call add-hdrs,fd_accdb_svm.h)
$(call add-objs,fd_accdb_svm,fd_flamenco)

$(call add-hdrs,fd_blockhashes.h)
$(call add-objs,fd_blockhashes,fd_flamenco)

$(call add-hdrs,fd_blockhash_queues.h)
$(call add-objs,fd_blockhash_queues,fd_flamenco)
ifdef FD_HAS_HOSTED
$(call make-unit-test,test_blockhash_queues,test_blockhash_queues,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_blockhash_queues)
endif

$(call add-objs,fd_core_bpf_migration,fd_flamenco)

$(call add-hdrs,fd_bpf_frames.h)
$(call add-objs,fd_bpf_frames,fd_flamenco)
ifdef FD_HAS_HOSTED
$(call make-unit-test,test_bpf_frames,test_bpf_frames,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_bpf_frames)
endif

$(call add-hdrs,fd_executor.h)
$(call add-objs,fd_executor,fd_flamenco)

$(call add-hdrs,fd_hashes.h)
$(call add-objs,fd_hashes,fd_flamenco)
ifdef FD_HAS_HOSTED
$(call make-unit-test,test_hashes,test_hashes,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_hashes)
endif

$(call add-hdrs,fd_pubkey_utils.h)
$(call add-objs,fd_pubkey_utils,fd_flamenco)

$(call add-hdrs,fd_slot_params.h)
$(call add-objs,fd_slot_params,fd_flamenco)
ifdef FD_HAS_HOSTED
$(call make-unit-test,test_slot_params,test_slot_params,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_slot_params)
endif

$(call add-hdrs,fd_txncache_shmem.h fd_txncache.h)
$(call add-objs,fd_txncache_shmem fd_txncache,fd_flamenco)

$(call add-hdrs,fd_cost_tracker.h)
$(call add-objs,fd_cost_tracker,fd_flamenco)
$(call add-hdrs,fd_cost_tracker_store.h)
$(call add-objs,fd_cost_tracker_store,fd_flamenco)
ifdef FD_HAS_HOSTED
$(call make-unit-test,test_cost_tracker,test_cost_tracker,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_cost_tracker)
$(call make-unit-test,test_cost_tracker_store,test_cost_tracker_store,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_cost_tracker_store)
endif

$(call add-hdrs,fd_compute_budget_details.h)
$(call add-objs,fd_compute_budget_details,fd_flamenco)

$(call add-hdrs,fd_borrowed_account.h)
$(call add-objs,fd_borrowed_account,fd_flamenco)

ifdef FD_HAS_HOSTED
$(call make-unit-test,test_borrowed_account,test_borrowed_account,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_borrowed_account)

$(call make-unit-test,test_bundle_exec,test_bundle_exec,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_bundle_exec)

$(call make-unit-test,test_programdata_delayvis,test_programdata_delayvis,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_programdata_delayvis)
$(call make-unit-test,test_runtime_alut,test_runtime_alut,fd_flamenco_test fd_flamenco fd_tango fd_ballet fd_util fd_disco)
$(call run-unit-test,test_runtime_alut)
endif

$(call add-hdrs,fd_bank.h)
$(call add-objs,fd_bank,fd_flamenco)
ifdef FD_HAS_HOSTED
$(call make-unit-test,test_bank,test_bank,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_bank)
endif

ifdef FD_HAS_HOSTED
$(call make-unit-test,test_txncache,test_txncache,fd_flamenco fd_ballet fd_util)
$(call make-fuzz-test,fuzz_txncache_fork_graph,fuzz_txncache_fork_graph,fd_flamenco fd_ballet fd_util)
endif

$(call add-hdrs,fd_runtime.h fd_runtime_err.h fd_runtime_const.h fd_runtime_stack.h fd_runtime_stack_tmpl.h fd_runtime_helpers.h)
$(call add-objs,fd_runtime,fd_flamenco)
ifdef FD_HAS_HOSTED
$(call make-unit-test,test_lamports_per_byte_feature_gates,test_lamports_per_byte_feature_gates,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_lamports_per_byte_feature_gates)
$(call make-unit-test,test_raise_block_limit_feature_gates,test_raise_block_limit_feature_gates,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_raise_block_limit_feature_gates)
$(call make-unit-test,test_runtime_sysvar_cache,test_runtime_sysvar_cache,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_runtime_sysvar_cache)
$(call make-unit-test,test_vat_refresh_vote_accounts,test_vat_refresh_vote_accounts,fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_vat_refresh_vote_accounts)
$(call make-unit-test,test_define_ltds_fee_only_semantics,test_define_ltds_fee_only_semantics,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_define_ltds_fee_only_semantics)
$(call make-unit-test,test_accounts_resize_delta,tests/test_accounts_resize_delta,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_accounts_resize_delta)
$(call make-unit-test,test_fee_reward,tests/test_fee_reward,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_fee_reward)
ifdef FD_HAS_DOUBLE
$(call make-unit-test,test_inflation_rewards,tests/test_inflation_rewards,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_inflation_rewards)
endif
$(call make-unit-test,test_fee_calculator,tests/test_fee_calculator,fd_flamenco_test fd_flamenco fd_ballet fd_util fd_disco)
$(call run-unit-test,test_fee_calculator)
$(call make-unit-test,test_cost_model,tests/test_cost_model,fd_flamenco_test fd_flamenco fd_ballet fd_util fd_disco)
$(call run-unit-test,test_cost_model)
$(call make-unit-test,test_feature_activation,tests/test_feature_activation,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_feature_activation)
$(call make-unit-test,test_leader_info,tests/test_leader_info,fd_flamenco_test fd_flamenco fd_ballet fd_util)
$(call run-unit-test,test_leader_info)
endif

$(call add-hdrs,fd_system_ids.h)
$(call add-objs,fd_system_ids,fd_flamenco)
$(call make-unit-test,test_system_ids,test_system_ids,fd_flamenco fd_util fd_ballet)
$(call run-unit-test,test_system_ids)

ifdef FD_HAS_HOSTED
$(call run-unit-test,test_txncache)
endif
