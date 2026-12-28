ifdef FD_HAS_HOSTED
ifdef FD_HAS_LINUX

$(call make-lib,fddev_shared)

# fddev boot
$(call add-objs,boot/fd_dev_boot,fddev_shared)

# fddev actions
$(call add-objs,commands/bench/bench,fddev_shared)
$(call add-objs,commands/bundle_client,fddev_shared)
$(call add-objs,commands/dev,fddev_shared)
$(call add-objs,commands/dump,fddev_shared)
$(call add-objs,commands/fd_slow_cli,fddev_shared)
$(call add-objs,commands/flame,fddev_shared)
$(OBJDIR)/obj/app/shared_dev/commands/flame.o: src/app/shared_dev/commands/flamegraph_template.html src/app/shared_dev/commands/flamegraph.py
$(call add-objs,commands/load,fddev_shared)
$(call add-objs,commands/metrics_record,fddev_shared)
$(call add-objs,commands/pktgen/pktgen,fddev_shared)
$(call add-objs,commands/txn,fddev_shared)
$(OBJDIR)/obj/app/shared_dev/commands/txn.o: src/app/shared_dev/commands/quic_txn.bin
$(call add-objs,commands/udpecho/udpecho,fddev_shared)
$(call add-objs,commands/wksp,fddev_shared)

# fddev tiles
$(call add-objs,commands/bench/fd_bencho,fddev_shared)
$(call add-objs,commands/bench/fd_benchg,fddev_shared)
$(call add-objs,commands/bench/fd_bench_sign8,fddev_shared)
$(call add-objs,commands/bench/fd_benchs,fddev_shared)
$(call add-objs,commands/pktgen/fd_pktgen_tile,fddev_shared)
$(call add-objs,commands/udpecho/fd_udpecho_tile,fddev_shared)

# fddev configure stages
$(call add-objs,commands/configure/keys,fddev_shared)
$(call add-objs,commands/configure/kill,fddev_shared)
$(call add-objs,commands/configure/genesis,fddev_shared)

endif
endif
