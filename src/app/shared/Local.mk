ifdef FD_HAS_HOSTED
ifdef FD_HAS_LINUX

$(call make-lib,fdctl_shared)

$(call add-objs,fd_bootinfo,fdctl_shared)
$(call add-objs,fd_config fd_config_parse fd_auto_net fd_config_json,fdctl_shared)
$(call add-objs,fd_obj_callbacks,fdctl_shared)
$(call make-unit-test,test_config_parse,test_config_parse,fd_firedancer fdctl_shared fdctl_platform fd_disco fd_waltz fd_ballet fd_tango fd_util)
$(call run-unit-test,test_config_parse)
$(call make-unit-test,test_auto_net,test_auto_net,fd_firedancer fdctl_shared fdctl_platform fd_disco fd_waltz fd_ballet fd_tango fd_util)
$(call run-unit-test,test_auto_net)
$(call make-unit-test,test_config_json,test_config_json,fd_firedancer fdctl_shared fdctl_platform fd_disco fd_waltz fd_ballet fd_tango fd_util)
$(call run-unit-test,test_config_json)
$(call make-unit-test,test_iavf_configure,test_iavf_configure,fd_firedancer fdctl_shared fdctl_platform fd_disco fd_waltz fd_ballet fd_tango fd_util)
$(call run-unit-test,test_iavf_configure)
ifdef FD_HAS_ALLOCA
$(call make-unit-test,test_monitor,commands/monitor/test_monitor,fd_firedancer fdctl_shared fdctl_platform fd_disco fd_waltz fd_ballet fd_tango fd_util)
$(call run-unit-test,test_monitor)
endif # FD_HAS_ALLOCA
$(call make-fuzz-test,fuzz_fdctl_config,fuzz_fdctl_config,fd_firedancer fdctl_shared fdctl_platform fd_disco fd_waltz fd_ballet fd_tango fd_util)

$(call add-objs,boot/fd_boot,fdctl_shared)

$(call add-objs,commands/help,fdctl_shared)
$(call add-objs,commands/keys,fdctl_shared)
$(call add-objs,commands/mem,fdctl_shared)
$(call add-objs,commands/metrics,fdctl_shared)
$(call add-objs,commands/netconf,fdctl_shared)
$(call add-objs,commands/ps,fdctl_shared)
$(call add-objs,commands/ready,fdctl_shared)
$(call add-objs,commands/version,fdctl_shared)
$(call add-objs,commands/configure/configure,fdctl_shared)
$(call add-objs,commands/configure/mlx5,fdctl_shared)
$(call add-objs,commands/configure/iavf,fdctl_shared)
$(call add-objs,commands/configure/bonding,fdctl_shared)
$(call add-objs,commands/configure/ethtool-channels,fdctl_shared)
$(call add-objs,commands/configure/ethtool-offloads,fdctl_shared)
$(call add-objs,commands/configure/ethtool-loopback,fdctl_shared)
$(call add-objs,commands/configure/irq-affinity,fdctl_shared)
$(call add-objs,commands/configure/irq-balance,fdctl_shared)
$(call add-objs,commands/configure/fd_ethtool_ioctl,fdctl_shared)
$(call add-objs,commands/configure/fd_irqbalance_client,fdctl_shared)
$(call add-objs,commands/configure/hugetlbfs,fdctl_shared)
$(call add-objs,commands/configure/hyperthreads,fdctl_shared)
$(call add-objs,commands/configure/sysctl,fdctl_shared)
$(call add-objs,commands/configure/sysfs-poll,fdctl_shared)
$(call add-objs,commands/configure/snapshots,fdctl_shared)
$(call add-objs,commands/configure/fd_cpu_isolation,fdctl_shared)
$(call add-objs,commands/configure/kworkers,fdctl_shared)
$(call add-objs,commands/configure/cpuset,fdctl_shared)
$(call add-objs,commands/configure/nohz-full,fdctl_shared)
$(call add-objs,commands/configure/rcu-nocbs,fdctl_shared)
$(call add-objs,commands/configure/console,fdctl_shared)
ifdef FD_HAS_ALLOCA
$(call add-objs,commands/monitor/monitor commands/monitor/helper,fdctl_shared)
$(call add-objs,commands/watch/watch,fdctl_shared)
endif # FD_HAS_ALLOCA
$(call add-objs,commands/run/run commands/run/run1,fdctl_shared)

endif
endif
