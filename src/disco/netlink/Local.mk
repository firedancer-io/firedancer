ifdef FD_HAS_LINUX
$(call add-hdrs,fd_netlink_tile.h)
$(call add-objs,fd_netlink_tile,fd_disco)
$(call make-unit-test,test_netlink_bond,test_netlink_bond,fd_disco fd_waltz fd_tango fd_util)
$(call run-unit-test,test_netlink_bond)
endif
