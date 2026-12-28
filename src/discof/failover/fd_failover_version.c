#include "fd_failover_proto.h"
#include "../../waltz/tls/fd_tls.h"

#define FAILOVER_VERSIONS(ENTRY) \
  ENTRY( FD_FAILOVER_VERSION_V1, FD_FAILOVER_AUTH_ED25519, "fd-failover/on-demand/1" )

#define VERSION_ENTRY(version,auth,alpn) { version, auth, alpn },
fd_failover_version_t const fd_failover_versions[] = {
  FAILOVER_VERSIONS( VERSION_ENTRY )
};
#undef VERSION_ENTRY

#define ALPN_WIRE_SZ(version,auth,alpn) + sizeof("" alpn)
FD_STATIC_ASSERT( (0UL FAILOVER_VERSIONS( ALPN_WIRE_SZ ))<=sizeof(((fd_tls_t *)0)->alpn), failover_alpn_capacity );
#undef ALPN_WIRE_SZ
#undef FAILOVER_VERSIONS

ulong const fd_failover_version_cnt = sizeof(fd_failover_versions)/sizeof(fd_failover_versions[0]);
