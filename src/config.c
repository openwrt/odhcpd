#include <ctype.h>
#include <fcntl.h>
#include <resolv.h>
#include <signal.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <net/if.h>
#include <string.h>
#include <sys/stat.h>

#include <uci.h>
#include <uci_blob.h>
#include <libubox/utils.h>
#include <libubox/avl.h>
#include <libubox/avl-cmp.h>
#include <libubox/list.h>
#include <libubox/vlist.h>

#include "odhcpd.h"
#include "router.h"
#include "dhcpv6-pxe.h"
#include "dhcpv4.h"
#include "dhcpv6-ia.h"
#include "statefiles.h"

static struct blob_buf b;

static int lease_cfg_cmp(const void *k1, const void *k2, void *ptr);
static void lease_cfg_update(struct vlist_tree *tree, struct vlist_node *node_new,
			     struct vlist_node *node_old);

struct vlist_tree lease_cfgs = VLIST_TREE_INIT(lease_cfgs, lease_cfg_cmp,
					       lease_cfg_update, true, false);

AVL_TREE(interfaces, avl_strcmp, false, NULL);
struct config config = {
	.main_dhcpv4 = false,
#ifdef WITH_UBUS
	.use_ubus = true,
#else
	.use_ubus = false,
#endif /* WITH_UBUS */
	.dhcp_hostsdir = NULL,
	.dhcp_leasedir = NULL,
	.ra_piodir = NULL,
	.ra_piodir_fd = -1,
	.uci_cfgdir = NULL,
	.log_level = LOG_WARNING,
	.log_level_cmdline = false,
	.log_syslog = true,
	.default_duid = { 0 },
	.default_duid_len = 0,
};

struct sys_conf sys_conf = {
	.posix_tz = NULL, // "timezone"
	.posix_tz_len = 0,
	.tzdb_tz = NULL, // "zonename"
	.tzdb_tz_len = 0,
	.ntp_server_all = false,
	.ntp_server_ifaces = NULL,
	.ntp_server_ifaces_cnt = 0,
};

#define HOSTID_LEN_MIN	12
#define HOSTID_LEN_MAX	64
#define HOSTID_LEN_DEFAULT HOSTID_LEN_MIN

#define PD_MIN_LEN_MAX		64
#define PD_MIN_LEN_DEFAULT	62

enum {
	IPV6_PXE_URL,
	IPV6_PXE_ARCH,
	IPV6_PXE_MAX
};

static const struct blobmsg_policy ipv6_pxe_attrs[IPV6_PXE_MAX] = {
	[IPV6_PXE_URL] = {.name = "url", .type = BLOBMSG_TYPE_STRING },
	[IPV6_PXE_ARCH] = {.name = "arch", .type = BLOBMSG_TYPE_INT32 },
};

const struct uci_blob_param_list ipv6_pxe_attr_list = {
	.n_params = IPV6_PXE_MAX,
	.params = ipv6_pxe_attrs,
};

enum {
	IFACE_ATTR_INTERFACE,
	IFACE_ATTR_IFNAME,
	IFACE_ATTR_NETWORKID,
	IFACE_ATTR_DYNAMICDHCP,
	IFACE_ATTR_LEASETIME,
	IFACE_ATTR_DHCPV4_POOL_START,
	IFACE_ATTR_DHCPV4_POOL_LIMIT,
	IFACE_ATTR_MASTER,
	IFACE_ATTR_UPSTREAM,
	IFACE_ATTR_RA,
	IFACE_ATTR_DHCPV4,
	IFACE_ATTR_DHCPV6,
	IFACE_ATTR_NDP,
	IFACE_ATTR_ROUTER,
	IFACE_ATTR_DNS,
	IFACE_ATTR_DNR,
	IFACE_ATTR_DNS_SERVICE,
	IFACE_ATTR_DNS_DOMAIN_SEARCH,
	IFACE_ATTR_DHCPV6_RAW,
	IFACE_ATTR_DHCPV6_ASSIGNALL,
	IFACE_ATTR_DHCPV6_PD_PREFERRED,
	IFACE_ATTR_DHCPV6_PD,
	IFACE_ATTR_DHCPV6_PD_MIN_LEN,
	IFACE_ATTR_DHCPV6_NA,
	IFACE_ATTR_DHCPV6_HOSTID_LEN,
	IFACE_ATTR_RA_DEFAULT,
	IFACE_ATTR_RA_FLAGS,
	IFACE_ATTR_RA_SLAAC,
	IFACE_ATTR_RA_OFFLINK,
	IFACE_ATTR_RA_PREFERENCE,
	IFACE_ATTR_RA_ADVROUTER,
	IFACE_ATTR_RA_MININTERVAL,
	IFACE_ATTR_RA_MAXINTERVAL,
	IFACE_ATTR_RA_LIFETIME,
	IFACE_ATTR_RA_REACHABLETIME,
	IFACE_ATTR_RA_RETRANSTIME,
	IFACE_ATTR_RA_HOPLIMIT,
	IFACE_ATTR_RA_MTU,
	IFACE_ATTR_RA_DNS,
	IFACE_ATTR_RA_PREF64,
	IFACE_ATTR_NDPROXY_ROUTING,
	IFACE_ATTR_NDPROXY_SLAVE,
	IFACE_ATTR_NDP_FROM_LINK_LOCAL,
	IFACE_ATTR_PREFIX_FILTER,
	IFACE_ATTR_MAX_PREFERRED_LIFETIME,
	IFACE_ATTR_MAX_VALID_LIFETIME,
	IFACE_ATTR_NTP,
	IFACE_ATTR_CAPTIVE_PORTAL_URI,
	IFACE_ATTR_IPV6_ONLY_PREFERRED,
	IFACE_ATTR_DHCPV6_RELAY_SERVERS,
	IFACE_ATTR_HOSTSDIR,
	IFACE_ATTR_MAX
};

static const struct blobmsg_policy iface_attrs[IFACE_ATTR_MAX] = {
	[IFACE_ATTR_INTERFACE] = { .name = "interface", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_IFNAME] = { .name = "ifname", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_NETWORKID] = { .name = "networkid", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_DYNAMICDHCP] = { .name = "dynamicdhcp", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_LEASETIME] = { .name = "leasetime", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_DHCPV4_POOL_START] = { .name = "start", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_DHCPV4_POOL_LIMIT] = { .name = "limit", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_MASTER] = { .name = "master", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_UPSTREAM] = { .name = "upstream", .type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_RA] = { .name = "ra", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_DHCPV4] = { .name = "dhcpv4", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_DHCPV6] = { .name = "dhcpv6", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_NDP] = { .name = "ndp", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_ROUTER] = { .name = "router", .type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_DNS] = { .name = "dns", .type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_DNR] = { .name = "dnr", .type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_DNS_SERVICE] = { .name = "dns_service", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_DNS_DOMAIN_SEARCH] = { .name = "domain", .type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_DHCPV6_RAW] = { .name = "dhcpv6_raw", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_DHCPV6_ASSIGNALL] = { .name ="dhcpv6_assignall", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_DHCPV6_PD_PREFERRED] = { .name = "dhcpv6_pd_preferred", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_DHCPV6_PD] = { .name = "dhcpv6_pd", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_DHCPV6_PD_MIN_LEN] = { .name = "dhcpv6_pd_min_len", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_DHCPV6_NA] = { .name = "dhcpv6_na", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_DHCPV6_HOSTID_LEN] = { .name = "dhcpv6_hostidlength", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_DEFAULT] = { .name = "ra_default", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_FLAGS] = { .name = "ra_flags", . type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_RA_SLAAC] = { .name = "ra_slaac", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_RA_OFFLINK] = { .name = "ra_offlink", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_RA_PREFERENCE] = { .name = "ra_preference", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_RA_ADVROUTER] = { .name = "ra_advrouter", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_RA_MININTERVAL] = { .name = "ra_mininterval", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_MAXINTERVAL] = { .name = "ra_maxinterval", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_LIFETIME] = { .name = "ra_lifetime", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_REACHABLETIME] = { .name = "ra_reachabletime", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_RETRANSTIME] = { .name = "ra_retranstime", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_HOPLIMIT] = { .name = "ra_hoplimit", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_MTU] = { .name = "ra_mtu", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_RA_DNS] = { .name = "ra_dns", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_RA_PREF64] = { .name = "ra_pref64", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_NDPROXY_ROUTING] = { .name = "ndproxy_routing", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_NDPROXY_SLAVE] = { .name = "ndproxy_slave", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_NDP_FROM_LINK_LOCAL] = { .name = "ndp_from_link_local", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_PREFIX_FILTER] = { .name = "prefix_filter", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_MAX_PREFERRED_LIFETIME] = { .name = "max_preferred_lifetime", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_MAX_VALID_LIFETIME] = { .name = "max_valid_lifetime", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_NTP] = { .name = "ntp", .type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_CAPTIVE_PORTAL_URI] = { .name = "captive_portal_uri", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_IPV6_ONLY_PREFERRED] = { .name = "ipv6_only_preferred", .type = BLOBMSG_TYPE_INT32 },
	[IFACE_ATTR_DHCPV6_RELAY_SERVERS] = { .name = "dhcpv6_relay_servers", .type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_HOSTSDIR] = { .name = "hostsdir", .type = BLOBMSG_TYPE_STRING },
};

const struct uci_blob_param_list interface_attr_list = {
	.n_params = IFACE_ATTR_MAX,
	.params = iface_attrs,
};

const struct blobmsg_policy lease_cfg_attrs[LEASE_CFG_ATTR_MAX] = {
	[LEASE_CFG_ATTR_IPV4] = { .name = "ip", .type = BLOBMSG_TYPE_STRING },
	[LEASE_CFG_ATTR_MAC] = { .name = "mac", .type = BLOBMSG_TYPE_ARRAY },
	[LEASE_CFG_ATTR_DUID] = { .name = "duid", .type = BLOBMSG_TYPE_ARRAY },
	[LEASE_CFG_ATTR_HOSTID] = { .name = "hostid", .type = BLOBMSG_TYPE_STRING },
	[LEASE_CFG_ATTR_LEASETIME] = { .name = "leasetime", .type = BLOBMSG_TYPE_STRING },
	[LEASE_CFG_ATTR_NAME] = { .name = "name", .type = BLOBMSG_TYPE_STRING },
	[LEASE_CFG_ATTR_INTERFACE] = { .name = "interface", .type = BLOBMSG_TYPE_ARRAY },
};

const struct uci_blob_param_list lease_cfg_attr_list = {
	.n_params = LEASE_CFG_ATTR_MAX,
	.params = lease_cfg_attrs,
};

enum {
	ODHCPD_ATTR_MAINDHCP,
	ODHCPD_ATTR_LOGLEVEL,
	ODHCPD_ATTR_HOSTSDIR,
	ODHCPD_ATTR_LEASEDIR,
	ODHCPD_ATTR_PIODIR,
	ODHCPD_ATTR_MAX
};

static const struct blobmsg_policy odhcpd_attrs[ODHCPD_ATTR_MAX] = {
	[ODHCPD_ATTR_MAINDHCP] = { .name = "maindhcp", .type = BLOBMSG_TYPE_BOOL },
	[ODHCPD_ATTR_LOGLEVEL] = { .name = "loglevel", .type = BLOBMSG_TYPE_INT32 },
	[ODHCPD_ATTR_HOSTSDIR] = { .name = "hostsdir", .type = BLOBMSG_TYPE_STRING },
	[ODHCPD_ATTR_LEASEDIR] = { .name = "leasedir", .type = BLOBMSG_TYPE_STRING },
	[ODHCPD_ATTR_PIODIR] = { .name = "piodir", .type = BLOBMSG_TYPE_STRING },
};

const struct uci_blob_param_list odhcpd_attr_list = {
	.n_params = ODHCPD_ATTR_MAX,
	.params = odhcpd_attrs,
};

enum {
	SYSTEM_ATTR_TIMEZONE,
	SYSTEM_ATTR_ZONENAME,
	SYSTEM_ATTR_MAX
};

static const struct blobmsg_policy system_attrs[SYSTEM_ATTR_MAX] = {
	[SYSTEM_ATTR_TIMEZONE] = { .name = "timezone", .type = BLOBMSG_TYPE_STRING },
	[SYSTEM_ATTR_ZONENAME] = { .name = "zonename", .type = BLOBMSG_TYPE_STRING },
};

const struct uci_blob_param_list system_attr_list = {
	.n_params = SYSTEM_ATTR_MAX,
	.params = system_attrs,
};

enum {
	TIMESERVER_ATTR_ENABLED,
	TIMESERVER_ATTR_ENABLE_SERVER,
	TIMESERVER_ATTR_INTERFACE,
	TIMESERVER_ATTR_MAX
};

static const struct blobmsg_policy timeserver_attrs[TIMESERVER_ATTR_MAX] = {
	[TIMESERVER_ATTR_ENABLED] = { .name = "enabled", .type = BLOBMSG_TYPE_BOOL },
	[TIMESERVER_ATTR_ENABLE_SERVER] = { .name = "enable_server", .type = BLOBMSG_TYPE_BOOL },
	[TIMESERVER_ATTR_INTERFACE] = { .name = "interface", .type = BLOBMSG_TYPE_ARRAY },
};

const struct uci_blob_param_list timeserver_attr_list = {
	.n_params = TIMESERVER_ATTR_MAX,
	.params = timeserver_attrs,
};

enum {
	CHRONY_ALLOW_ATTR_INTERFACE,
	CHRONY_ALLOW_ATTR_MAX
};

static const struct blobmsg_policy chrony_allow_attrs[CHRONY_ALLOW_ATTR_MAX] = {
	[CHRONY_ALLOW_ATTR_INTERFACE] = { .name = "interface", .type = BLOBMSG_TYPE_ARRAY },
};

const struct uci_blob_param_list chrony_allow_attr_list = {
	.n_params = CHRONY_ALLOW_ATTR_MAX,
	.params = chrony_allow_attrs,
};

enum {
	GLOBAL_ATTR_DUID,
	GLOBAL_ATTR_MAX
};

static const struct blobmsg_policy global_attrs[GLOBAL_ATTR_MAX] = {
	[GLOBAL_ATTR_DUID] = { .name = "dhcp_default_duid", .type = BLOBMSG_TYPE_STRING },
};

const struct uci_blob_param_list global_attr_list = {
	.n_params = GLOBAL_ATTR_MAX,
	.params = global_attrs,
};

static const struct { const char *name; uint8_t flag; } ra_flags[] = {
	{ .name = "managed-config", .flag = ND_RA_FLAG_MANAGED },
	{ .name = "other-config", .flag = ND_RA_FLAG_OTHER },
	{ .name = "home-agent", .flag = ND_RA_FLAG_HOME_AGENT },
	{ .name = "none", . flag = 0 },
	{ .name = NULL, },
};

// https://www.iana.org/assignments/dns-svcb/dns-svcb.xhtml
enum svc_param_keys {
	DNR_SVC_MANDATORY,
	DNR_SVC_ALPN,
	DNR_SVC_NO_DEFAULT_ALPN,
	DNR_SVC_PORT,
	DNR_SVC_IPV4HINT,
	DNR_SVC_ECH,
	DNR_SVC_IPV6HINT,
	DNR_SVC_DOHPATH,
	DNR_SVC_OHTTP,
	DNR_SVC_MAX,
};

static const char *svc_param_key_names[DNR_SVC_MAX] = {
	[DNR_SVC_MANDATORY] = "mandatory",
	[DNR_SVC_ALPN] = "alpn",
	[DNR_SVC_NO_DEFAULT_ALPN] = "no-default-alpn",
	[DNR_SVC_PORT] = "port",
	[DNR_SVC_IPV4HINT] = "ipv4hint",
	[DNR_SVC_ECH] = "ech",
	[DNR_SVC_IPV6HINT] = "ipv6hint",
	[DNR_SVC_DOHPATH] = "dohpath",
	[DNR_SVC_OHTTP] = "ohttp",
};

static void set_interface_defaults(struct interface *iface)
{
	iface->ignore = true;
	iface->dhcpv4 = MODE_DISABLED;
	iface->dhcpv6 = MODE_DISABLED;
	iface->ra = MODE_DISABLED;
	iface->ndp = MODE_DISABLED;
	iface->learn_routes = 1;
	iface->ndp_from_link_local = true;
	iface->cached_linklocal_valid = false;
	iface->dhcp_leasetime = 43200;
	iface->max_preferred_lifetime = ND_PREFERRED_LIMIT;
	iface->max_valid_lifetime = ND_VALID_LIMIT;
	iface->captive_portal_uri = NULL;
	iface->dhcpv4_pool_start = 0;
	iface->dhcpv4_pool_limit = 0;
	iface->dhcpv6_assignall = true;
	iface->dhcpv6_pd = true;
	iface->dhcpv6_pd_preferred = false;
	iface->dhcpv6_pd_min_len = PD_MIN_LEN_DEFAULT;
	iface->dhcpv6_na = true;
	iface->dhcpv6_hostid_len = HOSTID_LEN_DEFAULT;
	iface->dns_service = true;
	iface->ra_flags = ND_RA_FLAG_OTHER;
	iface->ra_slaac = true;
	iface->ra_maxinterval = 600;
	/*
	 * RFC4861: MinRtrAdvInterval: Default: 0.33 * MaxRtrAdvInterval If
	 * MaxRtrAdvInterval >= 9 seconds; otherwise, the Default is MaxRtrAdvInterval.
	 */
	iface->ra_mininterval = iface->ra_maxinterval/3;
	iface->ra_lifetime = ND_PREFERRED_LIMIT; /* RFC9096 §3.4 */
	iface->ra_dns = true;
	iface->pio_update = false;
	statefiles_dirty(iface);
}

static void clean_interface(struct interface *iface)
{
	free(iface->dns_addrs4);
	free(iface->dns_addrs6);
	free(iface->dns_search);
	free(iface->upstream);
	free(iface->dhcpv4_routers);
	free(iface->dhcpv6_raw);
	free(iface->dhcpv4_ntp);
	free(iface->dhcpv6_ntp);
	free(iface->dhcpv6_relay_server_addrs6);
	free(iface->dhcpv6_sntp);
	free(iface->captive_portal_uri);
	free(iface->hostsdir);
	for (unsigned i = 0; i < iface->dnr_cnt; i++) {
		free(iface->dnr[i].adn);
		free(iface->dnr[i].addr4);
		free(iface->dnr[i].addr6);
		free(iface->dnr[i].svc);
	}
	free(iface->dnr);
	free(iface->pios);
	memset(&iface->ra, 0, sizeof(*iface) - offsetof(struct interface, ra));
	set_interface_defaults(iface);
}

static void close_interface(struct interface *iface)
{
	avl_delete(&interfaces, &iface->avl);

	router_setup_interface(iface, false);
	dhcpv6_setup_interface(iface, false);
	ndp_setup_interface(iface, false);
	dhcpv4_setup_interface(iface, false);
	dhcpv4_free_leases(iface);

	/* make sure timer is not on the timeouts list before freeing */
	uloop_timeout_cancel(&iface->timer_rs);

	statefiles_close_interface(iface);
	clean_interface(iface);
	free(iface->oaddrs4);
	free(iface->addr6);
	free(iface->ifname);
	free(iface);
}

static int parse_mode(const char *mode)
{
	if (!strcmp(mode, "disabled"))
		return MODE_DISABLED;
	else if (!strcmp(mode, "server"))
		return MODE_SERVER;
	else if (!strcmp(mode, "relay"))
		return MODE_RELAY;
	else if (!strcmp(mode, "hybrid"))
		return MODE_HYBRID;
	else
		return -1;
}

static int parse_ra_flags(uint8_t *flags, struct blob_attr *attr)
{
	struct blob_attr *cur;
	unsigned rem;

	blobmsg_for_each_attr(cur, attr, rem) {
		int i;

		if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING)
			continue;

				if (!blobmsg_check_attr(cur, false))
						continue;

		for (i = 0; ra_flags[i].name; i++) {
			if (!strcmp(ra_flags[i].name, blobmsg_get_string(cur))) {
				*flags |= ra_flags[i].flag;
				break;
			}
		}

		if (!ra_flags[i].name)
			return -1;
	}

	return 0;
}

static int uci_log_level = LOG_WARNING;

static void set_global_config(struct uci_section *s)
{
	struct blob_attr *tb[GLOBAL_ATTR_MAX], *c;

	blob_buf_init(&b, 0);
	uci_to_blob(&b, s, &global_attr_list);
	blobmsg_parse(global_attrs, GLOBAL_ATTR_MAX, tb, blob_data(b.head), blob_len(b.head));

	if ((c = tb[GLOBAL_ATTR_DUID])) {
		size_t len = blobmsg_data_len(c) / 2;

		config.default_duid_len = 0;
		if (len >= DUID_MIN_LEN && len <= DUID_MAX_LEN) {
			ssize_t r = odhcpd_unhexlify(config.default_duid, len, blobmsg_get_string(c));
			if (r >= DUID_MIN_LEN)
				config.default_duid_len = r;
		}
	}
}

static void set_config(struct uci_section *s)
{
	struct blob_attr *tb[ODHCPD_ATTR_MAX], *c;

	blob_buf_init(&b, 0);
	uci_to_blob(&b, s, &odhcpd_attr_list);
	blobmsg_parse(odhcpd_attrs, ODHCPD_ATTR_MAX, tb, blob_data(b.head), blob_len(b.head));

	if ((c = tb[ODHCPD_ATTR_MAINDHCP]))
		config.main_dhcpv4 = blobmsg_get_bool(c);

	if ((c = tb[ODHCPD_ATTR_HOSTSDIR])) {
		free(config.dhcp_hostsdir);
		config.dhcp_hostsdir = strdup(blobmsg_get_string(c));
	}

	if ((c = tb[ODHCPD_ATTR_LEASEDIR])) {
		free(config.dhcp_leasedir);
		config.dhcp_leasedir = strdup(blobmsg_get_string(c));
	}

	if ((c = tb[ODHCPD_ATTR_PIODIR])) {
		free(config.ra_piodir);
		config.ra_piodir = strdup(blobmsg_get_string(c));
	}

	if ((c = tb[ODHCPD_ATTR_LOGLEVEL]))
		uci_log_level = blobmsg_get_u32(c) & LOG_PRIMASK;
}

/* Reset the global options to their defaults before loading the config */
static void reset_config(void)
{
	config.default_duid_len = 0;
	config.main_dhcpv4 = false;
	uci_log_level = LOG_WARNING;

	free(config.dhcp_hostsdir);
	config.dhcp_hostsdir = NULL;
	free(config.dhcp_leasedir);
	config.dhcp_leasedir = NULL;
	free(config.ra_piodir);
	config.ra_piodir = NULL;
}

/* Apply the global options once all odhcpd sections are read */
static void apply_config(void)
{
	if (config.log_level != uci_log_level && !config.log_level_cmdline) {
		/* Announce the change even if the new level hides notices */
		config.log_level = max(uci_log_level, LOG_NOTICE);
		if (config.log_syslog)
			setlogmask(LOG_UPTO(config.log_level));
		notice("Log level set to %d", uci_log_level);

		config.log_level = uci_log_level;
		if (config.log_syslog)
			setlogmask(LOG_UPTO(config.log_level));
	}

	statefiles_setup_dirfd(config.ra_piodir, &config.ra_piodir_fd);
}

/* Set a time zone string, an empty one as unset */
static void set_tz_string(const char *src, uint8_t **dst, size_t *dst_len)
{
	free(*dst);
	*dst = NULL;
	*dst_len = 0;

	if (*src && (*dst = (uint8_t *)strdup(src)))
		*dst_len = strlen(src);
}

static void set_timezone_info_from_uci(struct uci_section *s)
{
	struct blob_attr *tb[SYSTEM_ATTR_MAX], *c;

	blob_buf_init(&b, 0);
	uci_to_blob(&b, s, &system_attr_list);
	blobmsg_parse(system_attrs, SYSTEM_ATTR_MAX, tb, blob_data(b.head), blob_len(b.head));

	if ((c = tb[SYSTEM_ATTR_TIMEZONE]))
		set_tz_string(blobmsg_get_string(c), &sys_conf.posix_tz, &sys_conf.posix_tz_len);

	if ((c = tb[SYSTEM_ATTR_ZONENAME]))
		set_tz_string(blobmsg_get_string(c), &sys_conf.tzdb_tz, &sys_conf.tzdb_tz_len);
}

static bool append_elem(void **arr, size_t *cnt, const void *elem, size_t elem_sz)
{
	void *tmp = realloc(*arr, (*cnt + 1) * elem_sz);

	if (!tmp)
		return false;

	memcpy((uint8_t *)tmp + (*cnt) * elem_sz, elem, elem_sz);
	*arr = tmp;
	(*cnt)++;
	return true;
}

/* Forget the local NTP server */
static void clear_ntp_server(void)
{
	for (size_t i = 0; i < sys_conf.ntp_server_ifaces_cnt; i++)
		free(sys_conf.ntp_server_ifaces[i]);
	free(sys_conf.ntp_server_ifaces);
	sys_conf.ntp_server_ifaces = NULL;
	sys_conf.ntp_server_ifaces_cnt = 0;
	sys_conf.ntp_server_all = false;
}

/* Add an interface (logical or device name) the local NTP server serves */
static bool add_ntp_server_iface(const char *name)
{
	char *copy = strdup(name);

	if (!copy)
		return false;

	if (!append_elem((void **)&sys_conf.ntp_server_ifaces,
			 &sys_conf.ntp_server_ifaces_cnt, &copy, sizeof(copy))) {
		free(copy);
		return false;
	}

	return true;
}

/* Read whether ntpd (busybox or ntp.org) runs as a server, and on which interfaces */
static void set_ntp_server_from_uci(struct uci_section *s)
{
	struct blob_attr *tb[TIMESERVER_ATTR_MAX], *c, *cur;
	size_t rem;

	blob_buf_init(&b, 0);
	uci_to_blob(&b, s, &timeserver_attr_list);
	blobmsg_parse(timeserver_attrs, TIMESERVER_ATTR_MAX, tb, blob_data(b.head), blob_len(b.head));

	if ((c = tb[TIMESERVER_ATTR_ENABLED]) && !blobmsg_get_bool(c))
		return;

	if (!(c = tb[TIMESERVER_ATTR_ENABLE_SERVER]) || !blobmsg_get_bool(c))
		return;

	/* No interfaces listed: it serves all of them */
	c = tb[TIMESERVER_ATTR_INTERFACE];
	if (!c || blobmsg_check_array(c, BLOBMSG_TYPE_STRING) <= 0) {
		sys_conf.ntp_server_all = true;
		return;
	}

	blobmsg_for_each_attr(cur, c, rem)
		if (!add_ntp_server_iface(blobmsg_get_string(cur)))
			error("Failed to store the NTP server interface %s", blobmsg_get_string(cur));
}

/* Read the interfaces chronyd serves NTP on (allow sections) */
static void set_ntp_server_from_chrony_uci(struct uci_section *s)
{
	struct blob_attr *tb[CHRONY_ALLOW_ATTR_MAX], *c, *cur;
	size_t rem;

	blob_buf_init(&b, 0);
	uci_to_blob(&b, s, &chrony_allow_attr_list);
	blobmsg_parse(chrony_allow_attrs, CHRONY_ALLOW_ATTR_MAX, tb, blob_data(b.head), blob_len(b.head));

	if (!(c = tb[CHRONY_ALLOW_ATTR_INTERFACE]))
		return;

	blobmsg_for_each_attr(cur, c, rem)
		if (!add_ntp_server_iface(blobmsg_get_string(cur)))
			error("Failed to store the NTP server interface %s", blobmsg_get_string(cur));
}

/* Parse a time in seconds with an optional unit, or "infinite" */
static _o_nonnull bool parse_leasetime(struct blob_attr *c, uint32_t *time)
{
	const char *val = blobmsg_get_string(c);
	unsigned long long t;
	uint32_t unit;
	char *endptr;

	if (!strcmp(val, "infinite")) {
		*time = UINT32_MAX;
		return true;
	}

	if (!isdigit((unsigned char)*val))
		return false;

	t = strtoull(val, &endptr, 10);
	switch (*endptr) {
	case '\0':
	case 's':
		unit = 1;
		break;
	case 'm':
		unit = 60;
		break;
	case 'h':
		unit = 60 * 60;
		break;
	case 'd':
		unit = 24 * 60 * 60;
		break;
	case 'w':
		unit = 7 * 24 * 60 * 60;
		break;
	default:
		return false;
	}

	if ((*endptr && endptr[1]) || t > UINT32_MAX / unit)
		return false;

	*time = max(t * unit, 60);
	return true;
}

/* Parse a host ID of 1 to 16 hex digits */
static _o_nonnull bool parse_hostid(const char *val, uint64_t *hostid)
{
	size_t len;

	/* Skip an optional "0x" prefix */
	if (!strncmp(val, "0x", 2))
		val += 2;

	len = strspn(val, "0123456789abcdefABCDEF");

	if (!len || val[len] || len > 2 * sizeof(*hostid))
		return false;

	*hostid = strtoull(val, NULL, 16);
	return true;
}

static void free_lease_cfg(struct lease_cfg *lease_cfg)
{
	if (!lease_cfg)
		return;

	free(lease_cfg->hostname);
	free(lease_cfg->uci_section);
	free(lease_cfg);
}

static bool parse_duid(struct duid *duid, struct blob_attr *c)
{
	const char *duid_str = blobmsg_get_string(c);
	size_t duid_str_len = blobmsg_data_len(c) - 1;
	ssize_t duid_len;
	const char *iaid_str;

	/* We support a hex string with either "<DUID>", or "<DUID>%<IAID>" */
	iaid_str = strrchr(duid_str, '%');
	if (iaid_str) {
		size_t iaid_str_len = strlen(++iaid_str);
		char *end;

		/* IAID = uint32, RFC9915, §21.4, §21.5, §21.21 */
		if (iaid_str_len < 1 || iaid_str_len > 2 * sizeof(uint32_t)) {
			error("Invalid IAID length '%s'", iaid_str);
			return false;
		}

		errno = 0;
		duid->iaid = strtoul(iaid_str, &end, 16);
		if (errno || *end != '\0') {
			error("Invalid IAID '%s'", iaid_str);
			return false;
		}

		duid->iaid_set = true;
		duid_str_len -= (iaid_str_len + 1);
	}

	if (duid_str_len < DUID_MIN_LEN * 2 || duid_str_len > DUID_MAX_LEN * 2 || duid_str_len % 2) {
		error("Invalid DUID length '%.*s'", (int)duid_str_len, duid_str);
		return false;
	}

	duid_len = odhcpd_unhexlify(duid->id, duid_str_len / 2, duid_str);
	if (duid_len < 0) {
		error("Invalid DUID '%.*s'", (int)duid_str_len, duid_str);
		return false;
	}

	duid->len = duid_len;
	return true;
}

static int cmp_iface_name(const void *a, const void *b)
{
	return strcmp(*(char * const *)a, *(char * const *)b);
}

/* Log an invalid option of a host section */
static void log_invalid_host_attr(struct blob_attr **tb, const char *uci_section, int attr)
{
	const char *host = tb[LEASE_CFG_ATTR_NAME] ?
		blobmsg_get_string(tb[LEASE_CFG_ATTR_NAME]) : uci_section;

	error("Invalid %s value configured for host '%s'",
	      lease_cfg_attrs[attr].name, host ? host : "");
}

int config_set_lease_cfg_from_blobmsg(struct blob_attr *ba, const char *uci_section)
{
	struct blob_attr *tb[LEASE_CFG_ATTR_MAX], *c;
	struct lease_cfg *lease_cfg = NULL;
	int mac_count = 0;
	struct ether_addr *macs;
	int duid_count = 0;
	struct duid *duids;
	int iface_count = 0;
	size_t names_buf_len = 0;
	char **iface_names;
	char *names_buf;

	blobmsg_parse(lease_cfg_attrs, LEASE_CFG_ATTR_MAX, tb, blob_data(ba), blob_len(ba));

	if ((c = tb[LEASE_CFG_ATTR_MAC])) {
		mac_count = blobmsg_check_array_len(c, BLOBMSG_TYPE_STRING, blob_raw_len(c));
		if (mac_count < 0) {
			log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_MAC);
			goto err;
		}
	}

	if ((c = tb[LEASE_CFG_ATTR_DUID])) {
		duid_count = blobmsg_check_array_len(c, BLOBMSG_TYPE_STRING, blob_raw_len(c));
		if (duid_count < 0) {
			log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_DUID);
			goto err;
		}
	}

	if ((c = tb[LEASE_CFG_ATTR_INTERFACE])) {
		struct blob_attr *cur;
		size_t rem;

		iface_count = blobmsg_check_array_len(c, BLOBMSG_TYPE_STRING, blob_raw_len(c));
		if (iface_count < 0) {
			log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_INTERFACE);
			goto err;
		}

		blobmsg_for_each_attr(cur, c, rem) {
			if (!*blobmsg_get_string(cur)) {
				log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_INTERFACE);
				goto err;
			}

			names_buf_len += strlen(blobmsg_get_string(cur)) + 1;
		}
	}

	lease_cfg = calloc_a(sizeof(*lease_cfg),
			     &macs, mac_count * sizeof(*macs),
			     &duids, duid_count * sizeof(*duids),
			     &iface_names, iface_count * sizeof(*iface_names),
			     &names_buf, names_buf_len);
	if (!lease_cfg)
		goto err;

	if ((c = tb[LEASE_CFG_ATTR_MAC])) {
		struct blob_attr *cur;
		size_t rem;
		int i = 0;

		lease_cfg->mac_count = mac_count;
		lease_cfg->macs = macs;

		blobmsg_for_each_attr(cur, c, rem) {
			if (!ether_aton_r(blobmsg_get_string(cur), &lease_cfg->macs[i++])) {
				log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_MAC);
				goto err;
			}
		}
	}

	if ((c = tb[LEASE_CFG_ATTR_DUID])) {
		struct blob_attr *cur;
		size_t rem;
		unsigned i = 0;

		lease_cfg->duid_count = duid_count;
		lease_cfg->duids = duids;

		blobmsg_for_each_attr(cur, c, rem) {
			if (!parse_duid(&duids[i++], cur)) {
				log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_DUID);
				goto err;
			}
		}
	}

	if ((c = tb[LEASE_CFG_ATTR_INTERFACE])) {
		struct blob_attr *cur;
		size_t rem;
		int i = 0;

		lease_cfg->iface_count = iface_count;
		lease_cfg->iface_names = iface_names;

		blobmsg_for_each_attr(cur, c, rem) {
			iface_names[i++] = strcpy(names_buf, blobmsg_get_string(cur));
			names_buf += strlen(names_buf) + 1;
		}

		/* Sorted, so that the order in the config doesn't change the key */
		qsort(iface_names, iface_count, sizeof(*iface_names), cmp_iface_name);
	}

	/* Keep a host section without a hostname, reject it over ubus */
	if ((c = tb[LEASE_CFG_ATTR_NAME])) {
		if (!odhcpd_hostname_valid(blobmsg_get_string(c))) {
			log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_NAME);
			if (!uci_section)
				goto err;
		} else {
			lease_cfg->hostname = strdup(blobmsg_get_string(c));
			if (!lease_cfg->hostname)
				goto err;
		}
	}

	if (uci_section) {
		lease_cfg->uci_section = strdup(uci_section);
		if (!lease_cfg->uci_section)
			goto err;
	}

	if ((c = tb[LEASE_CFG_ATTR_IPV4])) {
		const char *ip = blobmsg_get_string(c);

		if (!strcmp(ip, "ignore"))
			lease_cfg->ignore4 = true;
		else if (inet_pton(AF_INET, blobmsg_get_string(c), &lease_cfg->ipv4) != 1) {
			log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_IPV4);
			goto err;
		}
	}

	if ((c = tb[LEASE_CFG_ATTR_HOSTID])) {
		const char *iid = blobmsg_get_string(c);

		if (!strcmp(iid, "ignore")) {
			lease_cfg->ignore6 = true;
		} else if (!parse_hostid(iid, &lease_cfg->hostid)) {
			log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_HOSTID);
			goto err;
		}
	} else {
		uint32_t i4a = ntohl(lease_cfg->ipv4.s_addr) & 0xff;
		lease_cfg->hostid = ((i4a / 100) << 8) | (((i4a % 100) / 10) << 4) | (i4a % 10);
	}

	/* Keep a host section with the interface's lease time, reject it over ubus */
	if ((c = tb[LEASE_CFG_ATTR_LEASETIME]) && !parse_leasetime(c, &lease_cfg->leasetime)) {
		log_invalid_host_attr(tb, uci_section, LEASE_CFG_ATTR_LEASETIME);
		if (!uci_section)
			goto err;
	}

	INIT_LIST_HEAD(&lease_cfg->dhcpv6_leases);
	INIT_LIST_HEAD(&lease_cfg->duid_recs);
	vlist_add(&lease_cfgs, &lease_cfg->node, lease_cfg);
	return 0;

err:
	free_lease_cfg(lease_cfg);
	return -1;
}

static int set_lease_cfg_from_uci(struct uci_section *s)
{
	blob_buf_init(&b, 0);
	uci_to_blob(&b, s, &lease_cfg_attr_list);

	return config_set_lease_cfg_from_blobmsg(b.head, s->e.name);
}

/* Parse NTP Options for DHCPv6 Address */
static int parse_ntp_options(uint16_t *dhcpv6_ntp_len, struct in6_addr addr6, uint8_t **dhcpv6_ntp)
{
	uint16_t sub_opt = 0, sub_len = htons(IPV6_ADDR_LEN);
	uint16_t ntp_len = IPV6_ADDR_LEN + 4;
	uint8_t *ntp;
	size_t pos = *dhcpv6_ntp_len;

	ntp = realloc(*dhcpv6_ntp, pos + ntp_len);
	if (!ntp)
		return -1;

	*dhcpv6_ntp = ntp;

	if (IN6_IS_ADDR_MULTICAST(&addr6))
		sub_opt = htons(NTP_SUBOPTION_MC_ADDR);
	else
		sub_opt = htons(NTP_SUBOPTION_SRV_ADDR);

	memcpy(ntp + pos, &sub_opt, sizeof(sub_opt));
	pos += sizeof(sub_opt);
	memcpy(ntp + pos, &sub_len, sizeof(sub_len));
	pos += sizeof(sub_len);
	memcpy(ntp + pos, &addr6, IPV6_ADDR_LEN);

	*dhcpv6_ntp_len += ntp_len;

	return 0;
}

/* Parse NTP Options for FQDN */
static int parse_ntp_fqdn(uint16_t *dhcpv6_ntp_len, char *fqdn, uint8_t **dhcpv6_ntp)
{
	size_t fqdn_len = strlen(fqdn);
	uint16_t sub_opt = 0, sub_len = 0, ntp_len = 0;
	uint8_t *ntp;
	size_t pos = *dhcpv6_ntp_len;
	uint8_t buf[256] = {0};

	if (fqdn_len > 0 && fqdn[fqdn_len - 1] == '.')
		fqdn[fqdn_len - 1] = 0;

	int len = dn_comp(fqdn, buf, sizeof(buf), NULL, NULL);
	if (len <= 0)
		return -1;

	ntp_len = len + 4;

	ntp = realloc(*dhcpv6_ntp, pos + ntp_len);
	if (!ntp)
		return -1;

	*dhcpv6_ntp = ntp;

	sub_opt = htons(NTP_SUBOPTION_SRV_FQDN);
	sub_len = htons(len);

	memcpy(ntp + pos, &sub_opt, sizeof(sub_opt));
	pos += sizeof(sub_opt);
	memcpy(ntp + pos, &sub_len, sizeof(sub_len));
	pos += sizeof(sub_len);
	memcpy(ntp + pos, buf, len);

	*dhcpv6_ntp_len += ntp_len;

	return 0;
}

/* Parse DNR Options */
static int parse_dnr_str(char *str, struct interface *iface)
{
	struct dnr_options dnr = {0};
	size_t adn_len;
	uint8_t adn_buf[256] = {0};
	char *saveptr1, *saveptr2;

	char *priority;
	priority = strtok_r(str, " \f\n\r\t\v", &saveptr1);
	if (!priority) {
		goto err;
	} else if (sscanf(priority, "%" SCNu16, &dnr.priority) != 1) {
		error("Unable to parse priority '%s'", priority);
		goto err;
	} else if (dnr.priority == 0) {
		error("Invalid priority '%s'", priority);
		goto err;
	}

	char *adn;
	adn = strtok_r(NULL, " \f\n\r\t\v", &saveptr1);
	if (!adn)
		goto err;

	adn_len = strlen(adn);
	if (adn_len > 0 && adn[adn_len - 1] == '.')
		adn[adn_len - 1] = '\0';

	if (adn_len >= sizeof(adn_buf)) {
		error("Hostname '%s' too long", adn);
		goto err;
	}

	adn_len = dn_comp(adn, adn_buf, sizeof(adn_buf), NULL, NULL);
	if (adn_len <= 0) {
		error("Unable to parse hostname '%s'", adn);
		goto err;
	}

	dnr.adn = malloc(adn_len);
	if (!dnr.adn)
		goto err;
	memcpy(dnr.adn, adn_buf, adn_len);
	dnr.adn_len = adn_len;

	char *addrs;
	addrs = strtok_r(NULL, " \f\n\r\t\v", &saveptr1);
	if (!addrs)
		// ADN-Only mode
		goto done;

	for (char *addr = strtok_r(addrs, ",", &saveptr2); addr; addr = strtok_r(NULL, ",", &saveptr2)) {
		struct in6_addr addr6, *tmp6;
		struct in_addr addr4, *tmp4;
		size_t new_sz;

		if (inet_pton(AF_INET6, addr, &addr6) == 1) {
			new_sz = (dnr.addr6_cnt + 1) * sizeof(*dnr.addr6);
			if (new_sz > UINT16_MAX)
				continue;
			tmp6 = realloc(dnr.addr6, new_sz);
			if (!tmp6)
				goto err;
			dnr.addr6 = tmp6;
			memcpy(&dnr.addr6[dnr.addr6_cnt], &addr6, sizeof(*dnr.addr6));
			dnr.addr6_cnt++;

		} else if (inet_pton(AF_INET, addr, &addr4) == 1) {
			new_sz = (dnr.addr4_cnt + 1) * sizeof(*dnr.addr4);
			if (new_sz > UINT8_MAX)
				continue;
			tmp4 = realloc(dnr.addr4, new_sz);
			if (!tmp4)
				goto err;
			dnr.addr4 = tmp4;
			memcpy(&dnr.addr4[dnr.addr4_cnt], &addr4, sizeof(*dnr.addr4));
			dnr.addr4_cnt++;

		} else {
			error("Unable to parse IP address '%s'", addr);
			goto err;
		}
	}

	char *svc_vals[DNR_SVC_MAX] = { NULL, };
	for (char *svc_tok = strtok_r(NULL, " \f\n\r\t\v", &saveptr1); svc_tok; svc_tok = strtok_r(NULL, " \f\n\r\t\v", &saveptr1)) {
		uint16_t svc_id;
		char *svc_key, *svc_val;

		svc_key = strtok_r(svc_tok, "=", &saveptr2);
		if (!svc_key) {
			error("Invalid SvcParam '%s'", svc_tok);
			goto err;
		}
		svc_val = strtok_r(NULL, "=", &saveptr2);

		if (!strcmp(svc_key, "_lifetime")) {
			uint32_t lifetime;

			if (!svc_val || sscanf(svc_val, "%" SCNu32, &lifetime) != 1) {
				error("Invalid value '%s' for _lifetime", svc_val ? svc_val : "");
				goto err;
			}

			dnr.lifetime = lifetime;
			dnr.lifetime_set = true;
			continue;
		}

		for (svc_id = 0; svc_id < DNR_SVC_MAX; svc_id++)
			if (!strcmp(svc_key, svc_param_key_names[svc_id]))
				break;

		if (svc_id >= DNR_SVC_MAX) {
			error("Invalid SvcParam '%s'", svc_key);
			goto err;
		}

		/* RFC9463 §3.1.8 */
		if (dnr.addr4_cnt == 0 && dnr.addr6_cnt == 0) {
			error("SvcParam '%s' without an IP address", svc_key);
			goto err;
		}

		svc_vals[svc_id] = svc_val ? svc_val : "";
	}

	/* SvcParamKeys must be in increasing order, RFC9460 §2.2 */
	for (uint16_t svc_key = 0; svc_key < DNR_SVC_MAX; svc_key++) {
		uint16_t svc_key_be = ntohs(svc_key);
		uint16_t svc_val_len, svc_val_len_be;
		char *svc_val_str = svc_vals[svc_key];
		uint8_t *tmp;

		if (!svc_val_str)
			continue;

		switch (svc_key) {
		case DNR_SVC_MANDATORY:
			uint16_t mkeys[DNR_SVC_MAX];

			svc_val_len = 0;
			for (char *mkey_str = strtok_r(svc_val_str, ",", &saveptr2); mkey_str; mkey_str = strtok_r(NULL, ",", &saveptr2)) {
				uint16_t mkey;

				for (mkey = 0; mkey < DNR_SVC_MAX; mkey++)
					if (!strcmp(mkey_str, svc_param_key_names[mkey]))
						break;

				if (mkey >= DNR_SVC_MAX || !svc_vals[mkey]) {
					error("Invalid value '%s' for SvcParam 'mandatory'", mkey_str);
					goto err;
				}

				if (svc_val_len >= DNR_SVC_MAX) {
					error("Too many keys for SvcParam 'mandatory'");
					goto err;
				}

				mkeys[svc_val_len++] = ntohs(mkey);
			}

			svc_val_len *= sizeof(uint16_t);
			svc_val_len_be = ntohs(svc_val_len);

			tmp = realloc(dnr.svc, dnr.svc_len + 4 + svc_val_len);
			if (!tmp)
				goto err;

			dnr.svc = tmp;
			memcpy(dnr.svc + dnr.svc_len, &svc_key_be, sizeof(svc_key_be));
			memcpy(dnr.svc + dnr.svc_len + 2, &svc_val_len_be, sizeof(svc_val_len_be));
			memcpy(dnr.svc + dnr.svc_len + 4, mkeys, svc_val_len);
			dnr.svc_len += 4 + svc_val_len;
			break;

		case DNR_SVC_ALPN:
			size_t len_off;

			tmp = realloc(dnr.svc, dnr.svc_len + 4);
			if (!tmp)
				goto err;

			dnr.svc = tmp;
			memcpy(dnr.svc + dnr.svc_len, &svc_key_be, sizeof(svc_key_be));
			/* the length is not known yet */
			len_off = dnr.svc_len + sizeof(svc_key_be);
			dnr.svc_len += 4;

			svc_val_len = 0;
			for (char *alpn_id_str = strtok_r(svc_val_str, ",", &saveptr2); alpn_id_str; alpn_id_str = strtok_r(NULL, ",", &saveptr2)) {
				size_t alpn_id_len;

				alpn_id_len = strlen(alpn_id_str);
				if (alpn_id_len > UINT8_MAX) {
					error("Invalid value '%s' for SvcParam 'alpn'", alpn_id_str);
					goto err;
				}

				tmp = realloc(dnr.svc, dnr.svc_len + 1 + alpn_id_len);
				if (!tmp)
					goto err;
				dnr.svc = tmp;

				dnr.svc[dnr.svc_len] = alpn_id_len;
				memcpy(dnr.svc + dnr.svc_len + 1, alpn_id_str, alpn_id_len);
				dnr.svc_len += 1 + alpn_id_len;
				svc_val_len += 1 + alpn_id_len;
			}

			svc_val_len_be = ntohs(svc_val_len);
			memcpy(dnr.svc + len_off, &svc_val_len_be, sizeof(svc_val_len_be));
			break;

		case DNR_SVC_PORT:
			uint16_t port;

			if (sscanf(svc_val_str, "%" SCNu16, &port) != 1) {
				error("Invalid value '%s' for SvcParam 'port'", svc_val_str);
				goto err;
			}

			port = ntohs(port);
			svc_val_len_be = ntohs(2);

			tmp = realloc(dnr.svc, dnr.svc_len + 6);
			if (!tmp)
				goto err;

			dnr.svc = tmp;
			memcpy(dnr.svc + dnr.svc_len, &svc_key_be, sizeof(svc_key_be));
			memcpy(dnr.svc + dnr.svc_len + 2, &svc_val_len_be, sizeof(svc_val_len_be));
			memcpy(dnr.svc + dnr.svc_len + 4, &port, sizeof(port));
			dnr.svc_len += 6;
			break;

		case DNR_SVC_NO_DEFAULT_ALPN:
		case DNR_SVC_OHTTP:
			if (strlen(svc_val_str) > 0) {
				error("Invalid value '%s' for SvcParam 'port'", svc_val_str);
				goto err;
			}
			_o_fallthrough;

		case DNR_SVC_DOHPATH:
			/* plain string */
			svc_val_len = strlen(svc_val_str);
			svc_val_len_be = ntohs(svc_val_len);
			tmp = realloc(dnr.svc, dnr.svc_len + 4 + svc_val_len);
			if (!tmp)
				goto err;

			dnr.svc = tmp;
			memcpy(dnr.svc + dnr.svc_len, &svc_key_be, sizeof(svc_key_be));
			dnr.svc_len += sizeof(svc_key_be);
			memcpy(dnr.svc + dnr.svc_len, &svc_val_len_be, sizeof(svc_val_len_be));
			dnr.svc_len += sizeof(svc_val_len_be);
			memcpy(dnr.svc + dnr.svc_len, svc_val_str, svc_val_len);
			dnr.svc_len += svc_val_len;
			break;

		case DNR_SVC_ECH:
			error("SvcParam 'ech' is not implemented");
			goto err;

		case DNR_SVC_IPV4HINT:
		case DNR_SVC_IPV6HINT:
			error("SvcParam '%s' is not allowed", svc_param_key_names[svc_key]);
			goto err;
		}
	}

done:
	struct dnr_options *tmp;
	tmp = realloc(iface->dnr, (iface->dnr_cnt + 1) * sizeof(dnr));
	if (!tmp)
		goto err;

	iface->dnr = tmp;
	memcpy(iface->dnr + iface->dnr_cnt, &dnr, sizeof(dnr));
	iface->dnr_cnt++;
	return 0;

err:
	free(dnr.adn);
	free(dnr.addr4);
	free(dnr.addr6);
	free(dnr.svc);
	return -1;
}

/* NAT64 prefix lengths by Prefix Length Code, RFC 8781 sec. 4 */
static const uint8_t pref64_lengths[] = { 96, 64, 56, 48, 40, 32 };

/* Parse the NAT64 prefix for the PREF64 option */
static _o_nonnull bool parse_pref64(const char *str, struct interface *iface)
{
	struct in6_addr addr;
	uint8_t len, plc;

	iface->pref64_length = 0;
	if (!odhcpd_parse_addr6_prefix(str, &addr, &len))
		return false;

	for (plc = 0; plc < ARRAY_SIZE(pref64_lengths); plc++) {
		if (pref64_lengths[plc] == len)
			break;
	}

	if (plc == ARRAY_SIZE(pref64_lengths))
		return false;

	memset(iface->pref64_prefix, 0, sizeof(iface->pref64_prefix));
	odhcpd_bmemcpy(iface->pref64_prefix, &addr, len);
	iface->pref64_plc = plc;
	iface->pref64_length = len;
	return true;
}

static int avl_ipv4_cmp(const void *k1, const void *k2, _o_unused void *ptr)
{
	return memcmp(k1, k2, sizeof(struct in_addr));
}

static void parse_iface_leasetime(struct blob_attr *c, const struct interface *iface,
				  const char *attr_name, uint32_t *dst)
{
	if (!parse_leasetime(c, dst))
		error("Invalid %s value configured for interface '%s'", attr_name, iface->name);
}

static void parse_iface_mode(struct blob_attr *c, struct interface *iface,
			     const char *attr_name, enum odhcpd_mode *dst)
{
	int mode = parse_mode(blobmsg_get_string(c));

	if (mode >= 0) {
		*dst = mode;
		if (*dst != MODE_DISABLED)
			iface->ignore = false;
	} else {
		error("Invalid %s mode configured for interface '%s'", attr_name, iface->name);
	}
}

static void clamp_u32_warn(struct blob_attr *c, const struct interface *iface,
			   const char *attr_name, uint32_t min_v, uint32_t max_v, uint32_t *dst)
{
	uint32_t orig = blobmsg_get_u32(c);
	uint32_t val = orig;

	if (val < min_v)
		val = min_v;
	else if (val > max_v)
		val = max_v;

	*dst = val;
	if (orig != val)
		warn("Clamped invalid %s value configured for interface '%s' to %d",
		     attr_name, iface->name, val);
}

int config_parse_interface(void *data, size_t len, const char *name, bool overwrite)
{
	struct interface *iface;
	struct blob_attr *tb[IFACE_ATTR_MAX], *c;
	ssize_t oaddrs_cnt;
	bool get_addrs = false;
	const char *ifname = NULL;

	blobmsg_parse(iface_attrs, IFACE_ATTR_MAX, tb, data, len);

	if (tb[IFACE_ATTR_INTERFACE])
		name = blobmsg_get_string(tb[IFACE_ATTR_INTERFACE]);

	if (!name)
		return -1;

	iface = avl_find_element(&interfaces, name, iface, avl);
	if (!iface) {
		char *new_name;

		iface = calloc_a(sizeof(*iface), &new_name, strlen(name) + 1);
		if (!iface)
			return -1;

		iface->name = strcpy(new_name, name);
		iface->avl.key = iface->name;
		iface->router_event.uloop.fd = -1;
		iface->dhcpv6_event.uloop.fd = -1;
		iface->ndp_event.uloop.fd = -1;
		iface->ndp_ping_fd = -1;
		iface->dhcpv4_event.uloop.fd = -1;
		iface->hosts_dirfd = -1;
		iface->lease_dirfd = -1;
		INIT_LIST_HEAD(&iface->ia_assignments);
		db_init_iface(iface);
		avl_init(&iface->dhcpv4_leases, avl_ipv4_cmp, false, iface);
		INIT_LIST_HEAD(&iface->dhcpv4_fr_ips);

		set_interface_defaults(iface);

		avl_insert(&interfaces, &iface->avl);
		get_addrs = overwrite = true;
	}

	if (overwrite) {
		if ((c = tb[IFACE_ATTR_IFNAME]))
			ifname = blobmsg_get_string(c);
		else if ((c = tb[IFACE_ATTR_NETWORKID]))
			ifname = blobmsg_get_string(c);
	}

	if (overwrite || !iface->ifname)
		if (config.use_ubus)
			ifname = ubus_get_ifname(name);

	if (!iface->ifname && !ifname)
		goto err;

	if (ifname) {
		free(iface->ifname);
		iface->ifname = strdup(ifname);

		if (!iface->ifname)
			goto err;

		if (!iface->ifindex &&
			(iface->ifindex = if_nametoindex(iface->ifname)) <= 0)
			goto err;

		if ((iface->ifflags = odhcpd_get_flags(iface)) < 0)
			goto err;
	}

	if (get_addrs) {
		oaddrs_cnt = netlink_get_interface_addrs(iface->ifindex,
							 true, &iface->addr6);

		if (oaddrs_cnt > 0)
			iface->addr6_len = oaddrs_cnt;

		oaddrs_cnt = netlink_get_interface_addrs(iface->ifindex,
							 false, &iface->oaddrs4);
		if (oaddrs_cnt > 0)
			iface->oaddrs4_cnt = oaddrs_cnt;
	}

	iface->have_link_local = netlink_has_linklocal(iface->ifindex);

	iface->inuse = true;

	if ((c = tb[IFACE_ATTR_DYNAMICDHCP]))
		iface->no_dynamic_dhcp = !blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_LEASETIME]))
		parse_iface_leasetime(c, iface, iface_attrs[IFACE_ATTR_LEASETIME].name,
				      &iface->dhcp_leasetime);

	if ((c = tb[IFACE_ATTR_MAX_PREFERRED_LIFETIME]))
		parse_iface_leasetime(c, iface, iface_attrs[IFACE_ATTR_MAX_PREFERRED_LIFETIME].name,
				      &iface->max_preferred_lifetime);

	if ((c = tb[IFACE_ATTR_MAX_VALID_LIFETIME]))
		parse_iface_leasetime(c, iface, iface_attrs[IFACE_ATTR_MAX_VALID_LIFETIME].name,
				      &iface->max_valid_lifetime);

	if ((c = tb[IFACE_ATTR_DHCPV4_POOL_START]))
		iface->dhcpv4_pool_start = blobmsg_get_u32(c);

	if ((c = tb[IFACE_ATTR_DHCPV4_POOL_LIMIT]))
		iface->dhcpv4_pool_limit = blobmsg_get_u32(c);

	/*
	 * The pool itself is worked out in dhcpv4.c, as it depends on the
	 * subnet size. Only reject values that can't be valid for any subnet.
	 */
	if ((tb[IFACE_ATTR_DHCPV4_POOL_LIMIT] && !iface->dhcpv4_pool_limit) ||
	    (uint64_t)iface->dhcpv4_pool_start +
	    (iface->dhcpv4_pool_limit ? iface->dhcpv4_pool_limit : DHCPV4_POOL_LIMIT_DEFAULT) - 1 > UINT16_MAX) {
		warn("Invalid DHCPv4 pool range for %s, disabling dynamic leases", iface->name);
		iface->no_dynamic_dhcp = true;
	}

	if ((c = tb[IFACE_ATTR_MASTER]))
		iface->master = blobmsg_get_bool(c);

	if (overwrite && (c = tb[IFACE_ATTR_UPSTREAM])) {
		struct blob_attr *cur;
		unsigned rem;
		char *tmp;

		blobmsg_for_each_attr(cur, c, rem) {
			if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING || !blobmsg_check_attr(cur, false))
				continue;

			tmp = realloc(iface->upstream, iface->upstream_len + blobmsg_data_len(cur));
			if (!tmp)
				goto err;

			iface->upstream = tmp;
			memcpy(iface->upstream + iface->upstream_len, blobmsg_get_string(cur), blobmsg_data_len(cur));
			iface->upstream_len += blobmsg_data_len(cur);
		}
	}

	if ((c = tb[IFACE_ATTR_RA]))
		parse_iface_mode(c, iface, iface_attrs[IFACE_ATTR_RA].name, &iface->ra);

	if ((c = tb[IFACE_ATTR_DHCPV4])) {
		int mode = parse_mode(blobmsg_get_string(c));

		if (mode >= 0 && mode <= MODE_SERVER) {
			iface->dhcpv4 = config.main_dhcpv4 ? mode : MODE_DISABLED;
			if (iface->dhcpv4 != MODE_DISABLED)
				iface->ignore = false;
		} else {
			error("Invalid %s mode configured for interface '%s'",
			      iface_attrs[IFACE_ATTR_DHCPV4].name, iface->name);
		}
	}

	if ((c = tb[IFACE_ATTR_DHCPV6]))
		parse_iface_mode(c, iface, iface_attrs[IFACE_ATTR_DHCPV6].name, &iface->dhcpv6);

	if ((c = tb[IFACE_ATTR_NDP]))
		parse_iface_mode(c, iface, iface_attrs[IFACE_ATTR_NDP].name, &iface->ndp);

	if ((c = tb[IFACE_ATTR_ROUTER])) {
		struct blob_attr *cur;
		unsigned rem;

		blobmsg_for_each_attr(cur, c, rem) {
			struct in_addr addr4;

			if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING || !blobmsg_check_attr(cur, false))
				continue;

			if (inet_pton(AF_INET, blobmsg_get_string(cur), &addr4) == 1) {
				if (!append_elem((void **)&iface->dhcpv4_routers,
						 &iface->dhcpv4_routers_cnt, &addr4, sizeof(addr4)))
					goto err;
			} else {
				error("Invalid %s value configured for interface '%s'",
				      iface_attrs[IFACE_ATTR_ROUTER].name, iface->name);
			}
		}
	}

	if ((c = tb[IFACE_ATTR_HOSTSDIR])) {
		iface->hostsdir = strdup(blobmsg_get_string(c));
		if (!iface->hostsdir) {
			error("Out of memory parsing %s for interface '%s'",
			      iface_attrs[IFACE_ATTR_HOSTSDIR].name, iface->name);
			goto err;
		}
	}

	if ((c = tb[IFACE_ATTR_CAPTIVE_PORTAL_URI])) {
		char *uri = strdup(blobmsg_get_string(c));

		if (!uri) {
			error("Out of memory parsing %s for interface '%s'",
			      iface_attrs[IFACE_ATTR_CAPTIVE_PORTAL_URI].name,
			      iface->name);
			goto err;
		}

		iface->captive_portal_uri = uri;
		iface->captive_portal_uri_len = strlen(uri);
		if (iface->captive_portal_uri_len > UINT8_MAX) {
			warn("RFC8910 captive portal URI > %d characters for interface '%s': option via DHCPv4 not possible",
				UINT8_MAX,
				iface->name);
		}
		debug("Set RFC8910 captive portal URI: '%s' for interface '%s'",
			iface->captive_portal_uri, iface->name);
	}

	if ((c = tb[IFACE_ATTR_DNS])) {
		struct blob_attr *cur;
		unsigned rem;

		iface->always_rewrite_dns = true;
		blobmsg_for_each_attr(cur, c, rem) {
			struct in_addr addr4;
			struct in6_addr addr6;

			if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING || !blobmsg_check_attr(cur, false))
				continue;

			if (inet_pton(AF_INET, blobmsg_get_string(cur), &addr4) == 1) {
				if (addr4.s_addr == INADDR_ANY) {
					error("Invalid %s value configured for interface '%s'",
					      iface_attrs[IFACE_ATTR_DNS].name, iface->name);
					continue;
				}

				if (!append_elem((void **)&iface->dns_addrs4,
						 &iface->dns_addrs4_cnt, &addr4, sizeof(addr4)))
					goto err;

			} else if (inet_pton(AF_INET6, blobmsg_get_string(cur), &addr6) == 1) {
				if (IN6_IS_ADDR_UNSPECIFIED(&addr6)) {
					error("Invalid %s value configured for interface '%s'",
					      iface_attrs[IFACE_ATTR_DNS].name, iface->name);
					continue;
				}

				if (!append_elem((void **)&iface->dns_addrs6,
						 &iface->dns_addrs6_cnt, &addr6, sizeof(addr6)))
					goto err;

			} else {
				error("Invalid %s value configured for interface '%s'",
				      iface_attrs[IFACE_ATTR_DNS].name, iface->name);
			}
		}
	}

	if ((c = tb[IFACE_ATTR_DNS_SERVICE]))
		iface->dns_service = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_DNS_DOMAIN_SEARCH])) {
		struct blob_attr *cur;
		unsigned rem;

		blobmsg_for_each_attr(cur, c, rem) {
			uint8_t buf[DNS_MAX_NAME_LEN];
			char *domain;
			size_t domainlen;
			int ds_len;
			uint8_t *tmp;

			if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING || !blobmsg_check_attr(cur, false))
				continue;

			domain = blobmsg_get_string(cur);
			domainlen = strlen(domain);

			if (domainlen > 0 && domain[domainlen - 1] == '.')
				domain[domainlen - 1] = 0;

			ds_len = dn_comp(domain, buf, sizeof(buf), NULL, NULL);
			if (ds_len <= 0) {
				error("Invalid %s value configured for interface '%s'",
				      iface_attrs[IFACE_ATTR_DNS_DOMAIN_SEARCH].name, iface->name);
				continue;
			}

			tmp = realloc(iface->dns_search, iface->dns_search_len + ds_len);
			if (!tmp)
				goto err;

			iface->dns_search = tmp;
			memcpy(&iface->dns_search[iface->dns_search_len], buf, ds_len);
			iface->dns_search_len += ds_len;
		}
	}

	if ((c = tb[IFACE_ATTR_DHCPV6_RAW])) {
		void *tmp;
		size_t opt_len = blobmsg_data_len(c) / 2;

		tmp = realloc(iface->dhcpv6_raw, opt_len);
		if (!tmp)
			goto err;

		iface->dhcpv6_raw = tmp;
		iface->dhcpv6_raw_len = opt_len;
		odhcpd_unhexlify(iface->dhcpv6_raw, iface->dhcpv6_raw_len, blobmsg_get_string(c));
	}

	if ((c = tb[IFACE_ATTR_DHCPV6_ASSIGNALL]))
		iface->dhcpv6_assignall = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_DHCPV6_PD_PREFERRED]))
		iface->dhcpv6_pd_preferred = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_DHCPV6_PD]))
		iface->dhcpv6_pd = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_DHCPV6_PD_MIN_LEN]))
		clamp_u32_warn(c, iface, iface_attrs[IFACE_ATTR_DHCPV6_PD_MIN_LEN].name,
			       0, PD_MIN_LEN_MAX, &iface->dhcpv6_pd_min_len);

	if ((c = tb[IFACE_ATTR_DHCPV6_NA]))
		iface->dhcpv6_na = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_DHCPV6_HOSTID_LEN]))
		clamp_u32_warn(c, iface, iface_attrs[IFACE_ATTR_DHCPV6_HOSTID_LEN].name,
			       HOSTID_LEN_MIN, HOSTID_LEN_MAX, &iface->dhcpv6_hostid_len);

	if ((c = tb[IFACE_ATTR_RA_DEFAULT]))
		iface->default_router = blobmsg_get_u32(c);

	if ((c = tb[IFACE_ATTR_RA_FLAGS])) {
		iface->ra_flags = 0;

		if (parse_ra_flags(&iface->ra_flags, c) < 0)
			error("Invalid %s value configured for interface '%s'",
			      iface_attrs[IFACE_ATTR_RA_FLAGS].name, iface->name);
	}

	/* RFC4861 §6.2.1 : AdvReachableTime :
	 * MUST be no greater than 3,600,000 msec
	 */
	if ((c = tb[IFACE_ATTR_RA_REACHABLETIME]))
		clamp_u32_warn(c, iface, iface_attrs[IFACE_ATTR_RA_REACHABLETIME].name,
			       0, AdvReachableTime, &iface->ra_reachabletime);

	if ((c = tb[IFACE_ATTR_RA_RETRANSTIME]))
		clamp_u32_warn(c, iface, iface_attrs[IFACE_ATTR_RA_RETRANSTIME].name,
			       0, RETRANS_TIMER_MAX, &iface->ra_retranstime);

	/* RFC4861 §6.2.1 : AdvCurHopLimit */
	if ((c = tb[IFACE_ATTR_RA_HOPLIMIT]))
		clamp_u32_warn(c, iface, iface_attrs[IFACE_ATTR_RA_HOPLIMIT].name,
			       0, AdvCurHopLimit, &iface->ra_hoplimit);

	iface->if_mtu = odhcpd_get_interface_config(iface->ifname, "mtu");
	if ((c = tb[IFACE_ATTR_RA_MTU])) {
		uint32_t original_ra_mtu, ra_mtu;
		original_ra_mtu = ra_mtu = blobmsg_get_u32(c);
		if (ra_mtu < RA_MTU_MIN)
			ra_mtu = RA_MTU_MIN;
		else if (ra_mtu > RA_MTU_MAX)
			ra_mtu = RA_MTU_MAX;
		if (iface->if_mtu && ra_mtu > iface->if_mtu)
			ra_mtu = iface->if_mtu;

		iface->ra_mtu = ra_mtu;

		if (original_ra_mtu != ra_mtu) {
			warn("Clamped invalid %s value configured for interface '%s' to %d",
			     iface_attrs[IFACE_ATTR_RA_MTU].name, iface->name, iface->ra_mtu);
		}
	}

	/* Default RA MTU to the interface MTU if no value is assigned */
	if (!iface->ra_mtu && iface->if_mtu) {
		iface->ra_mtu = iface->if_mtu;
		info("Defaulted %s value for interface '%s' to %d",
		     iface_attrs[IFACE_ATTR_RA_MTU].name, iface->name, iface->ra_mtu);
	}

	if ((c = tb[IFACE_ATTR_RA_SLAAC]))
		iface->ra_slaac = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_RA_OFFLINK]))
		iface->ra_not_onlink = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_RA_ADVROUTER]))
		iface->ra_advrouter = blobmsg_get_bool(c);

	/*
	 * RFC4861: MaxRtrAdvInterval: MUST be no less than 4 seconds and no greater than 1800 seconds.
	 * RFC8319: MaxRtrAdvInterval: MUST be no less than 4 seconds and no greater than 65535 seconds.
	 * Default: 600 seconds
	 */
	if ((c = tb[IFACE_ATTR_RA_MAXINTERVAL])){
		uint32_t ra_maxinterval = blobmsg_get_u32(c);
		if (ra_maxinterval < 4)
			ra_maxinterval = 4;
		else if (ra_maxinterval > MaxRtrAdvInterval)
				ra_maxinterval = MaxRtrAdvInterval;
		iface->ra_maxinterval = ra_maxinterval;
	}

	/*
	 * RFC4861: MinRtrAdvInterval: MUST be no less than 3 seconds and no greater than .75 * MaxRtrAdvInterval.
	 * Default: 0.33 * MaxRtrAdvInterval If MaxRtrAdvInterval >= 9 seconds; otherwise, the
	 * Default is MaxRtrAdvInterval.
	 */
	if ((c = tb[IFACE_ATTR_RA_MININTERVAL])){
		uint32_t ra_mininterval = blobmsg_get_u32(c);
		uint32_t max_mininterval = (iface->ra_maxinterval * 3) / 4;
		if (ra_mininterval < MinRtrAdvInterval)
			ra_mininterval = MinRtrAdvInterval; // clamp min
		else if (ra_mininterval > max_mininterval)
			ra_mininterval = max_mininterval; // clamp max
		iface->ra_mininterval = ra_mininterval;
	}

	/*
	 * RFC4861: AdvDefaultLifetime: MUST be either zero or between MaxRtrAdvInterval and 9000 seconds.
	 * RFC8319: AdvDefaultLifetime: MUST be either zero or between MaxRtrAdvInterval and 65535 seconds.
	 * RFC9096: CE routers SHOULD set the Router Lifetime to ND_PREFERRED_LIMIT (the default).
	 * RFC4861 §6.2.1: A value of zero indicates that the router is not to be used as a default router.
	 */
	if ((c = tb[IFACE_ATTR_RA_LIFETIME])){
		uint32_t ra_lifetime = blobmsg_get_u32(c);
		if (ra_lifetime != 0){
			if (ra_lifetime < iface->ra_maxinterval)
				ra_lifetime = iface->ra_maxinterval; // clamp min
			else if (ra_lifetime > AdvDefaultLifetime)
				ra_lifetime = AdvDefaultLifetime; // clamp max
		}
		iface->ra_lifetime = ra_lifetime;
	}

	if ((c = tb[IFACE_ATTR_RA_DNS]))
		iface->ra_dns = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_DNR])) {
		struct blob_attr *cur;
		unsigned rem;

		blobmsg_for_each_attr(cur, c, rem) {
			if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING || !blobmsg_check_attr(cur, false))
				continue;

			if (parse_dnr_str(blobmsg_get_string(cur), iface))
				error("Invalid %s value configured for interface '%s'",
				      iface_attrs[IFACE_ATTR_DNR].name, iface->name);
		}
	}

	if ((c = tb[IFACE_ATTR_RA_PREF64]) && !parse_pref64(blobmsg_get_string(c), iface))
		error("Invalid %s value configured for interface '%s'",
		      iface_attrs[IFACE_ATTR_RA_PREF64].name, iface->name);

	if ((c = tb[IFACE_ATTR_IPV6_ONLY_PREFERRED])) {
		uint32_t v6only_wait = blobmsg_get_u32(c);

		if (v6only_wait > 0 && v6only_wait < DHCPV4_MIN_V6ONLY_WAIT) {
			warn("Invalid %s value configured for interface '%s', clamped to %d",
			     iface_attrs[IFACE_ATTR_IPV6_ONLY_PREFERRED].name,
			     iface->name, DHCPV4_MIN_V6ONLY_WAIT);
			v6only_wait = DHCPV4_MIN_V6ONLY_WAIT;
		}

		iface->dhcpv4_v6only_wait = v6only_wait;
	}

	if ((c = tb[IFACE_ATTR_RA_PREFERENCE])) {
		const char *prio = blobmsg_get_string(c);

		if (!strcmp(prio, "high"))
			iface->route_preference = 1;
		else if (!strcmp(prio, "low"))
			iface->route_preference = -1;
		else if (!strcmp(prio, "medium") || !strcmp(prio, "default"))
			iface->route_preference = 0;
		else
			error("Invalid %s mode configured for interface '%s'",
			      iface_attrs[IFACE_ATTR_RA_PREFERENCE].name, iface->name);
	}

	if ((c = tb[IFACE_ATTR_NDPROXY_ROUTING]))
		iface->learn_routes = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_NDPROXY_SLAVE]))
		iface->external = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_NDP_FROM_LINK_LOCAL]))
		iface->ndp_from_link_local = blobmsg_get_bool(c);

	if ((c = tb[IFACE_ATTR_PREFIX_FILTER]) &&
	    !odhcpd_parse_addr6_prefix(blobmsg_get_string(c),
				       &iface->pio_filter_addr,
				       &iface->pio_filter_length)) {
		error("Invalid %s value configured for interface '%s'",
		      iface_attrs[IFACE_ATTR_PREFIX_FILTER].name, iface->name);
	}

	if (overwrite && (c = tb[IFACE_ATTR_DHCPV6_RELAY_SERVERS])) {
		struct blob_attr *cur;
		unsigned rem;

		blobmsg_for_each_attr(cur, c, rem) {
			struct in6_addr addr6;

			if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING || !blobmsg_check_attr(cur, false))
				continue;

			if (inet_pton(AF_INET6, blobmsg_get_string(cur), &addr6) == 1) {
				if (IN6_IS_ADDR_UNSPECIFIED(&addr6)) {
					error("Invalid %s value configured for interface '%s'",
					      iface_attrs[IFACE_ATTR_DHCPV6_RELAY_SERVERS].name, iface->name);
					continue;
				}

				if (!append_elem((void **)&iface->dhcpv6_relay_server_addrs6,
						 &iface->dhcpv6_relay_server_addrs6_cnt,
						 &addr6, sizeof(addr6)))
					goto err;
			} else {
				error("Invalid %s value configured for interface '%s'",
				      iface_attrs[IFACE_ATTR_DHCPV6_RELAY_SERVERS].name, iface->name);
			}
		}
	}

	if (overwrite && (c = tb[IFACE_ATTR_NTP])) {
		struct blob_attr *cur;
		unsigned rem;

		blobmsg_for_each_attr(cur, c, rem) {
			if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING || !blobmsg_check_attr(cur, false))
				continue;

			char *str = blobmsg_get_string(cur);
			struct in_addr addr4;
			struct in6_addr addr6;

			if (inet_pton(AF_INET, str, &addr4) == 1) {
				if (addr4.s_addr == INADDR_ANY ||
				    !append_elem((void **)&iface->dhcpv4_ntp,
						 &iface->dhcpv4_ntp_cnt, &addr4, sizeof(addr4)))
					goto err;

			} else if (inet_pton(AF_INET6, str, &addr6) == 1) {
				if (IN6_IS_ADDR_UNSPECIFIED(&addr6) ||
				    !append_elem((void **)&iface->dhcpv6_sntp,
						 &iface->dhcpv6_sntp_cnt, &addr6, sizeof(addr6)))
					goto err;

				if (!parse_ntp_options(&iface->dhcpv6_ntp_len, addr6, &iface->dhcpv6_ntp))
					iface->dhcpv6_ntp_cnt++;

			} else {
				if (!parse_ntp_fqdn(&iface->dhcpv6_ntp_len, str, &iface->dhcpv6_ntp))
					iface->dhcpv6_ntp_cnt++;
			}
		}
	}

	statefiles_read_prefix_information(iface);

	return 0;

err:
	close_interface(iface);
	return -1;
}

static int set_interface(struct uci_section *s)
{
	blob_buf_init(&b, 0);
	uci_to_blob(&b, s, &interface_attr_list);

	return config_parse_interface(blob_data(b.head), blob_len(b.head), s->e.name, true);
}

/* Remove the DHCPv6 leases of a lease cfg whose addresses changed */
static void lease_cfg_remove_dhcpv6_leases(struct lease_cfg *lease_cfg)
{
	struct dhcpv6_lease *lease, *tmp;

	list_for_each_entry_safe(lease, tmp, &lease_cfg->dhcpv6_leases, lease_cfg_list)
		dhcpv6_lease_cfg_changed(lease, true);
}

/* Link a client DUID to its best matching host section */
void config_link_duid_rec(struct duid_rec *rec)
{
	struct lease_cfg *lease_cfg;
	uint8_t mac[6];

	lease_cfg = config_find_lease_cfg_by_duid(rec->iface, rec->duid, rec->duid_len);
	if (!lease_cfg && dhcpv6_duid_to_mac(rec->duid, rec->duid_len, mac))
		lease_cfg = config_find_lease_cfg_by_mac(rec->iface, mac);

	if (lease_cfg == rec->lease_cfg)
		return;

	if (rec->lease_cfg) {
		list_del_init(&rec->lease_cfg_list);
		rec->lease_cfg = NULL;
		statefiles_dirty(rec->iface);
	}

	if (!lease_cfg)
		return;

	rec->lease_cfg = lease_cfg;
	list_add_tail(&rec->lease_cfg_list, &lease_cfg->duid_recs);
	statefiles_dirty(rec->iface);

	if (lease_cfg->ignore6 && duid_rec_del_addr6s(rec))
		info("Ignoring the registered addresses of an ignored host on %s",
		     rec->iface->name);
}

/* Relink client DUIDs to their best matching host sections */
static void lease_cfg_link_duid_recs(void)
{
	struct interface *iface;
	struct duid_rec *rec, *tmp;

	avl_for_each_element(&interfaces, iface, avl) {
		/* config_link_duid_rec() may free rec */
		avl_for_each_element_safe(&iface->duid_db, rec, avl, tmp) {
			rec->refcnt++;
			config_link_duid_rec(rec);
			duid_rec_put(rec);
		}
	}
}

/* Unlink client DUIDs from a host section */
static void lease_cfg_unlink_duid_recs(struct lease_cfg *lease_cfg)
{
	struct duid_rec *rec, *tmp;

	list_for_each_entry_safe(rec, tmp, &lease_cfg->duid_recs, lease_cfg_list) {
		list_del_init(&rec->lease_cfg_list);
		rec->lease_cfg = NULL;
		statefiles_dirty(rec->iface);

		rec->refcnt++;
		config_link_duid_rec(rec);
		duid_rec_put(rec);
	}
}

/* Update client DUIDs after a host section change */
static void lease_cfg_update_duid_recs(struct lease_cfg *lease_cfg)
{
	struct duid_rec *rec, *tmp;

	list_for_each_entry_safe(rec, tmp, &lease_cfg->duid_recs, lease_cfg_list) {
		struct interface *iface = rec->iface;

		statefiles_dirty(iface);

		/* frees rec */
		if (lease_cfg->ignore6 && duid_rec_del_addr6s(rec))
			info("Ignoring the registered addresses of an ignored host on %s",
			     iface->name);
	}
}

static bool lease_cfg_hostname_changed(const struct lease_cfg *lease_cfg, const char *hostname)
{
	if (!lease_cfg->hostname || !hostname)
		return lease_cfg->hostname != hostname;

	return strcmp(lease_cfg->hostname, hostname);
}

static void lease_cfg_update_leases(struct lease_cfg *lease_cfg)
{
	struct dhcpv4_lease *lease4 = lease_cfg->dhcpv4_lease;
	struct dhcpv6_lease *lease6;

	if (lease4) {
		bool changed = lease_cfg_hostname_changed(lease_cfg, lease4->hostname);

		free(lease4->hostname);
		lease4->hostname = NULL;

		if (lease_cfg->hostname) {
			lease4->hostname = strdup(lease_cfg->hostname);
			lease4->hostname_valid = true;
		}

		if (changed && lease4->bound)
			ubus_bcast_dhcpv4_event("dhcp.lease4", lease4);
	}

	list_for_each_entry(lease6, &lease_cfg->dhcpv6_leases, lease_cfg_list) {
		bool changed = lease_cfg_hostname_changed(lease_cfg, lease6->hostname);

		free(lease6->hostname);
		lease6->hostname = NULL;

		if (lease_cfg->hostname) {
			lease6->hostname = strdup(lease_cfg->hostname);
			lease6->hostname_valid = true;
		}

		lease6->leasetime = lease_cfg->leasetime;

		if (changed)
			dhcpv6_announce_lease(lease6);
	}
}

static int lease_cfg_cmp(const void *k1, const void *k2, _o_unused void *ptr)
{
	const struct lease_cfg *lease_cfg1 = k1, *lease_cfg2 = k2;
	int cmp = 0;

	if (lease_cfg1->duid_count != lease_cfg2->duid_count)
		return lease_cfg1->duid_count - lease_cfg2->duid_count;

	for (size_t i = 0; i < lease_cfg1->duid_count; i++) {
		if (lease_cfg1->duids[i].len != lease_cfg2->duids[i].len)
			return lease_cfg1->duids[i].len - lease_cfg2->duids[i].len;

		if (lease_cfg1->duids[i].len && lease_cfg2->duids[i].len) {
			cmp = memcmp(lease_cfg1->duids[i].id, lease_cfg2->duids[i].id,
				     lease_cfg1->duids[i].len);
			if (cmp)
				return cmp;
		}

		if (lease_cfg1->duids[i].iaid_set != lease_cfg2->duids[i].iaid_set)
			return lease_cfg1->duids[i].iaid_set - lease_cfg2->duids[i].iaid_set;

		if (lease_cfg1->duids[i].iaid_set &&
		    lease_cfg1->duids[i].iaid != lease_cfg2->duids[i].iaid)
			return lease_cfg1->duids[i].iaid < lease_cfg2->duids[i].iaid ? -1 : 1;
	}

	if (lease_cfg1->mac_count != lease_cfg2->mac_count)
		return lease_cfg1->mac_count - lease_cfg2->mac_count;

	for (size_t i = 0; i < lease_cfg1->mac_count; i++) {
		cmp = memcmp(lease_cfg1->macs[i].ether_addr_octet,
			     lease_cfg2->macs[i].ether_addr_octet,
			     sizeof(lease_cfg1->macs[i].ether_addr_octet));
		if (cmp)
			return cmp;
	}

	if (lease_cfg1->iface_count != lease_cfg2->iface_count)
		return lease_cfg1->iface_count - lease_cfg2->iface_count;

	for (size_t i = 0; i < lease_cfg1->iface_count; i++) {
		cmp = strcmp(lease_cfg1->iface_names[i], lease_cfg2->iface_names[i]);
		if (cmp)
			return cmp;
	}

	return 0;
}

/* Remove the DHCPv4 lease of a lease cfg whose address changed */
static void lease_cfg_remove_dhcpv4_lease(struct lease_cfg *lease_cfg)
{
	if (lease_cfg->dhcpv4_lease)
		dhcpv4_lease_cfg_changed(lease_cfg->dhcpv4_lease, true);
}

static void lease_cfg_change(struct lease_cfg *lease_cfg_old, struct lease_cfg *lease_cfg_new)
{
	bool update = false, renew = false;

	if ((!!lease_cfg_new->hostname != !!lease_cfg_old->hostname) ||
	    (lease_cfg_new->hostname && strcmp(lease_cfg_new->hostname, lease_cfg_old->hostname))) {
		free(lease_cfg_old->hostname);
		lease_cfg_old->hostname = NULL;

		if (lease_cfg_new->hostname)
			lease_cfg_old->hostname = strdup(lease_cfg_new->hostname);

		update = true;
		renew = true;
	}

	/* Anonymous UCI sections are named after their position in the file */
	if ((!!lease_cfg_new->uci_section != !!lease_cfg_old->uci_section) ||
	    (lease_cfg_new->uci_section &&
	     strcmp(lease_cfg_new->uci_section, lease_cfg_old->uci_section))) {
		free(lease_cfg_old->uci_section);
		lease_cfg_old->uci_section = lease_cfg_new->uci_section;
		lease_cfg_new->uci_section = NULL;
	}

	if (lease_cfg_old->leasetime != lease_cfg_new->leasetime) {
		lease_cfg_old->leasetime = lease_cfg_new->leasetime;
		update = true;
		renew = true;
	}

	if (lease_cfg_old->ipv4.s_addr != lease_cfg_new->ipv4.s_addr) {
		lease_cfg_old->ipv4 = lease_cfg_new->ipv4;
		lease_cfg_remove_dhcpv4_lease(lease_cfg_old);
	}

	if (lease_cfg_old->hostid != lease_cfg_new->hostid) {
		lease_cfg_old->hostid = lease_cfg_new->hostid;
		lease_cfg_remove_dhcpv6_leases(lease_cfg_old);
	}

	if (lease_cfg_old->ignore4 != lease_cfg_new->ignore4) {
		lease_cfg_old->ignore4 = lease_cfg_new->ignore4;
		lease_cfg_remove_dhcpv4_lease(lease_cfg_old);
	}

	if (lease_cfg_old->ignore6 != lease_cfg_new->ignore6) {
		lease_cfg_old->ignore6 = lease_cfg_new->ignore6;
		lease_cfg_remove_dhcpv6_leases(lease_cfg_old);
		update = true;
	}

	if (update) {
		lease_cfg_update_leases(lease_cfg_old);
		lease_cfg_update_duid_recs(lease_cfg_old);
	}

	/* Make the clients renew to get the changes */
	if (renew) {
		struct dhcpv6_lease *lease6;

		if (lease_cfg_old->dhcpv4_lease)
			dhcpv4_lease_cfg_changed(lease_cfg_old->dhcpv4_lease, false);

		list_for_each_entry(lease6, &lease_cfg_old->dhcpv6_leases, lease_cfg_list)
			dhcpv6_lease_cfg_changed(lease6, false);
	}

	free_lease_cfg(lease_cfg_new);
}

static void lease_cfg_delete(struct lease_cfg *lease_cfg)
{
	lease_cfg_remove_dhcpv4_lease(lease_cfg);
	lease_cfg_remove_dhcpv6_leases(lease_cfg);
	lease_cfg_unlink_duid_recs(lease_cfg);
	free_lease_cfg(lease_cfg);
}

static void lease_cfg_update(_o_unused struct vlist_tree *tree, struct vlist_node *node_new,
			    struct vlist_node *node_old)
{
	struct lease_cfg *lease_cfg_new = container_of(node_new, struct lease_cfg, node);
	struct lease_cfg *lease_cfg_old = container_of(node_old, struct lease_cfg, node);

	if (node_old && node_new)
		lease_cfg_change(lease_cfg_old, lease_cfg_new);
	else if (node_old)
		lease_cfg_delete(lease_cfg_old);
	else if (node_new)
		lease_cfg_link_duid_recs();
}

enum lease_cfg_iface_match {
	LEASE_CFG_IFACE_NONE,		/* lease cfg doesn't apply to the interface */
	LEASE_CFG_IFACE_ANY,		/* lease cfg applies to any interface */
	LEASE_CFG_IFACE_LISTED,		/* lease cfg lists the interface */
};

static enum lease_cfg_iface_match
lease_cfg_iface_match(const struct lease_cfg *lease_cfg, const struct interface *iface)
{
	if (!lease_cfg->iface_count)
		return LEASE_CFG_IFACE_ANY;

	for (size_t i = 0; i < lease_cfg->iface_count; i++)
		if (!strcmp(lease_cfg->iface_names[i], iface->name))
			return LEASE_CFG_IFACE_LISTED;

	return LEASE_CFG_IFACE_NONE;
}

/*
 * Find the lease cfg for a DUID/IAID on an interface. In order of preference:
 *  a) a lease cfg listing the interface, with an exact DUID/IAID match
 *  b) a lease cfg listing the interface, with a matching DUID and no IAID set
 *  c) a lease cfg for any interface, with an exact DUID/IAID match
 *  d) a lease cfg for any interface, with a matching DUID and no IAID set
 */
struct lease_cfg *
config_find_lease_cfg_by_duid_and_iaid(const struct interface *iface, const uint8_t *duid,
				       const uint16_t len, const uint32_t iaid)
{
	struct lease_cfg *lease_cfg, *candidate = NULL;
	unsigned candidate_rank = 0;

	vlist_for_each_element(&lease_cfgs, lease_cfg, node) {
		enum lease_cfg_iface_match match = lease_cfg_iface_match(lease_cfg, iface);

		if (match == LEASE_CFG_IFACE_NONE)
			continue;

		for (size_t i = 0; i < lease_cfg->duid_count; i++) {
			unsigned rank;

			if (lease_cfg->duids[i].len != len)
				continue;

			if (memcmp(lease_cfg->duids[i].id, duid, len))
				continue;

			if (lease_cfg->duids[i].iaid_set && lease_cfg->duids[i].iaid != iaid)
				continue;

			rank = (match == LEASE_CFG_IFACE_LISTED ? 2 : 0) +
			       (lease_cfg->duids[i].iaid_set ? 1 : 0);
			if (rank == 3)
				return lease_cfg;

			if (!candidate || rank > candidate_rank) {
				candidate = lease_cfg;
				candidate_rank = rank;
			}
		}
	}

	return candidate;
}

/*
 * Find the lease cfg for a DUID on an interface, ignoring the IAID. In order of preference:
 *  a) a lease cfg listing the interface, with no IAID set
 *  b) a lease cfg listing the interface, with an IAID set
 *  c) a lease cfg for any interface, with no IAID set
 *  d) a lease cfg for any interface, with an IAID set
 */
struct lease_cfg *config_find_lease_cfg_by_duid(const struct interface *iface, const uint8_t *duid,
						const uint16_t len)
{
	struct lease_cfg *lease_cfg, *candidate = NULL;
	unsigned candidate_rank = 0;

	vlist_for_each_element(&lease_cfgs, lease_cfg, node) {
		enum lease_cfg_iface_match match = lease_cfg_iface_match(lease_cfg, iface);

		if (match == LEASE_CFG_IFACE_NONE)
			continue;

		for (size_t i = 0; i < lease_cfg->duid_count; i++) {
			unsigned rank;

			if (lease_cfg->duids[i].len != len)
				continue;

			if (memcmp(lease_cfg->duids[i].id, duid, len))
				continue;

			rank = (match == LEASE_CFG_IFACE_LISTED ? 2 : 0) +
			       (lease_cfg->duids[i].iaid_set ? 0 : 1);
			if (rank == 3)
				return lease_cfg;

			if (!candidate || rank > candidate_rank) {
				candidate = lease_cfg;
				candidate_rank = rank;
			}
		}
	}

	return candidate;
}

/* Find the lease cfg for a MAC on an interface, preferring one that lists the interface */
struct lease_cfg *config_find_lease_cfg_by_mac(const struct interface *iface, const uint8_t *mac)
{
	struct lease_cfg *lease_cfg, *candidate = NULL;

	vlist_for_each_element(&lease_cfgs, lease_cfg, node) {
		enum lease_cfg_iface_match match = lease_cfg_iface_match(lease_cfg, iface);

		if (match == LEASE_CFG_IFACE_NONE)
			continue;

		for (size_t i = 0; i < lease_cfg->mac_count; i++) {
			if (memcmp(lease_cfg->macs[i].ether_addr_octet, mac,
				   sizeof(lease_cfg->macs[i].ether_addr_octet)))
				continue;

			if (match == LEASE_CFG_IFACE_LISTED)
				return lease_cfg;

			if (!candidate)
				candidate = lease_cfg;
			break;
		}
	}

	return candidate;
}

struct lease_cfg *config_find_lease_cfg_by_hostid(const struct interface *iface,
						  const uint64_t hostid)
{
	struct lease_cfg *lease_cfg;

	vlist_for_each_element(&lease_cfgs, lease_cfg, node) {
		if (lease_cfg->hostid == hostid &&
		    lease_cfg_iface_match(lease_cfg, iface) != LEASE_CFG_IFACE_NONE)
			return lease_cfg;
	}

	return NULL;
}

struct lease_cfg *config_find_lease_cfg_by_ipv4(const struct interface *iface,
						const struct in_addr ipv4)
{
	struct lease_cfg *lease_cfg;

	vlist_for_each_element(&lease_cfgs, lease_cfg, node) {
		if (lease_cfg->ipv4.s_addr == ipv4.s_addr &&
		    lease_cfg_iface_match(lease_cfg, iface) != LEASE_CFG_IFACE_NONE)
			return lease_cfg;
	}

	return NULL;
}

void reload_services(struct interface *iface)
{
	if (iface->ifflags & IFF_RUNNING) {
		debug("Enabling services with %s running", iface->ifname);
		router_setup_interface(iface, iface->ra != MODE_DISABLED);
		dhcpv6_setup_interface(iface, iface->dhcpv6 != MODE_DISABLED);
		ndp_setup_interface(iface, iface->ndp != MODE_DISABLED);
		dhcpv4_setup_interface(iface, iface->dhcpv4 != MODE_DISABLED);
	} else {
		debug("Pausing services with %s not running", iface->ifname);
		/* Carrier loss. router_setup_interface(false) would send a
		 * final RA with no addresses and mark every prefix stale. */
		router_pause_interface(iface);
		dhcpv6_setup_interface(iface, false);
		ndp_setup_interface(iface, false);
		dhcpv4_setup_interface(iface, false);
	}
}

static int ipv6_pxe_from_uci(struct uci_section* s)
{
	blob_buf_init(&b, 0);
	uci_to_blob(&b, s, &ipv6_pxe_attr_list);

	void* data = blob_data(b.head);
	size_t len = blob_len(b.head);

	struct blob_attr* tb[IFACE_ATTR_MAX];
	blobmsg_parse(ipv6_pxe_attrs, IPV6_PXE_MAX, tb, data, len);

	if (!tb[IPV6_PXE_URL])
		return -1;

	const char* url = blobmsg_get_string(tb[IPV6_PXE_URL]);

	uint32_t arch = 0xFFFFFFFF;
	if (tb[IPV6_PXE_ARCH])
		arch = blobmsg_get_u32(tb[IPV6_PXE_ARCH]);

	/* ipv6_pxe_entry_new() returns the new entry on success and NULL on
	 * allocation failure. Mirror that into the int return code the rest
	 * of the module uses: success -> 0, failure -> -1. */
	return ipv6_pxe_entry_new(arch, url) ? 0 : -1;
}

void odhcpd_reload(void)
{
	struct uci_context *uci = uci_alloc_context();
	struct interface *master = NULL, *i, *tmp;
	char *uci_dhcp_path = "dhcp";
	char *uci_system_path = "system";
	char *uci_network_path = "network";
	char *uci_chrony_path = "chrony";

	if (!uci)
		return;

	if (config.uci_cfgdir) {
		size_t dlen = strlen(config.uci_cfgdir);

		uci_dhcp_path = alloca(dlen + sizeof("/dhcp"));
		sprintf(uci_dhcp_path, "%s/dhcp", config.uci_cfgdir);
		uci_system_path = alloca(dlen + sizeof("/system"));
		sprintf(uci_system_path, "%s/system", config.uci_cfgdir);
		uci_network_path = alloca(dlen + sizeof("/network"));
		sprintf(uci_network_path, "%s/network", config.uci_cfgdir);
		uci_chrony_path = alloca(dlen + sizeof("/chrony"));
		sprintf(uci_chrony_path, "%s/chrony", config.uci_cfgdir);
	}

	vlist_update(&lease_cfgs);
	avl_for_each_element(&interfaces, i, avl)
		clean_interface(i);

	reset_config();

	struct uci_package *network = NULL;
	if (!uci_load(uci, uci_network_path, &network)) {
		struct uci_element *e;

		/* 0. Global settings */
		uci_foreach_element(&network->sections, e) {
			struct uci_section *s = uci_to_section(e);
			if (!strcmp(s->type, "globals"))
				set_global_config(s);
		}
	}
	uci_unload(uci, network);

	struct uci_package *dhcp = NULL;
	if (!uci_load(uci, uci_dhcp_path, &dhcp)) {
		struct uci_element *e;

		/* 1. General odhcpd settings */
		uci_foreach_element(&dhcp->sections, e) {
			struct uci_section *s = uci_to_section(e);
			if (!strcmp(s->type, "odhcpd"))
				set_config(s);
		}
		apply_config();

		/* 2. DHCP pools */
		uci_foreach_element(&dhcp->sections, e) {
			struct uci_section *s = uci_to_section(e);
			if (!strcmp(s->type, "dhcp"))
				set_interface(s);
		}

		/* 3. Static lease cfgs */
		uci_foreach_element(&dhcp->sections, e) {
			struct uci_section* s = uci_to_section(e);
			if (!strcmp(s->type, "host"))
				set_lease_cfg_from_uci(s);
		}

		/* 4. IPv6 PxE */
		ipv6_pxe_clear();
		uci_foreach_element(&dhcp->sections, e) {
			struct uci_section* s = uci_to_section(e);
			if (!strcmp(s->type, "boot6"))
				ipv6_pxe_from_uci(s);
		}
		ipv6_pxe_dump();
	} else {
		apply_config();
	}
	uci_unload(uci, dhcp);

	/* Forget the old time zone, it may have been removed */
	free(sys_conf.posix_tz);
	sys_conf.posix_tz = NULL;
	sys_conf.posix_tz_len = 0;
	free(sys_conf.tzdb_tz);
	sys_conf.tzdb_tz = NULL;
	sys_conf.tzdb_tz_len = 0;
	clear_ntp_server();

	struct uci_package *system = NULL;
	if (!uci_load(uci, uci_system_path, &system)) {
		struct uci_element *e;

		/* 5. System settings (OpenWrt has a single system section) */
		uci_foreach_element(&system->sections, e) {
			struct uci_section *s = uci_to_section(e);
			if (!strcmp(s->type, "system")) {
				set_timezone_info_from_uci(s);
				break;
			}
		}

		/* 6. NTP server (sysntpd only reads the timeserver section "ntp") */
		uci_foreach_element(&system->sections, e) {
			struct uci_section *s = uci_to_section(e);
			if (!strcmp(s->type, "timeserver") && !strcmp(s->e.name, "ntp")) {
				set_ntp_server_from_uci(s);
				break;
			}
		}
	}
	uci_unload(uci, system);

	struct uci_package *chrony = NULL;
	if (!uci_load(uci, uci_chrony_path, &chrony)) {
		struct uci_element *e;

		/* 7. NTP server (chronyd) */
		uci_foreach_element(&chrony->sections, e) {
			struct uci_section *s = uci_to_section(e);
			if (!strcmp(s->type, "allow"))
				set_ntp_server_from_chrony_uci(s);
		}
	}
	uci_unload(uci, chrony);

	vlist_flush(&lease_cfgs);
	dhcpv4_check_lease_cfgs();
	dhcpv6_check_lease_cfgs();

	ubus_apply_network();

	bool any_dhcpv6_slave = false, any_ra_slave = false, any_ndp_slave = false;

	/* Test for */
	avl_for_each_element(&interfaces, i, avl) {
		if (i->master)
			continue;

		if (i->dhcpv6 == MODE_HYBRID || i->dhcpv6 == MODE_RELAY)
			any_dhcpv6_slave = true;

		if (i->ra == MODE_HYBRID || i->ra == MODE_RELAY)
			any_ra_slave = true;

		if (i->ndp == MODE_HYBRID || i->ndp == MODE_RELAY)
			any_ndp_slave = true;
	}

	/* Evaluate hybrid mode for master */
	avl_for_each_element(&interfaces, i, avl) {
		if (!i->master)
			continue;

		enum odhcpd_mode hybrid_mode = MODE_DISABLED;

		if (config.use_ubus && !ubus_has_prefix(i->name, i->ifname))
			hybrid_mode = MODE_RELAY;

		if (i->dhcpv6 == MODE_HYBRID)
			i->dhcpv6 = hybrid_mode;

		if (i->dhcpv6 == MODE_RELAY && !any_dhcpv6_slave)
			i->dhcpv6 = MODE_DISABLED;

		if (i->ra == MODE_HYBRID)
			i->ra = hybrid_mode;

		if (i->ra == MODE_RELAY && !any_ra_slave)
			i->ra = MODE_DISABLED;

		if (i->ndp == MODE_HYBRID)
			i->ndp = hybrid_mode;

		if (i->ndp == MODE_RELAY && !any_ndp_slave)
			i->ndp = MODE_DISABLED;

		if (i->dhcpv6 == MODE_RELAY || i->ra == MODE_RELAY || i->ndp == MODE_RELAY)
			master = i;
	}


	avl_for_each_element_safe(&interfaces, i, avl, tmp) {
		if (i->inuse) {
			/* Resolve hybrid mode */
			if (i->dhcpv6 == MODE_HYBRID)
				i->dhcpv6 = (master && master->dhcpv6 == MODE_RELAY) ?
						MODE_RELAY : MODE_SERVER;

			if (i->ra == MODE_HYBRID)
				i->ra = (master && master->ra == MODE_RELAY) ?
						MODE_RELAY : MODE_SERVER;

			if (i->ndp == MODE_HYBRID)
				i->ndp = (master && master->ndp == MODE_RELAY) ?
						MODE_RELAY : MODE_DISABLED;

			reload_services(i);
		} else
			close_interface(i);
	}

	statefiles_reload();

	uci_free_context(uci);
}

static void signal_reload(_o_unused struct uloop_signal *signal)
{
	odhcpd_reload();
}

int odhcpd_run(void)
{
	static struct uloop_signal sighup = { .signo = SIGHUP, .cb = signal_reload };

	if (config.use_ubus) {
		while (ubus_init()) {
			if (uloop_cancelled)
				return EXIT_FAILURE;
			sleep(1);
		}
	}

	odhcpd_reload();

	/* uloop_init() already handles SIGINT/SIGTERM */
	if (uloop_signal_add(&sighup) < 0)
		return EXIT_FAILURE;

	uloop_run();

	/* Write out any pending lease changes before exiting */
	statefiles_write();

	return EXIT_SUCCESS;
}
