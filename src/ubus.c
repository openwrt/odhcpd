#include <libubus.h>
#include <libubox/uloop.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <inttypes.h>

#include <libubox/utils.h>

#include "odhcpd.h"
#include "dhcpv6.h"
#include "dhcpv4.h"
#include "statefiles.h"

struct ubus_iface {
	char *name;
	char *ifname;
	struct blob_attr *data;
	bool has_prefix;
	bool has_data;
};

static struct ubus_context *ubus = NULL;
static struct ubus_subscriber netifd;
static struct blob_buf b;
static struct ubus_iface *dump_ifaces = NULL;
static size_t dump_iface_cnt = 0;
static uint32_t objid = 0;
static struct ubus_request req_dump = { .list = LIST_HEAD_INIT(req_dump.list) };
static struct ubus_request req_service_event = { .list = LIST_HEAD_INIT(req_service_event.list) };

/* Open the table of an interface in the "interface" table of a reply */
static void *blobmsg_open_iface(struct interface *iface)
{
	void *t = blobmsg_open_table(&b, iface->name);

	blobmsg_add_string(&b, "device", iface->ifname);
	return t;
}

#ifdef DHCPV4_SUPPORT
static int handle_dhcpv4_leases(struct ubus_context *ctx, _o_unused struct ubus_object *obj,
		struct ubus_request_data *req, _o_unused const char *method,
		_o_unused struct blob_attr *msg)
{
	struct interface *iface;
	time_t now = odhcpd_time();
	void *iface_tbl;

	blob_buf_init(&b, 0);
	iface_tbl = blobmsg_open_table(&b, "interface");

	avl_for_each_element(&interfaces, iface, avl) {
		if (iface->dhcpv4 != MODE_SERVER)
			continue;

		void *i = blobmsg_open_iface(iface);
		void *j = blobmsg_open_array(&b, "leases");
		struct dhcpv4_lease *c;

		avl_for_each_element(&iface->dhcpv4_leases, c, iface_avl) {
			if (!INFINITE_VALID(c->valid_until) && c->valid_until < now)
				continue;

			void *m, *l = blobmsg_open_table(&b, NULL);
			char *buf = blobmsg_alloc_string_buffer(&b, "mac", sizeof(c->hwaddr) * 2 + 1);

			odhcpd_hexlify(buf, c->hwaddr, sizeof(c->hwaddr));
			blobmsg_add_string_buffer(&b);

			if (c->duid_len > 0) {
				buf = blobmsg_alloc_string_buffer(&b, "duid", DUID_HEXSTRLEN + 1);
				odhcpd_hexlify(buf, c->duid, c->duid_len);
				blobmsg_add_string_buffer(&b);
				blobmsg_add_u32(&b, "iaid", c->iaid);
			}

			blobmsg_add_string(&b, "hostname", (c->hostname) ? c->hostname : "");
			blobmsg_add_u8(&b, "accept-reconf", c->accept_fr_nonce);

			m = blobmsg_open_array(&b, "flags");
			if (c->bound)
				blobmsg_add_string(&b, NULL, "bound");

			if (c->lease_cfg)
				blobmsg_add_string(&b, NULL, "static");

			if (!c->hostname_valid)
				blobmsg_add_string(&b, NULL, "broken-hostname");

			if (c->fr_timer.cb)
				blobmsg_add_string(&b, NULL, "reconfiguring");

			if (c->removing)
				blobmsg_add_string(&b, NULL, "removing");
			blobmsg_close_array(&b, m);

			if (c->lease_cfg && c->lease_cfg->uci_section)
				blobmsg_add_string(&b, "uci-section", c->lease_cfg->uci_section);

			buf = blobmsg_alloc_string_buffer(&b, "address", INET_ADDRSTRLEN);
			inet_ntop(AF_INET, &c->ipv4, buf, INET_ADDRSTRLEN);
			blobmsg_add_string_buffer(&b);

			blobmsg_add_u32(&b, "valid", INFINITE_VALID(c->valid_until) ?
						(uint32_t)-1 : (uint32_t)(c->valid_until - now));

			blobmsg_close_table(&b, l);
		}

		blobmsg_close_array(&b, j);
		blobmsg_close_table(&b, i);
	}

	blobmsg_close_table(&b, iface_tbl);
	ubus_send_reply(ctx, req, b.head);
	blob_buf_free(&b);

	return 0;
}
#endif /* DHCPV4_SUPPORT */

static void dhcpv6_blobmsg_ia_addr(_o_unused struct dhcpv6_lease *lease, struct in6_addr *addr, uint8_t prefix_len,
				   uint32_t pref_lt, uint32_t valid_lt, _o_unused void *arg)
{
	void *a	= blobmsg_open_table(&b, NULL);
	char *buf = blobmsg_alloc_string_buffer(&b, "address", INET6_ADDRSTRLEN);

	inet_ntop(AF_INET6, addr, buf, INET6_ADDRSTRLEN);
	blobmsg_add_string_buffer(&b);
	blobmsg_add_u32(&b, "preferred-lifetime",
			pref_lt == UINT32_MAX ? (uint32_t)-1 : pref_lt);
	blobmsg_add_u32(&b, "valid-lifetime",
			valid_lt == UINT32_MAX ? (uint32_t)-1 : valid_lt);

	if (prefix_len != 128)
		blobmsg_add_u32(&b, "prefix-length", prefix_len);

	blobmsg_close_table(&b, a);
}

static uint32_t reg_lifetime(time_t until, time_t now)
{
	if (INFINITE_VALID(until))
		return (uint32_t)-1;

	return until > now ? (uint32_t)(until - now) : 0;
}

/* Add a lease-like entry for each client DUID with registered addresses */
static void dhcpv6_blobmsg_regs(struct interface *iface, time_t now)
{
	struct duid_rec *rec;

	avl_for_each_element(&iface->duid_db, rec, avl) {
		char namebuf[DHCPV6_REG_HOSTNAME_LEN];
		struct addr6_rec *a;
		uint32_t valid = 0;
		bool any = false;
		void *l, *m;
		char *buf;

		list_for_each_entry(a, &rec->addr6_recs, duid_rec_list)
			if (INFINITE_VALID(a->valid_until) || a->valid_until > now)
				any = true;

		if (!any)
			continue;

		l = blobmsg_open_table(&b, NULL);
		buf = blobmsg_alloc_string_buffer(&b, "duid", DUID_HEXSTRLEN + 1);
		odhcpd_hexlify(buf, rec->duid, rec->duid_len);
		blobmsg_add_string_buffer(&b);
		blobmsg_add_string(&b, "hostname", dhcpv6_reg_hostname(rec, namebuf, now));

		m = blobmsg_open_array(&b, "flags");
		blobmsg_add_string(&b, NULL, "bound");
		blobmsg_add_string(&b, NULL, "self-generated");
		if (rec->lease_cfg)
			blobmsg_add_string(&b, NULL, "static");
		blobmsg_close_array(&b, m);

		m = blobmsg_open_array(&b, "ipv6-addr");
		list_for_each_entry(a, &rec->addr6_recs, duid_rec_list) {
			uint32_t lt = reg_lifetime(a->valid_until, now);
			void *t;

			if (!lt)
				continue;

			if (lt > valid)
				valid = lt;

			t = blobmsg_open_table(&b, NULL);
			buf = blobmsg_alloc_string_buffer(&b, "address", INET6_ADDRSTRLEN);
			inet_ntop(AF_INET6, &a->addr6, buf, INET6_ADDRSTRLEN);
			blobmsg_add_string_buffer(&b);
			blobmsg_add_u32(&b, "preferred-lifetime", reg_lifetime(a->preferred_until, now));
			blobmsg_add_u32(&b, "valid-lifetime", lt);
			blobmsg_close_table(&b, t);
		}
		blobmsg_close_array(&b, m);

		blobmsg_add_u32(&b, "valid", valid);
		blobmsg_close_table(&b, l);
	}
}

static int handle_dhcpv6_leases(_o_unused struct ubus_context *ctx, _o_unused struct ubus_object *obj,
		_o_unused struct ubus_request_data *req, _o_unused const char *method,
		_o_unused struct blob_attr *msg)
{
	struct interface *iface;
	time_t now = odhcpd_time();
	void *iface_tbl;

	blob_buf_init(&b, 0);
	iface_tbl = blobmsg_open_table(&b, "interface");

	avl_for_each_element(&interfaces, iface, avl) {
		if (iface->dhcpv6 != MODE_SERVER)
			continue;

		void *i = blobmsg_open_iface(iface);
		void *j = blobmsg_open_array(&b, "leases");

		struct dhcpv6_lease *a, *border;

		border = list_last_entry(&iface->ia_assignments, struct dhcpv6_lease, head);

		list_for_each_entry(a, &iface->ia_assignments, head) {
			if (a == border || (!INFINITE_VALID(a->valid_until) &&
						a->valid_until < now))
				continue;

			void *m, *l = blobmsg_open_table(&b, NULL);
			char *buf = blobmsg_alloc_string_buffer(&b, "duid", DUID_HEXSTRLEN + 1);

			odhcpd_hexlify(buf, a->duid, a->duid_len);
			blobmsg_add_string_buffer(&b);

			blobmsg_add_u32(&b, "iaid", ntohl(a->iaid));
			blobmsg_add_string(&b, "hostname", (a->hostname) ? a->hostname : "");
			blobmsg_add_u8(&b, "accept-reconf", a->accept_fr_nonce);
			if (a->flags & OAF_DHCPV6_NA)
				blobmsg_add_u64(&b, "assigned", a->assigned_host_id);
			else
				blobmsg_add_u32(&b, "assigned", a->assigned_subnet_id);

			m = blobmsg_open_array(&b, "flags");
			if (a->bound)
				blobmsg_add_string(&b, NULL, "bound");

			if (a->lease_cfg)
				blobmsg_add_string(&b, NULL, "static");

			if (a->fr_timer.cb)
				blobmsg_add_string(&b, NULL, "reconfiguring");

			if (a->removing)
				blobmsg_add_string(&b, NULL, "removing");
			blobmsg_close_array(&b, m);

			if (a->lease_cfg && a->lease_cfg->uci_section)
				blobmsg_add_string(&b, "uci-section", a->lease_cfg->uci_section);

			m = blobmsg_open_array(&b, a->flags & OAF_DHCPV6_NA ? "ipv6-addr": "ipv6-prefix");
			odhcpd_enum_addr6(a, now, dhcpv6_blobmsg_ia_addr, NULL);
			blobmsg_close_array(&b, m);

			blobmsg_add_u32(&b, "valid", INFINITE_VALID(a->valid_until) ?
						(uint32_t)-1 : (uint32_t)(a->valid_until - now));

			blobmsg_close_table(&b, l);
		}

		dhcpv6_blobmsg_regs(iface, now);

		blobmsg_close_array(&b, j);
		blobmsg_close_table(&b, i);
	}

	blobmsg_close_table(&b, iface_tbl);
	ubus_send_reply(ctx, req, b.head);
	blob_buf_free(&b);

	return 0;
}

static int handle_ra_pio(_o_unused struct ubus_context *ctx, _o_unused struct ubus_object *obj,
		_o_unused struct ubus_request_data *req, _o_unused const char *method,
		_o_unused struct blob_attr *msg)
{
	char ipv6_str[INET6_ADDRSTRLEN];
	time_t now = odhcpd_time();
	struct interface *iface;
	void *iface_tbl;

	blob_buf_init(&b, 0);

	iface_tbl = blobmsg_open_table(&b, "interface");

	avl_for_each_element(&interfaces, iface, avl) {
		void *tbl, *prefixes;

		if (iface->ra != MODE_SERVER)
			continue;

		tbl = blobmsg_open_iface(iface);
		prefixes = blobmsg_open_array(&b, "prefixes");

		for (size_t i = 0; i < iface->pio_cnt; i++) {
			struct ra_pio *cur_pio = &iface->pios[i];
			void *cur_pio_blob;
			uint32_t pio_lt;
			bool pio_stale;

			if (ra_pio_expired(cur_pio, now))
				continue;

			cur_pio_blob = blobmsg_open_table(&b, NULL);

			pio_lt = ra_pio_lifetime(cur_pio, now);
			pio_stale = ra_pio_stale(cur_pio);

			inet_ntop(AF_INET6, &cur_pio->prefix, ipv6_str, sizeof(ipv6_str));

			if (pio_lt)
				blobmsg_add_u32(&b, "lifetime", pio_lt);
			blobmsg_add_string(&b, "prefix", ipv6_str);
			blobmsg_add_u16(&b, "length", cur_pio->length);
			blobmsg_add_u8(&b, "stale", pio_stale);

			blobmsg_close_table(&b, cur_pio_blob);
		}

		blobmsg_close_array(&b, prefixes);
		blobmsg_close_table(&b, tbl);
	}

	blobmsg_close_table(&b, iface_tbl);

	ubus_send_reply(ctx, req, b.head);
	blob_buf_free(&b);

	return 0;
}

static int handle_add_lease_cfg(_o_unused struct ubus_context *ctx, _o_unused struct ubus_object *obj,
				_o_unused struct ubus_request_data *req, _o_unused const char *method,
				struct blob_attr *msg)
{
	if (!config_set_lease_cfg_from_blobmsg(msg, NULL)) {
		dhcpv4_check_lease_cfgs();
		dhcpv6_check_lease_cfgs();
		return UBUS_STATUS_OK;
	}

	return UBUS_STATUS_INVALID_ARGUMENT;
}

/* IAIDs are u32, which JSON numbers above INT32_MAX turn into int64 */
static bool get_iaid(struct blob_attr *attr, uint32_t *iaid)
{
	uint64_t val;

	switch (blobmsg_type(attr)) {
	case BLOBMSG_TYPE_INT32:
		*iaid = blobmsg_get_u32(attr);
		return true;
	case BLOBMSG_TYPE_INT64:
		val = blobmsg_get_u64(attr);
		if (val > UINT32_MAX)
			return false;
		*iaid = val;
		return true;
	default:
		return false;
	}
}

static void send_remove_reply(struct ubus_context *ctx, struct ubus_request_data *req,
			      bool reconfiguring)
{
	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "reconfiguring", reconfiguring);
	ubus_send_reply(ctx, req, b.head);
}

#ifdef DHCPV4_SUPPORT
enum {
	REMOVE4_ATTR_INTERFACE,
	REMOVE4_ATTR_ADDRESS,
	REMOVE4_ATTR_MAC,
	REMOVE4_ATTR_RECONF,
	REMOVE4_ATTR_MAX
};

static const struct blobmsg_policy remove4_attrs[REMOVE4_ATTR_MAX] = {
	[REMOVE4_ATTR_INTERFACE] = { .name = "interface", .type = BLOBMSG_TYPE_STRING },
	[REMOVE4_ATTR_ADDRESS] = { .name = "address", .type = BLOBMSG_TYPE_STRING },
	[REMOVE4_ATTR_MAC] = { .name = "mac", .type = BLOBMSG_TYPE_STRING },
	[REMOVE4_ATTR_RECONF] = { .name = "reconf", .type = BLOBMSG_TYPE_BOOL },
};

static int handle_remove_active_lease4(struct ubus_context *ctx, _o_unused struct ubus_object *obj,
				       struct ubus_request_data *req, _o_unused const char *method,
				       struct blob_attr *msg)
{
	struct blob_attr *tb[REMOVE4_ATTR_MAX];
	struct ether_addr mac, *macp = NULL;
	bool reconf, reconfiguring;
	struct interface *iface;
	struct in_addr addr;
	const char *s;

	blobmsg_parse(remove4_attrs, REMOVE4_ATTR_MAX, tb, blob_data(msg), blob_len(msg));

	if (!tb[REMOVE4_ATTR_INTERFACE] || !tb[REMOVE4_ATTR_ADDRESS] ||
	    inet_pton(AF_INET, blobmsg_get_string(tb[REMOVE4_ATTR_ADDRESS]), &addr) != 1)
		return UBUS_STATUS_INVALID_ARGUMENT;

	if (tb[REMOVE4_ATTR_MAC]) {
		/* Either aa:bb:cc:dd:ee:ff or, as in ipv4leases, aabbccddeeff */
		s = blobmsg_get_string(tb[REMOVE4_ATTR_MAC]);
		if (!ether_aton_r(s, &mac) &&
		    (strlen(s) != 2 * ETH_ALEN ||
		     odhcpd_unhexlify(mac.ether_addr_octet, ETH_ALEN, s) != ETH_ALEN))
			return UBUS_STATUS_INVALID_ARGUMENT;
		macp = &mac;
	}

	reconf = tb[REMOVE4_ATTR_RECONF] ? blobmsg_get_bool(tb[REMOVE4_ATTR_RECONF]) : true;

	iface = avl_find_element(&interfaces, blobmsg_get_string(tb[REMOVE4_ATTR_INTERFACE]),
				 iface, avl);
	if (!iface || iface->dhcpv4 != MODE_SERVER)
		return UBUS_STATUS_NOT_FOUND;

	if (!dhcpv4_remove_active_lease(iface, addr, macp ? macp->ether_addr_octet : NULL,
					reconf, &reconfiguring))
		return UBUS_STATUS_NOT_FOUND;

	send_remove_reply(ctx, req, reconfiguring);
	return UBUS_STATUS_OK;
}
#endif /* DHCPV4_SUPPORT */

enum {
	REMOVE6_ATTR_INTERFACE,
	REMOVE6_ATTR_DUID,
	REMOVE6_ATTR_TYPE,
	REMOVE6_ATTR_IAID,
	REMOVE6_ATTR_RECONF,
	REMOVE6_ATTR_MAX
};

static const struct blobmsg_policy remove6_attrs[REMOVE6_ATTR_MAX] = {
	[REMOVE6_ATTR_INTERFACE] = { .name = "interface", .type = BLOBMSG_TYPE_STRING },
	[REMOVE6_ATTR_DUID] = { .name = "duid", .type = BLOBMSG_TYPE_STRING },
	[REMOVE6_ATTR_TYPE] = { .name = "type", .type = BLOBMSG_TYPE_STRING },
	[REMOVE6_ATTR_IAID] = { .name = "iaid", .type = BLOBMSG_TYPE_UNSPEC },
	[REMOVE6_ATTR_RECONF] = { .name = "reconf", .type = BLOBMSG_TYPE_BOOL },
};

static int handle_remove_active_lease6(struct ubus_context *ctx, _o_unused struct ubus_object *obj,
				       struct ubus_request_data *req, _o_unused const char *method,
				       struct blob_attr *msg)
{
	struct blob_attr *tb[REMOVE6_ATTR_MAX];
	bool reconf, reconfiguring = false;
	uint8_t duid[DUID_MAX_LEN];
	struct interface *iface;
	unsigned int type = 0;
	uint32_t iaid = 0;
	size_t duid_len;
	const char *s;
	bool found;

	blobmsg_parse(remove6_attrs, REMOVE6_ATTR_MAX, tb, blob_data(msg), blob_len(msg));

	if (!tb[REMOVE6_ATTR_INTERFACE] || !tb[REMOVE6_ATTR_DUID] || !tb[REMOVE6_ATTR_TYPE])
		return UBUS_STATUS_INVALID_ARGUMENT;

	/* IA leases need an IAID, registrations have none */
	s = blobmsg_get_string(tb[REMOVE6_ATTR_TYPE]);
	if (!strcmp(s, "na"))
		type = OAF_DHCPV6_NA;
	else if (!strcmp(s, "pd"))
		type = OAF_DHCPV6_PD;
	else if (strcmp(s, "self-generated"))
		return UBUS_STATUS_INVALID_ARGUMENT;

	if (type && (!tb[REMOVE6_ATTR_IAID] || !get_iaid(tb[REMOVE6_ATTR_IAID], &iaid)))
		return UBUS_STATUS_INVALID_ARGUMENT;

	if (!type && tb[REMOVE6_ATTR_IAID])
		return UBUS_STATUS_INVALID_ARGUMENT;

	s = blobmsg_get_string(tb[REMOVE6_ATTR_DUID]);
	duid_len = strlen(s) / 2;
	if (strlen(s) % 2 || duid_len < DUID_MIN_LEN || duid_len > DUID_MAX_LEN ||
	    odhcpd_unhexlify(duid, duid_len, s) != (ssize_t)duid_len)
		return UBUS_STATUS_INVALID_ARGUMENT;

	reconf = tb[REMOVE6_ATTR_RECONF] ? blobmsg_get_bool(tb[REMOVE6_ATTR_RECONF]) : true;

	iface = avl_find_element(&interfaces, blobmsg_get_string(tb[REMOVE6_ATTR_INTERFACE]),
				 iface, avl);
	if (!iface || iface->dhcpv6 != MODE_SERVER)
		return UBUS_STATUS_NOT_FOUND;

	if (type)
		found = dhcpv6_remove_active_lease(iface, duid, duid_len, iaid, type, reconf,
						   &reconfiguring);
	else
		found = dhcpv6_reg_remove(iface, duid, duid_len);

	if (!found)
		return UBUS_STATUS_NOT_FOUND;

	send_remove_reply(ctx, req, reconfiguring);
	return UBUS_STATUS_OK;
}

static struct ubus_method main_object_methods[] = {
#ifdef DHCPV4_SUPPORT
	{ .name = "ipv4leases", .handler = handle_dhcpv4_leases },
#endif /* DHCPV4_SUPPORT */
	{ .name = "ipv6leases", .handler = handle_dhcpv6_leases },
	{ .name = "ipv6ra", .handler = handle_ra_pio },
	UBUS_METHOD("add_lease", handle_add_lease_cfg, lease_cfg_attrs),
#ifdef DHCPV4_SUPPORT
	UBUS_METHOD("remove_active_lease4", handle_remove_active_lease4, remove4_attrs),
#endif /* DHCPV4_SUPPORT */
	UBUS_METHOD("remove_active_lease6", handle_remove_active_lease6, remove6_attrs),
};

static struct ubus_object_type main_object_type =
	UBUS_OBJECT_TYPE("dhcp", main_object_methods);

static struct ubus_object main_object = {
	.name = "dhcp",
	.type = &main_object_type,
	.methods = main_object_methods,
	.n_methods = ARRAY_SIZE(main_object_methods),
};


enum {
	DUMP_ATTR_INTERFACE,
	DUMP_ATTR_MAX
};

static const struct blobmsg_policy dump_attrs[DUMP_ATTR_MAX] = {
	[DUMP_ATTR_INTERFACE] = { .name = "interface", .type = BLOBMSG_TYPE_ARRAY },
};


enum {
	IFACE_ATTR_INTERFACE,
	IFACE_ATTR_IFNAME,
	IFACE_ATTR_UP,
	IFACE_ATTR_DATA,
	IFACE_ATTR_PREFIX,
	IFACE_ATTR_ADDRESS,
	IFACE_ATTR_MAX,
};

static const struct blobmsg_policy iface_attrs[IFACE_ATTR_MAX] = {
	[IFACE_ATTR_INTERFACE] = { .name = "interface", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_IFNAME] = { .name = "l3_device", .type = BLOBMSG_TYPE_STRING },
	[IFACE_ATTR_UP] = { .name = "up", .type = BLOBMSG_TYPE_BOOL },
	[IFACE_ATTR_DATA] = { .name = "data", .type = BLOBMSG_TYPE_TABLE },
	[IFACE_ATTR_PREFIX] = { .name = "ipv6-prefix", .type = BLOBMSG_TYPE_ARRAY },
	[IFACE_ATTR_ADDRESS] = { .name = "ipv6-address", .type = BLOBMSG_TYPE_ARRAY },
};

#define NETIFD_DUMP_RETRY_MS 10000

static void netifd_dump_retry_cb(struct uloop_timeout *t);
static struct uloop_timeout netifd_dump_retry = { .cb = netifd_dump_retry_cb };

static void netifd_dump_retry_later(const char *what, int ret)
{
	error("Failed to %s the netifd interface dump (%s), retrying in %d s",
	      what, ubus_strerror(ret), NETIFD_DUMP_RETRY_MS / 1000);
	uloop_timeout_set(&netifd_dump_retry, NETIFD_DUMP_RETRY_MS);
}

static void free_ifaces(struct ubus_iface *ifaces, size_t cnt)
{
	for (size_t i = 0; i < cnt; i++) {
		free(ifaces[i].name);
		free(ifaces[i].ifname);
		free(ifaces[i].data);
	}
	free(ifaces);
}

static bool attr_has_prefix(struct blob_attr *cur)
{
	struct blob_attr *d;
	unsigned drem;

	if (!cur || blobmsg_type(cur) != BLOBMSG_TYPE_ARRAY || !blobmsg_check_attr(cur, false))
		return false;

	blobmsg_for_each_attr(d, cur, drem)
		return true;

	return false;
}

static void handle_dump(_o_unused struct ubus_request *req, _o_unused int type, struct blob_attr *msg)
{
	struct blob_attr *tb[DUMP_ATTR_MAX];
	struct ubus_iface *ifaces = NULL;
	struct blob_attr *a;
	size_t cnt = 0, n = 0;
	unsigned rem;

	blobmsg_parse(dump_attrs, DUMP_ATTR_MAX, tb, blob_data(msg), blob_len(msg));

	if (!tb[DUMP_ATTR_INTERFACE])
		return;

	blobmsg_for_each_attr(a, tb[DUMP_ATTR_INTERFACE], rem)
		cnt++;

	if (cnt) {
		ifaces = calloc(cnt, sizeof(*ifaces));
		if (!ifaces)
			goto retry;
	}

	blobmsg_for_each_attr(a, tb[DUMP_ATTR_INTERFACE], rem) {
		struct blob_attr *itb[IFACE_ATTR_MAX];
		struct ubus_iface *ui = &ifaces[n];

		blobmsg_parse(iface_attrs, IFACE_ATTR_MAX, itb, blobmsg_data(a), blobmsg_data_len(a));
		if (!itb[IFACE_ATTR_INTERFACE])
			continue;

		ui->name = strdup(blobmsg_get_string(itb[IFACE_ATTR_INTERFACE]));
		if (!ui->name)
			goto oom;

		if (itb[IFACE_ATTR_IFNAME]) {
			ui->ifname = strdup(blobmsg_get_string(itb[IFACE_ATTR_IFNAME]));
			if (!ui->ifname)
				goto oom;
		}

		if (itb[IFACE_ATTR_DATA]) {
			ui->has_data = true;
			if (blobmsg_data_len(itb[IFACE_ATTR_DATA]) > 0) {
				ui->data = blob_memdup(itb[IFACE_ATTR_DATA]);
				if (!ui->data)
					goto oom;
			}
		}

		ui->has_prefix = attr_has_prefix(itb[IFACE_ATTR_PREFIX]);
		n++;
	}

	free_ifaces(dump_ifaces, dump_iface_cnt);
	dump_ifaces = ifaces;
	dump_iface_cnt = n;
	uloop_timeout_cancel(&netifd_dump_retry);

	odhcpd_reload();
	return;

oom:
	/* Unused entries are zeroed */
	free_ifaces(ifaces, cnt);
retry:
	netifd_dump_retry_later("store", UBUS_STATUS_NO_MEMORY);
}

static void handle_dump_complete(_o_unused struct ubus_request *req, int ret)
{
	if (ret != UBUS_STATUS_OK)
		netifd_dump_retry_later("get", ret);
}

static void update_netifd(bool subscribe)
{
	int ret;

	if (subscribe)
		ubus_subscribe(ubus, &netifd, objid);

	ubus_abort_request(ubus, &req_dump);
	blob_buf_init(&b, 0);

	ret = ubus_invoke_async(ubus, objid, "dump", b.head, &req_dump);
	if (ret) {
		netifd_dump_retry_later("request", ret);
		return;
	}

	req_dump.data_cb = handle_dump;
	req_dump.complete_cb = handle_dump_complete;
	ubus_complete_request_async(ubus, &req_dump);
}

static void netifd_dump_retry_cb(_o_unused struct uloop_timeout *t)
{
	update_netifd(false);
}


static int handle_update(_o_unused struct ubus_context *ctx, _o_unused struct ubus_object *obj,
		_o_unused struct ubus_request_data *req, _o_unused const char *method,
		struct blob_attr *msg)
{
	struct blob_attr *tb[IFACE_ATTR_MAX];
	struct interface *c;
	bool update = true;

	blobmsg_parse(iface_attrs, IFACE_ATTR_MAX, tb, blob_data(msg), blob_len(msg));
	const char *interface = (tb[IFACE_ATTR_INTERFACE]) ?
			blobmsg_get_string(tb[IFACE_ATTR_INTERFACE]) : "";

	avl_for_each_element(&interfaces, c, avl) {
		if (!strcmp(interface, c->name) && c->ignore) {
			update = false;
			break;
		}
	}

	if (update)
		update_netifd(false);

	return 0;
}


void ubus_apply_network(void)
{
	for (size_t i = 0; i < dump_iface_cnt; i++) {
		struct ubus_iface *ui = &dump_ifaces[i];
		const char *interface = ui->name;
		void *data = ui->data ? blobmsg_data(ui->data) : NULL;
		size_t len = ui->data ? blobmsg_data_len(ui->data) : 0;
		bool matched = false;
		struct interface *c, *tmp;

		if (!ui->has_data)
			continue;

		avl_for_each_element_safe(&interfaces, c, avl, tmp) {
			char *f = c->upstream_len ? memmem(c->upstream, c->upstream_len,
							   interface, strlen(interface) + 1) : NULL;
			bool cmatched = !strcmp(interface, c->name);
			matched |= cmatched;

			if (!cmatched && (!c->upstream_len || !f || (f != c->upstream && f[-1] != 0)))
				continue;

			if (!c->ignore)
				config_parse_interface(data, len, c->name, false);
		}

		if (!matched)
			config_parse_interface(data, len, interface, false);
	}
}


enum {
	OBJ_ATTR_ID,
	OBJ_ATTR_PATH,
	OBJ_ATTR_MAX
};

static const struct blobmsg_policy obj_attrs[OBJ_ATTR_MAX] = {
	[OBJ_ATTR_ID] = { .name = "id", .type = BLOBMSG_TYPE_INT32 },
	[OBJ_ATTR_PATH] = { .name = "path", .type = BLOBMSG_TYPE_STRING },
};

/* Return true if anyone subscribed to the dhcp object's notifications */
bool ubus_dhcp_subscribed(void)
{
	return ubus && main_object.has_subscribers;
}

void ubus_bcast_dhcpv4_event(const char *type, const struct dhcpv4_lease *lease)
{
	char ipv4_str[INET_ADDRSTRLEN];

	if (!ubus_dhcp_subscribed())
		return;

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "interface", lease->iface->name);
	blobmsg_add_string(&b, "device", lease->iface->ifname);
	blobmsg_add_string(&b, "ipv4", inet_ntop(AF_INET, &lease->ipv4, ipv4_str, sizeof(ipv4_str)));
	blobmsg_add_string(&b, "mac", odhcpd_print_mac(lease->hwaddr, sizeof(lease->hwaddr)));
	if (lease->hostname)
		blobmsg_add_string(&b, "hostname", lease->hostname);
	if (lease->duid_len > 0) {
		char *buf = blobmsg_alloc_string_buffer(&b, "duid", DUID_HEXSTRLEN + 1);
		odhcpd_hexlify(buf, lease->duid, lease->duid_len);
		blobmsg_add_string_buffer(&b);
		blobmsg_add_u32(&b, "iaid", lease->iaid);
	}

	ubus_notify(ubus, &main_object, type, b.head, -1);
}

static void dhcpv6_event_addr(_o_unused struct dhcpv6_lease *lease, struct in6_addr *addr,
			      uint8_t prefix_len, _o_unused uint32_t pref_lt,
			      _o_unused uint32_t valid_lt, _o_unused void *arg)
{
	void *e = blobmsg_open_table(&b, NULL);
	char *buf = blobmsg_alloc_string_buffer(&b, "address", INET6_ADDRSTRLEN);

	inet_ntop(AF_INET6, addr, buf, INET6_ADDRSTRLEN);
	blobmsg_add_string_buffer(&b);

	if (prefix_len != 128)
		blobmsg_add_u32(&b, "prefix-length", prefix_len);

	blobmsg_close_table(&b, e);
}

static bool dhcpv6_event_client_lease(const struct dhcpv6_lease *a, const uint8_t *duid,
				      size_t duid_len)
{
	return a->duid_len == duid_len && !memcmp(a->duid, duid, duid_len);
}

static void dhcpv6_event_leases(const char *name, struct interface *iface, const uint8_t *duid,
				size_t duid_len, enum dhcpv6_notify notify, time_t now)
{
	struct dhcpv6_lease *a;
	void *l = blobmsg_open_array(&b, name);

	list_for_each_entry(a, &iface->ia_assignments, head) {
		void *t, *m;

		if (!dhcpv6_event_client_lease(a, duid, duid_len))
			continue;

		if (notify != DHCPV6_NOTIFY_NONE) {
			if (a->notify != notify)
				continue;
		} else if (!a->bound || a->ended ||
			   (!INFINITE_VALID(a->valid_until) && a->valid_until < now)) {
			continue;
		}

		t = blobmsg_open_table(&b, NULL);
		blobmsg_add_u32(&b, "iaid", ntohl(a->iaid));
		m = blobmsg_open_array(&b, a->flags & OAF_DHCPV6_NA ? "ipv6-addr" : "ipv6-prefix");

		odhcpd_enum_addr6(a, now, dhcpv6_event_addr, NULL);
		blobmsg_close_array(&b, m);
		blobmsg_close_table(&b, t);
	}

	blobmsg_close_array(&b, l);
}

/*
 * Notify about the DHCPv6 leases of a client (DUID) on an interface: "ias" lists all of its
 * current leases, "updated"/"released"/"expired" the leases with a pending notification of
 * that kind.
 */
void ubus_bcast_dhcpv6_event(struct interface *iface, const uint8_t *duid, size_t duid_len,
			     enum dhcpv6_notify notify)
{
	static const char * const types[] = {
		[DHCPV6_NOTIFY_LEASE] = "dhcp.lease6",
		[DHCPV6_NOTIFY_RELEASE] = "dhcp.release6",
		[DHCPV6_NOTIFY_EXPIRE] = "dhcp.expire6",
	};
	static const char * const changes[] = {
		[DHCPV6_NOTIFY_LEASE] = "updated",
		[DHCPV6_NOTIFY_RELEASE] = "released",
		[DHCPV6_NOTIFY_EXPIRE] = "expired",
	};
	const char *hostname = NULL;
	struct dhcpv6_lease *a;
	time_t now = odhcpd_time();
	char *buf;

	if (!ubus_dhcp_subscribed() || notify == DHCPV6_NOTIFY_NONE)
		return;

	list_for_each_entry(a, &iface->ia_assignments, head) {
		if (!a->hostname || !dhcpv6_event_client_lease(a, duid, duid_len))
			continue;

		/* Prefer the hostname of a lease the notification is about */
		if (!hostname || a->notify == notify)
			hostname = a->hostname;

		if (a->notify == notify)
			break;
	}

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "interface", iface->name);
	blobmsg_add_string(&b, "device", iface->ifname);

	buf = blobmsg_alloc_string_buffer(&b, "duid", DUID_HEXSTRLEN + 1);
	odhcpd_hexlify(buf, duid, duid_len);
	blobmsg_add_string_buffer(&b);

	if (hostname)
		blobmsg_add_string(&b, "hostname", hostname);

	dhcpv6_event_leases("ias", iface, duid, duid_len, DHCPV6_NOTIFY_NONE, now);
	dhcpv6_event_leases(changes[notify], iface, duid, duid_len, notify, now);

	ubus_notify(ubus, &main_object, types[notify], b.head, -1);
}

/*
 * Announce that the hostname/address data of the leases has changed, i.e. that
 * the hosts files have been rewritten.
 */
void ubus_bcast_hosts_update(void)
{
	uint32_t id;
	void *t;

	if (!ubus)
		return;

	blob_buf_init(&b, 0);
	ubus_send_event(ubus, "dhcp.hosts.update", b.head);

	if (ubus_lookup_id(ubus, "service", &id))
		return;

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "type", "dhcp.hosts.update");
	t = blobmsg_open_table(&b, "data");
	blobmsg_close_table(&b, t);

	ubus_abort_request(ubus, &req_service_event);
	if (!ubus_invoke_async(ubus, id, "event", b.head, &req_service_event))
		ubus_complete_request_async(ubus, &req_service_event);
}

static void handle_event(_o_unused struct ubus_context *ctx,
			 _o_unused struct ubus_event_handler *ev,
			 _o_unused const char *type, struct blob_attr *msg)
{
	struct blob_attr *tb[OBJ_ATTR_MAX];
	blobmsg_parse(obj_attrs, OBJ_ATTR_MAX, tb, blob_data(msg), blob_len(msg));

	if (!tb[OBJ_ATTR_ID] || !tb[OBJ_ATTR_PATH])
		return;

	if (strcmp(blobmsg_get_string(tb[OBJ_ATTR_PATH]), "network.interface"))
		return;

	objid = blobmsg_get_u32(tb[OBJ_ATTR_ID]);
	update_netifd(true);
}

static struct ubus_event_handler event_handler = { .cb = handle_event };


static void reconnect_cb(struct uloop_timeout *t)
{
	if (ubus_reconnect(ubus, NULL)) {
		uloop_timeout_set(t, 1000);
		return;
	}

	info("reconnected to ubus");

	/* Objects are re-added by ubus_reconnect(), the event pattern and the
	 * subscription are not */
	ubus_add_uloop(ubus);
	ubus_register_event_handler(ubus, &event_handler, "ubus.object.add");
	if (!ubus_lookup_id(ubus, "network.interface", &objid))
		update_netifd(true);
}

static struct uloop_timeout reconnect_timer = { .cb = reconnect_cb };

static void handle_connection_lost(_o_unused struct ubus_context *ctx)
{
	notice("ubus connection lost, reconnecting");
	uloop_timeout_set(&reconnect_timer, 1000);
}


const char* ubus_get_ifname(const char *name)
{
	for (size_t i = 0; i < dump_iface_cnt; i++) {
		if (!strcmp(name, dump_ifaces[i].name))
			return dump_ifaces[i].ifname;
	}

	return NULL;
}


bool ubus_has_prefix(const char *name, const char *ifname)
{
	for (size_t i = 0; i < dump_iface_cnt; i++) {
		if (!dump_ifaces[i].ifname)
			continue;

		if (!strcmp(name, dump_ifaces[i].name) &&
		    !strcmp(ifname, dump_ifaces[i].ifname) &&
		    dump_ifaces[i].has_prefix)
			return true;
	}

	return false;
}


int ubus_init(void)
{
	if (!(ubus = ubus_connect(NULL))) {
		error("Unable to connect to ubus: %m");
		return -1;
	}

	ubus->connection_lost = handle_connection_lost;

	netifd.cb = handle_update;
	ubus_register_subscriber(ubus, &netifd);

	ubus_add_uloop(ubus);
	ubus_add_object(ubus, &main_object);
	ubus_register_event_handler(ubus, &event_handler, "ubus.object.add");
	if (!ubus_lookup_id(ubus, "network.interface", &objid))
		update_netifd(true);

	return 0;
}

