/**
 * Copyright (C) 2013 Steven Barth <steven@midlink.org>
 * Copyright (C) 2016 Hans Dedecker <dedeckeh@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License v2 as published by
 * the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 */

#include "odhcpd.h"
#include "dhcpv6.h"
#include "dhcpv4.h"
#include "dhcpv6-ia.h"
#include "statefiles.h"

#include <time.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <resolv.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <arpa/inet.h>

#include <libubox/md5.h>

static void dhcpv6_netevent_cb(unsigned long event, struct netevent_handler_info *info);
static void apply_lease(struct dhcpv6_lease *a, bool add);
static void set_border_assignment_size(struct interface *iface, struct dhcpv6_lease *b);
static void handle_addrlist_change(struct netevent_handler_info *info);
static void start_reconf(struct dhcpv6_lease *a);
static void stop_reconf(struct dhcpv6_lease *a);
static void dhcpv6_notify(struct interface *iface, const uint8_t *duid, uint16_t duid_len,
			  enum dhcpv6_notify notify);
static void valid_until_cb(struct uloop_timeout *event);

/* Mark a lease for a ubus notification, unless nobody listens */
static inline void dhcpv6_set_notify(struct dhcpv6_lease *a, enum dhcpv6_notify notify)
{
	if (ubus_dhcp_subscribed())
		a->notify = notify;
}

static struct netevent_handler dhcpv6_netevent_handler = { .cb = dhcpv6_netevent_cb, };
static struct uloop_timeout valid_until_timeout = {.cb = valid_until_cb};
static uint32_t serial = 0;

static struct dhcpv6_lease *
dhcpv6_alloc_lease(size_t extra_len)
{
	struct dhcpv6_lease *a = calloc(1, sizeof(*a) + extra_len);

	if (!a)
		return NULL;

	INIT_LIST_HEAD(&a->head);
	INIT_LIST_HEAD(&a->lease_cfg_list);

	return a;
}

void dhcpv6_free_lease(struct dhcpv6_lease *a)
{
	if (!a)
		return;

	list_del(&a->head);
	list_del(&a->lease_cfg_list);

	/* Only bound leases are in the state files */
	if (a->bound && a->iface)
		statefiles_dirty(a->iface);

	if (a->bound && (a->flags & OAF_DHCPV6_PD)) {
		apply_lease(a, false);
		/* recheck the registered addresses */
		if (a->iface)
			a->iface->addr6_db_check = true;
	}

	if (a->fr_cnt)
		stop_reconf(a);

	free(a->addrs);
	free(a->hostname);
	free(a);
}

int dhcpv6_ia_init(void)
{
	uloop_timeout_set(&valid_until_timeout, 1000);

	netlink_add_netevent_handler(&dhcpv6_netevent_handler);

	return 0;
}

int dhcpv6_ia_setup_interface(struct interface *iface, bool enable)
{
	enable = enable && (iface->dhcpv6 == MODE_SERVER);

	if (enable) {
		struct dhcpv6_lease *border;

		if (list_empty(&iface->ia_assignments)) {
			border = dhcpv6_alloc_lease(0);

			if (!border) {
				warn("Failed to alloc border on %s", iface->name);
				return -1;
			}

			border->length = 64;
			list_add(&border->head, &iface->ia_assignments);
		} else
			border = list_last_entry(&iface->ia_assignments, struct dhcpv6_lease, head);

		set_border_assignment_size(iface, border);
	} else {
		struct dhcpv6_lease *c;

		/* One notification per client about the end of all of its leases */
		list_for_each_entry(c, &iface->ia_assignments, head) {
			if (c->bound && !c->ended && c->duid_len > 0) {
				c->ended = true;
				dhcpv6_set_notify(c, DHCPV6_NOTIFY_EXPIRE);
			}
		}

		list_for_each_entry(c, &iface->ia_assignments, head) {
			if (c->notify == DHCPV6_NOTIFY_EXPIRE)
				dhcpv6_notify(iface, c->duid, c->duid_len, DHCPV6_NOTIFY_EXPIRE);
		}

		while (!list_empty(&iface->ia_assignments)) {
			c = list_first_entry(&iface->ia_assignments, struct dhcpv6_lease, head);
			dhcpv6_free_lease(c);
		}

		db_flush_iface(iface);
	}

	return 0;
}


static void dhcpv6_netevent_cb(unsigned long event, struct netevent_handler_info *info)
{
	struct interface *iface = info->iface;

	if (!iface || iface->dhcpv6 != MODE_SERVER)
		return;

	switch (event) {
	case NETEV_ADDR6LIST_CHANGE:
		/* Skip interfaces without a border lease, i.e. not running */
		if (list_empty(&iface->ia_assignments))
			break;
		handle_addrlist_change(info);
		break;
	default:
		break;
	}
}

size_t get_preferred_addr(const struct odhcpd_ipaddr *addrs, const size_t addrlen)
{
	size_t i, m;

	for (i = 0, m = 0; i < addrlen; ++i) {
		if (addrs[i].preferred_lt > addrs[m].preferred_lt ||
				(addrs[i].preferred_lt == addrs[m].preferred_lt &&
				memcmp(&addrs[i].addr, &addrs[m].addr, 16) > 0))
			m = i;
	}

	return m;
}

enum {
	IOV_HDR = 0,
	IOV_SERVERID,
	IOV_CLIENTID,
	IOV_MESSAGE,
	IOV_AUTH,
	IOV_TOTAL
};

static int send_reconf(struct dhcpv6_lease *assign)
{
	struct interface *iface = assign->iface;
	struct dhcpv6_client_header hdr = {
		.msg_type = DHCPV6_MSG_RECONFIGURE,
		.transaction_id = { 0, 0, 0 },
	};
	struct {
		uint16_t code;
		uint16_t len;
		uint8_t data[DUID_MAX_LEN];
	} _o_packed serverid = {
		.code = htons(DHCPV6_OPT_SERVERID),
		.len = 0,
		.data = { 0 },
	};
	struct {
		uint16_t code;
		uint16_t len;
		uint8_t data[DUID_MAX_LEN];
	} _o_packed clientid = {
		.code = htons(DHCPV6_OPT_CLIENTID),
		.len = htons(assign->duid_len),
		.data = { 0 },
	};
	struct {
		uint16_t code;
		uint16_t len;
		uint8_t id;
	} _o_packed message = {
		.code = htons(DHCPV6_OPT_RECONF_MSG),
		.len = htons(1),
		.id = DHCPV6_MSG_RENEW,
	};
	struct dhcpv6_auth_reconfigure auth = {
		.type = htons(DHCPV6_OPT_AUTH),
		.len = htons(sizeof(struct dhcpv6_auth_reconfigure) - DHCPV6_OPT_HDR_SIZE),
		.protocol = 3,
		.algorithm = 1,
		.rdm = 0,
		.replay = { htonl(time(NULL)), htonl(++serial) },
		.reconf_type = 2,
		.key = { 0 },
	};

	serverid.len = htons(dhcpv6_get_server_duid(iface, serverid.data));

	memcpy(clientid.data, assign->duid, assign->duid_len);

	size_t serverid_len, clientid_len;
	serverid_len = sizeof(serverid.code) + sizeof(serverid.len) + ntohs(serverid.len);
	clientid_len = sizeof(clientid.code) + sizeof(clientid.len) + ntohs(clientid.len);

	struct iovec iov[IOV_TOTAL] = {
		[IOV_HDR] = { &hdr, sizeof(hdr) },
		[IOV_SERVERID] = { &serverid, serverid_len },
		[IOV_CLIENTID] = { &clientid, clientid_len },
		[IOV_MESSAGE] = { &message, sizeof(message) },
		[IOV_AUTH] = { &auth, sizeof(auth) },
	};

	md5_ctx_t md5;
	uint8_t secretbytes[64];
	memset(secretbytes, 0, sizeof(secretbytes));
	memcpy(secretbytes, assign->key, sizeof(assign->key));

	for (size_t i = 0; i < sizeof(secretbytes); ++i)
		secretbytes[i] ^= 0x36;

	md5_begin(&md5);
	md5_hash(secretbytes, sizeof(secretbytes), &md5);
	for (size_t i = 0; i < ARRAY_SIZE(iov); i++)
		md5_hash(iov[i].iov_base, iov[i].iov_len, &md5);
	md5_end(auth.key, &md5);

	for (size_t i = 0; i < sizeof(secretbytes); ++i) {
		secretbytes[i] ^= 0x36;
		secretbytes[i] ^= 0x5c;
	}

	md5_begin(&md5);
	md5_hash(secretbytes, sizeof(secretbytes), &md5);
	md5_hash(auth.key, 16, &md5);
	md5_end(auth.key, &md5);

	return odhcpd_send(iface->dhcpv6_event.uloop.fd, &assign->peer, iov, ARRAY_SIZE(iov), iface);
}

static void in6_copy_iid(struct in6_addr *dest, uint64_t iid, unsigned n)
{
	uint64_t iid_be = htobe64(iid);
	uint8_t *iid_bytes = (uint8_t *)&iid_be;
	unsigned bytes = n / 8;
	unsigned bits = n % 8;

	if (n == 0 || n > 64)
		return;

	memcpy(&dest->s6_addr[16 - bytes], &iid_bytes[8 - bytes], bytes);

	if (bits > 0) {
		unsigned dest_idx = 16 - bytes - 1;
		unsigned src_idx = 8 - bytes - 1;
		uint8_t mask = (1 << bits) - 1;
		dest->s6_addr[dest_idx] = (dest->s6_addr[dest_idx] & ~mask) |
					  (iid_bytes[src_idx] & mask);
	}
}

struct in6_addr in6_from_prefix_and_iid(const struct odhcpd_ipaddr *prefix, uint64_t iid)
{
	struct in6_addr addr;
	uint8_t iid_len = min(128 - prefix->prefix_len, 64);

	addr = prefix->addr.in6;
	in6_copy_iid(&addr, iid, iid_len);

	return addr;
}

static void __apply_lease(struct dhcpv6_lease *a,
		struct odhcpd_ipaddr *addrs, ssize_t addr_len, bool add)
{
	if (a->flags & OAF_DHCPV6_NA)
		return;

	for (ssize_t i = 0; i < addr_len; ++i) {
		struct in6_addr prefix;

		if (ADDR_MATCH_PIO_FILTER(&addrs[i], a->iface))
			continue;

		if (!valid_prefix_length(a, addrs[i].prefix_len))
			continue;

		prefix = addrs[i].addr.in6;
		prefix.s6_addr32[1] |= htonl(a->assigned_subnet_id);
		prefix.s6_addr32[2] = prefix.s6_addr32[3] = 0;
		netlink_setup_route(&prefix, a->length, a->iface->ifindex,
				    &a->peer.sin6_addr, 1024, add);
	}
}

static void apply_lease(struct dhcpv6_lease *a, bool add)
{
	struct interface *iface = a->iface;
	struct odhcpd_ipaddr *addrs = iface->addr6;
	ssize_t addrlen = (ssize_t)iface->addr6_len;

	__apply_lease(a, addrs, addrlen, add);
}

/* Set border assignment size based on the IPv6 address prefixes */
static void set_border_assignment_size(struct interface *iface, struct dhcpv6_lease *b)
{
	time_t now = odhcpd_time();
	int minprefix = -1;

	for (size_t i = 0; i < iface->addr6_len; ++i) {
		struct odhcpd_ipaddr *addr = &iface->addr6[i];

		if (ADDR_MATCH_PIO_FILTER(addr, iface))
			continue;

		if (addr->preferred_lt > (uint32_t)now &&
		    addr->prefix_len < 64 &&
		    addr->prefix_len > minprefix)
			minprefix = addr->prefix_len;
	}

	if (minprefix > 32 && minprefix <= 64)
		b->assigned_subnet_id = 1U << (64 - minprefix);
	else
		b->assigned_subnet_id = 0;
}

static bool assign_pd(struct interface *iface, struct dhcpv6_lease *assign)
{
	struct dhcpv6_lease *c;

	if (iface->addr6_len < 1)
		return false;

	/* Try honoring the hint first.
	 *
	 * Subnet-id slots per delegated prefix = 2^(64 - length); the literal
	 * 1 is plain int, so shifting it by 32-63 bits is undefined behaviour
	 * for short prefix lengths (the user can drive this via
	 * dhcpv6_pd_min_len). Compute the shift in uint64_t and truncate.
	 */
	uint32_t current = 1, asize = (uint32_t)((1ULL << (64 - assign->length)) - 1);
	if (assign->assigned_subnet_id) {
		list_for_each_entry(c, &iface->ia_assignments, head) {
			if (c->flags & OAF_DHCPV6_NA)
				continue;

			if (assign->assigned_subnet_id >= current && assign->assigned_subnet_id + asize < c->assigned_subnet_id) {
				list_add_tail(&assign->head, &c->head);

				if (assign->bound)
					apply_lease(assign, true);

				return true;
			}

			current = (uint32_t)(c->assigned_subnet_id + (1ULL << (64 - c->length)));
		}
	}

	/* Fallback to a variable assignment */
	current = 1;
	list_for_each_entry(c, &iface->ia_assignments, head) {
		if (c->flags & OAF_DHCPV6_NA)
			continue;

		current = (current + asize) & (~asize);

		if (current + asize < c->assigned_subnet_id) {
			assign->assigned_subnet_id = current;
			list_add_tail(&assign->head, &c->head);

			if (assign->bound)
				apply_lease(assign, true);

			return true;
		}

		current = (uint32_t)(c->assigned_subnet_id + (1ULL << (64 - c->length)));
	}

	return false;
}

/* Check iid against reserved IPv6 interface identifiers.
 * Refer to: http://www.iana.org/assignments/ipv6-interface-ids
 */
static bool is_reserved_ipv6_iid(uint64_t iid)
{
	if (iid == 0x0000000000000000)
		/* Subnet-Router Anycast [RFC4291] */
		return true;

	if ((iid & 0xFFFFFFFFFF000000) == 0x02005EFFFE000000)
		/* Reserved IPv6 Interface Identifiers corresponding
		 * to the IANA Ethernet Block [RFC4291]
		 */
		return true;

	if ((iid & 0xFFFFFFFFFFFFFF80) == 0xFDFFFFFFFFFFFF80)
		/* Reserved Subnet Anycast Addresses [RFC2526] */
		return true;

	return false;
}

/* Has this IID been registered (e.g. RFC9686 §4.2.1) */
static bool iid_registered(struct interface *iface, uint64_t iid, time_t now)
{
	struct odhcpd_ipaddr *addrs6 = iface->addr6;
	size_t m;

	if (avl_is_empty(&iface->addr6_db))
		return false;

	m = get_preferred_addr(addrs6, iface->addr6_len);

	for (size_t i = 0; i < iface->addr6_len; i++) {
		struct in6_addr addr6;

		if (!valid_addr(&addrs6[i], now) || ADDR_MATCH_PIO_FILTER(&addrs6[i], iface) ||
		    !ADDR_ENTRY_VALID_IA_ADDR(iface, i, m, addrs6))
			continue;

		addr6 = in6_from_prefix_and_iid(&addrs6[i], iid);
		if (addr6_rec_find(iface, &addr6))
			return true;
	}

	return false;
}

static bool assign_na(struct interface *iface, struct dhcpv6_lease *a)
{
	struct dhcpv6_lease *c;
	uint64_t pool_start = 0x100;
	uint64_t pool_end = (iface->dhcpv6_hostid_len >= 64) ? UINT64_MAX : ((1ULL << iface->dhcpv6_hostid_len) - 1);
	uint64_t pool_size = pool_end - pool_start + 1;
	uint64_t try;
	unsigned short xsubi[3] = { 0 };
	time_t now = odhcpd_time();

	/* Preconfigured assignment: static lease, or the client's previous one */
	if (a->assigned_host_id) {
		list_for_each_entry(c, &iface->ia_assignments, head) {
			if (!(c->flags & OAF_DHCPV6_NA) || c->assigned_host_id > a->assigned_host_id ) {
				list_add_tail(&a->head, &c->head);
				return true;
			} else if (c->assigned_host_id == a->assigned_host_id)
				return false;
		}
	}

	/* Pick a starting point, using the last bytes of the DUID as seed... */
	memcpy(xsubi,
	       a->duid + (a->duid_len > sizeof(xsubi) ? a->duid_len - sizeof(xsubi) : 0),
	       min(a->duid_len, sizeof(xsubi)));
	try = ((uint64_t)jrand48(xsubi) << 32) | (jrand48(xsubi) & UINT32_MAX);
	try = pool_start + try % pool_size;

	/* ...then try to assign sequentially from that starting point... */
	for (size_t i = 0; i < 100; i++, try++) {
		if (try > pool_end)
			try = pool_start;

		if (is_reserved_ipv6_iid(try))
			continue;

		if (config_find_lease_cfg_by_hostid(iface, try))
			continue;

		if (iid_registered(iface, try, now))
			continue;

		list_for_each_entry(c, &iface->ia_assignments, head) {
			if (!(c->flags & OAF_DHCPV6_NA) || c->assigned_host_id > try) {
				a->assigned_host_id = try;
				list_add_tail(&a->head, &c->head);
				return true;
			} else if (c->assigned_host_id == try)
				break;
		}
	}

	return false;
}

/* Whether address @i of @addrs would be offered in an IA_NA, see build_ia() */
static bool na_addr_offered(const struct interface *iface,
			    const struct odhcpd_ipaddr *addrs,
			    size_t i, size_t m, time_t now)
{
	return valid_addr(&addrs[i], now) &&
	       !ADDR_MATCH_PIO_FILTER(&addrs[i], iface) &&
	       ADDR_ENTRY_VALID_IA_ADDR(iface, i, m, addrs);
}

static bool na_addr_in_list(const struct interface *iface,
			    const struct odhcpd_ipaddr *a,
			    const struct odhcpd_ipaddr *list, size_t len,
			    size_t m, time_t now)
{
	for (size_t i = 0; list && i < len; i++) {
		if (!na_addr_offered(iface, list, i, m, now))
			continue;

		if (IN6_ARE_ADDR_EQUAL(&a->addr.in6, &list[i].addr.in6) &&
		    a->prefix_len == list[i].prefix_len)
			return true;
	}

	return false;
}

/*
 * Return true if the set of addresses offered in an IA_NA differs between
 * the old address list and the current one: an address was added, removed
 * or replaced. Pure lifetime changes of an otherwise identical address do
 * not count.
 */
static bool addrlist_set_changed(const struct interface *iface,
				 const struct odhcpd_ipaddr *old,
				 size_t oldlen, time_t now)
{
	size_t m_new = get_preferred_addr(iface->addr6, iface->addr6_len);
	size_t m_old = get_preferred_addr(old, oldlen);

	for (size_t i = 0; i < iface->addr6_len; i++) {
		if (!na_addr_offered(iface, iface->addr6, i, m_new, now))
			continue;

		if (!na_addr_in_list(iface, &iface->addr6[i], old, oldlen,
				     m_old, now))
			return true;
	}

	for (size_t i = 0; old && i < oldlen; i++) {
		if (!na_addr_offered(iface, old, i, m_old, now))
			continue;

		if (!na_addr_in_list(iface, &old[i], iface->addr6,
				     iface->addr6_len, m_new, now))
			return true;
	}

	return false;
}

static void handle_addrlist_change(struct netevent_handler_info *info)
{
	struct interface *iface = info->iface;
	struct dhcpv6_lease *c, *d, *border = list_last_entry(
			&iface->ia_assignments, struct dhcpv6_lease, head);
	struct list_head reassign = LIST_HEAD_INIT(reassign);
	time_t now = odhcpd_time();
	bool set_changed = addrlist_set_changed(iface, info->addrs_old.addrs,
						info->addrs_old.len, now);

	list_for_each_entry(c, &iface->ia_assignments, head) {
		if ((c->flags & OAF_DHCPV6_PD) && !(iface->ra_flags & ND_RA_FLAG_MANAGED)
		    && (c->bound))
			__apply_lease(c, info->addrs_old.addrs,
					info->addrs_old.len, false);
	}

	set_border_assignment_size(iface, border);

	list_for_each_entry_safe(c, d, &iface->ia_assignments, head) {
		if (c->duid_len == 0 ||
		    !(c->flags & (OAF_DHCPV6_PD | OAF_DHCPV6_NA)) ||
		    (!INFINITE_VALID(c->valid_until) && c->valid_until < now))
			continue;

		if (c->flags & OAF_DHCPV6_PD) {
			if (c->assigned_subnet_id >= border->assigned_subnet_id)
				list_move(&c->head, &reassign);
			else if (c->bound)
				apply_lease(c, true);
		}

		if ((set_changed || (c->flags & OAF_DHCPV6_PD)) &&
		    c->accept_fr_nonce && c->fr_cnt == 0) {
			struct dhcpv6_lease *a;

			start_reconf(c);

			/* Leave all other assignments of that client alone */
			list_for_each_entry(a, &iface->ia_assignments, head)
				if (a != c && a->duid_len == c->duid_len &&
						!memcmp(a->duid, c->duid, a->duid_len))
					a->fr_cnt = INT_MAX;
		}
	}

	while (!list_empty(&reassign)) {
		c = list_first_entry(&reassign, struct dhcpv6_lease, head);
		list_del_init(&c->head);
		if (!assign_pd(iface, c)) {
			/* The client's leases are looked up on the interface to announce its end */
			list_add(&c->head, &iface->ia_assignments);
			dhcpv6_end_lease(c);
		}
	}

	iface->addr6_db_check = true;
	statefiles_dirty(iface);
}

static void finish_removal(struct dhcpv6_lease *a);

static void reconf_timeout_cb(struct uloop_timeout *event)
{
	struct dhcpv6_lease *a = container_of(event, struct dhcpv6_lease, fr_timer);

	if (a->fr_cnt > 0 && a->fr_cnt < DHCPV6_REC_MAX_RC) {
		send_reconf(a);
		uloop_timeout_set(&a->fr_timer,
				  DHCPV6_REC_TIMEOUT << a->fr_cnt);
		a->fr_cnt++;
	} else if (a->removing) {
		/* The client didn't react, it's probably gone */
		finish_removal(a);
	} else
		stop_reconf(a);
}

static void start_reconf(struct dhcpv6_lease *a)
{
	uloop_timeout_set(&a->fr_timer,
			  DHCPV6_REC_TIMEOUT << a->fr_cnt);
	a->fr_timer.cb = reconf_timeout_cb;
	a->fr_cnt++;

	send_reconf(a);
}

static void stop_reconf(struct dhcpv6_lease *a)
{
	uloop_timeout_cancel(&a->fr_timer);
	a->fr_cnt = 0;
	a->fr_timer.cb = NULL;
}

static void finish_removal(struct dhcpv6_lease *a)
{
	dhcpv6_end_lease(a);
}

/* Remove the lease once its client renews (the Renew gets NoBinding) or the Reconfigures end */
static void start_removal(struct dhcpv6_lease *a)
{
	a->removing = true;

	/* A Reconfigure may already be on its way (prefix change) */
	if (!a->fr_timer.cb) {
		a->fr_cnt = 0;
		start_reconf(a);
	}
}

/*
 * The static lease config of an active lease has changed or has been deleted.
 * If the lease's address/prefix is affected, the lease is removed: if the
 * client supports it, after asking it to renew via Reconfigure (its Renew gets
 * a NoBinding status for the IA, so it requests the IA again), otherwise at
 * once. Other changes (e.g. a new hostname) only make clients which support it
 * renew.
 */
void dhcpv6_lease_cfg_changed(struct dhcpv6_lease *a, bool addr_changed)
{
	bool reconf = a->bound && a->accept_fr_nonce;

	if (!addr_changed) {
		if (reconf && !a->fr_timer.cb) {
			a->fr_cnt = 0;
			start_reconf(a);
		}
		return;
	}

	if (a->lease_cfg) {
		list_del_init(&a->lease_cfg_list);
		a->lease_cfg = NULL;
	}

	if (!reconf) {
		finish_removal(a);
		return;
	}

	start_removal(a);
}

/*
 * Remove the active lease of an IA (type: OAF_DHCPV6_NA or OAF_DHCPV6_PD); with reconf, ask
 * the client to renew first if it supports that.
 */
bool dhcpv6_remove_active_lease(struct interface *iface, const uint8_t *duid, size_t duid_len,
				uint32_t iaid, unsigned int type, bool reconf, bool *reconfiguring)
{
	struct dhcpv6_lease *a, *n, *border;
	time_t now = odhcpd_time();
	bool found = false;

	*reconfiguring = false;

	if (iface->dhcpv6 != MODE_SERVER || list_empty(&iface->ia_assignments))
		return false;

	border = list_last_entry(&iface->ia_assignments, struct dhcpv6_lease, head);

	list_for_each_entry_safe(a, n, &iface->ia_assignments, head) {
		/* Only the leases that ipv6leases lists, not e.g. released ones */
		if (a == border || (!INFINITE_VALID(a->valid_until) && a->valid_until < now) ||
		    !(a->flags & type) || ntohl(a->iaid) != iaid ||
		    a->duid_len != duid_len || memcmp(a->duid, duid, duid_len))
			continue;

		found = true;

		if (reconf && a->bound && a->accept_fr_nonce) {
			start_removal(a);
			*reconfiguring = true;
		} else {
			finish_removal(a);
		}
	}

	return found;
}

/* Finish the removal of an IA's leases, their client is back */
static void finish_removals(struct interface *iface, const uint8_t *duid, size_t duid_len,
			    uint32_t iaid)
{
	struct dhcpv6_lease *c, *n;

	list_for_each_entry_safe(c, n, &iface->ia_assignments, head)
		if (c->removing && c->iaid == iaid && c->duid_len == duid_len &&
		    !memcmp(c->duid, duid, duid_len))
			finish_removal(c);
}

/*
 * Makes clients with a dynamic lease which now matches a static lease config
 * (e.g. a newly added one) renew, if they support it, so that they get their
 * static lease right away instead of at their next renewal.
 */
void dhcpv6_check_lease_cfgs(void)
{
	struct interface *iface;
	struct dhcpv6_lease *a, *n, *border;
	struct lease_cfg *lease_cfg;
	uint8_t mac[6];

	avl_for_each_element(&interfaces, iface, avl) {
		if (iface->dhcpv6 != MODE_SERVER || list_empty(&iface->ia_assignments))
			continue;

		border = list_last_entry(&iface->ia_assignments, struct dhcpv6_lease, head);

		list_for_each_entry_safe(a, n, &iface->ia_assignments, head) {
			if (a == border || a->lease_cfg || a->removing || !a->bound ||
			    !a->accept_fr_nonce)
				continue;

			/* Same lookup as when handling a request */
			lease_cfg = config_find_lease_cfg_by_duid_and_iaid(iface, a->duid, a->duid_len,
									   ntohl(a->iaid));
			if (!lease_cfg && dhcpv6_duid_to_mac(a->duid, a->duid_len, mac))
				lease_cfg = config_find_lease_cfg_by_mac(iface, mac);
			if (!lease_cfg)
				continue;

			/* The client's next Renew would get NoBinding for this lease anyway */
			dhcpv6_lease_cfg_changed(a, true);
		}
	}
}

/* Send the pending ubus notification of the given kind about the leases of a client (DUID) */
static void dhcpv6_notify(struct interface *iface, const uint8_t *duid, uint16_t duid_len,
			  enum dhcpv6_notify notify)
{
	struct dhcpv6_lease *a;
	bool pending = false;

	if (!ubus_dhcp_subscribed())
		return;

	list_for_each_entry(a, &iface->ia_assignments, head) {
		if (a->notify == notify && a->duid_len == duid_len &&
		    !memcmp(a->duid, duid, duid_len)) {
			pending = true;
			break;
		}
	}

	if (!pending)
		return;

	ubus_bcast_dhcpv6_event(iface, duid, duid_len, notify);

	list_for_each_entry(a, &iface->ia_assignments, head) {
		if (a->notify == notify && a->duid_len == duid_len &&
		    !memcmp(a->duid, duid, duid_len))
			a->notify = DHCPV6_NOTIFY_NONE;
	}
}

/* Announce a change of a bound lease (e.g. of its hostname) */
void dhcpv6_announce_lease(struct dhcpv6_lease *a)
{
	if (!a->bound || a->ended || a->duid_len == 0)
		return;

	dhcpv6_set_notify(a, DHCPV6_NOTIFY_LEASE);
	dhcpv6_notify(a->iface, a->duid, a->duid_len, DHCPV6_NOTIFY_LEASE);
}

/* Free a lease which is removed before it has ended, announcing its end if it is bound */
void dhcpv6_end_lease(struct dhcpv6_lease *a)
{
	if (!a)
		return;

	if (a->bound && !a->ended && a->duid_len > 0) {
		a->ended = true;
		dhcpv6_set_notify(a, DHCPV6_NOTIFY_EXPIRE);
		dhcpv6_notify(a->iface, a->duid, a->duid_len, DHCPV6_NOTIFY_EXPIRE);
	}

	dhcpv6_free_lease(a);
}

static void valid_until_cb(struct uloop_timeout *event)
{
	struct interface *iface;
	time_t now = odhcpd_time();

	avl_for_each_element(&interfaces, iface, avl) {
		struct dhcpv6_lease *a, *n;

		if (iface->dhcpv6 != MODE_SERVER)
			continue;

		/* One notification per client about all of its expired leases */
		list_for_each_entry(a, &iface->ia_assignments, head) {
			if (a->duid_len > 0 && !INFINITE_VALID(a->valid_until) && a->valid_until < now &&
			    a->bound && !a->ended) {
				a->ended = true;
				dhcpv6_set_notify(a, DHCPV6_NOTIFY_EXPIRE);
			}
		}

		list_for_each_entry(a, &iface->ia_assignments, head) {
			if (a->notify == DHCPV6_NOTIFY_EXPIRE)
				dhcpv6_notify(iface, a->duid, a->duid_len, DHCPV6_NOTIFY_EXPIRE);
		}

		list_for_each_entry_safe(a, n, &iface->ia_assignments, head) {
			/* dhcpv6_free_lease() marks the state files for writing */
			if (a->duid_len > 0 && !INFINITE_VALID(a->valid_until) && a->valid_until < now)
				dhcpv6_free_lease(a);
		}

		if (dhcpv6_reg_timer(iface, now))
			statefiles_dirty(iface);
	}

	uloop_timeout_set(event, 1000);
}

static void dhcpv6_lease_add_addr(struct dhcpv6_lease *a, struct in6_addr addr,
				  uint32_t preferred_lt, uint32_t valid_lt, time_t now)
{
	struct dhcpv6_lease_addr *la = &a->addrs[a->addrs_cnt++];

	la->addr = addr;
	la->preferred_until = preferred_lt == UINT32_MAX ? 0 : now + preferred_lt;
	la->valid_until = valid_lt == UINT32_MAX ? 0 : now + valid_lt;
}

static size_t build_ia(uint8_t *buf, size_t buflen, uint16_t status,
		const struct dhcpv6_ia_hdr *ia, struct dhcpv6_lease *a,
		struct interface *iface, bool request, bool update_lease)
{
	struct dhcpv6_ia_hdr o_ia = {
		.type = ia->type,
		.len = 0,
		.iaid = ia->iaid,
		.t1 = 0,
		.t2 = 0,
	};
	size_t ia_len = sizeof(o_ia);
	time_t now = odhcpd_time();

	if (buflen < ia_len)
		return 0;

	if (status) {
		struct _o_packed {
			uint16_t type;
			uint16_t len;
			uint16_t val;
		} o_status = {
			.type = htons(DHCPV6_OPT_STATUS),
			.len = htons(sizeof(o_status) - DHCPV6_OPT_HDR_SIZE),
			.val = htons(status),
		};

		if (buflen < ia_len + sizeof(o_status))
			return 0;

		memcpy(buf + ia_len, &o_status, sizeof(o_status));
		ia_len += sizeof(o_status);

		o_ia.len = htons(ia_len - DHCPV6_OPT_HDR_SIZE);
		memcpy(buf, &o_ia, sizeof(o_ia));

		return ia_len;
	}

	if (a) {
		uint32_t leasetime;

		if (a->leasetime) {
			leasetime = a->leasetime;
		} else {
			leasetime = iface->dhcp_leasetime;
		}

		uint32_t floor_preferred_lifetime, floor_valid_lifetime; /* For calculating T1 / T2 */

		if (iface->max_preferred_lifetime && iface->max_preferred_lifetime < leasetime) {
			floor_preferred_lifetime = iface->max_preferred_lifetime;
		} else {
			floor_preferred_lifetime = leasetime;
		}

		if (iface->max_valid_lifetime && iface->max_valid_lifetime < leasetime) {
			floor_valid_lifetime = iface->max_valid_lifetime;
		} else {
			floor_valid_lifetime = leasetime;
		}

		struct odhcpd_ipaddr *addrs = iface->addr6;
		size_t addrlen = iface->addr6_len;
		size_t m = get_preferred_addr(addrs, addrlen);
		struct dhcpv6_lease_addr *lease_addrs = NULL;

		/* Remember what the client is given, the interface prefixes can change later */
		if (update_lease)
			a->addrs_cnt = 0;
		if (update_lease && addrlen > 0) {
			lease_addrs = realloc(a->addrs, addrlen * sizeof(*lease_addrs));
			if (lease_addrs)
				a->addrs = lease_addrs;
		}

		for (size_t i = 0; i < addrlen; ++i) {
			uint32_t prefix_preferred_lt, prefix_valid_lt;

			if (!valid_addr(&addrs[i], now))
				continue;

			/* Filter Out Prefixes */
			if (ADDR_MATCH_PIO_FILTER(&addrs[i], iface)) {
				char addrbuf[INET6_ADDRSTRLEN];
				info("Address %s filtered out on %s",
				     inet_ntop(AF_INET6, &addrs[i].addr.in6, addrbuf, sizeof(addrbuf)),
				     iface->name);
				continue;
			}

			prefix_preferred_lt = addrs[i].preferred_lt;
			prefix_valid_lt = addrs[i].valid_lt;

			if (prefix_preferred_lt != UINT32_MAX) {
				prefix_preferred_lt -= now;

				if (iface->max_preferred_lifetime && prefix_preferred_lt > iface->max_preferred_lifetime)
					prefix_preferred_lt = iface->max_preferred_lifetime;
			}

			if (prefix_valid_lt != UINT32_MAX) {
				prefix_valid_lt -= now;

				if (iface->max_valid_lifetime && prefix_valid_lt > iface->max_valid_lifetime)
					prefix_valid_lt = iface->max_valid_lifetime;
			}

			if (prefix_valid_lt > leasetime)
				prefix_valid_lt = leasetime;

			if (prefix_preferred_lt > prefix_valid_lt)
				prefix_preferred_lt = prefix_valid_lt;

			if (a->flags & OAF_DHCPV6_PD) {
				struct dhcpv6_ia_prefix o_ia_p = {
					.type = htons(DHCPV6_OPT_IA_PREFIX),
					.len = htons(sizeof(o_ia_p) - DHCPV6_OPT_HDR_SIZE),
					.preferred_lt = htonl(prefix_preferred_lt),
					.valid_lt = htonl(prefix_valid_lt),
					.prefix_len = a->length,
					.addr = addrs[i].addr.in6,
				};

				o_ia_p.addr.s6_addr32[1] |= htonl(a->assigned_subnet_id);
				o_ia_p.addr.s6_addr32[2] = o_ia_p.addr.s6_addr32[3] = 0;

				if (!valid_prefix_length(a, addrs[i].prefix_len))
					continue;

				if (buflen < ia_len + sizeof(o_ia_p))
					return 0;

				memcpy(buf + ia_len, &o_ia_p, sizeof(o_ia_p));
				ia_len += sizeof(o_ia_p);

				if (lease_addrs)
					dhcpv6_lease_add_addr(a, o_ia_p.addr, prefix_preferred_lt,
							      prefix_valid_lt, now);
			}

			if (a->flags & OAF_DHCPV6_NA) {
				struct dhcpv6_ia_addr o_ia_a = {
					.type = htons(DHCPV6_OPT_IA_ADDR),
					.len = htons(sizeof(o_ia_a) - DHCPV6_OPT_HDR_SIZE),
					.addr = in6_from_prefix_and_iid(&addrs[i], a->assigned_host_id),
					.preferred_lt = htonl(prefix_preferred_lt),
					.valid_lt = htonl(prefix_valid_lt)
				};

				if (!ADDR_ENTRY_VALID_IA_ADDR(iface, i, m, addrs))
					continue;

				if (buflen < ia_len + sizeof(o_ia_a))
					return 0;

				memcpy(buf + ia_len, &o_ia_a, sizeof(o_ia_a));
				ia_len += sizeof(o_ia_a);

				if (lease_addrs)
					dhcpv6_lease_add_addr(a, o_ia_a.addr, prefix_preferred_lt,
							      prefix_valid_lt, now);
			}

			/* Calculate T1 / T2 based on non-deprecated addresses */
			if (prefix_preferred_lt > 0) {
				if (floor_preferred_lifetime > prefix_preferred_lt)
					floor_preferred_lifetime = prefix_preferred_lt;

				if (floor_valid_lifetime > prefix_valid_lt)
					floor_valid_lifetime = prefix_valid_lt;
			}
		}

		if (update_lease && !INFINITE_VALID(a->valid_until))
			/* UINT32_MAX is RFC defined as infinite lease-time */
			a->valid_until = (floor_valid_lifetime == UINT32_MAX) ? 0 : floor_valid_lifetime + now;

		if (update_lease && !INFINITE_VALID(a->preferred_until))
			/* UINT32_MAX is RFC defined as infinite lease-time */
			a->preferred_until = (floor_preferred_lifetime == UINT32_MAX) ? 0 : floor_preferred_lifetime + now;

		o_ia.t1 = htonl((floor_preferred_lifetime == UINT32_MAX) ? floor_preferred_lifetime : floor_preferred_lifetime * 5 / 10);
		o_ia.t2 = htonl((floor_preferred_lifetime == UINT32_MAX) ? floor_preferred_lifetime : floor_preferred_lifetime * 8 / 10);

		if (!o_ia.t1)
			o_ia.t1 = htonl(1);

		if (!o_ia.t2)
			o_ia.t2 = htonl(1);
	}

	if (!request) {
		uint8_t *odata, *end = ((uint8_t*)ia) + htons(ia->len) + DHCPV6_OPT_HDR_SIZE;
		uint16_t otype, olen;

		dhcpv6_for_each_option((uint8_t*)&ia[1], end, otype, olen, odata) {
			struct dhcpv6_ia_prefix *ia_p = (struct dhcpv6_ia_prefix *)&odata[-DHCPV6_OPT_HDR_SIZE];
			struct dhcpv6_ia_addr *ia_a = (struct dhcpv6_ia_addr *)&odata[-DHCPV6_OPT_HDR_SIZE];
			bool found = false;

			if (ia->type == htons(DHCPV6_OPT_IA_PD) ?
			    (otype != DHCPV6_OPT_IA_PREFIX || olen < sizeof(*ia_p) - DHCPV6_OPT_HDR_SIZE) :
			    (otype != DHCPV6_OPT_IA_ADDR || olen < sizeof(*ia_a) - DHCPV6_OPT_HDR_SIZE))
				continue;

			if (a) {
				struct odhcpd_ipaddr *addrs = iface->addr6;
				size_t addrlen = iface->addr6_len;

				for (size_t i = 0; i < addrlen; ++i) {
					struct in6_addr addr;

					if (!valid_addr(&addrs[i], now))
						continue;

					if (!valid_prefix_length(a, addrs[i].prefix_len))
						continue;

					if (ADDR_MATCH_PIO_FILTER(&addrs[i], iface))
						continue;

					if (ia->type == htons(DHCPV6_OPT_IA_PD)) {
						addr = addrs[i].addr.in6;
						addr.s6_addr32[1] |= htonl(a->assigned_subnet_id);
						addr.s6_addr32[2] = addr.s6_addr32[3] = 0;

						if (!memcmp(&ia_p->addr, &addr, sizeof(addr)) &&
							    ia_p->prefix_len == a->length)
							found = true;
					} else {
						addr = in6_from_prefix_and_iid(&addrs[i], a->assigned_host_id);

						if (!memcmp(&ia_a->addr, &addr, sizeof(addr)))
							found = true;
					}
				}
			}

			if (!found) {
				if (otype == DHCPV6_OPT_IA_PREFIX) {
					struct dhcpv6_ia_prefix o_ia_p = {
						.type = htons(DHCPV6_OPT_IA_PREFIX),
						.len = htons(sizeof(o_ia_p) - DHCPV6_OPT_HDR_SIZE),
						.preferred_lt = 0,
						.valid_lt = 0,
						.prefix_len = ia_p->prefix_len,
						.addr = ia_p->addr,
					};

					if (buflen < ia_len + sizeof(o_ia_p))
						return 0;

					memcpy(buf + ia_len, &o_ia_p, sizeof(o_ia_p));
					ia_len += sizeof(o_ia_p);
				} else {
					struct dhcpv6_ia_addr o_ia_a = {
						.type = htons(DHCPV6_OPT_IA_ADDR),
						.len = htons(sizeof(o_ia_a) - DHCPV6_OPT_HDR_SIZE),
						.addr = ia_a->addr,
						.preferred_lt = 0,
						.valid_lt = 0,
					};

					if (buflen < ia_len + sizeof(o_ia_a))
						return 0;

					memcpy(buf + ia_len, &o_ia_a, sizeof(o_ia_a));
					ia_len += sizeof(o_ia_a);
				}
			}
		}
	}

	o_ia.len = htons(ia_len - DHCPV6_OPT_HDR_SIZE);
	memcpy(buf, &o_ia, sizeof(o_ia));
	return ia_len;
}

struct log_ctxt {
	char *buf;
	int buf_len;
	/* if full, buf_idx will point to the last valid memory in buf */
	int buf_idx;
};

static void dhcpv6_log_ia_addr(_o_unused struct dhcpv6_lease *lease, struct in6_addr *addr, uint8_t prefix_len,
			       _o_unused uint32_t pref_lt, _o_unused uint32_t valid_lt, void *arg)
{
	struct log_ctxt *ctxt = (struct log_ctxt *)arg;
	char addrbuf[INET6_ADDRSTRLEN];
	int ret;

	/* Log buffer full */
	if (ctxt->buf_idx >= ctxt->buf_len - 1)
		return;

	inet_ntop(AF_INET6, addr, addrbuf, sizeof(addrbuf));
	ret = snprintf(ctxt->buf + ctxt->buf_idx, ctxt->buf_len - ctxt->buf_idx,
		       " %s/%" PRIu8, addrbuf, prefix_len);

	if (ret + ctxt->buf_idx < ctxt->buf_len - 1)
		ctxt->buf_idx += ret;
	else
		ctxt->buf_idx = ctxt->buf_len - 1;
}

static void dhcpv6_log(uint8_t msgtype, struct interface *iface, time_t now,
		const char *duidbuf, bool is_pd, struct dhcpv6_lease *a, int code)
{
	const char *type = "UNKNOWN";
	const char *status = "UNKNOWN";

	switch (msgtype) {
	case DHCPV6_MSG_SOLICIT:
		type = "SOLICIT";
		break;
	case DHCPV6_MSG_REQUEST:
		type = "REQUEST";
		break;
	case DHCPV6_MSG_CONFIRM:
		type = "CONFIRM";
		break;
	case DHCPV6_MSG_RENEW:
		type = "RENEW";
		break;
	case DHCPV6_MSG_REBIND:
		type = "REBIND";
		break;
	case DHCPV6_MSG_RELEASE:
		type = "RELEASE";
		break;
	case DHCPV6_MSG_DECLINE:
		type = "DECLINE";
		break;
	}

	switch (code) {
	case DHCPV6_STATUS_OK:
		status = "ok";
		break;
	case DHCPV6_STATUS_NOADDRSAVAIL:
		status = "no addresses available";
		break;
	case DHCPV6_STATUS_NOBINDING:
		status = "no binding";
		break;
	case DHCPV6_STATUS_NOTONLINK:
		status = "not on-link";
		break;
	case DHCPV6_STATUS_NOPREFIXAVAIL:
		status = "no prefix available";
		break;
	}

	char leasebuf[256] = "";

	if (a) {
		struct log_ctxt ctxt = {.buf = leasebuf,
					.buf_len = sizeof(leasebuf),
					.buf_idx = 0 };

		odhcpd_enum_addr6(a, now, dhcpv6_log_ia_addr, &ctxt);
	}

	info("DHCPV6 %s %s from %s on %s: %s%s", type, (is_pd) ? "IA_PD" : "IA_NA",
	     duidbuf, iface->name, status, leasebuf);
}

static bool dhcpv6_ia_on_link(const struct dhcpv6_ia_hdr *ia, struct dhcpv6_lease *a,
		struct interface *iface)
{
	struct odhcpd_ipaddr *addrs = iface->addr6;
	size_t addrlen = iface->addr6_len;
	time_t now = odhcpd_time();
	uint8_t *odata, *end = ((uint8_t*)ia) + htons(ia->len) + DHCPV6_OPT_HDR_SIZE;
	uint16_t otype, olen;
	bool onlink = true;

	dhcpv6_for_each_option((uint8_t*)&ia[1], end, otype, olen, odata) {
		struct dhcpv6_ia_prefix *p = (struct dhcpv6_ia_prefix *)&odata[-DHCPV6_OPT_HDR_SIZE];
		struct dhcpv6_ia_addr *n = (struct dhcpv6_ia_addr *)&odata[-DHCPV6_OPT_HDR_SIZE];

		if (ia->type == htons(DHCPV6_OPT_IA_PD) ?
		    (otype != DHCPV6_OPT_IA_PREFIX || olen < sizeof(*p) - DHCPV6_OPT_HDR_SIZE) :
		    (otype != DHCPV6_OPT_IA_ADDR || olen < sizeof(*n) - DHCPV6_OPT_HDR_SIZE))
			continue;

		onlink = false;
		for (size_t i = 0; i < addrlen; ++i) {
			if (!valid_addr(&addrs[i], now))
				continue;

			if (ADDR_MATCH_PIO_FILTER(&addrs[i], iface))
				continue;

			if (ia->type == htons(DHCPV6_OPT_IA_PD)) {
				if (p->prefix_len < addrs[i].prefix_len ||
				    odhcpd_bmemcmp(&p->addr, &addrs[i].addr.in6, addrs[i].prefix_len))
					continue;

			} else if (odhcpd_bmemcmp(&n->addr, &addrs[i].addr.in6, addrs[i].prefix_len))
				continue;

			onlink = true;
		}

		if (!onlink)
			break;
	}

	return onlink;
}

/* Return true if two IA_NA options share an IAID. */
static bool dhcpv6_ia_na_iaid_dup(const uint8_t *start, const uint8_t *end)
{
	uint8_t *odata, *sdata;
	uint16_t otype, olen, stype, slen;

	dhcpv6_for_each_option(start, end, otype, olen, odata) {
		if (otype != DHCPV6_OPT_IA_NA || olen < 4)
			continue;

		dhcpv6_for_each_sub_option(odata + olen, end, stype, slen, sdata) {
			if (stype == DHCPV6_OPT_IA_NA && slen >= 4 && !memcmp(odata, sdata, 4))
				return true;
		}
	}

	return false;
}

/*
 * Get the link-layer address from a DUID, if possible (note that RFC9915 §11
 * says DUIDs SHOULD NOT be interpreted).
 */
bool dhcpv6_duid_to_mac(const uint8_t *duid, size_t len, uint8_t mac[6])
{
	if (len == 14 && duid[0] == 0 && duid[1] == DUID_TYPE_LLT)
		memcpy(mac, &duid[8], 6);
	else if (len == 10 && duid[0] == 0 && duid[1] == DUID_TYPE_LL)
		memcpy(mac, &duid[4], 6);
	else
		return false;

	return true;
}

/* Get the first label of a Client FQDN option (RFC4704), return its length */
size_t dhcpv6_parse_fqdn(const uint8_t *odata, uint16_t olen, char hostname[256])
{
	uint8_t fqdn_buf[256];
	size_t len;

	hostname[0] = '\0';

	if (olen < 2 || olen > 255)
		return 0;

	memcpy(fqdn_buf, odata, olen);
	fqdn_buf[olen++] = 0;

	if (dn_expand(&fqdn_buf[1], &fqdn_buf[olen], &fqdn_buf[1], hostname, 256) <= 0) {
		hostname[0] = '\0';
		return 0;
	}

	len = strcspn(hostname, ".");
	hostname[len] = '\0';

	return len;
}

/*
 * RFC 9915, 20.4.2: the server selects one reconfigure key for a client. Reuse
 * the key of the client's other leases, so that a Reconfigure sent for any of
 * them can be authenticated.
 */
static bool dhcpv6_client_key(struct interface *iface, struct dhcpv6_lease *a)
{
	struct dhcpv6_lease *c;

	list_for_each_entry(c, &iface->ia_assignments, head) {
		if (c != a && c->duid_len == a->duid_len &&
		    !memcmp(c->duid, a->duid, a->duid_len)) {
			memcpy(a->key, c->key, sizeof(a->key));
			return true;
		}
	}

	return false;
}

ssize_t dhcpv6_ia_handle_IAs(uint8_t *buf, size_t buflen, struct interface *iface,
		const struct sockaddr_in6 *addr, const void *data, const uint8_t *end)
{
	uint8_t first_key[16] = {0};
	bool first_key_valid = false;
	const struct dhcpv6_client_header *hdr = data;
	time_t now = odhcpd_time();
	uint16_t otype, olen, duid_len = 0;
	uint8_t *start = (uint8_t *)&hdr[1], *odata;
	uint8_t *duid = NULL, mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	size_t hostname_len = 0, response_len = 0;
	uint8_t msg_status = DHCPV6_STATUS_OK;
	bool rapid_commit = false, accept_reconf = false;
	char duidbuf[DUID_HEXSTRLEN], hostname[256];

	dhcpv6_for_each_option(start, end, otype, olen, odata) {
		switch (otype) {
		case DHCPV6_OPT_CLIENTID:
			duid = odata;
			duid_len = olen;

			dhcpv6_duid_to_mac(odata, olen, mac);

			if (olen <= DUID_MAX_LEN)
				odhcpd_hexlify(duidbuf, odata, olen);
			break;

		case DHCPV6_OPT_FQDN:
			hostname_len = dhcpv6_parse_fqdn(odata, olen, hostname);
			break;

		case DHCPV6_OPT_RECONF_ACCEPT:
			accept_reconf = true;
			break;

		case DHCPV6_OPT_RAPID_COMMIT:
			if (hdr->msg_type == DHCPV6_MSG_SOLICIT)
				rapid_commit = true;
			break;

		default:
			break;
		}
	}

	if (!duid || duid_len < DUID_MIN_LEN || duid_len > DUID_MAX_LEN)
		goto out;

	/* Reply UnspecFail to CONFIRMs with duplicate IA_NA IAIDs (RFC9915 sections 16, 21.4), e.g. from Win10 */
	if (hdr->msg_type == DHCPV6_MSG_CONFIRM && dhcpv6_ia_na_iaid_dup(start, end)) {
		debug("Replying UnspecFail to CONFIRM with duplicate IA_NA IAIDs from %s on %s",
		      duidbuf, iface->name);
		msg_status = DHCPV6_STATUS_UNSPECFAIL;
		goto status;
	}

	dhcpv6_for_each_option(start, end, otype, olen, odata) {
		bool is_pd = (otype == DHCPV6_OPT_IA_PD);
		bool is_na = (otype == DHCPV6_OPT_IA_NA);
		bool ia_addr_present = false;
		if (!is_pd && !is_na)
			continue;

		/* RFC9915 §21.4 / §21.21: an IA_NA/IA_PD option carries at
		 * least 12 bytes of fixed payload (iaid + t1 + t2) before any
		 * sub-options. Without this guard, a crafted option with
		 * olen < 12 lets us read ia->iaid/t1/t2 out of bounds (the
		 * iterator only enforces odata + olen <= end). */
		if (olen < sizeof(struct dhcpv6_ia_hdr) - DHCPV6_OPT_HDR_SIZE)
			continue;

		struct dhcpv6_ia_hdr *ia = (struct dhcpv6_ia_hdr*)&odata[-DHCPV6_OPT_HDR_SIZE];
		size_t ia_response_len = 0;
		uint8_t reqlen = (is_pd) ? 62 : 128;
		uint32_t reqhint = 0;
		struct lease_cfg *lease_cfg;

		lease_cfg = config_find_lease_cfg_by_duid_and_iaid(iface, duid, duid_len,
								   ntohl(ia->iaid));
		if (!lease_cfg)
			lease_cfg = config_find_lease_cfg_by_mac(iface, mac);

		if (lease_cfg && lease_cfg->ignore6) {
			finish_removals(iface, duid, duid_len, ia->iaid);
			return -1;
		}

		/* Parse request hint for IA-PD */
		if (is_pd) {
			uint8_t *sdata;
			uint16_t stype, slen;
			dhcpv6_for_each_sub_option(&ia[1], odata + olen, stype, slen, sdata) {
				if (stype != DHCPV6_OPT_IA_PREFIX || slen < sizeof(struct dhcpv6_ia_prefix) - DHCPV6_OPT_HDR_SIZE)
					continue;

				struct dhcpv6_ia_prefix *p = (struct dhcpv6_ia_prefix*)&sdata[-DHCPV6_OPT_HDR_SIZE];
				if (p->prefix_len) {
					reqlen = p->prefix_len;
					reqhint = ntohl(p->addr.s6_addr32[1]);
					if (reqlen > 32 && reqlen <= 64)
						reqhint &= (1U << (64 - reqlen)) - 1;
				}
			}

			if (reqlen > 64)
				reqlen = 64;

			/*
			 * A requesting router can include a desired prefix length for its
			 * delegation. The delegating router (us) is not required to honor
			 * the hint (RFC3633, section 11.2, we MAY choose to use the
			 * information in the option; RFC8168, section 3.2 has several SHOULDs
			 * about desired choices for selecting a prefix to delegate).
			 *
			 * We support a policy setting to conserve prefix space, which purposely
			 * assigns prefixes that might not match the requesting router's hint.
			 *
			 * If the minimum prefix length is set in this interface's
			 * configuration, we use it as a floor for the requested (hinted)
			 * prefix length. This allows us to conserve prefix space so that
			 * any single router can't grab too much of it. Consider if we have
			 * an interface with a /56 prefix. A requesting router could ask for
			 * a /58 and take 1/4 of our total address space. But if we set a
			 * minimum of /60, we can limit each requesting router to get only
			 * 1/16 of our total address space.
			 */
			if (iface->dhcpv6_pd_min_len && reqlen < iface->dhcpv6_pd_min_len) {
				info("clamping requested PD from %d to %d", reqlen,
				     iface->dhcpv6_pd_min_len);
				reqlen = iface->dhcpv6_pd_min_len;
			}
		} else if (is_na) {
			uint8_t *sdata;
			uint16_t stype, slen;
			dhcpv6_for_each_sub_option(&ia[1], odata + olen, stype, slen, sdata) {
				if (stype != DHCPV6_OPT_IA_ADDR || slen < sizeof(struct dhcpv6_ia_addr) - DHCPV6_OPT_HDR_SIZE)
					continue;

				ia_addr_present = true;
			}
		}

		/* Find an existing assignment */
		struct dhcpv6_lease *c, *a = NULL, *expired = NULL;
		uint64_t expired_id = 0;
		list_for_each_entry(c, &iface->ia_assignments, head) {
			/* If we're looking for a PD, is this a PD? */
			if (is_pd && !(c->flags & OAF_DHCPV6_PD))
				continue;

			/* If we're looking for a NA, is this a NA? */
			if (is_na && !(c->flags & OAF_DHCPV6_NA))
				continue;

			/* Remember the client's own expired assignment, skip other expired ones */
			if (!INFINITE_VALID(c->valid_until) && now >= c->valid_until) {
				if (c->duid_len == duid_len && !memcmp(c->duid, duid, duid_len) &&
				    c->iaid == ia->iaid && !c->removing)
					expired = c;
				continue;
			}

			/* Does the DUID match? */
			if (c->duid_len != duid_len || memcmp(c->duid, duid, duid_len))
			       continue;

			/* Does the IAID match? */
			if (c->iaid != ia->iaid) {
				if (is_pd)
					continue;

				if (!lease_cfg)
					continue;

				/* Does the existing assignment stem from the same static lease cfg? */
				if (c->lease_cfg != lease_cfg)
					continue;

				/*
				 * If there's a DUID configured for this static lease, but without
				 * an IAID, we will proceed under the assumption that a request
				 * with the right DUID but with *any* IAID should be able to take
				 * over the assignment. E.g. when switching from WiFi to Ethernet
				 * on the same client. This is similar to how multiple MAC addresses
				 * are handled for DHCPv4.
				 */
				for (size_t i = 0; i < lease_cfg->duid_count; i++) {
					if (lease_cfg->duids[i].iaid_set && lease_cfg->duids[i].iaid != htonl(ia->iaid))
						continue;

					if (lease_cfg->duids[i].len != duid_len)
						continue;

					if (memcmp(lease_cfg->duids[i].id, duid, duid_len))
						continue;

					/*
					 * Reconf doesn't specify the IAID, so we have to assume the client
					 * already knows or doesn't care about the old assignment.
					 */
					stop_reconf(c);
					dhcpv6_end_lease(c);
					goto proceed;
				}
				continue;
			}

			/* The client of a lease that is being removed is back */
			if (c->removing) {
				finish_removal(c);
				break;
			}

			/* We have a match */
			a = c;

			/* Reset state */
			if (a->bound)
				apply_lease(a, false);

			stop_reconf(a);
			break;
		}

		if (lease_cfg && a && a->lease_cfg != lease_cfg) {
			dhcpv6_end_lease(a);
			a = NULL;
		}

		/*
		 * Free the client's expired assignment (e.g. released just now, before the
		 * cleanup timer ran) and give a new one the same address or prefix.
		 */
		if (!a && expired && (hdr->msg_type == DHCPV6_MSG_SOLICIT ||
				      hdr->msg_type == DHCPV6_MSG_REQUEST ||
				      hdr->msg_type == DHCPV6_MSG_REBIND)) {
			if (is_pd && expired->length == reqlen)
				expired_id = expired->assigned_subnet_id;
			else if (is_na && !lease_cfg && !expired->lease_cfg &&
				 !config_find_lease_cfg_by_hostid(iface, expired->assigned_host_id) &&
				 !iid_registered(iface, expired->assigned_host_id, now))
				expired_id = expired->assigned_host_id;

			dhcpv6_end_lease(expired);
		}

		/* Take the host's lease over from its other DUIDs */
		if (!a && is_na && lease_cfg && lease_cfg->hostid &&
		    (hdr->msg_type == DHCPV6_MSG_SOLICIT ||
		     hdr->msg_type == DHCPV6_MSG_REQUEST ||
		     hdr->msg_type == DHCPV6_MSG_REBIND)) {
			struct dhcpv6_lease *tmp;

			list_for_each_entry_safe(c, tmp, &lease_cfg->dhcpv6_leases, lease_cfg_list) {
				if (c->iface != iface || !(c->flags & OAF_DHCPV6_NA) ||
				    (c->duid_len == duid_len && !memcmp(c->duid, duid, duid_len)))
					continue;

				dhcpv6_end_lease(c);
			}
		}

proceed:
		/* Generic message handling */
		uint16_t status = DHCPV6_STATUS_OK;
		bool assigned = false;

		switch (hdr->msg_type) {
		case DHCPV6_MSG_SOLICIT:
		case DHCPV6_MSG_REQUEST:
		case DHCPV6_MSG_REBIND: {
			if (hdr->msg_type == DHCPV6_MSG_REBIND && a)
				break;

			assigned = (a != NULL);

			if (!a) {
				if ((!iface->no_dynamic_dhcp || (lease_cfg && is_na)) &&
				    (iface->dhcpv6_pd || iface->dhcpv6_na)) {
					/* Create new binding */
					a = dhcpv6_alloc_lease(duid_len);

					if (a) {
						a->duid_len = duid_len;
						memcpy(a->duid, duid, duid_len);
						a->iaid = ia->iaid;
						a->length = reqlen;
						a->peer = *addr;
						a->iface = iface;
						a->flags = is_pd ? OAF_DHCPV6_PD : OAF_DHCPV6_NA;
						a->valid_until = now;
						a->preferred_until = now;

						if (is_na)
							a->assigned_host_id = lease_cfg ? lease_cfg->hostid : expired_id;
						else
							a->assigned_subnet_id = reqhint ? reqhint : expired_id;

						if (first_key_valid)
							memcpy(a->key, first_key, sizeof(a->key));
						else if (!dhcpv6_client_key(iface, a))
							odhcpd_urandom(a->key, sizeof(a->key));

						if (is_pd && iface->dhcpv6_pd) {
							while (!(assigned = assign_pd(iface, a)) &&
							       ++a->length <= 64);
						} else if (is_na && iface->dhcpv6_na) {
							assigned = assign_na(iface, a);
						}

						if (lease_cfg && assigned) {
							if (lease_cfg->hostname) {
								a->hostname = strdup(lease_cfg->hostname);
								a->hostname_valid = true;
							}

							if (lease_cfg->leasetime)
								a->leasetime = lease_cfg->leasetime;

							list_add(&a->lease_cfg_list, &lease_cfg->dhcpv6_leases);
							a->lease_cfg = lease_cfg;
						}
					}
				}
			}

			/* Status evaluation */
			if (!assigned || iface->addr6_len == 0) {
				/* Set error status */
				status = is_pd ? DHCPV6_STATUS_NOPREFIXAVAIL : DHCPV6_STATUS_NOADDRSAVAIL;
			} else if (hdr->msg_type == DHCPV6_MSG_REQUEST && !dhcpv6_ia_on_link(ia, a, iface)) {
				/* Send NOTONLINK status for the IA */
				status = DHCPV6_STATUS_NOTONLINK;
				assigned = false;
			}

			/* Reconfigure Accept */
			size_t handshake_len = 4;
			if (hdr->msg_type == DHCPV6_MSG_REQUEST)
				handshake_len += sizeof(struct dhcpv6_auth_reconfigure);

			if (accept_reconf && assigned && !first_key_valid &&
				hdr->msg_type != DHCPV6_MSG_REBIND &&
				buflen >= handshake_len) {
				buf[0] = 0;
				buf[1] = DHCPV6_OPT_RECONF_ACCEPT;
				buf[2] = 0;
				buf[3] = 0;

				if (hdr->msg_type == DHCPV6_MSG_REQUEST) {
					struct dhcpv6_auth_reconfigure auth = {
						htons(DHCPV6_OPT_AUTH),
						htons(sizeof(auth) - DHCPV6_OPT_HDR_SIZE),
						3, 1, 0,
						{htonl(time(NULL)), htonl(++serial)},
						1,
						{0}
					};

					memcpy(auth.key, a->key, sizeof(a->key));
					memcpy(buf + 4, &auth, sizeof(auth));
				}

				buf += handshake_len;
				buflen -= handshake_len;
				response_len += handshake_len;

				memcpy(first_key, a->key, sizeof(first_key));
				first_key_valid = true;
			}

			/* An Advertise doesn't change an existing binding */
			bool advertise_bound = hdr->msg_type == DHCPV6_MSG_SOLICIT && !rapid_commit &&
					       a && a->bound;

			ia_response_len = build_ia(
				buf, buflen, status, ia, a, iface,
				hdr->msg_type != DHCPV6_MSG_REBIND, !advertise_bound);

			if (assigned) {
				switch (hdr->msg_type) {
				case DHCPV6_MSG_SOLICIT:
					if (!rapid_commit) {
						if (advertise_bound) {
							/* Restore the state reset when the binding was found */
							apply_lease(a, true);
						} else {
							/* Was only a solicitation: mark binding for removal in 60 seconds */
							a->valid_until = now + 60;
						}
						break;
					}

					_o_fallthrough;
				case DHCPV6_MSG_REQUEST:
				case DHCPV6_MSG_REBIND:
					if (hostname_len > 0 && (!a->lease_cfg || !a->lease_cfg->hostname)) {

						char *tmp = realloc(a->hostname, hostname_len + 1);
						if (tmp) {
							a->hostname = tmp;
							memcpy(a->hostname, hostname, hostname_len);
							a->hostname[hostname_len] = 0;
							a->hostname_valid = odhcpd_hostname_valid(a->hostname);
						}
					}

					a->accept_fr_nonce = accept_reconf;
					a->bound = true;
					dhcpv6_set_notify(a, DHCPV6_NOTIFY_LEASE);
					apply_lease(a, true);
					break;

				default:
					break;
				}
			} else {
				/* Clean up failed assignment */
				dhcpv6_end_lease(a);
				a = NULL;
			}

			break;
		}

		case DHCPV6_MSG_RENEW:
		case DHCPV6_MSG_RELEASE:
		case DHCPV6_MSG_DECLINE: {
			/* RENEW / RELEASE / DECLINE require an existing binding */
			if (!a) {
				status = DHCPV6_STATUS_NOBINDING;
				ia_response_len = build_ia(buf, buflen, status, ia, a, iface, false, true);
				break;
			}

			switch (hdr->msg_type) {
			case DHCPV6_MSG_RENEW:
				ia_response_len = build_ia(buf, buflen, status, ia, a, iface, false, true);

				a->bound = true;
				dhcpv6_set_notify(a, DHCPV6_NOTIFY_LEASE);
				apply_lease(a, true);
				break;

			case DHCPV6_MSG_RELEASE:
				if (a->bound && !a->ended) {
					a->ended = true;
					dhcpv6_set_notify(a, DHCPV6_NOTIFY_RELEASE);
				}

				/* Expire the lease, the cleanup timer frees it */
				a->valid_until = now - 1;
				break;

			case DHCPV6_MSG_DECLINE:
				/* DECLINE only applies to non-temporary addresses */
				if (!(a->flags & OAF_DHCPV6_NA))
					break;

				/* Announce it now, the DUID of a dynamic lease is cleared below */
				if (a->bound && !a->ended) {
					a->ended = true;
					dhcpv6_set_notify(a, DHCPV6_NOTIFY_RELEASE);
					dhcpv6_notify(iface, duid, duid_len, DHCPV6_NOTIFY_RELEASE);
				}

				a->bound = false;

				if (a->lease_cfg &&
				    a->lease_cfg->hostid == a->assigned_host_id) {
					/* Static lease: release immediately */
					a->valid_until = now - 1;
				} else {
					/* Dynamic lease: block address for 1 hour */
					memset(a->duid, 0, a->duid_len);
					a->valid_until = now + 3600;
				}
				break;
			}

			break;
		}

		case DHCPV6_MSG_CONFIRM:
			if (ia_addr_present && !dhcpv6_ia_on_link(ia, a, iface)) {
				msg_status = DHCPV6_STATUS_NOTONLINK;
				break;
			}

			if (!ia_addr_present || !a || !a->bound) {
				response_len = 0;
				goto out;
			}
			break;

		default:
			break;
		}

		if (hdr->msg_type == DHCPV6_MSG_REBIND && a) {
			ia_response_len = build_ia(buf, buflen, status, ia, a, iface, false, true);
			a->bound = true;
			dhcpv6_set_notify(a, DHCPV6_NOTIFY_LEASE);
			apply_lease(a, true);
		}

		if (ia_response_len > buflen)
			ia_response_len = buflen;

		buf += ia_response_len;
		buflen -= ia_response_len;
		response_len += ia_response_len;
		dhcpv6_log(hdr->msg_type, iface, now, duidbuf, is_pd, a, status);
	} /* end dhcpv6_for_each_option */

status:
	switch (hdr->msg_type) {
	case DHCPV6_MSG_RELEASE:
	case DHCPV6_MSG_DECLINE:
	case DHCPV6_MSG_CONFIRM:
		if (response_len + 6 < buflen) {
			buf[0] = 0;
			buf[1] = DHCPV6_OPT_STATUS;
			buf[2] = 0;
			buf[3] = 2;
			buf[4] = 0;
			buf[5] = msg_status;
			response_len += 6;
		}
		break;

	default:
		break;
	}

	/* One notification per message about all of the client's leases it concerned */
	dhcpv6_notify(iface, duid, duid_len, DHCPV6_NOTIFY_LEASE);
	dhcpv6_notify(iface, duid, duid_len, DHCPV6_NOTIFY_RELEASE);

	/* An Advertise doesn't change the state files */
	if (hdr->msg_type != DHCPV6_MSG_SOLICIT || rapid_commit)
		statefiles_dirty(iface);

out:
	return response_len;
}
