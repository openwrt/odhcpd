/*
 * SPDX-FileCopyrightText: 2013 Steven Barth <steven@midlink.org>
 * SPDX-FileCopyrightText: 2013 Hans Dedecker <dedeckeh@gmail.com>
 * SPDX-FileCopyrightText: 2022 Kevin Darbyshire-Bryant <ldir@darbyshire-bryant.me.uk>
 * SPDX-FileCopyrightText: 2024 Paul Donald <newtwen@gmail.com>
 * SPDX-FileCopyrightText: 2024 David Härdeman <david@hardeman.nu>
 * SPDX-FileCopyrightText: 2025 Álvaro Fernández Rojas <noltari@gmail.com>
 *
 * SPDX-License-Identifier: GPL2.0-only
 */

#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <libgen.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <netinet/in.h>
#include <netinet/ether.h>
#include <arpa/nameser.h>
#include <arpa/inet.h>
#include <resolv.h>

#include <libubox/md5.h>
#include <json-c/json.h>

#include "odhcpd.h"
#include "dhcpv6-ia.h"
#include "statefiles.h"

/* Set when a hosts file was written or removed: send dhcp.hosts.update */
static bool hosts_changed;

/* Write the flagged files at most every STATEFILES_INTERVAL ms, the first change at once */
#define STATEFILES_INTERVAL 2000

static void statefiles_timer_cb(struct uloop_timeout *t);
static struct uloop_timeout statefiles_timer = { .cb = statefiles_timer_cb };

struct write_ctxt {
	FILE *fp;
	bool hash;	// hash the hosts entries into md5 instead of writing them
	md5_ctx_t md5;
	struct interface *iface;
	time_t now; // CLOCK_MONOTONIC
	time_t wall_time;
};

static FILE *statefiles_open_tmp_file(int dirfd)
{
	int fd;
	FILE *fp;

	if (dirfd < 0)
		return NULL;

	fd = openat(dirfd, ODHCPD_TMP_FILE, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
	if (fd < 0) {
		error("Failed to create temporary file: %m");
		return NULL;
	}

	if (lockf(fd, F_LOCK, 0) < 0)
		goto err_del;

	if (ftruncate(fd, 0) < 0)
		goto err_del;

	fp = fdopen(fd, "w");
	if (!fp)
		goto err_del;

	return fp;

err_del:
	/* Log before unlinkat()/close() so they don't clobber errno. The
	 * old code also called close(fd) on the openat-failure path, which
	 * meant close(-1) overwrote errno with EBADF before %m printed it. */
	error("Failed to create temporary file: %m");
	unlinkat(dirfd, ODHCPD_TMP_FILE, 0);
	close(fd);
	return NULL;
}

static void statefiles_finish_tmp_file(int dirfd, FILE **fpp, const char *prefix, const char *suffix)
{
	char *filename;

	if (dirfd < 0 || !fpp || !*fpp)
		return;

	if (!prefix) {
		unlinkat(dirfd, ODHCPD_TMP_FILE, 0);
		fclose(*fpp);
		*fpp = NULL;
		return;
	}

	if (fflush(*fpp))
		error("Error flushing tmpfile: %m");

	if (fsync(fileno(*fpp)) < 0)
		error("Error synching tmpfile: %m");

	fclose(*fpp);
	*fpp = NULL;

	if (suffix) {
		filename = alloca(strlen(prefix) + strlen(".") + strlen(suffix) + 1);
		sprintf(filename, "%s.%s", prefix, suffix);
	} else {
		filename = alloca(strlen(prefix) + 1);
		sprintf(filename, "%s", prefix);
	}

	renameat(dirfd, ODHCPD_TMP_FILE, dirfd, filename);
}

#define JSON_LENGTH "length"
#define JSON_PREFIX "prefix"
#define JSON_SLAAC "slaac"
#define JSON_TIME "time"

static inline time_t statefiles_time_from_json(time_t json_time)
{
	time_t ref, now;

	ref = time(NULL);
	now = odhcpd_time();

	if (now > json_time || ref > json_time)
		return 0;

	return json_time + (now - ref);
}

static inline time_t statefiles_time_to_json(time_t config_time)
{
	time_t ref, now;

	ref = time(NULL);
	now = odhcpd_time();

	return config_time + (ref - now);
}

static inline bool statefiles_ra_pio_enabled(struct interface *iface)
{
	return config.ra_piodir_fd >= 0 && iface->ra == MODE_SERVER && !iface->master;
}

static bool statefiles_ra_pio_time(json_object *slaac_json, time_t *slaac_time)
{
	time_t pio_json_time, pio_time = 0;
	json_object *time_json;

	time_json = json_object_object_get(slaac_json, JSON_TIME);
	if (!time_json)
		goto out;

	pio_json_time = (time_t)json_object_get_int64(time_json);
	if (!pio_json_time)
		goto out;

	pio_time = statefiles_time_from_json(pio_json_time);
	if (!pio_time)
		return false;

out:
	*slaac_time = pio_time;
	return true;
}

static json_object *statefiles_load_ra_pio_json(struct interface *iface)
{
	json_object *json;
	char filename[strlen(ODHCPD_PIO_FILE_PREFIX) + strlen(".") + strlen(iface->ifname) + 1];
	int fd;

	sprintf(filename, "%s.%s", ODHCPD_PIO_FILE_PREFIX, iface->ifname);
	fd = openat(config.ra_piodir_fd, filename, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return NULL;

	json = json_object_from_fd(fd);

	close(fd);

	if (!json)
		error("rfc9096: %s: json read error %s",
		      iface->ifname,
		      json_util_get_last_err());

	return json;
}

/*
 * Compatibility code, TODO: remove after the next OpenWrt release.
 *
 * Older versions of odhcpd stored the interface address and the prefix
 * length of the interface (e.g. 2001:db8::1/48) in the PIO file, instead of
 * the prefix which is announced in the RA (2001:db8::/64). This converts such
 * an entry to the announced prefix, and returns true if it was converted (the
 * caller then makes sure the PIO file is rewritten in the new format).
 *
 * Each PIO file only needs to be converted once, so this function (and its
 * caller in statefiles_read_prefix_information()) can be removed once an
 * OpenWrt release which includes it has been made.
 */
static bool statefiles_ra_pio_convert(struct in6_addr *addr, uint64_t *len)
{
	struct in6_addr prefix = IN6ADDR_ANY_INIT;

	odhcpd_bmemcpy(&prefix, addr, *len);
	if (*len >= 64 && IN6_ARE_ADDR_EQUAL(&prefix, addr))
		return false;

	*addr = prefix;
	*len = max(64, *len);
	return true;
}

void statefiles_read_prefix_information(struct interface *iface)
{
	json_object *json, *slaac_json;
	struct ra_pio *new_pios;
	size_t pio_cnt;
	time_t now;

	if (!statefiles_ra_pio_enabled(iface))
		return;

	json = statefiles_load_ra_pio_json(iface);
	if (!json)
		return;

	slaac_json = json_object_object_get(json, JSON_SLAAC);
	if (!slaac_json) {
		json_object_put(json);
		return;
	}

	now = odhcpd_time();

	pio_cnt = json_object_array_length(slaac_json);
	new_pios = realloc(iface->pios, sizeof(struct ra_pio) * pio_cnt);
	if (!new_pios) {
		json_object_put(json);
		return;
	}

	iface->pios = new_pios;
	iface->pio_cnt = 0;
	for (size_t i = 0; i < pio_cnt; i++) {
		json_object *cur_pio_json, *length_json, *prefix_json;
		char ipv6_str[INET6_ADDRSTRLEN];
		struct in6_addr pio_addr;
		const char *pio_str;
		uint64_t pio_len;
		time_t pio_lt;
		struct ra_pio *pio;

		cur_pio_json = json_object_array_get_idx(slaac_json, i);
		if (!cur_pio_json)
			continue;

		if (!statefiles_ra_pio_time(cur_pio_json, &pio_lt))
			continue;

		length_json = json_object_object_get(cur_pio_json, JSON_LENGTH);
		if (!length_json)
			continue;

		prefix_json = json_object_object_get(cur_pio_json, JSON_PREFIX);
		if (!prefix_json)
			continue;

		pio_len = json_object_get_uint64(length_json);
		pio_str = json_object_get_string(prefix_json);
		if (pio_len > 128 || !pio_str || inet_pton(AF_INET6, pio_str, &pio_addr) != 1)
			continue;

		/* TODO: remove after the next OpenWrt release, see statefiles_ra_pio_convert() */
		if (statefiles_ra_pio_convert(&pio_addr, &pio_len))
			iface->pio_update = true;

		pio = &iface->pios[iface->pio_cnt];
		pio->prefix = pio_addr;
		pio->length = pio_len;
		pio->lifetime = pio_lt;
		pio->unseen = true;
		pio->hold_until = 0;
		pio->deprecated = false;
		info("rfc9096: %s: load %s/%u (%u)",
		     iface->ifname,
		     inet_ntop(AF_INET6, &pio->prefix, ipv6_str, sizeof(ipv6_str)),
		     pio->length,
		     ra_pio_lifetime(pio, now));

		iface->pio_cnt++;
	}

	json_object_put(json);

	if (!iface->pio_cnt) {
		free(iface->pios);
		iface->pios = NULL;
	} else if (iface->pio_cnt != pio_cnt) {
		struct ra_pio *tmp;

		tmp = realloc(iface->pios, sizeof(struct ra_pio) * iface->pio_cnt);
		if (tmp)
			iface->pios = tmp;
	}
}

void statefiles_write_prefix_information(struct interface *iface)
{
	struct json_object *json, *slaac_json;
	char ipv6_str[INET6_ADDRSTRLEN];
	time_t now;
	FILE *fp;

	if (!statefiles_ra_pio_enabled(iface))
		return;

	if (!iface->pio_update)
		return;

	fp = statefiles_open_tmp_file(config.ra_piodir_fd);
	if (!fp)
		return;

	now = odhcpd_time();

	json = json_object_new_object();
	if (!json)
		goto out;

	slaac_json = json_object_new_array_ext(iface->pio_cnt);
	if (!slaac_json)
		goto out;

	json_object_object_add(json, JSON_SLAAC, slaac_json);

	for (size_t i = 0; i < iface->pio_cnt; i++) {
		struct json_object *cur_pio_json, *len_json, *pfx_json;
		const struct ra_pio *cur_pio = &iface->pios[i];

		if (ra_pio_expired(cur_pio, now))
			continue;

		cur_pio_json = json_object_new_object();
		if (!cur_pio_json)
			continue;

		inet_ntop(AF_INET6, &cur_pio->prefix, ipv6_str, sizeof(ipv6_str));

		pfx_json = json_object_new_string(ipv6_str);
		if (!pfx_json) {
			json_object_put(cur_pio_json);
			continue;
		}

		len_json = json_object_new_uint64(cur_pio->length);
		if (!len_json) {
			json_object_put(cur_pio_json);
			json_object_put(pfx_json);
			continue;
		}

		json_object_object_add(cur_pio_json, JSON_PREFIX, pfx_json);
		json_object_object_add(cur_pio_json, JSON_LENGTH, len_json);

		if (cur_pio->lifetime) {
			struct json_object *time_json;
			time_t pio_lt;

			pio_lt = statefiles_time_to_json(cur_pio->lifetime);

			time_json = json_object_new_int64(pio_lt);
			if (time_json)
				json_object_object_add(cur_pio_json, JSON_TIME, time_json);
		}

		json_object_array_add(slaac_json, cur_pio_json);
	}

	if (json_object_to_fd(fileno(fp), json, JSON_C_TO_STRING_PLAIN)) {
		error("rfc9096: %s: json write error %s",
		      iface->ifname,
		      json_util_get_last_err());
		goto out;
	}

	statefiles_finish_tmp_file(config.ra_piodir_fd, &fp, ODHCPD_PIO_FILE_PREFIX, iface->ifname);
	iface->pio_update = false;
	warn("rfc9096: %s: piofile updated", iface->ifname);

out:
	json_object_put(json);
	statefiles_finish_tmp_file(config.ra_piodir_fd, &fp, NULL, NULL);
}

/* Write a hosts entry, or hash its parts (the line is built from them) */
static void statefiles_write_host(struct write_ctxt *ctxt, int af, const void *addr,
				  const char *hostname)
{
	char ipbuf[INET6_ADDRSTRLEN];
	char exp_dn[DNS_MAX_NAME_LEN];

	if (ctxt->hash) {
		md5_hash(addr, af == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr),
			 &ctxt->md5);
		md5_hash(hostname, strlen(hostname) + 1, &ctxt->md5);
		return;
	}

	if (!ctxt->fp)
		return;

	inet_ntop(af, addr, ipbuf, sizeof(ipbuf));

	/* Since the DNS search-domain fallback was dropped, dns_search may
	 * legitimately be NULL on interfaces with no configured domain. Skip
	 * dn_expand() in that case to avoid pointer arithmetic on NULL and
	 * libc-specific NULL handling in dn_expand(). */
	if (ctxt->iface->dns_search && ctxt->iface->dns_search_len > 0 &&
	    dn_expand(ctxt->iface->dns_search,
		      ctxt->iface->dns_search + ctxt->iface->dns_search_len,
		      ctxt->iface->dns_search, exp_dn, sizeof(exp_dn)) > 0)
		fprintf(ctxt->fp, "%s\t%s.%s\t%s\n", ipbuf, hostname, exp_dn, hostname);
	else
		fprintf(ctxt->fp, "%s\t%s\n", ipbuf, hostname);
}

static void statefiles_write_host6(struct write_ctxt *ctxt, struct dhcpv6_lease *lease,
				   struct in6_addr *addr)
{
	if (!lease->hostname || !lease->hostname_valid || !(lease->flags & OAF_DHCPV6_NA))
		return;

	statefiles_write_host(ctxt, AF_INET6, addr, lease->hostname);
}

static void statefiles_write_host6_cb(struct dhcpv6_lease *lease, struct in6_addr *addr, _o_unused uint8_t prefix_len,
				      _o_unused uint32_t pref_lt, _o_unused uint32_t valid_lt, void *arg)
{
	struct write_ctxt *ctxt = (struct write_ctxt *)arg;

	statefiles_write_host6(ctxt, lease, addr);
}

static void statefiles_write_host4(struct write_ctxt *ctxt, struct dhcpv4_lease *lease)
{
	if (!lease->hostname || !lease->hostname_valid)
		return;

	statefiles_write_host(ctxt, AF_INET, &lease->ipv4, lease->hostname);
}

/* Write (or hash) the registered addresses of ctxt->iface */
static void statefiles_write_host_regs(struct write_ctxt *ctxt)
{
	struct duid_rec *rec;
	struct addr6_rec *a;

	avl_for_each_element(&ctxt->iface->duid_db, rec, avl) {
		char namebuf[DHCPV6_REG_HOSTNAME_LEN];
		const char *name = dhcpv6_reg_hostname(rec, namebuf, ctxt->now);

		list_for_each_entry(a, &rec->addr6_recs, duid_rec_list) {
			if (!INFINITE_VALID(a->valid_until) && a->valid_until <= ctxt->now)
				continue;

			statefiles_write_host(ctxt, AF_INET6, &a->addr6, name);
		}
	}
}

/* The directory an interface's hosts file belongs in, NULL if it shouldn't have one */
static const char *statefiles_hosts_dir(struct interface *iface)
{
	if (iface->ignore)
		return NULL;

	if (iface->dhcpv4 != MODE_SERVER && iface->dhcpv6 != MODE_SERVER)
		return NULL;

	return iface->hostsdir ? iface->hostsdir : config.dhcp_hostsdir;
}

/* Remove an interface's file <prefix>.<interface> from *dir; return true if there was one */
static bool statefiles_remove_file(struct interface *iface, const char *prefix, char **dir,
				   int *dirfd)
{
	char *filename;

	if (!*dir)
		return false;

	if (*dirfd >= 0) {
		filename = alloca(strlen(prefix) + strlen(".") + strlen(iface->name) + 1);
		sprintf(filename, "%s.%s", prefix, iface->name);

		if (unlinkat(*dirfd, filename, 0) < 0 && errno != ENOENT)
			error("Failed to remove %s/%s: %m", *dir, filename);

		close(*dirfd);
		*dirfd = -1;
	}

	free(*dir);
	*dir = NULL;
	return true;
}

/*
 * Move an interface's file <prefix>.<interface> from *cur to @dir; with retry, reopen a
 * failed directory. Return true if the file was moved or removed.
 */
static bool statefiles_place_file(struct interface *iface, const char *prefix, const char *dir,
				  char **cur, int *dirfd, bool retry)
{
	if (dir && *cur && !strcmp(dir, *cur) && (*dirfd >= 0 || !retry))
		return false;

	if (!dir && !*cur)
		return false;

	statefiles_remove_file(iface, prefix, cur, dirfd);

	if (!dir)
		return true;

	*cur = strdup(dir);
	if (*cur)
		statefiles_setup_dirfd(dir, dirfd);

	return true;
}

static void statefiles_remove_hosts(struct interface *iface)
{
	if (statefiles_remove_file(iface, ODHCPD_HOSTS_FILE_PREFIX, &iface->hosts_dir,
				   &iface->hosts_dirfd))
		hosts_changed = true;
}

/* Move the hosts file to the directory it belongs in; with retry, reopen a failed directory */
static void statefiles_place_hosts(struct interface *iface, bool retry)
{
	if (!statefiles_place_file(iface, ODHCPD_HOSTS_FILE_PREFIX, statefiles_hosts_dir(iface),
				   &iface->hosts_dir, &iface->hosts_dirfd, retry))
		return;

	/* Write the file in its new place even if its entries are unchanged */
	memset(iface->hosts_md5, 0, sizeof(iface->hosts_md5));
	hosts_changed = true;
}

/* The directory an interface's lease file belongs in, NULL if it shouldn't have one */
static const char *statefiles_lease_dir(struct interface *iface)
{
	if (iface->ignore)
		return NULL;

	if (iface->dhcpv4 != MODE_SERVER && iface->dhcpv6 != MODE_SERVER)
		return NULL;

	return config.dhcp_leasedir;
}

/* Move the lease file to the directory it belongs in; return true if it was moved */
static bool statefiles_place_leases(struct interface *iface, bool retry)
{
	return statefiles_place_file(iface, ODHCPD_LEASE_FILE_PREFIX, statefiles_lease_dir(iface),
				     &iface->lease_dir, &iface->lease_dirfd, retry);
}

/* Write (or hash) the hosts entries of ctxt->iface */
static void statefiles_write_host_entries(struct write_ctxt *ctxt)
{
	struct interface *iface = ctxt->iface;

	if (iface->dhcpv6 == MODE_SERVER) {
		struct dhcpv6_lease *lease;

		list_for_each_entry(lease, &iface->ia_assignments, head) {
			if (!lease->bound)
				continue;

			if (!INFINITE_VALID(lease->valid_until) && lease->valid_until <= ctxt->now)
				continue;

			odhcpd_enum_addr6(lease, ctxt->now, statefiles_write_host6_cb, ctxt);
		}

		statefiles_write_host_regs(ctxt);
	}

	if (iface->dhcpv4 == MODE_SERVER) {
		struct dhcpv4_lease *lease;

		avl_for_each_element(&iface->dhcpv4_leases, lease, iface_avl) {
			if (!lease->bound)
				continue;

			if (!INFINITE_VALID(lease->valid_until) && lease->valid_until <= ctxt->now)
				continue;

			statefiles_write_host4(ctxt, lease);
		}
	}
}

/* Write an interface's hosts file if its entries changed; return true if it was written */
static bool statefiles_write_hosts(struct interface *iface, time_t now)
{
	struct write_ctxt ctxt = { .iface = iface, .now = now, .hash = true };
	uint8_t md5[16];

	statefiles_place_hosts(iface, false);

	if (!iface->hosts_dir || iface->hosts_dirfd < 0)
		return false;

	md5_begin(&ctxt.md5);
	md5_hash(&iface->dns_search_len, sizeof(iface->dns_search_len), &ctxt.md5);
	if (iface->dns_search_len)
		md5_hash(iface->dns_search, iface->dns_search_len, &ctxt.md5);
	statefiles_write_host_entries(&ctxt);
	md5_end(md5, &ctxt.md5);

	if (!memcmp(md5, iface->hosts_md5, sizeof(md5)))
		return false;

	ctxt.hash = false;
	ctxt.fp = statefiles_open_tmp_file(iface->hosts_dirfd);
	if (!ctxt.fp)
		return false;

	statefiles_write_host_entries(&ctxt);
	statefiles_finish_tmp_file(iface->hosts_dirfd, &ctxt.fp, ODHCPD_HOSTS_FILE_PREFIX, iface->name);
	memcpy(iface->hosts_md5, md5, sizeof(md5));
	return true;
}

static void statefiles_write_state6_addr(struct dhcpv6_lease *lease, struct in6_addr *addr, uint8_t prefix_len,
					 _o_unused uint32_t pref_lt, _o_unused uint32_t valid_lt, void *arg)
{
	struct write_ctxt *ctxt = (struct write_ctxt *)arg;
	char ipbuf[INET6_ADDRSTRLEN];

	if (!ctxt->fp)
		return;

	inet_ntop(AF_INET6, addr, ipbuf, sizeof(ipbuf));
	fprintf(ctxt->fp, " %s/%" PRIu8, ipbuf, prefix_len);
}

/*
 * Escape a client-supplied hostname so it is safe to write as a single field
 * into the space-delimited, line-based state file: every byte that is not a
 * bare LDH character (the RFC 1035 section 2.3.1 "preferred name syntax" set
 * accepted by odhcpd_hostname_valid()) is encoded as \xNN. A DHCP client
 * controls its requested hostname (DHCPv4 option 12, DHCPv6 FQDN option) and,
 * since DNS labels may carry any octet (RFC 2181 section 11), dn_expand()/the
 * option parser copy the bytes verbatim - so without escaping a hostname could
 * embed a newline (forging an extra '#'-prefixed lease record) or a space
 * (forging additional fields). Valid hostnames are pure LDH and are copied
 * unchanged. The result is written into dst (always NUL-terminated, truncated
 * if it would not fit) and returned.
 */
static const char *statefiles_escape_hostname(char *dst, size_t dstlen, const char *src)
{
	size_t pos = 0;

	if (dstlen == 0)
		return dst;

	for (const unsigned char *c = (const unsigned char *)src; *c; c++) {
		if ((*c >= '0' && *c <= '9') ||
		    (*c >= 'A' && *c <= 'Z') ||
		    (*c >= 'a' && *c <= 'z') ||
		    *c == '-' || *c == '_' || *c == '.') {
			if (pos + 1 >= dstlen)
				break;
			dst[pos++] = *c;
		} else {
			if (pos + 4 >= dstlen)
				break;
			pos += sprintf(&dst[pos], "\\x%02x", *c);
		}
	}

	dst[pos] = '\0';
	return dst;
}

static void statefiles_write_state6(struct write_ctxt *ctxt, struct dhcpv6_lease *lease)
{
	char duidbuf[DUID_HEXSTRLEN];
	char hostbuf[DNS_MAX_NAME_LEN * 4];

	if (ctxt->fp) {
		odhcpd_hexlify(duidbuf, lease->duid, lease->duid_len);

		/* # <iface> <hexduid> <hexiaid> <hostname> <valid_until> <assigned_[host|subnet]_id> <pfx_length> [<addrs> ...] */
		fprintf(ctxt->fp,
			"# %s %s %x %s%s %" PRId64 " %" PRIx64 " %" PRIu8,
			ctxt->iface->ifname, duidbuf, ntohl(lease->iaid),
			lease->hostname && !lease->hostname_valid ? "broken\\x20": "",
			statefiles_escape_hostname(hostbuf, sizeof(hostbuf),
						   lease->hostname ? lease->hostname : "-"),
			(lease->valid_until > ctxt->now ?
			 (int64_t)(lease->valid_until - ctxt->now + ctxt->wall_time) :
			 (INFINITE_VALID(lease->valid_until) ? -1 : 0)),
			(lease->flags & OAF_DHCPV6_NA ?
			 lease->assigned_host_id :
			 (uint64_t)lease->assigned_subnet_id),
			lease->length);
	}

	odhcpd_enum_addr6(lease, ctxt->now, statefiles_write_state6_addr, ctxt);

	if (ctxt->fp)
		putc('\n', ctxt->fp);
}

static void statefiles_write_state4(struct write_ctxt *ctxt, struct dhcpv4_lease *lease)
{
	char ipbuf[INET6_ADDRSTRLEN];
	char hostbuf[DNS_MAX_NAME_LEN * 4];

	if (!ctxt->fp)
		return;

	inet_ntop(AF_INET, &lease->ipv4, ipbuf, sizeof(ipbuf));

	/* # <iface> <hexhwaddr> "ipv4" <hostname> <valid_until> <hexaddr> "32" <addrstr>"/32" */
	fprintf(ctxt->fp,
		"# %s %s ipv4 %s%s %" PRId64 " %x 32 %s/32\n",
		ctxt->iface->ifname,
		ether_ntoa((struct ether_addr *)lease->hwaddr),
		lease->hostname && !lease->hostname_valid ? "broken\\x20" : "",
		statefiles_escape_hostname(hostbuf, sizeof(hostbuf),
					   lease->hostname ? lease->hostname : "-"),
		(lease->valid_until > ctxt->now ?
		 (int64_t)(lease->valid_until - ctxt->now + ctxt->wall_time) :
		 (INFINITE_VALID(lease->valid_until) ? -1 : 0)),
		ntohl(lease->ipv4.s_addr), ipbuf);
}

/* Write an interface's lease file */
static void statefiles_write_leases(struct interface *iface, time_t now)
{
	struct write_ctxt ctxt = {
		.iface = iface,
		.now = now,
		.wall_time = time(NULL),
	};

	statefiles_place_leases(iface, false);

	ctxt.fp = statefiles_open_tmp_file(iface->lease_dirfd);
	if (!ctxt.fp)
		return;

	if (iface->dhcpv6 == MODE_SERVER) {
		struct dhcpv6_lease *lease;

		list_for_each_entry(lease, &iface->ia_assignments, head) {
			if (!lease->bound)
				continue;

			if (!INFINITE_VALID(lease->valid_until) && lease->valid_until <= now)
				continue;

			statefiles_write_state6(&ctxt, lease);
		}
	}

	if (iface->dhcpv4 == MODE_SERVER) {
		struct dhcpv4_lease *lease;

		avl_for_each_element(&iface->dhcpv4_leases, lease, iface_avl) {
			if (!lease->bound)
				continue;

			if (!INFINITE_VALID(lease->valid_until) && lease->valid_until <= now)
				continue;

			statefiles_write_state4(&ctxt, lease);
		}
	}

	statefiles_finish_tmp_file(iface->lease_dirfd, &ctxt.fp, ODHCPD_LEASE_FILE_PREFIX, iface->name);
}

/* Write the files of the flagged interfaces; return true if there was anything to do */
bool statefiles_write(void)
{
	time_t now = odhcpd_time();
	struct interface *iface;
	bool done = false;

	avl_for_each_element(&interfaces, iface, avl) {
		if (!iface->update_statefile)
			continue;

		iface->update_statefile = false;
		statefiles_write_leases(iface, now);
		if (statefiles_write_hosts(iface, now))
			hosts_changed = true;
		done = true;
	}

	if (hosts_changed) {
		ubus_bcast_hosts_update();
		hosts_changed = false;
		done = true;
	}

	return done;
}

/* Write at once when idle; after a write, wait STATEFILES_INTERVAL before the next one */
static void statefiles_timer_cb(struct uloop_timeout *t)
{
	if (statefiles_write())
		uloop_timeout_set(t, STATEFILES_INTERVAL);
}

static void statefiles_schedule(void)
{
	if (!statefiles_timer.pending)
		uloop_timeout_set(&statefiles_timer, 0);
}

/* Mark an interface's lease and hosts files for writing */
void statefiles_dirty(struct interface *iface)
{
	iface->update_statefile = true;
	statefiles_schedule();
}

/*
 * After a configuration reload: move files whose directory changed, remove stale ones. The
 * reload marked all interfaces for writing, which writes the moved files in their new place.
 */
void statefiles_reload(void)
{
	struct interface *iface;

	avl_for_each_element(&interfaces, iface, avl) {
		statefiles_place_hosts(iface, true);
		statefiles_place_leases(iface, true);
	}

	if (hosts_changed)
		statefiles_schedule();
}

/* The interface goes away: so do its hosts and lease files */
void statefiles_close_interface(struct interface *iface)
{
	statefiles_remove_hosts(iface);
	statefiles_remove_file(iface, ODHCPD_LEASE_FILE_PREFIX, &iface->lease_dir,
			       &iface->lease_dirfd);

	if (hosts_changed)
		statefiles_schedule();
}

void statefiles_setup_dirfd(const char *path, int *dirfd)
{
	if (!dirfd)
		return;

	if (*dirfd >= 0) {
		close(*dirfd);
		*dirfd = -1;
	}

	if (!path)
		return;

	mkdir_p(strdupa(path), 0755);

	*dirfd = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
	if (*dirfd < 0)
		error("Unable to open directory '%s': %m", path);
}
