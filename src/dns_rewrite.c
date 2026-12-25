/**
 * Copyright (C) 2026 odhcpd contributors
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License v2 as published by
 * the Free Software Foundation.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/ip6.h>
#include <stdlib.h>
#include <string.h>

#include "dns_rewrite.h"
#include "router.h"

int odhcpd_rewrite_ra_dnssl(const struct interface *iface, struct iovec *ra)
{
	size_t search_len = iface->dns_search_len;
	size_t header_len = sizeof(struct nd_router_advert);
	size_t remaining = ra->iov_len;
	const uint8_t *cursor = ra->iov_base;
	uint32_t dnssl = 0, rdnss = 0;
	bool have_dnssl = false, have_rdnss = false;

	/* Leave the RA intact if the local list cannot fit in one option. */
	if (!iface->ra_dns || !search_len || search_len > RA_DNSSL_MAX_SEARCH_LEN)
		return 0;

	if (remaining < header_len)
		return -EINVAL;

	size_t opt_len = sizeof(struct nd_opt_search_list) + ((search_len + 7) & ~(size_t)7);
	if (remaining > SIZE_MAX - opt_len)
		return -EOVERFLOW;

	/* Each relay target starts from the same upstream packet. */
	uint8_t *out = malloc(remaining + opt_len);
	if (!out)
		return -ENOMEM;

	memcpy(out, cursor, header_len);
	uint8_t *write = out + header_len;
	cursor += header_len;
	remaining -= header_len;

	while (remaining) {
		if (remaining < 8 || !cursor[1] || cursor[1] * 8U > remaining) {
			free(out);
			return -EINVAL;
		}

		const struct nd_opt_search_list *opt = (const void *)cursor;
		size_t len = opt->len * 8U;

		/* RFC 8106: a zero lifetime explicitly withdraws an option. */
		switch (opt->type) {
		case ND_OPT_DNS_SEARCH:
			if (opt->len >= 2) {
				have_dnssl = true;
				dnssl = max(dnssl, ntohl(opt->lifetime));
			}
			break;
		case ND_OPT_RECURSIVE_DNS:
			/* RDNSS has the same lifetime field, followed by IPv6 addresses. */
			if (opt->len >= 3 && opt->len % 2) {
				have_rdnss = true;
				rdnss = max(rdnss, ntohl(opt->lifetime));
			}
			_o_fallthrough;
		default:
			memcpy(write, cursor, len);
			write += len;
		}
		cursor += len;
		remaining -= len;
	}

	/* RFC 6980: RAs must not be fragmented. Count only the options kept. */
	size_t ra_len = (size_t)(write - out) + opt_len;
	uint32_t mtu = iface->if_mtu;
	/* The MTU can be unset or the unsigned result of a failed lookup. */
	if (!mtu || mtu == UINT32_MAX)
		mtu = RA_MTU_MIN;
	if (mtu < sizeof(struct ip6_hdr) || ra_len > mtu - sizeof(struct ip6_hdr)) {
		free(out);
		return 0;
	}

	/* A non-default router can still advertise DNS search domains. */
	uint32_t fallback = iface->ra_lifetime ? iface->ra_lifetime : 3 * iface->ra_maxinterval;
	struct nd_opt_search_list *search = (void *)write;
	memset(search, 0, opt_len);
	search->type = ND_OPT_DNS_SEARCH;
	search->len = opt_len / 8;
	search->lifetime = htonl(have_dnssl ? dnssl : have_rdnss ? rdnss : fallback);
	memcpy(search->name, iface->dns_search, search_len);

	ra->iov_base = out;
	ra->iov_len = ra_len;
	return 1;
}
