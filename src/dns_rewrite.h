/**
 * Copyright (C) 2026 odhcpd contributors
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License v2 as published by
 * the Free Software Foundation.
 */

#ifndef _DNS_REWRITE_H_
#define _DNS_REWRITE_H_

#include <stdint.h>
#include <sys/uio.h>

#include "odhcpd.h"

struct nd_opt_search_list {
	uint8_t type;
	uint8_t len;
	uint16_t reserved;
	uint32_t lifetime;
	uint8_t name[];
} _o_packed;

/* An RA option is at most 255 units of eight bytes, including its header. */
#define RA_DNSSL_MAX_SEARCH_LEN (UINT8_MAX * 8U - sizeof(struct nd_opt_search_list))

/* Return 1 for a new buffer owned by the caller, 0 for pass-through or a negative errno. */
int odhcpd_rewrite_ra_dnssl(const struct interface *iface, struct iovec *ra);

#endif
