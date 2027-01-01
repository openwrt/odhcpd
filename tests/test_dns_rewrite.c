#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/ip6.h>
#include <stdlib.h>
#include <string.h>

#include "dns_rewrite.h"

static uint8_t domains[] = { 1, 'a', 0, 1, 'b', 0 };

static struct interface local = {
	.ra_dns = true,
	.ra_lifetime = 900,
	.dns_search = domains,
	.dns_search_len = sizeof(domains),
};

static void append_dns(struct iovec *ra, uint8_t type, uint32_t lifetime)
{
	uint8_t *opt = (uint8_t *)ra->iov_base + ra->iov_len;
	uint32_t value = htonl(lifetime);

	opt[0] = type;
	opt[1] = type == ND_OPT_DNS_SEARCH ? 2 : 3;
	memset(opt + 2, 0, opt[1] * 8U - 2);
	memcpy(opt + 4, &value, sizeof(value));
	if (type == ND_OPT_DNS_SEARCH) {
		opt[8] = 1;
		opt[9] = 'x';
	} else {
		opt[8] = 0xfd;
	}
	ra->iov_len += opt[1] * 8U;
}

static void check_ra(const struct interface *iface, struct iovec input, size_t kept, uint32_t lifetime)
{
	struct iovec ra = input;
	uint8_t original[256];

	assert(input.iov_len <= sizeof(original));
	memcpy(original, input.iov_base, input.iov_len);
	assert(odhcpd_rewrite_ra_dnssl(iface, &ra) == 1);
	assert(ra.iov_base != input.iov_base && ra.iov_len == kept + 16);
	assert(!memcmp(original, input.iov_base, input.iov_len));
	assert(!memcmp(original, ra.iov_base, kept));

	const struct nd_opt_search_list *opt = (void *)((uint8_t *)ra.iov_base + kept);
	assert(opt->type == ND_OPT_DNS_SEARCH && opt->len == 2 && !opt->reserved);
	assert(ntohl(opt->lifetime) == lifetime);
	assert(!memcmp(opt->name, domains, sizeof(domains)));
	assert(!opt->name[6] && !opt->name[7]);
	free(ra.iov_base);
}

static void test_lifetimes(void)
{
	uint8_t packet[256] = { ND_ROUTER_ADVERT };
	struct iovec ra = { packet, sizeof(struct nd_router_advert) };

	check_ra(&local, ra, ra.iov_len, 900);
	append_dns(&ra, ND_OPT_RECURSIVE_DNS, 0);
	check_ra(&local, ra, ra.iov_len, 0);
	append_dns(&ra, ND_OPT_DNS_SEARCH, 0);
	check_ra(&local, ra, ra.iov_len - 16, 0);

	ra.iov_len -= 16;
	append_dns(&ra, ND_OPT_RECURSIVE_DNS, 600);
	size_t kept = ra.iov_len;
	check_ra(&local, ra, kept, 600);
	append_dns(&ra, ND_OPT_DNS_SEARCH, 0);
	check_ra(&local, ra, kept, 0);
	append_dns(&ra, ND_OPT_DNS_SEARCH, 300);
	append_dns(&ra, ND_OPT_DNS_SEARCH, 180);
	check_ra(&local, ra, kept, 300);
}

static void test_zero_router_lifetime(void)
{
	uint8_t packet[64] = { ND_ROUTER_ADVERT };
	struct iovec ra = { packet, sizeof(struct nd_router_advert) };
	struct interface iface = local;

	iface.ra_lifetime = 0;
	iface.ra_maxinterval = 120;
	check_ra(&iface, ra, ra.iov_len, 360);
	append_dns(&ra, ND_OPT_RECURSIVE_DNS, 0);
	check_ra(&iface, ra, ra.iov_len, 0);
	append_dns(&ra, ND_OPT_DNS_SEARCH, 0);
	check_ra(&iface, ra, ra.iov_len - 16, 0);
}

static void test_relay_mtu(void)
{
	uint8_t packet[64] = { ND_ROUTER_ADVERT };
	struct iovec ra = { packet, sizeof(struct nd_router_advert) };
	struct interface iface = local;
	uint8_t list[203 * sizeof(domains)];

	for (size_t i = 0; i < sizeof(list); i += sizeof(domains))
		memcpy(list + i, domains, sizeof(domains));
	iface.dns_search = list;
	iface.dns_search_len = sizeof(list);
	append_dns(&ra, ND_OPT_DNS_SEARCH, 42);
	append_dns(&ra, ND_OPT_DNS_SEARCH, 60);
	struct iovec original = ra;

	/* 40 IPv6 + 16 RA + 8 DNSSL + 1224 padded bytes, replacing both options. */
	iface.if_mtu = 1288;
	assert(odhcpd_rewrite_ra_dnssl(&iface, &ra) == 1);
	assert(ra.iov_len + sizeof(struct ip6_hdr) == iface.if_mtu);
	free(ra.iov_base);

	ra = original;
	iface.if_mtu--;
	assert(!odhcpd_rewrite_ra_dnssl(&iface, &ra));
	assert(ra.iov_base == packet && ra.iov_len == original.iov_len);
	iface.if_mtu = 0;
	assert(!odhcpd_rewrite_ra_dnssl(&iface, &ra));
	iface.if_mtu = UINT32_MAX;
	assert(!odhcpd_rewrite_ra_dnssl(&iface, &ra));
	assert(ra.iov_base == packet && ra.iov_len == original.iov_len);
}

static void test_interleaved_options(void)
{
	uint8_t packet[128] = { ND_ROUTER_ADVERT };
	const uint8_t mtu[] = { ND_OPT_MTU, 1, 0, 0, 0, 0, 5, 0 };
	struct iovec ra = { packet, sizeof(struct nd_router_advert) };

	append_dns(&ra, ND_OPT_DNS_SEARCH, 42);
	memcpy(packet + ra.iov_len, mtu, sizeof(mtu));
	ra.iov_len += sizeof(mtu);
	append_dns(&ra, ND_OPT_DNS_SEARCH, 0);
	assert(odhcpd_rewrite_ra_dnssl(&local, &ra) == 1);
	uint8_t *opts = (uint8_t *)ra.iov_base + sizeof(struct nd_router_advert);
	assert(ra.iov_len == sizeof(struct nd_router_advert) + sizeof(mtu) + 16);
	assert(!memcmp(opts, mtu, sizeof(mtu)));
	assert(opts[sizeof(mtu)] == ND_OPT_DNS_SEARCH);
	free(ra.iov_base);
}

static void test_relay_targets(void)
{
	uint8_t packet[128] = { ND_ROUTER_ADVERT };
	struct iovec ra = { packet, sizeof(struct nd_router_advert) };
	struct interface iface = local;
	uint8_t large[RA_DNSSL_MAX_SEARCH_LEN + 1] = { 0 };

	iface.ra_dns = false;
	assert(!odhcpd_rewrite_ra_dnssl(&iface, &ra));
	assert(ra.iov_base == packet && ra.iov_len == sizeof(struct nd_router_advert));
	append_dns(&ra, ND_OPT_DNS_SEARCH, 42);
	size_t len = ra.iov_len;
	assert(!odhcpd_rewrite_ra_dnssl(&iface, &ra));
	iface.ra_dns = true;
	iface.dns_search_len = 0;
	assert(!odhcpd_rewrite_ra_dnssl(&iface, &ra));
	iface.dns_search = large;
	iface.dns_search_len = sizeof(large);
	assert(!odhcpd_rewrite_ra_dnssl(&iface, &ra));
	assert(ra.iov_base == packet && ra.iov_len == len);

	iface.dns_search_len--;
	iface.if_mtu = 9000;
	struct iovec other = ra;
	assert(odhcpd_rewrite_ra_dnssl(&iface, &other) == 1);
	assert(other.iov_len == sizeof(struct nd_router_advert) + UINT8_MAX * 8U);
	assert(((uint8_t *)other.iov_base)[sizeof(struct nd_router_advert) + 1] == UINT8_MAX);
	check_ra(&local, ra, sizeof(struct nd_router_advert), 42);
	free(other.iov_base);
}

static void test_truncation(void)
{
	uint8_t packet[64] = { ND_ROUTER_ADVERT };
	struct iovec ra = { packet, sizeof(struct nd_router_advert) - 1 };

	assert(odhcpd_rewrite_ra_dnssl(&local, &ra) == -EINVAL);
	ra.iov_len++;
	append_dns(&ra, ND_OPT_DNS_SEARCH, 1);
	ra.iov_len--;
	assert(odhcpd_rewrite_ra_dnssl(&local, &ra) == -EINVAL);
	packet[sizeof(struct nd_router_advert) + 1] = 0;
	assert(odhcpd_rewrite_ra_dnssl(&local, &ra) == -EINVAL);
	assert(ra.iov_base == packet);
}

int main(void)
{
	test_lifetimes();
	test_zero_router_lifetime();
	test_relay_mtu();
	test_interleaved_options();
	test_relay_targets();
	test_truncation();
	return 0;
}
