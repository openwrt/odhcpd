/*
 * SPDX-FileCopyrightText: 2024 David Härdeman <david@hardeman.nu>
 * SPDX-FileCopyrightText: 2025 Álvaro Fernández Rojas <noltari@gmail.com>
 *
 * SPDX-License-Identifier: GPL2.0-only
 */

#ifndef _STATEFILES_H_
#define _STATEFILES_H_

#define ODHCPD_HOSTS_FILE_PREFIX "odhcpd.hosts"
#define ODHCPD_LEASE_FILE_PREFIX "odhcpd.leases"
#define ODHCPD_PIO_FILE_PREFIX "odhcpd.pio"
#define ODHCPD_TMP_FILE ".odhcpd.tmp"

void statefiles_read_prefix_information(struct interface *iface);

void statefiles_write_prefix_information(struct interface *iface);

bool statefiles_write(void);

void statefiles_dirty(struct interface *iface);

void statefiles_reload(void);

void statefiles_close_interface(struct interface *iface);

void statefiles_setup_dirfd(const char *path, int *dirfdp);

#endif /* _STATEFILES_H_ */
