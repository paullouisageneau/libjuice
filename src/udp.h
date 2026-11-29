/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_UDP_H
#define JUICE_UDP_H

#include "addr.h"
#include "juice.h"
#include "socket.h"

#include <stdint.h>

// Maximum number of datagrams passed to the system in a single call
#define UDP_BATCH_MAX 64

typedef struct udp_socket_config {
	const char *bind_address;
	uint16_t port_begin;
	uint16_t port_end;
} udp_socket_config_t;

socket_t udp_create_socket(const udp_socket_config_t *config);
int udp_recvfrom(socket_t sock, char *buffer, size_t size, addr_record_t *src);
int udp_sendto(socket_t sock, const char *data, size_t size, const addr_record_t *dst);
// sock_family is the socket family from udp_get_family(), or AF_UNSPEC to query it on each call
int udp_sendto_family(socket_t sock, int sock_family, const char *data, size_t size,
                      const addr_record_t *dst);
// Send count datagrams to dst with as few system calls as possible, at most UDP_BATCH_MAX per call.
// sock_family is as for udp_sendto_family(). sock_ds is the Differentiated Services field set on
// the socket, updated when it has to be changed with setsockopt(), or -1 if this is not supported.
// Returns the number of datagrams sent, or -1 if none could be sent (sockerrno is set). If the
// returned number is less than count, the datagram at that index was not sent.
int udp_sendto_batch(socket_t sock, int sock_family, const juice_datagram_t *datagrams,
                     size_t count, const addr_record_t *dst, int *sock_ds);
int udp_sendto_self(socket_t sock, const char *data, size_t size);
int udp_set_diffserv(socket_t sock, int ds);
uint16_t udp_get_port(socket_t sock);
int udp_get_family(socket_t sock); // AF_UNSPEC on failure
int udp_get_bound_addr(socket_t sock, addr_record_t *record);
int udp_get_local_addr(socket_t sock, int family, addr_record_t *record); // family may be AF_UNSPEC
int udp_get_addrs(socket_t sock, addr_record_t *records, size_t count);

#endif // JUICE_UDP_H
