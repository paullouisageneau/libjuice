/**
 * Copyright (c) 2026 Nemirtingas
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "socket.h"
#include "udp.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#ifdef __linux__

#define DS_EXPEDITED_FORWARDING (46 << 2)
#define DS_ASSURED_FORWARDING_41 (34 << 2)
#define DS_ASSURED_FORWARDING_42 (36 << 2)

#define DS_SEQUENCE_LENGTH 8

static const int ds_sequence[DS_SEQUENCE_LENGTH] = {
    DS_EXPEDITED_FORWARDING,  DS_EXPEDITED_FORWARDING,  DS_ASSURED_FORWARDING_41, 0,
    DS_ASSURED_FORWARDING_42, DS_ASSURED_FORWARDING_42, DS_EXPEDITED_FORWARDING,  0};

static socket_t create_loopback_receiver(int family, addr_record_t *dst) {
	memset(dst, 0, sizeof(*dst));
	dst->socktype = SOCK_DGRAM;
	if (family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)&dst->addr;
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		dst->len = sizeof(*sin);
	} else {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&dst->addr;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_addr = in6addr_loopback;
		dst->len = sizeof(*sin6);
	}

	socket_t sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
	if (sock == INVALID_SOCKET)
		return INVALID_SOCKET;

	const int enabled = 1;
	struct timeval timeout = {1, 0};
	if ((family == AF_INET
	         ? setsockopt(sock, IPPROTO_IP, IP_RECVTOS, &enabled, sizeof(enabled))
	         : setsockopt(sock, IPPROTO_IPV6, IPV6_RECVTCLASS, &enabled, sizeof(enabled))) < 0 ||
	    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
	    bind(sock, (struct sockaddr *)&dst->addr, dst->len) < 0 ||
	    getsockname(sock, (struct sockaddr *)&dst->addr, &dst->len) < 0) {
		closesocket(sock);
		return INVALID_SOCKET;
	}
	return sock;
}

static int receive_ds(socket_t sock, char *index) {
	struct iovec buffer = {index, 1};
	union {
		struct cmsghdr header;
		char buffer[CMSG_SPACE(sizeof(int))];
	} control;

	struct msghdr message;
	memset(&message, 0, sizeof(message));
	message.msg_iov = &buffer;
	message.msg_iovlen = 1;
	message.msg_control = control.buffer;
	message.msg_controllen = sizeof(control.buffer);
	if (recvmsg(sock, &message, 0) < 0)
		return -1;

	for (struct cmsghdr *header = CMSG_FIRSTHDR(&message); header;
	     header = CMSG_NXTHDR(&message, header)) {
		if (header->cmsg_level == IPPROTO_IP && header->cmsg_type == IP_TOS)
			return *(unsigned char *)CMSG_DATA(header);

		if (header->cmsg_level == IPPROTO_IPV6 && header->cmsg_type == IPV6_TCLASS) {
			int traffic_class;
			memcpy(&traffic_class, CMSG_DATA(header), sizeof(traffic_class));
			return traffic_class;
		}
	}
	return -1;
}

static bool send_and_check_ds(int receiver_family, bool batched) {
	addr_record_t dst;
	socket_t receiver = create_loopback_receiver(receiver_family, &dst);
	if (receiver == INVALID_SOCKET)
		return false;

	udp_socket_config_t config;
	memset(&config, 0, sizeof(config));
	socket_t sender = udp_create_socket(&config);
	if (sender == INVALID_SOCKET) {
		closesocket(receiver);
		return false;
	}

	char indexes[DS_SEQUENCE_LENGTH];
	juice_datagram_t datagrams[DS_SEQUENCE_LENGTH];
	for (int i = 0; i < DS_SEQUENCE_LENGTH; ++i) {
		indexes[i] = (char)i;
		datagrams[i].data = indexes + i;
		datagrams[i].size = 1;
		datagrams[i].ds = ds_sequence[i];
	}

	int current_socket_ds = 0;
	bool success = true;
	if (batched) {
		success = udp_sendto_batch(sender, AF_UNSPEC, datagrams, DS_SEQUENCE_LENGTH, &dst,
		                           &current_socket_ds) == DS_SEQUENCE_LENGTH;
	} else {
		for (int i = 0; i < DS_SEQUENCE_LENGTH && success; ++i)
			success = udp_sendto_batch(sender, AF_UNSPEC, datagrams + i, 1, &dst,
			                           &current_socket_ds) == 1;
	}

	for (int i = 0; i < DS_SEQUENCE_LENGTH && success; ++i) {
		char index = -1;
		int ds = receive_ds(receiver, &index);
		if (index != i || ds != ds_sequence[i]) {
			printf("  Datagram %d: received index %d with Differentiated Services 0x%X, expected "
			       "0x%X\n",
			       i, index, ds, ds_sequence[i]);
			success = false;
		}
	}

	closesocket(sender);
	closesocket(receiver);
	return success;
}

static bool check_batch_to_ipv4(void) { return send_and_check_ds(AF_INET, true); }

static bool check_batch_to_ipv6(void) { return send_and_check_ds(AF_INET6, true); }

static bool check_single_sends_to_ipv4(void) { return send_and_check_ds(AF_INET, false); }

static bool check_single_sends_to_ipv6(void) { return send_and_check_ds(AF_INET6, false); }

typedef struct diffserv_check {
	const char *name;
	bool (*run)(void);
} diffserv_check_t;

int test_batch_diffserv(void) {
	const diffserv_check_t checks[] = {
	    {"batch to IPv4", check_batch_to_ipv4},
	    {"batch to IPv6", check_batch_to_ipv6},
	    {"single sends to IPv4", check_single_sends_to_ipv4},
	    {"single sends to IPv6", check_single_sends_to_ipv6},
	};

	for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); ++i) {
		printf("  Checking %s\n", checks[i].name);
		fflush(stdout);
		if (!checks[i].run()) {
			printf("  Failed: %s\n", checks[i].name);
			return -1;
		}
	}
	return 0;
}

#else

int test_batch_diffserv(void) {
	printf("  Skipped: reading the received Differentiated Services field is Linux-specific\n");
	return 0;
}

#endif
