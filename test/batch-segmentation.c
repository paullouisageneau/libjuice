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

enum {
	MAX_DATAGRAM_COUNT = 128,
	MAX_DATAGRAM_SIZE = 2048,
	IPV6_MINIMUM_MTU = 1280,
};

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

	const int buffer_size = 1024 * 1024;
	struct timeval timeout = {1, 0};
	if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &buffer_size, sizeof(buffer_size)) < 0 ||
	    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
	    bind(sock, (struct sockaddr *)&dst->addr, dst->len) < 0 ||
	    getsockname(sock, (struct sockaddr *)&dst->addr, &dst->len) < 0) {
		closesocket(sock);
		return INVALID_SOCKET;
	}
	return sock;
}

static socket_t create_sender(int path_mtu) {
	udp_socket_config_t config;
	memset(&config, 0, sizeof(config));
	socket_t sock = udp_create_socket(&config);
	if (sock != INVALID_SOCKET && path_mtu > 0 &&
	    setsockopt(sock, IPPROTO_IPV6, IPV6_MTU, &path_mtu, sizeof(path_mtu)) < 0) {
		closesocket(sock);
		return INVALID_SOCKET;
	}
	return sock;
}

static bool is_filled_with(const char *data, size_t size, char value) {
	for (size_t i = 0; i < size; ++i)
		if (data[i] != value)
			return false;
	return true;
}

// Each datagram is filled with its index, so a datagram split or merged at the wrong boundary is
// received with a wrong size or content
static bool send_and_check_boundaries(int receiver_family, int path_mtu, const size_t *sizes,
                                      size_t count) {
	static char storage[MAX_DATAGRAM_COUNT][MAX_DATAGRAM_SIZE];
	static char received[65536];
	juice_datagram_t datagrams[MAX_DATAGRAM_COUNT];
	for (size_t i = 0; i < count; ++i) {
		memset(storage[i], (char)(i + 1), sizes[i]);
		datagrams[i].data = storage[i];
		datagrams[i].size = sizes[i];
		datagrams[i].ds = 0;
	}

	addr_record_t dst;
	socket_t receiver = create_loopback_receiver(receiver_family, &dst);
	socket_t sender = create_sender(path_mtu);
	bool success = receiver != INVALID_SOCKET && sender != INVALID_SOCKET;

	int current_socket_ds = 0;
	size_t sent = 0;
	while (success && sent < count) {
		int ret = udp_sendto_batch(sender, AF_UNSPEC, datagrams + sent, count - sent, &dst,
		                           &current_socket_ds);
		if (ret <= 0) {
			printf("  Send failed at datagram %d, errno=%d\n", (int)sent, sockerrno);
			success = false;
		} else {
			sent += (size_t)ret;
		}
	}

	for (size_t i = 0; success && i < count; ++i) {
		ssize_t len = recv(receiver, received, sizeof(received), MSG_TRUNC);
		if (len != (ssize_t)sizes[i] || !is_filled_with(received, sizes[i], (char)(i + 1))) {
			printf("  Datagram %d: received size %d, expected %d\n", (int)i, (int)len,
			       (int)sizes[i]);
			success = false;
		}
	}

	if (sender != INVALID_SOCKET)
		closesocket(sender);
	if (receiver != INVALID_SOCKET)
		closesocket(receiver);
	return success;
}

static bool send_and_check_boundaries_on_both_families(const size_t *sizes, size_t count) {
	return send_and_check_boundaries(AF_INET, 0, sizes, count) &&
	       send_and_check_boundaries(AF_INET6, 0, sizes, count);
}

static bool check_run_with_shorter_last_datagram(void) {
	const size_t sizes[] = {1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 400};
	return send_and_check_boundaries_on_both_families(sizes, sizeof(sizes) / sizeof(sizes[0]));
}

static bool check_runs_ended_by_larger_datagram(void) {
	const size_t sizes[] = {800, 800, 800, 800, 1000, 1000, 1000, 1000, 1200, 600};
	return send_and_check_boundaries_on_both_families(sizes, sizeof(sizes) / sizeof(sizes[0]));
}

static bool check_runs_ended_by_empty_datagram(void) {
	const size_t sizes[] = {500, 500, 500, 0, 500, 500, 500};
	return send_and_check_boundaries_on_both_families(sizes, sizeof(sizes) / sizeof(sizes[0]));
}

static bool check_run_longer_than_segment_limit(void) {
	enum { DATAGRAM_COUNT = 100, DATAGRAM_SIZE = 500 };
	size_t sizes[DATAGRAM_COUNT];
	for (size_t i = 0; i < DATAGRAM_COUNT; ++i)
		sizes[i] = DATAGRAM_SIZE;
	return send_and_check_boundaries_on_both_families(sizes, DATAGRAM_COUNT);
}

static bool check_run_larger_than_total_size_limit(void) {
	enum { DATAGRAM_COUNT = 60, DATAGRAM_SIZE = 1200 };
	size_t sizes[DATAGRAM_COUNT];
	for (size_t i = 0; i < DATAGRAM_COUNT; ++i)
		sizes[i] = DATAGRAM_SIZE;
	return send_and_check_boundaries_on_both_families(sizes, DATAGRAM_COUNT);
}

static bool check_run_within_path_mtu(void) {
	enum { DATAGRAM_COUNT = 20, DATAGRAM_SIZE = 1200 };
	size_t sizes[DATAGRAM_COUNT];
	for (size_t i = 0; i < DATAGRAM_COUNT; ++i)
		sizes[i] = DATAGRAM_SIZE;
	return send_and_check_boundaries(AF_INET6, IPV6_MINIMUM_MTU, sizes, DATAGRAM_COUNT);
}

static bool check_run_exceeding_path_mtu_fails_as_single_sends(void) {
	enum { DATAGRAM_COUNT = 5, DATAGRAM_SIZE = 1300 };
	static char data[DATAGRAM_SIZE];
	juice_datagram_t datagrams[DATAGRAM_COUNT];
	for (size_t i = 0; i < DATAGRAM_COUNT; ++i) {
		datagrams[i].data = data;
		datagrams[i].size = DATAGRAM_SIZE;
		datagrams[i].ds = 0;
	}

	addr_record_t dst;
	socket_t receiver = create_loopback_receiver(AF_INET6, &dst);
	socket_t sender = create_sender(IPV6_MINIMUM_MTU);
	bool success = receiver != INVALID_SOCKET && sender != INVALID_SOCKET;
	if (success) {
		int current_socket_ds = 0;
		int ret = udp_sendto_batch(sender, AF_UNSPEC, datagrams, DATAGRAM_COUNT, &dst,
		                           &current_socket_ds);
		int error = sockerrno;
		if (ret >= 0 || error != EMSGSIZE) {
			printf("  Send returned %d with errno=%d, expected -1 with EMSGSIZE\n", ret, error);
			success = false;
		}
	}

	if (sender != INVALID_SOCKET)
		closesocket(sender);
	if (receiver != INVALID_SOCKET)
		closesocket(receiver);
	return success;
}

typedef struct segmentation_check {
	const char *name;
	bool (*run)(void);
} segmentation_check_t;

int test_batch_segmentation(void) {
	const segmentation_check_t checks[] = {
	    {"run with a shorter last datagram", check_run_with_shorter_last_datagram},
	    {"runs ended by a larger datagram", check_runs_ended_by_larger_datagram},
	    {"runs ended by an empty datagram", check_runs_ended_by_empty_datagram},
	    {"run longer than the segment limit", check_run_longer_than_segment_limit},
	    {"run larger than the total size limit", check_run_larger_than_total_size_limit},
	    {"run within the path MTU", check_run_within_path_mtu},
	    {"run exceeding the path MTU fails as single sends",
	     check_run_exceeding_path_mtu_fails_as_single_sends},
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

int test_batch_segmentation(void) {
	printf("  Skipped: UDP Generic Segmentation Offload is Linux-specific\n");
	return 0;
}

#endif
