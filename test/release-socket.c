/**
 * Copyright (c) 2026
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "juice/juice.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET test_socket_t;
#define TEST_INVALID_SOCKET INVALID_SOCKET
#define test_close closesocket
static void test_sleep_ms(unsigned int ms) { Sleep(ms); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int test_socket_t;
#define TEST_INVALID_SOCKET (-1)
#define test_close close
static void test_sleep_ms(unsigned int ms) { usleep(ms * 1000); }
#endif

#define BIND_ADDRESS "127.0.0.1"

// Returns the port of the host candidate of the agent, or 0
static int get_host_port(juice_agent_t *agent) {
	char key[] = BIND_ADDRESS " ";
	char sdp[JUICE_MAX_SDP_STRING_LEN];
	for (int i = 0; i < 50; ++i) {
		if (juice_get_local_description(agent, sdp, sizeof(sdp)) == 0) {
			const char *p = strstr(sdp, key);
			if (p)
				return atoi(p + strlen(key));
		}
		test_sleep_ms(100);
	}
	return 0;
}

static bool wait_readable(test_socket_t sock, int timeout_ms) {
	fd_set set;
	FD_ZERO(&set);
	FD_SET(sock, &set);
	struct timeval tv;
	tv.tv_sec = timeout_ms / 1000;
	tv.tv_usec = (timeout_ms % 1000) * 1000;
	return select((int)sock + 1, &set, NULL, NULL, &tv) > 0;
}

int test_release_socket() {
	int ret = -1;
	juice_agent_t *agent = NULL;
	juice_agent_t *other = NULL;
	test_socket_t released = TEST_INVALID_SOCKET;
	test_socket_t sender = TEST_INVALID_SOCKET;

	juice_config_t config;
	memset(&config, 0, sizeof(config));
	config.bind_address = BIND_ADDRESS;

	agent = juice_create(&config);
	// A second agent keeps the polling thread running while the first one is released
	other = juice_create(&config);
	if (!agent || !other) {
		fprintf(stderr, "Failed to create agents\n");
		goto cleanup;
	}

	uintptr_t sock = 0;
	if (juice_release_socket(NULL, &sock) != JUICE_ERR_INVALID ||
	    juice_release_socket(agent, NULL) != JUICE_ERR_INVALID) {
		fprintf(stderr, "Invalid arguments were not rejected\n");
		goto cleanup;
	}

	// Only the poll mode supports it, and a failure leaves the agent to be destroyed normally
	juice_config_t thread_config = config;
	thread_config.concurrency_mode = JUICE_CONCURRENCY_MODE_THREAD;
	juice_agent_t *threaded = juice_create(&thread_config);
	if (!threaded) {
		fprintf(stderr, "Failed to create agent in thread mode\n");
		goto cleanup;
	}
	int thread_ret = juice_release_socket(threaded, &sock);
	juice_destroy(threaded);
	if (thread_ret != JUICE_ERR_NOT_AVAIL) {
		fprintf(stderr, "Releasing in thread mode returned %d\n", thread_ret);
		goto cleanup;
	}

	juice_gather_candidates(agent);
	juice_gather_candidates(other);

	int port = get_host_port(agent);
	if (port == 0) {
		fprintf(stderr, "No host candidate\n");
		goto cleanup;
	}

	if (juice_release_socket(agent, &sock) != JUICE_ERR_SUCCESS) {
		fprintf(stderr, "Failed to release socket\n");
		goto cleanup;
	}
	agent = NULL; // destroyed by juice_release_socket
	released = (test_socket_t)sock;

	// It is bound to the same port
	struct sockaddr_storage bound;
	socklen_t bound_len = sizeof(bound);
	if (getsockname(released, (struct sockaddr *)&bound, &bound_len) != 0 ||
	    bound.ss_family != AF_INET ||
	    ntohs(((struct sockaddr_in *)&bound)->sin_port) != (uint16_t)port) {
		fprintf(stderr, "Released socket is not bound to port %d\n", port);
		goto cleanup;
	}

	// It is still open, and the polling thread does not read from it anymore
	sender = socket(AF_INET, SOCK_DGRAM, 0);
	if (sender == TEST_INVALID_SOCKET) {
		fprintf(stderr, "Failed to create sender socket\n");
		goto cleanup;
	}
	struct sockaddr_in dst;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons((uint16_t)port);
	dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	const char message[] = "after release";
	if (sendto(sender, message, sizeof(message), 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
		fprintf(stderr, "Failed to send to released socket\n");
		goto cleanup;
	}
	if (!wait_readable(released, 2000)) {
		fprintf(stderr, "Datagram did not reach the released socket\n");
		goto cleanup;
	}
	char buffer[64];
	int len = (int)recvfrom(released, buffer, sizeof(buffer), 0, NULL, NULL);
	if (len != (int)sizeof(message) || memcmp(buffer, message, sizeof(message)) != 0) {
		fprintf(stderr, "Unexpected datagram on released socket\n");
		goto cleanup;
	}

	ret = 0;

cleanup:
	if (sender != TEST_INVALID_SOCKET)
		test_close(sender);
	if (released != TEST_INVALID_SOCKET)
		test_close(released);
	if (agent)
		juice_destroy(agent);
	if (other)
		juice_destroy(other);

	if (ret == 0)
		printf("Success\n");
	else
		printf("Failure\n");
	return ret;
}
