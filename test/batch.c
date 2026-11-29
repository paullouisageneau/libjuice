/**
 * Copyright (c) 2026 Nemirtingas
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
#include <windows.h>
static void sleep_ms(unsigned int ms) { Sleep(ms); }
static CRITICAL_SECTION recv_lock;
static void lock_init(void) { InitializeCriticalSection(&recv_lock); }
static void lock_destroy(void) { DeleteCriticalSection(&recv_lock); }
static void lock(void) { EnterCriticalSection(&recv_lock); }
static void unlock(void) { LeaveCriticalSection(&recv_lock); }
#else
#include <pthread.h>
#include <unistd.h>
#ifdef __linux__
#include "udp.h" // to check the Differentiated Services field on the wire
#endif
static void sleep_ms(unsigned int ms) { usleep(ms * 1000); }
static pthread_mutex_t recv_lock = PTHREAD_MUTEX_INITIALIZER;
static void lock_init(void) {}
static void lock_destroy(void) {}
static void lock(void) { pthread_mutex_lock(&recv_lock); }
static void unlock(void) { pthread_mutex_unlock(&recv_lock); }
#endif

#define BATCH_TURN_PORT 3479
#define BATCH_TURN_USERNAME "batch_test"
#define BATCH_TURN_PASSWORD "51837264098351"

// Larger than the internal batch limit to test chunking
#define MAX_RECORDS 512
// Receive buffers of agents and server are 4096 bytes
#define MAX_DATAGRAM_SIZE 4096
// The local TURN server fails to relay datagrams larger than about 4 KiB minus headers,
// with single sends as well
#define MAX_RELAYED_DATAGRAM_SIZE 4000

typedef enum candidate_filter {
	FILTER_NONE = 0,
	FILTER_IPV4, // IPv4 candidates only, to test IPv4-mapped addresses on dual-stack sockets
	FILTER_RELAY // relayed candidates only
} candidate_filter_t;

typedef struct batch_scenario {
	const char *name;
	juice_concurrency_mode_t mode1; // sender
	juice_concurrency_mode_t mode2; // receiver
	uint16_t port1;
	uint16_t port2;
	candidate_filter_t filter;
} batch_scenario_t;

typedef struct record {
	size_t size;
	char data[MAX_DATAGRAM_SIZE];
} record_t;

static juice_agent_t *agent1;
static juice_agent_t *agent2;
static candidate_filter_t filter;

static record_t *received;    // written by the receiving agent thread
static size_t received_count; // protected by recv_lock
static bool received_overflow;
static size_t expected_count; // number of datagrams sent so far, only used by the main thread

static void on_candidate1(juice_agent_t *agent, const char *sdp, void *user_ptr);
static void on_candidate2(juice_agent_t *agent, const char *sdp, void *user_ptr);
static void on_gathering_done1(juice_agent_t *agent, void *user_ptr);
static void on_gathering_done2(juice_agent_t *agent, void *user_ptr);
static void on_recv2(juice_agent_t *agent, const char *data, size_t size, void *user_ptr);

// Deterministic content for the datagram with sequence number seq
static void fill_datagram(char *data, size_t size, size_t seq) {
	for (size_t i = 0; i < size; ++i)
		data[i] = (char)((seq * 131 + i * 7 + (i >> 8)) & 0xFF);
}

static bool wait_received(size_t count, unsigned int timeout_ms) {
	for (unsigned int t = 0; t < timeout_ms; t += 10) {
		lock();
		size_t current = received_count;
		unlock();
		if (current >= count)
			return true;
		sleep_ms(10);
	}
	return false;
}

// Check that the datagrams with sequence numbers [first, first + count) arrived intact and in order
static bool check_received(size_t first, const size_t *sizes, size_t count) {
	if (!wait_received(first + count, 5000)) {
		lock();
		printf("Timeout: received %d datagrams, expected %d\n", (int)received_count,
		       (int)(first + count));
		unlock();
		return false;
	}

	sleep_ms(50); // make sure no unexpected datagram arrives
	lock();
	bool success = !received_overflow && received_count == first + count;
	if (!success)
		printf("Received %d datagrams, expected %d\n", (int)received_count, (int)(first + count));

	char *expected = malloc(MAX_DATAGRAM_SIZE);
	for (size_t i = 0; success && i < count; ++i) {
		const record_t *r = received + first + i;
		fill_datagram(expected, sizes[i], first + i);
		if (r->size != sizes[i] || memcmp(r->data, expected, sizes[i]) != 0) {
			printf("Datagram %d mismatch: received size %d, expected size %d\n", (int)(first + i),
			       (int)r->size, (int)sizes[i]);
			success = false;
		}
	}
	free(expected);
	unlock();
	return success;
}

// Send a batch of datagrams with the given sizes and Differentiated Services fields (all zero if
// dss is NULL), retrying on partial sends, and check reception
static bool send_and_check(const size_t *sizes, const int *dss, size_t count) {
	juice_datagram_t *datagrams = calloc(count, sizeof(juice_datagram_t));
	char *storage = malloc(count * MAX_DATAGRAM_SIZE);
	if (!datagrams || !storage) {
		free(datagrams);
		free(storage);
		return false;
	}

	size_t first = expected_count;
	for (size_t i = 0; i < count; ++i) {
		char *data = storage + i * MAX_DATAGRAM_SIZE;
		fill_datagram(data, sizes[i], first + i);
		datagrams[i].data = data;
		datagrams[i].size = sizes[i];
		datagrams[i].ds = dss ? dss[i] : 0;
	}

	bool success = true;
	size_t sent = 0;
	int retries = 0;
	while (sent < count) {
		int ret = juice_send_batch(agent1, datagrams + sent, count - sent);
		if (ret == JUICE_ERR_AGAIN && ++retries < 100) {
			sleep_ms(10);
			continue;
		}
		if (ret <= 0 || (size_t)ret > count - sent) {
			printf("juice_send_batch failed, ret=%d\n", ret);
			success = false;
			break;
		}
		sent += (size_t)ret;
	}

	expected_count += sent;
	if (success)
		success = check_received(first, sizes, count);

	free(datagrams);
	free(storage);
	return success;
}

static bool send_single_and_check(size_t size) {
	char *data = malloc(size);
	size_t first = expected_count;
	fill_datagram(data, size, first);
	bool success = juice_send(agent1, data, size) == JUICE_ERR_SUCCESS;
	free(data);
	if (!success) {
		printf("juice_send failed\n");
		return false;
	}
	++expected_count;
	return check_received(first, &size, 1);
}

static bool run_checks(size_t max_size) {
	size_t sizes[MAX_RECORDS];

	juice_datagram_t empty = {NULL, 0, 0};
	if (juice_send_batch(agent1, NULL, 0) != 0 || juice_send_batch(agent1, &empty, 0) != 0) {
		printf("Empty batch failed\n");
		return false;
	}

	sizes[0] = 100;
	if (!send_and_check(sizes, NULL, 1)) {
		printf("Single datagram batch failed\n");
		return false;
	}

	for (size_t i = 0; i < 10; ++i)
		sizes[i] = 1 + i * 133;
	if (!send_and_check(sizes, NULL, 10)) {
		printf("Batch with various sizes failed\n");
		return false;
	}

	for (size_t i = 0; i < 150; ++i)
		sizes[i] = 1000;
	sizes[150] = 500;
	if (!send_and_check(sizes, NULL, 151)) {
		printf("Large batch failed\n");
		return false;
	}

	for (size_t i = 0; i < 100; ++i)
		sizes[i] = (i / 7) % 2 == 0 ? 1200 : 300 + (i % 3);
	if (!send_and_check(sizes, NULL, 100)) {
		printf("Batch with runs of sizes failed\n");
		return false;
	}

	for (size_t i = 0; i < 15; ++i)
		sizes[i] = max_size;
	if (!send_and_check(sizes, NULL, 15)) {
		printf("Batch with maximum size datagrams failed\n");
		return false;
	}

	int dss[MAX_RECORDS];
	for (size_t i = 0; i < 20; ++i) {
		sizes[i] = 800;
		dss[i] = JUICE_DS(JUICE_DSCP_EF, JUICE_ECN_NOT_ECT);
	}
	if (!send_and_check(sizes, dss, 20)) {
		printf("Batch with Differentiated Services failed\n");
		return false;
	}

	const int ds_values[4] = {JUICE_DS(JUICE_DSCP_EF, JUICE_ECN_NOT_ECT),
	                          JUICE_DS(JUICE_DSCP_AF41, JUICE_ECN_NOT_ECT),
	                          JUICE_DS(JUICE_DSCP_AF42, JUICE_ECN_NOT_ECT), 0};
	for (size_t i = 0; i < 40; ++i) {
		sizes[i] = 800;
		dss[i] = ds_values[(i / 3) % 4];
	}
	if (!send_and_check(sizes, dss, 40)) {
		printf("Batch with different Differentiated Services failed\n");
		return false;
	}

	sizes[0] = 50;
	sizes[1] = 60;
	sizes[2] = 70;
	if (!send_single_and_check(42) || !send_and_check(sizes, NULL, 3) ||
	    !send_single_and_check(43)) {
		printf("Batch interleaved with single sends failed\n");
		return false;
	}

	juice_datagram_t invalid = {NULL, 10, 0};
	if (juice_send_batch(NULL, &empty, 1) != JUICE_ERR_INVALID ||
	    juice_send_batch(agent1, NULL, 1) != JUICE_ERR_INVALID ||
	    juice_send_batch(agent1, &invalid, 1) != JUICE_ERR_INVALID) {
		printf("Invalid arguments check failed\n");
		return false;
	}

	return true;
}

static bool wait_completed(unsigned int timeout_ms) {
	for (unsigned int t = 0; t < timeout_ms; t += 100) {
		juice_state_t state1 = juice_get_state(agent1);
		juice_state_t state2 = juice_get_state(agent2);
		if (state1 == JUICE_STATE_FAILED || state2 == JUICE_STATE_FAILED)
			return false;
		if (state1 == JUICE_STATE_COMPLETED && state2 == JUICE_STATE_COMPLETED)
			return true;
		sleep_ms(100);
	}
	return false;
}

static int run_scenario(const batch_scenario_t *scenario) {
	printf("Batch scenario: %s\n", scenario->name);

	received_count = 0;
	received_overflow = false;
	expected_count = 0;
	filter = scenario->filter;
	bool turn = scenario->filter == FILTER_RELAY;

	// To make sure the sender uses its relayed candidate, it is bound to IPv4 localhost while
	// relayed addresses are on IPv6 localhost. Otherwise, as TURN permissions only consider IP
	// addresses, the sender could reach the relayed candidate of the receiver directly.
	juice_server_t *server = NULL;
	juice_turn_server_t turn_server;
	memset(&turn_server, 0, sizeof(turn_server));
	if (turn) {
#ifndef NO_SERVER
		juice_server_credentials_t credentials;
		memset(&credentials, 0, sizeof(credentials));
		credentials.username = BATCH_TURN_USERNAME;
		credentials.password = BATCH_TURN_PASSWORD;

		juice_server_config_t server_config;
		memset(&server_config, 0, sizeof(server_config));
		server_config.port = BATCH_TURN_PORT;
		server_config.credentials = &credentials;
		server_config.credentials_count = 1;
		server_config.max_allocations = 10;
		server_config.realm = "Juice batch test";
		server_config.external_address = "::1";
		server = juice_server_create(&server_config);
		if (!server) {
			printf("Server creation failed\n");
			return -1;
		}

		turn_server.host = "127.0.0.1";
		turn_server.port = BATCH_TURN_PORT;
		turn_server.username = BATCH_TURN_USERNAME;
		turn_server.password = BATCH_TURN_PASSWORD;
#else
		printf("Skipped, no server support\n");
		return 0;
#endif
	}

	juice_config_t config1;
	memset(&config1, 0, sizeof(config1));
	config1.concurrency_mode = scenario->mode1;
	config1.local_port_range_begin = scenario->port1;
	config1.local_port_range_end = scenario->port1;
	config1.cb_candidate = on_candidate1;
	config1.cb_gathering_done = on_gathering_done1;
	if (turn) {
		config1.bind_address = "127.0.0.1";
		config1.turn_servers = &turn_server;
		config1.turn_servers_count = 1;
	}
	agent1 = juice_create(&config1);

	juice_config_t config2;
	memset(&config2, 0, sizeof(config2));
	config2.concurrency_mode = scenario->mode2;
	config2.local_port_range_begin = scenario->port2;
	config2.local_port_range_end = scenario->port2;
	config2.cb_candidate = on_candidate2;
	config2.cb_gathering_done = on_gathering_done2;
	config2.cb_recv = on_recv2;
	if (turn) {
		config2.turn_servers = &turn_server;
		config2.turn_servers_count = 1;
	}
	agent2 = juice_create(&config2);

	bool success = agent1 && agent2;
	if (success) {
		char sdp1[JUICE_MAX_SDP_STRING_LEN];
		juice_get_local_description(agent1, sdp1, JUICE_MAX_SDP_STRING_LEN);
		juice_set_remote_description(agent2, sdp1);

		char sdp2[JUICE_MAX_SDP_STRING_LEN];
		juice_get_local_description(agent2, sdp2, JUICE_MAX_SDP_STRING_LEN);
		juice_set_remote_description(agent1, sdp2);

		juice_gather_candidates(agent1);
		juice_gather_candidates(agent2);

		success = wait_completed(15000);
		if (!success)
			printf("Connection failed\n");
	}

	if (success) {
		char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
		char remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
		if (juice_get_selected_candidates(agent1, local, JUICE_MAX_CANDIDATE_SDP_STRING_LEN, remote,
		                                  JUICE_MAX_CANDIDATE_SDP_STRING_LEN) == 0) {
			printf("Local candidate  1: %s\n", local);
			printf("Remote candidate 1: %s\n", remote);
			if (turn && !strstr(local, "typ relay"))
				success = false; // must be relayed
		} else {
			success = false;
		}
	}

	if (success)
		success = run_checks(turn ? MAX_RELAYED_DATAGRAM_SIZE : MAX_DATAGRAM_SIZE);

	juice_destroy(agent1);
	juice_destroy(agent2);
	agent1 = agent2 = NULL;

	if (server)
		juice_server_destroy(server);

	printf("%s\n", success ? "Success" : "Failure");
	return success ? 0 : -1;
}

#ifdef __linux__
#define WIRE_MAX_DATAGRAMS 160
#define WIRE_MAX_DATAGRAM_SIZE 4000

typedef struct wire_test {
	int recv_sock;
	socket_t sock;
	addr_record_t dst;
	size_t sizes[WIRE_MAX_DATAGRAMS];
	int dss[WIRE_MAX_DATAGRAMS];
	juice_datagram_t datagrams[WIRE_MAX_DATAGRAMS];
	char data[WIRE_MAX_DATAGRAMS][WIRE_MAX_DATAGRAM_SIZE];
	char buffer[WIRE_MAX_DATAGRAM_SIZE + 1];
} wire_test_t;

// Receive a datagram on the wire, returns its size and sets ds to its Differentiated Services field
static int wire_recv(wire_test_t *test, int *ds) {
	struct iovec iov = {test->buffer, sizeof(test->buffer)};
	char control[64];
	struct msghdr msg;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control;
	msg.msg_controllen = sizeof(control);
	int len = (int)recvmsg(test->recv_sock, &msg, 0);
	if (len < 0)
		return -1;

	*ds = -1;
	for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_TOS)
			*ds = *(unsigned char *)CMSG_DATA(cmsg);
		else if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_TCLASS)
			memcpy(ds, CMSG_DATA(cmsg), sizeof(int));
	}
	return len;
}

// Send count datagrams with the sizes and Differentiated Services fields set in test, and check
// that each one arrives as a separate datagram with the right size, content and field
static bool wire_send_and_check(wire_test_t *test, size_t count) {
	for (size_t i = 0; i < count; ++i) {
		fill_datagram(test->data[i], test->sizes[i], i);
		test->datagrams[i].data = test->data[i];
		test->datagrams[i].size = test->sizes[i];
		test->datagrams[i].ds = test->dss[i];
	}

	int sock_ds = 0;
	size_t sent = 0;
	size_t received = 0;
	int retries = 0;
	while (sent < count) {
		// At most UDP_BATCH_MAX datagrams are sent per call
		int ret = udp_sendto_batch(test->sock, udp_get_family(test->sock), test->datagrams + sent,
		                           count - sent, &test->dst, &sock_ds);
		if (ret < 0 && errno == EAGAIN && ++retries < 100) {
			sleep_ms(10);
			continue;
		}
		if (ret <= 0 || (size_t)ret > count - sent) {
			printf("udp_sendto_batch failed, ret=%d, errno=%d\n", ret, errno);
			return false;
		}
		sent += (size_t)ret;

		// Receive the datagrams sent so far, so the receive buffer can not overflow
		for (; received < sent; ++received) {
			int ds;
			int len = wire_recv(test, &ds);
			if (len < 0) {
				printf("recvmsg failed for datagram %d, errno=%d\n", (int)received, errno);
				return false;
			}
			if ((size_t)len != test->sizes[received]) {
				printf("Datagram %d has size %d, expected %d\n", (int)received, len,
				       (int)test->sizes[received]);
				return false;
			}
			if (memcmp(test->buffer, test->data[received], (size_t)len) != 0) {
				printf("Datagram %d has unexpected content\n", (int)received);
				return false;
			}
			if (ds != test->dss[received]) {
				printf("Datagram %d has Differentiated Services field 0x%X, expected 0x%X\n",
				       (int)received, ds, test->dss[received]);
				return false;
			}
		}
	}

	char extra;
	if (recv(test->recv_sock, &extra, 1, MSG_DONTWAIT) >= 0) {
		printf("Unexpected extra datagram received\n");
		return false;
	}
	return true;
}

static bool wire_check_same(wire_test_t *test, size_t count, size_t size, int ds) {
	for (size_t i = 0; i < count; ++i) {
		test->sizes[i] = size;
		test->dss[i] = ds;
	}
	return wire_send_and_check(test, count);
}

static bool wire_run_checks(wire_test_t *test) {
	const int ef = JUICE_DS(JUICE_DSCP_EF, JUICE_ECN_NOT_ECT);
	const int af41 = JUICE_DS(JUICE_DSCP_AF41, JUICE_ECN_NOT_ECT);
	const int af42 = JUICE_DS(JUICE_DSCP_AF42, JUICE_ECN_NOT_ECT);
	const int af11_ect0 = JUICE_DS(JUICE_DSCP_AF11, JUICE_ECN_ECT0); // ECN bits must be kept

	const int dss[8] = {ef, 0, af41, af41, af42, 0, ef, af11_ect0};
	for (size_t i = 0; i < 8; ++i) {
		test->sizes[i] = 8;
		test->dss[i] = dss[i];
	}
	if (!wire_send_and_check(test, 8)) {
		printf("Differentiated Services per datagram failed\n");
		return false;
	}

	if (!wire_check_same(test, 20, 1000, ef)) {
		printf("Run of same-size datagrams failed\n");
		return false;
	}

	const struct {
		size_t size;
		int ds;
	} runs[] = {{1200, 0},    {1200, 0},    {1200, 0},    {1200, 0},    {1200, 0},    {1200, 0},
	            {1200, 0},    {300, 0},     {1200, af41}, {1200, af41}, {1200, af41}, {1200, af41},
	            {1200, af42}, {1200, af42}, {1000, 0},    {1000, 0},    {500, 0},     {500, 0},
	            {500, 0},     {0, 0},       {500, 0},     {600, 0},     {600, ef},    {600, ef},
	            {1, 0},       {1, 0},       {1, 0},       {2, 0}};
	const size_t runs_count = sizeof(runs) / sizeof(runs[0]);
	for (size_t i = 0; i < runs_count; ++i) {
		test->sizes[i] = runs[i].size;
		test->dss[i] = runs[i].ds;
	}
	if (!wire_send_and_check(test, runs_count)) {
		printf("Runs of datagrams failed\n");
		return false;
	}

	if (!wire_check_same(test, 64, 100, 0) || !wire_check_same(test, 64, 1200, af41) ||
	    !wire_check_same(test, 32, WIRE_MAX_DATAGRAM_SIZE, 0)) {
		printf("Long runs of datagrams failed\n");
		return false;
	}

	for (size_t i = 0; i < 150; ++i) {
		test->sizes[i] = 1200;
		test->dss[i] = ef;
	}
	test->sizes[150] = 700;
	test->dss[150] = ef;
	if (!wire_send_and_check(test, 151)) {
		printf("Many datagrams failed\n");
		return false;
	}

	return true;
}

// Check datagrams sent with udp_sendto_batch() on the wire, from a dual-stack socket to an IPv4,
// IPv4-mapped or IPv6 localhost receiver
static int test_batch_wire(int family, bool mapped) {
	wire_test_t *test = calloc(1, sizeof(wire_test_t));
	if (!test)
		return -1;

	test->recv_sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
	if (test->recv_sock < 0) {
		free(test);
		return -1;
	}

	const int enabled = 1;
	struct sockaddr_storage addr;
	memset(&addr, 0, sizeof(addr));
	socklen_t addrlen;
	if (family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)&addr;
		sin->sin_family = AF_INET;
		sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		addrlen = sizeof(*sin);
		setsockopt(test->recv_sock, IPPROTO_IP, IP_RECVTOS, &enabled, sizeof(enabled));
	} else {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&addr;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_addr = in6addr_loopback;
		addrlen = sizeof(*sin6);
		setsockopt(test->recv_sock, IPPROTO_IPV6, IPV6_RECVTCLASS, &enabled, sizeof(enabled));
	}

	const int rcvbuf = 1024 * 1024;
	setsockopt(test->recv_sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
	struct timeval timeout = {1, 0};
	setsockopt(test->recv_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

	udp_socket_config_t config;
	memset(&config, 0, sizeof(config));
	test->sock = INVALID_SOCKET;
	bool success = bind(test->recv_sock, (struct sockaddr *)&addr, addrlen) == 0 &&
	               getsockname(test->recv_sock, (struct sockaddr *)&addr, &addrlen) == 0 &&
	               (test->sock = udp_create_socket(&config)) != INVALID_SOCKET;

	if (success) {
		memcpy(&test->dst.addr, &addr, addrlen);
		test->dst.len = addrlen;
		test->dst.socktype = SOCK_DGRAM;
		if (mapped)
			addr_map_inet6_v4mapped(&test->dst.addr, &test->dst.len);

		success = wire_run_checks(test);
	}

	if (success && family == AF_INET6) {
		const int mtu = 1280;
		setsockopt(test->sock, IPPROTO_IPV6, IPV6_MTU, &mtu, sizeof(mtu));
		for (size_t i = 0; i < 4; ++i) {
			test->datagrams[i].data = test->data[i];
			test->datagrams[i].size = 1400;
			test->datagrams[i].ds = 0;
		}
		int sock_ds = 0;
		int ret = udp_sendto_batch(test->sock, AF_INET6, test->datagrams, 4, &test->dst, &sock_ds);
		if (ret >= 0 || errno != EMSGSIZE) {
			printf("Sending datagrams larger than the MTU returned %d, errno=%d\n", ret, errno);
			success = false;
		} else if (!wire_check_same(test, 20, 1000, 0)) {
			printf("Sending after datagrams larger than the MTU failed\n");
			success = false;
		}
	}

	if (test->sock != INVALID_SOCKET)
		closesocket(test->sock);
	close(test->recv_sock);
	free(test);
	return success ? 0 : -1;
}
#endif

int test_batch(void) {
	juice_set_log_level(JUICE_LOG_LEVEL_WARN);

#ifdef __linux__
	printf("Batch on the wire over IPv4\n");
	if (test_batch_wire(AF_INET, false) < 0) {
		printf("Failure\n");
		return -1;
	}
	printf("Batch on the wire over IPv4-mapped IPv6\n");
	if (test_batch_wire(AF_INET, true) < 0) {
		printf("Failure\n");
		return -1;
	}
	printf("Batch on the wire over IPv6\n");
	if (test_batch_wire(AF_INET6, false) < 0) {
		printf("Failure\n");
		return -1;
	}
#endif

	received = calloc(MAX_RECORDS, sizeof(record_t));
	if (!received)
		return -1;

	lock_init();

	const batch_scenario_t scenarios[] = {
	    {"poll to poll", JUICE_CONCURRENCY_MODE_POLL, JUICE_CONCURRENCY_MODE_POLL, 0, 0,
	     FILTER_NONE},
	    {"poll to poll over IPv4", JUICE_CONCURRENCY_MODE_POLL, JUICE_CONCURRENCY_MODE_POLL, 0, 0,
	     FILTER_IPV4},
	    {"thread to thread", JUICE_CONCURRENCY_MODE_THREAD, JUICE_CONCURRENCY_MODE_THREAD, 0, 0,
	     FILTER_NONE},
	    {"mux to poll", JUICE_CONCURRENCY_MODE_MUX, JUICE_CONCURRENCY_MODE_POLL, 60010, 0,
	     FILTER_NONE},
	    {"poll to mux", JUICE_CONCURRENCY_MODE_POLL, JUICE_CONCURRENCY_MODE_MUX, 0, 60011,
	     FILTER_NONE},
	    {"poll to poll via TURN", JUICE_CONCURRENCY_MODE_POLL, JUICE_CONCURRENCY_MODE_POLL, 0, 0,
	     FILTER_RELAY},
	    {"thread to poll via TURN", JUICE_CONCURRENCY_MODE_THREAD, JUICE_CONCURRENCY_MODE_POLL, 0,
	     0, FILTER_RELAY}, // TURN is not supported in mux mode
	};

	int ret = 0;
	for (size_t i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); ++i) {
		if (run_scenario(scenarios + i) < 0) {
			ret = -1;
			break;
		}
	}

	if (ret == 0) {
		juice_config_t config;
		memset(&config, 0, sizeof(config));
		juice_agent_t *agent = juice_create(&config);
		juice_datagram_t datagram = {"test", 4, 0};
		if (juice_send_batch(agent, &datagram, 1) != JUICE_ERR_FAILED) {
			printf("Sending while not connected did not fail\n");
			ret = -1;
		}
		juice_destroy(agent);
	}

	lock_destroy();
	free(received);
	received = NULL;
	return ret;
}

static bool accept_candidate(const char *sdp) {
	switch (filter) {
	case FILTER_IPV4: {
		// a=candidate:<foundation> <component> <transport> <priority> <address> <port> typ ...
		char address[64];
		if (sscanf(sdp, "a=candidate:%*s %*s %*s %*s %63s", address) != 1)
			return false;
		return strchr(address, ':') == NULL;
	}
	case FILTER_RELAY:
		return strstr(sdp, " typ relay") != NULL;
	default:
		return true;
	}
}

static void on_candidate1(juice_agent_t *agent, const char *sdp, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	if (!accept_candidate(sdp))
		return;

	juice_add_remote_candidate(agent2, sdp);
}

static void on_candidate2(juice_agent_t *agent, const char *sdp, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	if (!accept_candidate(sdp))
		return;

	juice_add_remote_candidate(agent1, sdp);
}

static void on_gathering_done1(juice_agent_t *agent, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	juice_set_remote_gathering_done(agent2);
}

static void on_gathering_done2(juice_agent_t *agent, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	juice_set_remote_gathering_done(agent1);
}

static void on_recv2(juice_agent_t *agent, const char *data, size_t size, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	lock();
	if (received_count < MAX_RECORDS && size <= MAX_DATAGRAM_SIZE) {
		record_t *r = received + received_count;
		r->size = size;
		memcpy(r->data, data, size);
		++received_count;
	} else {
		received_overflow = true;
	}
	unlock();
}
