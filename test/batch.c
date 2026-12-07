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
static void sleep_ms(unsigned int ms) { usleep(ms * 1000); }
static pthread_mutex_t recv_lock = PTHREAD_MUTEX_INITIALIZER;
static void lock_init(void) {}
static void lock_destroy(void) {}
static void lock(void) { pthread_mutex_lock(&recv_lock); }
static void unlock(void) { pthread_mutex_unlock(&recv_lock); }
#endif

#define DS_EXPEDITED_FORWARDING (46 << 2)
#define DS_ASSURED_FORWARDING_41 (34 << 2)
#define DS_ASSURED_FORWARDING_42 (36 << 2)

#define BATCH_TURN_PORT 3479
#define BATCH_TURN_USERNAME "batch_test"
#define BATCH_TURN_PASSWORD "51837264098351"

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
	juice_concurrency_mode_t sender_mode;
	juice_concurrency_mode_t receiver_mode;
	uint16_t sender_port;
	uint16_t receiver_port;
	candidate_filter_t filter;
} batch_scenario_t;

typedef struct record {
	size_t size;
	char data[MAX_DATAGRAM_SIZE];
} record_t;

static juice_agent_t *sender;
static juice_agent_t *receiver;
static candidate_filter_t filter;
static size_t max_datagram_size;

static record_t *received;    // written by the receiving agent thread
static size_t received_count; // protected by recv_lock
static bool received_overflow;
static size_t expected_count; // number of datagrams sent so far, only used by the main thread

static void on_sender_candidate(juice_agent_t *agent, const char *sdp, void *user_ptr);
static void on_receiver_candidate(juice_agent_t *agent, const char *sdp, void *user_ptr);
static void on_sender_gathering_done(juice_agent_t *agent, void *user_ptr);
static void on_receiver_gathering_done(juice_agent_t *agent, void *user_ptr);
static void on_receiver_recv(juice_agent_t *agent, const char *data, size_t size, void *user_ptr);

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
		int ret = juice_send_batch(sender, datagrams + sent, count - sent);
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
	bool success = juice_send(sender, data, size) == JUICE_ERR_SUCCESS;
	free(data);
	if (!success) {
		printf("juice_send failed\n");
		return false;
	}
	++expected_count;
	return check_received(first, &size, 1);
}

static void reset_received(void) {
	lock();
	received_count = 0;
	received_overflow = false;
	unlock();
	expected_count = 0;
}

static bool check_empty_batch(void) {
	reset_received();
	juice_datagram_t empty = {NULL, 0, 0};
	return juice_send_batch(sender, NULL, 0) == 0 && juice_send_batch(sender, &empty, 0) == 0;
}

static bool check_single_datagram_batch(void) {
	reset_received();
	const size_t sizes[] = {100};
	return send_and_check(sizes, NULL, 1);
}

static bool check_batch_of_various_sizes(void) {
	reset_received();
	const size_t sizes[] = {1, 64, 200, 512, 800, 1000, 1200, 1399, 1500, 2048};
	return send_and_check(sizes, NULL, sizeof(sizes) / sizeof(sizes[0]));
}

static bool check_batch_of_same_size_with_shorter_last(void) {
	reset_received();
	// Spans several send offload runs, which are limited to 64 datagrams
	enum { SAME_SIZE_COUNT = 150, SAME_SIZE = 1000, SHORTER_LAST_SIZE = 500 };
	size_t sizes[SAME_SIZE_COUNT + 1];
	for (size_t i = 0; i < SAME_SIZE_COUNT; ++i)
		sizes[i] = SAME_SIZE;
	sizes[SAME_SIZE_COUNT] = SHORTER_LAST_SIZE;
	return send_and_check(sizes, NULL, SAME_SIZE_COUNT + 1);
}

static bool check_batch_with_alternating_size_runs(void) {
	reset_received();
	enum { RUN_COUNT = 14, RUN_LENGTH = 7, LARGE_SIZE = 1200, SMALL_SIZE = 300 };
	size_t sizes[RUN_COUNT * RUN_LENGTH];
	for (size_t run = 0; run < RUN_COUNT; ++run)
		for (size_t i = 0; i < RUN_LENGTH; ++i)
			sizes[run * RUN_LENGTH + i] = run % 2 == 0 ? LARGE_SIZE : SMALL_SIZE + i;
	return send_and_check(sizes, NULL, RUN_COUNT * RUN_LENGTH);
}

static bool check_batch_of_maximum_size_datagrams(void) {
	reset_received();
	enum { DATAGRAM_COUNT = 15 };
	size_t sizes[DATAGRAM_COUNT];
	for (size_t i = 0; i < DATAGRAM_COUNT; ++i)
		sizes[i] = max_datagram_size;
	return send_and_check(sizes, NULL, DATAGRAM_COUNT);
}

static bool check_batch_with_same_differentiated_services(void) {
	reset_received();
	enum { DATAGRAM_COUNT = 20, DATAGRAM_SIZE = 800 };
	size_t sizes[DATAGRAM_COUNT];
	int dss[DATAGRAM_COUNT];
	for (size_t i = 0; i < DATAGRAM_COUNT; ++i) {
		sizes[i] = DATAGRAM_SIZE;
		dss[i] = DS_EXPEDITED_FORWARDING;
	}
	return send_and_check(sizes, dss, DATAGRAM_COUNT);
}

static bool check_batch_with_mixed_differentiated_services(void) {
	reset_received();
	const int ds_values[] = {DS_EXPEDITED_FORWARDING, DS_ASSURED_FORWARDING_41,
	                         DS_ASSURED_FORWARDING_42, 0};
	enum { DS_VALUE_COUNT = 4, GROUP_COUNT = 12, DATAGRAMS_PER_GROUP = 3, DATAGRAM_SIZE = 800 };
	size_t sizes[GROUP_COUNT * DATAGRAMS_PER_GROUP];
	int dss[GROUP_COUNT * DATAGRAMS_PER_GROUP];
	for (size_t group = 0; group < GROUP_COUNT; ++group) {
		for (size_t i = 0; i < DATAGRAMS_PER_GROUP; ++i) {
			sizes[group * DATAGRAMS_PER_GROUP + i] = DATAGRAM_SIZE;
			dss[group * DATAGRAMS_PER_GROUP + i] = ds_values[group % DS_VALUE_COUNT];
		}
	}
	return send_and_check(sizes, dss, GROUP_COUNT * DATAGRAMS_PER_GROUP);
}

static bool check_batch_between_single_sends(void) {
	reset_received();
	const size_t single_size = 40;
	const size_t batch_sizes[] = {50, 60, 70};
	return send_single_and_check(single_size) &&
	       send_and_check(batch_sizes, NULL, sizeof(batch_sizes) / sizeof(batch_sizes[0])) &&
	       send_single_and_check(single_size);
}

static bool check_invalid_arguments(void) {
	const char data[] = "data";
	juice_datagram_t empty = {NULL, 0, 0};
	juice_datagram_t null_data = {NULL, 10, 0};
	juice_datagram_t negative_ds = {data, sizeof(data), -1};
	juice_datagram_t oversized_ds = {data, sizeof(data), 0x100};
	return juice_send_batch(NULL, &empty, 1) == JUICE_ERR_INVALID &&
	       juice_send_batch(sender, NULL, 1) == JUICE_ERR_INVALID &&
	       juice_send_batch(sender, &null_data, 1) == JUICE_ERR_INVALID &&
	       juice_send_batch(sender, &negative_ds, 1) == JUICE_ERR_INVALID &&
	       juice_send_batch(sender, &oversized_ds, 1) == JUICE_ERR_INVALID;
}

typedef struct batch_check {
	const char *name;
	bool (*run)(void);
} batch_check_t;

static bool run_checks(void) {
	const batch_check_t checks[] = {
	    {"empty batch", check_empty_batch},
	    {"single datagram batch", check_single_datagram_batch},
	    {"batch of various sizes", check_batch_of_various_sizes},
	    {"batch of same size with a shorter last datagram",
	     check_batch_of_same_size_with_shorter_last},
	    {"batch with alternating size runs", check_batch_with_alternating_size_runs},
	    {"batch of maximum size datagrams", check_batch_of_maximum_size_datagrams},
	    {"batch with same Differentiated Services",
	     check_batch_with_same_differentiated_services},
	    {"batch with mixed Differentiated Services",
	     check_batch_with_mixed_differentiated_services},
	    {"batch between single sends", check_batch_between_single_sends},
	    {"invalid arguments", check_invalid_arguments},
	};

	for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); ++i) {
		printf("  Checking %s\n", checks[i].name);
		fflush(stdout);
		if (!checks[i].run()) {
			printf("  Failed: %s\n", checks[i].name);
			return false;
		}
	}
	return true;
}

static bool wait_completed(unsigned int timeout_ms) {
	for (unsigned int t = 0; t < timeout_ms; t += 100) {
		juice_state_t sender_state = juice_get_state(sender);
		juice_state_t receiver_state = juice_get_state(receiver);
		if (sender_state == JUICE_STATE_FAILED || receiver_state == JUICE_STATE_FAILED)
			return false;
		if (sender_state == JUICE_STATE_COMPLETED && receiver_state == JUICE_STATE_COMPLETED)
			return true;
		sleep_ms(100);
	}
	return false;
}

static int run_scenario(const batch_scenario_t *scenario) {
	printf("Batch scenario: %s\n", scenario->name);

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

	juice_config_t sender_config;
	memset(&sender_config, 0, sizeof(sender_config));
	sender_config.concurrency_mode = scenario->sender_mode;
	sender_config.local_port_range_begin = scenario->sender_port;
	sender_config.local_port_range_end = scenario->sender_port;
	sender_config.cb_candidate = on_sender_candidate;
	sender_config.cb_gathering_done = on_sender_gathering_done;
	if (turn) {
		sender_config.bind_address = "127.0.0.1";
		sender_config.turn_servers = &turn_server;
		sender_config.turn_servers_count = 1;
	}
	sender = juice_create(&sender_config);

	juice_config_t receiver_config;
	memset(&receiver_config, 0, sizeof(receiver_config));
	receiver_config.concurrency_mode = scenario->receiver_mode;
	receiver_config.local_port_range_begin = scenario->receiver_port;
	receiver_config.local_port_range_end = scenario->receiver_port;
	receiver_config.cb_candidate = on_receiver_candidate;
	receiver_config.cb_gathering_done = on_receiver_gathering_done;
	receiver_config.cb_recv = on_receiver_recv;
	if (turn) {
		receiver_config.turn_servers = &turn_server;
		receiver_config.turn_servers_count = 1;
	}
	receiver = juice_create(&receiver_config);

	bool success = sender && receiver;
	if (success) {
		char sender_sdp[JUICE_MAX_SDP_STRING_LEN];
		juice_get_local_description(sender, sender_sdp, JUICE_MAX_SDP_STRING_LEN);
		juice_set_remote_description(receiver, sender_sdp);

		char receiver_sdp[JUICE_MAX_SDP_STRING_LEN];
		juice_get_local_description(receiver, receiver_sdp, JUICE_MAX_SDP_STRING_LEN);
		juice_set_remote_description(sender, receiver_sdp);

		juice_gather_candidates(sender);
		juice_gather_candidates(receiver);

		success = wait_completed(15000);
		if (!success)
			printf("Connection failed\n");
	}

	if (success) {
		char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
		char remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
		if (juice_get_selected_candidates(sender, local, JUICE_MAX_CANDIDATE_SDP_STRING_LEN, remote,
		                                  JUICE_MAX_CANDIDATE_SDP_STRING_LEN) == 0) {
			printf("Sender local candidate:  %s\n", local);
			printf("Sender remote candidate: %s\n", remote);
			if (turn && !strstr(local, "typ relay"))
				success = false;
		} else {
			success = false;
		}
	}

	if (success) {
		max_datagram_size = turn ? MAX_RELAYED_DATAGRAM_SIZE : MAX_DATAGRAM_SIZE;
		success = run_checks();
	}

	juice_destroy(sender);
	juice_destroy(receiver);
	sender = receiver = NULL;

	if (server)
		juice_server_destroy(server);

	printf("%s\n", success ? "Success" : "Failure");
	return success ? 0 : -1;
}

static bool check_batch_while_not_connected(void) {
	juice_config_t config;
	memset(&config, 0, sizeof(config));
	juice_agent_t *agent = juice_create(&config);
	juice_datagram_t datagram = {"test", 4, 0};
	bool failed = juice_send_batch(agent, &datagram, 1) == JUICE_ERR_FAILED;
	juice_destroy(agent);
	if (!failed) {
		printf("Sending while not connected did not fail\n");
		return false;
	}
	return true;
}

int test_batch(void) {
	juice_set_log_level(JUICE_LOG_LEVEL_WARN);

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

	if (!check_batch_while_not_connected())
		ret = -1;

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

static void on_sender_candidate(juice_agent_t *agent, const char *sdp, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	if (!accept_candidate(sdp))
		return;

	juice_add_remote_candidate(receiver, sdp);
}

static void on_receiver_candidate(juice_agent_t *agent, const char *sdp, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	if (!accept_candidate(sdp))
		return;

	juice_add_remote_candidate(sender, sdp);
}

static void on_sender_gathering_done(juice_agent_t *agent, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	juice_set_remote_gathering_done(receiver);
}

static void on_receiver_gathering_done(juice_agent_t *agent, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	juice_set_remote_gathering_done(sender);
}

static void on_receiver_recv(juice_agent_t *agent, const char *data, size_t size, void *user_ptr) {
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
