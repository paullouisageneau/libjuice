/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "juice/juice.h"

#include <stdio.h>

int test_crc32(void);
int test_base64(void);
int test_stun(void);
int test_remote_description_early_stun(void);
int test_connectivity(void);
int test_thread(void);
int test_mux(void);
int test_batch(void);
int test_batch_diffserv(void);
int test_batch_segmentation(void);
int test_notrickle(void);
int test_gathering(void);
int test_turn(void);
int test_conflict(void);
int test_nomination_repeated(void);
int test_bind(void);
int test_ufrag(void);
int test_stun_unhandled(void);
int test_stun_unhandled_multiple(void);
int test_stun_unhandled_no_host(void);
int test_stun_unhandled_unhandle(void);
int test_tcp(void);
int test_tcp_bad_candidate(void);
int test_tcp_pending_connect(void);

#ifndef NO_SERVER
int test_server(void);
#endif

int main(int argc, char **argv) {
	juice_set_log_level(JUICE_LOG_LEVEL_WARN);

	printf("\nRunning CRC32 implementation test...\n");
	if (test_crc32()) {
		fprintf(stderr, "CRC32 implementation test failed\n");
		return -2;
	}

	printf("\nRunning base64 implementation test...\n");
	if (test_base64()) {
		fprintf(stderr, "base64 implementation test failed\n");
		return -2;
	}

	printf("\nRunning STUN parsing implementation test...\n");
	if (test_stun()) {
		fprintf(stderr, "STUN parsing implementation test failed\n");
		return -3;
	}

	printf("\nRunning candidates gathering test...\n");
	if (test_gathering()) {
		fprintf(stderr, "Candidates gathering test failed\n");
		return -1;
	}

	printf("\nRunning early STUN / late remote SDP test...\n");
	if (test_remote_description_early_stun()) {
		fprintf(stderr, "Early STUN / late remote SDP test failed\n");
		return -1;
	}

	printf("\nRunning connectivity test...\n");
	if (test_connectivity()) {
		fprintf(stderr, "Connectivity test failed\n");
		return -1;
	}

// Disabled as the Open Relay TURN server is unreliable
/*
	printf("\nRunning TURN connectivity test...\n");
	if (test_turn()) {
		fprintf(stderr, "TURN connectivity test failed\n");
		return -1;
	}
*/
	printf("\nRunning thread-mode connectivity test...\n");
	if (test_thread()) {
		fprintf(stderr, "Thread-mode connectivity test failed\n");
		return -1;
	}

	printf("\nRunning mux-mode connectivity test...\n");
	if (test_mux()) {
		fprintf(stderr, "Mux-mode connectivity test failed\n");
		return -1;
	}

	printf("\nRunning batched send test...\n");
	if (test_batch()) {
		fprintf(stderr, "Batched send test failed\n");
		return -1;
	}

	printf("\nRunning batched send Differentiated Services test...\n");
	if (test_batch_diffserv()) {
		fprintf(stderr, "Batched send Differentiated Services test failed\n");
		return -1;
	}

	printf("\nRunning batched send segmentation test...\n");
	if (test_batch_segmentation()) {
		fprintf(stderr, "Batched send segmentation test failed\n");
		return -1;
	}

	printf("\nRunning non-trickled connectivity test...\n");
	if (test_notrickle()) {
		fprintf(stderr, "Non-trickled connectivity test failed\n");
		return -1;
	}

	printf("\nRunning connectivity test with role conflict...\n");
	if (test_conflict()) {
		fprintf(stderr, "Connectivity test with role conflict failed\n");
		return -1;
	}

	printf("\nRunning repeated nomination test...\n");
	if (test_nomination_repeated()) {
		fprintf(stderr, "Repeated nomination test failed\n");
		return -1;
	}

	printf("\nRunning connectivity test with bind address...\n");
	if (test_bind()) {
		fprintf(stderr, "Connectivity test with bind address failed\n");
		return -1;
	}

	printf("\nRunning ufrag test...\n");
	if (test_ufrag()) {
		fprintf(stderr, "Ufrag test failed\n");
		return -1;
	}

	printf("\nRunning TCP test...\n");
	if (test_tcp()) {
		fprintf(stderr, "TCP test failed\n");
		return -2;
	}

	printf("\nRunning TCP Bad Candidate test...\n");
	if (test_tcp_bad_candidate()) {
		fprintf(stderr, "TCP bad candidate test failed\n");
		return -2;
	}

	printf("\nRunning TCP pending connection test...\n");
	if (test_tcp_pending_connect()) {
		fprintf(stderr, "TCP pending connection test failed\n");
		return -2;
	}


#ifndef _WIN32
	// windows fails to read STUN message from listen socket:
	// udp.c:196: Ignoring ECONNRESET returned by recvfrom
	printf("\nRunning unhandled STUN message test...\n");
	if (test_stun_unhandled()) {
		fprintf(stderr, "Unhandled STUN message test failed\n");
		return -1;
	}
	printf("\nRunning mutiple handler unhandled STUN message test...\n");
	if (test_stun_unhandled_multiple()) {
		fprintf(stderr, "Mutiple handler unhandled STUN message test failed\n");
		return -1;
	}
	printf("\nRunning unhandled, unhandled STUN message test...\n");
	if (test_stun_unhandled_unhandle()) {
		fprintf(stderr, "Unhandled, unhandled STUN message test failed\n");
		return -1;
	}
	printf("\nRunning no host unhandled STUN message test...\n");
	if (test_stun_unhandled_no_host()) {
		fprintf(stderr, "Mutiple no host unhandled STUN message test failed\n");
		return -1;
	}
#endif

#ifndef NO_SERVER
	printf("\nRunning server test...\n");
	if (test_server()) {
		fprintf(stderr, "Server test failed\n");
		return -1;
	}
#endif

	return 0;
}

