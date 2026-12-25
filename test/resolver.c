/** 
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "addr.h"
#include "ice.h"

#include <string.h>

int addr_resolver_cache_test(void);

static int check_records(const addr_record_t *records, int count, int socktype, uint16_t port) {
	int checked = count < 8 ? count : 8;
	for (int i = 0; i < checked; ++i) {
		if ((records[i].addr.ss_family != AF_INET && records[i].addr.ss_family != AF_INET6) ||
		    records[i].socktype != socktype ||
		    addr_get_port((const struct sockaddr *)&records[i].addr) != port)
			return -1;
	}
	return checked > 0 ? 0 : -1;
}

int test_resolver_cache(void) {
	addr_record_t records[8];
	int count = addr_resolve("127.0.0.1", "3479", SOCK_DGRAM, records, 8);
	if (count <= 0 || check_records(records, count, SOCK_DGRAM, 3479) < 0)
		return -1;

	count = addr_resolve("127.0.0.1", "3480", SOCK_DGRAM, records, 8);
	if (count <= 0 || check_records(records, count, SOCK_DGRAM, 3480) < 0)
		return -1;

	count = addr_resolve("127.0.0.1", "3479", SOCK_STREAM, records, 8);
	if (count <= 0 || check_records(records, count, SOCK_STREAM, 3479) < 0)
		return -1;

	count = addr_resolve("127.0.0.1", "3481", SOCK_DGRAM, records, 8);
	if (count <= 0 || records[0].addr.ss_family != AF_INET ||
	    addr_get_port((const struct sockaddr *)&records[0].addr) != 3481)
		return -1;

	count = addr_resolve("::1", "3482", SOCK_DGRAM, records, 8);
	if (count > 0 && (records[0].addr.ss_family != AF_INET6 ||
	                  addr_get_port((const struct sockaddr *)&records[0].addr) != 3482))
		return -1;
	if (count < 0 && !addr_is_numeric_hostname("::1"))
		return -1;


	count = addr_resolve("stun.l.google.com", "19302", SOCK_DGRAM, records, 8);
	if (count <= 0 || check_records(records, count, SOCK_DGRAM, 19302) < 0)
		return -1;

	count = addr_resolve("stun.l.google.com", "19302", SOCK_DGRAM, records, 8);
	if (count <= 0 || check_records(records, count, SOCK_DGRAM, 19302) < 0)
		return -1;

	ice_candidate_t candidate;
	memset(&candidate, 0, sizeof(candidate));
	strcpy(candidate.hostname, "127.0.0.1");
	strcpy(candidate.service, "3483");
	candidate.transport = ICE_CANDIDATE_TRANSPORT_UDP;
	if (ice_resolve_candidate(&candidate, ICE_RESOLVE_MODE_LOOKUP) < 0 ||
	    (candidate.resolved.addr.ss_family != AF_INET &&
	     candidate.resolved.addr.ss_family != AF_INET6) ||
	    candidate.resolved.socktype != SOCK_DGRAM ||
	    addr_get_port((const struct sockaddr *)&candidate.resolved.addr) != 3483)
		return -1;

	memset(&candidate, 0, sizeof(candidate));
	strcpy(candidate.hostname, "libjuice-resolver-test.invalid");
	strcpy(candidate.service, "3484");
	candidate.transport = ICE_CANDIDATE_TRANSPORT_UDP;
	candidate.resolved.len = sizeof(candidate.resolved.addr);
	if (ice_resolve_candidate(&candidate, ICE_RESOLVE_MODE_LOOKUP) == 0 ||
	    candidate.resolved.len != 0)
		return -1;

	candidate.resolved.len = sizeof(candidate.resolved.addr);
	if (ice_resolve_candidate(&candidate, ICE_RESOLVE_MODE_LOOKUP) == 0 ||
	    candidate.resolved.len != 0)
		return -1;

	return addr_resolver_cache_test();
}
