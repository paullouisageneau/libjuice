/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "addr.h"
#include "log.h"
#include "thread.h"
#include "timestamp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

socklen_t addr_get_len(const struct sockaddr *sa) {
	switch (sa->sa_family) {
	case AF_INET:
		return sizeof(struct sockaddr_in);
	case AF_INET6:
		return sizeof(struct sockaddr_in6);
	default:
		JLOG_WARN("Unknown address family %hu", sa->sa_family);
		return 0;
	}
}

uint16_t addr_get_port(const struct sockaddr *sa) {
	switch (sa->sa_family) {
	case AF_INET:
		return ntohs(((struct sockaddr_in *)sa)->sin_port);
	case AF_INET6:
		return ntohs(((struct sockaddr_in6 *)sa)->sin6_port);
	default:
		JLOG_WARN("Unknown address family %hu", sa->sa_family);
		return 0;
	}
}

int addr_set_port(struct sockaddr *sa, uint16_t port) {
	switch (sa->sa_family) {
	case AF_INET:
		((struct sockaddr_in *)sa)->sin_port = htons(port);
		return 0;
	case AF_INET6:
		((struct sockaddr_in6 *)sa)->sin6_port = htons(port);
		return 0;
	default:
		JLOG_WARN("Unknown address family %hu", sa->sa_family);
		return -1;
	}
}

bool addr_is_any(const struct sockaddr *sa) {
	switch (sa->sa_family) {
	case AF_INET: {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
		const uint8_t *b = (const uint8_t *)&sin->sin_addr;
		for (int i = 0; i < 4; ++i)
			if (b[i] != 0)
				return false;

		return true;
	}
	case AF_INET6: {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
		if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
			const uint8_t *b = (const uint8_t *)&sin6->sin6_addr + 12;
			for (int i = 0; i < 4; ++i)
				if (b[i] != 0)
					return false;
		} else {
			const uint8_t *b = (const uint8_t *)&sin6->sin6_addr;
			for (int i = 0; i < 16; ++i)
				if (b[i] != 0)
					return false;
		}
		return true;
	}
	default:
		return false;
	}
}

bool addr_is_local(const struct sockaddr *sa) {
	switch (sa->sa_family) {
	case AF_INET: {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
		const uint8_t *b = (const uint8_t *)&sin->sin_addr;
		if (b[0] == 127) // loopback
			return true;
		if (b[0] == 169 && b[1] == 254) // link-local
			return true;
		return false;
	}
	case AF_INET6: {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
		if (IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr)) {
			return true;
		}
		if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) {
			return true;
		}
		if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
			const uint8_t *b = (const uint8_t *)&sin6->sin6_addr + 12;
			if (b[0] == 127) // loopback
				return true;
			if (b[0] == 169 && b[1] == 254) // link-local
				return true;
			return false;
		}
		return false;
	}
	default:
		return false;
	}
}

bool addr_unmap_inet6_v4mapped(struct sockaddr *sa, socklen_t *len) {
	if (sa->sa_family != AF_INET6)
		return false;

	const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
	if (!IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr))
		return false;

	struct sockaddr_in6 copy = *sin6;
	sin6 = &copy;

	struct sockaddr_in *sin = (struct sockaddr_in *)sa;
	memset(sin, 0, sizeof(*sin));
	sin->sin_family = AF_INET;
	sin->sin_port = sin6->sin6_port;
	memcpy(&sin->sin_addr, ((const uint8_t *)&sin6->sin6_addr) + 12, 4);
	*len = sizeof(*sin);
	return true;
}

bool addr_map_inet6_v4mapped(struct sockaddr_storage *ss, socklen_t *len) {
	if (ss->ss_family != AF_INET)
		return false;

	const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
	struct sockaddr_in copy = *sin;
	sin = &copy;

	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
	memset(sin6, 0, sizeof(*sin6));
	sin6->sin6_family = AF_INET6;
	sin6->sin6_port = sin->sin_port;
	uint8_t *b = (uint8_t *)&sin6->sin6_addr;
	memset(b, 0, 10);
	memset(b + 10, 0xFF, 2);
	memcpy(b + 12, (const uint8_t *)&sin->sin_addr, 4);
	*len = sizeof(*sin6);
	return true;
}

bool addr_is_equal(const struct sockaddr *a, const struct sockaddr *b, bool compare_ports) {
	if (a->sa_family != b->sa_family)
		return false;

	switch (a->sa_family) {
	case AF_INET: {
		const struct sockaddr_in *ain = (const struct sockaddr_in *)a;
		const struct sockaddr_in *bin = (const struct sockaddr_in *)b;
		if (memcmp(&ain->sin_addr, &bin->sin_addr, 4) != 0)
			return false;
		if (compare_ports && ain->sin_port != bin->sin_port)
			return false;
		break;
	}
	case AF_INET6: {
		const struct sockaddr_in6 *ain6 = (const struct sockaddr_in6 *)a;
		const struct sockaddr_in6 *bin6 = (const struct sockaddr_in6 *)b;
		if (memcmp(&ain6->sin6_addr, &bin6->sin6_addr, 16) != 0)
			return false;
		if (compare_ports && ain6->sin6_port != bin6->sin6_port)
			return false;
		break;
	}
	default:
		return false;
	}

	return true;
}

int addr_to_string(const struct sockaddr *sa, char *buffer, size_t size) {
	socklen_t salen = addr_get_len(sa);
	if (salen == 0)
		goto error;

	char host[ADDR_MAX_NUMERICHOST_LEN];
	char service[ADDR_MAX_NUMERICSERV_LEN];
	if (getnameinfo(sa, salen, host, ADDR_MAX_NUMERICHOST_LEN, service, ADDR_MAX_NUMERICSERV_LEN,
	                NI_NUMERICHOST | NI_NUMERICSERV | NI_DGRAM)) {
		JLOG_ERROR("getnameinfo failed, errno=%d", sockerrno);
		goto error;
	}

	int len = snprintf(buffer, size, "%s:%s", host, service);
	if (len < 0 || (size_t)len >= size)
		goto error;

	return len;

error:
	// Make sure we still write a valid null-terminated string
	snprintf(buffer, size, "?");
	return -1;
}

// djb2 hash function
#define DJB2_INIT 5381
static void djb2(unsigned long *hash, int i) {
	*hash = ((*hash << 5) + *hash) + i; // hash * 33 + i
}

unsigned long addr_hash(const struct sockaddr *sa, bool with_port) {
	unsigned long hash = DJB2_INIT;

	djb2(&hash, sa->sa_family);
	switch (sa->sa_family) {
	case AF_INET: {
		const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
		const uint8_t *b = (const uint8_t *)&sin->sin_addr;
		for (int i = 0; i < 4; ++i)
			djb2(&hash, b[i]);
		if (with_port) {
			djb2(&hash, sin->sin_port >> 8);
			djb2(&hash, sin->sin_port & 0xFF);
		}
		break;
	}
	case AF_INET6: {
		const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
		const uint8_t *b = (const uint8_t *)&sin6->sin6_addr;
		for (int i = 0; i < 16; ++i)
			djb2(&hash, b[i]);
		if (with_port) {
			djb2(&hash, sin6->sin6_port >> 8);
			djb2(&hash, sin6->sin6_port & 0xFF);
		}
		break;
	}
	default:
		break;
	}

	return hash;
}

#ifndef JUICE_RESOLVER_CACHE_TIMEOUT
#define JUICE_RESOLVER_CACHE_TIMEOUT 1200
#endif

#if JUICE_RESOLVER_CACHE_TIMEOUT > 0
#define RESOLVER_CACHE_MAX_ENTRIES 700

typedef struct resolver_cache_entry {
	char *hostname;
	int socktype;
	timestamp_t timestamp;
	int records_count;
	addr_record_t *records;
} resolver_cache_entry_t;

static resolver_cache_entry_t resolver_cache[RESOLVER_CACHE_MAX_ENTRIES];
static mutex_t resolver_cache_mutex = MUTEX_INITIALIZER;

static void resolver_cache_clear_entry(resolver_cache_entry_t *entry) {
	free(entry->hostname);
	free(entry->records);
	memset(entry, 0, sizeof(*entry));
}

static uint64_t resolver_cache_elapsed(timestamp_t timestamp) {
	timestamp_t now = current_timestamp();
#ifdef _WIN32
	return (uint32_t)((uint32_t)now - (uint32_t)timestamp);
#else
	return now >= timestamp ? (uint64_t)(now - timestamp) : 0;
#endif
}

static bool resolver_cache_port(const char *service, uint16_t *port) {
	if (!service || !*service)
		return false;
	char *end = NULL;
	unsigned long value = strtoul(service, &end, 10);
	if (!end || *end || value > 65535)
		return false;
	*port = (uint16_t)value;
	return true;
}

#endif

static bool resolver_cache_lookup(const char *hostname, const char *service, int socktype,
                                  addr_record_t *records, size_t count, int *records_count) {
#if JUICE_RESOLVER_CACHE_TIMEOUT > 0
	uint16_t port;
	if (!resolver_cache_port(service, &port))
		return false;
	const uint64_t timeout = (uint64_t)JUICE_RESOLVER_CACHE_TIMEOUT * 1000;
	bool found = false;
	mutex_lock(&resolver_cache_mutex);
	for (size_t i = 0; i < RESOLVER_CACHE_MAX_ENTRIES; ++i) {
		resolver_cache_entry_t *entry = resolver_cache + i;
		if (!entry->hostname || entry->socktype != socktype ||
		    strcmp(entry->hostname, hostname) != 0)
			continue;

		uint64_t lifetime = entry->records_count < 0 ? timeout / 8 : timeout;
		if (resolver_cache_elapsed(entry->timestamp) < lifetime) {
			if (entry->records_count > 0 && records) {
				size_t copy_count = (size_t)entry->records_count < count
				                        ? (size_t)entry->records_count
				                        : count;
				memcpy(records, entry->records, copy_count * sizeof(addr_record_t));
				for (size_t j = 0; j < copy_count; ++j)
					addr_set_port((struct sockaddr *)&records[j].addr, port);
			}
			*records_count = entry->records_count;
			found = true;
		} else {
			resolver_cache_clear_entry(entry);
		}
		break;
	}
	mutex_unlock(&resolver_cache_mutex);
	return found;
#else
	(void)hostname;
	(void)service;
	(void)socktype;
	(void)records;
	(void)count;
	(void)records_count;
	return false;
#endif
}

static void resolver_cache_store(const char *hostname, const char *service, int socktype,
                                 const addr_record_t *records, int records_count) {
#if JUICE_RESOLVER_CACHE_TIMEOUT > 0
	uint16_t port;
	if (!resolver_cache_port(service, &port))
		return;
	char *hostname_copy = malloc(strlen(hostname) + 1);
	addr_record_t *records_copy = NULL;
	if (records_count > 0)
		records_copy = malloc((size_t)records_count * sizeof(addr_record_t));
	if (!hostname_copy || (records_count > 0 && !records_copy)) {
		free(hostname_copy);
		free(records_copy);
		return;
	}
	strcpy(hostname_copy, hostname);
	if (records_count > 0) {
		memcpy(records_copy, records, (size_t)records_count * sizeof(addr_record_t));
		for (int i = 0; i < records_count; ++i)
			addr_set_port((struct sockaddr *)&records_copy[i].addr, 0);
	}

	mutex_lock(&resolver_cache_mutex);
	resolver_cache_entry_t *slot = NULL;
	resolver_cache_entry_t *oldest = resolver_cache;
	for (size_t i = 0; i < RESOLVER_CACHE_MAX_ENTRIES; ++i) {
		resolver_cache_entry_t *entry = resolver_cache + i;
		if (entry->hostname && entry->socktype == socktype &&
		    strcmp(entry->hostname, hostname) == 0) {
			slot = entry;
			break;
		}
		if (!entry->hostname) {
			slot = entry;
			break;
		}
		if (resolver_cache_elapsed(entry->timestamp) >
		    resolver_cache_elapsed(oldest->timestamp))
			oldest = entry;
	}
	if (!slot)
		slot = oldest;
	resolver_cache_clear_entry(slot);
	slot->hostname = hostname_copy;
	slot->socktype = socktype;
	slot->timestamp = current_timestamp();
	slot->records_count = records_count;
	slot->records = records_copy;
	mutex_unlock(&resolver_cache_mutex);
#else
	(void)hostname;
	(void)service;
	(void)socktype;
	(void)records;
	(void)records_count;
#endif
}


#ifdef JUICE_TESTS
int addr_resolver_cache_test(void) {
#if JUICE_RESOLVER_CACHE_TIMEOUT > 0
	addr_record_t source, result;
	memset(&source, 0, sizeof(source));
	struct sockaddr_in *sin = (struct sockaddr_in *)&source.addr;
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	source.len = sizeof(*sin);
	source.socktype = SOCK_DGRAM;
	resolver_cache_store("libjuice-cache-test.invalid", "3479", SOCK_DGRAM, &source, 1);

	int count = addr_resolve("libjuice-cache-test.invalid", "3480", SOCK_DGRAM, &result, 1);
	if (count != 1 || result.addr.ss_family != AF_INET ||
	    addr_get_port((const struct sockaddr *)&result.addr) != 3480)
		return -1;

	resolver_cache_store("libjuice-negative-test.invalid", "3479", SOCK_DGRAM, NULL, -1);
	if (!resolver_cache_lookup("libjuice-negative-test.invalid", "3479", SOCK_DGRAM,
	                           NULL, 0, &count) ||
	    count != -1)
		return -1;
#endif
	return 0;
}
#endif

int addr_resolve(const char *hostname, const char *service, int socktype, addr_record_t *records,
                 size_t count) {
	int cached_count = 0;
	if (resolver_cache_lookup(hostname, service, socktype, records, count, &cached_count))
		return cached_count;

	struct addrinfo hints;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = socktype;
	hints.ai_protocol = socktype == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
#if defined(AI_ADDRCONFIG) && !defined(_WIN32)
	hints.ai_flags = AI_ADDRCONFIG;
#endif
	struct addrinfo *ai_list = NULL;
	int error = getaddrinfo(hostname, service, &hints, &ai_list);
	if (error) {
		JLOG_WARN("Address resolution failed for %s:%s (getaddrinfo error %d)",
		          hostname, service ? service : "", error);
		if (error == EAI_NONAME)
			resolver_cache_store(hostname, service, socktype, NULL, -1);
		return -1;
	}

#if JUICE_RESOLVER_CACHE_TIMEOUT > 0
	uint16_t port;
	if (resolver_cache_port(service, &port)) {
		int ret = 0;
		for (struct addrinfo *ai = ai_list; ai; ai = ai->ai_next)
			if (ai->ai_family == AF_INET || ai->ai_family == AF_INET6)
				++ret;

		addr_record_t *resolved_records =
		    ret > 0 ? malloc((size_t)ret * sizeof(addr_record_t)) : NULL;
		if (ret == 0 || resolved_records) {
			int index = 0;
			for (struct addrinfo *ai = ai_list; ai; ai = ai->ai_next) {
				if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6)
					continue;

				addr_record_t *record = resolved_records + index;
				memset(record, 0, sizeof(*record));
				memcpy(&record->addr, ai->ai_addr, ai->ai_addrlen);
				record->len = (socklen_t)ai->ai_addrlen;
				record->socktype = socktype;
				if (records && (size_t)index < count)
					records[index] = *record;
				++index;
			}

			freeaddrinfo(ai_list);
			if (ret > 0)
				resolver_cache_store(hostname, service, socktype, resolved_records, ret);
			free(resolved_records);
			return ret;
		}
		free(resolved_records);
	}
#endif

	int ret = 0;
	for (struct addrinfo *ai = ai_list; ai; ai = ai->ai_next) {
		if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6)
			continue;
		if (records && (size_t)ret < count) {
			memcpy(&records[ret].addr, ai->ai_addr, ai->ai_addrlen);
			records[ret].len = (socklen_t)ai->ai_addrlen;
			records[ret].socktype = socktype;
		}
		++ret;
	}
	freeaddrinfo(ai_list);
	return ret;
}

bool addr_is_numeric_hostname(const char *hostname) {
	struct addrinfo hints;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_protocol = IPPROTO_UDP;
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	struct addrinfo *ai_list = NULL;
	if (getaddrinfo(hostname, "9", &hints, &ai_list))
		return false;

	freeaddrinfo(ai_list);
	return true;
}

bool addr_record_is_equal(const addr_record_t *a, const addr_record_t *b, bool compare_ports) {
	return addr_is_equal((const struct sockaddr *)&a->addr, (const struct sockaddr *)&b->addr,
	                     compare_ports) &&
	       a->socktype == b->socktype;
}

int addr_record_to_string(const addr_record_t *record, char *buffer, size_t size) {
	return addr_to_string((const struct sockaddr *)&record->addr, buffer, size);
}

unsigned long addr_record_hash(const addr_record_t *record, bool with_port) {
	return addr_hash((const struct sockaddr *)&record->addr, with_port) +
	       (record->socktype == SOCK_DGRAM ? 0 : 1);
}
