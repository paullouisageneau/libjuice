/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

// Feature test macro required to declare sendmmsg(), to be defined before any system header, see
// https://man7.org/linux/man-pages/man2/sendmmsg.2.html
// https://sourceware.org/glibc/manual/latest/html_node/Feature-Test-Macros.html
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "udp.h"
#include "addr.h"
#include "log.h"
#include "random.h"
#include "thread.h" // for mutexes

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifndef HAVE_SENDMMSG
// Android libc provides sendmmsg() since API level 21, see
// https://android.googlesource.com/platform/bionic/+/main/docs/status.md
#if defined(__linux__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
#define HAVE_SENDMMSG 1
#else
#define HAVE_SENDMMSG 0
#endif
#endif

#if defined(_WIN32) || HAVE_SENDMMSG
#define HAVE_BATCH_SEND 1
#else
#define HAVE_BATCH_SEND 0
#endif

#if HAVE_SENDMMSG && defined(__linux__)
#define HAVE_DS_CONTROL_MESSAGE 1
#define HAVE_UDP_SEGMENT 1
#else
#define HAVE_DS_CONTROL_MESSAGE 0
#define HAVE_UDP_SEGMENT 0
#endif

#if HAVE_BATCH_SEND

#ifdef _WIN32
#include <mswsock.h>

#ifndef UDP_SEND_MSG_SIZE
#define UDP_SEND_MSG_SIZE 2
#endif
#endif

#if HAVE_UDP_SEGMENT
#include <netinet/udp.h>

// From the Linux user API, see
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/udp.h
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif

// UDP_MAX_SEGMENTS before Linux 6.9, which raised it to 128, see
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/udp.h?h=v6.8
#define UDP_SEGMENT_MAX_SEGMENTS 64

// Before Linux 5.16, the IP and UDP headers count in the UDP_MAX_SEGMENTS limit, see
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=158390e45612
#define UDP_SEGMENT_MAX_HEADERS_SIZE 48 // IPv6 and UDP headers
#endif

// Conservative limit: Microsoft documents no limit on the total size of a send with
// UDP_SEND_MSG_SIZE, and MsQuic sends up to CXPLAT_LARGE_SEND_BUFFER_SIZE (0xFFFF) bytes, see
// https://github.com/microsoft/msquic/blob/819b362c961b9090d080ff18fffa6df205702f0f/src/platform/datapath_winuser.c#L57-L59
// Linux limits a segmented send to IP_MAX_MTU (0xFFFF) bytes with headers, see __ip_append_data()
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_output.c
#define SEND_OFFLOAD_MAX_TOTAL_SIZE 65000

#define BATCH_SEND_MAX_DATAGRAMS 64

enum { BATCH_SEND_SUPPORT_UNKNOWN = 0, BATCH_SEND_SUPPORTED, BATCH_SEND_UNSUPPORTED };

#if defined(_WIN32) && defined(JUICE_DISABLE_UDP_SEND_OFFLOAD) && JUICE_DISABLE_UDP_SEND_OFFLOAD
static atomic(int) batch_send_support = BATCH_SEND_UNSUPPORTED;
#else
static atomic(int) batch_send_support = BATCH_SEND_SUPPORT_UNKNOWN;
#endif

static void probe_batch_send_support_once(socket_t sock) {
	if (atomic_load(&batch_send_support) != BATCH_SEND_SUPPORT_UNKNOWN)
		return;

#ifdef _WIN32
	DWORD max_message_size = 0;
	int len = sizeof(max_message_size);
	bool supported =
	    getsockopt(sock, IPPROTO_UDP, UDP_SEND_MSG_SIZE, (char *)&max_message_size, &len) == 0;
#else
	// Without messages, the kernel only checks the socket and returns 0, see __sys_sendmmsg() in
	// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/socket.c
	bool supported = sendmmsg(sock, NULL, 0, 0) == 0;
#endif
	JLOG_DEBUG("Batch send is %s", supported ? "supported" : "not supported");
	atomic_store(&batch_send_support, supported ? BATCH_SEND_SUPPORTED : BATCH_SEND_UNSUPPORTED);
}

#if HAVE_UDP_SEGMENT
#if defined(JUICE_DISABLE_UDP_SEND_OFFLOAD) && JUICE_DISABLE_UDP_SEND_OFFLOAD
static atomic(int) udp_segment_support = BATCH_SEND_UNSUPPORTED;
#else
static atomic(int) udp_segment_support = BATCH_SEND_SUPPORT_UNKNOWN;
#endif

static void probe_udp_segment_support_once(socket_t sock) {
	if (atomic_load(&udp_segment_support) != BATCH_SEND_SUPPORT_UNKNOWN)
		return;

	// Before Linux 4.18, which added udp_cmsg_send(), the UDP_SEGMENT control message is ignored
	// and a run would be sent as a single datagram, so the socket option is checked instead, see
	// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/udp.c?h=v4.18
	int segment_size = 0;
	socklen_t len = sizeof(segment_size);
	bool supported = getsockopt(sock, IPPROTO_UDP, UDP_SEGMENT, &segment_size, &len) == 0;
	JLOG_DEBUG("UDP Generic Segmentation Offload is %s", supported ? "supported" : "not supported");
	atomic_store(&udp_segment_support, supported ? BATCH_SEND_SUPPORTED : BATCH_SEND_UNSUPPORTED);
}

static size_t count_segmentable_datagrams(const juice_datagram_t *datagrams, size_t count,
                                          bool ds_per_datagram) {
	if (atomic_load(&udp_segment_support) != BATCH_SEND_SUPPORTED)
		return 1;

	size_t segment_size = datagrams[0].size;
	if (segment_size == 0 || segment_size > SEND_OFFLOAD_MAX_TOTAL_SIZE)
		return 1;

	// As with UDP Send Offload, every datagram of the run must have the segment size, except the
	// last one which may be shorter, and a single control message carries the run DS
	size_t max_payload_size =
	    segment_size * UDP_SEGMENT_MAX_SEGMENTS - UDP_SEGMENT_MAX_HEADERS_SIZE;
	size_t total_size = segment_size;
	size_t segmentable = 1;
	while (segmentable < count && segmentable < UDP_SEGMENT_MAX_SEGMENTS) {
		const juice_datagram_t *next = datagrams + segmentable;
		if ((ds_per_datagram && next->ds != datagrams[0].ds) || next->size == 0 ||
		    next->size > segment_size || total_size + next->size > SEND_OFFLOAD_MAX_TOTAL_SIZE ||
		    total_size + next->size > max_payload_size)
			break;

		total_size += next->size;
		++segmentable;
		if (next->size < segment_size)
			break;
	}
	return segmentable;
}

static bool is_udp_segment_error(int error) {
	// EINVAL when a segment exceeds the path MTU, EIO without checksum offload before Linux 6.11 or
	// on IPsec routes, see udp_send_skb() in
	// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/udp.c?h=v6.10
	return error == EINVAL || error == EIO;
}
#endif

static bool is_batch_send_unsupported_error(int error) {
#ifdef _WIN32
	return error == WSAEINVAL || error == WSAEOPNOTSUPP || error == WSAENOPROTOOPT;
#else
	return error == ENOSYS;
#endif
}

#if HAVE_DS_CONTROL_MESSAGE
static atomic(bool) ds_control_message_supported = true;
#endif

static bool is_ds_control_message_supported(void) {
#if HAVE_DS_CONTROL_MESSAGE
	return atomic_load(&ds_control_message_supported);
#else
	return false;
#endif
}

static size_t count_batchable_datagrams(const juice_datagram_t *datagrams, size_t count,
                                        bool mixed_ds_allowed) {
	if (atomic_load(&batch_send_support) != BATCH_SEND_SUPPORTED)
		return 1;

#ifdef _WIN32
	size_t segment_size = datagrams[0].size;
	if (segment_size == 0 || segment_size > SEND_OFFLOAD_MAX_TOTAL_SIZE)
		return 1;

	// The stack splits the buffer every segment_size bytes, so every datagram of the run must have
	// this size, except the last one which may be shorter. A larger datagram would be split in two.
	size_t total_size = segment_size;
	size_t batchable = 1;
	while (batchable < count && batchable < BATCH_SEND_MAX_DATAGRAMS) {
		const juice_datagram_t *next = datagrams + batchable;
		if ((!mixed_ds_allowed && next->ds != datagrams[0].ds) || next->size == 0 ||
		    next->size > segment_size || total_size + next->size > SEND_OFFLOAD_MAX_TOTAL_SIZE)
			break;

		total_size += next->size;
		++batchable;
		if (next->size < segment_size)
			break;
	}
	return batchable;
#else
	size_t batchable = 1;
	while (batchable < count && batchable < BATCH_SEND_MAX_DATAGRAMS &&
	       (mixed_ds_allowed || datagrams[batchable].ds == datagrams[0].ds))
		++batchable;

	return batchable;
#endif
}

#if HAVE_DS_CONTROL_MESSAGE || HAVE_UDP_SEGMENT
typedef union control_buffer {
	struct cmsghdr header;
	char buffer[CMSG_SPACE(sizeof(int)) * 2 + CMSG_SPACE(sizeof(uint16_t))];
} control_buffer_t;

static void append_control_message(struct msghdr *message, int level, int type, const void *data,
                                   size_t size) {
	struct cmsghdr *control =
	    (struct cmsghdr *)((char *)message->msg_control + message->msg_controllen);
	control->cmsg_level = level;
	control->cmsg_type = type;
	control->cmsg_len = CMSG_LEN(size);
	memcpy(CMSG_DATA(control), data, size);
	message->msg_controllen += CMSG_SPACE(size);
}
#endif

#if HAVE_DS_CONTROL_MESSAGE
static void append_ds_control_messages(struct msghdr *message, int ds) {
	// IPv4 sending ignores IPv6 control messages and IPv6 sending ignores IPv4 ones, so both are
	// attached whatever the destination family, see ip_cmsg_send() and ip6_datagram_send_ctl() in
	// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/ip_sockglue.c
	// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv6/datagram.c
	append_control_message(message, IPPROTO_IP, IP_TOS, &ds, sizeof(ds));
	append_control_message(message, IPPROTO_IPV6, IPV6_TCLASS, &ds, sizeof(ds));
}
#endif

#ifdef _WIN32
static int send_with_send_offload(socket_t sock, const juice_datagram_t *datagrams, size_t count,
                                  const addr_record_t *dst) {
	WSABUF buffers[BATCH_SEND_MAX_DATAGRAMS];
	for (size_t i = 0; i < count; ++i) {
		buffers[i].buf = (CHAR *)datagrams[i].data;
		buffers[i].len = (ULONG)datagrams[i].size;
	}

	union {
		WSACMSGHDR header;
		char buffer[WSA_CMSG_SPACE(sizeof(DWORD))];
	} control;
	memset(&control, 0, sizeof(control));

	WSAMSG message;
	memset(&message, 0, sizeof(message));
	message.name = (LPSOCKADDR)&dst->addr;
	message.namelen = dst->len;
	message.lpBuffers = buffers;
	message.dwBufferCount = (ULONG)count;
	message.Control.buf = control.buffer;
	message.Control.len = sizeof(control.buffer);

	DWORD segment_size = (DWORD)datagrams[0].size;
	WSACMSGHDR *segment_size_header = WSA_CMSG_FIRSTHDR(&message);
	segment_size_header->cmsg_level = IPPROTO_UDP;
	segment_size_header->cmsg_type = UDP_SEND_MSG_SIZE;
	segment_size_header->cmsg_len = WSA_CMSG_LEN(sizeof(DWORD));
	memcpy(WSA_CMSG_DATA(segment_size_header), &segment_size, sizeof(segment_size));

	DWORD sent_size = 0;
	return WSASendMsg(sock, &message, 0, &sent_size, NULL, NULL) == 0 ? (int)count : -1;
}
#else
static int send_with_sendmmsg(socket_t sock, const juice_datagram_t *datagrams, size_t count,
                              const addr_record_t *dst, bool ds_per_datagram) {
	struct mmsghdr messages[BATCH_SEND_MAX_DATAGRAMS];
	struct iovec buffers[BATCH_SEND_MAX_DATAGRAMS];
#if HAVE_DS_CONTROL_MESSAGE
	control_buffer_t controls[BATCH_SEND_MAX_DATAGRAMS];
#else
	(void)ds_per_datagram;
#endif
	memset(messages, 0, count * sizeof(*messages));
	for (size_t i = 0; i < count; ++i) {
		buffers[i].iov_base = (void *)datagrams[i].data;
		buffers[i].iov_len = datagrams[i].size;

		struct msghdr *message = &messages[i].msg_hdr;
		message->msg_name = (void *)&dst->addr;
		message->msg_namelen = dst->len;
		message->msg_iov = buffers + i;
		message->msg_iovlen = 1;
#if HAVE_DS_CONTROL_MESSAGE
		message->msg_control = controls[i].buffer;
		if (ds_per_datagram)
			append_ds_control_messages(message, datagrams[i].ds);
#endif
	}
	return sendmmsg(sock, messages, (unsigned int)count, 0);
}

#if HAVE_UDP_SEGMENT
static int send_with_segmentation_offload(socket_t sock, const juice_datagram_t *datagrams,
                                          size_t count, const addr_record_t *dst,
                                          bool ds_per_datagram) {
	struct mmsghdr messages[BATCH_SEND_MAX_DATAGRAMS];
	size_t message_datagram_counts[BATCH_SEND_MAX_DATAGRAMS];
	struct iovec buffers[BATCH_SEND_MAX_DATAGRAMS];
	control_buffer_t controls[BATCH_SEND_MAX_DATAGRAMS];
	for (size_t i = 0; i < count; ++i) {
		buffers[i].iov_base = (void *)datagrams[i].data;
		buffers[i].iov_len = datagrams[i].size;
	}

	memset(messages, 0, count * sizeof(*messages));
	size_t message_count = 0;
	size_t first = 0;
	while (first < count) {
		size_t segmentable =
		    count_segmentable_datagrams(datagrams + first, count - first, ds_per_datagram);
		struct msghdr *message = &messages[message_count].msg_hdr;
		message->msg_name = (void *)&dst->addr;
		message->msg_namelen = dst->len;
		message->msg_iov = buffers + first;
		message->msg_iovlen = segmentable;
		message->msg_control = controls[message_count].buffer;
#if HAVE_DS_CONTROL_MESSAGE
		if (ds_per_datagram)
			append_ds_control_messages(message, datagrams[first].ds);
#endif
		if (segmentable > 1) {
			uint16_t segment_size = (uint16_t)datagrams[first].size;
			append_control_message(message, IPPROTO_UDP, UDP_SEGMENT, &segment_size,
			                       sizeof(segment_size));
		}
		message_datagram_counts[message_count++] = segmentable;
		first += segmentable;
	}

	int sent_messages = sendmmsg(sock, messages, (unsigned int)message_count, 0);
	if (sent_messages <= 0)
		return sent_messages;

	size_t sent = 0;
	for (int i = 0; i < sent_messages; ++i)
		sent += message_datagram_counts[i];

	return (int)sent;
}
#endif
#endif

static int send_batchable_datagrams(socket_t sock, const juice_datagram_t *datagrams, size_t count,
                                    const addr_record_t *dst, bool ds_per_datagram,
                                    bool segmentation_allowed) {
#ifdef _WIN32
	(void)ds_per_datagram;
	(void)segmentation_allowed;
	return send_with_send_offload(sock, datagrams, count, dst);
#else
#if HAVE_UDP_SEGMENT
	if (segmentation_allowed && atomic_load(&udp_segment_support) == BATCH_SEND_SUPPORTED)
		return send_with_segmentation_offload(sock, datagrams, count, dst, ds_per_datagram);
#else
	(void)segmentation_allowed;
#endif
	return send_with_sendmmsg(sock, datagrams, count, dst, ds_per_datagram);
#endif
}

#endif

static struct addrinfo *find_family(struct addrinfo *ai_list, int family) {
	struct addrinfo *ai = ai_list;
	while (ai && ai->ai_family != family)
		ai = ai->ai_next;
	return ai;
}

static uint16_t get_next_port_in_range(uint16_t begin, uint16_t end) {
	if (begin == 0)
		begin = 1024;
	if (end == 0)
		end = 0xFFFF;
	if (begin == end)
		return begin;

	static volatile uint32_t count = 0;
	if (count == 0)
		count = juice_rand32();

	static mutex_t mutex = MUTEX_INITIALIZER;
	mutex_lock(&mutex);
	uint32_t diff = end > begin ? end - begin : 0;
	uint16_t next = begin + count++ % (diff + 1);
	mutex_unlock(&mutex);
	return next;
}

static socket_t create_socket_for_addrinfo(const udp_socket_config_t *config,
                                           const struct addrinfo *ai) {
	// Create socket
	socket_t sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
	if (sock == INVALID_SOCKET) {
		JLOG_WARN("UDP socket creation failed, errno=%d", sockerrno);
		return INVALID_SOCKET;
	}

	// Listen on both IPv6 and IPv4
	const sockopt_t disabled = 0;
	if (ai->ai_family == AF_INET6)
		setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&disabled, sizeof(disabled));

	// Set DF flag
#ifndef NO_PMTUDISC
	const sockopt_t val = IP_PMTUDISC_DO;
	setsockopt(sock, IPPROTO_IP, IP_MTU_DISCOVER, (const char *)&val, sizeof(val));
#ifdef IPV6_MTU_DISCOVER
	if (ai->ai_family == AF_INET6)
		setsockopt(sock, IPPROTO_IPV6, IPV6_MTU_DISCOVER, (const char *)&val, sizeof(val));
#endif
#else
	// It seems Mac OS lacks a way to set the DF flag...
	const sockopt_t enabled = 1;
#ifdef IP_DONTFRAG
	setsockopt(sock, IPPROTO_IP, IP_DONTFRAG, (const char *)&enabled, sizeof(enabled));
#endif
#ifdef IPV6_DONTFRAG
	if (ai->ai_family == AF_INET6)
		setsockopt(sock, IPPROTO_IPV6, IPV6_DONTFRAG, (const char *)&enabled, sizeof(enabled));
#endif
#endif

	// Set buffer size up to 1 MiB for performance
	const sockopt_t buffer_size = 1 * 1024 * 1024;
	setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&buffer_size, sizeof(buffer_size));
	setsockopt(sock, SOL_SOCKET, SO_SNDBUF, (const char *)&buffer_size, sizeof(buffer_size));

#if HAVE_BATCH_SEND
	probe_batch_send_support_once(sock);
#endif
#if HAVE_UDP_SEGMENT
	probe_udp_segment_support_once(sock);
#endif

	ctl_t nbio = 1;
	if (ioctlsocket(sock, FIONBIO, &nbio)) {
		JLOG_ERROR("Setting non-blocking mode on UDP socket failed, errno=%d", sockerrno);
		goto error;
	}

	// Bind it
	if (config->port_begin == 0 && config->port_end == 0) {
		if (bind(sock, ai->ai_addr, (socklen_t)ai->ai_addrlen) == 0) {
			JLOG_DEBUG("UDP socket bound to %s:%hu",
			           config->bind_address ? config->bind_address : "any", udp_get_port(sock));
			return sock;
		}

		JLOG_WARN("UDP socket binding failed, errno=%d", sockerrno);

	} else if (config->port_begin == config->port_end) {
		uint16_t port = config->port_begin;
		struct sockaddr_storage addr;
		socklen_t addrlen = (socklen_t)ai->ai_addrlen;
		memcpy(&addr, ai->ai_addr, addrlen);
		addr_set_port((struct sockaddr *)&addr, port);

		if (bind(sock, (struct sockaddr *)&addr, addrlen) == 0) {
			JLOG_DEBUG("UDP socket bound to %s:%hu",
			           config->bind_address ? config->bind_address : "any", port);
			return sock;
		}

		JLOG_WARN("UDP socket binding failed on port %hu, errno=%d", port, sockerrno);

	} else {
		struct sockaddr_storage addr;
		socklen_t addrlen = (socklen_t)ai->ai_addrlen;
		memcpy(&addr, ai->ai_addr, addrlen);

		int retries = config->port_end - config->port_begin;
		do {
			uint16_t port = get_next_port_in_range(config->port_begin, config->port_end);
			addr_set_port((struct sockaddr *)&addr, port);
			if (bind(sock, (struct sockaddr *)&addr, addrlen) == 0) {
				JLOG_DEBUG("UDP socket bound to %s:%hu",
				           config->bind_address ? config->bind_address : "any", port);
				return sock;
			}
		} while ((sockerrno == SEADDRINUSE || sockerrno == SEACCES) && retries-- > 0);

		JLOG_WARN("UDP socket binding failed on port range %s:[%hu,%hu], errno=%d",
		          config->bind_address ? config->bind_address : "any", config->port_begin,
		          config->port_end, sockerrno);
	}

error:
	if (sock != INVALID_SOCKET)
		closesocket(sock);

	return INVALID_SOCKET;
}

socket_t udp_create_socket(const udp_socket_config_t *config) {
	// Obtain local Address
	struct addrinfo *ai_list = NULL;
	struct addrinfo hints;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	hints.ai_protocol = IPPROTO_UDP;
	hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
	if (getaddrinfo(config->bind_address, "0", &hints, &ai_list) != 0) {
		JLOG_ERROR("getaddrinfo for binding address failed, errno=%d", sockerrno);
		return INVALID_SOCKET;
	}

	const int families[2] = {AF_INET6, AF_INET}; // Prefer IPv6
	const char *names[2] = {"IPv6", "IPv4"};
	for (int i = 0; i < 2; ++i) {
		const struct addrinfo *ai = find_family(ai_list, families[i]);
		if (!ai)
			continue;

		JLOG_DEBUG("Opening UDP socket for %s family", names[i]);
		socket_t sock = create_socket_for_addrinfo(config, ai);
		if (sock != INVALID_SOCKET) {
			freeaddrinfo(ai_list);
			return sock;
		}
	}

	JLOG_ERROR("UDP socket opening failed");
	freeaddrinfo(ai_list);
	return INVALID_SOCKET;
}

int udp_recvfrom(socket_t sock, char *buffer, size_t size, addr_record_t *src) {
	while (true) {
		src->len = sizeof(src->addr);
		src->socktype = SOCK_DGRAM;
		int len =
		    recvfrom(sock, buffer, (socklen_t)size, 0, (struct sockaddr *)&src->addr, &src->len);
		if (len >= 0) {
			addr_unmap_inet6_v4mapped((struct sockaddr *)&src->addr, &src->len);

		} else if (sockerrno == SECONNRESET || sockerrno == SENETRESET ||
		           sockerrno == SECONNREFUSED) {
			// On Windows, if a UDP socket receives an ICMP port unreachable response after
			// sending a datagram, this error is stored, and the next call to recvfrom() returns
			// WSAECONNRESET (port unreachable) or WSAENETRESET (TTL expired).
			// Therefore, it may be ignored.
			JLOG_DEBUG("Ignoring %s returned by recvfrom",
			           sockerrno == SECONNRESET
			               ? "ECONNRESET"
			               : (sockerrno == SENETRESET ? "ENETRESET" : "ECONNREFUSED"));
			continue;
		} else if (sockerrno == SEMSGSIZE) {
			// Windows reports a datagram longer than the buffer as an error, where other systems
			// cut it short. Nothing this library reads is that long: it is dropped.
			JLOG_DEBUG("Ignoring EMSGSIZE returned by recvfrom");
			continue;
		}
		return len;
	}
}

int udp_sendto(socket_t sock, const char *data, size_t size, const addr_record_t *dst) {
	juice_datagram_t datagram = {data, size, 0};
	int unmanaged_ds = -1;
	int sent = udp_sendto_batch(sock, AF_UNSPEC, &datagram, 1, dst, &unmanaged_ds);
	return sent == 1 ? (int)size : -1;
}

static void update_socket_ds(socket_t sock, int ds, int *current_socket_ds) {
	if (*current_socket_ds >= 0 && *current_socket_ds != ds) {
		JLOG_VERBOSE("Setting Differentiated Services field to 0x%X", ds);
		*current_socket_ds = udp_set_diffserv(sock, ds) == 0 ? ds : -1;
	}
}

int udp_sendto_batch(socket_t sock, int sock_family, const juice_datagram_t *datagrams,
                     size_t count, const addr_record_t *dst, int *current_socket_ds) {
#ifndef __linux__
	if (sock_family == AF_UNSPEC)
		sock_family = udp_get_family(sock);

	addr_record_t mapped_dst = *dst;
	if (sock_family == AF_INET6)
		addr_map_inet6_v4mapped(&mapped_dst.addr, &mapped_dst.len);

	dst = &mapped_dst;
#else
	(void)sock_family;
#endif

	if (count == 0)
		return 0;

	size_t sent = 0;
#if HAVE_BATCH_SEND
	bool segmentation_allowed = true;
#endif
	while (sent < count) {
#if HAVE_BATCH_SEND
		bool ds_per_datagram = *current_socket_ds >= 0 && is_ds_control_message_supported();
		bool mixed_ds_allowed = ds_per_datagram || *current_socket_ds < 0;
		size_t batchable =
		    count_batchable_datagrams(datagrams + sent, count - sent, mixed_ds_allowed);
		if (batchable > 1) {
			if (!ds_per_datagram)
				update_socket_ds(sock, datagrams[sent].ds, current_socket_ds);

			int ret = send_batchable_datagrams(sock, datagrams + sent, batchable, dst,
			                                   ds_per_datagram, segmentation_allowed);
			if (ret > 0) {
#if HAVE_UDP_SEGMENT
				if (!segmentation_allowed) {
					JLOG_INFO("UDP Generic Segmentation Offload failed, disabling it");
					atomic_store(&udp_segment_support, BATCH_SEND_UNSUPPORTED);
				}
#endif
				// After a partial send, the error of the next message is lost and only reported by
				// a new call, see BUGS in https://man7.org/linux/man-pages/man2/sendmmsg.2.html
				sent += (size_t)ret;
				continue;
			}

			int error = sockerrno;
#if HAVE_UDP_SEGMENT
			if (segmentation_allowed && is_udp_segment_error(error) &&
			    count_segmentable_datagrams(datagrams + sent, batchable, ds_per_datagram) > 1) {
				segmentation_allowed = false;
				continue;
			}
#endif
#if HAVE_DS_CONTROL_MESSAGE
			// Linux accepts the IP_TOS control message since version 3.13 only, see
			// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=f02db315b8d8
			if (ds_per_datagram && error == EINVAL) {
				JLOG_INFO("Differentiated Services control message is not supported, disabling it");
				atomic_store(&ds_control_message_supported, false);
				continue;
			}
#endif
			if (!is_batch_send_unsupported_error(error))
				break;

			JLOG_INFO("Batch send failed, errno=%d, disabling it", error);
			atomic_store(&batch_send_support, BATCH_SEND_UNSUPPORTED);
			continue;
		}
#endif

		update_socket_ds(sock, datagrams[sent].ds, current_socket_ds);
		if (sendto(sock, datagrams[sent].data, (socklen_t)datagrams[sent].size, 0,
		           (const struct sockaddr *)&dst->addr, dst->len) < 0)
			break;

		++sent;
	}
	return sent > 0 ? (int)sent : -1;
}

int udp_sendto_self(socket_t sock, const char *data, size_t size) {
	addr_record_t local;
	if (udp_get_local_addr(sock, AF_UNSPEC, &local) < 0)
		return -1;

	int ret;
#ifndef __linux__
	// We know local has the same address family as sock here
	ret = sendto(sock, data, (socklen_t)size, 0, (const struct sockaddr *)&local.addr, local.len);
#else
	ret = sendto(sock, data, size, 0, (const struct sockaddr *)&local.addr, local.len);
#endif
	if (ret >= 0 || local.addr.ss_family != AF_INET6)
		return ret;

	// Fallback as IPv6 may be disabled on the loopback interface
	if (udp_get_local_addr(sock, AF_INET, &local) < 0)
		return -1;

#ifndef __linux__
	addr_map_inet6_v4mapped(&local.addr, &local.len);
	return sendto(sock, data, (socklen_t)size, 0, (const struct sockaddr *)&local.addr, local.len);
#else
	return sendto(sock, data, size, 0, (const struct sockaddr *)&local.addr, local.len);
#endif
}

int udp_set_diffserv(socket_t sock, int ds) {
#ifdef _WIN32
	// IP_TOS has been intentionally broken on Windows in favor of a convoluted proprietary
	// mechanism called qWave. Thank you Microsoft!
	// TODO: Investigate if DSCP can be still set directly without administrator flow configuration.
	(void)sock;
	(void)ds;
	JLOG_INFO("IP Differentiated Services are not supported on Windows");
	return -1;
#else
	addr_record_t name;
	name.len = sizeof(name.addr);
	name.socktype = SOCK_DGRAM;
	if (getsockname(sock, (struct sockaddr *)&name.addr, &name.len) < 0) {
		JLOG_WARN("getsockname failed, errno=%d", sockerrno);
		return -1;
	}

	switch (name.addr.ss_family) {
	case AF_INET:
#ifdef IP_TOS
		if (setsockopt(sock, IPPROTO_IP, IP_TOS, &ds, sizeof(ds)) < 0) {
			JLOG_WARN("Setting IP ToS failed, errno=%d", sockerrno);
			return -1;
		}
		return 0;
#else
		JLOG_INFO("Setting IP ToS is not supported");
		return -1;
#endif

	case AF_INET6:
#ifdef IPV6_TCLASS
		if (setsockopt(sock, IPPROTO_IPV6, IPV6_TCLASS, &ds, sizeof(ds)) < 0) {
			JLOG_WARN("Setting IPv6 traffic class failed, errno=%d", sockerrno);
			return -1;
		}
#ifdef IP_TOS
		// Attempt to also set IP_TOS for IPv4, in case the system requires it
		setsockopt(sock, IPPROTO_IP, IP_TOS, &ds, sizeof(ds));
#endif
		return 0;
#else
		JLOG_INFO("Setting IPv6 traffic class is not supported");
		return -1;
#endif
	default:
		return -1;
	}
#endif
}

uint16_t udp_get_port(socket_t sock) {
	addr_record_t record;
	if (udp_get_bound_addr(sock, &record) < 0)
		return 0;
	return addr_get_port((struct sockaddr *)&record.addr);
}

int udp_get_family(socket_t sock) {
	addr_record_t record;
	if (udp_get_bound_addr(sock, &record) < 0)
		return AF_UNSPEC;
	return record.addr.ss_family;
}

int udp_get_bound_addr(socket_t sock, addr_record_t *record) {
	record->len = sizeof(record->addr);
	record->socktype = SOCK_DGRAM;
	if (getsockname(sock, (struct sockaddr *)&record->addr, &record->len)) {
		JLOG_WARN("getsockname failed, errno=%d", sockerrno);
		return -1;
	}
	return 0;
}

int udp_get_local_addr(socket_t sock, int family_hint, addr_record_t *record) {
	if (udp_get_bound_addr(sock, record) < 0)
		return -1;

	// If the socket is bound to a particular address, return it
	if (!addr_is_any((struct sockaddr *)&record->addr)) {
		if (record->addr.ss_family == AF_INET && family_hint == AF_INET6)
			addr_map_inet6_v4mapped(&record->addr, &record->len);

		return 0;
	}

	if (record->addr.ss_family == AF_INET6 && family_hint == AF_INET) {
		// Generate an IPv4 instead (socket is listening to any IPv4 or IPv6)

		uint16_t port = addr_get_port((struct sockaddr *)&record->addr);
		if (port == 0)
			return -1;

		struct sockaddr_in *sin = (struct sockaddr_in *)&record->addr;
		memset(sin, 0, sizeof(*sin));
		sin->sin_family = AF_INET;
		sin->sin_port = htons(port);
		record->len = sizeof(*sin);
		record->socktype = SOCK_DGRAM;
	}

	switch (record->addr.ss_family) {
	case AF_INET: {
		struct sockaddr_in *sin = (struct sockaddr_in *)&record->addr;
		const uint8_t localhost[4] = {127, 0, 0, 1};
		memcpy(&sin->sin_addr, localhost, 4);
		break;
	}
	case AF_INET6: {
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&record->addr;
		uint8_t *b = (uint8_t *)&sin6->sin6_addr;
		memset(b, 0, 15);
		b[15] = 0x01; // localhost
		break;
	}
	default:
		// Ignore
		break;
	}

	if (record->addr.ss_family == AF_INET && family_hint == AF_INET6)
		addr_map_inet6_v4mapped(&record->addr, &record->len);

	return 0;
}

// Helper function to check if a similar address already exists in records
// This function ignores the port
static int has_duplicate_addr(struct sockaddr *addr, const addr_record_t *records, size_t count) {
	for (size_t i = 0; i < count; ++i) {
		const addr_record_t *record = records + i;
		if (record->addr.ss_family == addr->sa_family) {
			switch (addr->sa_family) {
			case AF_INET: {
				// For IPv4, compare the whole address
				const struct sockaddr_in *rsin = (const struct sockaddr_in *)&record->addr;
				const struct sockaddr_in *asin = (const struct sockaddr_in *)addr;
				if (memcmp(&rsin->sin_addr, &asin->sin_addr, 4) == 0)
					return true;
				break;
			}
			case AF_INET6: {
				// For IPv6, compare the network part only
				const struct sockaddr_in6 *rsin6 = (const struct sockaddr_in6 *)&record->addr;
				const struct sockaddr_in6 *asin6 = (const struct sockaddr_in6 *)addr;
				if (memcmp(&rsin6->sin6_addr, &asin6->sin6_addr, 8) == 0) // compare first 64 bits
					return true;
				break;
			}
			}
		}
	}
	return false;
}

#if !defined(_WIN32) && defined(NO_IFADDRS)
// Helper function to get the IPv6 address of the default interface
static int get_local_default_inet6(uint16_t port, struct sockaddr_in6 *result) {
	const char *dummy_host = "2001:db8::1"; // dummy public unreachable address
	const uint16_t dummy_port = 9;          // discard port

	struct sockaddr_in6 sin6;
	memset(&sin6, 0, sizeof(sin6));
	sin6.sin6_family = AF_INET6;
	sin6.sin6_port = htons(dummy_port);
	if (inet_pton(AF_INET6, dummy_host, &sin6.sin6_addr) != 1)
		return -1;

	socket_t sock = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
	if (sock == INVALID_SOCKET)
		return -1;

	if (connect(sock, (const struct sockaddr *)&sin6, sizeof(sin6)))
		goto error;

	socklen_t result_len = sizeof(*result);
	if (getsockname(sock, (struct sockaddr *)result, &result_len))
		goto error;

	if (result_len != sizeof(*result))
		goto error;

	addr_set_port((struct sockaddr *)result, port);
	closesocket(sock);
	return 0;

error:
	closesocket(sock);
	return -1;
}
#endif

int udp_get_addrs(socket_t sock, addr_record_t *records, size_t count) {
	addr_record_t bound;
	if (udp_get_bound_addr(sock, &bound) < 0) {
		JLOG_ERROR("Getting UDP bound address failed");
		return -1;
	}

	if (!addr_is_any((struct sockaddr *)&bound.addr)) {
		if (count > 0)
			records[0] = bound;

		return 1;
	}

	uint16_t port = addr_get_port((struct sockaddr *)&bound.addr);

	// RFC 8445 5.1.1.1. Host Candidates:
	// Addresses from a loopback interface MUST NOT be included in the candidate addresses.
	// [...]
	// If gathering one or more host candidates that correspond to an IPv6 address that was
	// generated using a mechanism that prevents location tracking [RFC7721], host candidates
	// that correspond to IPv6 addresses that do allow location tracking, are configured on the
	// same interface, and are part of the same network prefix MUST NOT be gathered. Similarly,
	// when host candidates corresponding to an IPv6 address generated using a mechanism that
	// prevents location tracking are gathered, then host candidates corresponding to IPv6
	// link-local addresses [RFC4291] MUST NOT be gathered. The IPv6 default address selection
	// specification [RFC6724] specifies that temporary addresses [RFC4941] are to be preferred
	// over permanent addresses.

	// IPv6 IIDs generated by modern systems are opaque so there is no way to reliably differentiate
	// privacy-enabled IPv6 addresses here. Therefore, we hope the preferred addresses are listed
	// first, and we never list link-local addresses.

	addr_record_t *current = records;
	addr_record_t *end = records + count;
	int ret = 0;

#if defined(JUICE_ENABLE_LOCALHOST_ADDRESS) && JUICE_ENABLE_LOCALHOST_ADDRESS
	// Add localhost for test purposes
	addr_record_t local;
	if (bound.addr.ss_family == AF_INET6 && udp_get_local_addr(sock, AF_INET6, &local) == 0) {
		++ret;
		if (current != end) {
			*current = local;
			++current;
		}
	}
	if (udp_get_local_addr(sock, AF_INET, &local) == 0) {
		++ret;
		if (current != end) {
			*current = local;
			++current;
		}
	}
#endif

#ifdef _WIN32
	char buf[4096];
	DWORD len = 0;
	if (WSAIoctl(sock, SIO_ADDRESS_LIST_QUERY, NULL, 0, buf, sizeof(buf), &len, NULL, NULL)) {
		JLOG_ERROR("WSAIoctl with SIO_ADDRESS_LIST_QUERY failed, errno=%d", WSAGetLastError());
		return -1;
	}

	SOCKET_ADDRESS_LIST *list = (SOCKET_ADDRESS_LIST *)buf;
	for (int i = 0; i < list->iAddressCount; ++i) {
		struct sockaddr *sa = list->Address[i].lpSockaddr;
		socklen_t len = list->Address[i].iSockaddrLength;
		if ((sa->sa_family == AF_INET ||
		     (sa->sa_family == AF_INET6 && bound.addr.ss_family == AF_INET6)) &&
		    !addr_is_local(sa)) {
			if (!has_duplicate_addr(sa, records, current - records)) {
				++ret;
				if (current != end) {
					memcpy(&current->addr, sa, len);
					current->len = len;
					current->socktype = SOCK_DGRAM;
					addr_unmap_inet6_v4mapped((struct sockaddr *)&current->addr, &current->len);
					addr_set_port((struct sockaddr *)&current->addr, port);
					++current;
				}
			}
		}
	}
#else // POSIX
#ifndef NO_IFADDRS
	struct ifaddrs *ifas;
	if (getifaddrs(&ifas)) {
		JLOG_ERROR("getifaddrs failed, errno=%d", sockerrno);
		return -1;
	}

	for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
		unsigned int flags = ifa->ifa_flags;
		if (!(flags & IFF_UP) || (flags & IFF_LOOPBACK))
			continue;
		if (strcmp(ifa->ifa_name, "docker0") == 0)
			continue;

		struct sockaddr *sa = ifa->ifa_addr;
		socklen_t len;
		if (sa &&
		    (sa->sa_family == AF_INET ||
		     (sa->sa_family == AF_INET6 && bound.addr.ss_family == AF_INET6)) &&
		    !addr_is_local(sa) && (len = addr_get_len(sa)) > 0) {
			if (!has_duplicate_addr(sa, records, current - records)) {
				++ret;
				if (current != end) {
					memcpy(&current->addr, sa, len);
					current->len = len;
					current->socktype = SOCK_DGRAM;
					addr_set_port((struct sockaddr *)&current->addr, port);
					++current;
				}
			}
		}
	}

	freeifaddrs(ifas);

#else // NO_IFADDRS defined
	char buf[4096];
	struct ifconf ifc;
	memset(&ifc, 0, sizeof(ifc));
	ifc.ifc_len = sizeof(buf);
	ifc.ifc_buf = buf;

	if (ioctlsocket(sock, SIOCGIFCONF, &ifc)) {
		JLOG_ERROR("ioctl for SIOCGIFCONF failed, errno=%d", sockerrno);
		return -1;
	}

	bool ifconf_has_inet6 = false;
	int n = ifc.ifc_len / sizeof(struct ifreq);
	for (int i = 0; i < n; ++i) {
		struct ifreq *ifr = ifc.ifc_req + i;
		struct sockaddr *sa = &ifr->ifr_addr;
		if (sa->sa_family == AF_INET6)
			ifconf_has_inet6 = true;

		socklen_t len;
		if ((sa->sa_family == AF_INET ||
		     (sa->sa_family == AF_INET6 && bound.addr.ss_family == AF_INET6)) &&
		    !addr_is_local(sa) && (len = addr_get_len(sa)) > 0) {
			if (!has_duplicate_addr(sa, records, current - records)) {
				++ret;
				if (current != end) {
					memcpy(&current->addr, sa, len);
					current->len = len;
					current->socktype = SOCK_DGRAM;
					addr_set_port((struct sockaddr *)&current->addr, port);
					++current;
				}
			}
		}
	}

	if (!ifconf_has_inet6 && bound.addr.ss_family == AF_INET6) {
		struct sockaddr_in6 sin6;
		if (get_local_default_inet6(port, &sin6) == 0) {
			if (!addr_is_local((const struct sockaddr *)&sin6)) {
				++ret;
				if (current != end) {
					memcpy(&current->addr, &sin6, sizeof(sin6));
					current->len = sizeof(sin6);
					current->socktype = SOCK_DGRAM;
					++current;
				}
			}
		}
	}
#endif
#endif

	return ret;
}
