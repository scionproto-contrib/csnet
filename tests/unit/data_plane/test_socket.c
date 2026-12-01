// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <arpa/inet.h>
#include <cmocka.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "common/hop_field.h"
#include "common/info_field.h"
#include "common/isd_as.h"
#include "control_plane/network.h"
#include "control_plane/topology.h"
#include "data_plane/checksum.h"
#include "data_plane/packet.h"
#include "data_plane/path.h"
#include "data_plane/scmp.h"
#include "data_plane/socket.h"
#include "data_plane/udp.h"
#include "scion/scion.h"
#include "scion/scion_path.h"
#include "scion/scion_policy.h"
#include "scion/scion_scmp.h"
#include "scion/scion_selector.h"
#include "socket_fixture.h"
#include "test_socket.h"
#include "util/endian.h"
#include "util/list.h"

#ifdef __linux__
#include <linux/errqueue.h>
#include <linux/net_tstamp.h>
#endif

#ifdef __linux__
// A buffer for the control message with the timestamps of the kernel. The union gives it the alignment of a control
// message header, which a plain char array does not guarantee.
union control_buffer {
	char buf[CMSG_SPACE(sizeof(struct scm_timestamping))];
	struct cmsghdr align;
};
#endif

static void test_socket_creation_errors(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock;

	assert_int_equal(scion_socket(&sock, SCION_AF_INET6, SCION_SOCK_DGRAM, SCION_PROTO_UDP, fixture->network),
		SCION_ERR_NETWORK_ADDR_FAMILY_MISMATCH);
	assert_int_equal(scion_socket(&sock, (enum scion_addr_family)12345, SCION_SOCK_DGRAM, SCION_PROTO_UDP, NULL),
		SCION_ERR_ADDR_FAMILY_UNKNOWN);
	assert_int_equal(scion_socket(&sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_SCMP, fixture->network),
		SCION_ERR_PROTO_INCOMPATIBLE);
	assert_int_equal(scion_socket(&sock, SCION_AF_INET, SOCK_STREAM, SCION_PROTO_UDP, fixture->network),
		SCION_ERR_SOCK_TYPE_UNKNOWN);
	assert_int_equal(scion_socket(&sock, SCION_AF_INET, SCION_SOCK_RAW, (enum scion_proto)99, fixture->network),
		SCION_ERR_PROTO_UNKNOWN);
}

static void test_socket_without_network(void **state)
{
	(void)state;
	struct scion_socket *sock;
	assert_int_equal(scion_socket(&sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, NULL), 0);

	struct sockaddr_in dst = loopback_addr(30000);
	assert_int_equal(scion_send(sock, "x", 1, 0), SCION_ERR_NETWORK_UNKNOWN);
	assert_int_equal(scion_connect(sock, (struct sockaddr *)&dst, sizeof(dst), 0), SCION_ERR_NETWORK_UNKNOWN);

	// Binding works, but without a network the socket has no ISD-AS.
	struct sockaddr_in addr = loopback_addr(0);
	assert_int_equal(scion_bind(sock, (struct sockaddr *)&addr, sizeof(addr)), 0);
	scion_ia ia;
	assert_int_equal(scion_getsockname(sock, NULL, NULL, &ia), SCION_ERR_NETWORK_UNKNOWN);

	assert_int_equal(scion_close(sock), 0);
}

static void test_socket_bind_and_getsockname(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	assert_int_equal(scion_getsockname(sock, (struct sockaddr *)&addr, &len, NULL), SCION_ERR_NOT_BOUND);

	bind_loopback(sock);
	struct sockaddr_in bound = bound_address(sock);
	assert_int_equal(bound.sin_family, AF_INET);
	assert_uint_equal(ntohl(bound.sin_addr.s_addr), INADDR_LOOPBACK);
	assert_true(bound.sin_port != 0);

	scion_ia ia;
	assert_int_equal(scion_getsockname(sock, NULL, NULL, &ia), 0);
	assert_true(ia == scion_topology_get_local_ia(fixture->topology));

	len = 1;
	assert_int_equal(scion_getsockname(sock, (struct sockaddr *)&addr, &len, NULL), SCION_ERR_ADDR_BUF_TOO_SMALL);

	assert_int_equal(scion_bind(sock, (struct sockaddr *)&bound, sizeof(bound)), SCION_ERR_ALREADY_BOUND);
}

static void test_socket_bind_errors(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *first = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *second = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(first);
	struct sockaddr_in bound = bound_address(first);

	assert_int_equal(scion_bind(second, (struct sockaddr *)&bound, sizeof(bound)), SCION_ERR_ADDR_IN_USE);

	struct sockaddr_in6 addr6 = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
	assert_int_equal(scion_bind(second, (struct sockaddr *)&addr6, sizeof(addr6)), SCION_ERR_ADDR_FAMILY_MISMATCH);

	struct sockaddr unknown_family = { .sa_family = AF_UNIX };
	assert_int_equal(scion_bind(second, &unknown_family, sizeof(unknown_family)), SCION_ERR_ADDR_FAMILY_UNKNOWN);
}

static void test_socket_options(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	// SCION_SO_DEBUG is handled by the library itself.
	bool debug = true;
	socklen_t len = sizeof(debug);
	assert_int_equal(scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug, &len), 0);
	assert_false(debug);

	debug = true;
	assert_int_equal(scion_setsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug, sizeof(debug)), 0);
	debug = false;
	assert_int_equal(scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug, &len), 0);
	assert_true(debug);

	len = 0;
	assert_int_equal(scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug, &len), SCION_ERR_BUF_TOO_SMALL);

	// Everything else is passed to the underlying socket.
	struct timeval timeout = { .tv_sec = 1, .tv_usec = 500000 };
	assert_int_equal(scion_setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
	struct timeval actual = { 0 };
	len = sizeof(actual);
	assert_int_equal(scion_getsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &actual, &len), 0);
	assert_int_equal(actual.tv_sec, 1);
	assert_int_equal(actual.tv_usec, 500000);

	int unknown_option = 0;
	len = sizeof(unknown_option);
	assert_int_equal(
		scion_getsockopt(sock, SOL_SOCKET, 9999, &unknown_option, &len), SCION_ERR_SOCK_OPT_INVALID);
}

static void test_socket_unsupported_flags(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sock);

	struct sockaddr_in dst = loopback_addr(30000);
	scion_ia local_ia = scion_topology_get_local_ia(fixture->topology);
	assert_int_equal(scion_sendto(sock, "x", 1, MSG_OOB, (struct sockaddr *)&dst, sizeof(dst), local_ia, NULL),
		SCION_ERR_FLAG_NOT_IMPLEMENTED);

	char buf[8];
	assert_int_equal(scion_recv(sock, buf, sizeof(buf), MSG_WAITALL), SCION_ERR_FLAG_NOT_IMPLEMENTED);
}

static void test_socket_send_without_destination(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	// Neither a destination address nor a connected socket.
	assert_int_equal(scion_sendto(sock, "x", 1, 0, NULL, 0, 0, NULL), SCION_ERR_NOT_CONNECTED);
}

static void test_socket_send_path_for_other_destination(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sock);

	scion_ia local_ia = scion_topology_get_local_ia(fixture->topology);
	struct scion_path path = { .src = local_ia, .dst = local_ia + 1, .path_type = SCION_PATH_TYPE_EMPTY };

	struct sockaddr_in dst = loopback_addr(30000);
	assert_int_equal(scion_sendto(sock, "x", 1, 0, (struct sockaddr *)&dst, sizeof(dst), local_ia, &path),
		SCION_ERR_DST_MISMATCH);
}

static void test_socket_connect_address_family_mismatch(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);

	// An IPv6 destination in an IPv4 network.
	struct sockaddr_in6 dst
		= { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT, .sin6_port = htons(30000) };
	scion_ia local_ia = scion_topology_get_local_ia(fixture->topology);
	assert_int_equal(
		scion_connect(sock, (struct sockaddr *)&dst, sizeof(dst), local_ia), SCION_ERR_ADDR_FAMILY_MISMATCH);
}

static void count_policy_calls(struct scion_path_collection *paths, void *ctx)
{
	(void)paths;
	(*(int *)ctx)++;
}

static bool reject_path(struct scion_path *path, void *ctx)
{
	(void)path;
	(void)ctx;
	return false;
}

static void remove_all_paths(struct scion_path_collection *paths, void *ctx)
{
	(void)ctx;
	scion_path_collection_filter(paths, (struct scion_path_predicate){ .fn = reject_path });
}

static void test_socket_sendto_applies_the_policy(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);

	int calls = 0;
	struct scion_policy policy = { .fn = count_policy_calls, .ctx = &calls };
	assert_int_equal(scion_setsockpolicy(sender, &policy), 0);

	assert_int_equal(scion_sendto(sender, "hello", 5, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		5);
	assert_int_equal(calls, 1);
}

static void test_socket_sendto_policy_removes_all_paths(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);

	struct scion_policy policy = { .fn = remove_all_paths, .ctx = NULL };
	assert_int_equal(scion_setsockpolicy(sender, &policy), 0);

	assert_int_equal(scion_sendto(sender, "hello", 5, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		SCION_ERR_NO_PATHS);
}

// The policy is applied when the paths are fetched, so it counts the fetches.
static void test_socket_sendto_fetches_the_paths_once(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);

	int calls = 0;
	struct scion_policy policy = { .fn = count_policy_calls, .ctx = &calls };
	assert_int_equal(scion_setsockpolicy(sender, &policy), 0);

	for (int i = 0; i < 3; i++) {
		assert_int_equal(scion_sendto(sender, "hello", 5, 0, (struct sockaddr *)&receiver_addr,
							 sizeof(receiver_addr), local_ia_of(fixture), NULL),
			5);
	}
	assert_int_equal(calls, 1);
}

static void test_socket_policy_drops_the_cached_paths(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);

	int calls = 0;
	struct scion_policy policy = { .fn = count_policy_calls, .ctx = &calls };
	assert_int_equal(scion_setsockpolicy(sender, &policy), 0);
	assert_int_equal(scion_sendto(sender, "hello", 5, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		5);

	assert_int_equal(scion_setsockpolicy(sender, &policy), 0);
	assert_int_equal(scion_sendto(sender, "hello", 5, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		5);
	assert_int_equal(calls, 2);
}

static void test_socket_udp_round_trip(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	struct sockaddr_in sender_addr = bound_address(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	assert_int_equal(scion_sendto(sender, "hello", 5, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		5);

	char buf[16] = { 0 };
	struct sockaddr_in from;
	socklen_t from_len = sizeof(from);
	scion_ia from_ia = 0;
	struct scion_path *path;
	assert_int_equal(scion_path_create(&path), 0);
	assert_int_equal(
		scion_recvfrom(receiver, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len, &from_ia, path), 5);

	assert_memory_equal(buf, "hello", 5);
	assert_int_equal(from.sin_family, AF_INET);
	assert_uint_equal(ntohl(from.sin_addr.s_addr), INADDR_LOOPBACK);
	assert_int_equal(from.sin_port, sender_addr.sin_port);
	assert_true(from_ia == local_ia_of(fixture));
	assert_int_equal(path->path_type, SCION_PATH_TYPE_EMPTY);

	scion_path_free(path);
}

static void test_socket_empty_payload(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	assert_int_equal(scion_sendto(sender, "", 0, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		0);

	char buf[16];
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), 0), 0);
}

static void test_socket_receive_is_truncated_to_the_buffer(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	assert_int_equal(scion_sendto(sender, "0123456789", 10, 0, (struct sockaddr *)&receiver_addr,
						 sizeof(receiver_addr), local_ia_of(fixture), NULL),
		10);

	char buf[4];
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), 0), 4);
	assert_memory_equal(buf, "0123", 4);
}

// Longer than the head buffer of a receive, so the data continues in the buffers of the caller.
#define LONG_DATA_LEN 3000

static void fill_long_data(uint8_t *data)
{
	for (size_t i = 0; i < LONG_DATA_LEN; i++) {
		data[i] = (uint8_t)(i % 251);
	}
}

// A packet that is much longer than the buffer is truncated, not dropped.
static void test_socket_receive_truncates_a_long_packet(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	uint8_t data[LONG_DATA_LEN];
	fill_long_data(data);
	assert_int_equal(scion_sendto(sender, data, sizeof(data), 0, (struct sockaddr *)&receiver_addr,
						 sizeof(receiver_addr), local_ia_of(fixture), NULL),
		(ssize_t)sizeof(data));

	uint8_t buf[16];
	struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
	assert_int_equal(scion_recvmsg(receiver, &msg, 0, NULL, NULL), (ssize_t)sizeof(buf));
	assert_memory_equal(buf, data, sizeof(buf));
	assert_true((msg.msg_flags & MSG_TRUNC) != 0);
}

// The buffers are parts of one array, so the data that is received in them can be compared at once.
static void receive_long_data_into_buffers(struct socket_fixture *fixture, const size_t *buffer_lens,
	size_t num_buffers, size_t expected_len, bool expected_truncated)
{
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	uint8_t data[LONG_DATA_LEN];
	fill_long_data(data);
	assert_int_equal(scion_sendto(sender, data, sizeof(data), 0, (struct sockaddr *)&receiver_addr,
						 sizeof(receiver_addr), local_ia_of(fixture), NULL),
		(ssize_t)sizeof(data));

	uint8_t buf[LONG_DATA_LEN + 100] = { 0 };
	struct iovec iov[4];
	size_t offset = 0;
	for (size_t i = 0; i < num_buffers; i++) {
		iov[i] = (struct iovec){ .iov_base = buf + offset, .iov_len = buffer_lens[i] };
		offset += buffer_lens[i];
	}
	struct msghdr msg = { .msg_iov = iov, .msg_iovlen = num_buffers };
	assert_int_equal(scion_recvmsg(receiver, &msg, 0, NULL, NULL), (ssize_t)expected_len);
	assert_memory_equal(buf, data, expected_len);
	assert_int_equal((msg.msg_flags & MSG_TRUNC) != 0, expected_truncated);
}

static void test_socket_receive_into_several_buffers(void **state)
{
	const size_t buffer_lens[] = { 7, 0, 1000, LONG_DATA_LEN + 100 - 1007 };
	receive_long_data_into_buffers(*state, buffer_lens, 4, LONG_DATA_LEN, false);
}

static void test_socket_receive_truncates_several_buffers(void **state)
{
	const size_t buffer_lens[] = { 7, 1000, 993 };
	receive_long_data_into_buffers(*state, buffer_lens, 3, 2000, true);
}

static void test_socket_receive_too_many_buffers(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);

	char data[1];
	struct iovec iov[SCION_IOV_MAX + 1];
	for (size_t i = 0; i < SCION_IOV_MAX + 1; i++) {
		iov[i] = (struct iovec){ .iov_base = data, .iov_len = 0 };
	}
	struct msghdr msg = { .msg_iov = iov, .msg_iovlen = SCION_IOV_MAX + 1 };
	assert_int_equal(scion_recvmsg(receiver, &msg, MSG_DONTWAIT, NULL, NULL), SCION_ERR_MSG_TOO_LARGE);
}

static void test_socket_receive_without_data_would_block(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sock);

	char buf[4];
	assert_int_equal(scion_recv(sock, buf, sizeof(buf), MSG_DONTWAIT), SCION_ERR_WOULD_BLOCK);

	set_receive_timeout(sock, 50);
	assert_int_equal(scion_recv(sock, buf, sizeof(buf), 0), SCION_ERR_WOULD_BLOCK);
}

static void test_socket_connected_round_trip(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *client = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *server = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(client);
	struct sockaddr_in client_addr = bound_address(client);
	bind_loopback(server);
	struct sockaddr_in server_addr = bound_address(server);
	set_receive_timeout(client, 1000);
	set_receive_timeout(server, 1000);

	scion_ia local_ia = local_ia_of(fixture);
	assert_int_equal(scion_connect(client, (struct sockaddr *)&server_addr, sizeof(server_addr), local_ia), 0);
	assert_int_equal(scion_connect(server, (struct sockaddr *)&client_addr, sizeof(client_addr), local_ia), 0);

	char buf[16] = { 0 };
	assert_int_equal(scion_send(client, "ping", 4, 0), 4);
	assert_int_equal(scion_recv(server, buf, sizeof(buf), 0), 4);
	assert_memory_equal(buf, "ping", 4);

	assert_int_equal(scion_send(server, "pong", 4, 0), 4);
	assert_int_equal(scion_recv(client, buf, sizeof(buf), 0), 4);
	assert_memory_equal(buf, "pong", 4);
}

static void test_socket_connected_ignores_other_senders(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *peer = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *stranger = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *server = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(peer);
	struct sockaddr_in peer_addr = bound_address(peer);
	bind_loopback(stranger);
	bind_loopback(server);
	struct sockaddr_in server_addr = bound_address(server);
	set_receive_timeout(server, 1000);

	assert_int_equal(scion_connect(server, (struct sockaddr *)&peer_addr, sizeof(peer_addr), local_ia_of(fixture)), 0);

	// The stranger's packet arrives first but must be skipped.
	assert_int_equal(scion_sendto(stranger, "stranger", 8, 0, (struct sockaddr *)&server_addr, sizeof(server_addr),
						 local_ia_of(fixture), NULL),
		8);
	assert_int_equal(scion_sendto(peer, "peer", 4, 0, (struct sockaddr *)&server_addr, sizeof(server_addr),
						 local_ia_of(fixture), NULL),
		4);

	char buf[16] = { 0 };
	assert_int_equal(scion_recv(server, buf, sizeof(buf), 0), 4);
	assert_memory_equal(buf, "peer", 4);
}

static void test_socket_scmp_echo_round_trip(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	uint8_t data[] = { 1, 2, 3 };
	struct scion_scmp_echo echo
		= { .type = SCION_SCMP_TYPE_ECHO_REQUEST, .id = 7, .seqno = 3, .data = data, .data_length = sizeof(data) };
	uint8_t request[scion_scmp_echo_len(&echo)];
	assert_int_equal(scion_scmp_echo_serialize(&echo, request, sizeof(request)), 0);

	assert_int_equal(scion_sendto(sender, request, sizeof(request), 0, (struct sockaddr *)&receiver_addr,
						 sizeof(receiver_addr), local_ia_of(fixture), NULL),
		(ssize_t)sizeof(request));

	uint8_t buf[32];
	struct sockaddr_in from;
	socklen_t from_len = sizeof(from);
	assert_int_equal(scion_recvfrom(receiver, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len, NULL, NULL),
		(ssize_t)sizeof(request));

	struct scion_scmp_echo received;
	assert_int_equal(scion_scmp_echo_deserialize(buf, sizeof(request), &received), 0);
	assert_int_equal(received.type, SCION_SCMP_TYPE_ECHO_REQUEST);
	assert_uint_equal(received.id, 7);
	assert_uint_equal(received.seqno, 3);
	assert_uint_equal(received.data_length, sizeof(data));
	assert_memory_equal(received.data, data, sizeof(data));

	// SCMP has no ports.
	assert_uint_equal(ntohl(from.sin_addr.s_addr), INADDR_LOOPBACK);
	assert_int_equal(from.sin_port, 0);
}

struct scmp_error_record {
	int calls;
	enum scion_scmp_type type;
	uint8_t code;
	uint16_t packet_length;
};

static void record_scmp_error(const struct scion_scmp_error *scmp_error, void *ctx)
{
	struct scmp_error_record *record = ctx;
	record->calls++;
	record->type = scmp_error->type;
	record->code = scmp_error->code;
	record->packet_length = scmp_error->packet_length;
}

// The automated version of the scmp_error and scmp_error_generator examples.
static void test_socket_scmp_error_calls_the_callback(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *generator = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	struct sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 100);

	struct scmp_error_record record = { 0 };
	struct scion_scmp_error_handler handler = { .fn = record_scmp_error, .ctx = &record };
	assert_int_equal(scion_setsockerrhandler(sock, &handler), 0);

	// Destination unreachable, code 4 (port unreachable), with two bytes of the offending packet.
	const uint8_t error[] = { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
	assert_int_equal(scion_sendto(generator, error, sizeof(error), 0, (struct sockaddr *)&sock_addr, sizeof(sock_addr),
						 local_ia_of(fixture), NULL),
		(ssize_t)sizeof(error));

	// The error is not returned as data.
	char buf[16];
	assert_int_equal(scion_recv(sock, buf, sizeof(buf), 0), SCION_ERR_WOULD_BLOCK);

	assert_int_equal(record.calls, 1);
	assert_int_equal(record.type, 1);
	assert_int_equal(record.code, 4);
	assert_uint_equal(record.packet_length, 2);
}

static void test_socket_scmp_error_with_small_buffer(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *generator = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	struct sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 100);

	struct scmp_error_record record = { 0 };
	struct scion_scmp_error_handler handler = { .fn = record_scmp_error, .ctx = &record };
	assert_int_equal(scion_setsockerrhandler(sock, &handler), 0);

	struct scion_scmp_error error = { .type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN,
		.info.external_interface_down = { .ia = local_ia_of(fixture), .interface = 5 } };
	uint8_t message[64];
	size_t message_len = scion_scmp_error_len(&error);
	assert_true(message_len <= sizeof(message));
	assert_int_equal(scion_scmp_error_serialize(&error, message, sizeof(message)), 0);
	assert_int_equal(scion_sendto(generator, message, message_len, 0, (struct sockaddr *)&sock_addr, sizeof(sock_addr),
						 local_ia_of(fixture), NULL),
		(ssize_t)message_len);

	// The buffer is smaller than the error message
	char buf[4];
	assert_int_equal(scion_recv(sock, buf, sizeof(buf), 0), SCION_ERR_WOULD_BLOCK);

	assert_int_equal(record.calls, 1);
	assert_int_equal(record.type, SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN);
}

static void test_socket_invalid_scmp_error_is_ignored(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *generator = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	struct sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 100);

	struct scmp_error_record record = { 0 };
	struct scion_scmp_error_handler handler = { .fn = record_scmp_error, .ctx = &record };
	assert_int_equal(scion_setsockerrhandler(sock, &handler), 0);

	// Type 3 is not defined, and the second message is too short for its type.
	const uint8_t unknown_type[] = { 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	const uint8_t too_short[] = { 0x01, 0x04, 0x00, 0x00 };
	const uint8_t *errors[] = { unknown_type, too_short };
	const size_t sizes[] = { sizeof(unknown_type), sizeof(too_short) };
	for (size_t i = 0; i < 2; i++) {
		assert_int_equal(scion_sendto(generator, errors[i], sizes[i], 0, (struct sockaddr *)&sock_addr,
							 sizeof(sock_addr), local_ia_of(fixture), NULL),
			(ssize_t)sizes[i]);

		char buf[16];
		assert_int_equal(scion_recv(sock, buf, sizeof(buf), 0), SCION_ERR_WOULD_BLOCK);
	}

	assert_int_equal(record.calls, 0);
}

static void test_socket_scmp_informational_message_is_not_an_error(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *generator = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	struct sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 100);

	struct scmp_error_record record = { 0 };
	struct scion_scmp_error_handler handler = { .fn = record_scmp_error, .ctx = &record };
	assert_int_equal(scion_setsockerrhandler(sock, &handler), 0);

	// An echo request is neither an error nor UDP, so a UDP socket skips it.
	const uint8_t echo[] = { 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01 };
	assert_int_equal(scion_sendto(generator, echo, sizeof(echo), 0, (struct sockaddr *)&sock_addr, sizeof(sock_addr),
						 local_ia_of(fixture), NULL),
		(ssize_t)sizeof(echo));

	char buf[16];
	assert_int_equal(scion_recv(sock, buf, sizeof(buf), 0), SCION_ERR_WOULD_BLOCK);
	assert_int_equal(record.calls, 0);
}

// Builds a path of two hop fields, from this AS through interface 11 to a neighbor entered through interface 12.
static void init_two_hop_path(struct scion_path *path, struct scion_path_raw *raw_path, uint8_t *buf,
	struct sockaddr_in next_hop, scion_ia ia)
{
	struct scion_path_meta_hdr hdr = { .seg_len = { 2, 0, 0 } };
	struct scion_info_field info = { .cons_dir = true };
	struct scion_hop_field hops[2] = { { .exp_time = 63, .cons_egress = 11 }, { .exp_time = 63, .cons_ingress = 12 } };

	struct scion_list *info_fields = scion_list_create(SCION_LIST_NO_FREE_VALUES);
	struct scion_list *hop_fields = scion_list_create(SCION_LIST_NO_FREE_VALUES);
	scion_list_append(info_fields, &info);
	scion_list_append(hop_fields, &hops[0]);
	scion_list_append(hop_fields, &hops[1]);
	assert_int_equal(scion_path_serialize(&hdr, info_fields, hop_fields, buf), 0);
	scion_list_free(info_fields);
	scion_list_free(hop_fields);

	raw_path->raw = buf;
	raw_path->length = SCION_META_LEN + SCION_INFO_LEN + 2 * SCION_HOP_LEN;

	*path = (struct scion_path) { .src = ia, .dst = ia, .path_type = SCION_PATH_TYPE_SCION, .raw_path = raw_path };
	memcpy(&path->underlay_next_hop.addr, &next_hop, sizeof(next_hop));
	path->underlay_next_hop.addrlen = sizeof(next_hop);
	path->underlay_next_hop.addr_family = SCION_AF_INET;
}

// A traceroute as the command does it, with a socket that plays the border router.
static void test_socket_traceroute_with_router_alert(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *tracer = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *router = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(tracer);
	bind_loopback(router);
	struct sockaddr_in tracer_addr = bound_address(tracer);
	struct sockaddr_in router_addr = bound_address(router);
	set_receive_timeout(tracer, 1000);
	set_receive_timeout(router, 1000);

	scion_ia ia = local_ia_of(fixture);
	uint8_t raw[SCION_META_LEN + SCION_INFO_LEN + 2 * SCION_HOP_LEN];
	struct scion_path_raw raw_path;
	struct scion_path path;
	init_two_hop_path(&path, &raw_path, raw, router_addr, ia);
	struct scion_path *received_path;
	assert_int_equal(scion_path_create(&received_path), 0);

	for (size_t interface_index = 0; interface_index < 2; interface_index++) {
		// Request, the router alert is set for one interface
		assert_int_equal(scion_path_set_router_alert(&path, interface_index), 0);
		struct scion_scmp_traceroute request = { .type = SCION_SCMP_TYPE_TRACEROUTE_REQUEST,
			.id = ntohs(tracer_addr.sin_port),
			.seqno = (uint16_t)interface_index };
		uint8_t buf[SCION_SCMP_TRACEROUTE_LEN];
		assert_int_equal(scion_scmp_traceroute_serialize(&request, buf, sizeof(buf)), 0);
		assert_int_equal(scion_sendto(tracer, buf, sizeof(buf), 0, (struct sockaddr *)&router_addr,
							 sizeof(router_addr), ia, &path),
			(ssize_t)sizeof(buf));

		// The router sees the request and the path with the flag
		struct sockaddr_in from;
		socklen_t from_len = sizeof(from);
		assert_int_equal(
			scion_recvfrom(router, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len, NULL, received_path),
			(ssize_t)sizeof(buf));

		struct scion_scmp_traceroute received;
		assert_int_equal(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &received), 0);
		assert_int_equal(received.type, SCION_SCMP_TYPE_TRACEROUTE_REQUEST);
		assert_uint_equal(received.id, ntohs(tracer_addr.sin_port));
		assert_uint_equal(received.seqno, interface_index);

		struct scion_path_fields fields;
		assert_int_equal(
			scion_path_deserialize(received_path->raw_path->raw, received_path->raw_path->length, &fields), 0);
		// Interface 11 is left through the egress interface of the first hop field, 12 is entered through the
		// ingress interface of the second one.
		assert_int_equal(fields.hop_fields[0].egress_router_alert, interface_index == 0);
		assert_false(fields.hop_fields[0].ingress_router_alert);
		assert_int_equal(fields.hop_fields[1].ingress_router_alert, interface_index == 1);
		assert_false(fields.hop_fields[1].egress_router_alert);

		// The router answers, the socket accepts the reply although it does not come from the destination
		struct scion_scmp_traceroute reply = { .type = SCION_SCMP_TYPE_TRACEROUTE_REPLY,
			.id = received.id,
			.seqno = received.seqno,
			.ia = ia,
			.interface = interface_index == 0 ? 11 : 12 };
		assert_int_equal(scion_scmp_traceroute_serialize(&reply, buf, sizeof(buf)), 0);
		assert_int_equal(scion_sendto(router, buf, sizeof(buf), 0, (struct sockaddr *)&tracer_addr,
							 sizeof(tracer_addr), ia, NULL),
			(ssize_t)sizeof(buf));

		from_len = sizeof(from);
		assert_int_equal(
			scion_recvfrom(tracer, buf, sizeof(buf), 0, (struct sockaddr *)&from, &from_len, NULL, NULL),
			(ssize_t)sizeof(buf));
		assert_int_equal(scion_scmp_traceroute_deserialize(buf, sizeof(buf), &received), 0);
		assert_int_equal(received.type, SCION_SCMP_TYPE_TRACEROUTE_REPLY);
		assert_uint_equal(received.seqno, interface_index);
		assert_true(received.ia == ia);
		assert_uint_equal(received.interface, interface_index == 0 ? 11 : 12);
		assert_uint_equal(ntohl(from.sin_addr.s_addr), INADDR_LOOPBACK);
	}

	scion_path_free(received_path);
}

// The buffers of a message are sent from where they are, in one packet.
static void test_socket_sendmsg_gathers_the_buffers(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);

	char first[] = "he";
	char empty[] = "";
	char last[] = "llo";
	struct iovec iov[] = { { .iov_base = first, .iov_len = 2 }, { .iov_base = empty, .iov_len = 0 },
		{ .iov_base = last, .iov_len = 3 } };
	struct msghdr msg = {
		.msg_name = &receiver_addr, .msg_namelen = sizeof(receiver_addr), .msg_iov = iov, .msg_iovlen = 3
	};
	assert_int_equal(scion_sendmsg(sender, &msg, 0, local_ia_of(fixture), NULL), 5);

	char buf[16] = { 0 };
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), 0), 5);
	assert_memory_equal(buf, "hello", 5);
}

static void test_socket_sendmsg_too_many_buffers(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct sockaddr_in dst = loopback_addr(30000);

	char data[] = "x";
	// More buffers than a message can have
	struct iovec iov[SCION_IOV_MAX + 1];
	for (size_t i = 0; i < SCION_IOV_MAX + 1; i++) {
		iov[i] = (struct iovec){ .iov_base = data, .iov_len = 0 };
	}
	struct msghdr msg = {
		.msg_name = &dst, .msg_namelen = sizeof(dst), .msg_iov = iov, .msg_iovlen = SCION_IOV_MAX + 1
	};
	assert_int_equal(scion_sendmsg(sender, &msg, 0, local_ia_of(fixture), NULL), SCION_ERR_MSG_TOO_LARGE);
}

#ifdef __linux__
static void test_socket_receive_no_control_messages(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	assert_int_equal(scion_sendto(sender, "x", 1, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		1);

	char buf[16];
	union control_buffer control;
	struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
	struct msghdr msg
		= { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control.buf, .msg_controllen = sizeof(control.buf) };
	assert_int_equal(scion_recvmsg(receiver, &msg, 0, NULL, NULL), 1);
	assert_int_equal(msg.msg_controllen, 0);
}

// Finds the timestamps in the control messages of a received message.
static struct scm_timestamping find_timestamps(struct msghdr *msg)
{
	for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg); cmsg != NULL; cmsg = CMSG_NXTHDR(msg, cmsg)) {
		if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_TIMESTAMPING) {
			struct scm_timestamping timestamps;
			assert_true(cmsg->cmsg_len >= CMSG_LEN(sizeof(timestamps)));
			memcpy(&timestamps, CMSG_DATA(cmsg), sizeof(timestamps));
			return timestamps;
		}
	}

	fail_msg("no SCM_TIMESTAMPING control message");
	return (struct scm_timestamping) { 0 };
}

static void test_socket_receive_error_queue(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(sender, 1000);

	int timestamping = SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE;
	assert_int_equal(scion_setsockopt(sender, SOL_SOCKET, SO_TIMESTAMPING, &timestamping, sizeof(timestamping)), 0);

	assert_int_equal(scion_sendto(sender, "x", 1, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		1);

	// The buffer has room for the timestamp only, the error message that comes with it is cut off.
	union control_buffer control;
	struct msghdr msg = { .msg_control = control.buf, .msg_controllen = sizeof(control.buf) };
	assert_int_equal(scion_recvmsg(sender, &msg, MSG_ERRQUEUE, NULL, NULL), 0);

	struct scm_timestamping timestamps = find_timestamps(&msg);
	assert_true(timestamps.ts[0].tv_sec > 0);
}

static void test_socket_send_control_message(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);

	// The control messages of the underlying socket have no meaning for a SCION socket.
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} control;
	char data[] = "x";
	struct iovec iov = { .iov_base = data, .iov_len = 1 };
	struct msghdr msg = { .msg_name = &receiver_addr,
		.msg_namelen = sizeof(receiver_addr),
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = control.buf,
		.msg_controllen = sizeof(control.buf) };
	int tos = 0;
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = IPPROTO_IP;
	cmsg->cmsg_type = IP_TOS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(tos));
	memcpy(CMSG_DATA(cmsg), &tos, sizeof(tos));

	assert_int_equal(scion_sendmsg(sender, &msg, 0, local_ia_of(fixture), NULL), SCION_ERR_CONTROL_MSG_NOT_IMPLEMENTED);
}

// Receives a packet with the options for the control messages of the underlying socket set on the receiver.
static void receive_with_control_messages(struct socket_fixture *fixture, int timestamping, struct msghdr *msg,
	struct iovec *iov, char *buf, size_t buf_len, char *control, size_t control_len)
{
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);
	struct sockaddr_in receiver_addr = bound_address(receiver);

	// The underlying socket returns the destination address of the packet in a control message.
	int on = 1;
	assert_int_equal(scion_setsockopt(receiver, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)), 0);
	if (timestamping != 0) {
		assert_int_equal(
			scion_setsockopt(receiver, SOL_SOCKET, SO_TIMESTAMPING, &timestamping, sizeof(timestamping)), 0);
		wait_for_kernel_timestamping();
	}

	assert_int_equal(scion_sendto(sender, "x", 1, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		1);

	*iov = (struct iovec) { .iov_base = buf, .iov_len = buf_len };
	*msg = (struct msghdr) { .msg_iov = iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = control_len };
	assert_int_equal(scion_recvmsg(receiver, msg, 0, NULL, NULL), 1);
}

static void test_socket_receive_drops_control_messages(void **state)
{
	struct msghdr msg;
	struct iovec iov;
	char buf[16];
	union {
		char buf[256];
		struct cmsghdr align;
	} control;
	receive_with_control_messages(*state, 0, &msg, &iov, buf, sizeof(buf), control.buf, sizeof(control.buf));

	assert_int_equal(msg.msg_controllen, 0);
}

static void test_socket_receive_keeps_the_timestamps(void **state)
{
	struct msghdr msg;
	struct iovec iov;
	char buf[16];
	union {
		char buf[256];
		struct cmsghdr align;
	} control;
	receive_with_control_messages(*state, SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_RX_SOFTWARE, &msg, &iov, buf,
		sizeof(buf), control.buf, sizeof(control.buf));

	// The timestamps are the only control message that remains.
	assert_int_equal(msg.msg_controllen, CMSG_SPACE(sizeof(struct scm_timestamping)));
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	assert_non_null(cmsg);
	assert_int_equal(cmsg->cmsg_level, SOL_SOCKET);
	assert_int_equal(cmsg->cmsg_type, SCM_TIMESTAMPING);
	assert_null(CMSG_NXTHDR(&msg, cmsg));
}

static void test_socket_receive_empty_error_queue(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sock);

	union control_buffer control;
	struct msghdr msg = { .msg_control = control.buf, .msg_controllen = sizeof(control.buf) };
	assert_int_equal(scion_recvmsg(sock, &msg, MSG_ERRQUEUE | MSG_DONTWAIT, NULL, NULL), SCION_ERR_WOULD_BLOCK);
}
#endif

static int count_open_file_descriptors(void)
{
	int count = 0;
	for (int fd = 0; fd < 1024; fd++) {
		if (fcntl(fd, F_GETFD) != -1) {
			count++;
		}
	}
	return count;
}

static void test_socket_creation_failure_does_not_leak_the_descriptor(void **state)
{
	struct socket_fixture *fixture = *state;

	// Without a border router, scion_socket fails after it has created the underlying socket.
	scion_list_free(fixture->topology->border_routers);
	fixture->topology->border_routers = scion_list_create(SCION_LIST_CUSTOM_FREE(free_test_border_router));

	int open_before = count_open_file_descriptors();
	struct scion_socket *sock;
	assert_int_equal(scion_socket(&sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, fixture->network),
		SCION_ERR_TOPOLOGY_INVALID);
	assert_int_equal(count_open_file_descriptors(), open_before);
}

// A SCION packet with an empty path, a UDP next header and a 3 byte payload.
// clang-format off
static const uint8_t well_formed_packet[] = {
	0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x03,
	0x00, 0x00, 0x00, 0x00,
	0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x21,
	0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21,
	0x7f, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01,
	0x61, 0x62, 0x63,
};
// clang-format on

#define WELL_FORMED_HDR_LEN 36

// Sends raw bytes to the underlying socket, as any host that can reach the port could.
static void inject_packet(const struct sockaddr_in *to, const uint8_t *packet, size_t length)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	assert_true(fd >= 0);
	ssize_t sent = sendto(fd, packet, length, 0, (const struct sockaddr *)to, sizeof(*to));
	close(fd);
	assert_int_equal(sent, (ssize_t)length);
}

// Adds the message of a raw packet, with its checksum, to the checksum. The result is 0 if the checksum is correct.
static uint16_t verify_checksum(const uint8_t *buf, size_t len)
{
	struct scion_packet packet = { 0 };
	assert_int_equal(scion_packet_deserialize(buf, len, &packet), 0);
	assert_int_equal(len, scion_packet_len(&packet));

	struct scion_checksum checksum;
	scion_checksum_init(&checksum, &packet, packet.payload_len, packet.next_hdr);
	scion_checksum_add(&checksum, packet.payload, packet.payload_len);
	return scion_checksum_finish(&checksum);
}

// Sets the checksum of a raw packet that a test changed, so that only the change makes it invalid.
static void refresh_checksum(uint8_t *buf, size_t len)
{
	struct scion_packet packet = { 0 };
	assert_int_equal(scion_packet_deserialize(buf, len, &packet), 0);
	uint8_t *checksum_field = buf + scion_packet_hdr_len(&packet) + (packet.next_hdr == SCION_PROTO_UDP ? 6 : 2);
	scion_store_be16(checksum_field, 0);

	struct scion_checksum checksum;
	scion_checksum_init(&checksum, &packet, packet.payload_len, packet.next_hdr);
	scion_checksum_add(&checksum, packet.payload, packet.payload_len);
	scion_store_be16(checksum_field, scion_checksum_finish(&checksum));
}

static void test_socket_connected_ignores_other_ases(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *peer = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(peer);
	bind_loopback(receiver);
	struct sockaddr_in peer_addr = bound_address(peer);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	scion_ia local_ia = local_ia_of(fixture);
	set_receive_timeout(receiver, 100);
	assert_int_equal(scion_connect(receiver, (struct sockaddr *)&peer_addr, sizeof(peer_addr), local_ia), 0);

	// Capture a valid packet so that only the source IA differs in the rejected packet.
	assert_int_equal(
		scion_sendto(peer, "peer", 4, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr), local_ia, NULL), 4);
	uint8_t packet[128];
	ssize_t length = recv(receiver->socket_fd, packet, sizeof(packet), 0);
	assert_true(length >= WELL_FORMED_HDR_LEN);
	scion_store_be64(packet + SCION_CMN_HDR_LEN + SCION_IA_BYTES, local_ia + 1);
	refresh_checksum(packet, (size_t)length);
	inject_packet(&receiver_addr, packet, (size_t)length);

	assert_int_equal(
		scion_sendto(peer, "peer", 4, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr), local_ia, NULL), 4);
	char buf[16];
	scion_ia src_ia = 0;
	assert_int_equal(scion_recvfrom(receiver, buf, sizeof(buf), 0, NULL, NULL, &src_ia, NULL), 4);
	assert_int_equal(src_ia, local_ia);
	assert_memory_equal(buf, "peer", 4);
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), MSG_DONTWAIT), SCION_ERR_WOULD_BLOCK);
}

static void test_socket_receive_skips_malformed_packets(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 100);

	// Shorter than the common header.
	inject_packet(&receiver_addr, well_formed_packet, 5);

	// The address header is cut off.
	inject_packet(&receiver_addr, well_formed_packet, 27);

	// The payload is shorter than announced.
	inject_packet(&receiver_addr, well_formed_packet, sizeof(well_formed_packet) - 1);

	// The hdr_len is shorter than the headers.
	uint8_t bad_hdr_len[sizeof(well_formed_packet)];
	memcpy(bad_hdr_len, well_formed_packet, sizeof(bad_hdr_len));
	bad_hdr_len[5] = (WELL_FORMED_HDR_LEN - 4) / 4;
	inject_packet(&receiver_addr, bad_hdr_len, sizeof(bad_hdr_len));

	// An empty path with a path header.
	uint8_t extra_path_header[sizeof(well_formed_packet) + 4];
	memcpy(extra_path_header, well_formed_packet, WELL_FORMED_HDR_LEN);
	extra_path_header[5] = (WELL_FORMED_HDR_LEN + 4) / 4;
	memset(&extra_path_header[WELL_FORMED_HDR_LEN], 0xff, 4);
	memcpy(&extra_path_header[WELL_FORMED_HDR_LEN + 4], "abc", 3);
	inject_packet(&receiver_addr, extra_path_header, sizeof(extra_path_header));

	// All of them are skipped.
	char buf[16];
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), 0), SCION_ERR_WOULD_BLOCK);

	// The socket keeps working.
	assert_int_equal(scion_sendto(sender, "ok", 2, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr),
						 local_ia_of(fixture), NULL),
		2);
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), 0), 2);
	assert_memory_equal(buf, "ok", 2);
}

static void test_socket_peek_skips_ignored_packets(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *peer = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *stranger = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *generator = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(peer);
	bind_loopback(stranger);
	bind_loopback(generator);
	bind_loopback(receiver);
	struct sockaddr_in peer_addr = bound_address(peer);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	scion_ia local_ia = local_ia_of(fixture);
	set_receive_timeout(receiver, 100);
	assert_int_equal(scion_connect(receiver, (struct sockaddr *)&peer_addr, sizeof(peer_addr), local_ia), 0);
	struct scmp_error_record record = { 0 };
	struct scion_scmp_error_handler handler = { .fn = record_scmp_error, .ctx = &record };
	assert_int_equal(scion_setsockerrhandler(receiver, &handler), 0);

	// A malformed packet, a packet from another sender and an SCMP error are ignored.
	inject_packet(&receiver_addr, well_formed_packet, 5);
	assert_int_equal(
		scion_sendto(stranger, "other", 5, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr), local_ia, NULL),
		5);

	// A destination unreachable error with a 2 byte quoted packet.
	const uint8_t error[] = { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
	assert_int_equal(scion_sendto(generator, error, sizeof(error), 0, (struct sockaddr *)&receiver_addr,
						 sizeof(receiver_addr), local_ia, NULL),
		(ssize_t)sizeof(error));
	assert_int_equal(
		scion_sendto(peer, "peer", 4, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr), local_ia, NULL), 4);

	// Peeking skips the ignored packets and leaves the packet of the peer queued.
	char buf[16];
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), MSG_PEEK | MSG_DONTWAIT), 4);
	assert_memory_equal(buf, "peer", 4);
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), MSG_PEEK), 4);
	assert_memory_equal(buf, "peer", 4);
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), 0), 4);
	assert_memory_equal(buf, "peer", 4);
	assert_int_equal(record.calls, 1);

	// Peeking at only ignored packets consumes them.
	inject_packet(&receiver_addr, well_formed_packet, 5);
	assert_int_equal(scion_sendto(generator, error, sizeof(error), 0, (struct sockaddr *)&receiver_addr,
						 sizeof(receiver_addr), local_ia, NULL),
		(ssize_t)sizeof(error));
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), MSG_PEEK), SCION_ERR_WOULD_BLOCK);
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), MSG_DONTWAIT), SCION_ERR_WOULD_BLOCK);
	assert_int_equal(record.calls, 2);
}

// Captures a packet from a sender to a receiver at the underlying socket of the receiver.
static size_t capture_packet(struct scion_socket *sender, struct scion_socket *receiver, const char *data,
	scion_ia dst_ia, uint8_t *packet, size_t packet_len)
{
	struct sockaddr_in receiver_addr = bound_address(receiver);
	size_t data_len = strlen(data);
	assert_int_equal(
		scion_sendto(sender, data, data_len, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr), dst_ia, NULL),
		(ssize_t)data_len);
	ssize_t length = recv(receiver->socket_fd, packet, packet_len, 0);
	assert_true(length >= WELL_FORMED_HDR_LEN);
	return (size_t)length;
}

// Injects changed packets, then sends a valid one, which is the only one that is received.
static void assert_only_valid_packet_received(
	struct scion_socket *sender, struct scion_socket *receiver, scion_ia local_ia)
{
	struct sockaddr_in receiver_addr = bound_address(receiver);
	assert_int_equal(
		scion_sendto(sender, "ok", 2, 0, (struct sockaddr *)&receiver_addr, sizeof(receiver_addr), local_ia, NULL), 2);
	char buf[16];
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), 0), 2);
	assert_memory_equal(buf, "ok", 2);
	assert_int_equal(scion_recv(receiver, buf, sizeof(buf), MSG_DONTWAIT), SCION_ERR_WOULD_BLOCK);
}

static void test_socket_udp_checksum_is_sent(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	set_receive_timeout(receiver, 1000);

	// Odd and even lengths
	const char *data[] = { "", "a", "hello", "hello!" };
	for (size_t i = 0; i < sizeof(data) / sizeof(data[0]); i++) {
		uint8_t packet[128];
		size_t length = capture_packet(sender, receiver, data[i], local_ia_of(fixture), packet, sizeof(packet));
		assert_int_equal(verify_checksum(packet, length), 0);
	}
}

static void test_socket_udp_checksum_of_several_buffers(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	char first[] = "hel";
	char last[] = "lo!";
	struct iovec iov[] = { { .iov_base = first, .iov_len = 3 }, { .iov_base = last, .iov_len = 3 } };
	struct msghdr msg = {
		.msg_name = &receiver_addr, .msg_namelen = sizeof(receiver_addr), .msg_iov = iov, .msg_iovlen = 2
	};
	assert_int_equal(scion_sendmsg(sender, &msg, 0, local_ia_of(fixture), NULL), 6);

	uint8_t packet[128];
	ssize_t length = recv(receiver->socket_fd, packet, sizeof(packet), 0);
	assert_true(length > 0);
	assert_int_equal(verify_checksum(packet, (size_t)length), 0);
}

// The checksum of an SCMP message is in the buffers of the caller, which are not changed. The header of the message
// can be split over them.
static void test_socket_scmp_checksum_is_sent(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	set_receive_timeout(receiver, 1000);

	uint8_t data[] = { 1, 2, 3 };
	struct scion_scmp_echo echo = {
		.type = SCION_SCMP_TYPE_ECHO_REQUEST, .id = 7, .seqno = 3, .data = data, .data_length = sizeof(data)
	};
	uint8_t request[scion_scmp_echo_len(&echo)];
	assert_int_equal(scion_scmp_echo_serialize(&echo, request, sizeof(request)), 0);
	request[2] = 0xde;
	request[3] = 0xad;
	uint8_t original[sizeof(request)];
	memcpy(original, request, sizeof(request));

	struct iovec iov[] = { { .iov_base = request, .iov_len = 1 }, { .iov_base = request + 1, .iov_len = 0 },
		{ .iov_base = request + 1, .iov_len = 2 }, { .iov_base = request + 3, .iov_len = sizeof(request) - 3 } };
	struct msghdr msg = {
		.msg_name = &receiver_addr, .msg_namelen = sizeof(receiver_addr), .msg_iov = iov, .msg_iovlen = 4
	};
	assert_int_equal(scion_sendmsg(sender, &msg, 0, local_ia_of(fixture), NULL), (ssize_t)sizeof(request));
	assert_memory_equal(request, original, sizeof(request));

	uint8_t packet[128];
	ssize_t length = recv(receiver->socket_fd, packet, sizeof(packet), 0);
	assert_true(length > (ssize_t)sizeof(request));
	assert_int_equal(verify_checksum(packet, (size_t)length), 0);

	// Only the checksum differs from the message of the caller
	const uint8_t *message = packet + length - sizeof(request);
	assert_memory_equal(message, request, 2);
	assert_memory_equal(message + 4, request + 4, sizeof(request) - 4);
}

static void test_socket_scmp_message_shorter_than_header(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);

	const uint8_t message[] = { 0x80, 0x00, 0x00 };
	assert_int_equal(scion_sendto(sender, message, sizeof(message), 0, (struct sockaddr *)&receiver_addr,
						 sizeof(receiver_addr), local_ia_of(fixture), NULL),
		SCION_ERR_PACKET_FIELD_INVALID);
}

static void test_socket_ignores_wrong_checksums(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	scion_ia local_ia = local_ia_of(fixture);
	set_receive_timeout(receiver, 1000);

	uint8_t packet[128];
	size_t length = capture_packet(sender, receiver, "data", local_ia, packet, sizeof(packet));

	// A changed byte of the data
	uint8_t changed[sizeof(packet)];
	memcpy(changed, packet, length);
	changed[length - 1] ^= 0x01;
	inject_packet(&receiver_addr, changed, length);

	// No checksum, as earlier versions sent. It is in the UDP header, before the 4 bytes of data.
	memcpy(changed, packet, length);
	scion_store_be16(changed + length - 4 - SCION_UDP_HDR_LEN + 6, 0);
	inject_packet(&receiver_addr, changed, length);

	assert_only_valid_packet_received(sender, receiver, local_ia);
}

// An SCMP error with a wrong checksum does not reach the handler.
static void test_socket_ignores_wrong_scmp_checksums(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *generator = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	struct scion_socket *sock = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(generator);
	bind_loopback(sock);
	struct sockaddr_in sock_addr = bound_address(sock);
	set_receive_timeout(sock, 1000);

	struct scmp_error_record record = { 0 };
	struct scion_scmp_error_handler handler = { .fn = record_scmp_error, .ctx = &record };
	assert_int_equal(scion_setsockerrhandler(sock, &handler), 0);

	const uint8_t error[] = { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
	assert_int_equal(scion_sendto(generator, error, sizeof(error), 0, (struct sockaddr *)&sock_addr, sizeof(sock_addr),
						 local_ia_of(fixture), NULL),
		(ssize_t)sizeof(error));
	uint8_t packet[128];
	ssize_t length = recv(sock->socket_fd, packet, sizeof(packet), 0);
	assert_true(length > 0);
	packet[length - 1] ^= 0x01;
	inject_packet(&sock_addr, packet, (size_t)length);

	char buf[16];
	assert_int_equal(scion_recv(sock, buf, sizeof(buf), MSG_DONTWAIT), SCION_ERR_WOULD_BLOCK);
	assert_int_equal(record.calls, 0);
}

static void test_socket_ignores_other_destination_ases(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	scion_ia local_ia = local_ia_of(fixture);
	set_receive_timeout(receiver, 1000);

	uint8_t packet[128];
	size_t length = capture_packet(sender, receiver, "data", local_ia, packet, sizeof(packet));
	scion_store_be64(packet + SCION_CMN_HDR_LEN, local_ia + 1);
	refresh_checksum(packet, length);
	assert_int_equal(verify_checksum(packet, length), 0);
	inject_packet(&receiver_addr, packet, length);

	assert_only_valid_packet_received(sender, receiver, local_ia);
}

static void test_socket_ignores_unknown_versions(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *sender = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *receiver = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(sender);
	bind_loopback(receiver);
	struct sockaddr_in receiver_addr = bound_address(receiver);
	scion_ia local_ia = local_ia_of(fixture);
	set_receive_timeout(receiver, 1000);

	// The version is not covered by the checksum
	uint8_t packet[128];
	size_t length = capture_packet(sender, receiver, "data", local_ia, packet, sizeof(packet));
	packet[0] |= 0x10;
	inject_packet(&receiver_addr, packet, length);

	assert_only_valid_packet_received(sender, receiver, local_ia);
}

struct recording_ctx {
	int calls;
	const struct scion_path *last_current;
	struct scion_path *last_chosen;
	bool no_path;
};

static struct scion_path *recording_select(
	struct scion_path_collection *paths, const struct scion_path *current, void *ctx)
{
	struct recording_ctx *state = ctx;
	state->calls++;
	state->last_current = current;
	state->last_chosen = state->no_path ? NULL : scion_path_collection_first(paths);
	return state->last_chosen;
}

// A client that is connected to a server in the local AS.
static struct scion_socket *connect_to_server(
	struct socket_fixture *fixture, struct scion_socket **server, struct sockaddr_in *server_addr)
{
	struct scion_socket *client = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	*server = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(*server);
	*server_addr = bound_address(*server);
	set_receive_timeout(*server, 1000);

	assert_int_equal(
		scion_connect(client, (struct sockaddr *)server_addr, sizeof(*server_addr), local_ia_of(fixture)), 0);
	return client;
}

static void assert_received(struct scion_socket *server, const char *message)
{
	char buf[16] = { 0 };
	assert_int_equal(scion_recv(server, buf, sizeof(buf), 0), (ssize_t)strlen(message));
	assert_memory_equal(buf, message, strlen(message));
}

static void test_socket_selector_is_asked_for_every_packet(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *server;
	struct sockaddr_in server_addr;
	struct scion_socket *client = connect_to_server(fixture, &server, &server_addr);

	struct recording_ctx ctx = { 0 };
	struct scion_selector selector = { .fn = recording_select, .ctx = &ctx };
	assert_int_equal(scion_setsockselector(client, &selector), 0);
	assert_int_equal(ctx.calls, 0);

	assert_int_equal(scion_send(client, "one", 3, 0), 3);
	assert_received(server, "one");
	assert_int_equal(ctx.calls, 1);
	assert_null(ctx.last_current);
	struct scion_path *first = ctx.last_chosen;
	assert_non_null(first);

	// The selector gets the path of the previous packet
	assert_int_equal(scion_send(client, "two", 3, 0), 3);
	assert_received(server, "two");
	assert_int_equal(ctx.calls, 2);
	assert_ptr_equal(ctx.last_current, first);
}

static void test_socket_selector_without_a_path(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *server;
	struct sockaddr_in server_addr;
	struct scion_socket *client = connect_to_server(fixture, &server, &server_addr);

	struct recording_ctx ctx = { .no_path = true };
	struct scion_selector selector = { .fn = recording_select, .ctx = &ctx };
	assert_int_equal(scion_setsockselector(client, &selector), 0);

	assert_int_equal(scion_send(client, "one", 3, 0), SCION_ERR_NO_PATHS);
}

static void test_socket_selector_before_the_connection(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *client = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *server = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(server);
	struct sockaddr_in server_addr = bound_address(server);
	set_receive_timeout(server, 1000);

	struct recording_ctx ctx = { 0 };
	struct scion_selector selector = { .fn = recording_select, .ctx = &ctx };
	assert_int_equal(scion_setsockselector(client, &selector), 0);
	assert_int_equal(
		scion_connect(client, (struct sockaddr *)&server_addr, sizeof(server_addr), local_ia_of(fixture)), 0);

	assert_int_equal(scion_send(client, "one", 3, 0), 3);
	assert_received(server, "one");
	assert_int_equal(ctx.calls, 1);
}

static void test_socket_scmp_error_marks_the_paths_as_down(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *generator = open_socket(fixture, SCION_SOCK_RAW, SCION_PROTO_SCMP);
	bind_loopback(generator);
	struct scion_socket *server;
	struct sockaddr_in server_addr;
	struct scion_socket *client = connect_to_server(fixture, &server, &server_addr);
	struct sockaddr_in client_addr = bound_address(client);
	set_receive_timeout(client, 100);

	// The path of the local AS has no interfaces, so it gets some
	struct scion_path *path = scion_path_collection_first(client->paths);
	assert_null(path->metadata);
	path->metadata = calloc(1, sizeof(*path->metadata));
	path->metadata->interfaces_len = 2;
	path->metadata->interfaces = calloc(2, sizeof(*path->metadata->interfaces));
	path->metadata->interfaces[0] = (struct scion_path_interface){ .ia = local_ia_of(fixture), .id = 4 };
	path->metadata->interfaces[1] = (struct scion_path_interface){ .ia = local_ia_of(fixture), .id = 5 };
	assert_false(scion_path_is_down(path));

	struct scion_scmp_error error = { .type = SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN,
		.info.external_interface_down = { .ia = local_ia_of(fixture), .interface = 5 } };
	uint8_t message[64];
	size_t message_len = scion_scmp_error_len(&error);
	assert_true(message_len <= sizeof(message));
	assert_int_equal(scion_scmp_error_serialize(&error, message, sizeof(message)), 0);
	assert_int_equal(scion_sendto(generator, message, message_len, 0, (struct sockaddr *)&client_addr,
						 sizeof(client_addr), local_ia_of(fixture), NULL),
		(ssize_t)message_len);

	// There is no callback for SCMP errors, and the buffer is smaller than the error message
	char buf[4];
	assert_int_equal(scion_recv(client, buf, sizeof(buf), 0), SCION_ERR_WOULD_BLOCK);
	assert_true(scion_path_is_down(path));
}

static void test_socket_failed_connect_keeps_the_destination(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *server;
	struct sockaddr_in server_addr;
	struct scion_socket *client = connect_to_server(fixture, &server, &server_addr);

	// An IPv6 destination in an IPv4 network
	struct sockaddr_in6 other = {
		.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT, .sin6_port = htons(30000)
	};
	assert_int_equal(scion_connect(client, (struct sockaddr *)&other, sizeof(other), local_ia_of(fixture)),
		SCION_ERR_ADDR_FAMILY_MISMATCH);

	assert_int_equal(scion_send(client, "one", 3, 0), 3);
	assert_received(server, "one");
}

static void test_socket_selector_replaces_the_selector(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *server;
	struct sockaddr_in server_addr;
	struct scion_socket *client = connect_to_server(fixture, &server, &server_addr);

	// The default selector chooses the path of the first packet
	assert_int_equal(scion_send(client, "one", 3, 0), 3);
	assert_received(server, "one");

	struct recording_ctx first = { 0 };
	struct scion_selector selector = { .fn = recording_select, .ctx = &first };
	assert_int_equal(scion_setsockselector(client, &selector), 0);
	assert_int_equal(scion_send(client, "two", 3, 0), 3);
	assert_received(server, "two");
	assert_int_equal(first.calls, 1);
	assert_non_null(first.last_current);

	// The replaced selector is not called anymore
	struct recording_ctx second = { 0 };
	selector.ctx = &second;
	assert_int_equal(scion_setsockselector(client, &selector), 0);
	assert_int_equal(scion_send(client, "three", 5, 0), 5);
	assert_received(server, "three");
	assert_int_equal(first.calls, 1);
	assert_int_equal(second.calls, 1);
	assert_ptr_equal(second.last_current, first.last_chosen);
}

static void test_socket_selector_survives_a_refresh(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *server;
	struct sockaddr_in server_addr;
	struct scion_socket *client = connect_to_server(fixture, &server, &server_addr);

	struct recording_ctx ctx = { 0 };
	struct scion_selector selector = { .fn = recording_select, .ctx = &ctx };
	assert_int_equal(scion_setsockselector(client, &selector), 0);
	assert_int_equal(scion_send(client, "one", 3, 0), 3);
	assert_received(server, "one");

	// Setting the policy of a connected socket fetches the paths again
	assert_int_equal(scion_setsockpolicy(client, &scion_policy_least_hops), 0);
	assert_int_equal(scion_send(client, "two", 3, 0), 3);
	assert_received(server, "two");

	// The current path is the same path in the new paths
	assert_int_equal(ctx.calls, 2);
	assert_ptr_equal(ctx.last_current, scion_path_collection_first(client->paths));
}

static void test_socket_selector_recovers_from_no_path(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *server;
	struct sockaddr_in server_addr;
	struct scion_socket *client = connect_to_server(fixture, &server, &server_addr);

	struct recording_ctx ctx = { .no_path = true };
	struct scion_selector selector = { .fn = recording_select, .ctx = &ctx };
	assert_int_equal(scion_setsockselector(client, &selector), 0);
	assert_int_equal(scion_send(client, "one", 3, 0), SCION_ERR_NO_PATHS);

	ctx.no_path = false;
	assert_int_equal(scion_send(client, "two", 3, 0), 3);
	assert_received(server, "two");
	assert_int_equal(ctx.calls, 2);
}

static void test_socket_selector_not_used_unconnected(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *client = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	struct scion_socket *server = open_socket(fixture, SCION_SOCK_DGRAM, SCION_PROTO_UDP);
	bind_loopback(server);
	struct sockaddr_in server_addr = bound_address(server);
	set_receive_timeout(server, 1000);

	struct recording_ctx ctx = { 0 };
	struct scion_selector selector = { .fn = recording_select, .ctx = &ctx };
	assert_int_equal(scion_setsockselector(client, &selector), 0);

	assert_int_equal(scion_sendto(client, "one", 3, 0, (struct sockaddr *)&server_addr, sizeof(server_addr),
						 local_ia_of(fixture), NULL),
		3);
	assert_received(server, "one");
	assert_int_equal(ctx.calls, 0);
}

static void test_socket_selector_not_used_with_path(void **state)
{
	struct socket_fixture *fixture = *state;
	struct scion_socket *server;
	struct sockaddr_in server_addr;
	struct scion_socket *client = connect_to_server(fixture, &server, &server_addr);

	struct recording_ctx ctx = { 0 };
	struct scion_selector selector = { .fn = recording_select, .ctx = &ctx };
	assert_int_equal(scion_setsockselector(client, &selector), 0);

	// A packet with a path of its own does not need the selector
	struct scion_path *path = scion_path_collection_first(client->paths);
	assert_int_equal(scion_sendto(client, "one", 3, 0, (struct sockaddr *)&server_addr, sizeof(server_addr),
						 local_ia_of(fixture), path),
		3);
	assert_received(server, "one");
	assert_int_equal(ctx.calls, 0);
}

int run_socket_tests(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_socket_creation_errors, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_without_network, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_bind_and_getsockname, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_bind_errors, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_options, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_unsupported_flags, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_send_without_destination, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_send_path_for_other_destination, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_connect_address_family_mismatch, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_udp_round_trip, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_sendto_applies_the_policy, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_sendto_policy_removes_all_paths, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_sendto_fetches_the_paths_once, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_policy_drops_the_cached_paths, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_empty_payload, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(
			test_socket_receive_is_truncated_to_the_buffer, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_truncates_a_long_packet, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_into_several_buffers, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_truncates_several_buffers, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_too_many_buffers, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_without_data_would_block, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_connected_round_trip, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_connected_ignores_other_senders, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_connected_ignores_other_ases, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_scmp_echo_round_trip, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_scmp_error_calls_the_callback, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_scmp_error_with_small_buffer, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_invalid_scmp_error_is_ignored, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(
			test_socket_scmp_informational_message_is_not_an_error, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_traceroute_with_router_alert, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_sendmsg_gathers_the_buffers, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_sendmsg_too_many_buffers, setup_fixture, teardown_fixture),
#ifdef __linux__
		cmocka_unit_test_setup_teardown(test_socket_receive_no_control_messages, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_error_queue, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_empty_error_queue, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_send_control_message, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_drops_control_messages, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_keeps_the_timestamps, setup_fixture, teardown_fixture),
#endif
		cmocka_unit_test_setup_teardown(
			test_socket_creation_failure_does_not_leak_the_descriptor, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_receive_skips_malformed_packets, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_peek_skips_ignored_packets, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_udp_checksum_is_sent, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_udp_checksum_of_several_buffers, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_scmp_checksum_is_sent, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_scmp_message_shorter_than_header, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_ignores_wrong_checksums, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_ignores_wrong_scmp_checksums, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_ignores_other_destination_ases, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_ignores_unknown_versions, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(
			test_socket_selector_is_asked_for_every_packet, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_selector_without_a_path, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_selector_before_the_connection, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(
			test_socket_scmp_error_marks_the_paths_as_down, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(
			test_socket_failed_connect_keeps_the_destination, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_selector_replaces_the_selector, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_selector_survives_a_refresh, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_selector_recovers_from_no_path, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_selector_not_used_unconnected, setup_fixture, teardown_fixture),
		cmocka_unit_test_setup_teardown(test_socket_selector_not_used_with_path, setup_fixture, teardown_fixture),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
