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
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "common/isd_as.h"
#include "common/path_segment.h"
#include "control_plane/control_plane.h"
#include "control_plane/control_service/control_service.h"
#include "control_plane/network.h"
#include "control_plane/topology.h"
#include "mock_control_service.h"
#include "proto/control_plane/v1/cppki.pb-c.h"
#include "proto/control_plane/v1/seg.pb-c.h"
#include "scion/scion.h"
#include "test_control_service.h"

#define SEGMENTS_PATH "/proto.control_plane.v1.SegmentLookupService/Segments"
#define CHAINS_PATH "/proto.control_plane.v1.TrustMaterialService/Chains"
#define TRC_PATH "/proto.control_plane.v1.TrustMaterialService/TRC"
#define GRPC_UNKNOWN 2
#define GRPC_UNAVAILABLE 14
// The type of the core segments in a SegmentsResponse
#define CORE_SEGMENT 3

// The TRCs of ISD 1 and 2, see test_network_trcs.c
#define TRC_DIR TEST_TOPOLOGY_DATA_DIR "/trcs"
// 2026-11-20, when the certificates of the chain of 1-ff00:0:133 are valid
#define VALID_TIME ((time_t)1795132800)

struct fixture {
	const char *name;
	uint8_t data[8192];
	size_t len;
};

static struct fixture as_cert = { .name = "ISD1-ASff00_0_133.as.crt" };
static struct fixture ca_cert = { .name = "ISD1-ASff00_0_133.ca.crt" };
static struct fixture trc = { .name = "ISD1-B1-S1.trc" };

static int load_fixtures(void **)
{
	struct fixture *fixtures[] = { &as_cert, &ca_cert, &trc };
	for (size_t i = 0; i < sizeof(fixtures) / sizeof(fixtures[0]); i++) {
		char path[512];
		(void)snprintf(path, sizeof(path), "%s/%s", TEST_PKI_DATA_DIR, fixtures[i]->name);
		FILE *file = fopen(path, "rb");
		if (file == NULL) {
			return -1;
		}
		fixtures[i]->len = fread(fixtures[i]->data, 1, sizeof(fixtures[i]->data), file);
		(void)fclose(file);
	}
	return 0;
}

static scion_ia parse_ia(const char *str)
{
	scion_ia ia;
	assert_int_equal(scion_ia_parse(str, strlen(str), &ia), 0);
	return ia;
}

static void assert_split_seg(const struct scion_split_segments *actual, const struct scion_split_segments *expected)
{
	assert_int_equal(actual->has_up, expected->has_up);
	if (expected->has_up) {
		assert_true(actual->up_src == expected->up_src);
		assert_true(actual->up_dst == expected->up_dst);
	}

	assert_int_equal(actual->has_core, expected->has_core);
	if (expected->has_core) {
		assert_true(actual->core_src == expected->core_src);
		assert_true(actual->core_dst == expected->core_dst);
	}

	assert_int_equal(actual->has_down, expected->has_down);
	if (expected->has_down) {
		assert_true(actual->down_src == expected->down_src);
		assert_true(actual->down_dst == expected->down_dst);
	}
}

// Case (1): source and destination are the same AS - no segments needed.
static void test_split_segments_same_as(void **)
{
	scion_ia as = parse_ia("1-ff00:0:110");

	struct scion_split_segments actual;
	assert_int_equal(scion_split_segments(as, false, as, false, &actual), 0);

	struct scion_split_segments expected = { 0 };
	assert_split_seg(&actual, &expected);
}

// Case (2): both ASes are core, regardless of ISD - a single CORE segment.
static void test_split_segments_both_core(void **)
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("1-ff00:0:120");

	struct scion_split_segments actual;
	assert_int_equal(scion_split_segments(src, true, dst, true, &actual), 0);

	struct scion_split_segments expected = {
		.has_core = true,
		.core_src = src,
		.core_dst = dst,
	};
	assert_split_seg(&actual, &expected);
}

// Case (3): same ISD, only the source is core - CORE then DOWN.
static void test_split_segments_same_isd_src_core(void **)
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("1-ff00:0:120");
	scion_ia wildcard = scion_ia_to_wildcard(src);

	struct scion_split_segments actual;
	assert_int_equal(scion_split_segments(src, true, dst, false, &actual), 0);

	struct scion_split_segments expected = {
		.has_core = true,
		.core_src = src,
		.core_dst = wildcard,
		.has_down = true,
		.down_src = wildcard,
		.down_dst = dst,
	};
	assert_split_seg(&actual, &expected);
}

// Case (4): same ISD, only the destination is core - UP then CORE.
static void test_split_segments_same_isd_dst_core(void **)
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("1-ff00:0:120");
	scion_ia wildcard = scion_ia_to_wildcard(src);

	struct scion_split_segments actual;
	assert_int_equal(scion_split_segments(src, false, dst, true, &actual), 0);

	struct scion_split_segments expected = {
		.has_up = true,
		.up_src = src,
		.up_dst = wildcard,
		.has_core = true,
		.core_src = wildcard,
		.core_dst = dst,
	};
	assert_split_seg(&actual, &expected);
}

// Case (5): same ISD, neither is core - UP, CORE, then DOWN.
static void test_split_segments_same_isd_neither_core(void **)
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("1-ff00:0:120");
	scion_ia wildcard = scion_ia_to_wildcard(src);

	struct scion_split_segments actual;
	assert_int_equal(scion_split_segments(src, false, dst, false, &actual), 0);

	struct scion_split_segments expected = {
		.has_up = true,
		.up_src = src,
		.up_dst = wildcard,
		.has_core = true,
		.core_src = wildcard,
		.core_dst = wildcard,
		.has_down = true,
		.down_src = wildcard,
		.down_dst = dst,
	};
	assert_split_seg(&actual, &expected);
}

// Case (6): different ISDs, only the source is core - CORE then DOWN, bounded by the destination ISD's wildcard.
static void test_split_segments_diff_isd_src_core(void **)
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("2-ff00:0:220");
	scion_ia dst_wildcard = scion_ia_to_wildcard(dst);

	struct scion_split_segments actual;
	assert_int_equal(scion_split_segments(src, true, dst, false, &actual), 0);

	struct scion_split_segments expected = {
		.has_core = true,
		.core_src = src,
		.core_dst = dst_wildcard,
		.has_down = true,
		.down_src = dst_wildcard,
		.down_dst = dst,
	};
	assert_split_seg(&actual, &expected);
}

// Case (7): different ISDs, only the destination is core - UP then CORE, bounded by the source ISD's wildcard.
static void test_split_segments_diff_isd_dst_core(void **)
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("2-ff00:0:220");
	scion_ia src_wildcard = scion_ia_to_wildcard(src);

	struct scion_split_segments actual;
	assert_int_equal(scion_split_segments(src, false, dst, true, &actual), 0);

	struct scion_split_segments expected = {
		.has_up = true,
		.up_src = src,
		.up_dst = src_wildcard,
		.has_core = true,
		.core_src = src_wildcard,
		.core_dst = dst,
	};
	assert_split_seg(&actual, &expected);
}

// Case (8): different ISDs, neither is core - UP, CORE, then DOWN, each bounded by its own ISD's wildcard.
static void test_split_segments_diff_isd_neither_core(void **)
{
	scion_ia src = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("2-ff00:0:220");
	scion_ia src_wildcard = scion_ia_to_wildcard(src);
	scion_ia dst_wildcard = scion_ia_to_wildcard(dst);

	struct scion_split_segments actual;
	assert_int_equal(scion_split_segments(src, false, dst, false, &actual), 0);

	struct scion_split_segments expected = {
		.has_up = true,
		.up_src = src,
		.up_dst = src_wildcard,
		.has_core = true,
		.core_src = src_wildcard,
		.core_dst = dst_wildcard,
		.has_down = true,
		.down_src = dst_wildcard,
		.down_dst = dst,
	};
	assert_split_seg(&actual, &expected);
}

// Starts listening on a free port of the loopback interface.
static int listen_on_loopback(struct sockaddr_in *addr)
{
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	assert_true(fd >= 0);

	memset(addr, 0, sizeof(*addr));
	addr->sin_family = AF_INET;
	addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert_int_equal(bind(fd, (struct sockaddr *)addr, sizeof(*addr)), 0);
	assert_int_equal(listen(fd, 1), 0);

	socklen_t addr_len = sizeof(*addr);
	assert_int_equal(getsockname(fd, (struct sockaddr *)addr, &addr_len), 0);
	return fd;
}

// Starts a control service in a child process that answers one connection with the reply (if any) and closes it.
static pid_t start_control_service(int listen_fd, const char *reply)
{
	pid_t pid = fork();
	assert_true(pid >= 0);
	if (pid == 0) {
		int fd = accept(listen_fd, NULL, NULL);
		if (fd >= 0 && reply != NULL) {
			(void)write(fd, reply, strlen(reply));
		}
		if (fd >= 0) {
			close(fd);
		}
		_exit(0);
	}
	return pid;
}

// Packs a segment request into a buffer, and returns its length
static size_t pack_segments_request(scion_ia src, scion_ia dst, uint8_t *buf)
{
	Proto__ControlPlane__V1__SegmentsRequest request = PROTO__CONTROL_PLANE__V1__SEGMENTS_REQUEST__INIT;
	request.src_isd_as = src;
	request.dst_isd_as = dst;
	return proto__control_plane__v1__segments_request__pack(&request, buf);
}

// Creates a network whose topology has a control service, which the caller frees with scion_network_free()
static struct scion_network *create_network(
	struct scion_topology *topology, scion_ia ia, const struct sockaddr_in *addr)
{
	memset(topology, 0, sizeof(*topology));
	topology->ia = ia;
	memcpy(&topology->cs_addr, addr, sizeof(*addr));
	topology->cs_addr_len = sizeof(*addr);
	topology->control_plane = &scion_control_service;

	struct scion_network *net;
	assert_int_equal(scion_network(&net, topology), 0);
	return net;
}

// A fetch of the segments fails with the expected error at its first request to the control service
static void assert_requests_fail(const struct sockaddr_in *addr, int expected)
{
	struct scion_topology topology;
	struct scion_network *net = create_network(&topology, parse_ia("1-ff00:0:111"), addr);

	struct scion_path_segment_list ups, cores, downs;
	assert_int_equal(scion_fetch_segments(net, topology.ia, parse_ia("1-ff00:0:112"), &ups, &cores, &downs), expected);
	scion_network_free(net);
}

static void test_requests_control_service_not_reachable(void **)
{
	// Nothing listens on the port after the listening socket is closed.
	struct sockaddr_in addr;
	close(listen_on_loopback(&addr));

	assert_requests_fail(&addr, SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

static void test_requests_control_service_closes_connection(void **)
{
	struct sockaddr_in addr;
	int listen_fd = listen_on_loopback(&addr);

	pid_t pid = start_control_service(listen_fd, NULL);
	assert_requests_fail(&addr, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
	waitpid(pid, NULL, 0);
	close(listen_fd);
}

static void test_requests_control_service_sends_garbage(void **)
{
	struct sockaddr_in addr;
	int listen_fd = listen_on_loopback(&addr);

	const char *reply = "this is not http/2, it is some plain text of a server";
	pid_t pid = start_control_service(listen_fd, reply);
	assert_requests_fail(&addr, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL);
	waitpid(pid, NULL, 0);
	close(listen_fd);
}

// A non-core AS asks whether the destination in another ISD is a core AS, and then for the up, core and down segments
static void test_fetch_segments_to_other_isd(void **)
{
	scion_ia src = parse_ia("1-ff00:0:111");
	scion_ia dst = parse_ia("2-ff00:0:211");
	scion_ia src_wildcard = scion_ia_to_wildcard(src);
	scion_ia dst_wildcard = scion_ia_to_wildcard(dst);

	uint8_t requests[4][32];
	struct mock_grpc_reply replies[4] = {
		// The destination is not a core AS
		{ .path = SEGMENTS_PATH, .request = requests[0], .grpc_status = GRPC_UNKNOWN },
		{ .path = SEGMENTS_PATH, .request = requests[1] },
		{ .path = SEGMENTS_PATH, .request = requests[2] },
		{ .path = SEGMENTS_PATH, .request = requests[3] },
	};
	replies[0].request_len = pack_segments_request(src_wildcard, dst, requests[0]);
	replies[1].request_len = pack_segments_request(src, src_wildcard, requests[1]);
	replies[2].request_len = pack_segments_request(src_wildcard, dst_wildcard, requests[2]);
	replies[3].request_len = pack_segments_request(dst_wildcard, dst, requests[3]);

	struct mock_control_service cs;
	mock_control_service_start(&cs, replies, 4);
	struct scion_topology topology;
	struct scion_network *net = create_network(&topology, src, &cs.addr);

	struct scion_path_segment_list ups, cores, downs;
	assert_int_equal(scion_fetch_segments(net, src, dst, &ups, &cores, &downs), 0);
	mock_control_service_stop(&cs);

	assert_int_equal(ups.length, 0);
	assert_int_equal(cores.length, 0);
	assert_int_equal(downs.length, 0);

	scion_network_free(net);
}

// A non-core AS learns from a compressed answer that the destination in its ISD is a core AS, and then asks for the up
// and core segments
static void test_fetch_segments_to_core_as(void **)
{
	scion_ia src = parse_ia("1-ff00:0:111");
	scion_ia dst = parse_ia("1-ff00:0:120");
	scion_ia wildcard = scion_ia_to_wildcard(src);

	Proto__ControlPlane__V1__SegmentsResponse__Segments core_segments
		= PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__SEGMENTS__INIT;
	Proto__ControlPlane__V1__SegmentsResponse__SegmentsEntry entry
		= PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__SEGMENTS_ENTRY__INIT;
	entry.key = CORE_SEGMENT;
	entry.value = &core_segments;
	Proto__ControlPlane__V1__SegmentsResponse__SegmentsEntry *entries[] = { &entry };
	Proto__ControlPlane__V1__SegmentsResponse response = PROTO__CONTROL_PLANE__V1__SEGMENTS_RESPONSE__INIT;
	response.n_segments = 1;
	response.segments = entries;
	uint8_t message[64];
	size_t message_len = proto__control_plane__v1__segments_response__pack(&response, message);

	uint8_t requests[3][32];
	struct mock_grpc_reply replies[3] = {
		{ .path = SEGMENTS_PATH, .request = requests[0], .message = message, .message_len = message_len, .gzip = true },
		{ .path = SEGMENTS_PATH, .request = requests[1] },
		{ .path = SEGMENTS_PATH, .request = requests[2] },
	};
	replies[0].request_len = pack_segments_request(wildcard, dst, requests[0]);
	replies[1].request_len = pack_segments_request(src, wildcard, requests[1]);
	replies[2].request_len = pack_segments_request(wildcard, dst, requests[2]);

	struct mock_control_service cs;
	mock_control_service_start(&cs, replies, 3);
	struct scion_topology topology;
	struct scion_network *net = create_network(&topology, src, &cs.addr);

	struct scion_path_segment_list ups, cores, downs;
	assert_int_equal(scion_fetch_segments(net, src, dst, &ups, &cores, &downs), 0);
	mock_control_service_stop(&cs);

	assert_int_equal(ups.length + cores.length + downs.length, 0);

	scion_network_free(net);
}

static void test_fetch_segments_error(void **)
{
	struct mock_grpc_reply replies[] = {
		{ .path = SEGMENTS_PATH, .grpc_status = GRPC_UNKNOWN },
		{ .path = SEGMENTS_PATH, .grpc_status = GRPC_UNAVAILABLE },
	};

	struct mock_control_service cs;
	mock_control_service_start(&cs, replies, 2);
	struct scion_topology topology;
	scion_ia src = parse_ia("1-ff00:0:111");
	struct scion_network *net = create_network(&topology, src, &cs.addr);

	struct scion_path_segment_list ups, cores, downs;
	assert_int_equal(scion_fetch_segments(net, src, parse_ia("2-ff00:0:211"), &ups, &cores, &downs),
		SCION_ERR_CONTROL_SERVICE_ERROR);
	mock_control_service_stop(&cs);

	scion_network_free(net);
}

// The control service is gone after the core check
static void test_fetch_segments_control_service_gone(void **)
{
	struct mock_grpc_reply reply = { .path = SEGMENTS_PATH, .grpc_status = GRPC_UNKNOWN };

	struct mock_control_service cs;
	mock_control_service_start(&cs, &reply, 1);
	struct scion_topology topology;
	scion_ia src = parse_ia("1-ff00:0:111");
	struct scion_network *net = create_network(&topology, src, &cs.addr);

	struct scion_path_segment_list ups, cores, downs;
	assert_int_equal(scion_fetch_segments(net, src, parse_ia("2-ff00:0:211"), &ups, &cores, &downs),
		SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
	mock_control_service_stop(&cs);

	scion_network_free(net);
}

// The answer to a segment lookup is not a SegmentsResponse
static void test_fetch_segments_invalid_answer(void **)
{
	const uint8_t message[] = { 0xff, 0xff, 0xff };
	struct mock_grpc_reply replies[] = {
		{ .path = SEGMENTS_PATH, .grpc_status = GRPC_UNKNOWN },
		{ .path = SEGMENTS_PATH, .message = message, .message_len = sizeof(message) },
	};

	struct mock_control_service cs;
	mock_control_service_start(&cs, replies, 2);
	struct scion_topology topology;
	scion_ia src = parse_ia("1-ff00:0:111");
	struct scion_network *net = create_network(&topology, src, &cs.addr);

	struct scion_path_segment_list ups, cores, downs;
	assert_int_equal(scion_fetch_segments(net, src, parse_ia("2-ff00:0:211"), &ups, &cores, &downs),
		SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);
	mock_control_service_stop(&cs);

	scion_network_free(net);
}

// Answers the request for the chain of 1-ff00:0:133
static void test_fetch_chain(void **)
{
	Proto__ControlPlane__V1__Chain pb_chain = PROTO__CONTROL_PLANE__V1__CHAIN__INIT;
	pb_chain.as_cert = (ProtobufCBinaryData){ .len = as_cert.len, .data = as_cert.data };
	pb_chain.ca_cert = (ProtobufCBinaryData){ .len = ca_cert.len, .data = ca_cert.data };
	Proto__ControlPlane__V1__Chain *chains[] = { &pb_chain };
	Proto__ControlPlane__V1__ChainsResponse response = PROTO__CONTROL_PLANE__V1__CHAINS_RESPONSE__INIT;
	response.n_chains = 1;
	response.chains = chains;
	uint8_t message[8192];
	size_t message_len = proto__control_plane__v1__chains_response__pack(&response, message);
	struct mock_grpc_reply replies[] = {
		{ .path = CHAINS_PATH, .message = message, .message_len = message_len },
		{ .path = CHAINS_PATH, .message = message, .message_len = message_len },
	};

	struct scion_cert_chain expected;
	assert_int_equal(scion_cert_chain_parse(as_cert.data, as_cert.len, ca_cert.data, ca_cert.len, &expected), 0);
	const mbedtls_x509_buf *subject_key_id = &expected.certs.subject_key_id;

	struct mock_control_service cs;
	mock_control_service_start(&cs, replies, 2);
	struct scion_topology topology;
	struct scion_network *net = create_network(&topology, parse_ia("1-ff00:0:111"), &cs.addr);
	assert_int_equal(scion_network_load_trcs(net, TRC_DIR), 0);

	struct scion_cert_chain chain;
	assert_int_equal(
		scion_fetch_chain(net, expected.ia, subject_key_id->p, subject_key_id->len, VALID_TIME, &chain), 0);
	assert_true(chain.ia == expected.ia);
	scion_cert_chain_free_members(&chain);

	// Another subject key ID
	const uint8_t other_key_id[] = { 1, 2, 3 };
	assert_int_equal(scion_fetch_chain(net, expected.ia, other_key_id, sizeof(other_key_id), VALID_TIME, &chain),
		SCION_ERR_CERT_CHAIN_UNVERIFIED);
	mock_control_service_stop(&cs);

	scion_cert_chain_free_members(&expected);
	scion_network_free(net);
}

static void test_fetch_trc(void **)
{
	Proto__ControlPlane__V1__TRCRequest request = PROTO__CONTROL_PLANE__V1__TRCREQUEST__INIT;
	request.isd = 1;
	request.base_number = 1;
	request.serial = 1;
	uint8_t request_buf[32];
	size_t request_len = proto__control_plane__v1__trcrequest__pack(&request, request_buf);

	Proto__ControlPlane__V1__TRCResponse response = PROTO__CONTROL_PLANE__V1__TRCRESPONSE__INIT;
	response.trc = (ProtobufCBinaryData){ .len = trc.len, .data = trc.data };
	uint8_t message[8192];
	size_t message_len = proto__control_plane__v1__trcresponse__pack(&response, message);
	struct mock_grpc_reply replies[] = {
		{ .path = TRC_PATH,
			.request = request_buf,
			.request_len = request_len,
			.message = message,
			.message_len = message_len },
		// The control service does not have the TRC, and answers with an empty one
		{ .path = TRC_PATH },
		// The control service does not implement the request
		{ .path = "/proto.control_plane.v1.TrustMaterialService/Other" },
	};

	struct mock_control_service cs;
	mock_control_service_start(&cs, replies, 3);
	struct scion_topology topology;
	struct scion_network *net = create_network(&topology, parse_ia("1-ff00:0:111"), &cs.addr);

	struct scion_trc fetched;
	assert_int_equal(scion_fetch_trc(net, 1, 1, 1, &fetched), 0);
	assert_int_equal(fetched.isd, 1);
	assert_int_equal(fetched.base, 1);
	assert_int_equal(fetched.serial, 1);
	scion_trc_free_members(&fetched);

	assert_int_equal(scion_fetch_trc(net, 1, 1, 2, &fetched), SCION_ERR_TRC_INVALID);
	assert_int_equal(scion_fetch_trc(net, 1, 1, 3, &fetched), SCION_ERR_CONTROL_SERVICE_ERROR);
	mock_control_service_stop(&cs);

	scion_network_free(net);
}

int run_control_service_tests(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_split_segments_same_as),
		cmocka_unit_test(test_split_segments_both_core),
		cmocka_unit_test(test_split_segments_same_isd_src_core),
		cmocka_unit_test(test_split_segments_same_isd_dst_core),
		cmocka_unit_test(test_split_segments_same_isd_neither_core),
		cmocka_unit_test(test_split_segments_diff_isd_src_core),
		cmocka_unit_test(test_split_segments_diff_isd_dst_core),
		cmocka_unit_test(test_split_segments_diff_isd_neither_core),
		cmocka_unit_test(test_requests_control_service_not_reachable),
		cmocka_unit_test(test_requests_control_service_closes_connection),
		cmocka_unit_test(test_requests_control_service_sends_garbage),
		cmocka_unit_test(test_fetch_segments_to_other_isd),
		cmocka_unit_test(test_fetch_segments_to_core_as),
		cmocka_unit_test(test_fetch_segments_error),
		cmocka_unit_test(test_fetch_segments_control_service_gone),
		cmocka_unit_test(test_fetch_segments_invalid_answer),
		cmocka_unit_test(test_fetch_chain),
		cmocka_unit_test(test_fetch_trc),
	};

	return cmocka_run_group_tests(tests, load_fixtures, NULL);
}
