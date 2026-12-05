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

#include <cmocka.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common/isd_as.h"
#include "common/path_segment.h"
#include "control_plane/control_plane.h"
#include "control_plane/network.h"
#include "control_plane/network_trcs.h"
#include "control_plane/segment.h"
#include "mock_server.h"
#include "proto/control_plane/v1/seg.pb-c.h"
#include "proto/crypto/v1/signed.pb-c.h"
#include "proto/endhost/v1/path.pb-c.h"
#include "proto/endhost/v1/trust.pb-c.h"
#include "proto/endhost/v1/underlay.pb-c.h"
#include "scion/scion.h"
#include "test_endhost_api.h"

#define LIST_UNDERLAYS_PATH "/api/scion.endhost.v1.UnderlayService/ListUnderlays"
#define LIST_SEGMENTS_PATH "/api/scion.endhost.v1.SegmentsService/ListSegments"
#define LIST_CHAINS_PATH "/api/scion.endhost.v1.TrustService/ListChains"
#define GET_TRC_PATH "/api/scion.endhost.v1.TrustService/GetTrc"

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

// Packs the request that a reply expects into a buffer of MAX_REQUEST_SIZE bytes
static void expect_request(struct mock_reply *reply, const ProtobufCMessage *request, uint8_t *buf)
{
	assert_true(protobuf_c_message_get_packed_size(request) <= MAX_REQUEST_SIZE);
	reply->request = buf;
	reply->request_len = protobuf_c_message_pack(request, buf);
}

static void expect_segments_request(struct mock_reply *reply, scion_ia src, scion_ia dst, uint8_t *buf)
{
	Scion__Endhost__V1__ListSegmentsRequest request = SCION__ENDHOST__V1__LIST_SEGMENTS_REQUEST__INIT;
	request.src_isd_as = src;
	request.dst_isd_as = dst;
	expect_request(reply, &request.base, buf);
}

static void expect_chains_request(
	struct mock_reply *reply, scion_ia ia, const uint8_t *subject_key_id, size_t subject_key_id_len, uint8_t *buf)
{
	Scion__Endhost__V1__Subject subject = SCION__ENDHOST__V1__SUBJECT__INIT;
	subject.isd_as = ia;
	subject.subject_key_id = (ProtobufCBinaryData){ .len = subject_key_id_len, .data = (uint8_t *)subject_key_id };
	Scion__Endhost__V1__Subject *subjects[] = { &subject };
	Scion__Endhost__V1__ListChainsRequest request = SCION__ENDHOST__V1__LIST_CHAINS_REQUEST__INIT;
	request.n_subjects = 1;
	request.subjects = subjects;
	request.at_least_valid_since = (uint32_t)VALID_TIME;
	request.at_least_valid_until = (uint32_t)VALID_TIME;
	expect_request(reply, &request.base, buf);
}

static void expect_trc_request(struct mock_reply *reply, scion_isd isd, uint64_t base, uint64_t serial, uint8_t *buf)
{
	Scion__Endhost__V1__GetTrcRequest request = SCION__ENDHOST__V1__GET_TRC_REQUEST__INIT;
	request.isd = isd;
	request.base_ = base;
	request.serial = serial;
	expect_request(reply, &request.base, buf);
}

// Creates a topology and its network from a mock server that answers with the underlays and then with the other
// responses, over TLS with the test CA if it should
static void create_network_tls(const struct mock_reply *replies, size_t n_replies, bool tls, struct mock_server *mock,
	struct scion_topology **topology, struct scion_network **net)
{
	// The topology asks for the underlays of all the local ASes
	Scion__Endhost__V1__ListUnderlaysRequest request = SCION__ENDHOST__V1__LIST_UNDERLAYS_REQUEST__INIT;
	uint8_t request_buf[MAX_REQUEST_SIZE];
	struct mock_reply all_replies[4] = { { .path = LIST_UNDERLAYS_PATH } };
	expect_request(&all_replies[0], &request.base, request_buf);
	all_replies[0].response = mock_underlays_response(false, &all_replies[0].response_len);
	memcpy(&all_replies[1], replies, n_replies * sizeof(*replies));
	if (tls) {
		mock_server_start_tls(mock, all_replies, 1 + n_replies, "server.pem");
	} else {
		mock_server_start(mock, all_replies, 1 + n_replies);
	}
	free((void *)all_replies[0].response);

	assert_int_equal(scion_topology_from_endhost_api_with_ca(topology, mock->url, 0, MOCK_TLS_FILE("ca.pem")), 0);
	assert_int_equal(scion_network(net, *topology), 0);
}

static void create_network(const struct mock_reply *replies, size_t n_replies, struct mock_server *mock,
	struct scion_topology **topology, struct scion_network **net)
{
	create_network_tls(replies, n_replies, false, mock, topology, net);
}

static void test_fetch_no_segments(void **)
{
	Scion__Endhost__V1__ListSegmentsResponse response = SCION__ENDHOST__V1__LIST_SEGMENTS_RESPONSE__INIT;
	uint8_t body[16];
	size_t body_len = scion__endhost__v1__list_segments_response__pack(&response, body);
	uint8_t request[MAX_REQUEST_SIZE];
	struct mock_reply reply = { .path = LIST_SEGMENTS_PATH };
	expect_segments_request(&reply, parse_ia("1-ff00:0:111"), parse_ia("2-ff00:0:211"), request);
	reply.response = mock_ok_response(body, body_len, &reply.response_len);

	struct mock_server mock;
	struct scion_topology *topology;
	struct scion_network *net;
	create_network(&reply, 1, &mock, &topology, &net);
	free((void *)reply.response);

	struct scion_path_segment_list ups, cores, downs;
	assert_int_equal(scion_fetch_segments(net, net->topology->ia, parse_ia("2-ff00:0:211"), &ups, &cores, &downs), 0);
	mock_server_stop(&mock);

	assert_int_equal(ups.length, 0);
	assert_int_equal(cores.length, 0);
	assert_int_equal(downs.length, 0);

	scion_network_free(net);
	scion_topology_free(topology);
}

// A path segment with one AS entry, whose segment ID tells the segments apart
struct test_segment {
	uint8_t mac[6];
	Proto__ControlPlane__V1__HopField hop_field;
	Proto__ControlPlane__V1__HopEntry hop_entry;
	uint8_t body[128];
	uint8_t header_and_body[160];
	Proto__Crypto__V1__SignedMessage signed_msg;
	Proto__ControlPlane__V1__ASEntry as_entry;
	Proto__ControlPlane__V1__ASEntry *as_entries[1];
	uint8_t info[32];
	Proto__ControlPlane__V1__PathSegment segment;
};

// Packs the signed body of the AS entry of a segment, with a hop entry
static void pack_as_entry(
	struct test_segment *seg, scion_ia ia, scion_ia next_ia, Proto__ControlPlane__V1__HopEntry *hop_entry)
{
	Proto__ControlPlane__V1__ASEntrySignedBody body = PROTO__CONTROL_PLANE__V1__ASENTRY_SIGNED_BODY__INIT;
	body.isd_as = ia;
	body.next_isd_as = next_ia;
	body.mtu = 1472;
	body.hop_entry = hop_entry;
	Proto__Crypto__V1__HeaderAndBodyInternal header_and_body = PROTO__CRYPTO__V1__HEADER_AND_BODY_INTERNAL__INIT;
	header_and_body.body.data = seg->body;
	header_and_body.body.len = proto__control_plane__v1__asentry_signed_body__pack(&body, seg->body);

	seg->signed_msg = (Proto__Crypto__V1__SignedMessage)PROTO__CRYPTO__V1__SIGNED_MESSAGE__INIT;
	seg->signed_msg.header_and_body.data = seg->header_and_body;
	seg->signed_msg.header_and_body.len = proto__crypto__v1__header_and_body_internal__pack(
		&header_and_body, seg->header_and_body);
}

static void init_segment(struct test_segment *seg, uint16_t segment_id, scion_ia ia, scion_ia next_ia)
{
	*seg = (struct test_segment){ .mac = { 1, 2, 3, 4, 5, 6 } };

	seg->hop_field = (Proto__ControlPlane__V1__HopField)PROTO__CONTROL_PLANE__V1__HOP_FIELD__INIT;
	seg->hop_field.egress = 1;
	seg->hop_field.exp_time = 63;
	seg->hop_field.mac = (ProtobufCBinaryData){ .len = sizeof(seg->mac), .data = seg->mac };
	seg->hop_entry = (Proto__ControlPlane__V1__HopEntry)PROTO__CONTROL_PLANE__V1__HOP_ENTRY__INIT;
	seg->hop_entry.hop_field = &seg->hop_field;
	pack_as_entry(seg, ia, next_ia, &seg->hop_entry);

	seg->as_entry = (Proto__ControlPlane__V1__ASEntry)PROTO__CONTROL_PLANE__V1__ASENTRY__INIT;
	seg->as_entry.signed_ = &seg->signed_msg;
	seg->as_entries[0] = &seg->as_entry;

	Proto__ControlPlane__V1__SegmentInformation info = PROTO__CONTROL_PLANE__V1__SEGMENT_INFORMATION__INIT;
	info.timestamp = 1;
	info.segment_id = segment_id;
	seg->segment = (Proto__ControlPlane__V1__PathSegment)PROTO__CONTROL_PLANE__V1__PATH_SEGMENT__INIT;
	seg->segment.segment_info.data = seg->info;
	seg->segment.segment_info.len = proto__control_plane__v1__segment_information__pack(&info, seg->info);
	seg->segment.n_as_entries = 1;
	seg->segment.as_entries = seg->as_entries;
}

// Checks that a list has the one segment of a type and an AS
static void assert_segments(
	const struct scion_path_segment_list *segments, enum scion_segment_type type, uint16_t segment_id, scion_ia ia)
{
	assert_int_equal(segments->type, type);
	assert_int_equal(segments->length, 1);
	assert_int_equal(segments->list[0]->info.segment_id, segment_id);
	assert_int_equal(segments->list[0]->as_entries_length, 1);
	assert_true(segments->list[0]->as_entries[0]->local == ia);
}

// Fetches the segments from src to dst from a mock endhost API that answers with a response, over https if tls is set
static void fetch_mock_segments(const Scion__Endhost__V1__ListSegmentsResponse *response, bool tls, scion_ia src,
	scion_ia dst, struct scion_path_segment_list *ups, struct scion_path_segment_list *cores,
	struct scion_path_segment_list *downs)
{
	uint8_t body[2048];
	assert_true(scion__endhost__v1__list_segments_response__get_packed_size(response) <= sizeof(body));
	size_t body_len = scion__endhost__v1__list_segments_response__pack(response, body);
	uint8_t request[MAX_REQUEST_SIZE];
	struct mock_reply reply = { .path = LIST_SEGMENTS_PATH };
	expect_segments_request(&reply, src, dst, request);
	reply.response = mock_ok_response(body, body_len, &reply.response_len);

	struct mock_server mock;
	struct scion_topology *topology;
	struct scion_network *net;
	create_network_tls(&reply, 1, tls, &mock, &topology, &net);
	free((void *)reply.response);

	assert_int_equal(scion_fetch_segments(net, src, dst, ups, cores, downs), 0);
	mock_server_stop(&mock);
	scion_network_free(net);
	scion_topology_free(topology);
}

static void free_segment_lists(
	struct scion_path_segment_list *ups, struct scion_path_segment_list *cores, struct scion_path_segment_list *downs)
{
	scion_free_pathseglist_internal(ups);
	scion_free_pathseglist_internal(cores);
	scion_free_pathseglist_internal(downs);
}

// The up, core and down segments of a response keep their types, see the SegmentType of seg.proto
static void fetch_up_core_and_down_segments(bool tls)
{
	// A path from src through the core ASes core_1 and core_2 to dst
	scion_ia src = parse_ia("1-ff00:0:111");
	scion_ia core_1 = parse_ia("1-ff00:0:110");
	scion_ia core_2 = parse_ia("2-ff00:0:210");
	scion_ia dst = parse_ia("2-ff00:0:211");

	// A segment starts at a core AS, and its ID tells it apart from the others
	static struct test_segment up, core, down;
	init_segment(&up, 0x1111, core_1, src);
	init_segment(&core, 0x2222, core_2, core_1);
	init_segment(&down, 0x3333, core_2, dst);

	Proto__ControlPlane__V1__PathSegment *ups[] = { &up.segment };
	Proto__ControlPlane__V1__PathSegment *cores[] = { &core.segment };
	Proto__ControlPlane__V1__PathSegment *downs[] = { &down.segment };
	Scion__Endhost__V1__ListSegmentsResponse response = SCION__ENDHOST__V1__LIST_SEGMENTS_RESPONSE__INIT;
	response.n_up_segments = 1;
	response.up_segments = ups;
	response.n_core_segments = 1;
	response.core_segments = cores;
	response.n_down_segments = 1;
	response.down_segments = downs;
	struct scion_path_segment_list up_list, core_list, down_list;
	fetch_mock_segments(&response, tls, src, dst, &up_list, &core_list, &down_list);

	// Each list has the segment of its type
	assert_segments(&up_list, UP_SEGMENT, 0x1111, core_1);
	assert_segments(&core_list, CORE_SEGMENT, 0x2222, core_2);
	assert_segments(&down_list, DOWN_SEGMENT, 0x3333, core_2);
	free_segment_lists(&up_list, &core_list, &down_list);
}

static void test_fetch_up_core_and_down_segments(void **)
{
	fetch_up_core_and_down_segments(false);
}

// The same over https, with the CA of the certificate of the endhost API
static void test_fetch_segments_over_https(void **)
{
	fetch_up_core_and_down_segments(true);
}

// A malformed segment, which a network without TRCs does not verify, is left out, and the other segments are kept
static void test_fetch_malformed_segments(void **)
{
	scion_ia src = parse_ia("1-ff00:0:111");
	scion_ia core_1 = parse_ia("1-ff00:0:110");
	scion_ia dst = parse_ia("2-ff00:0:211");

	// A well-formed up segment
	static struct test_segment good;
	init_segment(&good, 0x1111, core_1, src);

	// An up segment whose hop field has a MAC longer than the 6 bytes of a MAC
	static struct test_segment long_mac;
	static uint8_t mac[64];
	init_segment(&long_mac, 0x2222, core_1, src);
	long_mac.hop_field.mac = (ProtobufCBinaryData){ .len = sizeof(mac), .data = mac };
	pack_as_entry(&long_mac, core_1, src, &long_mac.hop_entry);

	// An up segment whose segment information is not a protobuf message
	static struct test_segment no_info;
	init_segment(&no_info, 0x3333, core_1, src);
	memset(no_info.info, 0xff, sizeof(no_info.info));
	no_info.segment.segment_info.len = sizeof(no_info.info);

	// A down segment whose AS entry has no hop field
	static struct test_segment no_hop_field;
	init_segment(&no_hop_field, 0x4444, core_1, dst);
	pack_as_entry(&no_hop_field, core_1, dst, NULL);

	// The good segment is between two malformed up segments
	Proto__ControlPlane__V1__PathSegment *ups[] = { &long_mac.segment, &good.segment, &no_info.segment };
	Proto__ControlPlane__V1__PathSegment *downs[] = { &no_hop_field.segment };
	Scion__Endhost__V1__ListSegmentsResponse response = SCION__ENDHOST__V1__LIST_SEGMENTS_RESPONSE__INIT;
	response.n_up_segments = 3;
	response.up_segments = ups;
	response.n_down_segments = 1;
	response.down_segments = downs;
	struct scion_path_segment_list up_list, core_list, down_list;
	fetch_mock_segments(&response, false, src, dst, &up_list, &core_list, &down_list);

	// Only the good segment is left
	assert_segments(&up_list, UP_SEGMENT, 0x1111, core_1);
	assert_int_equal(core_list.length, 0);
	assert_int_equal(down_list.length, 0);
	free_segment_lists(&up_list, &core_list, &down_list);
}

static void test_fetch_segments_error(void **)
{
	const char *error = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
	struct mock_reply reply = {
		.path = LIST_SEGMENTS_PATH, .response = (const uint8_t *)error, .response_len = strlen(error)
	};
	uint8_t request[MAX_REQUEST_SIZE];
	expect_segments_request(&reply, parse_ia("1-ff00:0:111"), parse_ia("2-ff00:0:211"), request);

	struct mock_server mock;
	struct scion_topology *topology;
	struct scion_network *net;
	create_network(&reply, 1, &mock, &topology, &net);

	struct scion_path_segment_list ups, cores, downs;
	assert_int_equal(scion_fetch_segments(net, net->topology->ia, parse_ia("2-ff00:0:211"), &ups, &cores, &downs),
		SCION_ERR_CONTROL_SERVICE_ERROR);
	mock_server_stop(&mock);

	scion_network_free(net);
	scion_topology_free(topology);
}

// Answers ListChains with the chain of 1-ff00:0:133
static void test_fetch_chain(void **)
{
	Scion__Endhost__V1__Chain pb_chain = SCION__ENDHOST__V1__CHAIN__INIT;
	pb_chain.as_cert = (ProtobufCBinaryData){ .len = as_cert.len, .data = as_cert.data };
	pb_chain.ca_cert = (ProtobufCBinaryData){ .len = ca_cert.len, .data = ca_cert.data };
	Scion__Endhost__V1__Chain *chains[] = { &pb_chain };
	Scion__Endhost__V1__ListChainsResponse response = SCION__ENDHOST__V1__LIST_CHAINS_RESPONSE__INIT;
	response.n_chains = 1;
	response.chains = chains;
	uint8_t body[8192];
	size_t body_len = scion__endhost__v1__list_chains_response__pack(&response, body);

	struct scion_cert_chain expected;
	assert_int_equal(scion_cert_chain_parse(as_cert.data, as_cert.len, ca_cert.data, ca_cert.len, &expected), 0);
	const mbedtls_x509_buf *subject_key_id = &expected.certs.subject_key_id;
	// Another subject key ID
	const uint8_t other_key_id[] = { 1, 2, 3 };

	uint8_t requests[2][MAX_REQUEST_SIZE];
	struct mock_reply replies[] = { { .path = LIST_CHAINS_PATH }, { .path = LIST_CHAINS_PATH } };
	expect_chains_request(&replies[0], expected.ia, subject_key_id->p, subject_key_id->len, requests[0]);
	expect_chains_request(&replies[1], expected.ia, other_key_id, sizeof(other_key_id), requests[1]);
	replies[0].response = mock_ok_response(body, body_len, &replies[0].response_len);
	replies[1].response = replies[0].response;
	replies[1].response_len = replies[0].response_len;

	struct mock_server mock;
	struct scion_topology *topology;
	struct scion_network *net;
	create_network(replies, 2, &mock, &topology, &net);
	free((void *)replies[0].response);
	assert_int_equal(scion_network_load_trcs(net, TRC_DIR), 0);

	struct scion_cert_chain chain;
	assert_int_equal(
		scion_fetch_chain(net, expected.ia, subject_key_id->p, subject_key_id->len, VALID_TIME, &chain), 0);
	assert_true(chain.ia == expected.ia);
	scion_cert_chain_free_members(&chain);

	assert_int_equal(scion_fetch_chain(net, expected.ia, other_key_id, sizeof(other_key_id), VALID_TIME, &chain),
		SCION_ERR_CERT_CHAIN_UNVERIFIED);
	mock_server_stop(&mock);

	scion_cert_chain_free_members(&expected);
	scion_network_free(net);
	scion_topology_free(topology);
}

static void test_fetch_trc(void **)
{
	Scion__Endhost__V1__GetTrcResponse response = SCION__ENDHOST__V1__GET_TRC_RESPONSE__INIT;
	response.trc = (ProtobufCBinaryData){ .len = trc.len, .data = trc.data };
	uint8_t body[8192];
	size_t body_len = scion__endhost__v1__get_trc_response__pack(&response, body);
	Scion__Endhost__V1__GetTrcResponse empty_response = SCION__ENDHOST__V1__GET_TRC_RESPONSE__INIT;
	uint8_t empty_body[16];
	size_t empty_body_len = scion__endhost__v1__get_trc_response__pack(&empty_response, empty_body);
	uint8_t requests[2][MAX_REQUEST_SIZE];
	struct mock_reply replies[] = { { .path = GET_TRC_PATH }, { .path = GET_TRC_PATH } };
	expect_trc_request(&replies[0], 1, 1, 1, requests[0]);
	expect_trc_request(&replies[1], 1, 1, 2, requests[1]);
	replies[0].response = mock_ok_response(body, body_len, &replies[0].response_len);
	replies[1].response = mock_ok_response(empty_body, empty_body_len, &replies[1].response_len);

	struct mock_server mock;
	struct scion_topology *topology;
	struct scion_network *net;
	create_network(replies, 2, &mock, &topology, &net);
	free((void *)replies[0].response);
	free((void *)replies[1].response);

	struct scion_trc fetched;
	assert_int_equal(scion_fetch_trc(net, 1, 1, 1, &fetched), 0);
	assert_int_equal(fetched.isd, 1);
	assert_int_equal(fetched.base, 1);
	assert_int_equal(fetched.serial, 1);
	scion_trc_free_members(&fetched);

	// The endhost API does not have the TRC
	assert_int_equal(scion_fetch_trc(net, 1, 1, 2, &fetched), SCION_ERR_TRC_INVALID);
	mock_server_stop(&mock);

	scion_network_free(net);
	scion_topology_free(topology);
}

int run_endhost_api_tests(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_fetch_no_segments),
		cmocka_unit_test(test_fetch_up_core_and_down_segments),
		cmocka_unit_test(test_fetch_segments_over_https),
		cmocka_unit_test(test_fetch_malformed_segments),
		cmocka_unit_test(test_fetch_segments_error),
		cmocka_unit_test(test_fetch_chain),
		cmocka_unit_test(test_fetch_trc),
	};

	return cmocka_run_group_tests(tests, load_fixtures, NULL);
}
