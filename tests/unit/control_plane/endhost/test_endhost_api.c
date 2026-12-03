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
#include "control_plane/control_plane.h"
#include "control_plane/network.h"
#include "control_plane/network_trcs.h"
#include "mock_server.h"
#include "proto/endhost/v1/path.pb-c.h"
#include "proto/endhost/v1/trust.pb-c.h"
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

// Creates a topology and its network from a mock server that answers with the underlays and then with the other
// responses
static void create_network(const struct mock_reply *replies, size_t n_replies, struct mock_server *mock,
	struct scion_topology **topology, struct scion_network **net)
{
	struct mock_reply all_replies[4] = { { .path = LIST_UNDERLAYS_PATH } };
	all_replies[0].response = mock_underlays_response(false, &all_replies[0].response_len);
	memcpy(&all_replies[1], replies, n_replies * sizeof(*replies));
	mock_server_start(mock, all_replies, 1 + n_replies, false);
	free((void *)all_replies[0].response);

	assert_int_equal(scion_topology_from_endhost_api(topology, mock->url, 0), 0);
	assert_int_equal(scion_network(net, *topology), 0);
}

static void test_fetch_no_segments(void **)
{
	Scion__Endhost__V1__ListSegmentsResponse response = SCION__ENDHOST__V1__LIST_SEGMENTS_RESPONSE__INIT;
	uint8_t body[16];
	size_t body_len = scion__endhost__v1__list_segments_response__pack(&response, body);
	struct mock_reply reply = { .path = LIST_SEGMENTS_PATH };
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

static void test_fetch_segments_error(void **)
{
	const char *error = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
	struct mock_reply reply = {
		.path = LIST_SEGMENTS_PATH, .response = (const uint8_t *)error, .response_len = strlen(error)
	};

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
	struct mock_reply replies[] = { { .path = LIST_CHAINS_PATH }, { .path = LIST_CHAINS_PATH } };
	replies[0].response = mock_ok_response(body, body_len, &replies[0].response_len);
	replies[1].response = replies[0].response;
	replies[1].response_len = replies[0].response_len;

	struct mock_server mock;
	struct scion_topology *topology;
	struct scion_network *net;
	create_network(replies, 2, &mock, &topology, &net);
	free((void *)replies[0].response);
	assert_int_equal(scion_network_load_trcs(net, TRC_DIR), 0);

	struct scion_cert_chain expected;
	assert_int_equal(scion_cert_chain_parse(as_cert.data, as_cert.len, ca_cert.data, ca_cert.len, &expected), 0);
	const mbedtls_x509_buf *subject_key_id = &expected.certs.subject_key_id;

	struct scion_cert_chain chain;
	assert_int_equal(
		scion_fetch_chain(net, expected.ia, subject_key_id->p, subject_key_id->len, VALID_TIME, &chain), 0);
	assert_true(chain.ia == expected.ia);
	scion_cert_chain_free_members(&chain);

	// Another subject key ID
	const uint8_t other_key_id[] = { 1, 2, 3 };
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
	struct mock_reply replies[] = { { .path = GET_TRC_PATH }, { .path = GET_TRC_PATH } };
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
		cmocka_unit_test(test_fetch_segments_error),
		cmocka_unit_test(test_fetch_chain),
		cmocka_unit_test(test_fetch_trc),
	};

	return cmocka_run_group_tests(tests, load_fixtures, NULL);
}
