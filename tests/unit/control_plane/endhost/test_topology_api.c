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
#include <stdlib.h>
#include <string.h>

#include "common/isd_as.h"
#include "control_plane/topology.h"
#include "data_plane/underlay.h"
#include "mock_server.h"
#include "proto/endhost/v1/underlay.pb-c.h"
#include "scion/scion.h"
#include "scion/scion_topology.h"
#include "test_topology_api.h"

#define LIST_UNDERLAYS_PATH "/api/scion.endhost.v1.UnderlayService/ListUnderlays"

static scion_ia parse_ia(const char *str)
{
	scion_ia ia;
	assert_int_equal(scion_ia_parse(str, strlen(str), &ia), 0);
	return ia;
}

// Creates a topology from a mock server that answers with the underlays, over TLS with the test CA if it should
static int create_topology_tls(scion_ia ia, size_t n_local_ases, bool tls, struct scion_topology **topology)
{
	Scion__Endhost__V1__ListUnderlaysRequest request = SCION__ENDHOST__V1__LIST_UNDERLAYS_REQUEST__INIT;
	request.isd_as = ia;
	uint8_t request_buf[MAX_REQUEST_SIZE];
	struct mock_reply reply = { .path = LIST_UNDERLAYS_PATH, .request = request_buf };
	reply.request_len = scion__endhost__v1__list_underlays_request__pack(&request, request_buf);
	reply.response = mock_underlays_response(n_local_ases, &reply.response_len);
	struct mock_server mock;
	if (tls) {
		mock_server_start_tls(&mock, &reply, 1, "server.pem");
	} else {
		mock_server_start(&mock, &reply, 1);
	}
	free((void *)reply.response);

	int ret = tls ? scion_topology_from_endhost_api_with_ca(topology, mock.url, ia, MOCK_TLS_FILE("ca.pem")) :
					scion_topology_from_endhost_api(topology, mock.url, ia);
	mock_server_stop(&mock);
	return ret;
}

static int create_topology(scion_ia ia, size_t n_local_ases, struct scion_topology **topology)
{
	return create_topology_tls(ia, n_local_ases, false, topology);
}

static void test_topology_of_the_only_local_as(void **)
{
	struct scion_topology *topology;
	assert_int_equal(create_topology(0, 1, &topology), 0);

	assert_true(scion_topology_get_local_ia(topology) == parse_ia("1-ff00:0:111"));
	assert_int_equal(topology->local_addr_family, SCION_AF_INET);

	struct scion_underlay underlay;
	assert_int_equal(scion_topology_next_underlay_hop(topology, 2, &underlay), 0);
	const struct sockaddr_in *addr = (const struct sockaddr_in *)&underlay.addr;
	assert_int_equal(ntohs(addr->sin_port), 30042);
	assert_int_equal(addr->sin_addr.s_addr, htonl(0xc0000201));
	// The router of the other AS is not a next hop
	assert_int_equal(scion_topology_next_underlay_hop(topology, 3, &underlay), SCION_ERR_TOPOLOGY_INVALID);

	scion_topology_free(topology);
}

static void test_topology_of_one_of_several_local_ases(void **)
{
	struct scion_topology *topology;
	assert_int_equal(create_topology(parse_ia("1-ff00:0:112"), 2, &topology), 0);

	assert_true(scion_topology_get_local_ia(topology) == parse_ia("1-ff00:0:112"));
	assert_int_equal(topology->local_addr_family, SCION_AF_INET6);

	scion_topology_free(topology);
}

static void test_topology_needs_a_local_as(void **)
{
	struct scion_topology *topology;
	assert_int_equal(create_topology(0, 2, &topology), SCION_ERR_TOPOLOGY_INVALID);
	assert_int_equal(create_topology(parse_ia("1-ff00:0:113"), 1, &topology), SCION_ERR_TOPOLOGY_INVALID);
}

// Older endhost API servers send no local ASes: the AS of the routers is the local AS
static void test_topology_without_local_ases(void **)
{
	struct scion_topology *topology;
	assert_int_equal(create_topology(parse_ia("1-ff00:0:111"), 0, &topology), 0);
	assert_true(scion_topology_get_local_ia(topology) == parse_ia("1-ff00:0:111"));
	struct scion_underlay underlay;
	assert_int_equal(scion_topology_next_underlay_hop(topology, 2, &underlay), 0);
	scion_topology_free(topology);

	// The routers are of two ASes, so no AS is the only one
	assert_int_equal(create_topology(0, 0, &topology), SCION_ERR_TOPOLOGY_INVALID);
	assert_int_equal(create_topology(parse_ia("1-ff00:0:113"), 0, &topology), SCION_ERR_TOPOLOGY_INVALID);
}

// The endhost API over https, with the CA of its certificate
static void test_topology_over_https(void **)
{
	struct scion_topology *topology;
	assert_int_equal(create_topology_tls(0, 1, true, &topology), 0);

	assert_true(scion_topology_get_local_ia(topology) == parse_ia("1-ff00:0:111"));
	struct scion_underlay underlay;
	assert_int_equal(scion_topology_next_underlay_hop(topology, 2, &underlay), 0);
	assert_int_equal(ntohs(((const struct sockaddr_in *)&underlay.addr)->sin_port), 30042);

	scion_topology_free(topology);
}

int run_topology_api_tests(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_topology_of_the_only_local_as),
		cmocka_unit_test(test_topology_of_one_of_several_local_ases),
		cmocka_unit_test(test_topology_needs_a_local_as),
		cmocka_unit_test(test_topology_without_local_ases),
		cmocka_unit_test(test_topology_over_https),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
