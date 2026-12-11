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

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "control_plane/control_plane.h"
#include "control_plane/endhost_api/connectrpc.h"
#include "control_plane/topology.h"
#include "proto/endhost/v1/underlay.pb-c.h"
#include "util/list.h"

#define LIST_UNDERLAYS_PROCEDURE "/scion.endhost.v1.UnderlayService/ListUnderlays"

static void free_border_router(void *value)
{
	struct scion_border_router *br = value;
	free(br->ifids);
	free(br);
}

static int border_router_from_protobuf(const Scion__Endhost__V1__Router *router, struct scion_border_router **br)
{
	struct scion_border_router *new_br = calloc(1, sizeof(*new_br));
	if (new_br == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	int ret = scion_connectrpc_parse_address(
		router->address, strlen(router->address), false, 0, &new_br->addr, &new_br->addr_len);
	if (ret != 0) {
		free(new_br);
		return SCION_ERR_TOPOLOGY_INVALID;
	}

	if (router->n_interfaces > 0) {
		new_br->ifids = malloc(router->n_interfaces * sizeof(*new_br->ifids));
		if (new_br->ifids == NULL) {
			free(new_br);
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		for (size_t i = 0; i < router->n_interfaces; i++) {
			new_br->ifids[i] = router->interfaces[i];
		}
		new_br->ifid_len = router->n_interfaces;
	}

	*br = new_br;
	return 0;
}

// Finds the local AS from the routers: the AS if it is not 0, or else the only AS of the routers.
// Older endhost API servers send no local ASes.
static bool find_ia_of_routers(const Scion__Endhost__V1__UdpUnderlay *udp, scion_ia *ia)
{
	scion_ia found = 0;
	for (size_t i = 0; i < udp->n_routers; i++) {
		scion_ia router_ia = udp->routers[i]->isd_as;
		if (*ia != 0 ? router_ia == *ia : found == 0 || router_ia == found) {
			found = router_ia;
		} else if (*ia == 0) {
			return false;
		}
	}
	if (found == 0) {
		return false;
	}
	*ia = found;
	return true;
}

// The topology of a local AS of the UDP/IP underlay: the AS if it is not 0, or else the only local AS
static int topology_from_underlays(const Scion__Endhost__V1__ListUnderlaysResponse *response, scion_ia ia,
	sa_family_t server_family, struct scion_topology **topology)
{
	const Scion__Endhost__V1__UdpUnderlay *udp = response->udp;
	if (udp == NULL) {
		return SCION_ERR_TOPOLOGY_INVALID;
	}

	bool found = false;
	for (size_t i = 0; i < udp->n_local_ases; i++) {
		if (ia == 0 ? udp->n_local_ases == 1 : udp->local_ases[i]->isd_as == ia) {
			ia = udp->local_ases[i]->isd_as;
			found = true;
		}
	}
	if (udp->n_local_ases == 0) {
		found = find_ia_of_routers(udp, &ia);
	}
	if (!found) {
		return SCION_ERR_TOPOLOGY_INVALID;
	}

	struct scion_topology *new_topology = calloc(1, sizeof(*new_topology));
	if (new_topology == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	new_topology->ia = ia;
	new_topology->border_routers = scion_list_create(SCION_LIST_CUSTOM_FREE(free_border_router));
	if (new_topology->border_routers == NULL) {
		free(new_topology);
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	for (size_t i = 0; i < udp->n_routers; i++) {
		if (udp->routers[i]->isd_as != ia) {
			continue;
		}

		struct scion_border_router *br;
		int ret = border_router_from_protobuf(udp->routers[i], &br);
		if (ret != 0) {
			scion_topology_free(new_topology);
			return ret;
		}
		scion_list_append(new_topology->border_routers, br);
	}

	// The family of the routers, or else of the endhost API
	sa_family_t family = server_family;
	if (new_topology->border_routers->first != NULL) {
		const struct scion_border_router *br = new_topology->border_routers->first->value;
		family = br->addr.ss_family;
	}
	new_topology->local_addr_family = family == AF_INET6 ? SCION_AF_INET6 : SCION_AF_INET;

	*topology = new_topology;
	return 0;
}

// Asks the endhost API for its underlays, and takes the topology of the local AS from them
static int fetch_topology(const struct scion_connectrpc_server *server, scion_ia ia, struct scion_topology **topology)
{
	Scion__Endhost__V1__ListUnderlaysRequest request = SCION__ENDHOST__V1__LIST_UNDERLAYS_REQUEST__INIT;
	// 0 asks for all the local ASes
	request.isd_as = ia;

	size_t request_len = scion__endhost__v1__list_underlays_request__get_packed_size(&request);
	// An empty request has no bytes
	uint8_t *request_buf = malloc(request_len + 1);
	if (request_buf == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	(void)scion__endhost__v1__list_underlays_request__pack(&request, request_buf);

	uint8_t *response_buf;
	size_t response_len;
	int ret = scion_connectrpc_call(
		server, LIST_UNDERLAYS_PROCEDURE, request_buf, request_len, &response_buf, &response_len);
	free(request_buf);
	if (ret != 0) {
		return ret;
	}

	Scion__Endhost__V1__ListUnderlaysResponse *response = scion__endhost__v1__list_underlays_response__unpack(
		NULL, response_len, response_buf);
	free(response_buf);
	if (response == NULL) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}

	ret = topology_from_underlays(response, ia, server->addrs[0].addr.ss_family, topology);
	scion__endhost__v1__list_underlays_response__free_unpacked(response, NULL);
	return ret;
}

int scion_topology_from_endhost_api_with_ca(
	struct scion_topology **topology, const char *url, scion_ia ia, const char *ca_file)
{
	assert(topology);
	assert(url);

	struct scion_connectrpc_server server;
	int ret = scion_connectrpc_server_init(&server, url, ca_file);
	if (ret != 0) {
		return ret;
	}

	struct scion_topology *new_topology = NULL;
	ret = fetch_topology(&server, ia, &new_topology);
	if (ret != 0) {
		scion_connectrpc_server_free_members(&server);
		return ret;
	}
	new_topology->endhost_api = server;
	new_topology->control_plane = &scion_endhost_api;

	*topology = new_topology;
	return 0;
}

int scion_topology_from_endhost_api(struct scion_topology **topology, const char *url, scion_ia ia)
{
	return scion_topology_from_endhost_api_with_ca(topology, url, ia, NULL);
}
