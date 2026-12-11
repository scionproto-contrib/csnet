// Copyright 2024 ETH Zurich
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

#pragma once

#include <stdbool.h>
#include <sys/socket.h>

#include "common/isd_as.h"
#include "control_plane/endhost_api/connectrpc.h"
#include "data_plane/path.h"
#include "scion/scion.h"
#include "scion/scion_topology.h"
#include "util/list.h"

#define SCION_INTERFACE_ANY ((scion_ifid)0)

// An API of the control plane, see control_plane/control_plane.h
struct scion_control_plane;

struct scion_topology {
	scion_ia ia;
	bool local_core;
	struct sockaddr_storage cs_addr;
	socklen_t cs_addr_len;
	struct scion_connectrpc_server endhost_api; // the server of the endhost API, if it is the API of the control plane
	enum scion_addr_family local_addr_family;
	struct scion_list *border_routers;
	const struct scion_control_plane *control_plane; // the API of the control plane of the local AS
};

struct scion_border_router {
	scion_ifid *ifids;
	size_t ifid_len;
	struct sockaddr_storage addr;
	socklen_t addr_len;
};

/**
 * Uses the topology file and a provided interface id to determine the next hop. If SCION_INTERFACE_ANY is used, an
 * arbitrary underlay is returned.
 * @param[in] topology The topology.
 * @param[in] ifid The interface id, or @link SCION_INTERFACE_ANY @endlink.
 * @param[out] underlay The underlay of the next hop.
 * @return 0 on success, a negative error code on failure.
 */
int scion_topology_next_underlay_hop(
	const struct scion_topology *topology, scion_ifid ifid, struct scion_underlay *underlay);

/*
 * Uses the topology file to check if the local AS is a CORE AS or not.
 *
 * Arguments:
 * 		- struct scion_topology  *t: Pointer to a scion_topology struct, which contains the needed
 * 		  information.
 *
 * Returns:
 *      - A Boolean: true if the local AS is a CORE AS, false if it's not a CORE AS.
 */
bool scion_topology_is_local_as_core(const struct scion_topology *t);
