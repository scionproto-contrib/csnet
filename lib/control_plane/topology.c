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

#include <assert.h>
#include <stdlib.h>

#include "control_plane/control_plane.h"
#include "control_plane/topology.h"
#include "data_plane/path.h"

void scion_topology_free(struct scion_topology *topo)
{
	if (topo == NULL) {
		return;
	}
	if (topo->control_plane != NULL && topo->control_plane->free_topology != NULL) {
		topo->control_plane->free_topology(topo);
	}
	if (topo->border_routers != NULL) {
		scion_list_free(topo->border_routers);
		topo->border_routers = NULL;
	}
	free(topo);
}

int scion_topology_next_underlay_hop(
	const struct scion_topology *topology, scion_ifid ifid, struct scion_underlay *underlay)
{
	assert(topology);
	assert(topology->border_routers);
	assert(underlay);

	struct scion_list_node *curr = topology->border_routers->first;
	while (curr) {
		struct scion_border_router *br = curr->value;
		if (br != NULL) {
			if (ifid == SCION_INTERFACE_ANY) {
				underlay->addr = br->addr;
				underlay->addrlen = br->addr_len;
				underlay->addr_family = br->addr.ss_family;
				return 0;
			}
			for (size_t i = 0; i < br->ifid_len; i++) {
				scion_ifid curr_interface = br->ifids[i];
				if (curr_interface == ifid) {
					underlay->addr = br->addr;
					underlay->addrlen = br->addr_len;
					underlay->addr_family = br->addr.ss_family;
					return 0;
				}
			}
		}
		curr = curr->next;
	}

	return SCION_ERR_TOPOLOGY_INVALID;
}

bool scion_topology_is_local_as_core(const struct scion_topology *t)
{
	if (t == NULL) {
		return false;
	}
	return t->local_core;
}

scion_ia scion_topology_get_local_ia(const struct scion_topology *topo)
{
	assert(topo != NULL);

	return topo->ia;
}
