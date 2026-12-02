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
#include <string.h>

#include "common/path_collection.h"
#include "control_plane/control_plane.h"
#include "control_plane/graph.h"
#include "control_plane/network.h"
#include "control_plane/segment.h"
#include "control_plane/topology.h"
#include "data_plane/path.h"
#include "scion/scion_path.h"
#include "util/list.h"

/**
 * Returns a list of available paths between a given source AS and a given destination AS by
 * fetching the required path segments from the control plane of the local AS.
 *
 * Arguments:
 *      - struct scion_network *network: Pointer to the SCION network.
 *      - ScionIA dst: destination AS.
 *      - struct scion_path_collection **paths: Double pointer to a scion_path_collection into which the resulting scion_path structs,
 *        which represent the available paths, will be stored.
 *
 * Returns:
 *      - An integer status code, 0 for success or an error code as defined in error.h.
 */
int scion_path_collection_fetch(
	const struct scion_network *network, scion_ia dst, unsigned int opt, struct scion_path_collection **paths)
{
	assert(network);
	assert(paths);

	int ret;

	const struct scion_topology *topology = network->topology;
	scion_ia src = topology->ia;

	struct scion_path_collection *new_paths;
	ret = scion_path_collection_init(&new_paths);
	if (ret != 0) {
		return ret;
	}

	if (src == dst) {
		struct scion_path *empty_path = malloc(sizeof(*empty_path));
		if (empty_path == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		empty_path->src = src;
		empty_path->dst = dst;
		empty_path->path_type = SCION_PATH_TYPE_EMPTY;
		empty_path->raw_path = NULL;
		empty_path->raw_path_capacity = 0;
		empty_path->metadata = NULL;
		empty_path->weight = 0;
		empty_path->down_since = 0;
		scion_list_append(new_paths->list, empty_path);

		ret = 0;
		goto exit;
	}

	struct scion_path_segment_list ups_list;
	struct scion_path_segment_list cores_list;
	struct scion_path_segment_list downs_list;
	ret = scion_fetch_segments(network, src, dst, &ups_list, &cores_list, &downs_list);
	if (ret != 0) {
		goto exit;
	}

	ret = scion_build_paths(src, dst, network->topology, ups_list.list, ups_list.length, cores_list.list,
		cores_list.length, downs_list.list, downs_list.length, new_paths->list, opt);

	scion_free_pathseglist_internal(&downs_list);
	scion_free_pathseglist_internal(&cores_list);
	scion_free_pathseglist_internal(&ups_list);

exit:
	if (ret != 0) {
		scion_path_collection_free(new_paths);
	} else {
		*paths = new_paths;
	}

	return ret;
}
