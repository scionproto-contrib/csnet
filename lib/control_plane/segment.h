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

#include <stdint.h>

#include "common/isd_as.h"
#include "common/path_segment.h"
#include "control_plane/network.h"
#include "scion/scion.h"

// A path segment of the protobuf messages of the control plane
struct Proto__ControlPlane__V1__PathSegment;

struct scion_path_segment_list {
	struct scion_path_segment **list;
	size_t length;
	enum scion_segment_type type; // TODO: Can likely be removed? never really needed?
};

/*
 * Converts the path segments of a response of the control plane into a list. If the network has TRCs, the segments that
 * cannot be verified against them are left out.
 */
int scion_path_segments_from_protobuf(const struct scion_network *net,
	struct Proto__ControlPlane__V1__PathSegment *const *pb_segments, size_t n_segments,
	struct scion_path_segment_list *result_list);

/*
 *  Frees the internal members provided scion_path_segment_list, including the scion_path_segment structs.
 *
 * Arguments:
 * 		- struct scion_path_segment_list *pathseg_list: Pointer to a scion_path_segment_list struct.
 */
void scion_free_pathseglist_internal(struct scion_path_segment_list *pathseg_list);

size_t scion_pathsegment_list_byte_size(struct scion_path_segment_list *pathseglist);
