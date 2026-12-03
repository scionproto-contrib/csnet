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

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "common/isd_as.h"
#include "control_plane/network.h"
#include "control_plane/pki/cert_chain.h"
#include "control_plane/pki/trc.h"
#include "control_plane/segment.h"

/*
 * The requests that a network makes to the control plane of its local AS, which the topology of the network makes with
 * an API of the control plane. Each API implements them in its own directory, and only the function that creates a
 * topology with an API refers to its implementation, so that a statically linked application contains only the APIs
 * that it uses.
 */
struct scion_control_plane {
	int (*fetch_segments)(const struct scion_network *net, scion_ia src, scion_ia dst,
		struct scion_path_segment_list *ups, struct scion_path_segment_list *cores,
		struct scion_path_segment_list *downs); // see scion_fetch_segments()
	int (*fetch_chain)(const struct scion_network *net, scion_ia ia, const uint8_t *subject_key_id,
		size_t subject_key_id_len, time_t now, struct scion_cert_chain *chain); // see scion_fetch_chain()
	int (*fetch_trc)(const struct scion_network *net, scion_isd isd, uint64_t base, uint64_t serial,
		struct scion_trc *trc); // see scion_fetch_trc()
	void (*free_topology)(struct scion_topology *topology); // frees what the API keeps in a topology, NULL if nothing
};

// The control service, see control_service/control_service.c
extern const struct scion_control_plane scion_control_service;
// The endhost API, see endhost/endhost_api.c
extern const struct scion_control_plane scion_endhost_api;

/*
 * Fetches the up, core and down path segments that the paths from a source AS to another destination AS are built
 * from. A list is empty if the paths need no segments of its type. On success, the caller frees the lists with
 * scion_free_pathseglist_internal().
 */
static inline int scion_fetch_segments(const struct scion_network *net, scion_ia src, scion_ia dst,
	struct scion_path_segment_list *ups, struct scion_path_segment_list *cores, struct scion_path_segment_list *downs)
{
	return net->topology->control_plane->fetch_segments(net, src, dst, ups, cores, downs);
}

/*
 * Fetches the certificate chains of an AS with a subject key ID, and returns the first one that the network verifies at
 * a time, see scion_network_verify_requested_chain(). Returns SCION_ERR_CERT_CHAIN_UNVERIFIED if none of them can be
 * verified.
 */
static inline int scion_fetch_chain(const struct scion_network *net, scion_ia ia, const uint8_t *subject_key_id,
	size_t subject_key_id_len, time_t now, struct scion_cert_chain *chain)
{
	return net->topology->control_plane->fetch_chain(net, ia, subject_key_id, subject_key_id_len, now, chain);
}

/*
 * Fetches a TRC of an ISD with a base and a serial number. Returns SCION_ERR_TRC_INVALID if the control plane does not
 * have it.
 */
static inline int scion_fetch_trc(
	const struct scion_network *net, scion_isd isd, uint64_t base, uint64_t serial, struct scion_trc *trc)
{
	return net->topology->control_plane->fetch_trc(net, isd, base, serial, trc);
}
