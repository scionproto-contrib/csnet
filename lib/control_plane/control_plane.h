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
 * The requests that a network makes to the control plane of its local AS. Each API of the control plane implements
 * them in its own directory, of which the build selects one.
 */

/*
 * Fetches the up, core and down path segments that the paths from a source AS to another destination AS are built
 * from. A list is empty if the paths need no segments of its type. On success, the caller frees the lists with
 * scion_free_pathseglist_internal().
 */
int scion_fetch_segments(const struct scion_network *net, scion_ia src, scion_ia dst,
	struct scion_path_segment_list *ups, struct scion_path_segment_list *cores, struct scion_path_segment_list *downs);

/*
 * Fetches the certificate chains of an AS with a subject key ID, and returns the first one that the network verifies at
 * a time, see scion_network_verify_requested_chain(). Returns SCION_ERR_CERT_CHAIN_UNVERIFIED if none of them can be
 * verified.
 */
int scion_fetch_chain(const struct scion_network *net, scion_ia ia, const uint8_t *subject_key_id,
	size_t subject_key_id_len, time_t now, struct scion_cert_chain *chain);

/*
 * Fetches a TRC of an ISD with a base and a serial number. Returns SCION_ERR_TRC_INVALID if the control plane does not
 * have it.
 */
int scion_fetch_trc(
	const struct scion_network *net, scion_isd isd, uint64_t base, uint64_t serial, struct scion_trc *trc);
