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

/**
 * @file scion_topology.h
 *
 * The topology API of the csnet library.
 */

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#include <scion/scion.h>

/**
 * @struct scion_topology
 *
 * @brief A topology context in SCION.
 *
 * Contains information about how to reach the SCION infrastructure. The function that creates a topology chooses the
 * API of the control plane of the local AS that the networks of the topology use: the control service with a topology
 * file, or the endhost API.
 */
struct scion_topology;

/**
 * Initializes a topology from a file.
 * @param[out] topology The resulting topology.
 * @param[in] path The path of the topology file.
 * @return 0 on success, a negative error code on failure.
 */
int scion_topology_from_file(struct scion_topology **topology, const char *path);

/**
 * Initializes a topology with the endhost API of the local AS, which tells the topology the routers of the AS.
 * @param[out] topology The resulting topology.
 * @param[in] url The URL of the endhost API, "http://<host>[:<port>][/<prefix>]" or "unix:<path>" for a Unix socket.
 * The host is an IPv4 address, an IPv6 address in brackets, or a name.
 * @param[in] ia The local AS, or 0 if the endhost API serves only one AS.
 * @return 0 on success, SCION_ERR_NOT_SUPPORTED for an https URL, SCION_ERR_ADDR_INVALID for another invalid URL,
 * SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name of the host has no address, cannot be looked up (for example
 * without a DNS server), or the endhost API cannot be reached, SCION_ERR_TOPOLOGY_INVALID if the endhost API does not
 * serve the AS, or serves several ASes and ia is 0, or another negative error code on failure.
 *
 * @note The library does not use TLS, so the endhost API must be reached over a trusted network or a Unix socket.
 *
 * @see [SCION Endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html)
 */
int scion_topology_from_endhost_api(struct scion_topology **topology, const char *url, scion_ia ia);

/**
 * Gets the IA from the topology.
 * @param[in] topo The topology.
 * @return The IA of the topology.
 */
scion_ia scion_topology_get_local_ia(const struct scion_topology *topo);

/**
 * Frees a topology.
 * @param[in] topo The topology to free.
 */
void scion_topology_free(struct scion_topology *topo);

/**
 * Tries to automatically bootstrap the topology and store it.
 * @param[in] topology_path The path used to store the topology file.
 * @return 0 on success, a negative error code on failure.
 *
 * @note Currently, only the DNS bootstrapping method is supported.
 *
 * @see [End Host Bootstrapping - DNS](https://docs.scion.org/en/latest/dev/design/endhost-bootstrap.html#dns)
 */
int scion_bootstrap(const char *topology_path);

#ifdef __cplusplus
}
#endif
