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
 * Contains information about how to reach the SCION infrastructure.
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
