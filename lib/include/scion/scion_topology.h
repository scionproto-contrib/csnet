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
 * @param[in] url The URL of the endhost API, "https://<host>[:<port>]" (port 443 by default)
 * or "http://<host>[:<port>]" (port 80 by default). The host is an IPv4 address, an IPv6 address in
 * brackets, or a name. A path after the port, for an endhost API behind a proxy, prefixes the calls.
 * @param[in] ia The local AS, or 0 if the endhost API serves only one AS.
 * @return 0 on success, SCION_ERR_ADDR_INVALID for an invalid URL, SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name
 * of the host has no address, cannot be looked up (for example without a DNS server), or the endhost API cannot be
 * reached, or if the TLS handshake with an https endhost API fails, for example as its certificate cannot be verified,
 * SCION_ERR_FILE_NOT_FOUND if the CA certificates of the system cannot be read, SCION_ERR_TOPOLOGY_INVALID if the
 * endhost API does not serve the AS, or serves several ASes and ia is 0, or another negative error code on failure.
 *
 * @note With an https URL, the library uses TLS 1.2 or 1.3, and verifies that the certificate of the endhost API is
 * valid for the host of the URL, its name or IP address, with the CA certificates of the system: on Linux and macOS,
 * the PEM file of the environment variable SSL_CERT_FILE if it is set, or else the first bundle of the system that
 * exists, such as /etc/ssl/certs/ca-certificates.crt, /etc/pki/tls/certs/ca-bundle.crt or /etc/ssl/cert.pem; on the
 * ESP32, the certificate bundle of ESP-IDF (CONFIG_MBEDTLS_CERTIFICATE_BUNDLE). See
 * scion_topology_from_endhost_api_with_ca() for other CA certificates.
 * @note An http URL does not authenticate the endhost API, which must then be reached over a trusted network, such as
 * the loopback interface of the host.
 *
 * @see [SCION Endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html)
 */
int scion_topology_from_endhost_api(struct scion_topology **topology, const char *url, scion_ia ia);

/**
 * Initializes a topology with the endhost API of the local AS, like scion_topology_from_endhost_api(), but verifies
 * the certificate of an https endhost API with the CA certificates of a PEM file instead of those of the system, for
 * example with the CA of a private PKI.
 * @param[out] topology The resulting topology.
 * @param[in] url The URL of the endhost API, see scion_topology_from_endhost_api().
 * @param[in] ia The local AS, or 0 if the endhost API serves only one AS.
 * @param[in] ca_file The path of a PEM file with one or more CA certificates, the only trust anchors of the TLS
 * connections to the endhost API, or NULL for the CA certificates of the system. It is read once, and is not used for
 * an http URL.
 * @return The errors of scion_topology_from_endhost_api(), and SCION_ERR_FILE_NOT_FOUND if the file of an https URL
 * cannot be read, or SCION_ERR_TLS_SETUP_FAIL if it has no valid certificate.
 */
int scion_topology_from_endhost_api_with_ca(
	struct scion_topology **topology, const char *url, scion_ia ia, const char *ca_file);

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
