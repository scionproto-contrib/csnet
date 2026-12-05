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

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

/*
 * A server of unary ConnectRPC calls over HTTP/1.1, see https://connectrpc.com/docs/protocol.
 */
struct scion_connectrpc_address {
	struct sockaddr_storage addr; // TCP address
	socklen_t addr_len;
};

// The TLS configuration of an https server, with its trust anchors, which the calls share and do not change
struct scion_connectrpc_tls;

struct scion_connectrpc_server {
	struct scion_connectrpc_address *addrs; // the addresses of the host, which a call tries in order
	size_t n_addrs;
	char *host; // value of the Host header
	char *path_prefix; // prepended to the path of each procedure, without a trailing slash
	struct scion_connectrpc_tls *tls; // the TLS configuration of an https URL, or NULL
	char *tls_name; // the name or IP address that the certificate of an https server is verified for, or NULL
};

/*
 * Sets up a server from a URL of the form "http://<host>[:<port>]" or "https://<host>[:<port>]", with an optional path
 * that prefixes the procedures.
 * The host is an IPv4 address, an IPv6 address in brackets, or a name, which is looked up once for all
 * its addresses, and the URL has no user information, query or fragment, and no spaces or control characters. The calls
 * to an https server use TLS 1.2 or 1.3, and verify the certificate of the server for its host with the CA
 * certificates of a PEM file, or with the CA certificates of the system if the file is NULL, see
 * scion_topology_from_endhost_api_with_ca(). The file is not used for other URLs. Returns SCION_ERR_ADDR_INVALID for
 * an invalid URL, SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name has no address or cannot be looked up,
 * SCION_ERR_FILE_NOT_FOUND if the CA certificates cannot be read, and SCION_ERR_TLS_SETUP_FAIL if they are invalid.
 */
int scion_connectrpc_server_init(struct scion_connectrpc_server *server, const char *url, const char *ca_file);

/*
 * Frees the members of a server.
 */
void scion_connectrpc_server_free_members(struct scion_connectrpc_server *server);

/*
 * Parses an address of the form "<host>:<port>", where the host is an IPv4 address or an IPv6 address in brackets, and
 * the port has 1 to 5 digits, from 1 to 65535. If names are allowed, the host may also be a name, and the port may be
 * left out to use a default port. Returns SCION_ERR_ADDR_INVALID if the address is invalid, and
 * SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name has no address or cannot be looked up.
 */
int scion_connectrpc_parse_address(const char *str, size_t len, bool allow_names, uint16_t default_port,
	struct sockaddr_storage *addr, socklen_t *addr_len);

/*
 * Calls a procedure, for example "/scion.endhost.v1.UnderlayService/ListUnderlays", with a request message, at the
 * first address of the server that accepts the connection. On success, returns the message of the response, which the
 * caller frees. Fails with SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if no address accepts the connection, or if the TLS
 * handshake with an https server fails, for example as its certificate cannot be verified.
 */
int scion_connectrpc_call(const struct scion_connectrpc_server *server, const char *procedure, const uint8_t *request,
	size_t request_len, uint8_t **response, size_t *response_len);
