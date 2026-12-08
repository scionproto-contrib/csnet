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
	struct sockaddr_storage addr; // TCP address, or the address of a Unix socket
	socklen_t addr_len;
};

struct scion_connectrpc_server {
	struct scion_connectrpc_address *addrs; // the addresses of the host, which a call tries in order
	size_t n_addrs;
	char *host; // value of the Host header
	char *path_prefix; // prepended to the path of each procedure, without a trailing slash
};

/*
 * Sets up a server from a URL of the form "http://<host>[:<port>][/<prefix>]" or "unix:<path>". The host is an IPv4
 * address, an IPv6 address in brackets, or a name, which is looked up once for all its addresses, and the URL has no
 * user information, query or fragment, and no spaces or control characters. Returns SCION_ERR_NOT_SUPPORTED for an
 * https URL, SCION_ERR_ADDR_INVALID for another invalid URL, and SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL if the name has
 * no address or cannot be looked up.
 */
int scion_connectrpc_server_init(struct scion_connectrpc_server *server, const char *url);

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
 * caller frees.
 */
int scion_connectrpc_call(const struct scion_connectrpc_server *server, const char *procedure, const uint8_t *request,
	size_t request_len, uint8_t **response, size_t *response_len);
