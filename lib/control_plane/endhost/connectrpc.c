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

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <unistd.h>
// lwIP, the TCP/IP stack of ESP-IDF, has no Unix sockets
#ifndef ESP_PLATFORM
#include <sys/un.h>
#define HAS_UNIX_SOCKETS
#endif

#include "control_plane/endhost/connectrpc.h"
#include "scion/scion.h"

#define HTTP_PORT 80
#define MAX_HOST_LEN 255
#define TIMEOUT_SECONDS 10
#define INITIAL_RESPONSE_SIZE 4096
#define MAX_RESPONSE_SIZE (16 * 1024 * 1024)

// The header of a request: the prefix and the procedure, the host, and the length of the message
#define REQUEST_HEADER                    \
	"POST %s%s HTTP/1.1\r\n"              \
	"Host: %s\r\n"                        \
	"Content-Type: application/proto\r\n" \
	"Content-Length: %zu\r\n"             \
	"Connect-Protocol-Version: 1\r\n"     \
	"Connection: close\r\n"               \
	"\r\n"

#ifdef MSG_NOSIGNAL
#define SEND_FLAGS MSG_NOSIGNAL
#else
#define SEND_FLAGS 0
#endif

// The error of a failed lookup: a name that cannot be looked up now is not invalid, as it might resolve later
static int lookup_error(int error, bool numeric_host)
{
	if (numeric_host) {
		return SCION_ERR_ADDR_INVALID;
	}
	return error == EAI_MEMORY ? SCION_ERR_MEM_ALLOC_FAIL : SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
}

// Parses a port of 1 to 5 digits, from 1 to 65535
static bool parse_port(const char *str, size_t len, uint16_t *port)
{
	if (len == 0 || len > strlen("65535")) {
		return false;
	}
	uint32_t value = 0;
	for (size_t i = 0; i < len; i++) {
		if (str[i] < '0' || str[i] > '9') {
			return false;
		}
		value = value * 10 + (uint32_t)(str[i] - '0');
	}
	if (value == 0 || value > UINT16_MAX) {
		return false;
	}
	*port = (uint16_t)value;
	return true;
}

// Looks up the addresses of "<host>[:<port>]", see scion_connectrpc_parse_address()
static int lookup(const char *str, size_t len, bool allow_names, uint16_t default_port, struct addrinfo **result)
{
	// The host is either an IPv6 address in brackets, or ends at the colon before the port
	const char *host = str;
	size_t host_len = len;
	const char *port = NULL;
	size_t port_len = 0;
	bool bracketed = len > 0 && str[0] == '[';
	if (bracketed) {
		const char *end = memchr(str, ']', len);
		if (end == NULL) {
			return SCION_ERR_ADDR_INVALID;
		}
		host = str + 1;
		host_len = (size_t)(end - host);
		const char *rest = end + 1;
		size_t rest_len = len - (size_t)(rest - str);
		if (rest_len > 0) {
			if (rest[0] != ':') {
				return SCION_ERR_ADDR_INVALID;
			}
			port = rest + 1;
			port_len = rest_len - 1;
		}
	} else {
		// An IPv6 address without brackets has several colons, and is not valid, as its port is ambiguous
		const char *colon = memchr(str, ':', len);
		if (colon != NULL) {
			host_len = (size_t)(colon - str);
			port = colon + 1;
			port_len = len - host_len - 1;
		}
	}

	uint16_t port_value = default_port;
	if (port == NULL ? !allow_names : !parse_port(port, port_len, &port_value)) {
		return SCION_ERR_ADDR_INVALID;
	}
	char host_str[MAX_HOST_LEN + 1];
	if (host_len == 0 || host_len >= sizeof(host_str)) {
		return SCION_ERR_ADDR_INVALID;
	}
	(void)memcpy(host_str, host, host_len);
	host_str[host_len] = '\0';
	char port_str[sizeof("65535")];
	(void)snprintf(port_str, sizeof(port_str), "%u", port_value);

	// A host in brackets is an IPv6 address, and a host that is not a name is an IPv4 address
	bool numeric_host = bracketed || !allow_names;
	struct addrinfo hints = { 0 };
	hints.ai_family = bracketed ? AF_INET6 : (allow_names ? AF_UNSPEC : AF_INET);
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICSERV | (numeric_host ? AI_NUMERICHOST : 0);
	int error = getaddrinfo(host_str, port_str, &hints, result);
	if (error != 0) {
		return lookup_error(error, numeric_host);
	}
	return 0;
}

int scion_connectrpc_parse_address(const char *str, size_t len, bool allow_names, uint16_t default_port,
	struct sockaddr_storage *addr, socklen_t *addr_len)
{
	assert(str);
	assert(addr);
	assert(addr_len);

	struct addrinfo *result;
	int ret = lookup(str, len, allow_names, default_port, &result);
	if (ret != 0) {
		return ret;
	}
	(void)memcpy(addr, result->ai_addr, result->ai_addrlen);
	*addr_len = (socklen_t)result->ai_addrlen;
	freeaddrinfo(result);
	return 0;
}

// Whether a part of an http URL fits a request: no space, control character, query, fragment or user information
static bool is_valid_url_part(const char *str, size_t len, bool authority)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)str[i];
		if (c <= ' ' || c == 0x7f || c == '?' || c == '#' || (authority && c == '@')) {
			return false;
		}
	}
	return true;
}

// Looks up all the addresses of the host of an http URL
static int lookup_server(const char *authority, size_t authority_len, struct scion_connectrpc_server *server)
{
	struct addrinfo *result;
	int ret = lookup(authority, authority_len, true, HTTP_PORT, &result);
	if (ret != 0) {
		return ret;
	}

	size_t n_results = 0;
	for (const struct addrinfo *ai = result; ai != NULL; ai = ai->ai_next) {
		n_results++;
	}
	server->addrs = calloc(n_results, sizeof(*server->addrs));
	if (server->addrs == NULL) {
		freeaddrinfo(result);
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	for (const struct addrinfo *ai = result; ai != NULL; ai = ai->ai_next) {
		struct scion_connectrpc_address *addr = &server->addrs[server->n_addrs++];
		(void)memcpy(&addr->addr, ai->ai_addr, ai->ai_addrlen);
		addr->addr_len = (socklen_t)ai->ai_addrlen;
	}
	freeaddrinfo(result);
	return 0;
}

int scion_connectrpc_server_init(struct scion_connectrpc_server *server, const char *url)
{
	assert(server);
	assert(url);

	*server = (struct scion_connectrpc_server){ 0 };

	const char *http = "http://";
	const char *unix_scheme = "unix:";
	if (strncmp(url, "https://", strlen("https://")) == 0) {
		return SCION_ERR_NOT_SUPPORTED;
	}

	if (strncmp(url, unix_scheme, strlen(unix_scheme)) == 0) {
#ifdef HAS_UNIX_SOCKETS
		const char *path = url + strlen(unix_scheme);
		if (*path == '\0' || strlen(path) >= sizeof(((struct sockaddr_un *)NULL)->sun_path)) {
			return SCION_ERR_ADDR_INVALID;
		}
		server->addrs = calloc(1, sizeof(*server->addrs));
		if (server->addrs == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		server->n_addrs = 1;
		struct sockaddr_un *addr = (struct sockaddr_un *)&server->addrs->addr;
		addr->sun_family = AF_UNIX;
		(void)strcpy(addr->sun_path, path);
		server->addrs->addr_len = sizeof(*addr);
		server->host = strdup("localhost");
		server->path_prefix = strdup("");
#else
		return SCION_ERR_NOT_SUPPORTED;
#endif
	} else if (strncmp(url, http, strlen(http)) == 0) {
		const char *authority = url + strlen(http);
		const char *slash = strchr(authority, '/');
		size_t authority_len = slash == NULL ? strlen(authority) : (size_t)(slash - authority);
		if (!is_valid_url_part(authority, authority_len, true)
			|| (slash != NULL && !is_valid_url_part(slash, strlen(slash), false))) {
			return SCION_ERR_ADDR_INVALID;
		}
		int ret = lookup_server(authority, authority_len, server);
		if (ret != 0) {
			scion_connectrpc_server_free_members(server);
			return ret;
		}
		server->host = strndup(authority, authority_len);

		// The prefix of the paths, without a trailing slash
		const char *prefix = slash == NULL ? "" : slash;
		size_t prefix_len = strlen(prefix);
		while (prefix_len > 0 && prefix[prefix_len - 1] == '/') {
			prefix_len--;
		}
		server->path_prefix = strndup(prefix, prefix_len);
	} else {
		return SCION_ERR_ADDR_INVALID;
	}

	if (server->host == NULL || server->path_prefix == NULL) {
		scion_connectrpc_server_free_members(server);
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	return 0;
}

void scion_connectrpc_server_free_members(struct scion_connectrpc_server *server)
{
	if (server == NULL) {
		return;
	}
	free(server->addrs);
	free(server->host);
	free(server->path_prefix);
	*server = (struct scion_connectrpc_server){ 0 };
}

static int send_all(int fd, const char *buf, size_t len)
{
	while (len > 0) {
		ssize_t sent = send(fd, buf, len, SEND_FLAGS);
		if (sent < 0 && errno == EINTR) {
			continue;
		}
		if (sent <= 0) {
			return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
		}
		buf += sent;
		len -= (size_t)sent;
	}
	return 0;
}

// Finds a string in a buffer
static const char *find(const char *buf, size_t len, const char *str)
{
	size_t str_len = strlen(str);
	for (size_t i = 0; i + str_len <= len; i++) {
		if (memcmp(buf + i, str, str_len) == 0) {
			return buf + i;
		}
	}
	return NULL;
}

// Walks the chunks of a body with the chunked transfer coding, see RFC 9112, section 7.1, and decodes them in place if
// decode is set. The body ends with a 0 byte. Returns 0 once the last chunk and the trailer section are complete, 1 if
// more of the body is needed, or an error.
static int walk_chunks(char *body, size_t len, bool decode, size_t *decoded_len)
{
	const char *end = body + len;
	const char *read = body;
	char *write = body;
	for (;;) {
		char *size_end;
		unsigned long long chunk_size = strtoull(read, &size_end, 16);
		const char *line_end = find(size_end, (size_t)(end - size_end), "\r\n");
		if (line_end == NULL) {
			return 1;
		}
		if (size_end == read) {
			return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
		read = line_end + 2;
		if (chunk_size == 0) {
			// The trailer section ends with an empty line
			size_t trailer_len = (size_t)(end - read);
			if ((trailer_len < 2 || memcmp(read, "\r\n", 2) != 0) && find(read, trailer_len, "\r\n\r\n") == NULL) {
				return 1;
			}
			break;
		}
		if (chunk_size > (unsigned long long)(end - read) || (size_t)(end - read) - chunk_size < 2) {
			return 1;
		}
		if (memcmp(read + chunk_size, "\r\n", 2) != 0) {
			return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
		if (decode) {
			(void)memmove(write, read, (size_t)chunk_size);
		}
		write += chunk_size;
		read += chunk_size + 2;
	}
	*decoded_len = (size_t)(write - body);
	return 0;
}

// Finds the body of an HTTP response with the status code 200, see RFC 9112, in what has been received of it. The
// response ends with a 0 byte. Returns 0 once it is complete, which it is at its Content-Length or last chunk, or else
// when the server closes the connection, 1 if more of it is needed, or an error.
static int parse_response(char *response, size_t len, bool closed, char **body, size_t *body_len)
{
	const char *headers_end = find(response, len, "\r\n\r\n");
	if (headers_end == NULL) {
		if (!closed) {
			return 1;
		}
		return len == 0 ? SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL : SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}
	const char *version = "HTTP/1.";
	if (len < strlen("HTTP/1.1 200") || strncmp(response, version, strlen(version)) != 0) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}

	// ConnectRPC answers a failed call with another status code and a JSON body that describes the error
	if (strncmp(response + strlen("HTTP/1.1 "), "200", 3) != 0) {
		return SCION_ERR_CONTROL_SERVICE_ERROR;
	}

	bool chunked = false;
	bool has_content_length = false;
	unsigned long long content_length = 0;
	const char *line = find(response, len, "\r\n") + 2;
	while (line < headers_end) {
		const char *line_end = find(line, (size_t)(headers_end + 2 - line), "\r\n");
		size_t line_len = (size_t)(line_end - line);
		const char *content_length_name = "content-length:";
		const char *transfer_encoding_name = "transfer-encoding:";
		if (line_len > strlen(content_length_name)
			&& strncasecmp(line, content_length_name, strlen(content_length_name)) == 0) {
			char *number_end;
			content_length = strtoull(line + strlen(content_length_name), &number_end, 10);
			has_content_length = true;
			while (number_end < line_end && (*number_end == ' ' || *number_end == '\t')) {
				number_end++;
			}
			if (number_end != line_end) {
				return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
			}
		} else if (line_len > strlen(transfer_encoding_name)
				   && strncasecmp(line, transfer_encoding_name, strlen(transfer_encoding_name)) == 0) {
			for (const char *c = line + strlen(transfer_encoding_name); c + strlen("chunked") <= line_end; c++) {
				if (strncasecmp(c, "chunked", strlen("chunked")) == 0) {
					chunked = true;
				}
			}
		}
		line = line_end + 2;
	}

	*body = (char *)headers_end + 4;
	size_t remaining = len - (size_t)(*body - response);
	if (chunked) {
		// The chunks are decoded once they are all there
		int ret = walk_chunks(*body, remaining, false, body_len);
		if (ret == 0) {
			return walk_chunks(*body, remaining, true, body_len);
		}
		return ret == 1 && closed ? SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID : ret;
	}
	if (has_content_length) {
		if (content_length > remaining) {
			return closed ? SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID : 1;
		}
		*body_len = (size_t)content_length;
		return 0;
	}
	if (!closed) {
		return 1;
	}
	*body_len = remaining;
	return 0;
}

// Receives a response until it is complete, which a server that keeps the connection open does not tell otherwise. On
// success, returns the buffer of the response, which the caller frees, and its body in it.
static int receive_response(int fd, char **response, char **body, size_t *body_len)
{
	size_t size = INITIAL_RESPONSE_SIZE;
	size_t len = 0;
	char *buf = malloc(size);
	if (buf == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	int ret = 1;
	while (ret == 1) {
		if (len + 1 == size) {
			if (size >= MAX_RESPONSE_SIZE) {
				ret = SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
				break;
			}
			size *= 2;
			char *bigger = realloc(buf, size);
			if (bigger == NULL) {
				ret = SCION_ERR_MEM_ALLOC_FAIL;
				break;
			}
			buf = bigger;
		}

		ssize_t received = recv(fd, buf + len, size - len - 1, 0);
		if (received < 0 && errno == EINTR) {
			continue;
		}
		if (received < 0) {
			ret = SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
			break;
		}
		len += (size_t)received;
		buf[len] = '\0';
		ret = parse_response(buf, len, received == 0, body, body_len);
	}

	if (ret != 0) {
		free(buf);
		return ret;
	}
	*response = buf;
	return 0;
}

// Connects to the first address of a server that accepts the connection, and returns the socket, or -1
static int connect_to_server(const struct scion_connectrpc_server *server)
{
	for (size_t i = 0; i < server->n_addrs; i++) {
		const struct scion_connectrpc_address *addr = &server->addrs[i];
		int fd = socket(addr->addr.ss_family, SOCK_STREAM, 0);
		if (fd < 0) {
			continue;
		}

		struct timeval timeout = { .tv_sec = TIMEOUT_SECONDS };
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
		(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#ifdef SO_NOSIGPIPE
		int one = 1;
		(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

		if (connect(fd, (const struct sockaddr *)&addr->addr, addr->addr_len) == 0) {
			return fd;
		}
		(void)close(fd);
	}
	return -1;
}

int scion_connectrpc_call(const struct scion_connectrpc_server *server, const char *procedure, const uint8_t *request,
	size_t request_len, uint8_t **response, size_t *response_len)
{
	assert(server);
	assert(procedure);
	assert(request || request_len == 0);
	assert(response);
	assert(response_len);

	int header_len = snprintf(NULL, 0, REQUEST_HEADER, server->path_prefix, procedure, server->host, request_len);
	if (header_len < 0) {
		return SCION_ERR_GENERIC;
	}
	char *header = malloc((size_t)header_len + 1);
	if (header == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	(void)snprintf(
		header, (size_t)header_len + 1, REQUEST_HEADER, server->path_prefix, procedure, server->host, request_len);

	int ret = 0;
	int fd = connect_to_server(server);
	if (fd < 0) {
		ret = SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
		goto free_header;
	}

	ret = send_all(fd, header, (size_t)header_len);
	if (ret == 0) {
		ret = send_all(fd, (const char *)request, request_len);
	}
	if (ret != 0) {
		goto close_socket;
	}

	char *buf;
	char *body;
	size_t body_len;
	ret = receive_response(fd, &buf, &body, &body_len);
	if (ret != 0) {
		goto close_socket;
	}

	// The message moves to the start of the buffer, which the caller frees
	(void)memmove(buf, body, body_len);
	*response = (uint8_t *)buf;
	*response_len = body_len;

close_socket:
	(void)close(fd);

free_header:
	free(header);
	return ret;
}
