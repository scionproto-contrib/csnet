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
#if defined(__has_include) && __has_include(<sys/un.h>)
#include <sys/un.h>
#ifdef AF_UNIX
#define HAS_UNIX_SOCKETS
#endif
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

int scion_connectrpc_parse_address(const char *str, size_t len, bool allow_names, uint16_t default_port,
	struct sockaddr_storage *addr, socklen_t *addr_len)
{
	assert(str);
	assert(addr);
	assert(addr_len);

	// The host is either in brackets, or ends at the last colon
	const char *host = str;
	size_t host_len;
	const char *port = NULL;
	size_t port_len = 0;
	if (len > 0 && str[0] == '[') {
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
		const char *colon = NULL;
		for (size_t i = 0; i < len; i++) {
			if (str[i] == ':') {
				colon = &str[i];
			}
		}
		host_len = colon == NULL ? len : (size_t)(colon - str);
		if (colon != NULL) {
			port = colon + 1;
			port_len = len - host_len - 1;
		}
	}

	char host_str[MAX_HOST_LEN + 1];
	char port_str[sizeof("65535")];
	if (host_len == 0 || host_len >= sizeof(host_str)
		|| (port != NULL && (port_len == 0 || port_len >= sizeof(port_str))) || (port == NULL && !allow_names)) {
		return SCION_ERR_ADDR_INVALID;
	}
	(void)memcpy(host_str, host, host_len);
	host_str[host_len] = '\0';
	if (port == NULL) {
		(void)snprintf(port_str, sizeof(port_str), "%u", default_port);
	} else {
		(void)memcpy(port_str, port, port_len);
		port_str[port_len] = '\0';
	}

	char *port_end;
	unsigned long port_value = strtoul(port_str, &port_end, 10);
	if (*port_end != '\0' || port_value > UINT16_MAX) {
		return SCION_ERR_ADDR_INVALID;
	}

	struct addrinfo hints = { 0 };
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICSERV | (allow_names ? 0 : AI_NUMERICHOST);
	struct addrinfo *result;
	int error = getaddrinfo(host_str, port_str, &hints, &result);
	if (error != 0) {
		return lookup_error(error, !allow_names);
	}
	int ret = SCION_ERR_ADDR_INVALID;
	if (result != NULL && result->ai_addrlen <= sizeof(*addr)) {
		(void)memcpy(addr, result->ai_addr, result->ai_addrlen);
		*addr_len = (socklen_t)result->ai_addrlen;
		ret = 0;
	}
	freeaddrinfo(result);
	return ret;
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
		struct sockaddr_un *addr = (struct sockaddr_un *)&server->addr;
		if (*path == '\0' || strlen(path) >= sizeof(addr->sun_path)) {
			return SCION_ERR_ADDR_INVALID;
		}
		addr->sun_family = AF_UNIX;
		(void)strcpy(addr->sun_path, path);
		server->addr_len = sizeof(*addr);
		server->host = strdup("localhost");
		server->path_prefix = strdup("");
#else
		return SCION_ERR_NOT_SUPPORTED;
#endif
	} else if (strncmp(url, http, strlen(http)) == 0) {
		const char *authority = url + strlen(http);
		const char *slash = strchr(authority, '/');
		size_t authority_len = slash == NULL ? strlen(authority) : (size_t)(slash - authority);
		int ret = scion_connectrpc_parse_address(
			authority, authority_len, true, HTTP_PORT, &server->addr, &server->addr_len);
		if (ret != 0) {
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
	free(server->host);
	free(server->path_prefix);
	server->host = NULL;
	server->path_prefix = NULL;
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

// Reads until the server closes the connection. The response ends with a 0 byte after its content.
static int receive_all(int fd, char **response, size_t *response_len)
{
	size_t size = INITIAL_RESPONSE_SIZE;
	size_t len = 0;
	char *buf = malloc(size);
	if (buf == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	for (;;) {
		if (len + 1 == size) {
			if (size >= MAX_RESPONSE_SIZE) {
				free(buf);
				return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
			}
			size *= 2;
			char *bigger = realloc(buf, size);
			if (bigger == NULL) {
				free(buf);
				return SCION_ERR_MEM_ALLOC_FAIL;
			}
			buf = bigger;
		}

		ssize_t received = recv(fd, buf + len, size - len - 1, 0);
		if (received < 0 && errno == EINTR) {
			continue;
		}
		if (received < 0) {
			free(buf);
			return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
		}
		if (received == 0) {
			break;
		}
		len += (size_t)received;
	}

	if (len == 0) {
		free(buf);
		return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
	}
	buf[len] = '\0';
	*response = buf;
	*response_len = len;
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

// Decodes a body with the chunked transfer coding in place, see RFC 9112, section 7.1. The body ends with a 0 byte.
static int decode_chunked(char *body, size_t len, size_t *decoded_len)
{
	const char *end = body + len;
	const char *read = body;
	char *write = body;
	for (;;) {
		char *size_end;
		unsigned long long chunk_size = strtoull(read, &size_end, 16);
		const char *line_end = find(size_end, (size_t)(end - size_end), "\r\n");
		if (size_end == read || line_end == NULL) {
			return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
		read = line_end + 2;
		if (chunk_size == 0) {
			break;
		}
		if (chunk_size > (unsigned long long)(end - read) || (size_t)(end - read) - chunk_size < 2
			|| memcmp(read + chunk_size, "\r\n", 2) != 0) {
			return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
		(void)memmove(write, read, (size_t)chunk_size);
		write += chunk_size;
		read += chunk_size + 2;
	}
	*decoded_len = (size_t)(write - body);
	return 0;
}

// Finds the body of an HTTP response with the status code 200, see RFC 9112
static int parse_response(char *response, size_t len, char **body, size_t *body_len)
{
	const char *version = "HTTP/1.";
	const char *headers_end = find(response, len, "\r\n\r\n");
	if (len < strlen("HTTP/1.1 200") || strncmp(response, version, strlen(version)) != 0 || headers_end == NULL) {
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
		return decode_chunked(*body, remaining, body_len);
	}
	if (has_content_length) {
		if (content_length > remaining) {
			return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
		*body_len = (size_t)content_length;
		return 0;
	}
	*body_len = remaining;
	return 0;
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
	int fd = socket(server->addr.ss_family, SOCK_STREAM, 0);
	if (fd < 0) {
		ret = SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
		goto free_header;
	}

	struct timeval timeout = { .tv_sec = TIMEOUT_SECONDS };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#ifdef SO_NOSIGPIPE
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

	if (connect(fd, (const struct sockaddr *)&server->addr, server->addr_len) != 0) {
		ret = SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
		goto close_socket;
	}

	ret = send_all(fd, header, (size_t)header_len);
	if (ret == 0) {
		ret = send_all(fd, (const char *)request, request_len);
	}
	if (ret != 0) {
		goto close_socket;
	}

	char *buf;
	size_t len;
	ret = receive_all(fd, &buf, &len);
	if (ret != 0) {
		goto close_socket;
	}

	char *body;
	size_t body_len;
	ret = parse_response(buf, len, &body, &body_len);
	if (ret != 0) {
		free(buf);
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
