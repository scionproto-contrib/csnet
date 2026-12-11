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
#include <limits.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>
#include <unistd.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#ifdef ESP_PLATFORM
#include "esp_crt_bundle.h"
#include "sdkconfig.h"
#endif

#include "control_plane/endhost_api/connectrpc.h"
#include "scion/scion.h"

#define HTTP_PORT 80
#define HTTPS_PORT 443
#define MAX_HOST_LEN 255
#define TIMEOUT_SECONDS 10
#define INITIAL_RESPONSE_SIZE 4096
#define MAX_RESPONSE_SIZE (16 * 1024 * 1024)
// The largest file of CA certificates, larger than the bundles of the systems
#define MAX_CA_FILE_SIZE (16 * 1024 * 1024)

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

// Looks up all the addresses of the host of an http or https URL
static int lookup_server(
	const char *authority, size_t authority_len, uint16_t default_port, struct scion_connectrpc_server *server)
{
	struct addrinfo *result;
	int ret = lookup(authority, authority_len, true, default_port, &result);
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

// The TLS configuration of an https server
struct scion_connectrpc_tls {
	mbedtls_ssl_config conf;
	mbedtls_x509_crt ca; // the trust anchors, empty with the certificate bundle of ESP-IDF
};

static void tls_free(struct scion_connectrpc_tls *tls)
{
	if (tls == NULL) {
		return;
	}
	mbedtls_ssl_config_free(&tls->conf);
	mbedtls_x509_crt_free(&tls->ca);
	free(tls);
}

// Adds the CA certificates of a PEM file to the trust anchors. A bundle of a system may have certificates that mbedTLS
// cannot parse, which are left out, but at least one has to be valid.
static int load_ca_file(mbedtls_x509_crt *ca, const char *path)
{
	FILE *file = fopen(path, "rb");
	if (file == NULL) {
		return SCION_ERR_FILE_NOT_FOUND;
	}
	size_t len = 0;
	size_t size = 65536;
	unsigned char *buf = malloc(size);
	int ret = buf == NULL ? SCION_ERR_MEM_ALLOC_FAIL : 0;
	while (ret == 0) {
		// mbedtls_x509_crt_parse() wants PEM data with its terminating NUL
		if (len == size - 1) {
			unsigned char *bigger = size >= MAX_CA_FILE_SIZE ? NULL : realloc(buf, size * 2);
			if (bigger == NULL) {
				ret = size >= MAX_CA_FILE_SIZE ? SCION_ERR_TLS_SETUP_FAIL : SCION_ERR_MEM_ALLOC_FAIL;
				break;
			}
			buf = bigger;
			size *= 2;
		}
		size_t read = fread(buf + len, 1, size - 1 - len, file);
		len += read;
		if (read == 0) {
			ret = ferror(file) ? SCION_ERR_FILE_NOT_FOUND : 1;
		}
	}
	(void)fclose(file);
	if (ret == 1) {
		buf[len] = '\0';
		ret = mbedtls_x509_crt_parse(ca, buf, len + 1) < 0 || ca->raw.p == NULL ? SCION_ERR_TLS_SETUP_FAIL : 0;
	}
	free(buf);
	return ret;
}

#ifndef ESP_PLATFORM
// The bundles of CA certificates of the systems, see the root_*.go files of the crypto/x509 package of Go
static const char *const system_ca_files[] = {
	"/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Gentoo, Arch
	"/etc/pki/tls/certs/ca-bundle.crt", // Fedora, RHEL 6
	"/etc/ssl/ca-bundle.pem", // openSUSE
	"/etc/pki/tls/cacert.pem", // OpenELEC
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
	"/etc/ssl/cert.pem", // Alpine, macOS, FreeBSD, OpenBSD
	"/usr/local/etc/ssl/cert.pem", // FreeBSD
	"/usr/local/share/certs/ca-root-nss.crt", // FreeBSD
};
#endif

// Sets the trust anchors to the CA certificates of the system: the file of SSL_CERT_FILE if it is set, or else the
// first bundle of the system that exists, or the certificate bundle of ESP-IDF
static int use_system_cas(struct scion_connectrpc_tls *tls)
{
#ifdef ESP_PLATFORM
#ifdef CONFIG_MBEDTLS_CERTIFICATE_BUNDLE
	return esp_crt_bundle_attach(&tls->conf) == ESP_OK ? 0 : SCION_ERR_TLS_SETUP_FAIL;
#else
	(void)tls;
	return SCION_ERR_NOT_SUPPORTED;
#endif
#else
	const char *env = getenv("SSL_CERT_FILE");
	int ret = SCION_ERR_FILE_NOT_FOUND;
	if (env != NULL && *env != '\0') {
		ret = load_ca_file(&tls->ca, env);
	} else {
		for (size_t i = 0; i < sizeof(system_ca_files) / sizeof(system_ca_files[0]); i++) {
			ret = load_ca_file(&tls->ca, system_ca_files[i]);
			if (ret != SCION_ERR_FILE_NOT_FOUND) {
				break;
			}
		}
	}
	if (ret == 0) {
		mbedtls_ssl_conf_ca_chain(&tls->conf, &tls->ca, NULL);
	}
	return ret;
#endif
}

// Sets up the TLS configuration of an https server, which verifies the certificate of the server with the CA
// certificates of a file, or else of the system
static int tls_new(struct scion_connectrpc_tls **tls, const char *ca_file)
{
	if (psa_crypto_init() != PSA_SUCCESS) {
		return SCION_ERR_TLS_SETUP_FAIL;
	}
	struct scion_connectrpc_tls *new_tls = calloc(1, sizeof(*new_tls));
	if (new_tls == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	mbedtls_ssl_config_init(&new_tls->conf);
	mbedtls_x509_crt_init(&new_tls->ca);

	int ret = 0;
	if (mbedtls_ssl_config_defaults(
			&new_tls->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)
		!= 0) {
		ret = SCION_ERR_TLS_SETUP_FAIL;
	} else if (ca_file != NULL) {
		ret = load_ca_file(&new_tls->ca, ca_file);
		if (ret == 0) {
			mbedtls_ssl_conf_ca_chain(&new_tls->conf, &new_tls->ca, NULL);
		}
	} else {
		ret = use_system_cas(new_tls);
	}
	if (ret != 0) {
		tls_free(new_tls);
		return ret;
	}
	// The server has to have a valid certificate for its name, with TLS 1.2 or 1.3
	mbedtls_ssl_conf_authmode(&new_tls->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
	mbedtls_ssl_conf_min_tls_version(&new_tls->conf, MBEDTLS_SSL_VERSION_TLS1_2);
	*tls = new_tls;
	return 0;
}

// Sets up the TLS of an https server, whose certificate is verified for the host of the URL, an IP address without its
// brackets or a name
static int init_tls(
	struct scion_connectrpc_server *server, const char *authority, size_t authority_len, const char *ca_file)
{
	const char *host = authority;
	size_t host_len;
	if (authority[0] == '[') {
		host++;
		host_len = (size_t)((const char *)memchr(authority, ']', authority_len) - host);
	} else {
		const char *colon = memchr(authority, ':', authority_len);
		host_len = colon == NULL ? authority_len : (size_t)(colon - authority);
	}
	server->tls_name = strndup(host, host_len);
	if (server->tls_name == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	return tls_new(&server->tls, ca_file);
}

int scion_connectrpc_server_init(struct scion_connectrpc_server *server, const char *url, const char *ca_file)
{
	assert(server);
	assert(url);

	*server = (struct scion_connectrpc_server){ 0 };

	const char *http = "http://";
	const char *https = "https://";
	bool is_https = strncmp(url, https, strlen(https)) == 0;

	if (is_https || strncmp(url, http, strlen(http)) == 0) {
		const char *authority = url + strlen(is_https ? https : http);
		const char *slash = strchr(authority, '/');
		size_t authority_len = slash == NULL ? strlen(authority) : (size_t)(slash - authority);
		if (!is_valid_url_part(authority, authority_len, true)
			|| (slash != NULL && !is_valid_url_part(slash, strlen(slash), false))) {
			return SCION_ERR_ADDR_INVALID;
		}
		int ret = lookup_server(authority, authority_len, is_https ? HTTPS_PORT : HTTP_PORT, server);
		if (ret == 0 && is_https) {
			ret = init_tls(server, authority, authority_len, ca_file);
		}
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
	tls_free(server->tls);
	free(server->tls_name);
	*server = (struct scion_connectrpc_server){ 0 };
}

// A connection to a server, over TLS if it has a TLS context
struct connection {
	int fd;
	mbedtls_ssl_context *ssl;
};

// Sends bytes of TLS over the socket, for mbedTLS. The socket has a timeout, after which the call fails.
static int tls_send(void *ctx, const unsigned char *buf, size_t len)
{
	ssize_t sent = send(*(const int *)ctx, buf, len < INT_MAX ? len : INT_MAX, SEND_FLAGS);
	if (sent >= 0) {
		return (int)sent;
	}
	return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
}

// Receives bytes of TLS from the socket, for mbedTLS, which takes 0 as the end of the connection
static int tls_recv(void *ctx, unsigned char *buf, size_t len)
{
	ssize_t received = recv(*(const int *)ctx, buf, len < INT_MAX ? len : INT_MAX, 0);
	if (received >= 0) {
		return (int)received;
	}
	return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

// Whether mbedTLS is to be called again, after an interrupted send or receive
static bool tls_again(int ret)
{
	return ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE;
}

// Makes the TLS handshake with an https server, which verifies its certificate. The caller frees the context with
// mbedtls_ssl_free(), also on failure.
static int tls_handshake(struct connection *c, const struct scion_connectrpc_server *server, mbedtls_ssl_context *ssl)
{
	mbedtls_ssl_init(ssl);
	int ret = mbedtls_ssl_setup(ssl, &server->tls->conf);
	if (ret == 0) {
		// The name that the certificate has to have, which is also the server name of SNI
		ret = mbedtls_ssl_set_hostname(ssl, server->tls_name);
	}
	if (ret != 0) {
		return ret == MBEDTLS_ERR_SSL_ALLOC_FAILED ? SCION_ERR_MEM_ALLOC_FAIL : SCION_ERR_TLS_SETUP_FAIL;
	}
	mbedtls_ssl_set_bio(ssl, &c->fd, tls_send, tls_recv, NULL);
	c->ssl = ssl;
	while ((ret = mbedtls_ssl_handshake(ssl)) != 0) {
		if (!tls_again(ret)) {
			return ret == MBEDTLS_ERR_SSL_ALLOC_FAILED ? SCION_ERR_MEM_ALLOC_FAIL :
														 SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
		}
	}
	return 0;
}

static int send_all(const struct connection *c, const char *buf, size_t len)
{
	while (len > 0) {
		ssize_t sent;
		if (c->ssl != NULL) {
			// After WANT_READ or WANT_WRITE, mbedTLS is called again with the same data
			int ret = mbedtls_ssl_write(c->ssl, (const unsigned char *)buf, len);
			if (tls_again(ret)) {
				continue;
			}
			sent = ret;
		} else {
			sent = send(c->fd, buf, len, SEND_FLAGS);
			if (sent < 0 && errno == EINTR) {
				continue;
			}
		}
		if (sent <= 0) {
			return SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
		}
		buf += sent;
		len -= (size_t)sent;
	}
	return 0;
}

// Receives some bytes. Returns their number, 0 once the server has closed the connection, or -1 on failure. A TLS
// connection that the server closes without close_notify is truncated, as an attacker can close it.
static ssize_t receive(const struct connection *c, char *buf, size_t len, bool *truncated)
{
	for (;;) {
		if (c->ssl != NULL) {
			int ret = mbedtls_ssl_read(c->ssl, (unsigned char *)buf, len);
			if (ret >= 0) {
				*truncated = ret == 0;
				return ret;
			}
			if (ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
				return 0;
			}
			// A ticket of TLS 1.3 that follows the handshake
			if (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET || tls_again(ret)) {
				continue;
			}
			return -1;
		}
		ssize_t received = recv(c->fd, buf, len, 0);
		if (received < 0 && errno == EINTR) {
			continue;
		}
		return received < 0 ? -1 : received;
	}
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
static int receive_response(const struct connection *c, char **response, char **body, size_t *body_len)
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

		bool truncated = false;
		ssize_t received = receive(c, buf + len, size - len - 1, &truncated);
		if (received < 0) {
			ret = SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL;
			break;
		}
		len += (size_t)received;
		buf[len] = '\0';
		// A body that ends with the connection is not complete without close_notify over TLS
		ret = parse_response(buf, len, received == 0 && !truncated, body, body_len);
		if (ret == 1 && truncated) {
			ret = SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		}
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
	struct connection c = { .fd = connect_to_server(server) };
	if (c.fd < 0) {
		ret = SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL;
		goto free_header;
	}
	mbedtls_ssl_context ssl;
	if (server->tls != NULL) {
		ret = tls_handshake(&c, server, &ssl);
		if (ret != 0) {
			goto close_socket;
		}
	}

	ret = send_all(&c, header, (size_t)header_len);
	if (ret == 0) {
		ret = send_all(&c, (const char *)request, request_len);
	}
	if (ret != 0) {
		goto close_socket;
	}

	char *buf;
	char *body;
	size_t body_len;
	ret = receive_response(&c, &buf, &body, &body_len);
	if (ret != 0) {
		goto close_socket;
	}

	// The message moves to the start of the buffer, which the caller frees
	(void)memmove(buf, body, body_len);
	*response = (uint8_t *)buf;
	*response_len = body_len;

close_socket:
	if (server->tls != NULL) {
		// Best effort, without waiting for the socket
		(void)mbedtls_ssl_close_notify(&ssl);
		mbedtls_ssl_free(&ssl);
	}
	(void)close(c.fd);

free_header:
	free(header);
	return ret;
}
