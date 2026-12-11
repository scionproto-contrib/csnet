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
#include <cmocka.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "control_plane/endhost_api/connectrpc.h"
#include "mock_server.h"
#include "scion/scion.h"
#include "scion/scion_topology.h"
#include "test_connectrpc.h"

#define PROCEDURE "/scion.endhost.v1.UnderlayService/ListUnderlays"

static void test_server_init_ipv4_with_prefix(void **)
{
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, "http://10.0.0.1:8080/endhost/", NULL), 0);

	assert_int_equal(server.n_addrs, 1);
	const struct sockaddr_in *addr = (const struct sockaddr_in *)&server.addrs[0].addr;
	assert_int_equal(addr->sin_family, AF_INET);
	assert_int_equal(ntohs(addr->sin_port), 8080);
	assert_int_equal(addr->sin_addr.s_addr, htonl(0x0a000001));
	assert_string_equal(server.host, "10.0.0.1:8080");
	assert_string_equal(server.path_prefix, "/endhost");

	scion_connectrpc_server_free_members(&server);
}

static void test_server_init_ipv6_default_port(void **)
{
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, "http://[::1]", NULL), 0);

	assert_int_equal(server.n_addrs, 1);
	const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)&server.addrs[0].addr;
	assert_int_equal(addr->sin6_family, AF_INET6);
	assert_int_equal(ntohs(addr->sin6_port), 80);
	assert_string_equal(server.host, "[::1]");
	assert_string_equal(server.path_prefix, "");

	scion_connectrpc_server_free_members(&server);
}

static void test_server_init_invalid_urls(void **)
{
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, "ftp://10.0.0.1", NULL), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://10.0.0.1:65536", NULL), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://[::1", NULL), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://", NULL), SCION_ERR_ADDR_INVALID);
	assert_int_equal(
		scion_connectrpc_server_init(&server, "unix:/run/scion/endhost.sock", NULL), SCION_ERR_ADDR_INVALID);
}

// A URL without a query, a fragment, user information, spaces or control characters, which the request would contain
static void test_server_init_invalid_characters(void **)
{
	const char *invalid[] = {
		"http://10.0.0.1/api?x=1",
		"http://10.0.0.1/api#f",
		"http://10.0.0.1/a b",
		"http://10.0.0.1/a\tb",
		"http://10.0.0.1/a\r\nX-Injected: 1",
		"http://10.0.0.1/a\x7f",
		"http://10.0.0.1:80?x=1",
		"http://10.0.0.1:80#f",
		"http://user@10.0.0.1:80",
		"http://csnet.invalid?x=1",
		"http://csnet.invalid#f",
		"http://csnet .invalid",
		"http://csnet.invalid\r\nX-Injected: 1",
	};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		struct scion_connectrpc_server server;
		int ret = scion_connectrpc_server_init(&server, invalid[i], NULL);
		if (ret != SCION_ERR_ADDR_INVALID) {
			fail_msg("%s: %d", invalid[i], ret);
		}
	}
}

// A name that cannot be looked up is a valid address of a server that cannot be reached, for now
static void test_server_init_unknown_name(void **)
{
	struct scion_connectrpc_server server;
	// The top-level domain invalid has no names, see RFC 2606
	assert_int_equal(scion_connectrpc_server_init(&server, "http://csnet.invalid:8080", NULL),
		SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);

	struct scion_topology *topology;
	assert_int_equal(
		scion_topology_from_endhost_api(&topology, "http://csnet.invalid", 0), SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

// The routers of the endhost API have addresses with an IP and a port
static void test_parse_router_addresses(void **)
{
	struct sockaddr_storage addr;
	socklen_t addr_len;

	const char *ipv4 = "192.0.2.1:30042";
	assert_int_equal(scion_connectrpc_parse_address(ipv4, strlen(ipv4), false, 0, &addr, &addr_len), 0);
	assert_int_equal(addr.ss_family, AF_INET);
	assert_int_equal(ntohs(((struct sockaddr_in *)&addr)->sin_port), 30042);

	const char *ipv6 = "[2001:db8::1]:31000";
	assert_int_equal(scion_connectrpc_parse_address(ipv6, strlen(ipv6), false, 0, &addr, &addr_len), 0);
	assert_int_equal(addr.ss_family, AF_INET6);
	assert_int_equal(ntohs(((struct sockaddr_in6 *)&addr)->sin6_port), 31000);

	const char *name = "router:30042";
	assert_int_equal(
		scion_connectrpc_parse_address(name, strlen(name), false, 0, &addr, &addr_len), SCION_ERR_ADDR_INVALID);
	const char *no_port = "192.0.2.1";
	assert_int_equal(
		scion_connectrpc_parse_address(no_port, strlen(no_port), false, 0, &addr, &addr_len), SCION_ERR_ADDR_INVALID);
}

// A port has 1 to 5 digits, and an IPv6 address is in brackets, an IPv4 address not
static void test_parse_invalid_router_addresses(void **)
{
	const char *invalid[] = {
		"192.0.2.1:0",
		"192.0.2.1:-0",
		"192.0.2.1:+80",
		"192.0.2.1: 80",
		"192.0.2.1:80 ",
		"192.0.2.1:65536",
		"192.0.2.1:000080",
		"192.0.2.1:",
		"[192.0.2.1]:80",
		"::1:80",
		"2001:db8::1:30042",
		"[2001:db8::1]",
		"[2001:db8::1]:",
		"[2001:db8::1]x80",
		"[2001:db8::1]:0",
	};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		struct sockaddr_storage addr;
		socklen_t addr_len;
		int ret = scion_connectrpc_parse_address(invalid[i], strlen(invalid[i]), false, 0, &addr, &addr_len);
		if (ret != SCION_ERR_ADDR_INVALID) {
			fail_msg("%s: %d", invalid[i], ret);
		}
	}

	struct sockaddr_storage addr;
	socklen_t addr_len;
	const char *max_port = "192.0.2.1:65535";
	assert_int_equal(scion_connectrpc_parse_address(max_port, strlen(max_port), false, 0, &addr, &addr_len), 0);
	assert_int_equal(ntohs(((struct sockaddr_in *)&addr)->sin_port), 65535);
	const char *leading_zero = "192.0.2.1:0080";
	assert_int_equal(scion_connectrpc_parse_address(leading_zero, strlen(leading_zero), false, 0, &addr, &addr_len), 0);
	assert_int_equal(ntohs(((struct sockaddr_in *)&addr)->sin_port), 80);

	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, "http://10.0.0.1:0", NULL), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://::1", NULL), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://[10.0.0.1]:80", NULL), SCION_ERR_ADDR_INVALID);
}

// Calls the procedure on a mock server that answers with a response, and keeps the connection open if it should, and
// checks the result
static void assert_call_keep_open(const char *response, bool keep_open, int expected, const char *expected_message)
{
	const uint8_t request[] = { 0x08, 0x01 };
	struct mock_reply reply = { .path = "/api" PROCEDURE,
		.request = request,
		.request_len = sizeof(request),
		.response = (const uint8_t *)response,
		.response_len = response == NULL ? 0 : strlen(response),
		.keep_open = keep_open };
	struct mock_server mock;
	mock_server_start(&mock, &reply, 1);

	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, mock.url, NULL), 0);
	uint8_t *message = NULL;
	size_t message_len = 0;
	int ret = scion_connectrpc_call(&server, PROCEDURE, request, sizeof(request), &message, &message_len);
	scion_connectrpc_server_free_members(&server);
	mock_server_stop(&mock);

	assert_int_equal(ret, expected);
	if (expected == 0) {
		assert_int_equal(message_len, strlen(expected_message));
		assert_memory_equal(message, expected_message, message_len);
		free(message);
	}
}

static void assert_call(const char *response, int expected, const char *expected_message)
{
	assert_call_keep_open(response, false, expected, expected_message);
}

static void test_call_content_length(void **)
{
	assert_call("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", 0, "hello");
}

static void test_call_chunked(void **)
{
	assert_call(
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n", 0, "hello");
}

static void test_call_until_closed(void **)
{
	assert_call("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello", 0, "hello");
}

static void test_call_error_status(void **)
{
	assert_call("HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n"
				"{\"code\":\"unimplemented\"}",
		SCION_ERR_CONTROL_SERVICE_ERROR, NULL);
}

static void test_call_invalid_responses(void **)
{
	assert_call(
		"this is not http, it is some plain text of a server", SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, NULL);
	assert_call("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, NULL);
	assert_call("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello\r\n0\r\n\r\n",
		SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, NULL);
}

// A server that keeps the connection open after its response, which ends with its length or its last chunk
static void test_call_connection_kept_open(void **)
{
	assert_call_keep_open("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true, 0, "hello");
	assert_call_keep_open("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true, 0, "");
	assert_call_keep_open(
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", true, 0, "hello");
	assert_call_keep_open("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n"
						  "Trailer: 1\r\n\r\n",
		true, 0, "hello");
	assert_call_keep_open("HTTP/1.1 501 Not Implemented\r\nContent-Length: 24\r\n\r\n{\"code\":\"unimplemented\"}",
		true, SCION_ERR_CONTROL_SERVICE_ERROR, NULL);
}

static void test_call_closed_without_answer(void **)
{
	assert_call(NULL, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL, NULL);
}

// Returns an address of the loopback interface where nothing listens, as the listening socket is closed
static struct sockaddr_in closed_address(void)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	assert_int_equal(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0);
	socklen_t addr_len = sizeof(addr);
	assert_int_equal(getsockname(fd, (struct sockaddr *)&addr, &addr_len), 0);
	close(fd);
	return addr;
}

// A host with several addresses, of which the first one does not accept connections
static void test_call_second_address(void **)
{
	// A mock server that answers one call
	const char *response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
	struct mock_reply reply = {
		.path = "/api" PROCEDURE, .response = (const uint8_t *)response, .response_len = strlen(response)
	};
	struct mock_server mock;
	mock_server_start(&mock, &reply, 1);

	// The URL of the mock server has one address, which comes second, after an address where nothing listens
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, mock.url, NULL), 0);
	assert_int_equal(server.n_addrs, 1);
	struct scion_connectrpc_address *addrs = calloc(2, sizeof(*addrs));
	assert_non_null(addrs);
	struct sockaddr_in closed = closed_address();
	(void)memcpy(&addrs[0].addr, &closed, sizeof(closed));
	addrs[0].addr_len = sizeof(closed);
	addrs[1] = server.addrs[0];
	free(server.addrs);
	server.addrs = addrs;
	server.n_addrs = 2;

	// The call cannot connect to the first address, and gets its response from the second one
	uint8_t *message;
	size_t message_len;
	int ret = scion_connectrpc_call(&server, PROCEDURE, NULL, 0, &message, &message_len);
	scion_connectrpc_server_free_members(&server);
	mock_server_stop(&mock);

	assert_int_equal(ret, 0);
	assert_int_equal(message_len, 5);
	assert_memory_equal(message, "hello", 5);
	free(message);
}

static void test_call_not_reachable(void **)
{
	struct sockaddr_in addr = closed_address();
	char url[64];
	(void)snprintf(url, sizeof(url), "http://127.0.0.1:%u", ntohs(addr.sin_port));
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, url, NULL), 0);
	uint8_t *message;
	size_t message_len;
	assert_int_equal(scion_connectrpc_call(&server, PROCEDURE, NULL, 0, &message, &message_len),
		SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
	scion_connectrpc_server_free_members(&server);
}

// The default port of an https URL is 443, and the certificate of the server is verified for its host, without the
// brackets of an IPv6 address
static void test_server_init_https(void **)
{
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, "https://10.0.0.1/endhost/", MOCK_TLS_FILE("ca.pem")), 0);
	assert_int_equal(server.n_addrs, 1);
	assert_int_equal(ntohs(((const struct sockaddr_in *)&server.addrs[0].addr)->sin_port), 443);
	assert_string_equal(server.host, "10.0.0.1");
	assert_string_equal(server.path_prefix, "/endhost");
	assert_non_null(server.tls);
	assert_string_equal(server.tls_name, "10.0.0.1");
	scion_connectrpc_server_free_members(&server);

	assert_int_equal(scion_connectrpc_server_init(&server, "https://[::1]:8443", MOCK_TLS_FILE("ca.pem")), 0);
	assert_int_equal(ntohs(((const struct sockaddr_in6 *)&server.addrs[0].addr)->sin6_port), 8443);
	assert_string_equal(server.host, "[::1]:8443");
	assert_string_equal(server.tls_name, "::1");
	scion_connectrpc_server_free_members(&server);

	assert_int_equal(scion_connectrpc_server_init(&server, "https://localhost:8443/api", MOCK_TLS_FILE("ca.pem")), 0);
	assert_string_equal(server.tls_name, "localhost");
	scion_connectrpc_server_free_members(&server);

	// An http URL does not use TLS, nor the file of CA certificates
	assert_int_equal(scion_connectrpc_server_init(&server, "http://10.0.0.1", "/nonexistent/ca.pem"), 0);
	assert_null(server.tls);
	assert_null(server.tls_name);
	scion_connectrpc_server_free_members(&server);

	assert_int_equal(scion_connectrpc_server_init(&server, "https://10.0.0.1:0", NULL), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "https://", NULL), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "https://10.0.0.1/a?b", NULL), SCION_ERR_ADDR_INVALID);
}

// Sets SSL_CERT_FILE, or unsets it if the value is NULL, and returns a copy of its previous value, which the caller
// frees
static char *set_ssl_cert_file(const char *value)
{
	const char *previous = getenv("SSL_CERT_FILE");
	char *copy = previous == NULL ? NULL : strdup(previous);
	if (value == NULL) {
		assert_int_equal(unsetenv("SSL_CERT_FILE"), 0);
	} else {
		assert_int_equal(setenv("SSL_CERT_FILE", value, 1), 0);
	}
	return copy;
}

static void restore_ssl_cert_file(char *previous)
{
	free(set_ssl_cert_file(previous));
	free(previous);
}

// A file of CA certificates that cannot be read is not found, and one without a certificate is not a valid setup
static void test_server_init_https_ca_files(void **)
{
	struct scion_connectrpc_server server;
	assert_int_equal(
		scion_connectrpc_server_init(&server, "https://10.0.0.1", "/nonexistent/ca.pem"), SCION_ERR_FILE_NOT_FOUND);
	assert_int_equal(
		scion_connectrpc_server_init(&server, "https://10.0.0.1", TEST_TLS_DATA_DIR), SCION_ERR_FILE_NOT_FOUND);
	assert_int_equal(scion_connectrpc_server_init(&server, "https://10.0.0.1", MOCK_TLS_FILE("server.key")),
		SCION_ERR_TLS_SETUP_FAIL);
	assert_int_equal(scion_connectrpc_server_init(&server, "https://10.0.0.1", MOCK_TLS_FILE("generate.sh")),
		SCION_ERR_TLS_SETUP_FAIL);

	// The CA certificates of the system are those of SSL_CERT_FILE if it is set
	char *previous = set_ssl_cert_file("/nonexistent/ca.pem");
	assert_int_equal(scion_connectrpc_server_init(&server, "https://10.0.0.1", NULL), SCION_ERR_FILE_NOT_FOUND);
	free(set_ssl_cert_file(MOCK_TLS_FILE("ca.pem")));
	assert_int_equal(scion_connectrpc_server_init(&server, "https://10.0.0.1", NULL), 0);
	scion_connectrpc_server_free_members(&server);
	restore_ssl_cert_file(previous);
}

// Calls the procedure on a mock server over TLS, which presents a certificate, at a host of the loopback interface,
// with the CA certificates of a file of the test data, or of the system if it is NULL
static int call_tls(const struct mock_reply *reply, const char *cert, const char *host, const char *ca,
	uint8_t **message, size_t *message_len)
{
	struct mock_server mock;
	mock_server_start_tls(&mock, reply, 1, cert);
	char url[128];
	(void)snprintf(url, sizeof(url), "https://%s:%u/api", host, mock.port);
	char ca_path[512];
	if (ca != NULL) {
		(void)snprintf(ca_path, sizeof(ca_path), "%s/%s", TEST_TLS_DATA_DIR, ca);
	}

	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, url, ca == NULL ? NULL : ca_path), 0);
	int ret = scion_connectrpc_call(&server, PROCEDURE, NULL, 0, message, message_len);
	scion_connectrpc_server_free_members(&server);
	mock_server_stop(&mock);
	return ret;
}

// Calls the procedure over TLS with the test CA, and checks the message of the response
static void assert_call_tls(const struct mock_reply *reply, const char *host, const char *expected_message)
{
	uint8_t *message = NULL;
	size_t message_len = 0;
	assert_int_equal(call_tls(reply, "server.pem", host, "ca.pem", &message, &message_len), 0);
	assert_int_equal(message_len, strlen(expected_message));
	assert_memory_equal(message, expected_message, message_len);
	free(message);
}

// The certificate of the server is valid for its name, localhost, and its IP address, 127.0.0.1
static void test_call_https(void **)
{
	const char *response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
	struct mock_reply reply = {
		.path = "/api" PROCEDURE, .response = (const uint8_t *)response, .response_len = strlen(response)
	};
	assert_call_tls(&reply, "localhost", "hello");
	assert_call_tls(&reply, "127.0.0.1", "hello");

	const char *chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n";
	reply.response = (const uint8_t *)chunked;
	reply.response_len = strlen(chunked);
	assert_call_tls(&reply, "localhost", "hello");
}

// A server whose certificate a CA of the client did not sign, or is for another name or IP address, is rejected
static void test_call_https_rejects_server(void **)
{
	const char *response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
	struct mock_reply reply = { .path = "/api" PROCEDURE,
		.response = (const uint8_t *)response,
		.response_len = strlen(response),
		.rejected = true };
	uint8_t *message;
	size_t message_len;
	assert_int_equal(call_tls(&reply, "server.pem", "localhost", "other_ca.pem", &message, &message_len),
		SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
	assert_int_equal(call_tls(&reply, "wrong_name.pem", "localhost", "ca.pem", &message, &message_len),
		SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
	assert_int_equal(call_tls(&reply, "wrong_name.pem", "127.0.0.1", "ca.pem", &message, &message_len),
		SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

// Without a file of CA certificates, those of SSL_CERT_FILE verify the server
static void test_call_https_system_cas(void **)
{
	const char *response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
	struct mock_reply reply = {
		.path = "/api" PROCEDURE, .response = (const uint8_t *)response, .response_len = strlen(response)
	};
	uint8_t *message = NULL;
	size_t message_len = 0;
	char *previous = set_ssl_cert_file(MOCK_TLS_FILE("ca.pem"));
	int ret = call_tls(&reply, "server.pem", "localhost", NULL, &message, &message_len);
	assert_int_equal(ret, 0);
	assert_int_equal(message_len, 5);
	free(message);

	free(set_ssl_cert_file(MOCK_TLS_FILE("other_ca.pem")));
	reply.rejected = true;
	ret = call_tls(&reply, "server.pem", "localhost", NULL, &message, &message_len);
	restore_ssl_cert_file(previous);
	assert_int_equal(ret, SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
}

// A server that keeps the TLS connection open after its response, which ends with its length or its last chunk
static void test_call_https_connection_kept_open(void **)
{
	const char *response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
	struct mock_reply reply = { .path = "/api" PROCEDURE,
		.response = (const uint8_t *)response,
		.response_len = strlen(response),
		.keep_open = true };
	assert_call_tls(&reply, "localhost", "hello");

	const char *chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
	reply.response = (const uint8_t *)chunked;
	reply.response_len = strlen(chunked);
	assert_call_tls(&reply, "localhost", "hello");
}

// A body that ends with the connection is complete over TLS only with close_notify, as an attacker could otherwise
// truncate it, while a body with a length does not need it
static void test_call_https_close_notify(void **)
{
	const char *until_closed = "HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello";
	struct mock_reply reply = {
		.path = "/api" PROCEDURE, .response = (const uint8_t *)until_closed, .response_len = strlen(until_closed)
	};
	assert_call_tls(&reply, "localhost", "hello");

	reply.no_close_notify = true;
	uint8_t *message;
	size_t message_len;
	assert_int_equal(call_tls(&reply, "server.pem", "localhost", "ca.pem", &message, &message_len),
		SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID);

	const char *with_length = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
	reply.response = (const uint8_t *)with_length;
	reply.response_len = strlen(with_length);
	assert_call_tls(&reply, "localhost", "hello");
}

int run_connectrpc_tests(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_server_init_ipv4_with_prefix),
		cmocka_unit_test(test_server_init_ipv6_default_port),
		cmocka_unit_test(test_server_init_invalid_urls),
		cmocka_unit_test(test_server_init_invalid_characters),
		cmocka_unit_test(test_server_init_unknown_name),
		cmocka_unit_test(test_parse_router_addresses),
		cmocka_unit_test(test_parse_invalid_router_addresses),
		cmocka_unit_test(test_call_content_length),
		cmocka_unit_test(test_call_chunked),
		cmocka_unit_test(test_call_until_closed),
		cmocka_unit_test(test_call_error_status),
		cmocka_unit_test(test_call_invalid_responses),
		cmocka_unit_test(test_call_connection_kept_open),
		cmocka_unit_test(test_call_closed_without_answer),
		cmocka_unit_test(test_call_second_address),
		cmocka_unit_test(test_call_not_reachable),
		cmocka_unit_test(test_server_init_https),
		cmocka_unit_test(test_server_init_https_ca_files),
		cmocka_unit_test(test_call_https),
		cmocka_unit_test(test_call_https_rejects_server),
		cmocka_unit_test(test_call_https_system_cas),
		cmocka_unit_test(test_call_https_connection_kept_open),
		cmocka_unit_test(test_call_https_close_notify),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
