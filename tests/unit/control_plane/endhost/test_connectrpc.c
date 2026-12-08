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
#include <sys/un.h>
#include <unistd.h>

#include "control_plane/endhost/connectrpc.h"
#include "mock_server.h"
#include "scion/scion.h"
#include "scion/scion_topology.h"
#include "test_connectrpc.h"

#define PROCEDURE "/scion.endhost.v1.UnderlayService/ListUnderlays"

static void test_server_init_ipv4_with_prefix(void **)
{
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, "http://10.0.0.1:8080/endhost/"), 0);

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
	assert_int_equal(scion_connectrpc_server_init(&server, "http://[::1]"), 0);

	assert_int_equal(server.n_addrs, 1);
	const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)&server.addrs[0].addr;
	assert_int_equal(addr->sin6_family, AF_INET6);
	assert_int_equal(ntohs(addr->sin6_port), 80);
	assert_string_equal(server.host, "[::1]");
	assert_string_equal(server.path_prefix, "");

	scion_connectrpc_server_free_members(&server);
}

static void test_server_init_unix_socket(void **)
{
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, "unix:/run/scion/endhost.sock"), 0);

	assert_int_equal(server.n_addrs, 1);
	const struct sockaddr_un *addr = (const struct sockaddr_un *)&server.addrs[0].addr;
	assert_int_equal(addr->sun_family, AF_UNIX);
	assert_string_equal(addr->sun_path, "/run/scion/endhost.sock");

	scion_connectrpc_server_free_members(&server);
}

static void test_server_init_invalid_urls(void **)
{
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, "https://10.0.0.1"), SCION_ERR_NOT_SUPPORTED);
	assert_int_equal(scion_connectrpc_server_init(&server, "ftp://10.0.0.1"), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://10.0.0.1:65536"), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://[::1"), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://"), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "unix:"), SCION_ERR_ADDR_INVALID);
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
		int ret = scion_connectrpc_server_init(&server, invalid[i]);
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
	assert_int_equal(
		scion_connectrpc_server_init(&server, "http://csnet.invalid:8080"), SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);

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
	assert_int_equal(scion_connectrpc_server_init(&server, "http://10.0.0.1:0"), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://::1"), SCION_ERR_ADDR_INVALID);
	assert_int_equal(scion_connectrpc_server_init(&server, "http://[10.0.0.1]:80"), SCION_ERR_ADDR_INVALID);
}

// Calls the procedure on a mock server that answers with a response, and keeps the connection open if it should, and
// checks the result
static void assert_call_keep_open(
	const char *response, bool unix_socket, bool keep_open, int expected, const char *expected_message)
{
	const uint8_t request[] = { 0x08, 0x01 };
	struct mock_reply reply = { .path = "/api" PROCEDURE,
		.request = request,
		.request_len = sizeof(request),
		.response = (const uint8_t *)response,
		.response_len = response == NULL ? 0 : strlen(response),
		.keep_open = keep_open };
	if (unix_socket) {
		reply.path = PROCEDURE;
	}
	struct mock_server mock;
	mock_server_start(&mock, &reply, 1, unix_socket);

	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, mock.url), 0);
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

static void assert_call(const char *response, bool unix_socket, int expected, const char *expected_message)
{
	assert_call_keep_open(response, unix_socket, false, expected, expected_message);
}

static void test_call_content_length(void **)
{
	assert_call("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello", false, 0, "hello");
}

static void test_call_chunked(void **)
{
	assert_call("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n", false, 0,
		"hello");
}

static void test_call_until_closed(void **)
{
	assert_call("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello", false, 0, "hello");
}

static void test_call_unix_socket(void **)
{
	assert_call("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true, 0, "hello");
}

static void test_call_error_status(void **)
{
	assert_call("HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n"
				"{\"code\":\"unimplemented\"}",
		false, SCION_ERR_CONTROL_SERVICE_ERROR, NULL);
}

static void test_call_invalid_responses(void **)
{
	assert_call(
		"this is not http, it is some plain text of a server", false, SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, NULL);
	assert_call(
		"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", false, SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, NULL);
	assert_call("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello\r\n0\r\n\r\n", false,
		SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID, NULL);
}

// A server that keeps the connection open after its response, which ends with its length or its last chunk
static void test_call_connection_kept_open(void **)
{
	assert_call_keep_open("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false, true, 0, "hello");
	assert_call_keep_open("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false, true, 0, "");
	assert_call_keep_open(
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", false, true, 0, "hello");
	assert_call_keep_open("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n"
						  "Trailer: 1\r\n\r\n",
		false, true, 0, "hello");
	assert_call_keep_open("HTTP/1.1 501 Not Implemented\r\nContent-Length: 24\r\n\r\n{\"code\":\"unimplemented\"}",
		false, true, SCION_ERR_CONTROL_SERVICE_ERROR, NULL);
}

static void test_call_closed_without_answer(void **)
{
	assert_call(NULL, false, SCION_ERR_CONTROL_SERVICE_REQUEST_FAIL, NULL);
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
	mock_server_start(&mock, &reply, 1, false);

	// The URL of the mock server has one address, which comes second, after an address where nothing listens
	struct scion_connectrpc_server server;
	assert_int_equal(scion_connectrpc_server_init(&server, mock.url), 0);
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
	assert_int_equal(scion_connectrpc_server_init(&server, url), 0);
	uint8_t *message;
	size_t message_len;
	assert_int_equal(scion_connectrpc_call(&server, PROCEDURE, NULL, 0, &message, &message_len),
		SCION_ERR_CONTROL_SERVICE_CONNECT_FAIL);
	scion_connectrpc_server_free_members(&server);
}

int run_connectrpc_tests(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_server_init_ipv4_with_prefix),
		cmocka_unit_test(test_server_init_ipv6_default_port),
		cmocka_unit_test(test_server_init_unix_socket),
		cmocka_unit_test(test_server_init_invalid_urls),
		cmocka_unit_test(test_server_init_invalid_characters),
		cmocka_unit_test(test_server_init_unknown_name),
		cmocka_unit_test(test_parse_router_addresses),
		cmocka_unit_test(test_parse_invalid_router_addresses),
		cmocka_unit_test(test_call_content_length),
		cmocka_unit_test(test_call_chunked),
		cmocka_unit_test(test_call_until_closed),
		cmocka_unit_test(test_call_unix_socket),
		cmocka_unit_test(test_call_error_status),
		cmocka_unit_test(test_call_invalid_responses),
		cmocka_unit_test(test_call_connection_kept_open),
		cmocka_unit_test(test_call_closed_without_answer),
		cmocka_unit_test(test_call_second_address),
		cmocka_unit_test(test_call_not_reachable),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
