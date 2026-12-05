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
#include <sys/wait.h>
#include <unistd.h>

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "common/isd_as.h"
#include "mock_server.h"
#include "proto/endhost/v1/underlay.pb-c.h"

// A connection of the mock server, over TLS if it has a TLS context
struct mock_conn {
	mbedtls_net_context net;
	mbedtls_ssl_context *ssl;
};

static ssize_t conn_recv(struct mock_conn *c, void *buf, size_t len)
{
	if (c->ssl == NULL) {
		return recv(c->net.fd, buf, len, 0);
	}
	int ret;
	do {
		ret = mbedtls_ssl_read(c->ssl, buf, len);
	} while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
	return ret;
}

static ssize_t conn_send(struct mock_conn *c, const void *buf, size_t len)
{
	if (c->ssl == NULL) {
		return write(c->net.fd, buf, len);
	}
	size_t sent = 0;
	while (sent < len) {
		int ret = mbedtls_ssl_write(c->ssl, (const unsigned char *)buf + sent, len - sent);
		if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
			continue;
		}
		if (ret <= 0) {
			return -1;
		}
		sent += (size_t)ret;
	}
	return (ssize_t)len;
}

// Reads a request, its header and as many bytes of body as the header announces, and returns whether it is the
// request of the reply
static bool read_request(struct mock_conn *c, const struct mock_reply *reply)
{
	char request[65536];
	size_t len = 0;
	char *body = NULL;
	size_t body_len = 0;
	while (len < sizeof(request) - 1) {
		ssize_t received = conn_recv(c, request + len, sizeof(request) - 1 - len);
		if (received <= 0) {
			return false;
		}
		len += (size_t)received;
		request[len] = '\0';
		if (body == NULL && (body = strstr(request, "\r\n\r\n")) != NULL) {
			body += 4;
			const char *content_length = strstr(request, "Content-Length: ");
			body_len = content_length == NULL ? 0 : strtoul(content_length + strlen("Content-Length: "), NULL, 10);
		}
		if (body != NULL && len - (size_t)(body - request) >= body_len) {
			break;
		}
	}

	char request_line[256];
	(void)snprintf(request_line, sizeof(request_line), "POST %s HTTP/1.1\r\n", reply->path);
	if (body == NULL || strncmp(request, request_line, strlen(request_line)) != 0) {
		return false;
	}
	return reply->request == NULL
		   || (body_len == reply->request_len && memcmp(body, reply->request, reply->request_len) == 0);
}

// The TLS configuration of the mock server
struct mock_tls {
	mbedtls_ssl_config conf;
	mbedtls_x509_crt cert;
	mbedtls_pk_context key;
};

static void mock_tls_init(struct mock_tls *tls, const char *cert_name)
{
	char cert_path[512];
	(void)snprintf(cert_path, sizeof(cert_path), "%s/%s", TEST_TLS_DATA_DIR, cert_name);
	if (psa_crypto_init() != PSA_SUCCESS) {
		_exit(2);
	}
	mbedtls_ssl_config_init(&tls->conf);
	mbedtls_x509_crt_init(&tls->cert);
	mbedtls_pk_init(&tls->key);
	if (mbedtls_x509_crt_parse_file(&tls->cert, cert_path) != 0
		|| mbedtls_pk_parse_keyfile(&tls->key, MOCK_TLS_FILE("server.key"), NULL) != 0
		|| mbedtls_ssl_config_defaults(
			   &tls->conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)
			   != 0
		|| mbedtls_ssl_conf_own_cert(&tls->conf, &tls->cert, &tls->key) != 0) {
		_exit(2);
	}
}

// Answers the connections with the replies in the child process, and exits with 0 if all the requests were expected
static void serve(int listen_fd, const struct mock_reply *replies, size_t n_replies, const char *cert_name)
{
	// A test that does not make all the requests fails instead of waiting forever, and a client that closes the
	// connection does not terminate the server
	alarm(10);
	(void)signal(SIGPIPE, SIG_IGN);
	struct mock_tls tls;
	if (cert_name != NULL) {
		mock_tls_init(&tls, cert_name);
	}
	const char *bad_request = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
	bool all_expected = true;
	for (size_t i = 0; i < n_replies; i++) {
		const struct mock_reply *reply = &replies[i];
		struct mock_conn c = { .net.fd = accept(listen_fd, NULL, NULL) };
		if (c.net.fd < 0) {
			_exit(1);
		}
		mbedtls_ssl_context ssl;
		if (cert_name != NULL) {
			mbedtls_ssl_init(&ssl);
			if (mbedtls_ssl_setup(&ssl, &tls.conf) != 0) {
				_exit(2);
			}
			mbedtls_ssl_set_bio(&ssl, &c.net, mbedtls_net_send, mbedtls_net_recv, NULL);
			c.ssl = &ssl;
			int ret;
			do {
				ret = mbedtls_ssl_handshake(&ssl);
			} while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
			if (ret != 0 || reply->rejected) {
				// The handshake fails if and only if the client rejects the server
				all_expected = all_expected && ret != 0 && reply->rejected;
				mbedtls_ssl_free(&ssl);
				(void)close(c.net.fd);
				continue;
			}
		}

		if (!read_request(&c, reply)) {
			all_expected = false;
			(void)conn_send(&c, bad_request, strlen(bad_request));
		} else if (reply->response != NULL) {
			(void)conn_send(&c, reply->response, reply->response_len);
		}
		if (reply->keep_open) {
			char buf[256];
			while (conn_recv(&c, buf, sizeof(buf)) > 0) {
			}
		}
		if (c.ssl != NULL) {
			if (!reply->no_close_notify) {
				(void)mbedtls_ssl_close_notify(c.ssl);
			}
			mbedtls_ssl_free(c.ssl);
		}
		(void)close(c.net.fd);
	}
	_exit(all_expected ? 0 : 1);
}

static void start(struct mock_server *server, const struct mock_reply *replies, size_t n_replies, const char *cert_name)
{
	memset(server, 0, sizeof(*server));
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	assert_true(listen_fd >= 0);
	assert_int_equal(bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)), 0);
	socklen_t addr_len = sizeof(addr);
	assert_int_equal(getsockname(listen_fd, (struct sockaddr *)&addr, &addr_len), 0);
	server->port = ntohs(addr.sin_port);
	if (cert_name != NULL) {
		(void)snprintf(server->url, sizeof(server->url), "https://localhost:%u/api", server->port);
	} else {
		(void)snprintf(server->url, sizeof(server->url), "http://127.0.0.1:%u/api", server->port);
	}
	assert_int_equal(listen(listen_fd, (int)n_replies), 0);

	server->pid = fork();
	assert_true(server->pid >= 0);
	if (server->pid == 0) {
		serve(listen_fd, replies, n_replies, cert_name);
	}
	(void)close(listen_fd);
}

void mock_server_start(struct mock_server *server, const struct mock_reply *replies, size_t n_replies)
{
	start(server, replies, n_replies, NULL);
}

void mock_server_start_tls(
	struct mock_server *server, const struct mock_reply *replies, size_t n_replies, const char *cert_name)
{
	start(server, replies, n_replies, cert_name);
}

void mock_server_stop(struct mock_server *server)
{
	int status;
	assert_int_equal(waitpid(server->pid, &status, 0), server->pid);
	assert_true(WIFEXITED(status));
	assert_int_equal(WEXITSTATUS(status), 0);
}

uint8_t *mock_ok_response(const uint8_t *body, size_t body_len, size_t *response_len)
{
	char header[128];
	int header_len = snprintf(header, sizeof(header),
		"HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\nContent-Length: %zu\r\n\r\n", body_len);
	uint8_t *response = malloc((size_t)header_len + body_len + 1);
	memcpy(response, header, (size_t)header_len);
	if (body_len > 0) {
		memcpy(response + header_len, body, body_len);
	}
	*response_len = (size_t)header_len + body_len;
	return response;
}

uint8_t *mock_underlays_response(bool two_local_ases, size_t *len)
{
	scion_ia ia_111;
	scion_ia ia_112;
	assert_int_equal(scion_ia_parse("1-ff00:0:111", strlen("1-ff00:0:111"), &ia_111), 0);
	assert_int_equal(scion_ia_parse("1-ff00:0:112", strlen("1-ff00:0:112"), &ia_112), 0);

	uint32_t interfaces[] = { 1, 2 };
	Scion__Endhost__V1__Router router = SCION__ENDHOST__V1__ROUTER__INIT;
	router.isd_as = ia_111;
	router.address = "192.0.2.1:30042";
	router.n_interfaces = 2;
	router.interfaces = interfaces;

	uint32_t other_interfaces[] = { 3 };
	Scion__Endhost__V1__Router other_router = SCION__ENDHOST__V1__ROUTER__INIT;
	other_router.isd_as = ia_112;
	other_router.address = "[2001:db8::1]:30042";
	other_router.n_interfaces = 1;
	other_router.interfaces = other_interfaces;

	Scion__Endhost__V1__LocalAs local_as = SCION__ENDHOST__V1__LOCAL_AS__INIT;
	local_as.isd_as = ia_111;
	local_as.mtu = 1472;
	Scion__Endhost__V1__LocalAs other_local_as = SCION__ENDHOST__V1__LOCAL_AS__INIT;
	other_local_as.isd_as = ia_112;
	other_local_as.mtu = 1472;

	Scion__Endhost__V1__Router *routers[] = { &router, &other_router };
	Scion__Endhost__V1__LocalAs *local_ases[] = { &local_as, &other_local_as };
	Scion__Endhost__V1__UdpUnderlay udp = SCION__ENDHOST__V1__UDP_UNDERLAY__INIT;
	udp.n_routers = 2;
	udp.routers = routers;
	udp.n_local_ases = two_local_ases ? 2 : 1;
	udp.local_ases = local_ases;

	Scion__Endhost__V1__ListUnderlaysResponse response = SCION__ENDHOST__V1__LIST_UNDERLAYS_RESPONSE__INIT;
	response.udp = &udp;

	uint8_t body[256];
	size_t body_len = scion__endhost__v1__list_underlays_response__pack(&response, body);
	return mock_ok_response(body, body_len, len);
}
