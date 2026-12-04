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
#include <nghttp2/nghttp2.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include "mock_control_service.h"

#define GRPC_INVALID_ARGUMENT 3
#define GRPC_UNIMPLEMENTED 12

// A connection of the mock control service, with its one request and the answer to it
struct connection {
	int fd;
	const struct mock_grpc_reply *reply;
	char path[256]; // the path of the request
	uint8_t request[4096]; // the gRPC message of the request, with its prefix of 5 bytes
	size_t request_len;
	uint8_t *answer; // the gRPC message of the answer, with its prefix of 5 bytes
	size_t answer_len;
	size_t answer_sent;
};

static ssize_t send_callback(nghttp2_session *, const uint8_t *data, size_t length, int, void *user_data)
{
	struct connection *conn = user_data;
	ssize_t sent = send(conn->fd, data, length, 0);
	return sent < 0 ? NGHTTP2_ERR_CALLBACK_FAILURE : sent;
}

static int on_header_callback(nghttp2_session *, const nghttp2_frame *frame, const uint8_t *name, size_t namelen,
	const uint8_t *value, size_t valuelen, uint8_t, void *user_data)
{
	struct connection *conn = user_data;
	if (frame->hd.type == NGHTTP2_HEADERS && namelen == 5 && memcmp(name, ":path", 5) == 0
		&& valuelen < sizeof(conn->path)) {
		memcpy(conn->path, value, valuelen);
		conn->path[valuelen] = '\0';
	}
	return 0;
}

static int on_data_chunk_recv_callback(
	nghttp2_session *, uint8_t, int32_t, const uint8_t *data, size_t len, void *user_data)
{
	struct connection *conn = user_data;
	if (conn->request_len + len <= sizeof(conn->request)) {
		memcpy(conn->request + conn->request_len, data, len);
		conn->request_len += len;
	}
	return 0;
}

// Compresses a message with gzip into a buffer, and returns the length of the compressed message
static size_t gzip(const uint8_t *message, size_t message_len, uint8_t *buf, size_t buf_len)
{
	z_stream stream = { 0 };
	assert_int_equal(deflateInit2(&stream, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY), Z_OK);
	stream.next_in = (Bytef *)message;
	stream.avail_in = (uInt)message_len;
	stream.next_out = buf;
	stream.avail_out = (uInt)buf_len;
	assert_int_equal(deflate(&stream, Z_FINISH), Z_STREAM_END);
	size_t len = stream.total_out;
	(void)deflateEnd(&stream);
	return len;
}

// The gRPC status of the answer: the one of the reply if the request is the expected one
static int answer_status(const struct connection *conn)
{
	const struct mock_grpc_reply *reply = conn->reply;
	if (strcmp(conn->path, reply->path) != 0) {
		return GRPC_UNIMPLEMENTED;
	}
	if (reply->request != NULL
		&& (conn->request_len != 5 + reply->request_len
			|| memcmp(conn->request + 5, reply->request, reply->request_len) != 0)) {
		return GRPC_INVALID_ARGUMENT;
	}
	return reply->grpc_status;
}

static ssize_t answer_read_callback(nghttp2_session *session, int32_t stream_id, uint8_t *buf, size_t length,
	uint32_t *data_flags, nghttp2_data_source *, void *user_data)
{
	struct connection *conn = user_data;
	size_t len = conn->answer_len - conn->answer_sent;
	if (len > length) {
		len = length;
	}
	memcpy(buf, conn->answer + conn->answer_sent, len);
	conn->answer_sent += len;
	if (conn->answer_sent == conn->answer_len) {
		// The status follows in the trailers
		*data_flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
		char status[16];
		(void)snprintf(status, sizeof(status), "%d", answer_status(conn));
		nghttp2_nv trailers[] = { { (uint8_t *)"grpc-status", (uint8_t *)status, strlen("grpc-status"), strlen(status),
			NGHTTP2_NV_FLAG_NONE } };
		if (nghttp2_submit_trailer(session, stream_id, trailers, 1) != 0) {
			return NGHTTP2_ERR_CALLBACK_FAILURE;
		}
	}
	return (ssize_t)len;
}

// Answers the request when it is complete
static int on_frame_recv_callback(nghttp2_session *session, const nghttp2_frame *frame, void *user_data)
{
	struct connection *conn = user_data;
	if ((frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)
		|| (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) == 0) {
		return 0;
	}

	const struct mock_grpc_reply *reply = conn->reply;
	static uint8_t answer[16384];
	size_t message_len = 0;
	if (reply->message != NULL && answer_status(conn) == 0) {
		message_len = reply->gzip ? gzip(reply->message, reply->message_len, answer + 5, sizeof(answer) - 5) :
									reply->message_len;
		if (!reply->gzip) {
			memcpy(answer + 5, reply->message, reply->message_len);
		}
		answer[0] = reply->gzip ? 1 : 0;
		answer[1] = (uint8_t)(message_len >> 24);
		answer[2] = (uint8_t)(message_len >> 16);
		answer[3] = (uint8_t)(message_len >> 8);
		answer[4] = (uint8_t)message_len;
		conn->answer_len = 5 + message_len;
	}
	conn->answer = answer;

	nghttp2_nv headers[] = {
		{ (uint8_t *)":status", (uint8_t *)"200", 7, 3, NGHTTP2_NV_FLAG_NONE },
		{ (uint8_t *)"content-type", (uint8_t *)"application/grpc", 12, 16, NGHTTP2_NV_FLAG_NONE },
	};
	nghttp2_data_provider provider = { .read_callback = answer_read_callback };
	return nghttp2_submit_response(session, frame->hd.stream_id, headers, 2, &provider) == 0 ?
			   0 :
			   NGHTTP2_ERR_CALLBACK_FAILURE;
}

// Answers the request of one connection, until the client closes it
static void serve(int fd, const struct mock_grpc_reply *reply)
{
	struct connection conn = { .fd = fd, .reply = reply };
	nghttp2_session_callbacks *callbacks;
	assert_int_equal(nghttp2_session_callbacks_new(&callbacks), 0);
	nghttp2_session_callbacks_set_send_callback(callbacks, send_callback);
	nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header_callback);
	nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data_chunk_recv_callback);
	nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame_recv_callback);
	nghttp2_session *session;
	assert_int_equal(nghttp2_session_server_new(&session, callbacks, &conn), 0);
	nghttp2_session_callbacks_del(callbacks);
	assert_int_equal(nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, NULL, 0), 0);

	while (nghttp2_session_want_read(session) || nghttp2_session_want_write(session)) {
		if (nghttp2_session_send(session) != 0) {
			break;
		}
		uint8_t buf[4096];
		ssize_t received = recv(fd, buf, sizeof(buf), 0);
		if (received <= 0 || nghttp2_session_mem_recv(session, buf, (size_t)received) < 0) {
			break;
		}
	}
	nghttp2_session_del(session);
}

void mock_control_service_start(
	struct mock_control_service *cs, const struct mock_grpc_reply *replies, size_t n_replies)
{
	int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	assert_true(listen_fd >= 0);
	memset(&cs->addr, 0, sizeof(cs->addr));
	cs->addr.sin_family = AF_INET;
	cs->addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert_int_equal(bind(listen_fd, (struct sockaddr *)&cs->addr, sizeof(cs->addr)), 0);
	assert_int_equal(listen(listen_fd, (int)n_replies), 0);
	socklen_t addr_len = sizeof(cs->addr);
	assert_int_equal(getsockname(listen_fd, (struct sockaddr *)&cs->addr, &addr_len), 0);

	cs->pid = fork();
	assert_true(cs->pid >= 0);
	if (cs->pid == 0) {
		// A test that does not make all the requests fails instead of waiting forever, and a client that closes the
		// connection does not terminate the control service
		alarm(10);
		(void)signal(SIGPIPE, SIG_IGN);
		for (size_t i = 0; i < n_replies; i++) {
			int fd = accept(listen_fd, NULL, NULL);
			if (fd < 0) {
				_exit(1);
			}
			// A request after the last one is refused
			if (i == n_replies - 1) {
				close(listen_fd);
			}
			serve(fd, &replies[i]);
			close(fd);
		}
		_exit(0);
	}
	close(listen_fd);
}

void mock_control_service_stop(struct mock_control_service *cs)
{
	int status;
	assert_int_equal(waitpid(cs->pid, &status, 0), cs->pid);
	assert_true(WIFEXITED(status));
	assert_int_equal(WEXITSTATUS(status), 0);
}
