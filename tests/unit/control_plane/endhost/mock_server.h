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
#include <sys/types.h>

// The size of a buffer for the packed protobuf message of a request
#define MAX_REQUEST_SIZE 64

// The answer of the mock server to one connection
struct mock_reply {
	const char *path; // the path of the request, the server answers 400 to another one
	const uint8_t *request; // the protobuf message of the request, NULL for any, else 400 to another one
	size_t request_len;
	const uint8_t *response; // the HTTP response, NULL to close the connection without an answer
	size_t response_len;
	bool keep_open; // whether the server keeps the connection open after the response, until the client closes it
};

// A server in a child process that answers one connection with each reply, in order
struct mock_server {
	pid_t pid;
	char url[128];
	char unix_path[64]; // the path of the Unix socket, empty for TCP
};

// Starts a mock server on a free port of the loopback interface, or on a Unix socket
void mock_server_start(
	struct mock_server *server, const struct mock_reply *replies, size_t n_replies, bool unix_socket);

// Waits until the mock server has answered all the connections, and fails if it did not answer them all, or if a
// request was not the expected one
void mock_server_stop(struct mock_server *server);

// Returns an HTTP response with the status 200 and a body, which the caller frees
uint8_t *mock_ok_response(const uint8_t *body, size_t body_len, size_t *response_len);

// Returns the HTTP response of ListUnderlays with the routers of 1-ff00:0:111, and of 1-ff00:0:112 if it is a local AS
// too, which the caller frees
uint8_t *mock_underlays_response(bool two_local_ases, size_t *len);
