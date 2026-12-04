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

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

// The answer of the mock control service to one connection, which has one gRPC request
struct mock_grpc_reply {
	const char *path; // the path of the request, the control service answers UNIMPLEMENTED to another one
	const uint8_t *request; // the protobuf message of the request, NULL for any, else INVALID_ARGUMENT to another one
	size_t request_len;
	int grpc_status; // the gRPC status of the answer, 0 for OK
	const uint8_t *message; // the protobuf message of the answer, NULL for none
	size_t message_len;
	bool gzip; // whether the message is compressed with gzip
};

// A control service in a child process that answers one connection with each reply, in order, over HTTP/2
struct mock_control_service {
	pid_t pid;
	struct sockaddr_in addr;
};

// Starts a mock control service on a free port of the loopback interface
void mock_control_service_start(
	struct mock_control_service *cs, const struct mock_grpc_reply *replies, size_t n_replies);

// Waits until the mock control service has answered all the connections, and fails if it did not answer them all
void mock_control_service_stop(struct mock_control_service *cs);
