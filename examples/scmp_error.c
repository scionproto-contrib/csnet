// Copyright 2025 ETH Zurich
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
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <scion/scion.h>
#include <scion/scion_path.h>
#include <scion/scion_scmp.h>
#include <scion/scion_topology.h>

bool received_scmp = false;

static void handle_scmp_error(const struct scion_scmp_error *error, void *ctx)
{
	printf("SCMP error message received (type: %d, code: %u)\n", error->type, error->code);

	switch (error->type) {
	case SCION_SCMP_TYPE_DESTINATION_UNREACHABLE:
		break;
	case SCION_SCMP_TYPE_PACKET_TOO_BIG:
		printf("  MTU: %u\n", error->info.packet_too_big.mtu);
		break;
	case SCION_SCMP_TYPE_PARAMETER_PROBLEM:
		printf("  Pointer: %u\n", error->info.parameter_problem.pointer);
		break;
	case SCION_SCMP_TYPE_EXTERNAL_INTERFACE_DOWN:
		printf("  Originator: ");
		scion_ia_print(error->info.external_interface_down.ia);
		printf("\n  Interface: %" PRIu64 "\n", error->info.external_interface_down.interface);
		break;
	case SCION_SCMP_TYPE_INTERNAL_CONNECTIVITY_DOWN:
		printf("  Originator: ");
		scion_ia_print(error->info.internal_connectivity_down.ia);
		printf("\n  Ingress interface: %" PRIu64 "\n", error->info.internal_connectivity_down.ingress_interface);
		printf("  Egress interface: %" PRIu64 "\n", error->info.internal_connectivity_down.egress_interface);
		break;
	default:
		// The other types are not errors
		break;
	}

	printf("  Quoted packet: %u bytes\n", error->packet_length);

	received_scmp = true;
}

// The client: sends a packet to the server, which answers with an SCMP error instead of a packet
static int catch_scmp_error(struct scion_network *network, const struct sockaddr_in *server_addr, scion_ia server_ia)
{
	int ret;

	struct scion_socket *scion_sock;
	ret = scion_socket(&scion_sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, network);
	if (ret != 0) {
		printf("ERROR: Socket setup failed with error code: %d\n", ret);
		return EXIT_FAILURE;
	}

	struct scion_scmp_error_handler handler = { .fn = handle_scmp_error, .ctx = NULL };
	ret = scion_setsockerrhandler(scion_sock, &handler);
	if (ret != 0) {
		printf("ERROR: Setting socket SCMP error handler failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	struct timeval timeout = { .tv_sec = 3, .tv_usec = 0 };
	ret = scion_setsockopt(scion_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
	if (ret != 0) {
		printf("ERROR: Setting SO_RCVTIMEO failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	ret = scion_connect(scion_sock, (const struct sockaddr *)server_addr, sizeof(*server_addr), server_ia);
	if (ret != 0) {
		printf("ERROR: Socket connect failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	char tx_buf[] = "Hello, Scion! (from Linux)";
	ret = scion_send(scion_sock, tx_buf, sizeof tx_buf - 1, /* flags: */ 0);
	if (ret < 0) {
		printf("ERROR: Send failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	printf("[Sent %d bytes]: \"%s\"\n", ret, tx_buf);

	// No packet arrives, but the receive hands the SCMP error to the handler
	char rx_buf[200];
	ret = scion_recv(scion_sock, &rx_buf, sizeof rx_buf - 1, /* flags: */ 0);
	if (ret != SCION_ERR_WOULD_BLOCK) {
		printf("ERROR: Receive failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	if (received_scmp != true) {
		printf("ERROR: Did not receive SCMP error message: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	printf("\nDone.\n");
	ret = EXIT_SUCCESS;

cleanup_socket:
	scion_close(scion_sock);

	return ret;
}

// The server: answers every packet with an SCMP error, from the host the packet was sent to
static int reply_with_scmp_errors(struct scion_network *network, const struct sockaddr_in *server_addr)
{
	int ret;

	// The UDP socket receives the packets, and the SCMP socket answers them
	struct scion_socket *udp_sock;
	ret = scion_socket(&udp_sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, network);
	if (ret != 0) {
		printf("ERROR: Socket setup failed with error code: %d\n", ret);
		return EXIT_FAILURE;
	}

	ret = scion_bind(udp_sock, (const struct sockaddr *)server_addr, sizeof(*server_addr));
	if (ret != 0) {
		printf("ERROR: Socket bind failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_udp_socket;
	}

	struct scion_socket *scmp_sock;
	ret = scion_socket(&scmp_sock, SCION_AF_INET, SCION_SOCK_RAW, SCION_PROTO_SCMP, network);
	if (ret != 0) {
		printf("ERROR: SCMP socket setup failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_udp_socket;
	}

	// SCMP has no ports, so the SCMP socket takes any free port of the server's host
	struct sockaddr_in scmp_addr = *server_addr;
	scmp_addr.sin_port = 0;
	ret = scion_bind(scmp_sock, (const struct sockaddr *)&scmp_addr, sizeof(scmp_addr));
	if (ret != 0) {
		printf("ERROR: SCMP socket bind failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_scmp_socket;
	}

	// The path of each packet, which the receive overwrites
	struct scion_path *path;
	ret = scion_path_create(&path);
	if (ret != 0) {
		printf("ERROR: Path creation failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_scmp_socket;
	}

	while (1) {
		struct sockaddr_storage client_addr;
		socklen_t client_addr_len = sizeof(client_addr);
		scion_ia client_ia;
		char rx_buf[200];
		ssize_t n = scion_recvfrom(udp_sock, &rx_buf, sizeof rx_buf - 1, /* flags: */ 0,
			(struct sockaddr *)&client_addr, &client_addr_len, &client_ia, path);
		if (n < 0) {
			printf("ERROR: Receive failed with error code: %zd\n", n);
			ret = EXIT_FAILURE;
			break;
		}

		// The SCMP error goes back over the path of the packet
		ret = scion_path_reverse(path);
		if (ret != 0) {
			printf("ERROR: Reversing path failed with error code: %d\n", ret);
			ret = EXIT_FAILURE;
			break;
		}

		// Destination Unreachable (type 1) with Code 4 (Port unreachable), no checksum and no quoted packet
		const uint8_t scmp_data[] = { 1, 4, 0, 0, 0, 0, 0, 0 };
		ssize_t sent = scion_sendto(scmp_sock, scmp_data, sizeof(scmp_data), /* flags: */ 0,
			(struct sockaddr *)&client_addr, client_addr_len, client_ia, path);
		if (sent < 0) {
			printf("ERROR: Send failed with error code: %zd\n", sent);
			ret = EXIT_FAILURE;
			break;
		}

		printf("Replied with SCMP error\n");
	}

	scion_path_free(path);

cleanup_scmp_socket:
	scion_close(scmp_sock);

cleanup_udp_socket:
	scion_close(udp_sock);

	return ret;
}

// Run with --server to answer packets with SCMP errors, then without it in another terminal to catch one.
int main(int argc, char *argv[])
{
	int ret;

	bool server = argc > 1 && strcmp(argv[1], "--server") == 0;
	if (argc > 2 || (argc == 2 && !server)) {
		printf("Usage: %s [--server]\n", argv[0]);
		return EXIT_FAILURE;
	}

	printf("\nHello SCION on Linux\n\n");

	struct scion_topology *topology;
	ret = scion_topology_from_file(&topology, "../topology/topology.json");
	if (ret != 0) {
		printf("ERROR: Topology init failed with error code: %d\n", ret);
		return EXIT_FAILURE;
	}

	struct scion_network *network;
	ret = scion_network(&network, topology);
	if (ret != 0) {
		printf("ERROR: Network init failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_topology;
	}

	// The server's address, in the local AS
	struct sockaddr_in server_addr;
	server_addr.sin_addr.s_addr = inet_addr("127.0.0.100");
	server_addr.sin_family = AF_INET;
	server_addr.sin_port = htons(31002);

	if (server) {
		ret = reply_with_scmp_errors(network, &server_addr);
	} else {
		ret = catch_scmp_error(network, &server_addr, scion_topology_get_local_ia(topology));
	}

	scion_network_free(network);

cleanup_topology:
	scion_topology_free(topology);

	return ret;
}
