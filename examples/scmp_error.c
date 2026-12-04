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

// Shows how to catch and decode the SCMP errors of the packets that an application sends. The example sends a UDP
// packet to an address of its own AS, where a child process answers it with an SCMP error, as a router or a destination
// would.

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include <scion/scion.h>
#include <scion/scion_path.h>
#include <scion/scion_scmp.h>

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

// Receives a packet on a socket, and answers it with an SCMP error from the address of the socket
static int reply_with_scmp_error(
	struct scion_network *network, struct scion_socket *udp_sock, const struct sockaddr_in *addr)
{
	int ret;

	struct scion_path *path;
	ret = scion_path_create(&path);
	if (ret != 0) {
		printf("ERROR: Path creation failed with error code: %d\n", ret);
		scion_close(udp_sock);
		return ret;
	}

	struct sockaddr_storage sender_addr;
	socklen_t sender_addr_len = sizeof(sender_addr);
	scion_ia sender_ia;
	char rx_buf[200];
	ssize_t n = scion_recvfrom(udp_sock, &rx_buf, sizeof rx_buf - 1, /* flags: */ 0, (struct sockaddr *)&sender_addr,
		&sender_addr_len, &sender_ia, path);
	scion_close(udp_sock);
	if (n < 0) {
		printf("ERROR: Receive failed with error code: %zd\n", n);
		ret = (int)n;
		goto cleanup_path;
	}

	// The SCMP error goes back over the path of the packet, from the same address
	struct scion_socket *scmp_sock;
	ret = scion_socket(&scmp_sock, SCION_AF_INET, SCION_SOCK_RAW, SCION_PROTO_SCMP, network);
	if (ret != 0) {
		printf("ERROR: SCMP socket setup failed with error code: %d\n", ret);
		goto cleanup_path;
	}

	ret = scion_bind(scmp_sock, (const struct sockaddr *)addr, sizeof(*addr));
	if (ret != 0) {
		printf("ERROR: SCMP socket bind failed with error code: %d\n", ret);
		goto cleanup_socket;
	}

	ret = scion_path_reverse(path);
	if (ret != 0) {
		printf("ERROR: Reversing path failed with error code: %d\n", ret);
		goto cleanup_socket;
	}

	// Destination Unreachable (type 1) with Code 4 (Port unreachable), no checksum and no quoted packet
	const uint8_t scmp_data[] = { 1, 4, 0, 0, 0, 0, 0, 0 };
	ssize_t sent = scion_sendto(scmp_sock, scmp_data, sizeof(scmp_data), /* flags: */ 0,
		(struct sockaddr *)&sender_addr, sender_addr_len, sender_ia, path);
	if (sent < 0) {
		printf("ERROR: Sending the SCMP error failed with error code: %zd\n", sent);
		ret = (int)sent;
		goto cleanup_socket;
	}

	printf("Replied with SCMP error\n");
	ret = 0;

cleanup_socket:
	scion_close(scmp_sock);

cleanup_path:
	scion_path_free(path);

	return ret;
}

int main(int argc, char *argv[])
{
	int ret;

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

	// The address that answers with the SCMP error, in the local AS
	struct sockaddr_in dst_addr;
	dst_addr.sin_addr.s_addr = inet_addr("127.0.0.100");
	dst_addr.sin_family = AF_INET;
	dst_addr.sin_port = htons(31002);
	scion_ia dst_ia = scion_topology_get_local_ia(topology);

	// The socket is bound before the packet is sent, so that it is received
	struct scion_socket *dst_sock;
	ret = scion_socket(&dst_sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, network);
	if (ret != 0) {
		printf("ERROR: Socket setup failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_network;
	}

	ret = scion_bind(dst_sock, (struct sockaddr *)&dst_addr, sizeof(dst_addr));
	if (ret != 0) {
		printf("ERROR: Socket bind failed with error code: %d\n", ret);
		scion_close(dst_sock);
		ret = EXIT_FAILURE;
		goto cleanup_network;
	}

	struct timeval timeout = { .tv_sec = 3, .tv_usec = 0 };
	ret = scion_setsockopt(dst_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
	if (ret != 0) {
		printf("ERROR: Setting SO_RCVTIMEO failed with error code: %d\n", ret);
		scion_close(dst_sock);
		ret = EXIT_FAILURE;
		goto cleanup_network;
	}

	// The child process answers the packet with an SCMP error
	int status;
	pid_t pid = fork();
	if (pid < 0) {
		printf("ERROR: Fork failed with errno: %d\n", errno);
		scion_close(dst_sock);
		ret = EXIT_FAILURE;
		goto cleanup_network;
	}
	if (pid == 0) {
		ret = reply_with_scmp_error(network, dst_sock, &dst_addr);
		scion_network_free(network);
		scion_topology_free(topology);
		exit(ret == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
	}
	scion_close(dst_sock);

	struct scion_socket *scion_sock;
	ret = scion_socket(&scion_sock, SCION_AF_INET, SCION_SOCK_DGRAM, SCION_PROTO_UDP, network);
	if (ret != 0) {
		printf("ERROR: Socket setup failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto wait_child;
	}

	struct scion_scmp_error_handler handler = { .fn = handle_scmp_error, .ctx = NULL };
	ret = scion_setsockerrhandler(scion_sock, &handler);
	if (ret != 0) {
		printf("ERROR: Setting socket SCMP error handler failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	ret = scion_setsockopt(scion_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
	if (ret != 0) {
		printf("ERROR: Setting SO_RCVTIMEO failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	ret = scion_connect(scion_sock, (struct sockaddr *)&dst_addr, sizeof(dst_addr), dst_ia);
	if (ret != 0) {
		printf("ERROR: Socket connect failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	// ### Send and Receive ###
	char tx_buf[] = "Hello, Scion! (from Linux)";
	ret = scion_send(scion_sock, tx_buf, sizeof tx_buf - 1, /* flags: */ 0);
	if (ret < 0) {
		printf("ERROR: Send failed with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_socket;
	}

	printf("[Sent %d bytes]: \"%s\"\n", ret, tx_buf);

	// No answer arrives, but the SCMP error reaches the handler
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

wait_child:
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != EXIT_SUCCESS) {
		ret = EXIT_FAILURE;
	}

cleanup_network:
	scion_network_free(network);

cleanup_topology:
	scion_topology_free(topology);

	return ret;
}
