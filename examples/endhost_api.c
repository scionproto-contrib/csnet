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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <scion/scion.h>
#include <scion/scion_path.h>
#include <scion/scion_topology.h>

int main(int argc, char *argv[])
{
	int ret;

	// An https endhost API is verified with the CA certificates of the system, or of the PEM file of --ca
	const char *ca_file = NULL;
	if (argc > 2 && strcmp(argv[1], "--ca") == 0) {
		ca_file = argv[2];
		argv[2] = argv[0];
		argv += 2;
		argc -= 2;
	}

	if (argc < 3) {
		printf("Usage: %s [--ca <CA file>] <URL of the endhost API> <destination ISD-AS> [<TRC directory>]\n", argv[0]);
		printf("The URL is https://<host>[:<port>] or http://<host>[:<port>].\n");
		return EXIT_FAILURE;
	}

	scion_ia dst_ia;
	ret = scion_ia_parse(argv[2], strlen(argv[2]), &dst_ia);
	if (ret != 0) {
		printf("ERROR: Invalid destination ISD-AS: %s\n", argv[2]);
		return EXIT_FAILURE;
	}

	// The endhost API tells the topology the routers of the local AS, and the network fetches the paths from it
	struct scion_topology *topology;
	ret = scion_topology_from_endhost_api_with_ca(&topology, argv[1], 0, ca_file);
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

	// With the TRCs of a directory, the network verifies the paths and leaves out those that cannot be verified
	if (argc > 3) {
		ret = scion_network_load_trcs(network, argv[3]);
		if (ret != 0) {
			printf("ERROR: Loading the TRCs failed with error code: %d\n", ret);
			ret = EXIT_FAILURE;
			goto cleanup_network;
		}
	}

	struct scion_path_collection *paths;
	ret = scion_path_collection_fetch(network, dst_ia, SCION_FETCH_OPT_DEBUG, &paths);
	if (ret != 0) {
		printf("ERROR: Failed to fetch paths with error code: %d\n", ret);
		ret = EXIT_FAILURE;
		goto cleanup_network;
	}

	printf("\nPath lookup from ");
	scion_ia_print(scion_topology_get_local_ia(topology));
	printf(" to ");
	scion_ia_print(dst_ia);
	printf("\n");
	scion_path_collection_print(paths);
	ret = EXIT_SUCCESS;

	scion_path_collection_free(paths);

cleanup_network:
	scion_network_free(network);

cleanup_topology:
	scion_topology_free(topology);

	return ret;
}
