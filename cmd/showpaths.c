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

#include <getopt.h>
#include <scion/scion.h>
#include <scion/scion_path.h>
#include <scion/scion_topology.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_help(void)
{
	printf("Usage:\n");
	printf(" showpaths [options] (-t <topology> | -e <url>) <destination ISD-AS>\n");
	printf("\n");
	printf("Examples:\n");
	printf(" showpaths -t topology.json 2-ff00:0:222\n");
	printf(" showpaths -e https://endhost.example.org -m 3 -x 2-ff00:0:222\n");
	printf("\n");
	printf("Options:\n");
	printf(" -e, --endhost-api url         URL of the endhost API of the local AS\n");
	printf(" -h, --help                    help for showpaths\n");
	printf(" -m, --maxpaths count          maximum number of paths to show (default is 10)\n");
	printf(" -t, --topology file           topology file of the local AS\n");
	printf(" -x, --extended                show the metadata of the paths\n");
	printf("     --trcs dir                verify the paths with the TRCs of a directory\n");
}

int main(int argc, char **argv)
{
	int ret = EXIT_SUCCESS;

	const char *topology_path = NULL;
	const char *endhost_api_url = NULL;
	const char *trc_dir = NULL;
	size_t max_paths = 10;
	bool extended = false;

	const struct option options[] = {
		{ .name = "endhost-api", .has_arg = required_argument, .flag = NULL, .val = 'e' },
		{ .name = "help", .has_arg = no_argument, .flag = NULL, .val = 'h' },
		{ .name = "maxpaths", .has_arg = required_argument, .flag = NULL, .val = 'm' },
		{ .name = "topology", .has_arg = required_argument, .flag = NULL, .val = 't' },
		{ .name = "extended", .has_arg = no_argument, .flag = NULL, .val = 'x' },
		{ .name = "trcs", .has_arg = required_argument, .flag = NULL, .val = 0 },
		{ 0 },
	};

	while (true) {
		int option_index = 0;

		int c = getopt_long(argc, argv, "e:hm:t:x", options, &option_index);

		if (c == -1) {
			break;
		}

		switch (c) {
		case 0:
			trc_dir = optarg;
			break;
		case 'e':
			endhost_api_url = optarg;
			break;
		case 'h':
			print_help();
			return EXIT_SUCCESS;
		case 'm':
			max_paths = strtoul(optarg, NULL, 10);
			break;
		case 't':
			topology_path = optarg;
			break;
		case 'x':
			extended = true;
			break;
		default:
			return 2;
		}
	}

	// no args were provided
	if (argc == 1) {
		print_help();
		return 2;
	}

	// check that exactly one last argument remains
	if (optind != argc - 1) {
		fprintf(stderr, optind == argc ? "./showpaths: missing argument <destination ISD-AS>\n" :
										 "./showpaths: too many arguments\n");
		return 2;
	}

	scion_ia dst_ia;
	ret = scion_ia_parse(argv[optind], strlen(argv[optind]), &dst_ia);
	if (ret != 0) {
		fprintf(stderr, "./showpaths: the destination is an invalid ISD-AS\n");
		return 2;
	}

	if ((topology_path == NULL) == (endhost_api_url == NULL)) {
		fprintf(stderr, "./showpaths: either --topology or --endhost-api is required\n");
		return 2;
	}

	struct scion_topology *topology;
	if (topology_path != NULL) {
		ret = scion_topology_from_file(&topology, topology_path);
	} else {
		ret = scion_topology_from_endhost_api(&topology, endhost_api_url, 0);
	}
	if (ret != 0) {
		fprintf(stderr, "Error: could not create topology (%s, code %d)\n", scion_strerror(ret), ret);
		return 2;
	}

	struct scion_network *network;
	ret = scion_network(&network, topology);
	if (ret != 0) {
		fprintf(stderr, "Error: could not create network (%s, code %d)\n", scion_strerror(ret), ret);
		ret = 2;
		goto cleanup_topology;
	}

	if (trc_dir != NULL) {
		ret = scion_network_load_trcs(network, trc_dir);
		if (ret != 0) {
			fprintf(stderr, "Error: could not load the TRCs (%s, code %d)\n", scion_strerror(ret), ret);
			ret = 2;
			goto cleanup_network;
		}
	}

	struct scion_path_collection *paths;
	ret = scion_path_collection_fetch(network, dst_ia, 0, &paths);
	if (ret != 0) {
		fprintf(stderr, "Error: could not fetch paths (%s, code %d)\n", scion_strerror(ret), ret);
		ret = 1;
		goto cleanup_network;
	}

	if (scion_path_collection_size(paths) == 0) {
		fprintf(stderr, "Error: no path to %s\n", argv[optind]);
		ret = 1;
		goto cleanup_paths;
	}

	printf("Available paths to %s\n", argv[optind]);
	// The paths come sorted, with the fewest hops first
	struct scion_path *path;
	for (size_t i = 0; i < max_paths && (path = scion_path_collection_pop(paths)) != NULL; i++) {
		printf("[%2zu] ", i);
		scion_path_print(path);
		if (extended && scion_path_get_numhops(path) > 0) {
			scion_path_print_metadata(path);
			printf("\n");
		}
		scion_path_free(path);
	}

	ret = 0;

cleanup_paths:
	scion_path_collection_free(paths);

cleanup_network:
	scion_network_free(network);

cleanup_topology:
	scion_topology_free(topology);

	return ret;
}
