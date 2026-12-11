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

#include <stdlib.h>

#include "common/test_hop_field.h"
#include "common/test_info_field.h"
#include "common/test_isd_as.h"
#include "control_plane/control_service/test_control_service.h"
#include "control_plane/control_service/test_topology_file.h"
#include "control_plane/endhost_api/test_connectrpc.h"
#include "control_plane/endhost_api/test_endhost_api.h"
#include "control_plane/endhost_api/test_topology_api.h"
#include "control_plane/test_cert_chain.h"
#include "control_plane/test_graph.h"
#include "control_plane/test_network_trcs.h"
#include "control_plane/test_path_metadata.h"
#include "control_plane/test_policy.h"
#include "control_plane/test_segment.h"
#include "control_plane/test_trc.h"
#include "data_plane/test_checksum.h"
#include "data_plane/test_packet.h"
#include "data_plane/test_path.h"
#include "data_plane/test_path_cache.h"
#include "data_plane/test_scmp.h"
#include "data_plane/test_selector.h"
#include "data_plane/test_socket.h"
#include "data_plane/test_timestamp.h"
#include "data_plane/test_udp.h"
#include "data_plane/test_underlay.h"
#ifdef TEST_QUIC
#include "quic/test_quic.h"
#endif
#include "util/test_addr.h"
#include "util/test_list.h"
#include "util/test_map.h"

int main(void)
{
	int failed = 0;

	failed += run_hop_field_tests();
	failed += run_info_field_tests();
	failed += run_isd_as_tests();
	failed += run_cert_chain_tests();
	failed += run_graph_tests();
	failed += run_network_trcs_tests();
	failed += run_path_metadata_tests();
	failed += run_policy_tests();
	failed += run_segment_tests();
	failed += run_control_service_tests();
	failed += run_topology_file_tests();
	failed += run_connectrpc_tests();
	failed += run_topology_api_tests();
	failed += run_endhost_api_tests();
	failed += run_trc_tests();
	failed += run_list_tests();
	failed += run_addr_tests();
	failed += run_checksum_tests();
	failed += run_packet_tests();
	failed += run_path_tests();
	failed += run_path_cache_tests();
	failed += run_scmp_tests();
	failed += run_selector_tests();
	failed += run_socket_tests();
	failed += run_timestamp_tests();
	failed += run_udp_tests();
	failed += run_underlay_tests();
	failed += run_map_tests();
#ifdef TEST_QUIC
	failed += run_quic_tests();
#endif

	return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
