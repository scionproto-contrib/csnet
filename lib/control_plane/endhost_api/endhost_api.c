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

#include <assert.h>
#include <stdlib.h>

#include "control_plane/control_plane.h"
#include "control_plane/endhost_api/connectrpc.h"
#include "control_plane/network.h"
#include "control_plane/network_trcs.h"
#include "proto/endhost/v1/path.pb-c.h"
#include "proto/endhost/v1/trust.pb-c.h"

#define LIST_SEGMENTS_PROCEDURE "/scion.endhost.v1.SegmentsService/ListSegments"
#define LIST_CHAINS_PROCEDURE "/scion.endhost.v1.TrustService/ListChains"
#define GET_TRC_PROCEDURE "/scion.endhost.v1.TrustService/GetTrc"

// Packs a request message and calls a procedure of the endhost API of a network with it
static int call(const struct scion_network *net, const char *procedure, const ProtobufCMessage *request,
	uint8_t **response, size_t *response_len)
{
	size_t request_len = protobuf_c_message_get_packed_size(request);
	// An empty request has no bytes
	uint8_t *request_buf = malloc(request_len + 1);
	if (request_buf == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	(void)protobuf_c_message_pack(request, request_buf);

	int ret = scion_connectrpc_call(
		&net->topology->endhost_api, procedure, request_buf, request_len, response, response_len);
	free(request_buf);
	return ret;
}

// Converts the segments of one type of a response into a list
static int segments_from_protobuf(const struct scion_network *net, Proto__ControlPlane__V1__PathSegment **pb_segments,
	size_t n_segments, enum scion_segment_type type, struct scion_path_segment_list *segments)
{
	segments->type = type;
	if (n_segments == 0) {
		return 0;
	}
	return scion_path_segments_from_protobuf(net, pb_segments, n_segments, segments);
}

static int fetch_segments(const struct scion_network *net, scion_ia src, scion_ia dst,
	struct scion_path_segment_list *ups, struct scion_path_segment_list *cores, struct scion_path_segment_list *downs)
{
	assert(net);
	assert(ups);
	assert(cores);
	assert(downs);

	*ups = (struct scion_path_segment_list){ 0 };
	*cores = (struct scion_path_segment_list){ 0 };
	*downs = (struct scion_path_segment_list){ 0 };

	// Each page has the segments of complete paths, the first page those of the most desirable ones
	Scion__Endhost__V1__ListSegmentsRequest request = SCION__ENDHOST__V1__LIST_SEGMENTS_REQUEST__INIT;
	request.src_isd_as = src;
	request.dst_isd_as = dst;

	uint8_t *response_buf;
	size_t response_len;
	int ret = call(net, LIST_SEGMENTS_PROCEDURE, &request.base, &response_buf, &response_len);
	if (ret != 0) {
		return ret;
	}

	Scion__Endhost__V1__ListSegmentsResponse *response = scion__endhost__v1__list_segments_response__unpack(
		NULL, response_len, response_buf);
	free(response_buf);
	if (response == NULL) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}

	ret = segments_from_protobuf(net, response->up_segments, response->n_up_segments, UP_SEGMENT, ups);
	if (ret == 0) {
		ret = segments_from_protobuf(net, response->core_segments, response->n_core_segments, CORE_SEGMENT, cores);
	}
	if (ret == 0) {
		ret = segments_from_protobuf(net, response->down_segments, response->n_down_segments, DOWN_SEGMENT, downs);
	}
	scion__endhost__v1__list_segments_response__free_unpacked(response, NULL);

	if (ret != 0) {
		scion_free_pathseglist_internal(ups);
		scion_free_pathseglist_internal(cores);
		scion_free_pathseglist_internal(downs);
	}
	return ret;
}

static int fetch_chain(const struct scion_network *net, scion_ia ia, const uint8_t *subject_key_id,
	size_t subject_key_id_len, time_t now, struct scion_cert_chain *chain)
{
	assert(net);
	assert(subject_key_id);
	assert(chain);

	Scion__Endhost__V1__Subject subject = SCION__ENDHOST__V1__SUBJECT__INIT;
	subject.isd_as = ia;
	subject.subject_key_id.data = (uint8_t *)subject_key_id;
	subject.subject_key_id.len = subject_key_id_len;
	Scion__Endhost__V1__Subject *subjects[] = { &subject };

	// The chains that are valid now
	Scion__Endhost__V1__ListChainsRequest request = SCION__ENDHOST__V1__LIST_CHAINS_REQUEST__INIT;
	request.n_subjects = 1;
	request.subjects = subjects;
	request.at_least_valid_since = (uint32_t)now;
	request.at_least_valid_until = (uint32_t)now;

	uint8_t *response_buf;
	size_t response_len;
	int ret = call(net, LIST_CHAINS_PROCEDURE, &request.base, &response_buf, &response_len);
	if (ret != 0) {
		return ret;
	}

	Scion__Endhost__V1__ListChainsResponse *response = scion__endhost__v1__list_chains_response__unpack(
		NULL, response_len, response_buf);
	free(response_buf);
	if (response == NULL) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}

	ret = SCION_ERR_CERT_CHAIN_UNVERIFIED;
	for (size_t i = 0; i < response->n_chains; i++) {
		const Scion__Endhost__V1__Chain *pb_chain = response->chains[i];
		ret = scion_cert_chain_parse(
			pb_chain->as_cert.data, pb_chain->as_cert.len, pb_chain->ca_cert.data, pb_chain->ca_cert.len, chain);
		if (ret == SCION_ERR_MEM_ALLOC_FAIL) {
			break;
		}
		if (ret != 0) {
			ret = SCION_ERR_CERT_CHAIN_UNVERIFIED;
			continue;
		}

		ret = scion_network_verify_requested_chain(net, chain, ia, subject_key_id, subject_key_id_len, now);
		if (ret == 0) {
			break;
		}
		scion_cert_chain_free_members(chain);
		if (ret == SCION_ERR_MEM_ALLOC_FAIL) {
			break;
		}
	}

	scion__endhost__v1__list_chains_response__free_unpacked(response, NULL);
	return ret;
}

static int fetch_trc(
	const struct scion_network *net, scion_isd isd, uint64_t base, uint64_t serial, struct scion_trc *trc)
{
	assert(net);
	assert(trc);

	Scion__Endhost__V1__GetTrcRequest request = SCION__ENDHOST__V1__GET_TRC_REQUEST__INIT;
	request.isd = isd;
	request.base_ = base;
	request.serial = serial;

	uint8_t *response_buf;
	size_t response_len;
	int ret = call(net, GET_TRC_PROCEDURE, &request.base, &response_buf, &response_len);
	if (ret != 0) {
		return ret;
	}

	Scion__Endhost__V1__GetTrcResponse *response = scion__endhost__v1__get_trc_response__unpack(
		NULL, response_len, response_buf);
	free(response_buf);
	if (response == NULL) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}

	// The endhost API answers with an empty response if it does not have the TRC
	ret = response->trc.len == 0 ? SCION_ERR_TRC_INVALID : scion_trc_parse(response->trc.data, response->trc.len, trc);
	scion__endhost__v1__get_trc_response__free_unpacked(response, NULL);
	return ret;
}

// Frees the server of the endhost API in a topology
static void free_topology(struct scion_topology *topology)
{
	scion_connectrpc_server_free_members(&topology->endhost_api);
}

const struct scion_control_plane scion_endhost_api = {
	.fetch_segments = fetch_segments,
	.fetch_chain = fetch_chain,
	.fetch_trc = fetch_trc,
	.free_topology = free_topology,
};
