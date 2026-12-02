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
#include <stdbool.h>
#include <stdlib.h>

#include "common/isd_as.h"
#include "control_plane/control_plane.h"
#include "control_plane/control_service/control_service.h"
#include "control_plane/control_service/http2_rpc.h"
#include "control_plane/network_trcs.h"
#include "control_plane/topology.h"
#include "proto/control_plane/v1/cppki.pb-c.h"
#include "proto/control_plane/v1/seg.pb-c.h"

#define SEGMENTS_PATH "/proto.control_plane.v1.SegmentLookupService/Segments"
#define CHAINS_PATH "/proto.control_plane.v1.TrustMaterialService/Chains"
#define TRC_PATH "/proto.control_plane.v1.TrustMaterialService/TRC"
#define INITIAL_SEGMENTS_OUTPUT_BUFFER_SIZE (2 << 15)
#define INITIAL_TRUST_OUTPUT_BUFFER_SIZE 4096

static int set_split_seg(struct scion_split_segments *split_seg, bool has_up, scion_ia up_src, scion_ia up_dst,
	bool has_core, scion_ia core_src, scion_ia core_dst, bool has_down, scion_ia down_src, scion_ia down_dst)
{
	assert(split_seg);

	split_seg->has_up = has_up;
	split_seg->up_src = up_src;
	split_seg->up_dst = up_dst;
	split_seg->has_core = has_core;
	split_seg->core_src = core_src;
	split_seg->core_dst = core_dst;
	split_seg->has_down = has_down;
	split_seg->down_src = down_src;
	split_seg->down_dst = down_dst;
	return 0;
}

/*
 * Splits the segment request from a source AS to a Destionation AS into an UP segment request,
 * an CORE segment request and a DOWN segment request. Depending on the case, not all segments are needed.
 *
 * Cases:
 * (1) Source and destination are in the same AS.
 *      Result: empty path, we are in the same AS.
 *
 * (2) Source and destination are Core ASes.
 *      Result: [(src to dst, CORE)]
 *
 * (3) Source and destination are in the same ISD. Only the source is a Core AS.
 *      Result: [(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]
 *
 *      - Potential Optimization if we can determine that source is the only Core AS in the ISD:
 *        [(src to dst, DOWN)]
 *
 * (4) Source and destination are in the same ISD. Only the destination is a Core AS.
 *      Result: [(src to dst_wildcard, UP), (dst_wildcard to dst, CORE)]
 *
 *      - Potential Optimization if we can determine that destination is the only Core AS in the ISD:
 *        [(src to dst, UP)]
 *
 * (5) Source and destination are in the same ISD. Neither are Core ASes.
 *      Result: [(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]
 *
 *      - Potential Optimization if we can determine that there is the only one Core AS in the ISD:
 *      [(src to src_wildcard, UP), (dst_wildcard to dst, DOWN)]
 *
 * (6) Source and destination are not in the same ISD. Only the source is a Core AS.
 *      Result: [(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]
 *
 * (7) Source and destination are not in the same ISD. Only the destination is a Core AS.
 *      Result: [(src to src_wildcard, UP), (src_wildcard to dst, CORE)]
 *
 * (8) Source and destination are not in the same ISD. Neither are Core ASes.
 *      Result: [(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]
 *
 * Arguments:
 *      - ScionIA src: source AS.
 * 		- bool src_is_core: true if src AS is a core AS, false otherwise.
 *      - ScionIA dst: destination AS.
 * 		- bool dst_is_core: true if dst AS is a core AS, false otherwise.
 *      - struct scion_split_segments *split_seg: Pointer to a scion_split_segments struct into which the result will be
 * stored. Returns:
 *      - An integer status code, 0 for success or an error code as defined in error.h.
 */
int scion_split_segments(
	scion_ia src, bool src_is_core, scion_ia dst, bool dst_is_core, struct scion_split_segments *split_seg)
{
	assert(split_seg);
	int ret;

	if (src == dst) {
		// Case (1)
		ret = set_split_seg(split_seg, false, 0, 0, false, 0, 0, false, 0, 0);
		return ret;
	}

	if (src_is_core && dst_is_core) {
		// Case (2)
		ret = set_split_seg(split_seg, false, 0, 0, true, src, dst, false, 0, 0);
		return ret;
	}

	scion_isd src_isd = scion_ia_get_isd(src);
	scion_isd dst_isd = scion_ia_get_isd(dst);

	if (src_isd == dst_isd) {
		scion_ia wildcard = scion_ia_to_wildcard(src);
		if (src_is_core) {
			// Case (3), Optimizations not yet handled
			ret = set_split_seg(split_seg, false, 0, 0, true, src, wildcard, true, wildcard, dst);
			return ret;
		} else if (dst_is_core) {
			// Case (4), Optimizations not yet handled
			ret = set_split_seg(split_seg, true, src, wildcard, true, wildcard, dst, false, 0, 0);
			return ret;
		} else {
			// Case (5), Optimizations not yet handled
			ret = set_split_seg(split_seg, true, src, wildcard, true, wildcard, wildcard, true, wildcard, dst);
			return ret;
		}
	} else {
		if (src_is_core) {
			// Case (6)
			scion_ia dst_wildcard = scion_ia_to_wildcard(dst);
			ret = set_split_seg(split_seg, false, 0, 0, true, src, dst_wildcard, true, dst_wildcard, dst);
			return ret;
		} else if (dst_is_core) {
			// Case (7)
			scion_ia src_wildcard = scion_ia_to_wildcard(src);
			ret = set_split_seg(split_seg, true, src, src_wildcard, true, src_wildcard, dst, false, 0, 0);
			return ret;
		} else {
			// Case (8)
			scion_ia src_wildcard = scion_ia_to_wildcard(src);
			scion_ia dst_wildcard = scion_ia_to_wildcard(dst);
			ret = set_split_seg(
				split_seg, true, src, src_wildcard, true, src_wildcard, dst_wildcard, true, dst_wildcard, dst);
			return ret;
		}
	}
}

/*
 *  Looks up the path segments required to build a path between a given source AS and destination AS
 *  by making the required gRPC calls to a SCION control server. If the network has TRCs, the segments that cannot be
 *  verified against them are left out.
 *
 * Arguments:
 * 		- const struct scion_network *net: The network, with the control server and the TRCs.
 * 		- ScionIA src: source AS.
 *      - ScionIA dst: destination AS.
 * 		- struct scion_path_segment_list *segments: Pointer to the scion_path_segment_list struct into which the result
 * will be saved.
 *
 * Returns:
 *      - An integer status code, 0 for success or an error code as defined in error.h.
 */
static int path_segments_lookup(
	const struct scion_network *net, scion_ia src, scion_ia dst, struct scion_path_segment_list *segments)
{
	assert(net);
	assert(segments);

	const struct scion_topology *topology = net->topology;
	int ret;

	// Initialize segments
	segments->list = NULL;
	segments->length = 0;
	segments->type = UNSPECIFIED_SEGMENT;

	Proto__ControlPlane__V1__SegmentsRequest seg_req = PROTO__CONTROL_PLANE__V1__SEGMENTS_REQUEST__INIT;
	u_int8_t *msg_buf;
	size_t len;

	seg_req.src_isd_as = src;
	seg_req.dst_isd_as = dst;

	len = proto__control_plane__v1__segments_request__get_packed_size(&seg_req);
	msg_buf = malloc(len);
	(void)proto__control_plane__v1__segments_request__pack(&seg_req, msg_buf);

	http2_rpc_handle hd;
	ret = http2_rpc_handle_init(
		&hd, (struct sockaddr *)&topology->cs_addr, topology->cs_addr_len, INITIAL_SEGMENTS_OUTPUT_BUFFER_SIZE);
	if (ret != 0) {
		goto cleanup_msg_buf;
	}

	ret = http2_rpc_request(&hd, SEGMENTS_PATH, msg_buf, len);
	if (ret != 0) {
		goto cleanup_rpc_handle;
	}

	if (hd.grpc_status_code != 0) {
		ret = http2_rpc_grpc_status_to_error(hd.grpc_status_code);
		goto cleanup_rpc_handle;
	}

	Proto__ControlPlane__V1__SegmentsResponse *response = proto__control_plane__v1__segments_response__unpack(
		NULL, hd.bytes_written, (const uint8_t *)hd.output_buffer);
	if (response == NULL) {
		ret = SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		goto cleanup_rpc_handle;
	}

	// The response has the segments of one type
	if (response->n_segments > 0) {
		segments->type = (enum scion_segment_type)response->segments[0]->key;
		Proto__ControlPlane__V1__SegmentsResponse__Segments *pb_segments = response->segments[0]->value;
		assert(pb_segments);
		ret = scion_path_segments_from_protobuf(net, pb_segments->segments, pb_segments->n_segments, segments);
	}
	proto__control_plane__v1__segments_response__free_unpacked(response, NULL);

cleanup_rpc_handle:
	http2_rpc_handle_free(&hd);

cleanup_msg_buf:
	free(msg_buf);

	return ret;
}

/*
 * By making a Segment Lookup, we can figure out if the destination AS is a core or not.
 * We have the following cases:
 * (1): src and dst are in different ISDs:
 * 		--> if a direct lookup wildcard(src)->dst succeeds, then dst is a core, else it's not.
 * (2): src and dst are in same ISD:
 * 		--> if a direct lookup wildcard(src)->dst should always succeed! We check the value of key
 * 			in the map:
 * 				if key == 3 --> Core segment -> dst is core,
 * 				if key != 3 --> Non-core segment -> dst is non-core,
 * 				if map is empty --> form our AS no core segments with destination dst make sense
 * 					(i.e. they don't exist), but as it succeeds, dst is core.
 *
 * Arguments:
 * 		- const char *hostname: Hostname of the control server.
 * 		- const char *ip: IP of the control server.
 * 		- int port: Port on which the control server is reachable.
 * 		- ScionIA src: source AS.
 *      - ScionIA dst: destination AS.
 *
 * Returns:
 *      - An integer status code, 0 if dst is a non-core AS, 1 if dst is a core AS and
 * 		  otherwise an error code as defined in error.h.
 */
static int dst_core_check(const struct scion_topology *topology, scion_ia src, scion_ia dst)
{
	assert(topology);
	int ret;

	bool single_isd = (scion_ia_get_isd(src) == scion_ia_get_isd(dst));

	Proto__ControlPlane__V1__SegmentsRequest seg_req = PROTO__CONTROL_PLANE__V1__SEGMENTS_REQUEST__INIT;
	u_int8_t *msg_buf;
	size_t len;

	seg_req.src_isd_as = scion_ia_to_wildcard(src);
	seg_req.dst_isd_as = dst;

	len = proto__control_plane__v1__segments_request__get_packed_size(&seg_req);
	msg_buf = malloc(len);
	(void)proto__control_plane__v1__segments_request__pack(&seg_req, msg_buf);

	http2_rpc_handle hd;
	ret = http2_rpc_handle_init(
		&hd, (struct sockaddr *)&topology->cs_addr, topology->cs_addr_len, INITIAL_SEGMENTS_OUTPUT_BUFFER_SIZE);
	if (ret != 0) {
		free(msg_buf);
		return ret;
	}

	ret = http2_rpc_request(&hd, SEGMENTS_PATH, msg_buf, len);
	if (ret != 0) {
		free(msg_buf);
		http2_rpc_handle_free(&hd);
		return ret;
	}

	if (single_isd) {
		if (hd.grpc_status_code == 0) {
			Proto__ControlPlane__V1__SegmentsResponse *response = proto__control_plane__v1__segments_response__unpack(
				NULL, hd.bytes_written, (const uint8_t *)hd.output_buffer);
			if (response == NULL) {
				ret = SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
			} else if (response->n_segments > 0) {
				int32_t seg_type = response->segments[0]->key;
				if (seg_type == 3) {
					// segment type 3 == Core segment
					ret = 1;
				} else {
					ret = 0;
				}
			} else {
				// TODO: check this again
				// if it succeeds, i.e. status code 0, but has no segments, it has to be core.
				// Non-core always needs at least one segment otherwise it's disconnected. Which can't be.
				ret = 1;
			}
			proto__control_plane__v1__segments_response__free_unpacked(response, NULL);
		} else {
			ret = http2_rpc_grpc_status_to_error(hd.grpc_status_code);
		}
	} else {
		if (hd.grpc_status_code == 0) {
			ret = 1;
		} else if (hd.grpc_status_code == 2) {
			ret = 0;
		} else {
			ret = http2_rpc_grpc_status_to_error(hd.grpc_status_code);
		}
	}

	free(msg_buf);
	http2_rpc_handle_free(&hd);
	return ret;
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

	const struct scion_topology *topology = net->topology;
	bool src_is_core = scion_topology_is_local_as_core(topology);
	int ret = dst_core_check(topology, src, dst);
	if (ret < 0) {
		return ret;
	}
	bool dst_is_core = ret != 0;

	struct scion_split_segments split_requests;
	ret = scion_split_segments(src, src_is_core, dst, dst_is_core, &split_requests);
	if (ret != 0) {
		return ret;
	}

	if (split_requests.has_up) {
		ret = path_segments_lookup(net, split_requests.up_src, split_requests.up_dst, ups);
	}
	if (ret == 0 && split_requests.has_core) {
		ret = path_segments_lookup(net, split_requests.core_src, split_requests.core_dst, cores);
	}
	if (ret == 0 && split_requests.has_down) {
		ret = path_segments_lookup(net, split_requests.down_src, split_requests.down_dst, downs);
	}

	if (ret != 0) {
		scion_free_pathseglist_internal(ups);
		scion_free_pathseglist_internal(cores);
		scion_free_pathseglist_internal(downs);
	}
	return ret;
}

// Returns the first chain of a response that is the requested one and that the network verifies
static int find_verified_chain(const struct scion_network *net, const Proto__ControlPlane__V1__ChainsResponse *response,
	scion_ia ia, const uint8_t *subject_key_id, size_t subject_key_id_len, time_t now, struct scion_cert_chain *chain)
{
	for (size_t i = 0; i < response->n_chains; i++) {
		const Proto__ControlPlane__V1__Chain *pb_chain = response->chains[i];
		int ret = scion_cert_chain_parse(
			pb_chain->as_cert.data, pb_chain->as_cert.len, pb_chain->ca_cert.data, pb_chain->ca_cert.len, chain);
		if (ret == SCION_ERR_MEM_ALLOC_FAIL) {
			return ret;
		}
		if (ret != 0) {
			continue;
		}

		ret = scion_network_verify_requested_chain(net, chain, ia, subject_key_id, subject_key_id_len, now);
		if (ret == 0) {
			return 0;
		}

		scion_cert_chain_free_members(chain);
		if (ret == SCION_ERR_MEM_ALLOC_FAIL) {
			return ret;
		}
	}

	return SCION_ERR_CERT_CHAIN_UNVERIFIED;
}

static int fetch_chain(const struct scion_network *net, scion_ia ia, const uint8_t *subject_key_id,
	size_t subject_key_id_len, time_t now, struct scion_cert_chain *chain)
{
	assert(net);
	assert(subject_key_id);
	assert(chain);

	Google__Protobuf__Timestamp date = GOOGLE__PROTOBUF__TIMESTAMP__INIT;
	date.seconds = (int64_t)now;
	Proto__ControlPlane__V1__ChainsRequest request = PROTO__CONTROL_PLANE__V1__CHAINS_REQUEST__INIT;
	request.isd_as = ia;
	request.subject_key_id.data = (uint8_t *)subject_key_id;
	request.subject_key_id.len = subject_key_id_len;
	request.date = &date;

	size_t request_len = proto__control_plane__v1__chains_request__get_packed_size(&request);
	uint8_t *request_buf = malloc(request_len);
	if (request_buf == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	(void)proto__control_plane__v1__chains_request__pack(&request, request_buf);

	const struct scion_topology *topology = net->topology;
	http2_rpc_handle hd;
	int ret = http2_rpc_handle_init(
		&hd, (struct sockaddr *)&topology->cs_addr, topology->cs_addr_len, INITIAL_TRUST_OUTPUT_BUFFER_SIZE);
	if (ret != 0) {
		goto free_request;
	}

	ret = http2_rpc_request(&hd, CHAINS_PATH, request_buf, request_len);
	if (ret != 0) {
		goto free_handle;
	}

	if (hd.grpc_status_code != 0) {
		ret = http2_rpc_grpc_status_to_error(hd.grpc_status_code);
		goto free_handle;
	}

	Proto__ControlPlane__V1__ChainsResponse *response = proto__control_plane__v1__chains_response__unpack(
		NULL, hd.bytes_written, (const uint8_t *)hd.output_buffer);
	if (response == NULL) {
		ret = SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		goto free_handle;
	}

	ret = find_verified_chain(net, response, ia, subject_key_id, subject_key_id_len, now, chain);
	proto__control_plane__v1__chains_response__free_unpacked(response, NULL);

free_handle:
	http2_rpc_handle_free(&hd);

free_request:
	free(request_buf);

	return ret;
}

static int fetch_trc(
	const struct scion_network *net, scion_isd isd, uint64_t base, uint64_t serial, struct scion_trc *trc)
{
	assert(net);
	assert(trc);

	const struct scion_topology *topology = net->topology;
	Proto__ControlPlane__V1__TRCRequest request = PROTO__CONTROL_PLANE__V1__TRCREQUEST__INIT;
	request.isd = isd;
	request.base_number = base;
	request.serial = serial;

	size_t request_len = proto__control_plane__v1__trcrequest__get_packed_size(&request);
	uint8_t *request_buf = malloc(request_len);
	if (request_buf == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	(void)proto__control_plane__v1__trcrequest__pack(&request, request_buf);

	http2_rpc_handle hd;
	int ret = http2_rpc_handle_init(
		&hd, (struct sockaddr *)&topology->cs_addr, topology->cs_addr_len, INITIAL_TRUST_OUTPUT_BUFFER_SIZE);
	if (ret != 0) {
		goto free_request;
	}

	ret = http2_rpc_request(&hd, TRC_PATH, request_buf, request_len);
	if (ret != 0) {
		goto free_handle;
	}

	if (hd.grpc_status_code != 0) {
		ret = http2_rpc_grpc_status_to_error(hd.grpc_status_code);
		goto free_handle;
	}

	Proto__ControlPlane__V1__TRCResponse *response = proto__control_plane__v1__trcresponse__unpack(
		NULL, hd.bytes_written, (const uint8_t *)hd.output_buffer);
	if (response == NULL) {
		ret = SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
		goto free_handle;
	}

	// The control service answers with an empty TRC if it does not have the TRC
	ret = response->trc.len == 0 ? SCION_ERR_TRC_INVALID : scion_trc_parse(response->trc.data, response->trc.len, trc);
	proto__control_plane__v1__trcresponse__free_unpacked(response, NULL);

free_handle:
	http2_rpc_handle_free(&hd);

free_request:
	free(request_buf);

	return ret;
}

const struct scion_control_plane scion_control_service = {
	.fetch_segments = fetch_segments,
	.fetch_chain = fetch_chain,
	.fetch_trc = fetch_trc,
};
