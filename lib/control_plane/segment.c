// Copyright 2024 ETH Zurich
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
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <time.h>

#include "common/isd_as.h"
#include "common/path_segment.h"
#include "control_plane/control_plane.h"
#include "control_plane/network_trcs.h"
#include "control_plane/segment.h"
#include "proto/control_plane/v1/cppki.pb-c.h"
#include "proto/control_plane/v1/seg.pb-c.h"
#include "util/map.h"

#define INTERFACE_KEY_SIZE 8

// The certificate chains that verified the AS entries of the segments of one lookup
struct chain_cache {
	struct scion_cert_chain **chains;
	size_t num_chains;
};

static void chain_cache_free_members(struct chain_cache *cache)
{
	for (size_t i = 0; i < cache->num_chains; i++) {
		scion_cert_chain_free_members(cache->chains[i]);
		free(cache->chains[i]);
	}
	free(cache->chains);
}

// Returns the verified chain of an AS with a subject key ID, from the cache or else from the control plane, after
// updating the TRCs of the network to the one that the key ID refers to
static int get_chain(const struct scion_network *net, struct chain_cache *cache,
	const Proto__ControlPlane__V1__VerificationKeyID *key_id, time_t now, struct scion_cert_chain **chain)
{
	for (size_t i = 0; i < cache->num_chains; i++) {
		const mbedtls_x509_buf *subject_key_id = &cache->chains[i]->certs.subject_key_id;
		if (cache->chains[i]->ia == key_id->isd_as && subject_key_id->len == key_id->subject_key_id.len
			&& memcmp(subject_key_id->p, key_id->subject_key_id.data, subject_key_id->len) == 0) {
			*chain = cache->chains[i];
			return 0;
		}
	}

	struct scion_cert_chain **chains = realloc(cache->chains, (cache->num_chains + 1) * sizeof(*chains));
	if (chains == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	cache->chains = chains;

	// The signer refers to the latest TRC that it had, which the network may not have yet. If the network cannot
	// update its TRCs, the chain may still be verified against the TRCs that it has.
	int ret = scion_network_update_trcs(
		net, scion_ia_get_isd(key_id->isd_as), key_id->trc_base, key_id->trc_serial, now);
	if (ret == SCION_ERR_MEM_ALLOC_FAIL) {
		return ret;
	}

	struct scion_cert_chain *new_chain = malloc(sizeof(*new_chain));
	if (new_chain == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	ret = scion_fetch_chain(
		net, key_id->isd_as, key_id->subject_key_id.data, key_id->subject_key_id.len, now, new_chain);
	if (ret != 0) {
		free(new_chain);
		return ret;
	}

	cache->chains[cache->num_chains++] = new_chain;
	*chain = new_chain;
	return 0;
}

/*
 * Verifies the signature of an AS entry over the parts of its signature input: its header and body, and the associated
 * data in the remaining parts.
 */
static int verify_as_entry(const struct scion_network *net, struct chain_cache *cache,
	const Proto__Crypto__V1__SignedMessage *signed_msg, const struct iovec *parts, size_t num_parts, time_t now)
{
	size_t associated_data_len = 0;
	for (size_t i = 1; i < num_parts; i++) {
		associated_data_len += parts[i].iov_len;
	}

	Proto__Crypto__V1__HeaderAndBodyInternal *header_and_body = proto__crypto__v1__header_and_body_internal__unpack(
		NULL, signed_msg->header_and_body.len, signed_msg->header_and_body.data);
	if (header_and_body == NULL) {
		return SCION_ERR_SIGNATURE_INVALID;
	}

	int ret = SCION_ERR_SIGNATURE_INVALID;
	Proto__Crypto__V1__Header *header = proto__crypto__v1__header__unpack(
		NULL, header_and_body->header.len, header_and_body->header.data);
	Proto__ControlPlane__V1__ASEntrySignedBody *body = proto__control_plane__v1__asentry_signed_body__unpack(
		NULL, header_and_body->body.len, header_and_body->body.data);
	Proto__ControlPlane__V1__VerificationKeyID *key_id = NULL;
	if (header != NULL) {
		key_id = proto__control_plane__v1__verification_key_id__unpack(
			NULL, header->verification_key_id.len, header->verification_key_id.data);
	}

	// The AS that created the entry signed it, with the associated data that the header announces
	if (header == NULL || body == NULL || key_id == NULL || key_id->isd_as != body->isd_as
		|| header->associated_data_length < 0 || (size_t)header->associated_data_length != associated_data_len) {
		goto cleanup;
	}

	struct scion_cert_chain *chain;
	ret = get_chain(net, cache, key_id, now, &chain);
	if (ret != 0) {
		goto cleanup;
	}

	ret = scion_cert_chain_verify_signature(chain, (enum scion_signature_algorithm)header->signature_algorithm, parts,
		num_parts, signed_msg->signature.data, signed_msg->signature.len);

cleanup:
	proto__control_plane__v1__verification_key_id__free_unpacked(key_id, NULL);
	proto__control_plane__v1__asentry_signed_body__free_unpacked(body, NULL);
	proto__crypto__v1__header__free_unpacked(header, NULL);
	proto__crypto__v1__header_and_body_internal__free_unpacked(header_and_body, NULL);
	return ret;
}

/*
 * Verifies the signatures of the AS entries of a segment. The signature input of an AS entry is its header and body,
 * followed by the segment information and the header, body and signature of each AS entry before it.
 */
static int verify_segment(const struct scion_network *net, struct chain_cache *cache,
	const Proto__ControlPlane__V1__PathSegment *segment, time_t now)
{
	if (segment->n_as_entries == 0) {
		return SCION_ERR_SIGNATURE_INVALID;
	}

	struct iovec *parts = malloc((2 + 2 * segment->n_as_entries) * sizeof(*parts));
	if (parts == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	parts[1] = (struct iovec){ .iov_base = segment->segment_info.data, .iov_len = segment->segment_info.len };

	int ret = 0;
	for (size_t i = 0; i < segment->n_as_entries && ret == 0; i++) {
		const Proto__Crypto__V1__SignedMessage *signed_msg = segment->as_entries[i]->signed_;
		if (signed_msg == NULL) {
			ret = SCION_ERR_SIGNATURE_INVALID;
			break;
		}

		parts[0] = (struct iovec){ .iov_base = signed_msg->header_and_body.data,
			.iov_len = signed_msg->header_and_body.len };
		ret = verify_as_entry(net, cache, signed_msg, parts, 2 + 2 * i, now);

		parts[2 + 2 * i] = parts[0];
		parts[3 + 2 * i] = (struct iovec){ .iov_base = signed_msg->signature.data,
			.iov_len = signed_msg->signature.len };
	}

	free(parts);
	return ret;
}

// Converts a hop field, and fails if it is missing or its MAC does not have the length of a MAC
static int hop_field_from_protobuf(
	const Proto__ControlPlane__V1__HopField *pb_hop_field, struct scion_hop_field *hop_field)
{
	if (pb_hop_field == NULL || pb_hop_field->mac.len != sizeof(hop_field->mac)) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}
	hop_field->exp_time = (uint8_t)pb_hop_field->exp_time;
	hop_field->cons_ingress = (uint16_t)pb_hop_field->ingress;
	hop_field->cons_egress = (uint16_t)pb_hop_field->egress;
	(void)memcpy(hop_field->mac, pb_hop_field->mac.data, sizeof(hop_field->mac));
	return 0;
}

static struct scion_map *create_interface_map(struct scion_map_value_free free_value)
{
	return scion_map_create((struct scion_map_key_config){ .size = INTERFACE_KEY_SIZE, .serialize = NULL }, free_value);
}

// Converts the intra and inter latencies (in microseconds) of the interfaces into maps of a struct timeval
static int latency_from_protobuf(
	const Proto__ControlPlane__V1__LatencyInfo *pb_latency, struct scion_latency_info **out)
{
	struct scion_latency_info *latency = calloc(1, sizeof(*latency));
	if (latency == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	*out = latency;
	latency->intra = create_interface_map(SCION_MAP_SIMPLE_FREE);
	latency->inter = create_interface_map(SCION_MAP_SIMPLE_FREE);
	if (latency->intra == NULL || latency->inter == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	for (size_t k = 0; k < pb_latency->n_intra + pb_latency->n_inter; k++) {
		bool intra = k < pb_latency->n_intra;
		Proto__ControlPlane__V1__LatencyInfo__IntraEntry *intra_entry = intra ? pb_latency->intra[k] : NULL;
		Proto__ControlPlane__V1__LatencyInfo__InterEntry *inter_entry = intra ?
																			NULL :
																			pb_latency->inter[k - pb_latency->n_intra];
		uint64_t *key = intra ? &intra_entry->key : &inter_entry->key;
		uint32_t value = intra ? intra_entry->value : inter_entry->value;

		struct timeval *tv = malloc(sizeof(*tv));
		if (tv == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		*tv = (struct timeval){ .tv_sec = (time_t)(value / 1000000), .tv_usec = (suseconds_t)(value % 1000000) };
		scion_map_put(intra ? latency->intra : latency->inter, key, tv);
	}
	return 0;
}

// Converts the intra and inter bandwidths of the interfaces into maps of a uint64_t
static int bandwidth_from_protobuf(
	const Proto__ControlPlane__V1__BandwidthInfo *pb_bandwidth, struct scion_bandwidth_info **out)
{
	struct scion_bandwidth_info *bandwidth = calloc(1, sizeof(*bandwidth));
	if (bandwidth == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	*out = bandwidth;
	bandwidth->intra = create_interface_map(SCION_MAP_SIMPLE_FREE);
	bandwidth->inter = create_interface_map(SCION_MAP_SIMPLE_FREE);
	if (bandwidth->intra == NULL || bandwidth->inter == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	for (size_t k = 0; k < pb_bandwidth->n_intra + pb_bandwidth->n_inter; k++) {
		bool intra = k < pb_bandwidth->n_intra;
		Proto__ControlPlane__V1__BandwidthInfo__IntraEntry *intra_entry = intra ? pb_bandwidth->intra[k] : NULL;
		Proto__ControlPlane__V1__BandwidthInfo__InterEntry *inter_entry
			= intra ? NULL : pb_bandwidth->inter[k - pb_bandwidth->n_intra];
		uint64_t *key = intra ? &intra_entry->key : &inter_entry->key;

		uint64_t *value = malloc(sizeof(*value));
		if (value == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		*value = intra ? intra_entry->value : inter_entry->value;
		scion_map_put(intra ? bandwidth->intra : bandwidth->inter, key, value);
	}
	return 0;
}

// Converts the static info extension of an AS entry, which the AS entry frees also if the conversion fails
static int static_info_from_protobuf(
	const Proto__ControlPlane__V1__StaticInfoExtension *pb_static_info, struct scion_static_info_extension *static_info)
{
	if (pb_static_info->latency != NULL) {
		int ret = latency_from_protobuf(pb_static_info->latency, &static_info->latency);
		if (ret != 0) {
			return ret;
		}
	}

	if (pb_static_info->bandwidth != NULL) {
		int ret = bandwidth_from_protobuf(pb_static_info->bandwidth, &static_info->bandwidth);
		if (ret != 0) {
			return ret;
		}
	}

	if (pb_static_info->geo != NULL) {
		static_info->geo = create_interface_map(SCION_MAP_CUSTOM_FREE(scion_geo_coordinates_free));
		if (static_info->geo == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		for (size_t k = 0; k < pb_static_info->n_geo; k++) {
			const Proto__ControlPlane__V1__GeoCoordinates *pb_geo = pb_static_info->geo[k]->value;
			if (pb_geo == NULL) {
				continue;
			}
			struct scion_geo_coordinates *geo = calloc(1, sizeof(*geo));
			if (geo == NULL) {
				return SCION_ERR_MEM_ALLOC_FAIL;
			}
			geo->latitude = pb_geo->latitude;
			geo->longitude = pb_geo->longitude;
			if (pb_geo->address != NULL) {
				geo->address = strdup(pb_geo->address);
				if (geo->address == NULL) {
					free(geo);
					return SCION_ERR_MEM_ALLOC_FAIL;
				}
			}
			scion_map_put(static_info->geo, &pb_static_info->geo[k]->key, geo);
		}
	}

	if (pb_static_info->link_type != NULL) {
		static_info->link_type = create_interface_map(SCION_MAP_SIMPLE_FREE);
		if (static_info->link_type == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		for (size_t k = 0; k < pb_static_info->n_link_type; k++) {
			enum scion_link_type *link_type = malloc(sizeof(*link_type));
			if (link_type == NULL) {
				return SCION_ERR_MEM_ALLOC_FAIL;
			}
			*link_type = (enum scion_link_type)pb_static_info->link_type[k]->value;
			scion_map_put(static_info->link_type, &pb_static_info->link_type[k]->key, link_type);
		}
	}

	if (pb_static_info->internal_hops != NULL) {
		static_info->internal_hops = create_interface_map(SCION_MAP_SIMPLE_FREE);
		if (static_info->internal_hops == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		for (size_t k = 0; k < pb_static_info->n_internal_hops; k++) {
			uint32_t *internal_hops = malloc(sizeof(*internal_hops));
			if (internal_hops == NULL) {
				return SCION_ERR_MEM_ALLOC_FAIL;
			}
			*internal_hops = pb_static_info->internal_hops[k]->value;
			scion_map_put(static_info->internal_hops, &pb_static_info->internal_hops[k]->key, internal_hops);
		}
	}

	if (pb_static_info->note != NULL) {
		static_info->note = strdup(pb_static_info->note);
		if (static_info->note == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
	}
	return 0;
}

// Converts the signed body of an AS entry, which the AS entry frees also if the conversion fails
static int as_entry_body_from_protobuf(
	const Proto__ControlPlane__V1__ASEntrySignedBody *pb_as_entry, struct scion_as_entry *as_entry)
{
	as_entry->local = pb_as_entry->isd_as;
	as_entry->next = pb_as_entry->next_isd_as;
	as_entry->mtu = (uint16_t)pb_as_entry->mtu;
	if (pb_as_entry->hop_entry == NULL || pb_as_entry->n_peer_entries > UINT16_MAX) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}
	int ret = hop_field_from_protobuf(pb_as_entry->hop_entry->hop_field, &as_entry->hop_entry.hop_field);
	if (ret != 0) {
		return ret;
	}
	as_entry->hop_entry.ingress_mtu = (uint16_t)pb_as_entry->hop_entry->ingress_mtu;

	if (pb_as_entry->n_peer_entries > 0) {
		as_entry->peer_entries = calloc(pb_as_entry->n_peer_entries, sizeof(*as_entry->peer_entries));
		if (as_entry->peer_entries == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		as_entry->peer_entries_length = (uint16_t)pb_as_entry->n_peer_entries;
		for (uint16_t k = 0; k < as_entry->peer_entries_length; k++) {
			const Proto__ControlPlane__V1__PeerEntry *pb_peer = pb_as_entry->peer_entries[k];
			struct scion_peer_entry *peer = malloc(sizeof(*peer));
			if (peer == NULL) {
				return SCION_ERR_MEM_ALLOC_FAIL;
			}
			as_entry->peer_entries[k] = peer;
			ret = hop_field_from_protobuf(pb_peer->hop_field, &peer->hopfield);
			if (ret != 0) {
				return ret;
			}
			peer->peer = (scion_ia)pb_peer->peer_isd_as;
			peer->peer_interface = (uint16_t)pb_peer->peer_interface;
			peer->peer_mtu = (uint16_t)pb_peer->peer_mtu;
		}
	}

	if (pb_as_entry->extensions != NULL && pb_as_entry->extensions->static_info != NULL) {
		as_entry->extensions.static_info = calloc(1, sizeof(*as_entry->extensions.static_info));
		if (as_entry->extensions.static_info == NULL) {
			return SCION_ERR_MEM_ALLOC_FAIL;
		}
		return static_info_from_protobuf(pb_as_entry->extensions->static_info, as_entry->extensions.static_info);
	}
	return 0;
}

// Converts an AS entry, whose signed message has a header and a body
static int as_entry_from_protobuf(const Proto__ControlPlane__V1__ASEntry *pb_as_entry, struct scion_as_entry **out)
{
	if (pb_as_entry->signed_ == NULL) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}
	ProtobufCBinaryData header_and_body = pb_as_entry->signed_->header_and_body;
	Proto__Crypto__V1__HeaderAndBodyInternal *hb = proto__crypto__v1__header_and_body_internal__unpack(
		NULL, header_and_body.len, header_and_body.data);
	if (hb == NULL) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}
	Proto__ControlPlane__V1__ASEntrySignedBody *body = proto__control_plane__v1__asentry_signed_body__unpack(
		NULL, hb->body.len, hb->body.data);
	proto__crypto__v1__header_and_body_internal__free_unpacked(hb, NULL);
	if (body == NULL) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}

	int ret = SCION_ERR_MEM_ALLOC_FAIL;
	struct scion_as_entry *as_entry = calloc(1, sizeof(*as_entry));
	if (as_entry != NULL) {
		ret = as_entry_body_from_protobuf(body, as_entry);
	}
	proto__control_plane__v1__asentry_signed_body__free_unpacked(body, NULL);
	if (ret != 0) {
		scion_as_entry_free(as_entry);
		return ret;
	}
	*out = as_entry;
	return 0;
}

// Converts a path segment. Returns SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID if the segment is malformed.
static int segment_from_protobuf(
	const Proto__ControlPlane__V1__PathSegment *pb_segment, struct scion_path_segment **out)
{
	assert(pb_segment->n_as_entries == 0 || pb_segment->as_entries);

	Proto__ControlPlane__V1__SegmentInformation *info = proto__control_plane__v1__segment_information__unpack(
		NULL, pb_segment->segment_info.len, pb_segment->segment_info.data);
	if (info == NULL) {
		return SCION_ERR_CONTROL_SERVICE_RESPONSE_INVALID;
	}
	struct scion_path_segment *segment = calloc(1, sizeof(*segment));
	if (segment == NULL) {
		proto__control_plane__v1__segment_information__free_unpacked(info, NULL);
		return SCION_ERR_MEM_ALLOC_FAIL;
	}
	segment->info.timestamp = info->timestamp;
	// Note: In the GO proto definition the segment ID is uint32. However, in the SCION dataplane specification the
	// segment ID is only 16-bit wide. Hence, I cast it down to 16-bit here.
	segment->info.segment_id = (uint16_t)info->segment_id;
	proto__control_plane__v1__segment_information__free_unpacked(info, NULL);

	int ret = 0;
	if (pb_segment->n_as_entries > 0) {
		segment->as_entries = calloc(pb_segment->n_as_entries, sizeof(*segment->as_entries));
		if (segment->as_entries == NULL) {
			ret = SCION_ERR_MEM_ALLOC_FAIL;
		} else {
			segment->as_entries_length = pb_segment->n_as_entries;
		}
	}
	for (size_t j = 0; j < segment->as_entries_length && ret == 0; j++) {
		ret = as_entry_from_protobuf(pb_segment->as_entries[j], &segment->as_entries[j]);
	}
	if (ret != 0) {
		scion_path_segment_free(segment);
		return ret;
	}
	*out = segment;
	return 0;
}

int scion_path_segments_from_protobuf(const struct scion_network *net,
	Proto__ControlPlane__V1__PathSegment *const *pb_segments, size_t n_segments,
	struct scion_path_segment_list *result_list)
{
	assert(net);
	assert(n_segments == 0 || pb_segments);
	assert(result_list);

	// Without TRCs, the segments cannot be verified, see scion_network_load_trcs()
	bool verify = scion_network_has_trcs(net);
	static atomic_flag warned = ATOMIC_FLAG_INIT;
	if (!verify && !atomic_flag_test_and_set(&warned)) {
		(void)fprintf(stderr, "WARNING: the path segments are not verified, as the network has no TRCs\n");
	}

	result_list->length = 0;
	result_list->list = NULL;
	if (n_segments == 0) {
		return 0;
	}
	result_list->list = malloc(n_segments * sizeof(*result_list->list));
	if (result_list->list == NULL) {
		return SCION_ERR_MEM_ALLOC_FAIL;
	}

	int ret = 0;
	time_t now = time(NULL);
	struct chain_cache cache = { 0 };
	for (size_t i = 0; i < n_segments; i++) {
		Proto__ControlPlane__V1__PathSegment *curr_pb_seg = pb_segments[i];

		if (verify) {
			ret = verify_segment(net, &cache, curr_pb_seg, now);
			if (ret == SCION_ERR_MEM_ALLOC_FAIL) {
				break;
			}
			if (ret != 0) {
				(void)fprintf(stderr, "Ignoring a path segment that cannot be verified (%s, code %d)\n",
					scion_strerror(ret), ret);
				ret = 0;
				continue;
			}
		}

		// A malformed segment, which a network without TRCs does not verify, is left out
		struct scion_path_segment *pathseg = NULL;
		ret = segment_from_protobuf(curr_pb_seg, &pathseg);
		if (ret == SCION_ERR_MEM_ALLOC_FAIL) {
			break;
		}
		if (ret != 0) {
			ret = 0;
			continue;
		}
		result_list->list[result_list->length++] = pathseg;
	}

	chain_cache_free_members(&cache);
	if (ret != 0) {
		scion_free_pathseglist_internal(result_list);
		result_list->list = NULL;
		result_list->length = 0;
	}
	return ret;
}

/*
 *  Frees the internal members provided scion_path_segment_list, including the scion_path_segment structs.
 *
 * Arguments:
 * 		- struct scion_path_segment_list *pathseg_list: Pointer to a scion_path_segment_list struct.
 */
void scion_free_pathseglist_internal(struct scion_path_segment_list *pathseg_list)
{
	if (pathseg_list == NULL) {
		return;
	}
	if (pathseg_list->list != NULL) {
		for (uint16_t i = 0; i < pathseg_list->length; i++) {
			scion_path_segment_free(pathseg_list->list[i]);
		}
		free(pathseg_list->list);
	}
}

size_t scion_pathsegment_list_byte_size(struct scion_path_segment_list *pathseglist)
{
	size_t size = 0;

	if (pathseglist != NULL) {
		size += sizeof(*pathseglist);
		size += pathseglist->length * sizeof(struct scion_path_segment *);
		for (uint16_t i = 0; i < pathseglist->length; i++) {
			size += scion_path_segment_byte_size(pathseglist->list[i]);
		}
	}

	return size;
}
