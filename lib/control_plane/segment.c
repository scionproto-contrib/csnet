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

	int ret = 0;
	time_t now = time(NULL);
	struct chain_cache cache = { 0 };

	result_list->length = 0;
	result_list->list = malloc(n_segments * sizeof(*result_list->list));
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

		struct scion_path_segment *pathseg = malloc(sizeof(*pathseg));
		result_list->list[result_list->length++] = pathseg;

		// SegmentInfo
		Proto__ControlPlane__V1__SegmentInformation *info = proto__control_plane__v1__segment_information__unpack(
			NULL, curr_pb_seg->segment_info.len, curr_pb_seg->segment_info.data);
		pathseg->info.timestamp = info->timestamp;
		// Note: In the GO proto definition the segment ID is uint32. However, in the SCION dataplane specification the
		// segment ID is only 16-bit wide. Hence, I cast it down to 16-bit here.
		pathseg->info.segment_id = (uint16_t)info->segment_id;
		proto__control_plane__v1__segment_information__free_unpacked(info, NULL);

		// ASEntries
		pathseg->as_entries_length = curr_pb_seg->n_as_entries;
		pathseg->as_entries = malloc(pathseg->as_entries_length * sizeof(*pathseg->as_entries));

		assert(curr_pb_seg->n_as_entries == 0 || curr_pb_seg->as_entries);

		for (size_t j = 0; j < pathseg->as_entries_length; j++) {
			Proto__ControlPlane__V1__ASEntry *curr_pb_as_entry = curr_pb_seg->as_entries[j];
			ProtobufCBinaryData raw_signed_header_body = curr_pb_as_entry->signed_->header_and_body;

			Proto__Crypto__V1__HeaderAndBodyInternal *hb = proto__crypto__v1__header_and_body_internal__unpack(
				NULL, raw_signed_header_body.len, raw_signed_header_body.data);
			Proto__ControlPlane__V1__ASEntrySignedBody *pb_as_entry
				= proto__control_plane__v1__asentry_signed_body__unpack(NULL, hb->body.len, hb->body.data);

			struct scion_as_entry *curr_as_entry = calloc(1, sizeof(*curr_as_entry));
			pathseg->as_entries[j] = curr_as_entry;
			// local IA
			curr_as_entry->local = pb_as_entry->isd_as;
			// next IA
			curr_as_entry->next = pb_as_entry->next_isd_as;
			// HopEntry
			curr_as_entry->hop_entry.hop_field.exp_time = (uint8_t)pb_as_entry->hop_entry->hop_field->exp_time;
			curr_as_entry->hop_entry.hop_field.cons_ingress = (uint16_t)pb_as_entry->hop_entry->hop_field->ingress;
			curr_as_entry->hop_entry.hop_field.cons_egress = (uint16_t)pb_as_entry->hop_entry->hop_field->egress;
			(void)memcpy(curr_as_entry->hop_entry.hop_field.mac, pb_as_entry->hop_entry->hop_field->mac.data,
				pb_as_entry->hop_entry->hop_field->mac.len);
			curr_as_entry->hop_entry.ingress_mtu = (uint16_t)pb_as_entry->hop_entry->ingress_mtu;
			// Peer Entries
			if (pb_as_entry->n_peer_entries > 0) {
				curr_as_entry->peer_entries_length = (uint16_t)pb_as_entry->n_peer_entries;
				curr_as_entry->peer_entries = malloc(
					curr_as_entry->peer_entries_length * sizeof(*curr_as_entry->peer_entries));
				for (uint16_t k = 0; k < curr_as_entry->peer_entries_length; k++) {
					struct scion_peer_entry *curr_peer = malloc(sizeof(*curr_peer));
					curr_as_entry->peer_entries[k] = curr_peer;
					curr_peer->hopfield.exp_time = (uint8_t)pb_as_entry->peer_entries[k]->hop_field->exp_time;
					curr_peer->hopfield.cons_ingress = (uint16_t)pb_as_entry->peer_entries[k]->hop_field->ingress;
					curr_peer->hopfield.cons_egress = (uint16_t)pb_as_entry->peer_entries[k]->hop_field->egress;
					(void)memcpy(curr_peer->hopfield.mac, pb_as_entry->peer_entries[k]->hop_field->mac.data,
						pb_as_entry->peer_entries[k]->hop_field->mac.len);
					curr_peer->peer = (scion_ia)pb_as_entry->peer_entries[k]->peer_isd_as;
					curr_peer->peer_interface = (uint16_t)pb_as_entry->peer_entries[k]->peer_interface;
					curr_peer->peer_mtu = (uint16_t)pb_as_entry->peer_entries[k]->peer_mtu;
				}
			} else {
				curr_as_entry->peer_entries_length = 0;
				curr_as_entry->peer_entries = NULL;
			}
			// MTU
			curr_as_entry->mtu = (uint16_t)pb_as_entry->mtu;

			if (pb_as_entry->extensions != NULL) {
				Proto__ControlPlane__V1__StaticInfoExtension *pb_static_info = pb_as_entry->extensions->static_info;

				if (pb_static_info != NULL) {
					curr_as_entry->extensions.static_info = calloc(1, sizeof(*curr_as_entry->extensions.static_info));

					if (pb_static_info->latency != NULL) {
						struct scion_map *intra_latency = scion_map_create(
							(struct scion_map_key_config){ .size = INTERFACE_KEY_SIZE, .serialize = NULL },
							SCION_MAP_SIMPLE_FREE);
						for (size_t k = 0; k < pb_static_info->latency->n_intra; k++) {
							struct timeval *latency = malloc(sizeof(*latency));
							time_t seconds = pb_static_info->latency->intra[k]->value / 1000000;
							suseconds_t microseconds = pb_static_info->latency->intra[k]->value % 1000000;
							*latency = (struct timeval){ .tv_sec = seconds, .tv_usec = microseconds };
							scion_map_put(intra_latency, &pb_static_info->latency->intra[k]->key, latency);
						}

						struct scion_map *inter_latency = scion_map_create(
							(struct scion_map_key_config){ .size = INTERFACE_KEY_SIZE, .serialize = NULL },
							SCION_MAP_SIMPLE_FREE);

						for (size_t k = 0; k < pb_static_info->latency->n_inter; k++) {
							struct timeval *latency = malloc(sizeof(*latency));
							time_t seconds = pb_static_info->latency->inter[k]->value / 1000000;
							suseconds_t microseconds = pb_static_info->latency->inter[k]->value % 1000000;
							*latency = (struct timeval){ .tv_sec = seconds, .tv_usec = microseconds };
							scion_map_put(inter_latency, &pb_static_info->latency->inter[k]->key, latency);
						}

						curr_as_entry->extensions.static_info->latency = malloc(
							sizeof(*curr_as_entry->extensions.static_info->latency));
						curr_as_entry->extensions.static_info->latency->intra = intra_latency;
						curr_as_entry->extensions.static_info->latency->inter = inter_latency;
					}

					if (pb_static_info->bandwidth != NULL) {
						struct scion_map *intra_bandwidth = scion_map_create(
							(struct scion_map_key_config){ .size = INTERFACE_KEY_SIZE, .serialize = NULL },
							SCION_MAP_SIMPLE_FREE);
						for (size_t k = 0; k < pb_static_info->bandwidth->n_intra; k++) {
							uint64_t *bandwidth = malloc(sizeof(*bandwidth));
							*bandwidth = pb_static_info->bandwidth->intra[k]->value;
							scion_map_put(intra_bandwidth, &pb_static_info->bandwidth->intra[k]->key, bandwidth);
						}

						struct scion_map *inter_bandwidth = scion_map_create(
							(struct scion_map_key_config){ .size = INTERFACE_KEY_SIZE, .serialize = NULL },
							SCION_MAP_SIMPLE_FREE);

						for (size_t k = 0; k < pb_static_info->bandwidth->n_inter; k++) {
							uint64_t *bandwidth = malloc(sizeof(*bandwidth));
							*bandwidth = pb_static_info->bandwidth->inter[k]->value;
							scion_map_put(inter_bandwidth, &pb_static_info->bandwidth->inter[k]->key, bandwidth);
						}

						curr_as_entry->extensions.static_info->bandwidth = malloc(
							sizeof(*curr_as_entry->extensions.static_info->bandwidth));
						curr_as_entry->extensions.static_info->bandwidth->intra = intra_bandwidth;
						curr_as_entry->extensions.static_info->bandwidth->inter = inter_bandwidth;
					}

					if (pb_static_info->geo != NULL) {
						struct scion_map *geo = scion_map_create(
							(struct scion_map_key_config){ .size = INTERFACE_KEY_SIZE, .serialize = NULL },
							SCION_MAP_CUSTOM_FREE(scion_geo_coordinates_free));
						for (size_t k = 0; k < pb_static_info->n_geo; k++) {
							struct scion_geo_coordinates *curr_geo = malloc(sizeof(*curr_geo));
							curr_geo->latitude = pb_static_info->geo[k]->value->latitude;
							curr_geo->longitude = pb_static_info->geo[k]->value->longitude;

							char *address = pb_static_info->geo[k]->value->address;
							curr_geo->address = address == NULL ? NULL : strdup(address);

							scion_map_put(geo, &pb_static_info->geo[k]->key, curr_geo);
						}

						curr_as_entry->extensions.static_info->geo = geo;
					}

					if (pb_static_info->link_type != NULL) {
						struct scion_map *link_type = scion_map_create(
							(struct scion_map_key_config){ .size = INTERFACE_KEY_SIZE, .serialize = NULL },
							SCION_MAP_SIMPLE_FREE);
						for (size_t k = 0; k < pb_static_info->n_link_type; k++) {
							enum scion_link_type *curr_link_type = malloc(sizeof(*curr_link_type));
							*curr_link_type = (enum scion_link_type)pb_static_info->link_type[k]->value;

							scion_map_put(link_type, &pb_static_info->link_type[k]->key, curr_link_type);
						}

						curr_as_entry->extensions.static_info->link_type = link_type;
					}

					if (pb_static_info->internal_hops != NULL) {
						struct scion_map *internal_hops = scion_map_create(
							(struct scion_map_key_config){ .size = INTERFACE_KEY_SIZE, .serialize = NULL },
							SCION_MAP_SIMPLE_FREE);
						for (size_t k = 0; k < pb_static_info->n_internal_hops; k++) {
							uint32_t *curr_internal_hops = malloc(sizeof(*curr_internal_hops));
							*curr_internal_hops = pb_static_info->internal_hops[k]->value;

							scion_map_put(internal_hops, &pb_static_info->internal_hops[k]->key, curr_internal_hops);
						}

						curr_as_entry->extensions.static_info->internal_hops = internal_hops;
					}

					if (pb_static_info->note != NULL) {
						curr_as_entry->extensions.static_info->note = strdup(pb_static_info->note);
					}
				}
			}

			proto__crypto__v1__header_and_body_internal__free_unpacked(hb, NULL);
			proto__control_plane__v1__asentry_signed_body__free_unpacked(pb_as_entry, NULL);
		}
	}

	chain_cache_free_members(&cache);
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
