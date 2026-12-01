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
#include <string.h>

#include "data_plane/checksum.h"
#include "util/endian.h"

void scion_checksum_init(
	struct scion_checksum *checksum, const struct scion_packet *packet, uint32_t upper_layer_len, uint8_t protocol)
{
	assert(checksum);
	assert(packet);

	*checksum = (struct scion_checksum){ 0 };

	uint8_t ias[2 * SCION_IA_BYTES];
	scion_store_be64(ias, packet->dst_ia);
	scion_store_be64(ias + SCION_IA_BYTES, packet->src_ia);
	scion_checksum_add(checksum, ias, sizeof(ias));

	// Host addresses are 4, 8, 12 or 16 bytes long, so the words stay aligned
	scion_checksum_add(checksum, packet->raw_dst_addr, packet->raw_dst_addr_length);
	scion_checksum_add(checksum, packet->raw_src_addr, packet->raw_src_addr_length);

	checksum->sum += (upper_layer_len >> 16) + (upper_layer_len & 0xffff) + protocol;
}

static uint16_t fold(uint64_t sum)
{
	while (sum > 0xffff) {
		sum = (sum >> 16) + (sum & 0xffff);
	}
	return (uint16_t)sum;
}

static uint16_t swap_bytes(uint16_t value)
{
	return (uint16_t)(value << 8 | value >> 8);
}

void scion_checksum_add(struct scion_checksum *checksum, const uint8_t *buf, size_t len)
{
	assert(checksum);
	assert(buf || len == 0);

	// The sum does not depend on the byte order (RFC 1071, section 2), so the words are added in the byte order of
	// the host, 8 bytes at a time, and the folded sum is converted once. Four independent sums of 8 bytes, which keep
	// their carries, let the processor add in parallel. A carry out of 64 bits is worth 1, as 2^64 = 1 modulo 2^16 - 1.
	uint64_t sums[4] = { 0 };
	uint64_t carries[4] = { 0 };
	size_t i = 0;
	for (; i + 32 <= len; i += 32) {
		for (size_t k = 0; k < 4; k++) {
			uint64_t words;
			(void)memcpy(&words, buf + i + 8 * k, sizeof(words));
			sums[k] += words;
			carries[k] += sums[k] < words;
		}
	}

	uint64_t sum = 0;
	for (size_t k = 0; k < 4; k++) {
		sum += (sums[k] & 0xffffffff) + (sums[k] >> 32) + carries[k];
	}
	for (; i + 8 <= len; i += 8) {
		uint64_t words;
		(void)memcpy(&words, buf + i, sizeof(words));
		sum += (words & 0xffffffff) + (words >> 32);
	}
	for (; i + 2 <= len; i += 2) {
		uint16_t word;
		(void)memcpy(&word, buf + i, sizeof(word));
		sum += word;
	}
	if (i < len) {
		// The last byte is the first byte of a word that is padded with 0
		uint16_t word = 0;
		(void)memcpy(&word, buf + i, 1);
		sum += word;
	}

	uint16_t part = be16toh(fold(sum));
	// After an odd number of bytes, the bytes of this part are the second bytes of the words where they were the
	// first, which swaps the bytes of its sum
	checksum->sum += checksum->odd ? swap_bytes(part) : part;
	checksum->odd = checksum->odd != (len % 2 == 1);
}

void scion_checksum_add_iov(struct scion_checksum *checksum, const struct iovec *iov, size_t iov_len, size_t len)
{
	assert(iov || iov_len == 0);

	for (size_t i = 0; i < iov_len && len > 0; i++) {
		size_t part_len = iov[i].iov_len < len ? iov[i].iov_len : len;
		scion_checksum_add(checksum, iov[i].iov_base, part_len);
		len -= part_len;
	}
}

uint16_t scion_checksum_finish(const struct scion_checksum *checksum)
{
	assert(checksum);

	return (uint16_t)~fold(checksum->sum);
}
