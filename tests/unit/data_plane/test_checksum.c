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

#include <cmocka.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h>

#include "data_plane/checksum.h"
#include "data_plane/packet.h"
#include "test_checksum.h"
#include "util/endian.h"

// The packets were serialized by the slayers package of the Go implementation of SCION (v0.14.0), with checksums,
// from 2-ff00:0:222 to 1-ff00:0:110 over an empty path.

// UDP from 198.51.100.7:40000 to 192.0.2.1:30041 with the data "hello", checksum 0xbcf4
// clang-format off
static const uint8_t udp_ipv4_packet[] = {
	0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x0d,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
	0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
	0x00, 0x00, 0x02, 0x22, 0xc0, 0x00, 0x02, 0x01,
	0xc6, 0x33, 0x64, 0x07, 0x9c, 0x40, 0x75, 0x59,
	0x00, 0x0d, 0xbc, 0xf4, 0x68, 0x65, 0x6c, 0x6c,
	0x6f,
};

// UDP from [2001:db8::2]:40000 to [2001:db8::1]:30041 with the data "hello", checksum 0x4dbc
static const uint8_t udp_ipv6_packet[] = {
	0x00, 0x00, 0x00, 0x01, 0x11, 0x0f, 0x00, 0x0d,
	0x00, 0x33, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
	0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
	0x00, 0x00, 0x02, 0x22, 0x20, 0x01, 0x0d, 0xb8,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x02, 0x9c, 0x40, 0x75, 0x59,
	0x00, 0x0d, 0x4d, 0xbc, 0x68, 0x65, 0x6c, 0x6c,
	0x6f,
};

// SCMP echo request from 198.51.100.7 to 192.0.2.1, identifier 0x1234, sequence number 7 and the data "abc", checksum
// 0xbb18
static const uint8_t scmp_echo_packet[] = {
	0x00, 0x00, 0x00, 0x01, 0xca, 0x09, 0x00, 0x0b,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00,
	0x00, 0x00, 0x01, 0x10, 0x00, 0x02, 0xff, 0x00,
	0x00, 0x00, 0x02, 0x22, 0xc0, 0x00, 0x02, 0x01,
	0xc6, 0x33, 0x64, 0x07, 0x80, 0x00, 0xbb, 0x18,
	0x12, 0x34, 0x00, 0x07, 0x61, 0x62, 0x63,
};
// clang-format on

#define UDP_CHECKSUM_OFFSET 6
#define SCMP_CHECKSUM_OFFSET 2

// Computes the checksum of the message of a packet with its checksum field set to 0, as a sender does.
static void assert_checksum(const uint8_t *buf, size_t len, size_t checksum_offset, uint16_t expected)
{
	struct scion_packet packet = { 0 };
	assert_int_equal(scion_packet_deserialize(buf, len, &packet), 0);
	assert_int_equal(len, scion_packet_len(&packet));

	uint8_t message[UINT8_MAX];
	assert_true(packet.payload_len <= sizeof(message));
	memcpy(message, packet.payload, packet.payload_len);
	scion_store_be16(message + checksum_offset, 0);

	struct scion_checksum checksum;
	scion_checksum_init(&checksum, &packet, packet.payload_len, packet.next_hdr);
	scion_checksum_add(&checksum, message, packet.payload_len);
	assert_int_equal(scion_checksum_finish(&checksum), expected);
}

// Adds the message of a packet with its checksum to the checksum, as a receiver does.
static uint16_t verify(const uint8_t *buf, size_t len)
{
	struct scion_packet packet = { 0 };
	assert_int_equal(scion_packet_deserialize(buf, len, &packet), 0);

	struct scion_checksum checksum;
	scion_checksum_init(&checksum, &packet, packet.payload_len, packet.next_hdr);
	scion_checksum_add(&checksum, packet.payload, packet.payload_len);
	return scion_checksum_finish(&checksum);
}

static void test_checksum_udp_ipv4(void **)
{
	assert_checksum(udp_ipv4_packet, sizeof(udp_ipv4_packet), UDP_CHECKSUM_OFFSET, 0xbcf4);
}

static void test_checksum_udp_ipv6(void **)
{
	assert_checksum(udp_ipv6_packet, sizeof(udp_ipv6_packet), UDP_CHECKSUM_OFFSET, 0x4dbc);
}

static void test_checksum_scmp(void **)
{
	assert_checksum(scmp_echo_packet, sizeof(scmp_echo_packet), SCMP_CHECKSUM_OFFSET, 0xbb18);
}

static void test_checksum_verifies_correct_messages(void **)
{
	assert_int_equal(verify(udp_ipv4_packet, sizeof(udp_ipv4_packet)), 0);
	assert_int_equal(verify(udp_ipv6_packet, sizeof(udp_ipv6_packet)), 0);
	assert_int_equal(verify(scmp_echo_packet, sizeof(scmp_echo_packet)), 0);
}

// The checksum covers the pseudo-header, so a change of an address is detected as well as a change of the message.
static void test_checksum_detects_changes(void **)
{
	const size_t offsets[] = {
		12, // destination ISD-AS
		20, // source ISD-AS
		28, // destination host
		32, // source host
		36, // UDP source port
		sizeof(udp_ipv4_packet) - 1, // last byte of the data
	};

	for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
		uint8_t buf[sizeof(udp_ipv4_packet)];
		memcpy(buf, udp_ipv4_packet, sizeof(buf));
		buf[offsets[i]] ^= 0x01;
		assert_int_not_equal(verify(buf, sizeof(buf)), 0);
	}
}

// Parts of odd lengths continue the words where the part before them ended.
static void test_checksum_in_parts(void **)
{
	struct scion_packet packet = { 0 };
	assert_int_equal(scion_packet_deserialize(udp_ipv6_packet, sizeof(udp_ipv6_packet), &packet), 0);
	uint8_t *message = (uint8_t *)packet.payload;

	struct iovec iov[] = {
		{ .iov_base = message, .iov_len = 1 },
		{ .iov_base = message + 1, .iov_len = 0 },
		{ .iov_base = message + 1, .iov_len = 4 },
		{ .iov_base = message + 5, .iov_len = 3 },
		{ .iov_base = message + 8, .iov_len = 5 },
	};

	struct scion_checksum checksum;
	scion_checksum_init(&checksum, &packet, packet.payload_len, packet.next_hdr);
	scion_checksum_add_iov(&checksum, iov, sizeof(iov) / sizeof(iov[0]), packet.payload_len);
	assert_int_equal(scion_checksum_finish(&checksum), 0);
}

// Only the first len bytes of the vectors are added.
static void test_checksum_iov_stops_at_length(void **)
{
	struct scion_packet packet = { 0 };
	assert_int_equal(scion_packet_deserialize(udp_ipv4_packet, sizeof(udp_ipv4_packet), &packet), 0);

	uint8_t message[32];
	memcpy(message, packet.payload, packet.payload_len);
	memset(message + packet.payload_len, 0xff, sizeof(message) - packet.payload_len);
	struct iovec iov = { .iov_base = message, .iov_len = sizeof(message) };

	struct scion_checksum checksum;
	scion_checksum_init(&checksum, &packet, packet.payload_len, packet.next_hdr);
	scion_checksum_add_iov(&checksum, &iov, 1, packet.payload_len);
	assert_int_equal(scion_checksum_finish(&checksum), 0);
}

int run_checksum_tests(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_checksum_udp_ipv4),
		cmocka_unit_test(test_checksum_udp_ipv6),
		cmocka_unit_test(test_checksum_scmp),
		cmocka_unit_test(test_checksum_verifies_correct_messages),
		cmocka_unit_test(test_checksum_detects_changes),
		cmocka_unit_test(test_checksum_in_parts),
		cmocka_unit_test(test_checksum_iov_stops_at_length),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
