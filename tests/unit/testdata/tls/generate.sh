#!/bin/bash
#
# Generates the certificates of the TLS tests: the QUIC tests (tests/unit/quic) and the https mock server of the
# endhost API tests (tests/unit/control_plane/endhost_api).
#
# Files (all keys EC P-256, signatures ECDSA with SHA-256, valid for 100 years):
#   ca.pem          self-signed test CA "csnet test CA"; the client trusts it in the verification tests
#   other_ca.pem    second, unrelated self-signed CA "other test CA" that signed nothing; a client that trusts only
#                   this one rejects the server
#   server.pem      server certificate CN=localhost, SAN DNS:quic.test, DNS:localhost and IP:127.0.0.1, signed by
#                   ca.pem; the QUIC test server and the mock server present it
#   wrong_name.pem  server certificate CN=endhost.test, SAN DNS:endhost.test and IP:192.0.2.1, signed by ca.pem, with
#                   the key of server.pem; a client of localhost or 127.0.0.1 rejects its name
#   server.key      private key of server.pem and wrong_name.pem
#
# The QUIC tests compare against the name in QUIC_TEST_SERVER_NAME (quic/quic_test_server.h), so keep quic.test in
# sync. The private keys of the CAs are not needed by the tests and are discarded. The certificates are test data only.
#
# Usage: ./generate.sh [output directory]   (default: the directory of this script)
# Requires OpenSSL >= 1.1.1. Run the unit tests afterwards (unit_tests, built with -DBUILD_TESTS=ON, and with
# -DBUILD_QUIC=ON for the QUIC tests).

set -euo pipefail

OUT_DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
DAYS=36500

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$OUT_DIR"

# Self-signed CA certificate: generate_ca <common name> <certificate file> <key file>
generate_ca() {
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 -days "$DAYS" \
		-subj "/CN=$1" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign" \
		-keyout "$3" -out "$2" 2>/dev/null
}

# Server certificate of server.key signed by the test CA: generate_server <common name> <SAN> <certificate file>
generate_server() {
	openssl req -new -key "$OUT_DIR/server.key" -subj "/CN=$1" -out "$TMP_DIR/server.csr"
	cat > "$TMP_DIR/server.ext" <<EXT
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$2
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
	openssl x509 -req -in "$TMP_DIR/server.csr" -CA "$OUT_DIR/ca.pem" -CAkey "$TMP_DIR/ca.key" \
		-set_serial "0x$(openssl rand -hex 16)" -sha256 -days "$DAYS" -extfile "$TMP_DIR/server.ext" \
		-out "$3" 2>/dev/null
}

generate_ca "csnet test CA" "$OUT_DIR/ca.pem" "$TMP_DIR/ca.key"
generate_ca "other test CA" "$OUT_DIR/other_ca.pem" "$TMP_DIR/other_ca.key"

# Server key (PKCS#8 PEM, readable by OpenSSL and mbedTLS)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$OUT_DIR/server.key"
generate_server localhost "DNS:quic.test,DNS:localhost,IP:127.0.0.1" "$OUT_DIR/server.pem"
generate_server endhost.test "DNS:endhost.test,IP:192.0.2.1" "$OUT_DIR/wrong_name.pem"

echo "Generated ca.pem, other_ca.pem, server.pem, wrong_name.pem and server.key in $OUT_DIR"
