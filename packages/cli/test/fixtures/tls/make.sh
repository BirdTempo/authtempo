#!/bin/sh
# Makes the TLS fixtures of test/transport-identity.test.ts,
# test/key-agreement.test.ts, and test/starttls.test.ts: a test CA and a leaf
# certificate for other.example, signed by that CA. Two more certificates of
# the same test key name only IP:127.0.0.1 (leaf-ip.crt) and only
# DNS:localhost (leaf-localhost.crt), for the name check of an IP host (plan
# q1). Run it with OpenSSL 3.4 or later, which has -not_before and
# -not_after. The CA key is not kept, so each run makes a new CA. Each
# certificate ends on 2036-11-03. After that date, the chain check fails the
# tests: run this script again.
set -eu
cd "$(dirname "$0")"
NOT_BEFORE=20261103000000Z
NOT_AFTER=20361103000000Z
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -keyout ca.key -out ca.crt -subj "/CN=authtempo CLI test CA" \
  -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
  -keyout leaf.pem -out leaf.csr -subj "/CN=other.example" \
  -addext "subjectAltName=DNS:other.example" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth"
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -set_serial 2 \
  -copy_extensions copyall -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" \
  -out leaf.crt
# The same key with other names, so no second key file exists.
openssl req -new -key leaf.pem -out leaf-ip.csr -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth"
openssl x509 -req -in leaf-ip.csr -CA ca.crt -CAkey ca.key -set_serial 3 \
  -copy_extensions copyall -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" \
  -out leaf-ip.crt
openssl req -new -key leaf.pem -out leaf-localhost.csr -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth"
openssl x509 -req -in leaf-localhost.csr -CA ca.crt -CAkey ca.key -set_serial 4 \
  -copy_extensions copyall -not_before "$NOT_BEFORE" -not_after "$NOT_AFTER" \
  -out leaf-localhost.crt
{
  echo "A TEST KEY of the authtempo CLI tests (test/transport-identity.test.ts)."
  echo "It guards nothing. Never use it outside these tests."
  cat leaf.pem
} >leaf.key
rm -f ca.key leaf.pem leaf.csr leaf-ip.csr leaf-localhost.csr
