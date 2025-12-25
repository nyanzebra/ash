#!/bin/bash

set -euo pipefail

# Source the .env file to evaluate shell commands properly
if [ -f .env ]; then
    source .env
else
    echo "Error: .env file not found. Run this script from the project root."
    exit 1
fi

read -p "ROOT CA DIRECTORY (e.g., certs/root/ca): " CA_DIR_INPUT
CA_DIR="${CA_DIR_INPUT:-certs/root/ca}"

# Create the directory if it doesn't exist
mkdir -p "$CA_DIR"
cd "$CA_DIR"

read -p "OUTPUT CERTIFICATE DIRECTORY (e.g., certs/output): " OUT_DIR_INPUT
OUT_DIR="${OUT_DIR_INPUT:-certs/output}"
# Create output directory if it doesn't exist
mkdir -p "$OUT_DIR"

read -p "Certificate type (server/client): " CERT_TYPE_INPUT
CERT_TYPE="${CERT_TYPE_INPUT:-server}"

read -p "Key name (e.g., ash-server, developer, admin): " KEY_NAME_INPUT
KEY_NAME="${KEY_NAME_INPUT}"

if [ -z "$KEY_NAME" ]; then
    echo "Key name cannot be empty."
    exit 1
fi

echo "Generating ${CERT_TYPE} certificate signed by the Intermediate CA in $OUT_DIR ..."

# Generate private key (no password for easier automation)
openssl genrsa -out intermediate/private/${KEY_NAME}.key.pem 2048
chmod 400 intermediate/private/${KEY_NAME}.key.pem

# Set appropriate extensions based on certificate type
if [ "$CERT_TYPE" = "server" ]; then
    read -p "Server DNS names (e.g., ash-server,localhost,127.0.0.1): " DNS_NAMES_INPUT
    DNS_NAMES="${DNS_NAMES_INPUT:-ash-server,localhost}"
    
    # Build SAN extension for server certificates
    SAN_LIST=""
    IFS=',' read -ra DNS_ARRAY <<< "$DNS_NAMES"
    for i in "${!DNS_ARRAY[@]}"; do
        name="${DNS_ARRAY[$i]}"
        if [[ $name =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            SAN_LIST="${SAN_LIST}IP:${name},"
        else
            SAN_LIST="${SAN_LIST}DNS:${name},"
        fi
    done
    SAN_LIST="${SAN_LIST%,}"  # Remove trailing comma
    
    EXTENSIONS="subjectAltName = ${SAN_LIST}"
    CERT_EXTENSIONS="server_cert"
    COMMON_NAME="ash-server"
elif [ "$CERT_TYPE" = "client" ]; then
    read -p "Role name (this will be the CN): " ROLE_NAME_INPUT
    ROLE_NAME="${ROLE_NAME_INPUT:-$KEY_NAME}"
    
    EXTENSIONS="keyUsage = digitalSignature, keyEncipherment"
    CERT_EXTENSIONS="usr_cert"
    COMMON_NAME="$ROLE_NAME"
else
    echo "Invalid certificate type. Must be 'server' or 'client'."
    exit 1
fi

openssl req \
    -new -sha256 \
    -config intermediate/openssl.cnf \
    -key intermediate/private/${KEY_NAME}.key.pem \
    -out intermediate/csr/${KEY_NAME}.csr.pem \
    -subj "/C=US/ST=State/L=City/O=Ash Security/CN=${COMMON_NAME}" \
    -addext "${EXTENSIONS}"

openssl ca \
    -days 375 -notext -md sha256 \
    -config intermediate/openssl.cnf \
    -extensions ${CERT_EXTENSIONS} \
    -in intermediate/csr/${KEY_NAME}.csr.pem \
    -out ${OUT_DIR}/${KEY_NAME}.cert.pem \
    -batch

chmod 444 ${OUT_DIR}/${KEY_NAME}.cert.pem

openssl x509 -noout -text -in ${OUT_DIR}/${KEY_NAME}.cert.pem

openssl verify -CAfile intermediate/certs/ca-chain.cert.pem ${OUT_DIR}/${KEY_NAME}.cert.pem

echo ""
echo "=== Verifying ${CERT_TYPE^} Certificate Setup ==="

# Verify private key exists and has correct permissions
echo "✓ Checking private key..."
if [ ! -f "intermediate/private/${KEY_NAME}.key.pem" ]; then
    echo "❌ ERROR: Private key not found"
    exit 1
fi
if [ "$(stat -c %a intermediate/private/${KEY_NAME}.key.pem)" != "400" ]; then
    echo "❌ ERROR: Private key has incorrect permissions (should be 400)"
    exit 1
fi

# Verify certificate exists and has correct permissions
echo "✓ Checking certificate..."
if [ ! -f "${OUT_DIR}/${KEY_NAME}.cert.pem" ]; then
    echo "❌ ERROR: Certificate not found"
    exit 1
fi
if [ "$(stat -c %a ${OUT_DIR}/${KEY_NAME}.cert.pem)" != "444" ]; then
    echo "❌ ERROR: Certificate has incorrect permissions (should be 444)"
    exit 1
fi

# Verify CSR was created
echo "✓ Checking certificate signing request..."
if [ ! -f "intermediate/csr/${KEY_NAME}.csr.pem" ]; then
    echo "❌ ERROR: CSR not found"
    exit 1
fi

# Verify certificate properties
echo "✓ Verifying certificate properties..."
if openssl x509 -in ${OUT_DIR}/${KEY_NAME}.cert.pem -noout -text | grep -q "CA:TRUE"; then
    echo "❌ ERROR: Certificate incorrectly marked as CA (should be CA:FALSE)"
    exit 1
fi

if ! openssl x509 -in ${OUT_DIR}/${KEY_NAME}.cert.pem -noout -text | grep -q "CN=${COMMON_NAME}"; then
    echo "❌ ERROR: Certificate has incorrect CN (expected: ${COMMON_NAME})"
    exit 1
fi

# Verify certificate type-specific properties
if [ "$CERT_TYPE" = "server" ]; then
    echo "✓ Verifying server certificate properties..."
    if ! openssl x509 -in ${OUT_DIR}/${KEY_NAME}.cert.pem -noout -text | grep -q "TLS Web Server Authentication"; then
        echo "❌ ERROR: Server certificate missing TLS Web Server Authentication extension"
        exit 1
    fi
    
    if ! openssl x509 -in ${OUT_DIR}/${KEY_NAME}.cert.pem -noout -text | grep -q "Subject Alternative Name"; then
        echo "❌ ERROR: Server certificate missing Subject Alternative Name"
        exit 1
    fi
elif [ "$CERT_TYPE" = "client" ]; then
    echo "✓ Verifying client certificate properties..."
    if ! openssl x509 -in ${OUT_DIR}/${KEY_NAME}.cert.pem -noout -text | grep -q "TLS Web Client Authentication"; then
        echo "❌ ERROR: Client certificate missing TLS Web Client Authentication extension"
        exit 1
    fi
fi

# Verify certificate chain validation
echo "✓ Verifying certificate chain signature..."
if ! openssl verify -CAfile intermediate/certs/ca-chain.cert.pem ${OUT_DIR}/${KEY_NAME}.cert.pem >/dev/null 2>&1; then
    echo "❌ ERROR: Certificate chain verification failed"
    exit 1
fi

# Verify the private key matches the certificate
echo "✓ Verifying private key matches certificate..."
CERT_MODULUS=$(openssl x509 -in ${OUT_DIR}/${KEY_NAME}.cert.pem -noout -modulus)
KEY_MODULUS=$(openssl rsa -in intermediate/private/${KEY_NAME}.key.pem -noout -modulus 2>/dev/null)
if [ "$CERT_MODULUS" != "$KEY_MODULUS" ]; then
    echo "❌ ERROR: Private key does not match certificate"
    exit 1
fi

# Verify certificate is not expired and has reasonable validity period
echo "✓ Checking certificate validity period..."
if ! openssl x509 -in ${OUT_DIR}/${KEY_NAME}.cert.pem -noout -checkend 0 >/dev/null 2>&1; then
    echo "❌ ERROR: Certificate has already expired"
    exit 1
fi

# Check that certificate is signed by intermediate CA
echo "✓ Verifying certificate issuer..."
ISSUER=$(openssl x509 -in ${OUT_DIR}/${KEY_NAME}.cert.pem -noout -issuer | grep "CN=Ash Intermediate CA")
if [ -z "$ISSUER" ]; then
    echo "❌ ERROR: Certificate not signed by Ash Intermediate CA"
    exit 1
fi

echo "✅ ${CERT_TYPE^} certificate verification PASSED"

echo ""
echo "✓ ${CERT_TYPE^} certificate generated successfully!"
echo "  Certificate: ${OUT_DIR}/${KEY_NAME}.cert.pem"
echo "  Private Key: intermediate/private/${KEY_NAME}.key.pem"
echo "  Certificate Chain: intermediate/certs/ca-chain.cert.pem"

if [ "$CERT_TYPE" = "client" ]; then
    echo ""
    echo "📋 For mTLS role configuration, add this to your ash config:"
    echo "[[roles]]"
    echo "role = \"${COMMON_NAME}\""
    echo "cert_path = \"${PWD}/${OUT_DIR}/${KEY_NAME}.cert.pem\""
    echo ""
    echo "🔑 Client connection command:"
    echo "./target/debug/ash client \\"
    echo "  --role ${COMMON_NAME} \\"
    echo "  --cert ${PWD}/${OUT_DIR}/${KEY_NAME}.cert.pem \\"
    echo "  --key ${PWD}/intermediate/private/${KEY_NAME}.key.pem \\"
    echo "  --ca-cert ${PWD}/intermediate/certs/ca-chain.cert.pem"
    echo ""
elif [ "$CERT_TYPE" = "server" ]; then
    echo ""
    echo "📋 For mTLS server configuration, add this to your ash config:"
    echo "tls_cert_path = \"${PWD}/${OUT_DIR}/${KEY_NAME}.cert.pem\""
    echo "tls_key_path = \"${PWD}/intermediate/private/${KEY_NAME}.key.pem\""
    echo "ca_cert_path = \"${PWD}/intermediate/certs/ca-chain.cert.pem\""
    echo ""
fi

cd -
echo "Certificate generation complete."