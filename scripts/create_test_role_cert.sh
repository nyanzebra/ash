#!/bin/bash

set -euo pipefail

# Create test certificates with role-based Common Names for testing cgroup integration

ROLE_NAME=${1:-"web-server"}
OUTPUT_DIR=${2:-"test-certs"}

echo "Creating test certificate for role: $ROLE_NAME"
echo "Output directory: $OUTPUT_DIR"

# Create output directory
mkdir -p "$OUTPUT_DIR"

# Generate private key for the role
openssl genrsa -out "$OUTPUT_DIR/${ROLE_NAME}.key" 2048

# Create certificate signing request with role as CN
openssl req -new \
    -key "$OUTPUT_DIR/${ROLE_NAME}.key" \
    -out "$OUTPUT_DIR/${ROLE_NAME}.csr" \
    -subj "/C=US/ST=CA/L=SF/O=ash-testing/OU=roles/CN=${ROLE_NAME}"

# Self-sign the certificate (for testing - in production use proper CA)
openssl x509 -req \
    -days 365 \
    -in "$OUTPUT_DIR/${ROLE_NAME}.csr" \
    -signkey "$OUTPUT_DIR/${ROLE_NAME}.key" \
    -out "$OUTPUT_DIR/${ROLE_NAME}.crt"

# Create PEM bundle (cert + key for client use)
cat "$OUTPUT_DIR/${ROLE_NAME}.crt" "$OUTPUT_DIR/${ROLE_NAME}.key" > "$OUTPUT_DIR/${ROLE_NAME}.pem"

echo "Created certificate files:"
echo "  Private key: $OUTPUT_DIR/${ROLE_NAME}.key" 
echo "  Certificate: $OUTPUT_DIR/${ROLE_NAME}.crt"
echo "  PEM bundle: $OUTPUT_DIR/${ROLE_NAME}.pem"

# Display certificate details
echo ""
echo "Certificate details:"
openssl x509 -in "$OUTPUT_DIR/${ROLE_NAME}.crt" -text -noout | grep -E "Subject:|Issuer:"

# Clean up CSR
rm "$OUTPUT_DIR/${ROLE_NAME}.csr"

echo ""
echo "Test certificate for role '$ROLE_NAME' created successfully!"
echo "Use this certificate to test cgroup role-based limits."