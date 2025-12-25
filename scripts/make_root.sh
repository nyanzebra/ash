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

echo "Creating root CA structure in $CA_DIR ..."

export DIR="$(pwd)"
envsubst '$DIR' < $TEMPLATE_CERT_ROOT_CNF > ./openssl.cnf

mkdir -p certs crl newcerts private
chmod 700 private
touch index.txt
echo 1000 > serial

openssl genrsa -out private/ca.key.pem 4096
chmod 400 private/ca.key.pem

echo "✓ CA private key created at private/ca.key.pem"

openssl req \
    -new -x509 -days 7300 -sha256 -extensions v3_ca \
    -config openssl.cnf \
    -key private/ca.key.pem \
    -out certs/ca.cert.pem \
    -subj "/C=US/ST=State/L=City/O=Ash Security/CN=Ash Root CA"

chmod 444 certs/ca.cert.pem

echo "✓ CA certificate created at certs/ca.cert.pem"

openssl x509 -noout -text -in certs/ca.cert.pem

echo ""
echo "=== Verifying Root CA Setup ==="

# Verify directory structure
echo "✓ Checking directory structure..."
for dir in certs crl newcerts private; do
    if [ ! -d "$dir" ]; then
        echo "❌ ERROR: Directory $dir not found"
        exit 1
    fi
done

# Verify private key
echo "✓ Checking private key..."
if [ ! -f "private/ca.key.pem" ]; then
    echo "❌ ERROR: Root private key not found"
    exit 1
fi
if [ "$(stat -c %a private/ca.key.pem)" != "400" ]; then
    echo "❌ ERROR: Root private key has incorrect permissions (should be 400)"
    exit 1
fi

# Verify certificate
echo "✓ Checking root certificate..."
if [ ! -f "certs/ca.cert.pem" ]; then
    echo "❌ ERROR: Root certificate not found"
    exit 1
fi
if [ "$(stat -c %a certs/ca.cert.pem)" != "444" ]; then
    echo "❌ ERROR: Root certificate has incorrect permissions (should be 444)"
    exit 1
fi

# Verify certificate properties
echo "✓ Verifying certificate properties..."
if ! openssl x509 -in certs/ca.cert.pem -noout -text | grep -q "CA:TRUE"; then
    echo "❌ ERROR: Root certificate is not marked as CA"
    exit 1
fi

if ! openssl x509 -in certs/ca.cert.pem -noout -text | grep -q "CN=Ash Root CA"; then
    echo "❌ ERROR: Root certificate has incorrect CN"
    exit 1
fi

# Verify certificate can be verified (self-signed)
echo "✓ Verifying certificate signature..."
if ! openssl verify -CAfile certs/ca.cert.pem certs/ca.cert.pem >/dev/null 2>&1; then
    echo "❌ ERROR: Root certificate signature verification failed"
    exit 1
fi

# Verify database files
echo "✓ Checking database files..."
if [ ! -f "index.txt" ] || [ ! -f "serial" ]; then
    echo "❌ ERROR: Database files (index.txt or serial) not found"
    exit 1
fi

if [ "$(cat serial)" != "1000" ]; then
    echo "❌ ERROR: Serial file has incorrect initial value"
    exit 1
fi

echo "✅ Root CA setup verification PASSED"

cd -
echo "Root CA setup complete."