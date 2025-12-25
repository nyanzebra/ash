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

echo "Creating intermediate CA structure in $CA_DIR ..."

# Create intermediate directory structure (following OpenSSL CA guide)
mkdir -p intermediate/certs intermediate/crl intermediate/csr intermediate/newcerts intermediate/private
chmod 700 intermediate/private
touch intermediate/index.txt
echo 1000 > intermediate/serial
echo 1000 > intermediate/crlnumber

# Create intermediate openssl.cnf 
export DIR="$PWD"
envsubst '$DIR' < $TEMPLATE_CERT_INTERMEDIATE_CNF > intermediate/openssl.cnf

echo "✓ Intermediate CA directory structure created"

# Create the intermediate key (following guide: cd /root/ca)
openssl genrsa -out intermediate/private/intermediate.key.pem 4096
chmod 400 intermediate/private/intermediate.key.pem

echo "✓ Intermediate private key created at intermediate/private/intermediate.key.pem"

# Create the intermediate certificate signing request (following guide: cd /root/ca) 
openssl req \
    -new -sha256 \
    -config intermediate/openssl.cnf \
    -key intermediate/private/intermediate.key.pem \
    -out intermediate/csr/intermediate.csr.pem \
    -subj "/C=US/ST=State/L=City/O=Ash Security/CN=Ash Intermediate CA"

echo "✓ Intermediate CSR created at intermediate/csr/intermediate.csr.pem"

# Sign the intermediate certificate with the root CA (use root config, following guide: cd /root/ca)
openssl ca \
    -days 3650 -notext -md sha256 \
    -config openssl.cnf \
    -extensions v3_intermediate_ca \
    -in intermediate/csr/intermediate.csr.pem \
    -out intermediate/certs/intermediate.cert.pem \
    -batch

chmod 444 intermediate/certs/intermediate.cert.pem

echo "✓ Intermediate certificate created at intermediate/certs/intermediate.cert.pem"

openssl x509 -noout -text -in intermediate/certs/intermediate.cert.pem

# Verify the intermediate certificate (following guide: cd /root/ca)
openssl verify -CAfile certs/ca.cert.pem intermediate/certs/intermediate.cert.pem

# Create certificate chain (following guide: cd /root/ca)
cat intermediate/certs/intermediate.cert.pem certs/ca.cert.pem > \
    intermediate/certs/ca-chain.cert.pem
chmod 444 intermediate/certs/ca-chain.cert.pem

echo "✓ Certificate chain created at intermediate/certs/ca-chain.cert.pem"

echo ""
echo "=== Verifying Intermediate CA Setup ==="

# Verify directory structure  
echo "✓ Checking intermediate directory structure..."
for dir in intermediate/certs intermediate/crl intermediate/csr intermediate/newcerts intermediate/private; do
    if [ ! -d "$dir" ]; then
        echo "❌ ERROR: Intermediate directory $dir not found"
        exit 1
    fi
done

# Verify intermediate private key
echo "✓ Checking intermediate private key..."
if [ ! -f "intermediate/private/intermediate.key.pem" ]; then
    echo "❌ ERROR: Intermediate private key not found"
    exit 1
fi
if [ "$(stat -c %a intermediate/private/intermediate.key.pem)" != "400" ]; then
    echo "❌ ERROR: Intermediate private key has incorrect permissions (should be 400)"
    exit 1
fi

# Verify intermediate certificate
echo "✓ Checking intermediate certificate..."
if [ ! -f "intermediate/certs/intermediate.cert.pem" ]; then
    echo "❌ ERROR: Intermediate certificate not found"
    exit 1
fi
if [ "$(stat -c %a intermediate/certs/intermediate.cert.pem)" != "444" ]; then
    echo "❌ ERROR: Intermediate certificate has incorrect permissions (should be 444)"
    exit 1
fi

# Verify certificate chain
echo "✓ Checking certificate chain..."
if [ ! -f "intermediate/certs/ca-chain.cert.pem" ]; then
    echo "❌ ERROR: Certificate chain file not found"
    exit 1
fi

# Verify intermediate certificate properties
echo "✓ Verifying intermediate certificate properties..."
if ! openssl x509 -in intermediate/certs/intermediate.cert.pem -noout -text | grep -q "CA:TRUE"; then
    echo "❌ ERROR: Intermediate certificate is not marked as CA"
    exit 1
fi

if ! openssl x509 -in intermediate/certs/intermediate.cert.pem -noout -text | grep -q "CN=Ash Intermediate CA"; then
    echo "❌ ERROR: Intermediate certificate has incorrect CN"
    exit 1
fi

if ! openssl x509 -in intermediate/certs/intermediate.cert.pem -noout -text | grep -q "pathlen:0"; then
    echo "❌ ERROR: Intermediate certificate missing pathlen:0 constraint"
    exit 1
fi

# Verify certificate chain validation
echo "✓ Verifying certificate chain signature..."
if ! openssl verify -CAfile certs/ca.cert.pem intermediate/certs/intermediate.cert.pem >/dev/null 2>&1; then
    echo "❌ ERROR: Intermediate certificate verification against root CA failed"
    exit 1
fi

# Verify CSR was created
echo "✓ Checking certificate signing request..."
if [ ! -f "intermediate/csr/intermediate.csr.pem" ]; then
    echo "❌ ERROR: Intermediate CSR not found"
    exit 1
fi

# Verify database files
echo "✓ Checking intermediate database files..."
if [ ! -f "intermediate/index.txt" ] || [ ! -f "intermediate/serial" ] || [ ! -f "intermediate/crlnumber" ]; then
    echo "❌ ERROR: Intermediate database files not found"
    exit 1
fi

if [ "$(cat intermediate/serial)" != "1000" ] || [ "$(cat intermediate/crlnumber)" != "1000" ]; then
    echo "❌ ERROR: Database files have incorrect initial values"
    exit 1
fi

# Verify openssl.cnf
echo "✓ Checking intermediate configuration..."
if [ ! -f "intermediate/openssl.cnf" ]; then
    echo "❌ ERROR: Intermediate openssl.cnf not found"
    exit 1
fi

# Check that config has correct directory path
if ! grep -q "dir.*=.*$(pwd)" intermediate/openssl.cnf; then
    echo "❌ ERROR: Intermediate openssl.cnf has incorrect directory path"
    exit 1
fi

echo "✅ Intermediate CA setup verification PASSED"

cd -
echo "Intermediate CA setup complete."