#!/bin/bash
# Generate certificates for role-based TLS authentication

set -euo pipefail

CERT_DIR="./certs"
mkdir -p "$CERT_DIR"

# Certificate authority (CA)
CA_KEY="$CERT_DIR/ca-key.pem"
CA_CERT="$CERT_DIR/ca-cert.pem"

# Server certificates
SERVER_KEY="$CERT_DIR/server-key.pem"
SERVER_CERT="$CERT_DIR/server-cert.pem"

# Client certificates (per role)
DEVELOPER_KEY="$CERT_DIR/developer-key.pem"
DEVELOPER_CERT="$CERT_DIR/developer-cert.pem"

CONTRACTOR_KEY="$CERT_DIR/contractor-key.pem"
CONTRACTOR_CERT="$CERT_DIR/contractor-cert.pem"

ADMIN_KEY="$CERT_DIR/admin-key.pem"
ADMIN_CERT="$CERT_DIR/admin-cert.pem"

echo "Generating Certificate Authority..."

# Generate CA private key
openssl genrsa -out "$CA_KEY" 4096

# Generate CA certificate
openssl req -new -x509 -days 3650 -key "$CA_KEY" -out "$CA_CERT" \
    -subj "/C=US/ST=State/L=City/O=SSHv2/CN=SSHv2 Root CA"

echo "✓ CA certificate generated"

echo "Generating Server Certificate..."

# Generate server private key
openssl genrsa -out "$SERVER_KEY" 2048

# Generate server CSR
openssl req -new -key "$SERVER_KEY" -out "$CERT_DIR/server.csr" \
    -subj "/C=US/ST=State/L=City/O=SSHv2/CN=sshv2.example.com"

# Sign server certificate with CA
openssl x509 -req -days 365 -in "$CERT_DIR/server.csr" \
    -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial \
    -out "$SERVER_CERT" \
    -extensions v3_req \
    -extfile <(cat <<EOF
[ v3_req ]
subjectAltName = @alt_names
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[ alt_names ]
DNS.1 = sshv2.example.com
DNS.2 = localhost
IP.1 = 127.0.0.1
EOF
)

echo "✓ Server certificate generated"

# Function to generate client certificate
generate_client_cert() {
    local ROLE=$1
    local USERNAME=$2
    local ORG_UNIT=$3
    local KEY_FILE="$CERT_DIR/${ROLE}-key.pem"
    local CERT_FILE="$CERT_DIR/${ROLE}-cert.pem"
    local CSR_FILE="$CERT_DIR/${ROLE}.csr"
    
    echo "Generating ${ROLE} certificate for ${USERNAME}..."
    
    # Generate private key
    openssl genrsa -out "$KEY_FILE" 2048
    
    # Generate CSR with role in OU
    openssl req -new -key "$KEY_FILE" -out "$CSR_FILE" \
        -subj "/C=US/ST=State/L=City/O=SSHv2/OU=${ORG_UNIT}/CN=${USERNAME}"
    
    # Sign certificate with CA
    openssl x509 -req -days 365 -in "$CSR_FILE" \
        -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial \
        -out "$CERT_FILE" \
        -extensions v3_req \
        -extfile <(cat <<EOF
[ v3_req ]
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOF
)
    
    echo "✓ ${ROLE} certificate generated"
    
    # Clean up CSR
    rm "$CSR_FILE"
}

# Generate client certificates for different roles
generate_client_cert "developer" "alice@example.com" "developers"
generate_client_cert "contractor" "bob@example.com" "contractors"
generate_client_cert "admin" "admin@example.com" "admins"

# Generate guest certificate
generate_client_cert "guest" "guest@example.com" "guests"

echo ""
echo "All certificates generated in $CERT_DIR/"
echo ""
echo "Certificate info:"
echo "  CA: $CA_CERT"
echo "  Server: $SERVER_CERT"
echo "  Developer: $DEVELOPER_CERT (alice@example.com)"
echo "  Contractor: $CONTRACTOR_CERT (bob@example.com)"
echo "  Admin: $ADMIN_CERT (admin@example.com)"
echo ""
echo "To inspect a certificate:"
echo "  openssl x509 -in $DEVELOPER_CERT -text -noout"
echo ""
echo "To test with curl:"
echo "  curl --cacert $CA_CERT --cert $DEVELOPER_CERT --key $DEVELOPER_KEY https://localhost:2222"