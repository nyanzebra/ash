#!/bin/bash
# Simple certificate generation for mTLS testing

set -euo pipefail

CERT_DIR="${1:-certs/root/ca}"
ROOT_DIR="/workspaces/ash"

echo "🔐 Creating mTLS certificates for testing..."
echo "Certificate directory: $CERT_DIR"

# Create certificate directory structure
mkdir -p "$CERT_DIR"
cd "$CERT_DIR"

echo "📁 Setting up CA directory structure..."
mkdir -p certs crl newcerts private
chmod 700 private
touch index.txt
echo 1000 > serial

# Create a simple openssl.cnf for the CA
cat > openssl.cnf << 'EOF'
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = .
certs             = $dir/certs
crl_dir           = $dir/crl
new_certs_dir     = $dir/newcerts
database          = $dir/index.txt
serial            = $dir/serial
RANDFILE          = $dir/private/.rand

private_key       = $dir/private/ca-key.pem
certificate       = $dir/certs/ca-cert.pem

crlnumber         = $dir/crlnumber
crl               = $dir/crl/ca.crl.pem
crl_extensions    = crl_ext
default_crl_days  = 30

default_md        = sha256
name_opt          = ca_default
cert_opt          = ca_default
default_days      = 375
preserve          = no
policy            = policy_loose
copy_extensions   = copy

[ policy_loose ]
countryName             = optional
stateOrProvinceName     = optional
localityName            = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied
emailAddress            = optional

[ req ]
default_bits        = 2048
distinguished_name  = req_distinguished_name
string_mask         = utf8only
default_md          = sha256
x509_extensions     = v3_ca

[ req_distinguished_name ]
countryName                     = Country Name (2 letter code)
stateOrProvinceName             = State or Province Name
localityName                    = Locality Name
0.organizationName              = Organization Name
organizationalUnitName          = Organizational Unit Name
commonName                      = Common Name
emailAddress                    = Email Address

[ v3_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true
keyUsage = critical, digitalSignature, cRLSign, keyCertSign

[ v3_intermediate_ca ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:true, pathlen:0
keyUsage = critical, digitalSignature, cRLSign, keyCertSign

[ usr_cert ]
basicConstraints = CA:FALSE
nsCertType = client, email
nsComment = "OpenSSL Generated Client Certificate"
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, nonRepudiation, digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth, emailProtection

[ server_cert ]
basicConstraints = CA:FALSE
nsCertType = server
nsComment = "OpenSSL Generated Server Certificate"
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer:always
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth

[ crl_ext ]
authorityKeyIdentifier=keyid:always
EOF

echo "🔑 Generating CA private key..."
openssl genrsa -out private/ca-key.pem 4096
chmod 400 private/ca-key.pem

echo "📋 Generating CA certificate..."
openssl req -new -x509 -days 7300 -sha256 -extensions v3_ca \
    -config openssl.cnf \
    -key private/ca-key.pem \
    -out certs/ca-cert.pem \
    -subj "/C=US/ST=State/L=City/O=Ash Security/CN=Ash Root CA"

chmod 444 certs/ca-cert.pem

echo "✓ Root CA created successfully!"
echo "  CA Certificate: $(pwd)/certs/ca-cert.pem"
echo "  CA Private Key: $(pwd)/private/ca-key.pem"
echo ""
echo "🔐 Now generating server and client certificates..."

# Generate server certificate
echo "🖥️  Generating server certificate..."
openssl genrsa -out private/ash-server.key.pem 2048
chmod 400 private/ash-server.key.pem

openssl req -new -sha256 \
    -config openssl.cnf \
    -key private/ash-server.key.pem \
    -out csr/ash-server.csr.pem \
    -subj "/C=US/ST=State/L=City/O=Ash Security/CN=ash-server" \
    -addext "subjectAltName = DNS:ash-server,DNS:localhost,IP:127.0.0.1" 2>/dev/null || {
    # Fallback for older OpenSSL versions
    mkdir -p csr
    openssl req -new -sha256 \
        -config openssl.cnf \
        -key private/ash-server.key.pem \
        -out csr/ash-server.csr.pem \
        -subj "/C=US/ST=State/L=City/O=Ash Security/CN=ash-server"
}

mkdir -p csr
openssl req -new -sha256 \
    -config openssl.cnf \
    -key private/ash-server.key.pem \
    -out csr/ash-server.csr.pem \
    -subj "/C=US/ST=State/L=City/O=Ash Security/CN=ash-server"

mkdir -p ../../../output
openssl ca -days 375 -notext -md sha256 \
    -config openssl.cnf \
    -extensions server_cert \
    -in csr/ash-server.csr.pem \
    -out ../../../output/ash-server.cert.pem \
    -batch

chmod 444 ../../../output/ash-server.cert.pem

# Generate client certificates for roles
for role in "developer" "admin" "operator"; do
    echo "👤 Generating client certificate for role: $role"
    
    openssl genrsa -out private/${role}.key.pem 2048
    chmod 400 private/${role}.key.pem
    
    openssl req -new -sha256 \
        -config openssl.cnf \
        -key private/${role}.key.pem \
        -out csr/${role}.csr.pem \
        -subj "/C=US/ST=State/L=City/O=Ash Security/CN=${role}"
    
    openssl ca -days 375 -notext -md sha256 \
        -config openssl.cnf \
        -extensions usr_cert \
        -in csr/${role}.csr.pem \
        -out ../../../output/${role}.cert.pem \
        -batch
    
    chmod 444 ../../../output/${role}.cert.pem
done

echo ""
echo "🎉 mTLS Certificate generation complete!"
echo ""
echo "📁 Generated certificates:"
echo "  Root CA: $(pwd)/certs/ca-cert.pem"
echo "  Server cert: $(pwd)/../../../output/ash-server.cert.pem"
echo "  Server key: $(pwd)/private/ash-server.key.pem"
echo "  Client certs: $(pwd)/../../../output/{developer,admin,operator}.cert.pem"
echo "  Client keys: $(pwd)/private/{developer,admin,operator}.key.pem"
echo ""
echo "📋 To use with ash daemon, update your config:"
echo "  tls_cert_path = \"$(pwd)/../../../output/ash-server.cert.pem\""
echo "  tls_key_path = \"$(pwd)/private/ash-server.key.pem\""
echo "  ca_cert_path = \"$(pwd)/certs/ca-cert.pem\""
echo ""
echo "📋 To connect as a client:"
echo "  ash client --role developer --cert $(pwd)/../../../output/developer.cert.pem \\"
echo "    --key $(pwd)/private/developer.key.pem --ca-cert $(pwd)/certs/ca-cert.pem"