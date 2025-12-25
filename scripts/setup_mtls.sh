#!/bin/bash

# mTLS Certificate Generation Guide for Ash Daemon
# This script demonstrates how to use the existing certificate infrastructure
# to generate all certificates needed for mutual TLS authentication.

echo "🔐 Ash Daemon mTLS Certificate Setup Guide"
echo "=============================================="
echo ""
echo "This guide will help you generate all certificates needed for mTLS:"
echo "  1. Root CA certificate"
echo "  2. Intermediate CA certificate" 
echo "  3. Server certificate for the daemon"
echo "  4. Client certificates for each role"
echo ""

# Check if .env exists
if [ ! -f ".env" ]; then
    echo "❌ Error: .env file not found. Please run this from the project root directory."
    exit 1
fi

echo "📋 Step-by-step certificate generation:"
echo ""
echo "1. Generate Root CA:"
echo "   ./scripts/make_root.sh"
echo "   (Suggested directory: certs/root/ca)"
echo ""
echo "2. Generate Intermediate CA:"
echo "   ./scripts/make_intermediate.sh"
echo "   (Use the same root CA directory from step 1)"
echo ""
echo "3. Generate Server Certificate:"
echo "   ./scripts/make_cert.sh"
echo "   - Certificate type: server"
echo "   - Key name: ash-server"
echo "   - DNS names: ash-server,localhost,127.0.0.1"
echo "   - Output directory: certs/output"
echo ""
echo "4. Generate Client Certificates (repeat for each role):"
echo "   ./scripts/make_cert.sh"
echo "   - Certificate type: client"
echo "   - Key name: developer (or admin, operator, etc.)"
echo "   - Role name: developer (this becomes the CN)"
echo "   - Output directory: certs/output"
echo ""

read -p "Would you like to run the certificate generation now? (y/N): " RUN_NOW

if [[ $RUN_NOW =~ ^[Yy]$ ]]; then
    echo ""
    echo "🚀 Starting certificate generation process..."
    echo ""
    
    echo "Step 1: Creating Root CA..."
    ./scripts/make_root.sh
    
    echo ""
    echo "Step 2: Creating Intermediate CA..."
    ./scripts/make_intermediate.sh
    
    echo ""
    echo "Step 3: Creating Server Certificate..."
    echo "server" | ./scripts/make_cert.sh
    
    echo ""
    echo "Step 4: Creating Client Certificates..."
    
    # Create common role certificates
    for role in "developer" "admin" "operator"; do
        echo ""
        echo "Creating certificate for role: $role"
        {
            echo "client"
            echo "$role" 
            echo "$role"
        } | ./scripts/make_cert.sh
    done
    
    echo ""
    echo "🎉 Certificate generation complete!"
    echo ""
    echo "📁 Generated certificates should be in:"
    echo "  - Root CA: certs/root/ca/certs/ca-cert.pem"
    echo "  - Intermediate CA: certs/root/ca/intermediate/certs/intermediate.cert.pem"
    echo "  - CA Chain: certs/root/ca/intermediate/certs/ca-chain.cert.pem"
    echo "  - Server cert: certs/output/ash-server.cert.pem"
    echo "  - Client certs: certs/output/{developer,admin,operator}.cert.pem"
    echo ""
    echo "📋 Update your ash daemon config with:"
    echo "  tls_cert_path = \"$(pwd)/certs/output/ash-server.cert.pem\""
    echo "  tls_key_path = \"$(pwd)/certs/root/ca/intermediate/private/ash-server.key.pem\""
    echo "  ca_cert_path = \"$(pwd)/certs/root/ca/intermediate/certs/ca-chain.cert.pem\""
    echo ""
else
    echo ""
    echo "💡 When you're ready, run the scripts manually in order:"
    echo "   1. ./scripts/make_root.sh"
    echo "   2. ./scripts/make_intermediate.sh"
    echo "   3. ./scripts/make_cert.sh (for server)"
    echo "   4. ./scripts/make_cert.sh (for each client role)"
    echo ""
fi

echo "🔒 After generating certificates, your ash daemon will enforce mTLS:"
echo "   - Server authenticates clients using their certificates"
echo "   - Clients authenticate the server using its certificate" 
echo "   - Both must be signed by the same CA chain"
echo ""
echo "For more details, see the individual script files."