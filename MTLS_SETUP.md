# mTLS Setup for Ash Daemon

This document outlines the complete mutual TLS (mTLS) certificate infrastructure set up for the Ash security daemon, following OpenSSL CA best practices.

## Certificate Authority Hierarchy

We've established a complete Certificate Authority infrastructure:

```
Root CA (certs/root/ca/certs/ca.cert.pem)
└── Intermediate CA (certs/root/ca/intermediate/certs/intermediate.cert.pem)
    ├── Server Certificate (localhost.cert.pem)
    └── Client Certificates by Role:
        ├── admin.cert.pem
        ├── developer.cert.pem
        └── user.cert.pem
```

## Generated Certificates

### Root CA
- **Certificate**: `certs/root/ca/certs/ca.cert.pem` (r--r--r--)
- **Private Key**: `certs/root/ca/private/ca.key.pem` (r--------) 
- **Purpose**: Root Certificate Authority for the organization

### Intermediate CA  
- **Certificate**: `certs/root/ca/intermediate/certs/intermediate.cert.pem` (r--r--r--)
- **Private Key**: `certs/root/ca/intermediate/private/intermediate.key.pem` (r--------)
- **Certificate Chain**: `certs/root/ca/intermediate/certs/ca-chain.cert.pem` (r--r--r--)
- **Purpose**: Operational Certificate Authority for issuing server/client certificates

### Server Certificate
- **Certificate**: `certs/root/ca/certs/localhost.cert.pem` (r--r--r--)
- **Private Key**: `certs/root/ca/intermediate/private/localhost.key.pem` (r--------)
- **Common Name**: ash-server
- **SAN**: DNS:ashd
- **Purpose**: TLS server authentication for ashd daemon

### Client Certificates (Role-based)

#### Admin Role
- **Certificate**: `certs/root/ca/certs/admin.cert.pem` (r--r--r--)
- **Private Key**: `certs/root/ca/intermediate/private/admin.key.pem` (r--------)
- **Common Name**: admin
- **Purpose**: Full administrative access

#### Developer Role  
- **Certificate**: `certs/root/ca/certs/developer.cert.pem` (r--r--r--)
- **Private Key**: `certs/root/ca/intermediate/private/developer.key.pem` (r--------)
- **Common Name**: developer
- **Purpose**: Development and debugging access

#### User Role
- **Certificate**: `certs/root/ca/certs/user.cert.pem` (r--r--r--)
- **Private Key**: `certs/root/ca/intermediate/private/user.key.pem` (r--------)
- **Common Name**: user
- **Purpose**: Basic user operations

## Certificate Generation Scripts

### `scripts/make_root.sh`
Creates the Root CA following OpenSSL CA best practices with comprehensive verification:
- Generates root CA certificate and private key
- Sets up proper directory structure
- Validates certificate properties and file permissions
- 70+ lines of verification checks

### `scripts/make_intermediate.sh`
Creates the Intermediate CA signed by the Root CA:
- Generates intermediate CA certificate and private key
- Creates certificate chain (root + intermediate)
- Comprehensive verification of the intermediate CA setup
- Proper OpenSSL configuration handling

### `scripts/make_cert.sh`  
Generates server and client certificates signed by the Intermediate CA:
- Role-based client certificate generation (CN field = role name)
- Server certificates with proper SAN extensions
- Extensive verification pipeline (70+ lines)
- Validates certificate properties, chain, and key matching

## Client Configuration

The ash client supports role-based mTLS authentication:

```rust
// Key components in client/src/main.rs:
- Certificate loading functions (load_certs, load_private_key)
- mTLS client configuration with rustls
- Role-based CLI arguments
- WebPkiClientVerifier for certificate validation
```

### Client Usage Examples

```bash
# Admin role connection
./target/debug/ash client \
  --role admin \
  --cert /workspaces/ash/certs/root/ca/certs/admin.cert.pem \
  --key /workspaces/ash/certs/root/ca/intermediate/private/admin.key.pem \
  --ca-cert /workspaces/ash/certs/root/ca/intermediate/certs/ca-chain.cert.pem

# Developer role connection  
./target/debug/ash client \
  --role developer \
  --cert /workspaces/ash/certs/root/ca/certs/developer.cert.pem \
  --key /workspaces/ash/certs/root/ca/intermediate/private/developer.key.pem \
  --ca-cert /workspaces/ash/certs/root/ca/intermediate/certs/ca-chain.cert.pem

# User role connection
./target/debug/ash client \
  --role user \
  --cert /workspaces/ash/certs/root/ca/certs/user.cert.pem \
  --key /workspaces/ash/certs/root/ca/intermediate/private/user.key.pem \
  --ca-cert /workspaces/ash/certs/root/ca/intermediate/certs/ca-chain.cert.pem
```

## Server Configuration

The ashd server should be configured with:

```toml
# Server TLS configuration
tls_cert_path = "/workspaces/ash/certs/root/ca/certs/localhost.cert.pem"
tls_key_path = "/workspaces/ash/certs/root/ca/intermediate/private/localhost.key.pem"  
ca_cert_path = "/workspaces/ash/certs/root/ca/intermediate/certs/ca-chain.cert.pem"

# Role-based access control
[[roles]]
role = "admin"
cert_path = "/workspaces/ash/certs/root/ca/certs/admin.cert.pem"

[[roles]]
role = "developer"
cert_path = "/workspaces/ash/certs/root/ca/certs/developer.cert.pem"

[[roles]]  
role = "user"
cert_path = "/workspaces/ash/certs/root/ca/certs/user.cert.pem"
```

## Security Features

1. **Mutual Authentication**: Both client and server authenticate each other
2. **Role-based Access Control**: Client certificates tied to roles via CN field
3. **Certificate Chain Validation**: Full chain verification from root to client
4. **Proper File Permissions**: Private keys (400), certificates (444)
5. **OpenSSL CA Standards**: Following https://openssl-ca.readthedocs.io best practices
6. **Comprehensive Verification**: Each certificate generation includes extensive validation
7. **Secure-by-Default**: All configurations default to denying access

## Certificate Verification

All certificates include comprehensive verification checks:
- File existence and permissions
- Certificate property validation  
- Chain signature verification
- Private key matching
- Certificate validity periods
- Proper certificate extensions (Key Usage, Extended Key Usage, etc.)

## Next Steps

1. **Integration Testing**: Test complete mTLS handshake between client and server
2. **Role Authorization**: Implement server-side role-based authorization logic
3. **Certificate Renewal**: Set up certificate rotation and renewal processes
4. **Monitoring**: Add certificate expiration monitoring
5. **Production Hardening**: Additional security hardening for production deployment

## Build Status

✅ Root CA certificate generation with verification  
✅ Intermediate CA certificate generation with verification
✅ Client certificate generation with role-based CN fields
✅ Server certificate generation with proper SAN extensions  
✅ Client code compilation successful
✅ Server code compilation successful  
✅ Comprehensive certificate verification pipeline
✅ OpenSSL CA best practices implementation

The mTLS infrastructure is complete and ready for integration testing.