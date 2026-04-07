# eBPF Tests

This directory contains comprehensive tests for the eBPF crate, including unit tests, integration tests, and container-based tests.

## Test Categories

### 1. Unit Tests (in `src/` modules)
- Configuration parsing and serialization (`src/config.rs`)
- Error handling and display
- API surface validation

Run unit tests:
```bash
cargo test --package ebpf --lib
```

**Note:** In dev container environments, tests run with appropriate privileges by default.

### 2. Integration Tests (`tests/ebpf_operations.rs`)
Comprehensive tests for eBPF program loading and operations:
- XDP program load/unload cycles
- Network interface attachment/detachment
- IPv4/IPv6 ingress/egress blocking rules
- Cgroup program operations
- Full lifecycle testing
- Stress testing

**Requirements:**
- Root privileges (or CAP_BPF/CAP_NET_ADMIN capabilities)
- Compiled eBPF bytecode (run `cargo build` first)
- Linux kernel with eBPF support (5.0+)

Run integration tests:
```bash
# Build eBPF programs first
cargo build --package ebpf

# Run integration tests
cargo test --package ebpf --test ebpf_operations -- --test-threads=1
```

### 3. Container Tests (`tests/container_integration.rs`)
Docker-based tests that run in privileged containers:
- Cgroup eBPF testing in isolated environments
- XDP program testing with virtual network interfaces
- Full lifecycle testing in controlled environments
- Build system validation

**Requirements:**
- Docker installed and running
- Ability to run privileged containers

Run container tests:
```bash
cargo test --package ebpf --test container_integration -- --ignored --test-threads=1
```

**Note:** Container tests still use `--ignored` as they require Docker.

## Running All Tests

### Quick Test (no privileges required)
```bash
# Run only unit tests and config tests
cargo test --package ebpf --lib
```

### Full Test Suite
```bash
# Build first
cargo build --package ebpf

# Run all tests including integration tests
cargo test --package ebpf -- --test-threads=1
```

### Container-Only Tests
```bash
# Run only Docker-based tests (doesn't require root on host)
cargo test --package ebpf --test container_integration -- --ignored
```

## Test Organization

```
ebpf/
├── src/
│   ├── lib.rs          # Core eBPF operations with integration tests
│   ├── config.rs       # Configuration with unit tests
│   └── error.rs        # Error types
└── tests/
    ├── ebpf_operations.rs        # Comprehensive eBPF operation tests
    ├── container_integration.rs   # Docker-based integration tests
    └── README.md                  # This file
```

## What Each Test File Covers

### `src/lib.rs` tests
- XDP program loading and unloading
- Interface attachment lifecycle
- IPv4/IPv6 blocking rules (ingress/egress)
- Cgroup program loading
- Multiple simultaneous rules
- Error handling

### `tests/ebpf_operations.rs`
- Complete XDP lifecycle from load to unload
- Multiple interface handling
- Port range variations
- Stress testing (100+ rules)
- Bidirectional blocking
- Mixed IPv4/IPv6 rules
- Cgroup attachment to processes

### `tests/container_integration.rs`
- Isolated testing environments
- Build system validation
- Network namespace testing
- Real packet filtering validation

## Troubleshooting

### "Permission denied" errors
You need root privileges to load eBPF programs:
```bash
sudo -E cargo test --package ebpf -- --ignored
```

### "eBPF bytecode not found" errors
Build the project first to compile eBPF programs:
```bash
cargo build --package ebpf
```

### "Program not found" errors
Ensure the eBPF programs in `ebpf/programs/` are compiled and the build script (`build.rs`) ran successfully.

### Docker tests fail
Ensure Docker is running and you have permission to run containers:
```bash
docker ps  # Should work without errors
```

### Tests hang or timeout
→ Use `--test-threads=1` to run tests sequentially:
```bash
cargo test --package ebpf -- --test-threads=1
```
```bash
sudo -E cargo test --package ebpf -- --ignored --test-threads=1
```

## CI/CD Considerations

For CI environments, container-based tests are recommended as they:
- Don't require root privileges on the host
- Provide isolated environments
- Can run in parallel
- Are reproducible across different systems

Example CI command:
```bash
cargo test --package ebpf --test container_integration -- --ignored
```

## Adding New Tests

When adding new tests:

1. **Unit tests** for pure logic should go in the respective `src/*.rs` file's `#[cfg(test)]` module
2. **Integration tests** that need eBPF programs should go in `tests/ebpf_operations.rs`
3. **Container-based tests** for environment-specific validation should go in `tests/container_integration.rs`

All integration tests should be marked with `#[ignore]` and include clear documentation about requirements.

## Test Performance

- Unit tests: ~1 second
- Integration tests: ~10-30 seconds (requires root)
- Container tests: ~60-120 seconds (requires Docker)

Use `--test-threads=1` for eBPF tests to avoid resource conflicts.