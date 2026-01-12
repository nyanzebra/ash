# eBPF Crate for Ash

This crate provides a simplified, privilege-aware interface for loading and managing eBPF programs in the Ash project. It supports both privileged (real kernel operations) and unprivileged (simulation) modes.

## Features

- **Privilege-aware operations**: Automatically detects privileges and chooses real attachment or simulation
- **Multiple eBPF program types**: Supports cgroup-skb (egress/ingress) and XDP programs
- **Simplified API**: Easy-to-use interface that abstracts complex eBPF operations
- **Comprehensive testing**: Unit tests with privilege detection and container-based integration tests
- **Robust error handling**: Graceful degradation when privileges are insufficient
- **Legacy compatibility**: Maintains backward compatibility with existing APIs

## Architecture

```
┌─────────────────────────────────────────┐
│                lib.rs                   │
│  ┌─────────────────────────────────────┐ │
│  │        EbpfPrograms                 │ │
│  │  ┌─────────────────────────────────┐ │ │
│  │  │    AttachmentLinks             │ │ │
│  │  │  - cgroup_egress_attached      │ │ │
│  │  │  - cgroup_ingress_attached     │ │ │
│  │  │  - xdp_attached                │ │ │
│  │  └─────────────────────────────────┘ │ │
│  │  - ebpf_egress: Ebpf               │ │
│  │  - ebpf_ingress: Ebpf              │ │
│  │  - ebpf_xdp: Ebpf                  │ │
│  └─────────────────────────────────────┘ │
└─────────────────────────────────────────┘
```

## Quick Start

### Basic Usage

```rust
use ebpf::{load_all_ebpf_programs, attach_cgroup_programs, attach_xdp_program};

// Load all eBPF programs
let mut programs = load_all_ebpf_programs()?;

// Attach cgroup programs (will use simulation if not privileged)
let pid = std::process::id();
attach_cgroup_programs(&mut programs, pid)?;

// Attach XDP program (will use simulation if not privileged)
attach_xdp_program(&mut programs, "lo")?;

// Programs are automatically detached when dropped
// Or manually detach:
programs.detach_all()?;
```

### Privileged Operations (as root)

```rust
use ebpf::{load_all_ebpf_programs, is_privileged, get_cgroup_path};

if is_privileged() {
    let mut programs = load_all_ebpf_programs()?;
    
    // Real kernel operations
    let cgroup_path = get_cgroup_path(std::process::id())?;
    programs.attach_cgroup_programs(&cgroup_path)?;
    programs.attach_xdp_program("eth0")?;
    
    // Check attachment status
    println!("Programs attached: {}", programs.has_attachments());
} else {
    println!("Not running as root - simulation mode will be used");
}
```

## API Reference

### Core Functions

#### `load_all_ebpf_programs() -> Result<EbpfPrograms>`
Loads all eBPF programs (egress, ingress, XDP) from embedded bytecode.

#### `attach_cgroup_programs(programs: &mut EbpfPrograms, pid: u32) -> Result<()>`
Attaches cgroup programs to the process with the given PID. Uses real attachment when privileged, simulation otherwise.

#### `attach_xdp_program(programs: &mut EbpfPrograms, interface: &str) -> Result<()>`
Attaches XDP program to the specified network interface. Uses real attachment when privileged, simulation otherwise.

#### `is_privileged() -> bool`
Checks if the current process has sufficient privileges for eBPF operations (currently checks for root).

#### `get_cgroup_path(pid: u32) -> Result<String>`
Returns the cgroup path for the given PID (currently returns unified cgroup hierarchy).

### EbpfPrograms Methods

#### `verify_egress_program(&mut self) -> Result<()>`
Verifies that the egress program can be loaded and converted to CgroupSkb type.

#### `verify_ingress_program(&mut self) -> Result<()>`
Verifies that the ingress program can be loaded and converted to CgroupSkb type.

#### `verify_xdp_program(&mut self) -> Result<()>`
Verifies that the XDP program can be loaded and converted to Xdp type.

#### `attach_cgroup_programs(&mut self, cgroup_path: &str) -> Result<()>`
Performs real cgroup program attachment (requires privileges).

#### `attach_xdp_program(&mut self, interface: &str) -> Result<()>`
Performs real XDP program attachment (requires privileges).

#### `simulate_cgroup_attachment(&mut self, pid: u32) -> Result<()>`
Simulates cgroup program attachment for testing without privileges.

#### `simulate_xdp_attachment(&mut self, interface: &str) -> Result<()>`
Simulates XDP program attachment for testing without privileges.

#### `detach_all(&mut self) -> Result<()>`
Detaches all attached programs.

#### `has_attachments(&self) -> bool`
Returns true if any programs are currently attached.

### Legacy Functions (for backward compatibility)

#### `load_ebpf_programs(pid: u32, config: Config) -> Result<()>`
Legacy function that loads and attaches cgroup programs.

#### `load_xdp_program(interface: &str) -> Result<()>`
Legacy function that loads and attaches XDP programs.

## Testing

### Unit Tests

Run the standard unit tests:

```bash
cargo test
```

### Testing with Privileges

To test real eBPF operations, run as root:

```bash
sudo cargo test
```

The tests automatically detect privilege level:
- **Privileged**: Tests real kernel attachment operations
- **Unprivileged**: Tests simulation and verification functions

### Container Integration Tests

For full integration testing with proper isolation:

```bash
# Build the test container
./test_container.sh build

# Run quick validation tests
./test_container.sh test

# Run comprehensive test suite
./test_container.sh test-full

# Interactive debugging session
./test_container.sh interactive

# Run specific commands
./test_container.sh run "cargo test test_full_privileged_lifecycle"
```

### Test Categories

1. **Basic Functionality Tests**
   - Program loading and bytecode verification
   - Program type conversion and validation
   - API compatibility and error handling

2. **Privilege Detection Tests**
   - Root privilege detection
   - Graceful degradation to simulation mode
   - Error handling for insufficient privileges

3. **Attachment Tests**
   - Real attachment operations (when privileged)
   - Simulation mode (when unprivileged)
   - State management and cleanup

4. **Integration Tests**
   - Full lifecycle testing in containers
   - Cross-platform compatibility
   - Performance and reliability

## Container Environment

The included Docker setup provides a complete testing environment:

### Container Features

- **Full privileged access** for real eBPF operations
- **Complete development environment** with Rust, bpf-linker, and dependencies
- **Kernel filesystem access** including BPF and cgroup filesystems
- **Network namespace access** for XDP testing
- **Comprehensive logging** and debugging tools

### Container Scripts

- `run_tests.sh`: Complete test suite with environment setup
- `quick_test.sh`: Fast validation tests
- `debug.sh`: Interactive debugging environment

### Security Considerations

The container runs with extensive privileges required for eBPF operations:
- `--privileged`: Full container privileges
- `--cap-add=ALL`: All Linux capabilities
- Filesystem access to `/sys`, `/proc`, `/dev`
- Host PID and network namespaces

**⚠️ Warning**: Only use the privileged container in secure, isolated environments.

## Program Structure

### eBPF Programs

The crate includes three eBPF programs:

1. **cgroup-skb-egress**: Filters outbound network traffic at the cgroup level
2. **cgroup-skb-ingress**: Filters inbound network traffic at the cgroup level
3. **xdp**: High-performance packet filtering at the network driver level

### Build Process

eBPF programs are compiled during build using `aya-build`:

```rust
// build.rs
use aya_build::{Toolchain, build_ebpf};

// Builds programs and embeds them as bytecode
build_ebpf(programs, Toolchain::default())?;
```

Programs are embedded as aligned bytecode:

```rust
// Embedded in lib.rs
let ebpf_egress = Ebpf::load(include_bytes_aligned!(concat!(
    env!("OUT_DIR"),
    "/cgroup-skb-egress"
)))?;
```

## Dependencies

### Runtime Dependencies

- `aya`: eBPF framework for program loading and attachment
- `anyhow`: Error handling
- `serde`: Configuration serialization
- `thiserror`: Error type definitions
- `libc`: System calls for privilege detection

### Build Dependencies

- `aya-build`: eBPF program compilation
- `cargo_metadata`: Workspace metadata
- `bpf-linker`: eBPF linking (external tool)

### Development Dependencies

- `testcontainers`: Container-based testing
- `tokio`: Async runtime for tests

## Configuration

### Environment Variables

- `RUST_BACKTRACE=1`: Enable backtraces for debugging
- `RUST_LOG=debug`: Enable debug logging

### Build Configuration

The crate uses the workspace-wide Rust nightly toolchain and requires:
- `bpf-linker` for eBPF program compilation
- Linux kernel headers for eBPF development

## Troubleshooting

### Common Issues

1. **"Permission denied" errors**
   - Solution: Run as root or with appropriate capabilities
   - Alternative: Tests will automatically use simulation mode

2. **"bpf-linker not found"**
   - Solution: Install with `cargo install bpf-linker`
   - Requires nightly Rust toolchain

3. **"BPF filesystem not available"**
   - Solution: Mount BPF filesystem: `mount -t bpf bpf /sys/fs/bpf`
   - Or run tests in the provided container

4. **"Cgroup v2 not available"**
   - Solution: Enable cgroup v2 or mount it: `mount -t cgroup2 cgroup2 /sys/fs/cgroup/unified`
   - Container environment handles this automatically

### Debugging

Enable verbose logging:

```bash
RUST_LOG=debug cargo test -- --nocapture
```

Run specific tests:

```bash
cargo test test_privilege_detection -- --exact --nocapture
```

Use the interactive container for debugging:

```bash
./test_container.sh interactive
```

## Performance Considerations

- **Program loading**: eBPF programs are loaded once and reused
- **Attachment overhead**: Real attachments have kernel overhead; simulations are fast
- **Memory usage**: Programs are embedded in the binary (minimal runtime overhead)
- **Privilege detection**: Cached after first check

## Security Notes

- **Privilege escalation**: The crate detects but does not request privileges
- **Capability management**: Currently checks for root; could be extended to check specific capabilities
- **Container security**: Test containers run with extensive privileges for eBPF operations
- **Error handling**: Sensitive operations fail safely without exposing system details

## Contributing

### Code Style

- Follow Rust standard formatting (`rustfmt`)
- Add comprehensive tests for new features
- Update documentation for API changes
- Test both privileged and unprivileged modes

### Testing Requirements

- All tests must pass in both privileged and unprivileged modes
- Container tests must pass with the provided Docker setup
- New features require corresponding integration tests

## License

This crate is part of the Ash project. See the workspace license for details.

## Changelog

### v0.1.0

- Initial implementation with privilege-aware eBPF operations
- Support for cgroup-skb and XDP programs
- Comprehensive testing framework with container integration
- Simplified API with automatic privilege detection
- Legacy compatibility layer