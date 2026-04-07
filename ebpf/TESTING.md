# eBPF Crate Testing Documentation

## Overview

Comprehensive tests have been added to the `ebpf` crate to validate eBPF program loading, attachment, filtering operations, and configuration handling.

## Test Structure

### 1. Unit Tests (`src/lib.rs`)

Located in the `#[cfg(test)]` module at the bottom of `src/lib.rs`, these tests validate core eBPF operations:

#### Load/Unload Tests
- **`test_network_filter_load`** - Tests XDP program loading
- **`test_network_filter_load_and_unload`** - Tests complete load/unload cycle
- **`test_cgroup_skb_ingress_load`** - Tests cgroup ingress program loading
- **`test_cgroup_skb_egress_load`** - Tests cgroup egress program loading

#### Attachment Tests
- **`test_network_filter_attach_detach`** - Tests XDP attachment to network interfaces
- **`test_cgroup_skb_attach_detach`** - Tests cgroup program attachment to process cgroups

#### IPv4 Blocking Tests
- **`test_network_filter_block_ipv4`** - Tests IPv4 ingress blocking rules
- **`test_network_filter_block_ipv4_out`** - Tests IPv4 egress blocking rules
- **`test_network_filter_multiple_rules`** - Tests adding/removing multiple IPv4 rules

#### IPv6 Blocking Tests
- **`test_network_filter_block_ipv6`** - Tests IPv6 ingress blocking with add/remove

#### Lifecycle Tests
- **`test_full_lifecycle_xdp`** - Tests complete XDP program lifecycle from load to unload

#### API Tests
- **`test_cgroup_id_api`** - Tests CgroupID creation, comparison, and path generation
- **`test_error_display`** - Tests error message formatting

### 2. Integration Tests (`tests/ebpf_operations.rs`)

Comprehensive integration tests that require root privileges and compiled eBPF bytecode:

#### Program Lifecycle
- **`test_xdp_program_load_unload_cycle`** - Full XDP lifecycle
- **`test_cgroup_ingress_load_unload`** - Cgroup ingress lifecycle
- **`test_cgroup_egress_load_unload`** - Cgroup egress lifecycle

#### Network Interface Operations
- **`test_xdp_attach_to_loopback`** - XDP attachment to loopback interface
- **`test_xdp_multiple_interfaces`** - XDP attachment to multiple interfaces

#### IPv4 Filtering
- **`test_ipv4_ingress_blocking`** - Block incoming IPv4 traffic with specific port ranges
- **`test_ipv4_egress_blocking`** - Block outgoing IPv4 traffic (e.g., DNS to 8.8.8.8)
- **`test_multiple_ipv4_rules`** - Add/remove multiple IPv4 blocking rules
- **`test_port_range_variations`** - Test various port range configurations

#### IPv6 Filtering
- **`test_ipv6_ingress_blocking`** - Block incoming IPv6 traffic (e.g., ::1)
- **`test_ipv6_egress_blocking`** - Block outgoing IPv6 traffic (e.g., Google DNS)
- **`test_ipv4_and_ipv6_mixed`** - Test mixed IPv4/IPv6 rules

#### Cgroup Operations
- **`test_cgroup_ingress_attach_to_current_process`** - Attach ingress filter to current process cgroup
- **`test_cgroup_egress_attach_to_current_process`** - Attach egress filter to current process cgroup

#### Advanced Tests
- **`test_full_xdp_lifecycle`** - Complete workflow: load, attach, add rules, remove rules, detach, unload
- **`test_stress_add_remove_rules`** - Rapidly add/remove 100+ rules
- **`test_bidirectional_blocking`** - Test ingress + egress blocking simultaneously

### 3. Configuration Tests (`src/config.rs`)

Located in the `#[cfg(test)]` module in `src/config.rs`:

#### PortRange Tests
- **`test_port_range_one`** - Single port representation
- **`test_port_range_range`** - Port range (e.g., 80-443)
- **`test_port_range_all`** - Wildcard port (*)
- **`test_port_range_equality`** - Equality and inequality comparisons

#### Serialization Tests
- **`test_port_range_serialize_one`** - Serialize single port to JSON
- **`test_port_range_serialize_range`** - Serialize port range to JSON
- **`test_port_range_serialize_all`** - Serialize wildcard to JSON

#### Deserialization Tests
- **`test_port_range_deserialize_one`** - Parse single port from JSON
- **`test_port_range_deserialize_range`** - Parse port range from JSON
- **`test_port_range_deserialize_all`** - Parse wildcard from JSON
- **`test_port_range_deserialize_with_whitespace`** - Handle whitespace in input
- **`test_port_range_deserialize_invalid`** - Reject invalid inputs

#### Round-trip Tests
- **`test_port_range_roundtrip`** - Serialize then deserialize various port ranges
- **`test_port_range_edge_cases`** - Test boundary values (0, 65535)

#### AllowList Tests
- **`test_allow_list_empty`** - Empty allow list
- **`test_allow_list_with_items`** - Allow list with items
- **`test_allow_list_serialize`** - Serialize to JSON
- **`test_allow_list_deserialize`** - Deserialize from JSON
- **`test_allow_list_clone`** - Clone functionality
- **`test_allow_list_equality`** - Equality comparisons

### 4. Container Integration Tests (`tests/container_integration.rs`)

Docker-based tests for isolated testing environments (existing tests):
- Cgroup eBPF testing in containers
- XDP testing with virtual interfaces
- Build system validation
- Environment setup verification

## Running Tests

### Prerequisites

1. **For Unit/Config Tests**: No special requirements
2. **For Integration Tests**: 
   - Root privileges or CAP_BPF/CAP_NET_ADMIN capabilities
   - Compiled eBPF bytecode
   - Linux kernel 5.0+ with eBPF support
3. **For Container Tests**: Docker installed and running

### Commands

#### Run Config Tests Only (No Root Required)
```bash
cargo test --package ebpf --lib config::
```

#### Run All Library Tests (Requires Root)
```bash
# First, build the eBPF programs
cargo build --package ebpf

# Then run tests with root privileges
sudo -E cargo test --package ebpf --lib -- --ignored --test-threads=1
```

#### Run Integration Tests (Requires Root)
```bash
# Build first
cargo build --package ebpf

# Run integration tests
sudo -E cargo test --package ebpf --test ebpf_operations -- --ignored --test-threads=1
```

#### Run Container Tests (Requires Docker)
```bash
cargo test --package ebpf --test container_integration -- --ignored
```

#### Run All Tests
```bash
# Build
cargo build --package ebpf

# Run all with root
sudo -E cargo test --package ebpf -- --ignored --test-threads=1
```

## Test Coverage

### What's Tested

✅ **eBPF Program Loading**: XDP, cgroup ingress, cgroup egress  
✅ **eBPF Program Unloading**: Clean teardown of all program types  
✅ **Network Interface Attachment**: XDP to loopback and other interfaces  
✅ **Cgroup Attachment**: Ingress/egress filters to process cgroups  
✅ **IPv4 Blocking Rules**: Ingress and egress filtering  
✅ **IPv6 Blocking Rules**: Ingress and egress filtering  
✅ **Port Range Filtering**: Single ports, ranges, and wildcards  
✅ **Multiple Rules**: Adding and removing multiple blocking rules  
✅ **Rule Lifecycle**: Add, query, remove operations  
✅ **Configuration Parsing**: Port ranges, allow lists, serialization  
✅ **Error Handling**: Custom error types and messages  

### What's Not Tested (Future Work)

⚠️ **Actual Packet Filtering**: Tests don't send real network traffic to verify blocking  
⚠️ **Performance**: No benchmarks for rule insertion/removal speed  
⚠️ **Concurrency**: No tests for concurrent rule modifications  
⚠️ **Memory Leaks**: No tests for proper resource cleanup under stress  
⚠️ **Map Capacity**: No tests for maximum number of rules  

## Test Design Principles

1. **Isolation**: Each test is independent and cleans up after itself
2. **Graceful Degradation**: Tests that require privileges print warnings instead of panicking
3. **Clear Output**: Each test prints its progress and results
4. **Sequential Execution**: Use `--test-threads=1` to avoid resource conflicts
5. **Ignore by Default**: Integration tests are marked `#[ignore]` to avoid accidental runs without privileges

## Troubleshooting

### "Permission denied" errors
→ Run tests with `sudo -E` to preserve environment variables

### "eBPF bytecode not found" errors
→ Run `cargo build --package ebpf` first to compile eBPF programs

### "Program not found" errors
→ Check that `ebpf/programs/` contains the eBPF source and `build.rs` ran successfully

### Tests hang
→ Use `--test-threads=1` to run tests sequentially

### Docker tests fail
→ Ensure Docker daemon is running: `docker ps`

## CI/CD Integration

For continuous integration, use container-based tests as they don't require root on the host:

```bash
cargo test --package ebpf --test container_integration -- --ignored
```

For local development with root access:

```bash
cargo build --package ebpf && \
sudo -E cargo test --package ebpf -- --ignored --test-threads=1
```

## Test Maintenance

When adding new eBPF functionality:

1. Add unit tests to `src/lib.rs` for API-level testing
2. Add integration tests to `tests/ebpf_operations.rs` for real eBPF operations
3. Mark integration tests with `#[ignore]` and document requirements
4. Update this documentation with new test descriptions

## Performance

- **Config tests**: < 1 second
- **Integration tests**: 10-30 seconds (requires root and eBPF compilation)
- **Container tests**: 60-120 seconds (requires Docker)

Total test suite runtime: ~2-3 minutes with all tests enabled