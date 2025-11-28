# Cgroup Manager Documentation

This document describes the `CgroupManager` implementation for managing Linux cgroups in the ash server.

## Overview

The `CgroupManager` provides a high-level interface for creating, managing, and cleaning up cgroups for SSH sessions. It integrates with the `auth` crate's configuration system to apply resource limits based on user roles.

## Architecture

### CgroupManager Structure

```rust
pub struct CgroupManager {
    config: GlobalConfig,
    active_cgroups: Arc<Mutex<HashMap<String, Cgroup>>>,
}
```

- **config**: Global cgroup configuration including base path, session prefix, and default limits
- **active_cgroups**: Thread-safe map of session IDs to their corresponding cgroups

## Features

### 1. Session-Based Cgroup Creation

Creates isolated cgroups for each SSH session with role-specific resource limits.

```rust
let manager = CgroupManager::new(global_config);
let cgroup_name = manager.create_session_cgroup(
    "user123_1234567890",
    &role_config
)?;
```

**Session naming format**: `{session_prefix}.{session_id}`
- Example: `sshv2.session.user123_1234567890`

### 2. Resource Limit Merging

Automatically merges role-specific limits with default limits:
- Role limits take precedence
- Default limits fill in missing values
- Ensures consistent resource management

### 3. Process Assignment

Add processes to session cgroups:

```rust
manager.add_process_to_session("session_id", pid)?;
```

### 4. Cleanup and Lifecycle

Automatic cleanup on drop or explicit cleanup:

```rust
// Remove specific session
manager.remove_session_cgroup("session_id")?;

// Clean up all sessions
manager.cleanup_all()?;
```

## Supported Resource Controllers

### CPU Controller

Configures CPU resource allocation:

- **weight**: CPU shares (1-10000, default 100)
- **max**: Bandwidth limit as "quota period" (e.g., "100000 100000")
- **cpus**: CPU core affinity (cpuset)
- **mems**: NUMA memory node affinity

**Example**:
```yaml
cpu:
  weight: 500
  max: "100000 100000"  # 100% of 1 core
  cpus: "0-3"           # Cores 0 through 3
```

### Memory Controller

Configures memory limits using `Quantity` type:

- **max**: Hard memory limit (triggers OOM if exceeded)
- **high**: Soft limit (best-effort throttling)
- **swap_max**: Swap space limit
- **oom_kill_disable**: Whether to disable OOM killer

**Example**:
```yaml
memory:
  max: 8G        # 8 gigabytes
  high: 4G       # Start throttling at 4GB
  swap_max: 2Gi  # 2 gibibytes of swap
  oom_kill_disable: false
```

**Quantity Types Supported**:
- Decimal: K, M, G, T (powers of 10)
- Binary: Ki, Mi, Gi, Ti (powers of 2)

### I/O Controller

Configures block I/O limits:

- **weight**: I/O priority (1-10000, default 100)
- **device_limits**: Per-device throughput and IOPS limits

**Example**:
```yaml
io:
  weight: 500
  device_limits:
    - device: "8:0"    # /dev/sda
      rbps: 100M       # Read: 100 MB/s
      wbps: 50M        # Write: 50 MB/s
      riops: 1000      # Read: 1000 IOPS
      wiops: 500       # Write: 500 IOPS
```

**Note**: Per-device I/O limits may require direct cgroup file writes depending on cgroups-rs version.

### PID Controller

Limits the number of processes:

- **max**: Maximum number of processes/threads

**Example**:
```yaml
pids:
  max: 100
```

## API Reference

### Core Methods

#### `new(config: GlobalConfig) -> Self`
Creates a new CgroupManager with the given configuration.

#### `create_session_cgroup(session_id: &str, role_config: &RoleCgroupConfig) -> Result<String, Error>`
Creates a cgroup for a session with merged resource limits.

**Returns**: The full cgroup name

**Errors**:
- `Error::CgroupFs`: Cgroup creation failed
- `Error::CgroupOperation`: Resource limit conversion failed

#### `add_process_to_session(session_id: &str, pid: u64) -> Result<(), Error>`
Adds a process to an existing session's cgroup.

**Errors**:
- `Error::CgroupNotFound`: Session doesn't exist
- `Error::CgroupFs`: Failed to add process

#### `remove_session_cgroup(session_id: &str) -> Result<(), Error>`
Removes and cleans up a session's cgroup. Processes are automatically moved to parent cgroup.

#### `get_session_stats(session_id: &str) -> Result<CgroupStats, Error>`
Retrieves resource usage statistics for a session.

**Returns**: `CgroupStats` containing:
- `memory_usage`: Current memory usage in bytes
- `memory_limit`: Memory limit in bytes
- `cpu_usage`: CPU usage in microseconds
- `nr_processes`: Number of processes in cgroup

**Note**: Currently returns placeholder values. Requires implementation of direct cgroup file reading.

#### `list_active_sessions() -> Vec<String>`
Returns a list of all active session IDs.

#### `cleanup_all() -> Result<(), Error>`
Removes all active cgroups. Useful for graceful shutdown.

## Usage Example

### Complete Workflow

```rust
use auth::{GlobalConfig, RoleCgroupConfig, CgroupLimits, MemoryLimits, Quantity};
use server::cgroup::CgroupManager;

// Initialize manager
let config = GlobalConfig {
    base_path: PathBuf::from("/sys/fs/cgroup"),
    session_prefix: "sshv2.session".to_string(),
    use_v2: true,
    default_limits: CgroupLimits {
        memory: Some(MemoryLimits {
            max: Some(Quantity::from_str("4G").unwrap()),
            high: None,
            swap_max: None,
            oom_kill_disable: false,
        }),
        pids: Some(PidsLimits { max: 100 }),
        ..Default::default()
    },
};

let manager = CgroupManager::new(config);

// Create session cgroup
let session_id = "alice_1234567890";
let cgroup_name = manager.create_session_cgroup(session_id, &role_config)?;

// Add SSH process to cgroup
manager.add_process_to_session(session_id, ssh_pid)?;

// Monitor resources
let stats = manager.get_session_stats(session_id)?;
println!("Memory usage: {} bytes", stats.memory_usage);

// Cleanup on session end
manager.remove_session_cgroup(session_id)?;
```

## Error Handling

### Error Types

- **`Error::CgroupFs`**: Underlying cgroups-rs filesystem error
- **`Error::CgroupNotFound`**: Session ID doesn't exist in active sessions
- **`Error::CgroupOperation`**: Operation failed (e.g., Quantity conversion)

### Best Practices

1. **Check session exists** before adding processes
2. **Handle cleanup failures** gracefully (sessions may already be removed)
3. **Monitor statistics** periodically for resource tracking
4. **Use Drop implementation** for automatic cleanup on panic

## Thread Safety

The `CgroupManager` is thread-safe:
- Uses `Arc<Mutex<>>` for shared state
- Safe to clone and use across threads
- Cleanup on drop ensures no resource leaks

## Cgroup V2 vs V1

The implementation uses `hierarchies::auto()` which automatically detects the cgroup version:

- **V2 (unified hierarchy)**: Preferred, single hierarchy for all controllers
- **V1 (legacy)**: Multiple hierarchies, one per controller

Most modern Linux distributions default to cgroup v2.

## Permissions

Creating and managing cgroups typically requires:
- Root privileges, OR
- Delegated cgroup permissions via systemd, OR
- User namespace with cgroup namespace

Ensure the server process has appropriate permissions.

## Limitations

1. **Device I/O limits**: May require direct file writes for full functionality
2. **Statistics retrieval**: Currently placeholder, needs implementation
3. **OOM killer control**: May not be fully exposed by cgroups-rs
4. **Cgroup v1 compatibility**: Some features may differ between v1/v2

## Future Enhancements

- [ ] Implement direct cgroup file reading for statistics
- [ ] Add device I/O limit support via file writes
- [ ] Support for additional controllers (rdma, hugetlb)
- [ ] Cgroup namespace isolation
- [ ] Real-time resource monitoring and alerts
- [ ] Historical resource usage tracking
- [ ] Dynamic limit adjustment for running sessions

## Testing

Tests are included for:
- Limit merging logic
- Session name generation
- Configuration structure

**Note**: Actual cgroup creation tests require elevated permissions and are not run in standard test environments.

## References

- [Linux Cgroups Documentation](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)
- [cgroups-rs Documentation](https://docs.rs/cgroups-rs/)
- [Quantity Type Documentation](../auth/QUANTITY_TYPES.md)