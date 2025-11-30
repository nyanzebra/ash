# Quantity Type Documentation

This document describes the `Quantity` type implementation for cgroup resource limits in the `auth` crate.

## Overview

The `Quantity` type provides a strongly-typed way to represent memory and I/O limits with automatic parsing and serialization of human-readable size formats (e.g., "4G", "512M", "2Gi").

## Structure

```rust
#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Quantity {
    pub base: isize,
    pub magnitude: i8,
    pub power: i8,
}
```

- `base`: The numeric value (e.g., 4 in "4G")
- `magnitude`: Multiplier base (0 for plain numbers, 1 for units)
- `power`: Exponent for the magnitude (e.g., 9 for gigabytes, 30 for gibibytes)

## Supported Units

### Decimal Units (Powers of 10)

| Unit | Symbol | Value | Power |
|------|--------|-------|-------|
| Bytes | B or none | 1 | 0 |
| Kilobytes | K, KB | 10³ | 3 |
| Megabytes | M, MB | 10⁶ | 6 |
| Gigabytes | G, GB | 10⁹ | 9 |
| Terabytes | T, TB | 10¹² | 12 |

### Binary Units (Powers of 2)

| Unit | Symbol | Value | Power |
|------|--------|-------|-------|
| Kibibytes | Ki, KiB | 2¹⁰ (1,024) | 10 |
| Mebibytes | Mi, MiB | 2²⁰ (1,048,576) | 20 |
| Gibibytes | Gi, GiB | 2³⁰ (1,073,741,824) | 30 |
| Tebibytes | Ti, TiB | 2⁴⁰ (1,099,511,627,776) | 40 |

## Features

### Parsing

Parse quantity strings using `from_str()`:

```rust
use auth::Quantity;

// Parse decimal units
let mem = Quantity::from_str("4G").unwrap();

// Parse binary units
let mem = Quantity::from_str("2Gi").unwrap();

// Plain numbers
let bytes = Quantity::from_str("1024").unwrap();
```

**Features:**
- Case-insensitive (e.g., "4g", "4G", "4GB" all work)
- Whitespace trimming
- Error handling for invalid formats

### Byte Conversion

Convert quantities to actual byte counts:

```rust
let mem = Quantity::from_str("4G").unwrap();
let bytes = mem.to_bytes().unwrap(); // 4,000,000,000

let mem_binary = Quantity::from_str("4Gi").unwrap();
let bytes_binary = mem_binary.to_bytes().unwrap(); // 4,294,967,296
```

### Serialization

The type automatically serializes to human-readable strings:

```rust
use serde_yaml;

let mem = Quantity::from_str("8G").unwrap();
let yaml = serde_yaml::to_string(&mem).unwrap();
// Output: "8G"
```

### Deserialization

Parse from configuration files:

```yaml
memory:
  max: 8G
  high: 4G
  swap_max: 2Gi
```

```rust
use auth::MemoryLimits;
use serde_yaml;

let yaml = r#"
max: 8G
high: 4G
swap_max: 2Gi
oom_kill_disable: false
"#;

let limits: MemoryLimits = serde_yaml::from_str(yaml).unwrap();
// limits.max contains Quantity { base: 8, magnitude: 1, power: 9 }
```

## Usage in Cgroup Configuration

The `Quantity` type is used in the following cgroup structures:

### MemoryLimits

```rust
pub struct MemoryLimits {
    pub max: Option<Quantity>,        // Hard memory limit
    pub high: Option<Quantity>,       // Soft limit (best-effort)
    pub swap_max: Option<Quantity>,   // Memory + swap limit
    pub oom_kill_disable: bool,
}
```

### IoDeviceLimit

```rust
pub struct IoDeviceLimit {
    pub device: String,
    pub rbps: Option<Quantity>,       // Read bytes per second
    pub wbps: Option<Quantity>,       // Write bytes per second
    pub riops: Option<u64>,           // Read IOPS
    pub wiops: Option<u64>,           // Write IOPS
}
```

## Example Configuration

### YAML Configuration

```yaml
cgroup:
  base_path: /sys/fs/cgroup
  session_prefix: session
  use_v2: true
  default_limits:
    memory:
      max: 8G
      high: 4G
      swap_max: 2Gi
      oom_kill_disable: false
    io:
      weight: 500
      device_limits:
        - device: "8:0"
          rbps: 100M
          wbps: 50M
          riops: 1000
          wiops: 500
```

### Programmatic Usage

```rust
use auth::{MemoryLimits, Quantity};

let limits = MemoryLimits {
    max: Some(Quantity::from_str("8G").unwrap()),
    high: Some(Quantity::from_str("4G").unwrap()),
    swap_max: Some(Quantity::from_str("2Gi").unwrap()),
    oom_kill_disable: false,
};

// Convert to bytes for system calls
if let Some(max) = limits.max {
    let bytes = max.to_bytes().unwrap();
    // Use bytes for cgroup configuration
}
```

## Error Handling

The `from_str()` method returns a `Result<Quantity, String>`:

```rust
match Quantity::from_str("invalid") {
    Ok(q) => println!("Parsed: {:?}", q),
    Err(e) => eprintln!("Error: {}", e),
}
```

Common errors:
- Empty string
- No numeric value
- Unknown suffix
- Integer overflow

## Testing

The implementation includes comprehensive tests:

- `quantity_parse`: Tests parsing various formats
- `quantity_to_bytes`: Tests byte conversion
- `quantity_display`: Tests string formatting
- `quantity_serde`: Tests serialization/deserialization
- `cgroup_quantity_yaml`: Tests integration with cgroup config

Run tests with:

```bash
cargo test --package auth quantity
```

## Implementation Details

### Why Two Representations?

Decimal (10³, 10⁶, etc.) and binary (2¹⁰, 2²⁰, etc.) units exist because:

1. **Decimal units** (K, M, G, T) are standard SI units and commonly used in storage/networking
2. **Binary units** (Ki, Mi, Gi, Ti) are IEC standard and more accurate for memory sizes

Example:
- 1 GB = 1,000,000,000 bytes (decimal)
- 1 GiB = 1,073,741,824 bytes (binary)

### Performance

The `Quantity` type is:
- **Copy**: No heap allocations
- **Lightweight**: Only 10 bytes (isize + 2 × i8)
- **Fast**: Simple arithmetic operations

## Migration Guide

If you have existing code using `String` for memory/IO limits:

**Before:**
```rust
let limits = MemoryLimits {
    max: Some("8G".to_owned()),
    high: Some("4G".to_owned()),
    swap_max: Some("2Gi".to_owned()),
    oom_kill_disable: false,
};
```

**After:**
```rust
let limits = MemoryLimits {
    max: Some(Quantity::from_str("8G").unwrap()),
    high: Some(Quantity::from_str("4G").unwrap()),
    swap_max: Some(Quantity::from_str("2Gi").unwrap()),
    oom_kill_disable: false,
};
```

YAML configuration remains unchanged and will deserialize automatically.

## Future Enhancements

Potential improvements:
- Support for fractional values (e.g., "1.5G")
- Additional units (petabytes, exabytes)
- Arithmetic operations (add, subtract, multiply)
- Comparison with overflow checking
- Network bandwidth units (Mbps, Gbps)