//! What happens to the hash chain when several threads write audit events?
//!
//! ```sh
//! cargo run -p audit-log --features tests --example concurrent_chain
//! ```
//!
//! Prints how many entries reached the file out of `chain_index` order, and
//! the path of the file to feed to `ash-log-verify` (the key is 32 times `k`).

use std::thread;

fn main() {
    const THREADS: usize = 8;
    const EACH: usize = 500;

    audit_log::init(&Default::default()).unwrap();
    let path = audit_log::path_for_tests();
    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            thread::spawn(move || {
                for n in 0..EACH {
                    audit_log::audit!(
                        MethodInvocation,
                        Success,
                        principal = format!("thread-{t}"),
                        method = "example";
                        n = n
                    )
                    .unwrap();
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    let log = audit_log::read_for_tests();
    let indexes: Vec<u64> = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v.get("metadata")?.get("chain_index")?.as_u64())
        .collect();
    let out_of_order = indexes.windows(2).filter(|w| w[1] != w[0] + 1).count();
    println!("{} entries, {out_of_order} out of order", indexes.len());
    println!("{}", path.display());
}
