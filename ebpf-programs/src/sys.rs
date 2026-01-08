#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    helpers::r#gen::bpf_get_current_cgroup_id,
    macros::{lsm, map, tracepoint},
    maps::{HashMap, RingBuf},
    programs::{LsmContext, TracePointContext},
};

#[map]
static CGROUPS: HashMap<u64, ()> = HashMap::with_max_entries(1024, 0);

#[map]
static SYSCALLS: HashMap<u64, [bool; 1024]> = HashMap::with_max_entries(1024, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[repr(C)]
struct Event {
    pid: u32,
    cid: u64,
    syscall_id: usize,
    name: [u8; 16],
}

#[tracepoint]
fn syscall_enter(ctx: TracePointContext) -> i32 {
    
}

#[lsm]
fn syscall_security(ctx: LsmContext) -> i32 {
    let cid = unsafe { bpf_get_current_cgroup_id() };
    let comm = match ctx.command() {
        Ok(name) => name,
        Err(err) => {
            return err as i32;
        }
    };
    if try_syscall(syscall_id, cid) {
        0
    } else {
        if let Some(mut event) = EVENTS.reserve::<Event>(0) {
            event.cid = cid;
            event.syscall_id = syscall_id;
            event.pid = ctx.pid();
            event.name = comm;
            event.submit(0);
        }
        return -1;
    }
}

fn try_syscall(syscall_id: usize, cid: u64) -> bool {
    unsafe { CGROUPS.get(&cid) }.map_or(true, |_| is_syscall_allowed(syscall_id, cid))
}

fn is_syscall_allowed(syscall_id: usize, cid: u64) -> bool {
    unsafe { SYSCALLS.get(&cid) }
        .and_then(|syscall_array| syscall_array.get(syscall_id).copied())
        .unwrap_or(false)
}
