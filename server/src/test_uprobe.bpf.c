#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/ptrace.h>

// Map to store command execution events
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// Event structure
struct exec_event {
    __u32 pid;
    __u32 tgid;
    char comm[16];
    char filename[256];
};

// Uprobe on execve system call
SEC("uprobe/sys_execve")
int trace_execve(struct pt_regs *ctx) {
    struct exec_event *event;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid & 0xffffffff;
    __u32 tgid = pid_tgid >> 32;
    
    // Reserve space in ring buffer
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    
    // Fill event data
    event->pid = pid;
    event->tgid = tgid;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    
    // Get filename from first argument
    char *filename = (char *)PT_REGS_PARM1(ctx);
    bpf_probe_read_user_str(&event->filename, sizeof(event->filename), filename);
    
    // Submit event
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char _license[] SEC("license") = "GPL";