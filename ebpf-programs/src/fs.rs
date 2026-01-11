#![no_std]
#![no_main]

mod vmlinux;

use vmlinux::file;

use aya_ebpf::{
    bindings::path,
    helpers::r#gen::{bpf_d_path, bpf_get_current_cgroup_id},
    macros::{lsm, map},
    maps::HashMap,
    programs::LsmContext,
};

#[lsm(hook = "file_open")]
fn file_open(ctx: LsmContext) -> i32 {
    match unsafe { try_file_open(ctx) } {
        Ok(_) => 0,
        Err(ret) => ret,
    }
}

unsafe fn try_file_open(ctx: LsmContext) -> Result<(), i32> {
    let cid = unsafe { bpf_get_current_cgroup_id() };
    let file = unsafe { ctx.arg::<*const file>(0) };
    let path = [0; 256];
    unsafe { file_path(file, &mut path)? };
    Ok(())
}

unsafe fn file_path(file: *const file, buf: &mut [u8]) -> Result<(), i64> {
    if file.is_null() {
        return Err(-1);
    }
    let path = unsafe { (*file).__bindgen_anon_1.f_path };
    let res = unsafe {
        bpf_d_path(
            &path as *const path,
            buf.as_mut_ptr() as *mut i8,
            buf.len() as u32,
        )
    };
    if res != 0 {
        return Err(res);
    }

    Ok(())
}
