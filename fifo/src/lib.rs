use std::{
    fs::{File, remove_dir},
    io::{Read, Write},
    path::Path,
};

use rustix::fs::{Mode, OFlags, mkfifoat, open as open_dir, openat};

mod error;
pub use error::{Error, Result};

pub fn open<P>(path: P) -> Result<(Writer, Reader)>
where
    P: AsRef<Path>,
{
    const WRITER: &str = "out.fifo";
    const READER: &str = "in.fifo";

    let fd = open_dir(
        path.as_ref(),
        OFlags::DIRECTORY | OFlags::RDONLY,
        Mode::empty(),
    )?;

    mkfifoat(&fd, WRITER, Mode::RWXU)?;
    mkfifoat(&fd, READER, Mode::RWXU)?;

    let writer = {
        let file_fd = openat(&fd, WRITER, OFlags::RDWR, Mode::empty())?;
        let file = File::from(file_fd);
        Writer(file)
    };
    let reader = {
        let file_fd = openat(&fd, READER, OFlags::RDWR, Mode::empty())?;
        let file = File::from(file_fd);
        Reader(file)
    };

    Ok((writer, reader))
}

pub fn close<P>(path: P) -> Result<()>
where
    P: AsRef<Path>,
{
    remove_dir(path)?;
    Ok(())
}

pub struct Writer(File);

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

pub struct Reader(File);

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}
