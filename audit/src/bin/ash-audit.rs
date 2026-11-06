//! `ash-audit verify <log>`: checks the hash chain of an ASH audit log,
//! including its rotated archives (`<log>.<seq>`).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "verify" => match audit::verify(path) {
            Ok((seq, hash)) => {
                println!("ok: chain verified up to record {seq}\nlast hash: {hash}");
                println!("Keep the last hash somewhere else to detect later truncation.");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("FAILED: {err}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: ash-audit verify <audit.jsonl>");
            ExitCode::from(2)
        }
    }
}
