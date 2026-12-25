use std::ffi::c_char;
use std::io::Write;
use std::sync::Mutex;

mod quiche;
mod quinn;

#[allow(non_upper_case_globals)]
#[allow(non_camel_case_types)]
#[allow(non_snake_case)]
#[allow(unused)]
#[allow(clippy::all)]
pub(crate) mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use crate::bindings::fd_boot;

pub(crate) struct StdoutWriter {
    lock: Mutex<()>,
}

impl StdoutWriter {
    pub(crate) fn new() -> Self {
        Self {
            lock: Mutex::new(()),
        }
    }
}

impl Write for StdoutWriter {
    fn write(&mut self, buf: &[u8]) -> Result<usize, std::io::Error> {
        let guard = self.lock.lock().unwrap();
        print!("{}", unsafe { std::str::from_utf8_unchecked(buf) });
        drop(guard);
        Ok(buf.len())
    }

    fn flush(&mut self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

static USAGE: &str = r"Usage: ./firedancer-rust-quic-test <command>

Available commands are:

  quiche-fd:       Ping quiche client (BoringSSL) to fd_slow server
  quinn-awslc-fd:  Ping quinn client (rustls aws-lc-rs) to fd_slow server
  quinn-pq-fd:     Ping quinn client (rustls aws-lc-rs post quantum) to fd_slow server
  quinn-ring-fd:   Ping quinn client (rustls ring) to fd_slow server";

fn main() {
    env_logger::init();
    let arg = if let Some(arg) = std::env::args().nth(1) {
        arg
    } else {
        eprintln!("{}", USAGE);
        std::process::exit(1);
    };

    std::env::set_var("FD_LOG_PATH", "");
    std::env::set_var("FD_LOG_LEVEL_LOGFILE", "0");
    std::env::set_var("FD_LOG_LEVEL_STDERR", "0");
    let mut argc = 1;
    let mut argv = vec![b"test\0".as_ptr() as *mut c_char, std::ptr::null_mut()];
    let mut argv_ptr = argv.as_mut_ptr();
    unsafe {
        fd_boot(&mut argc, &mut argv_ptr);
    }

    match arg.as_str() {
        "quiche-fd" => unsafe { crate::quiche::quiche_to_fdslow() },
        "quinn-awslc-fd" => unsafe {
            crate::quinn::quinn_to_fdslow(rustls::crypto::aws_lc_rs::default_provider())
        },
        "quinn-pq-fd" => unsafe { crate::quinn::quinn_to_fdslow(rustls_post_quantum::provider()) },
        "quinn-ring-fd" => unsafe {
            crate::quinn::quinn_to_fdslow(rustls::crypto::ring::default_provider())
        },
        _ => panic!("Unknown arg"),
    }
}
