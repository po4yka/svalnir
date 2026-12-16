use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt as _;

use super::native::{self, Responsibility, ResponsibilitySymbols, Wait};
use svalnir_core::process::Pid;

#[derive(Debug)]
pub struct TestChild {
    pid: Pid,
    reaped: bool,
    _pipes: native::Started,
}

impl TestChild {
    pub fn spawn(entry: &str, variable: &str, ignore_term: bool) -> io::Result<Self> {
        let program = std::env::current_exe()?;
        let mut argv = Vec::new();
        if ignore_term {
            argv.extend([
                CString::new("/bin/sh")?,
                CString::new("-c")?,
                CString::new("trap '' TERM; exec \"$0\" \"$@\"")?,
            ]);
        }
        argv.extend([
            CString::new(program.as_os_str().as_bytes())?,
            CString::new("--ignored")?,
            CString::new("--exact")?,
            CString::new(entry)?,
        ]);
        let environment = [CString::new(format!("{variable}=1"))?];
        let responsibility = Responsibility::resolve(&ResponsibilitySymbols::default())
            .ok_or_else(|| io::Error::other("responsibility API unavailable"))?;
        let started = native::spawn_suspended(responsibility, &argv[0], &argv, &environment, c"/")
            .map_err(|_| io::Error::other("cannot start test child"))?;
        let child = Self {
            pid: Pid::new(started.pid).map_err(|_| io::Error::other("invalid child PID"))?,
            reaped: false,
            _pipes: started,
        };
        let pid = child.pid.get();
        if responsibility.responsible_for(pid) != Some(pid) || !native::signal(pid, libc::SIGCONT) {
            return Err(io::Error::other("cannot isolate test child"));
        }
        Ok(child)
    }

    pub const fn pid(&self) -> Pid {
        self.pid
    }

    pub fn has_exited(&mut self) -> io::Result<bool> {
        if !self.reaped {
            self.reaped = match native::try_wait(self.pid.get()) {
                Wait::Running => false,
                Wait::Ended(_) => true,
                Wait::Failed => return Err(io::Error::last_os_error()),
            };
        }
        Ok(self.reaped)
    }
}

impl Drop for TestChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _sent = native::signal(self.pid.get(), libc::SIGKILL);
            native::wait_blocking(self.pid.get());
        }
    }
}
