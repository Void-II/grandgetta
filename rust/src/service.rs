//! Windows Service host for the panel (`grandgetta service`).
//!
//! A plain console exe cannot be started by the Windows Service
//! Control Manager (error 1053), so on Windows this speaks the SCM
//! protocol directly over advapi32 FFI — still zero dependencies.
//! `install-windows.ps1` registers it with `sc.exe create` pointing
//! at `grandgetta.exe service --bind … --port … --root …`.
//!
//! Run by hand (not by SCM) it falls back to serving in the
//! foreground, exactly like `grandgetta serve`, so the same command
//! works for a quick manual test on Windows Server.
//!
//! On non-Windows the command exists but reports it is Windows-only;
//! Linux uses systemd / user mode instead (see install.sh).

use std::path::PathBuf;

pub type ServeFn = fn(&str, u16, PathBuf) -> std::io::Result<()>;

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}

pub fn run(args: &[String], serve: ServeFn) -> i32 {
    let port: u16 = match arg(args, "--port").map(|v| v.parse()) {
        Some(Ok(p)) => p,
        Some(Err(_)) => {
            eprintln!("usage: grandgetta service [--bind IP] [--port 8787] [--root DIR]");
            return 2;
        }
        None => 8787,
    };
    let bind = arg(args, "--bind").unwrap_or("127.0.0.1").to_string();
    let root = PathBuf::from(arg(args, "--root").unwrap_or("ui"));
    imp::run(bind, port, root, serve)
}

#[cfg(not(windows))]
mod imp {
    use super::{PathBuf, ServeFn};
    pub fn run(_bind: String, _port: u16, _root: PathBuf, _serve: ServeFn) -> i32 {
        eprintln!("grandgetta service is Windows-only; on Linux use systemd or `grandgetta serve`");
        2
    }
}

#[cfg(windows)]
mod imp {
    use super::{PathBuf, ServeFn};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::OnceLock;

    // SCM constants (winsvc.h).
    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
    const SERVICE_STOPPED: u32 = 1;
    const SERVICE_RUNNING: u32 = 4;
    const SERVICE_ACCEPT_STOP: u32 = 0x1;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x4;
    const SERVICE_CONTROL_STOP: u32 = 1;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 5;
    /// StartServiceCtrlDispatcherW fails with this when the process
    /// was not started by the SCM (i.e. run by hand in a console).
    const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;

    #[repr(C)]
    struct ServiceStatus {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
    }

    type ServiceMain = unsafe extern "system" fn(u32, *mut *mut u16);
    type Handler = unsafe extern "system" fn(u32);

    #[repr(C)]
    struct ServiceTableEntryW {
        name: *mut u16,
        proc_: Option<ServiceMain>,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerW(name: *const u16, handler: Option<Handler>) -> isize;
        fn SetServiceStatus(handle: isize, status: *const ServiceStatus) -> i32;
    }

    struct Config {
        bind: String,
        port: u16,
        root: PathBuf,
        serve: ServeFn,
    }
    static CONFIG: OnceLock<Config> = OnceLock::new();
    static STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    unsafe fn report(state: u32) {
        let handle = STATUS_HANDLE.load(Ordering::SeqCst) as isize;
        if handle == 0 {
            return;
        }
        let status = ServiceStatus {
            service_type: SERVICE_WIN32_OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            check_point: 0,
            wait_hint: 0,
        };
        SetServiceStatus(handle, &status);
    }

    unsafe extern "system" fn control_handler(control: u32) {
        if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
            report(SERVICE_STOPPED);
            // The panel holds no unsaved state (settings are written
            // through on each POST), so a clean process exit is the
            // stop; SCM marks the service stopped.
            std::process::exit(0);
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name = wide("Grandgetta");
        let handle = RegisterServiceCtrlHandlerW(name.as_ptr(), Some(control_handler));
        if handle == 0 {
            return;
        }
        STATUS_HANDLE.store(handle as usize, Ordering::SeqCst);
        report(SERVICE_RUNNING);
        if let Some(cfg) = CONFIG.get() {
            // Blocks until SCM stops us (control_handler exits).
            let _ = (cfg.serve)(&cfg.bind, cfg.port, cfg.root.clone());
        }
        report(SERVICE_STOPPED);
    }

    pub fn run(bind: String, port: u16, root: PathBuf, serve: ServeFn) -> i32 {
        let _ = CONFIG.set(Config {
            bind: bind.clone(),
            port,
            root: root.clone(),
            serve,
        });
        let mut name = wide("Grandgetta");
        let table = [
            ServiceTableEntryW {
                name: name.as_mut_ptr(),
                proc_: Some(service_main),
            },
            ServiceTableEntryW {
                name: std::ptr::null_mut(),
                proc_: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok != 0 {
            return 0; // SCM ran us and we stopped cleanly.
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            eprintln!("not started by the Service Control Manager — serving in the foreground (Ctrl+C to stop)");
            return match serve(&bind, port, root) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("service: {e}");
                    1
                }
            };
        }
        eprintln!("service: StartServiceCtrlDispatcher failed: {err}");
        1
    }
}
