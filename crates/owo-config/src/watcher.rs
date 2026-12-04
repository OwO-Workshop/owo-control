use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use crate::effective::LkgConfigStore;
use crate::error::ConfigError;
use crate::fs_sec::ensure_secure_dir;

const STOP_USER_IDENT: usize = 1;
const DEBOUNCE_NS: libc::c_long = 2_000_000; // 2 ms trailing debounce

/// Event-driven macOS `kqueue` directory watcher running on `QOS_CLASS_UTILITY` (Efficiency cores).
///
/// Opens the watched directory with `O_EVTONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
/// coalesces rapid bursts with a `2 ms` trailing debounce, and invokes `LkgConfigStore::reload()`
/// (with `(ino, mtime, blake3)` echo suppression).
pub struct ConfigWatcher {
    kq: Arc<OwnedFd>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ConfigWatcher {
    /// Starts watching `store.store().dir()` on a dedicated `QOS_CLASS_UTILITY` thread.
    ///
    /// `on_change` is invoked whenever a real (non-echo) configuration or policy change is reloaded.
    pub fn start<F>(store: LkgConfigStore, on_change: F) -> Result<Self, ConfigError>
    where
        F: Fn() + Send + 'static,
    {
        let dir = store.store().dir();
        ensure_secure_dir(dir)?;
        let dir_fd = open_watch_dir(dir)?;

        // SAFETY: `kqueue()` takes no pointers and returns a valid fd or -1.
        let raw_kq = unsafe { libc::kqueue() };
        if raw_kq < 0 {
            return Err(ConfigError::Watcher(format!(
                "kqueue() failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `raw_kq` is newly created and owned here.
        let kq = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_kq) });

        // Register EVFILT_VNODE on the directory FD + EVFILT_USER for clean shutdown.
        let changes = [
            libc::kevent {
                ident: dir_fd.as_raw_fd() as usize,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                fflags: libc::NOTE_WRITE
                    | libc::NOTE_RENAME
                    | libc::NOTE_DELETE
                    | libc::NOTE_EXTEND
                    | libc::NOTE_ATTRIB,
                data: 0,
                udata: std::ptr::null_mut(),
            },
            libc::kevent {
                ident: STOP_USER_IDENT,
                filter: libc::EVFILT_USER,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            },
        ];

        // SAFETY: `changes` is a valid stack array of 2 kevents and `kq` is valid.
        let reg_rc = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                changes.as_ptr(),
                changes.len() as libc::c_int,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if reg_rc < 0 {
            return Err(ConfigError::Watcher(format!(
                "kevent registration failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let kq_thread = Arc::clone(&kq);
        let stop_thread = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("owo-config-kqueue".into())
            .spawn(move || {
                // Schedule watcher on Apple Silicon Efficiency cores (QOS_CLASS_UTILITY).
                // SAFETY: `pthread_set_qos_class_self_np` operates on the current thread only.
                unsafe {
                    libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0);
                }

                // Keep `dir_fd` alive for the full lifetime of the watcher loop.
                let _keep_dir_open = dir_fd;
                let mut events = [zero_kevent(); 8];
                let debounce_ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: DEBOUNCE_NS,
                };

                while !stop_thread.load(Ordering::Acquire) {
                    // Block until a vnode change or shutdown trigger arrives (0% idle CPU).
                    // SAFETY: `events` is a valid mutable buffer; `kq_thread` is valid.
                    let n = unsafe {
                        libc::kevent(
                            kq_thread.as_raw_fd(),
                            std::ptr::null(),
                            0,
                            events.as_mut_ptr(),
                            events.len() as libc::c_int,
                            std::ptr::null(),
                        )
                    };
                    if n <= 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }

                    let mut saw_stop = false;
                    for ev in &events[..(n as usize)] {
                        if ev.filter == libc::EVFILT_USER && ev.ident == STOP_USER_IDENT {
                            saw_stop = true;
                        }
                    }
                    if saw_stop || stop_thread.load(Ordering::Acquire) {
                        break;
                    }

                    // 2 ms trailing debounce: coalesce back-to-back atomic rename/chmod bursts.
                    loop {
                        // SAFETY: `events` and `debounce_ts` are valid stack values.
                        let more = unsafe {
                            libc::kevent(
                                kq_thread.as_raw_fd(),
                                std::ptr::null(),
                                0,
                                events.as_mut_ptr(),
                                events.len() as libc::c_int,
                                &debounce_ts,
                            )
                        };
                        if more <= 0 {
                            break;
                        }
                        for ev in &events[..(more as usize)] {
                            if ev.filter == libc::EVFILT_USER && ev.ident == STOP_USER_IDENT {
                                saw_stop = true;
                            }
                        }
                        if saw_stop {
                            break;
                        }
                    }
                    if saw_stop || stop_thread.load(Ordering::Acquire) {
                        break;
                    }

                    if let Ok(true) = store.reload() {
                        on_change();
                    }
                }
            })
            .map_err(|err| {
                ConfigError::Watcher(format!("failed to spawn watcher thread: {err}"))
            })?;

        Ok(Self {
            kq,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for ConfigWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let wake = libc::kevent {
            ident: STOP_USER_IDENT,
            filter: libc::EVFILT_USER,
            flags: 0,
            fflags: libc::NOTE_TRIGGER,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: `wake` is a valid kevent and `self.kq` is open until after `handle.join()`.
        let _ = unsafe {
            libc::kevent(
                self.kq.as_raw_fd(),
                &wake,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn open_watch_dir(dir: &Path) -> Result<OwnedFd, ConfigError> {
    let c_path =
        CString::new(dir.as_os_str().as_bytes()).map_err(|_| ConfigError::InvalidPath {
            path: dir.display().to_string(),
            reason: "directory path contains NUL byte".into(),
        })?;
    // SAFETY: `c_path` is NUL-terminated; O_EVTONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    // opens a non-symlink directory handle solely for kqueue event notifications.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_EVTONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(ConfigError::SymlinkRefused(dir.to_path_buf()));
        }
        return Err(ConfigError::Io {
            path: dir.to_path_buf(),
            source: err,
        });
    }
    // SAFETY: `raw_fd` is newly opened and owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

const fn zero_kevent() -> libc::kevent {
    libc::kevent {
        ident: 0,
        filter: 0,
        flags: 0,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    }
}
