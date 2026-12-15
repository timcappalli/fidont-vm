//! 64-byte CTAPHID transport abstraction for Linux `/dev/hidg0` and in-memory tests.

use opensk::api::connection::{RecvStatus, UsbEndpoint};
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub trait HidTransport: Send {
    fn send(&mut self, buf: &[u8; 64], endpoint: UsbEndpoint) -> CtapResult<()>;
    /// Processing reports are expendable when the IN endpoint is busy.
    fn send_processing(&mut self, buf: &[u8; 64]) -> CtapResult<()> {
        self.send(buf, UsbEndpoint::MainHid)
    }
    fn recv(&mut self, buf: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus>;
    fn is_connected(&self) -> bool {
        true
    }
    fn reconnect(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
pub struct SharedHid {
    inner: Arc<Mutex<Box<dyn HidTransport>>>,
}

impl SharedHid {
    pub fn new(transport: impl HidTransport + 'static) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Box::new(transport))),
        }
    }

    pub fn send(&self, buf: &[u8; 64], endpoint: UsbEndpoint) -> CtapResult<()> {
        self.inner.lock().unwrap().send(buf, endpoint)
    }

    pub fn recv(&self, buf: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus> {
        self.inner.lock().unwrap().recv(buf, timeout_ms)
    }

    /// Keep synchronous CBOR work responsive. Only an initial CBOR report
    /// or a continuation can dispatch a CTAP2 operation. The scope joins
    /// before the first response report, even on early return or unwind.
    pub fn with_processing<R>(
        &self,
        packet: &[u8; 64],
        waiting_for_up: &std::sync::atomic::AtomicBool,
        process: impl FnOnce() -> R,
    ) -> R {
        use opensk::ctap::hid::{CtapHid, KeepaliveStatus};
        use std::sync::atomic::Ordering;
        use std::sync::mpsc::{RecvTimeoutError, channel};
        use std::time::Duration;

        if packet[4] >= 0x80
            && (packet[4] != 0x90 || u16::from_be_bytes([packet[5], packet[6]]) > 57)
        {
            return process();
        }
        let cid = packet[..4].try_into().unwrap();
        std::thread::scope(|scope| {
            let (stop, stopped) = channel::<()>();
            scope.spawn(move || {
                let report =
                    CtapHid::<crate::env::PiEnv>::keepalive(cid, KeepaliveStatus::Processing)
                        .next()
                        .unwrap();
                while let Err(RecvTimeoutError::Timeout) =
                    stopped.recv_timeout(Duration::from_millis(30))
                {
                    // OpenSK owns UP_NEEDED and cancellation during touch.
                    // Never queue a stale status behind a blocking HID read.
                    if let Ok(mut transport) = self.inner.try_lock()
                        && !waiting_for_up.load(Ordering::Relaxed)
                        && transport.send_processing(&report).is_err()
                    {
                        break;
                    }
                }
            });
            let result = process();
            drop(stop);
            result
        })
    }

    pub fn is_connected(&self) -> bool {
        self.inner.lock().unwrap().is_connected()
    }

    pub fn reconnect(&self) -> io::Result<()> {
        self.inner.lock().unwrap().reconnect()
    }
}

/// Linux USB gadget HID device (`/dev/hidg0`) with non-blocking `poll(2)` reads.
pub struct LinuxHidGadget {
    path: PathBuf,
    file: Option<File>,
}

impl LinuxHidGadget {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = open_nonblock(&path).ok();
        Ok(Self { path, file })
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn open_nonblock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

impl HidTransport for LinuxHidGadget {
    fn is_connected(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        // A fast profile switch can recreate /dev/hidg0 between polls.
        // The old fd can still poll successfully even after it is unlinked.
        let Some(opened) = self.file.as_ref().and_then(|file| file.metadata().ok()) else {
            return false;
        };
        opened.nlink() != 0 && self.path.metadata().is_ok_and(|current| {
            (current.dev(), current.ino()) == (opened.dev(), opened.ino())
        })
    }

    fn reconnect(&mut self) -> io::Result<()> {
        self.file = None;
        let f = open_nonblock(&self.path)?;
        self.file = Some(f);
        Ok(())
    }

    fn send(&mut self, buf: &[u8; 64], _endpoint: UsbEndpoint) -> CtapResult<()> {
        let Some(file) = self.file.as_mut() else {
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        };
        let fd = file.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // Wait up to 2000ms for the host to drain the IN endpoint.
        let rc = unsafe { libc::poll(&mut pfd, 1, 2000) };
        if rc <= 0 || (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            self.file = None;
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        }
        match file.write_all(buf) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
            Err(_) => {
                self.file = None;
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
        }
    }

    fn send_processing(&mut self, buf: &[u8; 64]) -> CtapResult<()> {
        // O_NONBLOCK: a stalled host must not delay the actual response.
        let file = self
            .file
            .as_mut()
            .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)?;
        match file.write(buf) {
            Ok(64) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE),
        }
    }

    fn recv(&mut self, buf: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus> {
        let Some(file) = self.file.as_mut() else {
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        };
        let fd = file.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = timeout_ms.min(i32::MAX as usize) as libc::c_int;
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if rc == 0 {
            return Ok(RecvStatus::Timeout);
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(RecvStatus::Timeout);
            }
            self.file = None;
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            self.file = None;
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        }

        buf.fill(0);
        match file.read(buf) {
            Ok(0) => {
                self.file = None;
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
            Ok(_n) => Ok(RecvStatus::Received(UsbEndpoint::MainHid)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(RecvStatus::Timeout),
            Err(_) => {
                self.file = None;
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
        }
    }
}

/// In-memory CTAPHID transport for unit & integration tests.
#[derive(Default)]
#[allow(dead_code)]
pub struct MemoryHidTransport {
    pub rx: VecDeque<[u8; 64]>,
    pub tx: Vec<[u8; 64]>,
}

impl HidTransport for MemoryHidTransport {
    fn send(&mut self, buf: &[u8; 64], _endpoint: UsbEndpoint) -> CtapResult<()> {
        self.tx.push(*buf);
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8; 64], _timeout_ms: usize) -> CtapResult<RecvStatus> {
        if let Some(pkt) = self.rx.pop_front() {
            *buf = pkt;
            Ok(RecvStatus::Received(UsbEndpoint::MainHid))
        } else {
            Ok(RecvStatus::Timeout)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{atomic::AtomicBool, mpsc};
    use std::time::Duration;

    #[test]
    fn replaced_node_requires_reconnect_even_when_fd_is_open() {
        let dir = std::env::temp_dir().join(format!("fidont-hid-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let node = dir.join("hidg0");
        File::create(&node).unwrap();
        let mut hid = LinuxHidGadget::open(&node).unwrap();
        assert!(hid.is_connected());
        std::fs::rename(&node, dir.join("old")).unwrap();
        File::create(&node).unwrap();
        assert!(!hid.is_connected());
        hid.reconnect().unwrap();
        assert!(hid.is_connected());
        std::fs::remove_file(&node).unwrap();
        assert!(!hid.is_connected());
        std::fs::remove_dir_all(dir).unwrap();
    }

    struct Capture(mpsc::Sender<[u8; 64]>);

    impl HidTransport for Capture {
        fn send(&mut self, buf: &[u8; 64], _: UsbEndpoint) -> CtapResult<()> {
            self.0.send(*buf).unwrap();
            Ok(())
        }
        fn recv(&mut self, _: &mut [u8; 64], _: usize) -> CtapResult<RecvStatus> {
            Ok(RecvStatus::Timeout)
        }
    }

    #[test]
    fn processing_reports_follow_cid_and_stop_before_response() {
        let (tx, rx) = mpsc::channel();
        let hid = SharedHid::new(Capture(tx));
        let mut req = [0; 64];
        req[..8].copy_from_slice(&[1, 2, 3, 4, 0x90, 0, 1, 2]);
        hid.with_processing(&req, &AtomicBool::new(false), || {
            for _ in 0..2 {
                let report = rx.recv_timeout(Duration::from_secs(1)).unwrap();
                assert_eq!(&report[..8], &[1, 2, 3, 4, 0xbb, 0, 1, 1]);
            }
        });
        hid.send(&req, UsbEndpoint::MainHid).unwrap();
        assert_eq!(rx.recv().unwrap(), req);
        hid.with_processing(&req, &AtomicBool::new(true), || {
            assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        });
    }
}
