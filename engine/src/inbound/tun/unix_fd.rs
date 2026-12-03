//! Общая обвязка для Unix-дескрипторов TUN (Linux, macOS, Android):
//! неблокирующее ожидание через `poll` с каналом пробуждения, чтобы `shutdown()`
//! мгновенно будил поток чтения без гонки с закрытием дескриптора.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};

/// Пара дескрипторов pipe для пробуждения потока чтения из `poll()`.
pub struct WakePipe {
    read_fd: RawFd,
    write_fd: RawFd,
    closed: AtomicBool,
}

impl WakePipe {
    pub fn new() -> io::Result<Self> {
        let mut fds = [-1 as RawFd; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for &fd in &fds {
            set_cloexec_nonblock(fd);
        }
        Ok(Self { read_fd: fds[0], write_fd: fds[1], closed: AtomicBool::new(false) })
    }

    pub fn read_fd(&self) -> RawFd {
        self.read_fd
    }

    pub fn wake(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let byte = 1u8;
        unsafe {
            let _ = libc::write(self.write_fd, &byte as *const u8 as *const libc::c_void, 1);
        }
    }

    pub fn is_woken(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for WakePipe {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

pub fn set_cloexec_nonblock(fd: RawFd) {
    unsafe {
        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        if fd_flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
        }
        let fl_flags = libc::fcntl(fd, libc::F_GETFL);
        if fl_flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK);
        }
    }
}

/// Дождаться данных на `tun_fd` или сигнала остановки на `wake`.
/// `Ok(true)` — можно читать из `tun_fd`; `Ok(false)` — устройство остановлено.
pub fn wait_readable(tun_fd: RawFd, wake: &WakePipe) -> io::Result<bool> {
    if wake.is_woken() {
        return Ok(false);
    }
    let mut pfds = [
        libc::pollfd { fd: tun_fd, events: libc::POLLIN, revents: 0 },
        libc::pollfd { fd: wake.read_fd(), events: libc::POLLIN, revents: 0 },
    ];
    loop {
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if pfds[1].revents != 0 || wake.is_woken() {
            return Ok(false);
        }
        if pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Ok(false);
        }
        if pfds[0].revents & libc::POLLIN != 0 {
            return Ok(true);
        }
    }
}
