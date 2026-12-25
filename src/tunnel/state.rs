use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::Shutdown;
use std::sync::{Arc, Weak};

use crate::net::counter::{Counter, Permit};
use parking_lot::{Mutex, MutexGuard};
use socket2::{SockRef, Socket};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

pub fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "Reverse tunnel unavailable")
}
pub fn busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "Reverse tunnel capacity exhausted",
    )
}
/// Returns a permit of the counter, or the busy error when it is at its limit.
pub fn acquire(counter: &Arc<Counter>, limit: usize) -> io::Result<Permit> {
    counter.acquire(limit).ok_or_else(busy)
}
pub fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Reverse tunnel setup timed out")
}
/// Returns the result of the future, or the timeout error when it is not ready at `deadline`.
pub async fn before<T>(
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    timeout_at(deadline, future)
        .await
        .map_err(|_| timed_out())?
}

#[derive(Clone)]
pub struct Stop(watch::Sender<bool>);

impl Default for Stop {
    fn default() -> Self {
        Self(watch::channel(false).0)
    }
}

impl Stop {
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }
    pub async fn wait(&self) {
        let mut rx = self.0.subscribe();
        let _ = rx.wait_for(|stopped| *stopped).await;
    }
}

#[derive(Default)]
pub struct Gate {
    state: Mutex<GateState>,
    pub stop: Stop,
}

#[derive(Default)]
pub struct GateState {
    active: bool,
    next: u64,
    sockets: HashMap<u64, Weak<Socket>>,
}

impl Gate {
    pub fn activate(&self) {
        let mut state = self.state.lock();
        if !self.stop.is_cancelled() {
            state.active = true;
        }
    }

    pub fn enter(&self) -> io::Result<MutexGuard<'_, GateState>> {
        let state = self.state.lock();
        if state.active {
            Ok(state)
        } else {
            Err(unavailable())
        }
    }

    pub fn retire(&self) {
        let mut state = self.state.lock();
        state.active = false;
        self.stop.cancel();
        for socket in state.sockets.values().filter_map(Weak::upgrade) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    pub fn register(
        self: &Arc<Self>,
        state: &mut GateState,
        stream: &TcpStream,
    ) -> io::Result<Revocation> {
        let socket = Arc::new(SockRef::from(stream).try_clone()?);
        let id = state.next;
        state.next = state.next.wrapping_add(1);
        state.sockets.insert(id, Arc::downgrade(&socket));
        Ok(Revocation {
            gate: self.clone(),
            id,
            _socket: socket,
        })
    }
}

pub struct Revocation {
    gate: Arc<Gate>,
    id: u64,
    _socket: Arc<Socket>,
}

impl Drop for Revocation {
    fn drop(&mut self) {
        self.gate.state.lock().sockets.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::pair;

    #[tokio::test]
    async fn retiring_gate_revokes_unpolled_socket_and_never_reactivates() {
        use tokio::io::AsyncReadExt;
        let (mut client, server, _) = pair().await;
        let gate = Arc::new(Gate::default());
        gate.activate();
        let registration = gate.register(&mut gate.enter().unwrap(), &server).unwrap();
        gate.retire();
        gate.activate();
        assert!(gate.enter().is_err());
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        drop(registration);
    }
}
