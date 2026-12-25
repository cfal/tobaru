use super::h2_error;
use super::io::{SectionLease, Sections, TimedIo};
use crate::http::message::{invalid, progress};
use crate::tcp::{setup_http_target_stream, TargetHttpActionData, TargetLocationData};
use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::task::Poll;
use std::time::Duration;
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinSet};

type Io = TimedIo<Box<dyn crate::async_stream::AsyncStream>>;
type Permits = (OwnedSemaphorePermit, OwnedSemaphorePermit);

struct Open {
    connection: h2::client::Connection<Io, Bytes>,
    permits: Permits,
}
type Transport = Arc<Mutex<Option<Open>>>;

struct DriverGuard {
    transport: Transport,
    healthy: Arc<AtomicBool>,
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.healthy.store(false, Ordering::Release);
        *self.transport.lock() = None;
    }
}

pub(super) struct Client {
    sender: h2::client::SendRequest<Bytes>,
    healthy: Arc<AtomicBool>,
    driver: AbortHandle,
    transport: Transport,
    sections: Sections,
}

impl Client {
    fn close(&self) -> Option<Permits> {
        let mut transport = self.transport.lock();
        self.driver.abort();
        let open = transport.take()?;
        drop(open.connection);
        Some(open.permits)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

pub(crate) struct Clients {
    entries: Mutex<HashMap<usize, ClientSlot>>,
    drivers: Mutex<JoinSet<()>>,
    live: Arc<Semaphore>,
}

impl Default for Clients {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            drivers: Mutex::new(JoinSet::new()),
            live: Arc::new(Semaphore::new(16)),
        }
    }
}

type ClientSlot = Arc<tokio::sync::Mutex<Option<Arc<Client>>>>;

pub(super) struct OpenRequest {
    pub response: h2::client::ResponseFuture,
    pub send: h2::SendStream<Bytes>,
    pub _client: Arc<Client>,
    pub _sections: SectionLease,
}

// Removes an unused entry, empty ones first, and returns its permits.
// None means all entries are in use. Some(None) means the entry held no permits.
// Keeps both permits out of circulation until the replacement owns them.
fn evict(entries: &mut HashMap<usize, ClientSlot>) -> Option<Option<Permits>> {
    let (_, id) = entries
        .iter()
        .filter_map(|(id, entry)| {
            // A request may have cloned the slot but not yet locked it.
            if Arc::strong_count(entry) != 1 {
                return None;
            }
            let slot = entry.try_lock().ok()?;
            match &*slot {
                Some(client) if Arc::strong_count(client) != 1 => None,
                _ => Some((slot.is_some(), *id)),
            }
        })
        .min()?;
    let entry = entries.remove(&id)?;
    let slot = Arc::into_inner(entry)?.into_inner();
    Some(slot.and_then(|client| client.close()))
}

impl Clients {
    pub(super) fn acquire_h1(&self, limit: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
        loop {
            if let Ok(permit) = limit.clone().try_acquire_owned() {
                return Some(permit);
            }
            if let Some((physical, _)) = evict(&mut self.entries.lock())? {
                return Some(physical);
            }
        }
    }

    fn acquire(&self, limit: &Arc<Semaphore>) -> io::Result<Permits> {
        loop {
            let error = match self.live.clone().try_acquire_owned() {
                Ok(frontend) => match limit.clone().try_acquire_owned() {
                    Ok(physical) => return Ok((physical, frontend)),
                    Err(_) => "max_backend_connections reached",
                },
                Err(_) => "Per-frontend limit of 16 HTTP/2 backend connections reached",
            };
            match evict(&mut self.entries.lock()) {
                Some(Some(permits)) => return Ok(permits),
                Some(None) => {}
                None => return Err(io::Error::other(error)),
            }
        }
    }

    /// Locks the slot of an action. A new action that meets 16 entries evicts one and gets its permits.
    async fn slot(
        &self,
        id: usize,
    ) -> io::Result<(OwnedMutexGuard<Option<Arc<Client>>>, Option<Permits>)> {
        let entry = {
            let mut entries = self.entries.lock();
            match entries.get(&id) {
                Some(entry) => entry.clone(),
                None => {
                    let mut permits = None;
                    if entries.len() >= 16 {
                        permits = evict(&mut entries).ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "Too many active upstream actions",
                            )
                        })?;
                    }
                    let entry = ClientSlot::default();
                    // Locked before another request can see it.
                    let slot = entry.clone().try_lock_owned().unwrap();
                    entries.insert(id, entry);
                    return Ok((slot, permits));
                }
            }
        };
        Ok((entry.lock_owned().await, None))
    }

    pub async fn shutdown(&self) {
        self.entries.lock().clear();
        let mut drivers = std::mem::take(&mut *self.drivers.lock());
        drivers.shutdown().await;
    }

    pub(super) async fn open(
        &self,
        action: &TargetHttpActionData,
        request: http::Request<()>,
        end: bool,
        context: &super::Context,
    ) -> io::Result<OpenRequest> {
        let mut connecting = None;
        let result = progress(
            context.config.connect_timeout_secs.get(),
            self.open_inner(action, request, end, context, &mut connecting),
        )
        .await;
        match (result, connecting) {
            (Err(error), Some(target)) => Err(crate::tcp::BackendFailure::at(target, error)),
            (result, _) => result,
        }
    }

    async fn open_inner<'a>(
        &self,
        action: &'a TargetHttpActionData,
        request: http::Request<()>,
        end: bool,
        context: &super::Context,
        connecting: &mut Option<&'a TargetLocationData>,
    ) -> io::Result<OpenRequest> {
        let TargetHttpActionData::Forward {
            id,
            location_data,
            next_address_index,
            ..
        } = action
        else {
            unreachable!()
        };
        let config = context.config;
        let client = {
            let (mut slot, mut permits) = self.slot(*id).await?;
            if let Some(client) = slot.take_if(|client| !client.healthy.load(Ordering::Acquire)) {
                permits = Arc::into_inner(client).and_then(|client| client.close());
            }
            if let Some(client) = slot.as_ref() {
                client.clone()
            } else {
                let permits = match permits {
                    Some(permits) => permits,
                    None => self.acquire(&context.physical_backends)?,
                };
                let index =
                    next_address_index.fetch_add(1, Ordering::Relaxed) % location_data.len();
                let location = &location_data[index];
                // The outer deadline can cancel setup before the inner timeout fires.
                *connecting = Some(location);
                let connect = async {
                    let transport = setup_http_target_stream(
                        &context.addr,
                        location,
                        context.nodelay,
                        context.keepalive,
                    )
                    .await?;
                    if location.tls_connector.is_some()
                        && transport.negotiated_alpn.as_deref() != Some(b"h2")
                    {
                        return Err(invalid("Backend did not negotiate h2"));
                    }
                    let io = TimedIo::new(
                        transport.io,
                        vec![],
                        false,
                        Duration::from_secs(config.header_timeout_secs.get()),
                        config.max_header_list_size.get() as usize * 4,
                        config.max_backend_connections.get(),
                    );
                    let watchdog = io.watchdog();
                    let sections = io.sections();
                    let (sender, connection) = h2::client::Builder::new()
                        .enable_push(false)
                        .max_header_list_size(config.max_header_list_size.get())
                        .initial_window_size(65535)
                        .initial_connection_window_size(1024 * 1024)
                        .max_send_buffer_size(16384)
                        .handshake(io)
                        .await
                        .map_err(h2_error)?;
                    let healthy = Arc::new(AtomicBool::new(true));
                    let mut drivers = self.drivers.lock();
                    while drivers.try_join_next().is_some() {}
                    let transport = Arc::new(Mutex::new(Some(Open {
                        connection,
                        permits,
                    })));
                    let guard = DriverGuard {
                        transport: transport.clone(),
                        healthy: healthy.clone(),
                    };
                    let driver = drivers.spawn(async move {
                        let result = tokio::select! {
                            result = std::future::poll_fn(|cx| match guard.transport.lock().as_mut() {
                                Some(open) => std::pin::Pin::new(&mut open.connection).poll(cx),
                                None => Poll::Ready(Ok(())),
                            }) => result.map_err(h2_error),
                            error = watchdog => Err(error),
                        };
                        if let (true, Err(error)) = (guard.transport.lock().is_some(), result) {
                            log::debug!("[h2] backend connection: {error}");
                        }
                    });
                    Ok(Arc::new(Client {
                        sender,
                        healthy,
                        driver,
                        transport,
                        sections,
                    }))
                };
                let client = progress(config.connect_timeout_secs.get(), connect).await?;
                *slot = Some(client.clone());
                *connecting = None;
                client
            }
        };
        let mut sender = match progress(config.connect_timeout_secs.get(), async {
            client.sender.clone().ready().await.map_err(h2_error)
        })
        .await
        {
            Ok(sender) => sender,
            Err(error) => {
                client.healthy.store(false, Ordering::Release);
                return Err(error);
            }
        };
        // Register before the driver can observe a response on another runtime thread.
        let mut sections = client.sections.lock();
        match sender.send_request(request, end) {
            Ok((response, send)) => {
                sections.insert(send.stream_id().as_u32(), 0);
                let lease = SectionLease::new(client.sections.clone(), send.stream_id().as_u32());
                drop(sections);
                Ok(OpenRequest {
                    response,
                    send,
                    _client: client,
                    _sections: lease,
                })
            }
            Err(error) => {
                client.healthy.store(false, Ordering::Release);
                Err(h2_error(error))
            }
        }
    }
}

#[cfg(test)]
mod tests;
