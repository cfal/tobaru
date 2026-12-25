use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::Arc;

use ip_network_table_deps_treebitmap::IpLookupTable;
use log::{debug, error, warn};
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{Receiver, Sender, channel};
use tokio::sync::oneshot;
use tokio::task::{AbortHandle, Id, JoinError, JoinSet};
use tokio::time::{Duration, Instant, interval_at};

use crate::config::{IpMask, IpMaskSelection, NetLocation, UdpTargetConfig};
use crate::firewall::{Protocol, configure_iptables};
use crate::net::destinations::Destinations;
use crate::net::resolve_host;

const MAX_UDP_PACKET_SIZE: usize = 65536;

const MIN_ASSOCIATION_TIMEOUT_SECS: u32 = 5;

const ENDED_ASSOCIATION_GRACE: Duration = Duration::from_secs(1);

const RECV_ERROR_PAUSE: Duration = Duration::from_millis(10);

// Informed by https://stackoverflow.com/questions/14856639/udp-hole-punching-timeout
const DEFAULT_ASSOCIATION_TIMEOUT_SECS: u32 = 200;

// Stores (deadline, client address, task id) for ended associations in deadline order.
type EndedQueue = VecDeque<(Instant, SocketAddr, Id)>;

struct UdpTargetData {
    addresses: Destinations<NetLocation>,
    association_timeout_secs: u32,
    queue_capacity: NonZeroU16,
}

pub fn prepare_udp_server(
    server_address: SocketAddr,
    use_iptables: bool,
    max_associations: Option<NonZeroUsize>,
    queue_capacity: NonZeroU16,
    target_configs: Vec<UdpTargetConfig>,
    stop: oneshot::Receiver<()>,
) -> std::io::Result<impl std::future::Future<Output = std::io::Result<()>> + Send> {
    if max_associations.is_none() {
        warn!(
            "UDP listener on {} has no udp_max_associations limit",
            server_address
        );
    }
    let mut lookup_table = IpLookupTable::new();

    let mut min_association_timeout_secs: u32 = 0;

    for target_config in target_configs {
        let UdpTargetConfig {
            addresses,
            allowlist,
            association_timeout_secs,
        } = target_config;

        let association_timeout_secs = std::cmp::max(
            MIN_ASSOCIATION_TIMEOUT_SECS,
            association_timeout_secs.unwrap_or(DEFAULT_ASSOCIATION_TIMEOUT_SECS),
        );
        if min_association_timeout_secs == 0 {
            min_association_timeout_secs = association_timeout_secs;
        } else {
            min_association_timeout_secs =
                std::cmp::min(min_association_timeout_secs, association_timeout_secs);
        }

        let target_data = Arc::new(UdpTargetData {
            addresses: Destinations::new(addresses.into_vec())?,
            association_timeout_secs,
            queue_capacity,
        });

        for IpMask(addr, masklen) in allowlist.into_iter().map(IpMaskSelection::unwrap_literal) {
            if lookup_table
                .insert(addr, masklen, target_data.clone())
                .is_some()
            {
                return Err(std::io::Error::other(format!(
                    "Address {}/{} is duplicated in another target.",
                    addr, masklen
                )));
            }
        }
    }

    Ok(async move {
        if lookup_table.is_empty() {
            warn!(
                "Server does not accept any addresses, skipping: {}",
                server_address
            );
            return Ok(());
        }

        let server_socket = UdpSocket::bind(&server_address).await?;
        run_udp_server(
            server_socket,
            server_address,
            use_iptables,
            max_associations,
            lookup_table,
            min_association_timeout_secs,
            stop,
        )
        .await
    })
}

async fn run_udp_server(
    server_socket: UdpSocket,
    server_address: SocketAddr,
    use_iptables: bool,
    max_associations: Option<NonZeroUsize>,
    lookup_table: IpLookupTable<Ipv6Addr, Arc<UdpTargetData>>,
    min_association_timeout_secs: u32,
    mut stop: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    if use_iptables {
        let ip_masks: Vec<IpMask> = lookup_table
            .iter()
            .map(|(addr, masklen, _)| IpMask(addr, masklen))
            .collect();
        configure_iptables(Protocol::Udp, server_address, &ip_masks).await?;
    }

    for entry in lookup_table.iter() {
        debug!("Lookup table entry: {:?} (masklen {})", entry.0, entry.1);
    }

    let server_socket = Arc::new(server_socket);
    println!("Listening (UDP): {}", server_socket.local_addr()?);

    let mut buf = [0u8; MAX_UDP_PACKET_SIZE];

    let mut associations = HashMap::new();
    let mut ended = EndedQueue::new();
    let mut tasks = JoinSet::new();
    let cleanup_interval = Duration::from_secs(min_association_timeout_secs as u64);
    let mut cleanup = interval_at(Instant::now() + cleanup_interval, cleanup_interval);

    let result = loop {
        let received = tokio::select! {
            _ = cleanup.tick() => {
                cleanup_associations(&mut associations, &mut ended, Instant::now());
                continue;
            }
            joined = tasks.join_next_with_id(), if !tasks.is_empty() => {
                record_task_end(&mut associations, &mut ended, Instant::now(), joined);
                continue;
            }
            received = receive_until_stopped(server_socket.recv_from(&mut buf), &mut stop) => received,
        };
        let (len, addr) = match received {
            Ok(Some(packet)) => packet,
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        };

        expire_ended_associations(&mut associations, &mut ended, Instant::now());

        let ip = match addr.ip() {
            IpAddr::V4(a) => a.to_ipv6_mapped(),
            IpAddr::V6(a) => a,
        };

        let target_data = match lookup_table.longest_match(ip) {
            Some((_, _, d)) => d,
            None => {
                // Not allowed.
                debug!("Unknown address, ignoring: {}", addr.ip());
                continue;
            }
        };

        let send_result = forward_packet(
            &mut associations,
            max_associations,
            addr,
            &server_socket,
            target_data,
            &buf[..len],
            &mut tasks,
        );

        // Sends can fail if the channel is full.
        if let Err(e) = send_result {
            debug!("Failed to enqueue UDP packet: {}", e);
        }
    };
    // Association tasks retain the listening socket, including expired tasks
    // whose cancellation has not completed yet. Join all before rebinding.
    tasks.shutdown().await;
    result
}

async fn receive_until_stopped<T>(
    receive: impl std::future::Future<Output = std::io::Result<T>>,
    stop: &mut oneshot::Receiver<()>,
) -> std::io::Result<Option<T>> {
    tokio::select! {
        biased;
        result = receive => {
            let packet = result?;
            // Preserve ready errors, but do not let successful traffic starve shutdown.
            match stop.try_recv() {
                Err(oneshot::error::TryRecvError::Empty) => Ok(Some(packet)),
                _ => Ok(None),
            }
        }
        _ = &mut *stop => Ok(None),
    }
}

fn forward_packet(
    associations: &mut HashMap<SocketAddr, Association>,
    max_associations: Option<NonZeroUsize>,
    addr: SocketAddr,
    server_socket: &Arc<UdpSocket>,
    target_data: &UdpTargetData,
    packet: &[u8],
    tasks: &mut JoinSet<SocketAddr>,
) -> std::io::Result<()> {
    let at_capacity = max_associations.is_some_and(|limit| associations.len() >= limit.get());
    let association = match associations.entry(addr) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(_) if at_capacity => return Ok(()),
        Entry::Vacant(entry) => {
            let target_address = target_data.addresses.next();
            debug!("Creating new association: {} -> {}", addr, target_address);
            entry.insert(Association::new(
                addr,
                server_socket.clone(),
                target_address.clone(),
                target_data.association_timeout_secs,
                target_data.queue_capacity,
                tasks,
            ))
        }
    };
    association.try_send(packet)
}

fn record_task_end(
    associations: &mut HashMap<SocketAddr, Association>,
    ended: &mut EndedQueue,
    now: Instant,
    joined: Option<Result<(Id, SocketAddr), JoinError>>,
) {
    match joined {
        Some(Ok((task_id, client_address))) => {
            ended.push_back((now + ENDED_ASSOCIATION_GRACE, client_address, task_id));
        }
        Some(Err(join_error)) if join_error.is_panic() => {
            // JoinError carries no client address, so find the association by task id.
            let found = associations.iter().find_map(|(client, association)| {
                (association.join_handle.id() == join_error.id()).then(|| {
                    (
                        *client,
                        association.target_address.clone(),
                        association.join_handle.id(),
                    )
                })
            });
            if let Some((client_address, target_address, task_id)) = found {
                warn!(
                    "UDP association for client {} to target {} failed: {}",
                    client_address, target_address, join_error
                );
                ended.push_back((now + ENDED_ASSOCIATION_GRACE, client_address, task_id));
            }
        }
        _ => {}
    }
}

fn expire_ended_associations(
    associations: &mut HashMap<SocketAddr, Association>,
    ended: &mut EndedQueue,
    now: Instant,
) {
    while ended
        .front()
        .is_some_and(|(deadline, _, _)| *deadline <= now)
    {
        if let Some((_, client_address, task_id)) = ended.pop_front() {
            if associations
                .get(&client_address)
                .is_some_and(|association| association.join_handle.id() == task_id)
            {
                debug!("Removing ended association: {:?}", client_address);
                associations.remove(&client_address);
            }
        }
    }
}

fn cleanup_associations(
    associations: &mut HashMap<SocketAddr, Association>,
    ended: &mut EndedQueue,
    now: Instant,
) {
    expire_ended_associations(associations, ended, now);
    associations.retain(|address, association| {
        let last_active = *association.last_active.lock();
        // Finished tasks are removed through the ended queue, not by idle timeout.
        if association.join_handle.is_finished()
            || now.saturating_duration_since(last_active)
                < Duration::from_secs(association.timeout_secs as u64)
        {
            true
        } else {
            debug!("Removing association: {:?}", address);
            false
        }
    });
}

struct Association {
    last_active: Arc<Mutex<Instant>>,
    tx: Sender<Box<[u8]>>,
    join_handle: AbortHandle,
    timeout_secs: u32,
    target_address: NetLocation,
}

impl Association {
    fn new(
        client_address: SocketAddr,
        server_socket: Arc<UdpSocket>,
        target_address: NetLocation,
        timeout_secs: u32,
        queue_capacity: NonZeroU16,
        tasks: &mut JoinSet<SocketAddr>,
    ) -> Self {
        let last_active = Arc::new(Mutex::new(Instant::now()));
        let cloned_last_active = last_active.clone();
        let stored_target = target_address.clone();

        let (tx, rx) = channel::<Box<[u8]>>(usize::from(queue_capacity.get()));
        let join_handle = tasks.spawn(async move {
            if let Err(e) = run_forward_tasks(
                client_address,
                server_socket,
                target_address.clone(),
                cloned_last_active,
                rx,
            )
            .await
            {
                warn!(
                    "UDP association for client {} to target {} failed: {}",
                    client_address, target_address, e
                );
            }
            client_address
        });

        Self {
            last_active,
            tx,
            join_handle,
            timeout_secs,
            target_address: stored_target,
        }
    }

    fn try_send(&self, data: &[u8]) -> std::io::Result<()> {
        let permit = self.tx.try_reserve().map_err(std::io::Error::other)?;
        permit.send(data.to_vec().into_boxed_slice());
        Ok(())
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.join_handle.abort();
    }
}

async fn send_with_retry<T, F, Fut>(mut send: F) -> std::io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<T>>,
{
    match send().await {
        Ok(value) => Ok(value),
        Err(_) => send().await,
    }
}

async fn run_forward_to_target_task(
    mut rx: Receiver<Box<[u8]>>,
    forward_socket: Arc<UdpSocket>,
    last_active: Arc<Mutex<Instant>>,
) {
    while let Some(data) = rx.recv().await {
        // This previously did a try_send, but it seemed to skip a lot of messages
        // depending on udp buffer size (on linux, this defaults to 212992).
        // A pending ICMP error fails send before transmitting; a second attempt sends the datagram.
        let result = send_with_retry(|| forward_socket.send(&data)).await;
        match result {
            Ok(_) => *last_active.lock() = Instant::now(),
            Err(e) => debug!("Failed to forward data: {}", e),
        }
    }
}

async fn run_forward_from_target_task(
    forward_socket: Arc<UdpSocket>,
    server_socket: Arc<UdpSocket>,
    client_address: SocketAddr,
    last_active: Arc<Mutex<Instant>>,
) {
    let mut buf = [0u8; MAX_UDP_PACKET_SIZE];
    loop {
        match forward_socket.recv(&mut buf).await {
            Ok(len) => {
                *last_active.lock() = Instant::now();
                if let Err(e) = server_socket.send_to(&buf[0..len], client_address).await {
                    error!("Failed to relay response: {}", e);
                }
            }
            Err(e) => {
                debug!("Failed to receive from target: {}", e);
                tokio::time::sleep(RECV_ERROR_PAUSE).await;
            }
        }
    }
}

async fn run_forward_tasks(
    client_address: SocketAddr,
    server_socket: Arc<UdpSocket>,
    target_address: NetLocation,
    last_active: Arc<Mutex<Instant>>,
    rx: Receiver<Box<[u8]>>,
) -> std::io::Result<()> {
    let forward_addr = resolve_host((target_address.address.as_str(), target_address.port)).await?;
    let bind_address = if forward_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let forward_socket = UdpSocket::bind(bind_address).await.map(Arc::new)?;
    forward_socket.connect(forward_addr).await?;

    forward_on_socket(
        client_address,
        server_socket,
        forward_socket,
        last_active,
        rx,
    )
    .await;
    Ok(())
}

async fn forward_on_socket(
    client_address: SocketAddr,
    server_socket: Arc<UdpSocket>,
    forward_socket: Arc<UdpSocket>,
    last_active: Arc<Mutex<Instant>>,
    rx: Receiver<Box<[u8]>>,
) {
    // Polls the sender first so a queued datagram is retried before the receiver sleeps on a refusal.
    tokio::join!(
        biased;
        run_forward_to_target_task(rx, forward_socket.clone(), last_active.clone()),
        run_forward_from_target_task(forward_socket, server_socket, client_address, last_active)
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tcp::destinations_tests::{Site, Step};
    use crate::test_util::Task;
    use std::net::{Ipv4Addr, Shutdown};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::Interest;

    /// Runs the destination scenarios of `tcp::destinations_tests` through `forward_packet`.
    pub(crate) async fn destinations(
        sites: [Site; 2],
        max_associations: Option<NonZeroUsize>,
        steps: &'static [Step],
    ) {
        let server = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        // A closed UDP port keeps its association, so an unreachable destination
        // is a name that fails to resolve.
        let addresses: Vec<NetLocation> = sites
            .iter()
            .map(|site| {
                if site.reachable {
                    site.address.to_string().parse().unwrap()
                } else {
                    failing_name_location(0)
                }
            })
            .collect();
        let target = UdpTargetData {
            addresses: Destinations::new(addresses).unwrap(),
            association_timeout_secs: 60,
            queue_capacity: NonZeroU16::new(8).unwrap(),
        };
        let mut associations = HashMap::new();
        let mut tasks = JoinSet::new();
        let mut clients: Vec<UdpSocket> = Vec::new();
        for &step in steps {
            while clients.len() <= step.client() {
                clients.push(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            }
            let socket = &clients[step.client()];
            let address = socket.local_addr().unwrap();
            if let Step::Closed(_) = step {
                // Idle cleanup removes the association the same way.
                associations.remove(&address);
                continue;
            }
            forward_packet(
                &mut associations,
                max_associations,
                address,
                &server,
                &target,
                b"ping",
                &mut tasks,
            )
            .unwrap();
            let mut byte = [0];
            let outcome = if !associations.contains_key(&address) {
                Step::Refused(step.client())
            } else {
                tokio::select! {
                    received = socket.recv_from(&mut byte) => {
                        received.unwrap();
                        Step::Hit(step.client(), byte[0])
                    }
                    ended = async {
                        loop {
                            match tasks.join_next().await {
                                Some(Ok(client)) => break client,
                                // The task of an association that was removed.
                                Some(Err(error)) => assert!(error.is_cancelled(), "{error}"),
                                None => std::future::pending().await,
                            }
                        }
                    } => {
                        assert_eq!(ended, address);
                        Step::Unreachable(step.client())
                    }
                }
            };
            assert_eq!(outcome, step);
        }
        drop(associations);
        tasks.shutdown().await;
    }

    #[tokio::test]
    async fn configured_packet_budget_bounds_bursts_before_tasks_can_drain() {
        let server = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let target = UdpTargetData {
            addresses: Destinations::new(vec!["127.0.0.1:9".parse::<NetLocation>().unwrap()])
                .unwrap(),
            association_timeout_secs: 200,
            queue_capacity: NonZeroU16::new(8).unwrap(),
        };
        let mut associations = HashMap::new();
        let mut tasks = JoinSet::new();
        let cap = NonZeroUsize::new(128);
        for port in 1..=129 {
            let client = SocketAddr::from(([127, 0, 0, 1], port));
            forward_packet(
                &mut associations,
                cap,
                client,
                &server,
                &target,
                b"first",
                &mut tasks,
            )
            .unwrap();
        }
        assert_eq!(associations.len(), 128);
        assert_eq!(tasks.len(), 128);
        let client = SocketAddr::from(([127, 0, 0, 1], 1));
        let packet = vec![0; MAX_UDP_PACKET_SIZE];
        for _ in 1..8 {
            forward_packet(
                &mut associations,
                cap,
                client,
                &server,
                &target,
                &packet,
                &mut tasks,
            )
            .unwrap();
        }
        assert!(
            forward_packet(
                &mut associations,
                cap,
                client,
                &server,
                &target,
                &packet,
                &mut tasks
            )
            .is_err()
        );
        assert_eq!(associations[&client].tx.capacity(), 0);
        assert_eq!(associations[&client].tx.max_capacity(), 8);
        // Capacity is reserved before copying, including while DNS/setup has not run.
        assert_eq!(128 * 8 * MAX_UDP_PACKET_SIZE, 64 * 1024 * 1024);
        drop(associations);
        tasks.shutdown().await;
        assert!(tasks.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_uses_monotonic_idle_time() {
        let mut tasks = JoinSet::new();
        let (tx, mut rx) = channel(1);
        let association = Association {
            last_active: Arc::new(Mutex::new(Instant::now())),
            tx,
            join_handle: tasks.spawn(std::future::pending::<SocketAddr>()),
            timeout_secs: 5,
            target_address: net_location(9),
        };
        association.try_send(b"first").unwrap();
        assert!(association.try_send(b"full").is_err());
        assert_eq!(&*rx.recv().await.unwrap(), b"first");
        let address = "127.0.0.1:1".parse().unwrap();
        let mut associations = HashMap::from([(address, association)]);
        let mut ended = EndedQueue::new();
        tokio::time::advance(Duration::from_secs(4)).await;
        cleanup_associations(&mut associations, &mut ended, Instant::now());
        assert_eq!(associations.len(), 1);
        // A concurrent activity update may be newer than cleanup's snapshot.
        *associations[&address].last_active.lock() = Instant::now() + Duration::from_secs(1);
        cleanup_associations(&mut associations, &mut ended, Instant::now());
        assert_eq!(associations.len(), 1);
        tokio::time::advance(Duration::from_secs(6)).await;
        cleanup_associations(&mut associations, &mut ended, Instant::now());
        assert!(associations.is_empty());
        tasks.shutdown().await;
    }

    fn closed_stub_association(join_handle: AbortHandle, now: Instant) -> Association {
        let (tx, rx) = channel(1);
        drop(rx);
        Association {
            last_active: Arc::new(Mutex::new(now)),
            tx,
            join_handle,
            timeout_secs: 200,
            target_address: net_location(9),
        }
    }

    #[tokio::test]
    async fn cleanup_keeps_ended_association_until_expiry_deadline() {
        let mut tasks = JoinSet::new();
        let base = Instant::now();
        let client: SocketAddr = "127.0.0.1:4001".parse().unwrap();
        let handle = tasks.spawn(std::future::pending::<SocketAddr>());
        let task_id = handle.id();
        let mut associations = HashMap::from([(client, closed_stub_association(handle, base))]);
        let mut ended = EndedQueue::new();

        record_task_end(
            &mut associations,
            &mut ended,
            base,
            Some(Ok((task_id, client))),
        );
        cleanup_associations(
            &mut associations,
            &mut ended,
            base + Duration::from_millis(500),
        );
        assert_eq!(associations.len(), 1);
        assert_eq!(ended.len(), 1);

        cleanup_associations(&mut associations, &mut ended, base + Duration::from_secs(1));
        assert!(associations.is_empty());
        assert!(ended.is_empty());
        tasks.shutdown().await;
    }

    #[tokio::test]
    async fn ended_associations_expire_on_deadline_without_removing_newer_tasks() {
        let mut tasks = JoinSet::new();
        let base = Instant::now();
        let mut associations = HashMap::new();
        let mut ended = EndedQueue::new();
        let addr = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));

        let (handle_old, handle_new) = (
            tasks.spawn(std::future::pending::<SocketAddr>()),
            tasks.spawn(std::future::pending::<SocketAddr>()),
        );
        record_task_end(
            &mut associations,
            &mut ended,
            base,
            Some(Ok((handle_old.id(), addr(1)))),
        );
        // A newer association replaced the old client entry after the task ended.
        let handle_new_id = handle_new.id();
        associations.insert(addr(1), closed_stub_association(handle_new, base));

        let mut batch_handles = Vec::new();
        for port in 3..=5u16 {
            let handle = tasks.spawn(std::future::pending::<SocketAddr>());
            associations.insert(addr(port), closed_stub_association(handle.clone(), base));
            batch_handles.push(handle);
        }
        for (index, handle) in batch_handles.iter().enumerate() {
            record_task_end(
                &mut associations,
                &mut ended,
                base + Duration::from_millis(100),
                Some(Ok((handle.id(), addr(3 + index as u16)))),
            );
        }

        let late_handle = tasks.spawn(std::future::pending::<SocketAddr>());
        associations.insert(addr(6), closed_stub_association(late_handle.clone(), base));
        record_task_end(
            &mut associations,
            &mut ended,
            base + Duration::from_millis(200),
            Some(Ok((late_handle.id(), addr(6)))),
        );
        assert_eq!(ended.len(), 5);

        // Before the first deadlines, nothing expires.
        expire_ended_associations(
            &mut associations,
            &mut ended,
            base + Duration::from_millis(999),
        );
        assert_eq!(associations.len(), 5);
        assert_eq!(ended.len(), 5);

        // At one second after ending, the old entry leaves; the newer association stays.
        expire_ended_associations(&mut associations, &mut ended, base + Duration::from_secs(1));
        assert_eq!(associations.len(), 5);
        assert!(associations.contains_key(&addr(1)));
        assert_eq!(
            associations[&addr(1)].join_handle.id(),
            handle_new_id,
            "newer association was removed"
        );
        assert_eq!(ended.len(), 4);

        // All three entries with the same deadline expire in one pass.
        expire_ended_associations(
            &mut associations,
            &mut ended,
            base + Duration::from_millis(1100),
        );
        assert_eq!(associations.len(), 2);
        assert!(associations.contains_key(&addr(1)));
        assert!(associations.contains_key(&addr(6)));
        assert_eq!(ended.len(), 1);

        expire_ended_associations(
            &mut associations,
            &mut ended,
            base + Duration::from_millis(1200),
        );
        assert_eq!(associations.len(), 1);
        assert!(associations.contains_key(&addr(1)));
        assert!(ended.is_empty());

        // A task that ran for ten seconds gets its grace period after it ended.
        let ended_at = base + Duration::from_secs(10);
        let long_handle = tasks.spawn(std::future::pending::<SocketAddr>());
        associations.insert(addr(2), closed_stub_association(long_handle.clone(), base));
        record_task_end(
            &mut associations,
            &mut ended,
            ended_at,
            Some(Ok((long_handle.id(), addr(2)))),
        );
        assert_eq!(*associations[&addr(2)].last_active.lock(), base);
        expire_ended_associations(
            &mut associations,
            &mut ended,
            ended_at + Duration::from_millis(999),
        );
        assert!(associations.contains_key(&addr(2)));
        assert_eq!(ended.len(), 1);
        expire_ended_associations(
            &mut associations,
            &mut ended,
            ended_at + Duration::from_secs(1),
        );
        assert_eq!(associations.len(), 1);
        assert!(associations.contains_key(&addr(1)));
        assert!(ended.is_empty());
        tasks.shutdown().await;
    }

    #[tokio::test]
    async fn ended_associations_honor_limit_and_deliver_next_packet() {
        tokio::time::timeout(Duration::from_secs(10), async {
            for second_client_claims_slot in [false, true] {
                let backend = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let backend_port = backend.local_addr().unwrap().port();
                let server_socket =
                    Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
                let target = UdpTargetData {
                    addresses: Destinations::new(vec![
                        failing_name_location(backend_port),
                        net_location(backend_port),
                    ])
                    .unwrap(),
                    association_timeout_secs: 60,
                    queue_capacity: NonZeroU16::new(8).unwrap(),
                };
                let cap = NonZeroUsize::new(1);
                let first_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let second_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let first_addr = first_client.local_addr().unwrap();
                let second_addr = second_client.local_addr().unwrap();
                let mut associations = HashMap::new();
                let mut ended = EndedQueue::new();
                let mut tasks = JoinSet::new();

                forward_packet(
                    &mut associations,
                    cap,
                    first_addr,
                    &server_socket,
                    &target,
                    b"initial",
                    &mut tasks,
                )
                .unwrap();
                let joined =
                    tokio::time::timeout(Duration::from_secs(5), tasks.join_next_with_id())
                        .await
                        .expect("failing lookup task did not end");
                assert!(joined.as_ref().is_some_and(|result| result.is_ok()));
                let ended_at = Instant::now();
                record_task_end(&mut associations, &mut ended, ended_at, joined);
                assert!(associations[&first_addr].tx.is_closed());

                // Before one second after task end, place and cap slot stay reserved.
                expire_ended_associations(
                    &mut associations,
                    &mut ended,
                    ended_at + Duration::from_millis(900),
                );
                assert_eq!(associations.len(), 1);
                forward_packet(
                    &mut associations,
                    cap,
                    second_addr,
                    &server_socket,
                    &target,
                    b"second-early",
                    &mut tasks,
                )
                .unwrap();
                assert!(!associations.contains_key(&second_addr));
                assert!(
                    forward_packet(
                        &mut associations,
                        cap,
                        first_addr,
                        &server_socket,
                        &target,
                        b"first-early",
                        &mut tasks,
                    )
                    .is_err()
                );
                let mut buf = [0u8; 2048];
                assert!(
                    tokio::time::timeout(Duration::from_millis(40), backend.recv_from(&mut buf))
                        .await
                        .is_err(),
                    "packet reached backend before expiry"
                );

                // After one second, the slot is free and the next packet is delivered.
                expire_ended_associations(
                    &mut associations,
                    &mut ended,
                    ended_at + Duration::from_secs(1),
                );
                assert!(associations.is_empty());
                assert!(ended.is_empty());

                let (claimant, claimant_addr, msg) = if second_client_claims_slot {
                    (&second_client, second_addr, &b"second-next"[..])
                } else {
                    (&first_client, first_addr, &b"first-next"[..])
                };
                forward_packet(
                    &mut associations,
                    cap,
                    claimant_addr,
                    &server_socket,
                    &target,
                    msg,
                    &mut tasks,
                )
                .unwrap();
                assert_eq!(associations.len(), 1);
                assert!(associations.contains_key(&claimant_addr));

                let (n, peer) =
                    tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
                        .await
                        .expect("backend did not receive next packet")
                        .unwrap();
                assert_eq!(&buf[..n], msg);
                backend.send_to(&buf[..n], peer).await.unwrap();
                let n = tokio::time::timeout(Duration::from_secs(2), claimant.recv(&mut buf))
                    .await
                    .expect("client did not receive reply through new association")
                    .unwrap();
                assert_eq!(&buf[..n], msg);

                drop(associations);
                tasks.shutdown().await;
            }
        })
        .await
        .expect("limit expiry test timed out");
    }

    #[tokio::test]
    async fn panicked_association_task_is_tracked_and_expires() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut tasks: JoinSet<SocketAddr> = JoinSet::new();
            let client: SocketAddr = "127.0.0.1:4101".parse().unwrap();
            let other_client: SocketAddr = "127.0.0.1:4102".parse().unwrap();
            let orphan_client: SocketAddr = "127.0.0.1:4103".parse().unwrap();
            let base = Instant::now();
            let mut associations = HashMap::new();
            let mut ended = EndedQueue::new();

            // A panicked task whose map entry is already gone queues no deadline.
            let orphan_handle = tasks.spawn(async move { panic!("orphan panic") });
            let orphan_id = orphan_handle.id();
            associations.insert(orphan_client, closed_stub_association(orphan_handle, base));
            let orphan_joined = tasks.join_next_with_id().await;
            assert_eq!(
                orphan_joined.as_ref().unwrap().as_ref().unwrap_err().id(),
                orphan_id
            );
            associations.remove(&orphan_client);
            record_task_end(&mut associations, &mut ended, base, orphan_joined);
            assert!(ended.is_empty());

            // Cancelled tasks are ignored.
            let cancelled_handle = tasks.spawn(std::future::pending::<SocketAddr>());
            cancelled_handle.abort();
            let cancelled = tasks.join_next_with_id().await;
            assert!(
                cancelled
                    .as_ref()
                    .is_some_and(|r| r.as_ref().is_err_and(|e| e.is_cancelled()))
            );
            record_task_end(&mut associations, &mut ended, base, cancelled);
            assert!(ended.is_empty());

            let handle = tasks.spawn(async move { panic!("injected association panic") });
            let task_id = handle.id();
            associations.insert(client, closed_stub_association(handle, base));
            let live_handle = tasks.spawn(std::future::pending::<SocketAddr>());
            let live_id = live_handle.id();
            associations.insert(other_client, closed_stub_association(live_handle, base));

            let joined = tokio::time::timeout(Duration::from_secs(5), tasks.join_next_with_id())
                .await
                .unwrap();
            assert!(
                joined
                    .as_ref()
                    .is_some_and(|result| result.as_ref().is_err_and(|e| e.is_panic()))
            );
            record_task_end(&mut associations, &mut ended, base, joined);

            assert_eq!(
                ended.front().copied(),
                Some((base + Duration::from_secs(1), client, task_id))
            );
            assert_eq!(associations.len(), 2);
            expire_ended_associations(
                &mut associations,
                &mut ended,
                base + Duration::from_millis(999),
            );
            assert_eq!(associations.len(), 2);
            expire_ended_associations(&mut associations, &mut ended, base + Duration::from_secs(1));
            assert_eq!(associations.len(), 1);
            assert!(!associations.contains_key(&client));
            assert_eq!(associations[&other_client].join_handle.id(), live_id);
            assert!(ended.is_empty());
            drop(associations);
            tasks.shutdown().await;
        })
        .await
        .expect("panic association test timed out");
    }

    #[tokio::test]
    async fn reader_pause_after_receive_error_advances_paused_clock() {
        let target_port = closed_low_port().await;
        let target_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, target_port));
        let forward_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        forward_socket.connect(target_addr).await.unwrap();

        forward_socket.send(b"induce").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            forward_socket.ready(Interest::ERROR),
        )
        .await
        .expect("ICMP refusal did not arrive")
        .unwrap();

        let target = bind_specific_loopback(target_port).await;
        target
            .send_to(b"after-refusal", forward_socket.local_addr().unwrap())
            .await
            .unwrap();

        let server_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_address = client.local_addr().unwrap();
        let last_active = Arc::new(Mutex::new(Instant::now()));

        tokio::time::pause();
        let start = Instant::now();
        let mut task = Task(tokio::spawn(run_forward_from_target_task(
            forward_socket,
            server_socket,
            client_address,
            last_active,
        )));

        let mut buf = [0u8; 64];
        let received = tokio::select! {
            _ = real_timeout() => panic!("test timed out"),
            result = client.recv(&mut buf) => result,
            joined = &mut task.0 => panic!("reader task ended before relaying: {:?}", joined),
        };
        let n = received.unwrap();
        assert_eq!(&buf[..n], b"after-refusal");
        assert!(
            start.elapsed() >= RECV_ERROR_PAUSE,
            "paused clock advanced by {:?}, expected at least {RECV_ERROR_PAUSE:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn queued_datagram_is_sent_before_receiver_pauses_on_refusal() {
        let target_port = closed_low_port().await;
        let target_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, target_port));
        let forward_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        forward_socket.connect(target_addr).await.unwrap();

        let server_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_address = client.local_addr().unwrap();
        let (tx, rx) = channel(4);
        let mut forward = std::pin::pin!(forward_on_socket(
            client_address,
            server_socket,
            forward_socket.clone(),
            Arc::new(Mutex::new(Instant::now())),
            rx,
        ));

        assert!(futures::poll!(forward.as_mut()).is_pending());
        forward_socket.send(b"induce").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            forward_socket.ready(Interest::ERROR),
        )
        .await
        .expect("ICMP refusal did not arrive")
        .unwrap();

        let backend = bind_specific_loopback(target_port).await;
        tx.try_send(b"request".to_vec().into_boxed_slice()).unwrap();

        // No timer runs, so the paused clock only moves if the receiver sleeps on the refusal.
        tokio::time::pause();
        let start = Instant::now();
        tokio::select! {
            _ = real_timeout() => panic!("test timed out"),
            _ = async {
                assert!(futures::poll!(forward.as_mut()).is_pending());

                let mut request = [0u8; 64];
                let (n, peer) = tokio::select! {
                    _ = forward.as_mut() => panic!("forward tasks ended"),
                    result = backend.recv_from(&mut request) => result.unwrap(),
                };
                assert_eq!(&request[..n], b"request");
                backend.send_to(b"reply", peer).await.unwrap();

                let mut reply = [0u8; 64];
                let n = tokio::select! {
                    _ = forward.as_mut() => panic!("forward tasks ended"),
                    result = client.recv(&mut reply) => result.unwrap(),
                };
                assert_eq!(&reply[..n], b"reply");
            } => {}
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn idle_cleanup_keeps_finished_association_until_queue_expiry() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut tasks: JoinSet<SocketAddr> = JoinSet::new();
            let client: SocketAddr = "127.0.0.1:4201".parse().unwrap();
            let old = Instant::now();
            let now = old + Duration::from_secs(500);

            let join_handle = tasks.spawn(async move { client });
            while !join_handle.is_finished() {
                tokio::task::yield_now().await;
            }
            let task_id = join_handle.id();
            let (tx, rx) = channel::<Box<[u8]>>(4);
            drop(rx);
            let association = Association {
                last_active: Arc::new(Mutex::new(old)),
                tx,
                join_handle,
                timeout_secs: 5,
                target_address: net_location(9),
            };
            let mut associations = HashMap::from([(client, association)]);
            let mut ended = EndedQueue::new();

            record_task_end(
                &mut associations,
                &mut ended,
                now,
                Some(Ok((task_id, client))),
            );
            // now is far past last_active + timeout_secs, but the ended queue owns removal.
            cleanup_associations(
                &mut associations,
                &mut ended,
                now + Duration::from_millis(999),
            );
            assert_eq!(associations.len(), 1);
            assert_eq!(ended.len(), 1);

            cleanup_associations(&mut associations, &mut ended, now + Duration::from_secs(1));
            assert!(associations.is_empty());
            assert!(ended.is_empty());
            tasks.shutdown().await;
        })
        .await
        .expect("idle cleanup ended-association test timed out");
    }

    #[tokio::test]
    async fn shutdown_preserves_ready_receive_errors_but_not_successful_packets() {
        for fail in [false, true] {
            let (send_stop, mut stop) = oneshot::channel();
            send_stop.send(()).unwrap();
            let received = if fail {
                Err(std::io::Error::other("receive failed"))
            } else {
                Ok(42)
            };
            let result = receive_until_stopped(std::future::ready(received), &mut stop).await;
            if fail {
                assert_eq!(result.unwrap_err().to_string(), "receive failed");
            } else {
                assert_eq!(result.unwrap(), None);
            }
        }
        let (send_stop, mut stop) = oneshot::channel();
        drop(send_stop);
        assert_eq!(
            receive_until_stopped(std::future::pending::<std::io::Result<()>>(), &mut stop)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn association_cap_preserves_existing_clients_and_recovers_after_cleanup() {
        let backend = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let server = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let target = UdpTargetData {
            addresses: Destinations::new(vec![
                format!("127.0.0.1:{}", backend.local_addr().unwrap().port())
                    .parse()
                    .unwrap(),
            ])
            .unwrap(),
            association_timeout_secs: 5,
            queue_capacity: NonZeroU16::new(8).unwrap(),
        };
        let mut associations = HashMap::new();
        let mut ended = EndedQueue::new();
        let mut tasks = JoinSet::new();
        let first = "127.0.0.1:1".parse().unwrap();
        let second = "127.0.0.1:2".parse().unwrap();
        let cap = NonZeroUsize::new(1);
        let mut bytes = [0; 32];

        forward_packet(
            &mut associations,
            cap,
            first,
            &server,
            &target,
            b"first",
            &mut tasks,
        )
        .unwrap();
        let (length, peer) = backend.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"first");
        forward_packet(
            &mut associations,
            cap,
            second,
            &server,
            &target,
            b"dropped",
            &mut tasks,
        )
        .unwrap();
        assert!(!associations.contains_key(&second));
        forward_packet(
            &mut associations,
            cap,
            first,
            &server,
            &target,
            b"existing",
            &mut tasks,
        )
        .unwrap();
        let (length, same_peer) = backend.recv_from(&mut bytes).await.unwrap();
        assert_eq!(peer, same_peer);
        assert_eq!(&bytes[..length], b"existing");

        *associations[&first].last_active.lock() = Instant::now() - Duration::from_secs(10);
        cleanup_associations(&mut associations, &mut ended, Instant::now());
        assert!(associations.is_empty());
        forward_packet(
            &mut associations,
            cap,
            second,
            &server,
            &target,
            b"new",
            &mut tasks,
        )
        .unwrap();
        let (length, _) = backend.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"new");

        forward_packet(
            &mut associations,
            None,
            first,
            &server,
            &target,
            b"unlimited",
            &mut tasks,
        )
        .unwrap();
        assert_eq!(associations.len(), 2);
        let (length, _) = backend.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"unlimited");
        drop(associations);
        tasks.shutdown().await;
    }

    #[tokio::test]
    async fn associations_relay_to_ipv4_and_ipv6_targets() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for bind_address in ["0.0.0.0:0", "[::]:0"] {
                let backend = UdpSocket::bind(bind_address).await.unwrap();
                let bound = backend.local_addr().unwrap();
                let upstream = SocketAddr::new(
                    if bound.is_ipv4() {
                        "127.0.0.1".parse().unwrap()
                    } else {
                        "::1".parse().unwrap()
                    },
                    bound.port(),
                );
                let server = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
                let client = UdpSocket::bind("0.0.0.0:0").await.unwrap();
                let client_address = SocketAddr::new(
                    "127.0.0.1".parse().unwrap(),
                    client.local_addr().unwrap().port(),
                );
                let (tx, rx) = channel(1);
                let task = Task(tokio::spawn(run_forward_tasks(
                    client_address,
                    server,
                    upstream.to_string().parse().unwrap(),
                    Arc::new(Mutex::new(Instant::now())),
                    rx,
                )));
                tx.send(b"request".to_vec().into_boxed_slice())
                    .await
                    .unwrap();
                let mut bytes = [0; 32];
                let (length, peer) = backend.recv_from(&mut bytes).await.unwrap();
                assert_eq!(&bytes[..length], b"request");
                assert_eq!(peer.is_ipv4(), bound.is_ipv4());
                backend.send_to(b"response", peer).await.unwrap();
                let length = client.recv(&mut bytes).await.unwrap();
                assert_eq!(&bytes[..length], b"response");
                drop(task);
            }
        })
        .await
        .expect("UDP relay timed out");
    }

    fn net_location(port: u16) -> NetLocation {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    fn failing_name_location(port: u16) -> NetLocation {
        // The embedded space fails name lookup locally without a DNS query.
        NetLocation {
            address: "invalid host name".to_owned(),
            port,
        }
    }

    // Uses ports below the ephemeral range (32768) so an ephemeral bind cannot steal a reopened port.
    const LOW_PORT_MIN: u16 = 1024;
    const LOW_PORT_END: u16 = 32768;

    static NEXT_LOW_PORT: AtomicUsize = AtomicUsize::new(0);

    async fn bind_low_loopback() -> UdpSocket {
        let span = usize::from(LOW_PORT_END - LOW_PORT_MIN);
        let pid_offset = (std::process::id() as usize).wrapping_mul(977) % span;
        let start = (pid_offset + NEXT_LOW_PORT.fetch_add(31, Ordering::Relaxed)) % span;
        for offset in 0..span {
            let port = LOW_PORT_MIN + ((start + offset) % span) as u16;
            match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                Ok(socket) => return socket,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                Err(e) => panic!("failed to bind low UDP port {port}: {e}"),
            }
        }
        panic!("no low UDP port available");
    }

    // Drops the sender on a real thread to signal timeout without a Tokio timer.
    fn real_timeout() -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(10));
            drop(tx);
        });
        rx
    }

    async fn closed_low_port() -> u16 {
        let socket = bind_low_loopback().await;
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        port
    }

    async fn bind_specific_loopback(port: u16) -> UdpSocket {
        for _ in 0..50 {
            match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                Ok(socket) => return socket,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(e) => panic!("failed to bind UDP port {port}: {e}"),
            }
        }
        panic!("UDP port {port} remained in use");
    }

    async fn spawn_test_server(
        addresses: Vec<NetLocation>,
        max_associations: Option<NonZeroUsize>,
    ) -> (SocketAddr, oneshot::Sender<()>, Task<std::io::Result<()>>) {
        let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_address = server_socket.local_addr().unwrap();
        let target_data = Arc::new(UdpTargetData {
            addresses: Destinations::new(addresses).unwrap(),
            association_timeout_secs: 60,
            queue_capacity: NonZeroU16::new(64).unwrap(),
        });
        let mut lookup_table = IpLookupTable::new();
        let IpMask(addr, masklen) = IpMask::all();
        assert!(lookup_table.insert(addr, masklen, target_data).is_none());
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = Task(tokio::spawn(run_udp_server(
            server_socket,
            server_address,
            false,
            max_associations,
            lookup_table,
            60,
            stop_rx,
        )));
        (server_address, stop_tx, task)
    }

    async fn exchange_once(
        client: &UdpSocket,
        backend: &UdpSocket,
        server_addr: SocketAddr,
        msg: &[u8],
    ) {
        client.send_to(msg, server_addr).await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(2), backend.recv_from(&mut buf))
            .await
            .expect("backend did not receive packet")
            .unwrap();
        assert_eq!(&buf[..n], msg);
        backend.send_to(&buf[..n], peer).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
            .await
            .expect("client did not receive reply")
            .unwrap();
        assert_eq!(&buf[..n], msg);
    }

    #[tokio::test]
    async fn listener_client_recovers_failed_lookup_after_grace() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let backend = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let backend_port = backend.local_addr().unwrap().port();
            let (server_addr, _stop, _server) = spawn_test_server(
                vec![
                    failing_name_location(backend_port),
                    net_location(backend_port),
                ],
                NonZeroUsize::new(1),
            )
            .await;
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

            let start = Instant::now();
            let mut buf = [0u8; 2048];
            let (n, peer) = loop {
                client.send_to(b"from-first", server_addr).await.unwrap();
                if let Ok(Ok(received)) =
                    tokio::time::timeout(Duration::from_millis(25), backend.recv_from(&mut buf))
                        .await
                {
                    break received;
                }
            };
            assert_eq!(&buf[..n], b"from-first");
            assert!(
                start.elapsed() >= Duration::from_secs(1),
                "backend received a packet before one second: {:?}",
                start.elapsed()
            );

            backend.send_to(b"reply", peer).await.unwrap();
            let n = client.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"reply");
        })
        .await
        .expect("client did not recover within 10 s");
    }

    #[tokio::test]
    async fn listener_limit_slot_freed_after_grace_for_second_client() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let backend = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let backend_port = backend.local_addr().unwrap().port();
            let (server_addr, _stop, _server) = spawn_test_server(
                vec![
                    failing_name_location(backend_port),
                    net_location(backend_port),
                ],
                NonZeroUsize::new(1),
            )
            .await;
            let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

            let start = Instant::now();
            first.send_to(b"first-initial", server_addr).await.unwrap();

            let mut buf = [0u8; 2048];
            let (n, peer) = loop {
                second.send_to(b"from-second", server_addr).await.unwrap();
                if let Ok(Ok(received)) =
                    tokio::time::timeout(Duration::from_millis(25), backend.recv_from(&mut buf))
                        .await
                {
                    break received;
                }
            };
            assert_eq!(&buf[..n], b"from-second");
            assert!(
                start.elapsed() >= Duration::from_secs(1),
                "second client took slot before one second: {:?}",
                start.elapsed()
            );

            backend.send_to(b"second-reply", peer).await.unwrap();
            let n = second.recv(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"second-reply");
            assert!(
                tokio::time::timeout(Duration::from_millis(50), first.recv(&mut buf))
                    .await
                    .is_err(),
                "first client unexpectedly received second client's reply"
            );
        })
        .await
        .expect("second client did not take slot within 10 s");
    }

    #[tokio::test]
    async fn target_starting_after_first_packet_recovers_replies() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let target_port = closed_low_port().await;
            let backend_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, target_port));
            let (server_addr, _stop, _server) =
                spawn_test_server(vec![net_location(target_port)], None).await;
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

            client.send_to(b"while-down", server_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            client.send_to(b"while-down-2", server_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;

            let backend = bind_specific_loopback(target_port).await;
            assert_eq!(backend.local_addr().unwrap(), backend_addr);
            for i in 0..8 {
                exchange_once(
                    &client,
                    &backend,
                    server_addr,
                    format!("after-{i}").as_bytes(),
                )
                .await;
            }
        })
        .await
        .expect("UDP target restart recovery timed out");
    }

    #[tokio::test]
    async fn replies_continue_after_repeated_refusals() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let target_port = closed_low_port().await;
            let backend_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, target_port));
            let (server_addr, _stop, _server) =
                spawn_test_server(vec![net_location(target_port)], None).await;
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

            for cycle in 0..3 {
                // Packets are spaced so the reader consumes ICMP errors rather than the sender.
                for i in 0..6 {
                    client
                        .send_to(format!("refused-{cycle}-{i}").as_bytes(), server_addr)
                        .await
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                let mut buf = [0u8; 2048];
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), client.recv(&mut buf))
                        .await
                        .is_err(),
                    "client unexpectedly received a reply while target was down"
                );

                let backend = bind_specific_loopback(target_port).await;
                assert_eq!(backend.local_addr().unwrap(), backend_addr);
                for i in 0..8 {
                    exchange_once(
                        &client,
                        &backend,
                        server_addr,
                        format!("reply-{cycle}-{i}").as_bytes(),
                    )
                    .await;
                }
                drop(backend);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("repeated refusal recovery timed out");
    }

    #[tokio::test]
    async fn recv_refusals_do_not_count_as_activity_and_reader_continues() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let target_port = closed_low_port().await;
            let target_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, target_port));
            let forward_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            forward_socket.connect(target_addr).await.unwrap();
            let server_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let client_address = client.local_addr().unwrap();

            let baseline = Instant::now();
            let last_active = Arc::new(Mutex::new(baseline));
            let task = Task(tokio::spawn(run_forward_from_target_task(
                forward_socket.clone(),
                server_socket,
                client_address,
                last_active.clone(),
            )));

            for _ in 0..5 {
                let _ = forward_socket.send(b"refused").await;
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert!(!task.0.is_finished(), "reader exited on ICMP refusal");
            assert_eq!(*last_active.lock(), baseline);

            let backend = bind_specific_loopback(target_port).await;
            let forward_addr = forward_socket.local_addr().unwrap();
            backend.send_to(b"live", forward_addr).await.unwrap();
            let mut buf = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(1), client.recv(&mut buf))
                .await
                .expect("client did not receive reply after refusals")
                .unwrap();
            assert_eq!(&buf[..n], b"live");
            assert!(*last_active.lock() > baseline);
        })
        .await
        .expect("reader refusal activity test timed out");
    }

    #[tokio::test]
    async fn failed_sends_do_not_count_as_activity() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let forward_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            forward_socket.connect("127.0.0.1:9").await.unwrap();
            socket2::SockRef::from(&forward_socket)
                .shutdown(Shutdown::Both)
                .unwrap();

            let baseline = Instant::now();
            let last_active = Arc::new(Mutex::new(baseline));
            let (tx, rx) = channel(8);
            let task = Task(tokio::spawn(run_forward_to_target_task(
                rx,
                Arc::new(forward_socket),
                last_active.clone(),
            )));

            for i in 0..10u8 {
                tx.send(vec![i].into_boxed_slice()).await.unwrap();
            }
            let start = Instant::now();
            while tx.capacity() < 8 {
                assert!(start.elapsed() < Duration::from_secs(1));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(*last_active.lock(), baseline);
            assert!(!task.0.is_finished(), "sender exited on send error");
        })
        .await
        .expect("failed send activity test timed out");
    }

    #[tokio::test]
    async fn pending_icmp_error_send_is_retried_once() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let target_port = closed_low_port().await;
            let target_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, target_port));
            let forward_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            forward_socket.connect(target_addr).await.unwrap();

            // Waits until the socket holds the refusal before binding the listener on that port.
            forward_socket.send(b"induce").await.unwrap();
            tokio::time::timeout(
                Duration::from_secs(1),
                forward_socket.ready(Interest::ERROR),
            )
            .await
            .expect("ICMP refusal did not arrive")
            .unwrap();

            let listener = bind_specific_loopback(target_port).await;

            let baseline = Instant::now();
            let last_active = Arc::new(Mutex::new(baseline));
            let (tx, rx) = channel(4);
            let task = Task(tokio::spawn(run_forward_to_target_task(
                rx,
                forward_socket,
                last_active.clone(),
            )));
            tx.send(b"retry-me".to_vec().into_boxed_slice())
                .await
                .unwrap();

            let mut buf = [0u8; 64];
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), listener.recv_from(&mut buf))
                .await
                .expect("listener did not receive retried packet")
                .unwrap();
            assert_eq!(&buf[..n], b"retry-me");
            assert!(*last_active.lock() > baseline);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), listener.recv_from(&mut buf))
                    .await
                    .is_err(),
                "packet was sent more than once"
            );
            drop(task);
        })
        .await
        .expect("send retry test timed out");
    }

    #[tokio::test]
    async fn failed_send_is_retried_exactly_once() {
        for (outcomes, expected_calls, succeeds) in [
            (&[true][..], 1, true),
            (&[false, true][..], 2, true),
            (&[false, false][..], 2, false),
        ] {
            let mut outcomes = outcomes.iter().copied();
            let mut calls = 0;
            let result = send_with_retry(|| {
                calls += 1;
                std::future::ready(if outcomes.next().unwrap() {
                    Ok(1)
                } else {
                    Err(std::io::Error::other("send failed"))
                })
            })
            .await;
            assert_eq!(calls, expected_calls);
            assert_eq!(result.is_ok(), succeeds);
        }
    }
}
