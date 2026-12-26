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

    let mut min_association_timeout_secs = u32::MAX;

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
        min_association_timeout_secs = min_association_timeout_secs.min(association_timeout_secs);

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

    println!("Listening (UDP): {}", server_socket.local_addr()?);

    let mut buf = [0u8; MAX_UDP_PACKET_SIZE];

    let mut associations = Associations::new(server_socket, max_associations);
    let cleanup_interval = Duration::from_secs(min_association_timeout_secs as u64);
    let mut cleanup = interval_at(Instant::now() + cleanup_interval, cleanup_interval);

    let result = loop {
        let received = tokio::select! {
            _ = cleanup.tick() => {
                associations.cleanup(Instant::now());
                continue;
            }
            Some(joined) = associations.tasks.join_next_with_id() => {
                associations.record_end(Instant::now(), joined);
                continue;
            }
            received = receive_until_stopped(
                associations.server_socket.recv_from(&mut buf),
                &mut stop,
            ) => received,
        };
        let (len, addr) = match received {
            Ok(Some(packet)) => packet,
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        };

        associations.expire_ended(Instant::now());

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

        // Sends can fail if the channel is full.
        if let Err(e) = associations.forward(addr, target_data, &buf[..len]) {
            debug!("Failed to enqueue UDP packet: {}", e);
        }
    };
    // Association tasks retain the listening socket, including expired tasks
    // whose cancellation has not completed yet. Join all before rebinding.
    associations.tasks.shutdown().await;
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

/// The associations of one listener and their tasks.
struct Associations {
    server_socket: Arc<UdpSocket>,
    limit: Option<NonZeroUsize>,
    active: HashMap<SocketAddr, Association>,
    // Stores (deadline, client address, task id) for ended associations in deadline order.
    ended: VecDeque<(Instant, SocketAddr, Id)>,
    tasks: JoinSet<SocketAddr>,
}

impl Associations {
    fn new(server_socket: UdpSocket, limit: Option<NonZeroUsize>) -> Self {
        Self {
            server_socket: Arc::new(server_socket),
            limit,
            active: HashMap::new(),
            ended: VecDeque::new(),
            tasks: JoinSet::new(),
        }
    }

    fn forward(
        &mut self,
        client_address: SocketAddr,
        target_data: &UdpTargetData,
        packet: &[u8],
    ) -> std::io::Result<()> {
        let at_capacity = self
            .limit
            .is_some_and(|limit| self.active.len() >= limit.get());
        let association = match self.active.entry(client_address) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(_) if at_capacity => return Ok(()),
            Entry::Vacant(entry) => {
                let target_address = target_data.addresses.next();
                debug!(
                    "Creating new association: {} -> {}",
                    client_address, target_address
                );
                entry.insert(Association::new(
                    client_address,
                    self.server_socket.clone(),
                    target_address.clone(),
                    target_data.association_timeout_secs,
                    target_data.queue_capacity,
                    &mut self.tasks,
                ))
            }
        };
        association.try_send(packet)
    }

    fn record_end(&mut self, now: Instant, joined: Result<(Id, SocketAddr), JoinError>) {
        let (task_id, client_address) = match joined {
            Ok(ended) => ended,
            Err(join_error) if join_error.is_panic() => {
                // JoinError carries no client address, so find the association by task id.
                let task_id = join_error.id();
                let Some((client_address, association)) = self
                    .active
                    .iter()
                    .find(|(_, association)| association.join_handle.id() == task_id)
                else {
                    return;
                };
                warn!(
                    "UDP association for client {} to target {} failed: {}",
                    client_address, association.target_address, join_error
                );
                (task_id, *client_address)
            }
            Err(_) => return,
        };
        self.ended
            .push_back((now + ENDED_ASSOCIATION_GRACE, client_address, task_id));
    }

    fn expire_ended(&mut self, now: Instant) {
        while let Some(&(deadline, client_address, task_id)) = self.ended.front()
            && deadline <= now
        {
            self.ended.pop_front();
            if self
                .active
                .get(&client_address)
                .is_some_and(|association| association.join_handle.id() == task_id)
            {
                debug!("Removing ended association: {:?}", client_address);
                self.active.remove(&client_address);
            }
        }
    }

    fn cleanup(&mut self, now: Instant) {
        self.expire_ended(now);
        self.active.retain(|address, association| {
            let last_active = *association.last_active.lock();
            // Finished tasks are removed through the ended queue, not by idle timeout.
            let keep = association.join_handle.is_finished()
                || now.saturating_duration_since(last_active)
                    < Duration::from_secs(association.timeout_secs as u64);
            if !keep {
                debug!("Removing association: {:?}", address);
            }
            keep
        });
    }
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
    use std::future::pending;
    use std::net::{Ipv4Addr, Shutdown};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::Interest;

    /// Runs the destination scenarios of `tcp::destinations_tests` through `Associations::forward`.
    pub(crate) async fn destinations(
        sites: [Site; 2],
        max_associations: Option<NonZeroUsize>,
        steps: &'static [Step],
    ) {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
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
        let mut associations = Associations::new(server, max_associations);
        let mut clients: Vec<UdpSocket> = Vec::new();
        for &step in steps {
            while clients.len() <= step.client() {
                clients.push(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            }
            let socket = &clients[step.client()];
            let address = socket.local_addr().unwrap();
            if let Step::Closed(_) = step {
                // Idle cleanup removes the association the same way.
                associations.active.remove(&address);
                continue;
            }
            associations.forward(address, &target, b"ping").unwrap();
            let mut byte = [0];
            let outcome = if !associations.active.contains_key(&address) {
                Step::Refused(step.client())
            } else {
                tokio::select! {
                    received = socket.recv_from(&mut byte) => {
                        received.unwrap();
                        Step::Hit(step.client(), byte[0])
                    }
                    ended = async {
                        loop {
                            match associations.tasks.join_next().await {
                                Some(Ok(client)) => break client,
                                // The task of an association that was removed.
                                Some(Err(error)) => assert!(error.is_cancelled(), "{error}"),
                                None => pending().await,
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
        associations.tasks.shutdown().await;
    }

    #[tokio::test]
    async fn configured_packet_budget_bounds_bursts_before_tasks_can_drain() {
        let server = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let target = UdpTargetData {
            addresses: Destinations::new(vec!["127.0.0.1:9".parse::<NetLocation>().unwrap()])
                .unwrap(),
            association_timeout_secs: 200,
            queue_capacity: NonZeroU16::new(8).unwrap(),
        };
        let mut associations = Associations::new(server, NonZeroUsize::new(128));
        for port in 1..=129 {
            let client = SocketAddr::from(([127, 0, 0, 1], port));
            associations.forward(client, &target, b"first").unwrap();
        }
        assert_eq!(associations.active.len(), 128);
        assert_eq!(associations.tasks.len(), 128);
        let client = SocketAddr::from(([127, 0, 0, 1], 1));
        let packet = vec![0; MAX_UDP_PACKET_SIZE];
        for _ in 1..8 {
            associations.forward(client, &target, &packet).unwrap();
        }
        assert!(associations.forward(client, &target, &packet).is_err());
        assert_eq!(associations.active[&client].tx.capacity(), 0);
        assert_eq!(associations.active[&client].tx.max_capacity(), 8);
        // Capacity is reserved before copying, including while DNS/setup has not run.
        assert_eq!(128 * 8 * MAX_UDP_PACKET_SIZE, 64 * 1024 * 1024);
        associations.tasks.shutdown().await;
        assert!(associations.tasks.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn cleanup_uses_monotonic_idle_time() {
        let mut associations = empty_associations().await;
        let (tx, mut rx) = channel(1);
        let association = Association {
            last_active: Arc::new(Mutex::new(Instant::now())),
            tx,
            join_handle: associations.tasks.spawn(pending()),
            timeout_secs: 5,
            target_address: net_location(9),
        };
        association.try_send(b"first").unwrap();
        assert!(association.try_send(b"full").is_err());
        assert_eq!(&*rx.recv().await.unwrap(), b"first");
        let address = "127.0.0.1:1".parse().unwrap();
        associations.active.insert(address, association);
        tokio::time::advance(Duration::from_secs(4)).await;
        associations.cleanup(Instant::now());
        assert_eq!(associations.active.len(), 1);
        // A concurrent activity update may be newer than cleanup's snapshot.
        *associations.active[&address].last_active.lock() = Instant::now() + Duration::from_secs(1);
        associations.cleanup(Instant::now());
        assert_eq!(associations.active.len(), 1);
        tokio::time::advance(Duration::from_secs(6)).await;
        associations.cleanup(Instant::now());
        assert!(associations.active.is_empty());
        associations.tasks.shutdown().await;
    }

    async fn empty_associations() -> Associations {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        Associations::new(server, None)
    }

    /// Runs `task` as the task of an association for `client` that accepts no packets.
    fn insert_stub(
        associations: &mut Associations,
        client: SocketAddr,
        last_active: Instant,
        task: impl Future<Output = SocketAddr> + Send + 'static,
    ) -> Id {
        let join_handle = associations.tasks.spawn(task);
        let task_id = join_handle.id();
        let association = Association {
            last_active: Arc::new(Mutex::new(last_active)),
            tx: channel(1).0,
            join_handle,
            timeout_secs: 200,
            target_address: net_location(9),
        };
        associations.active.insert(client, association);
        task_id
    }

    #[tokio::test]
    async fn ended_associations_expire_on_deadline_without_removing_newer_tasks() {
        let mut associations = empty_associations().await;
        let base = Instant::now();
        let addr = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));

        let old_id = insert_stub(&mut associations, addr(1), base, pending());
        associations.record_end(base, Ok((old_id, addr(1))));
        // A newer association replaced the old client entry after the task ended.
        let new_id = insert_stub(&mut associations, addr(1), base, pending());

        for port in 3..=5 {
            let task_id = insert_stub(&mut associations, addr(port), base, pending());
            associations.record_end(base + Duration::from_millis(100), Ok((task_id, addr(port))));
        }

        let late_id = insert_stub(&mut associations, addr(6), base, pending());
        associations.record_end(base + Duration::from_millis(200), Ok((late_id, addr(6))));
        assert_eq!(associations.ended.len(), 5);

        // Before the first deadlines, nothing expires.
        associations.expire_ended(base + Duration::from_millis(999));
        assert_eq!(associations.active.len(), 5);
        assert_eq!(associations.ended.len(), 5);

        // At one second after ending, the old entry leaves; the newer association stays.
        associations.expire_ended(base + Duration::from_secs(1));
        assert_eq!(associations.active.len(), 5);
        assert!(associations.active.contains_key(&addr(1)));
        assert_eq!(
            associations.active[&addr(1)].join_handle.id(),
            new_id,
            "newer association was removed"
        );
        assert_eq!(associations.ended.len(), 4);

        // All three entries with the same deadline expire in one pass.
        associations.expire_ended(base + Duration::from_millis(1100));
        assert_eq!(associations.active.len(), 2);
        assert!(associations.active.contains_key(&addr(1)));
        assert!(associations.active.contains_key(&addr(6)));
        assert_eq!(associations.ended.len(), 1);

        associations.expire_ended(base + Duration::from_millis(1200));
        assert_eq!(associations.active.len(), 1);
        assert!(associations.active.contains_key(&addr(1)));
        assert!(associations.ended.is_empty());

        // A task that ran for ten seconds gets its grace period after it ended.
        let ended_at = base + Duration::from_secs(10);
        let long_id = insert_stub(&mut associations, addr(2), base, pending());
        associations.record_end(ended_at, Ok((long_id, addr(2))));
        assert_eq!(*associations.active[&addr(2)].last_active.lock(), base);
        associations.expire_ended(ended_at + Duration::from_millis(999));
        assert!(associations.active.contains_key(&addr(2)));
        assert_eq!(associations.ended.len(), 1);
        associations.expire_ended(ended_at + Duration::from_secs(1));
        assert_eq!(associations.active.len(), 1);
        assert!(associations.active.contains_key(&addr(1)));
        assert!(associations.ended.is_empty());
        associations.tasks.shutdown().await;
    }

    #[tokio::test]
    async fn ended_associations_honor_limit_and_deliver_next_packet() {
        tokio::time::timeout(Duration::from_secs(10), async {
            for second_client_claims_slot in [false, true] {
                let backend = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let backend_port = backend.local_addr().unwrap().port();
                let server_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let target = UdpTargetData {
                    addresses: Destinations::new(vec![
                        failing_name_location(backend_port),
                        net_location(backend_port),
                    ])
                    .unwrap(),
                    association_timeout_secs: 60,
                    queue_capacity: NonZeroU16::new(8).unwrap(),
                };
                let first_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let second_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let first_addr = first_client.local_addr().unwrap();
                let second_addr = second_client.local_addr().unwrap();
                let mut associations = Associations::new(server_socket, NonZeroUsize::new(1));

                associations
                    .forward(first_addr, &target, b"initial")
                    .unwrap();
                let joined = tokio::time::timeout(
                    Duration::from_secs(5),
                    associations.tasks.join_next_with_id(),
                )
                .await
                .expect("failing lookup task did not end");
                assert!(joined.as_ref().is_some_and(|result| result.is_ok()));
                let ended_at = Instant::now();
                associations.record_end(ended_at, joined.unwrap());
                assert!(associations.active[&first_addr].tx.is_closed());

                // Before one second after task end, place and cap slot stay reserved.
                associations.expire_ended(ended_at + Duration::from_millis(900));
                assert_eq!(associations.active.len(), 1);
                associations
                    .forward(second_addr, &target, b"second-early")
                    .unwrap();
                assert!(!associations.active.contains_key(&second_addr));
                assert!(
                    associations
                        .forward(first_addr, &target, b"first-early")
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
                associations.expire_ended(ended_at + Duration::from_secs(1));
                assert!(associations.active.is_empty());
                assert!(associations.ended.is_empty());

                let (claimant, claimant_addr, msg) = if second_client_claims_slot {
                    (&second_client, second_addr, &b"second-next"[..])
                } else {
                    (&first_client, first_addr, &b"first-next"[..])
                };
                associations.forward(claimant_addr, &target, msg).unwrap();
                assert_eq!(associations.active.len(), 1);
                assert!(associations.active.contains_key(&claimant_addr));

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

                associations.tasks.shutdown().await;
            }
        })
        .await
        .expect("limit expiry test timed out");
    }

    #[tokio::test]
    async fn panicked_association_task_is_tracked_and_expires() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut associations = empty_associations().await;
            let client: SocketAddr = "127.0.0.1:4101".parse().unwrap();
            let other_client: SocketAddr = "127.0.0.1:4102".parse().unwrap();
            let orphan_client: SocketAddr = "127.0.0.1:4103".parse().unwrap();
            let base = Instant::now();

            // A panicked task whose map entry is already gone queues no deadline.
            let orphan_id = insert_stub(&mut associations, orphan_client, base, async {
                panic!("orphan panic")
            });
            let orphan_joined = associations.tasks.join_next_with_id().await;
            assert_eq!(
                orphan_joined.as_ref().unwrap().as_ref().unwrap_err().id(),
                orphan_id
            );
            associations.active.remove(&orphan_client);
            associations.record_end(base, orphan_joined.unwrap());
            assert!(associations.ended.is_empty());

            // Cancelled tasks are ignored.
            associations.tasks.spawn(pending()).abort();
            let cancelled = associations.tasks.join_next_with_id().await;
            assert!(
                cancelled
                    .as_ref()
                    .is_some_and(|r| r.as_ref().is_err_and(|e| e.is_cancelled()))
            );
            associations.record_end(base, cancelled.unwrap());
            assert!(associations.ended.is_empty());

            let task_id = insert_stub(&mut associations, client, base, async {
                panic!("injected association panic")
            });
            let live_id = insert_stub(&mut associations, other_client, base, pending());

            let joined = tokio::time::timeout(
                Duration::from_secs(5),
                associations.tasks.join_next_with_id(),
            )
            .await
            .unwrap();
            assert!(
                joined
                    .as_ref()
                    .is_some_and(|result| result.as_ref().is_err_and(|e| e.is_panic()))
            );
            associations.record_end(base, joined.unwrap());

            assert_eq!(
                associations.ended.front().copied(),
                Some((base + Duration::from_secs(1), client, task_id))
            );
            assert_eq!(associations.active.len(), 2);
            associations.expire_ended(base + Duration::from_millis(999));
            assert_eq!(associations.active.len(), 2);
            associations.expire_ended(base + Duration::from_secs(1));
            assert_eq!(associations.active.len(), 1);
            assert!(!associations.active.contains_key(&client));
            assert_eq!(associations.active[&other_client].join_handle.id(), live_id);
            assert!(associations.ended.is_empty());
            associations.tasks.shutdown().await;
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

        induce_refusal(&forward_socket).await;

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
        induce_refusal(&forward_socket).await;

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
            // The ended queue owns removal, whether or not the idle timeout has passed.
            for idle in [Duration::ZERO, Duration::from_secs(500)] {
                let mut associations = empty_associations().await;
                let client: SocketAddr = "127.0.0.1:4201".parse().unwrap();
                let last_active = Instant::now();
                let ended_at = last_active + idle;

                let task_id = insert_stub(
                    &mut associations,
                    client,
                    last_active,
                    async move { client },
                );
                while !associations.active[&client].join_handle.is_finished() {
                    tokio::task::yield_now().await;
                }

                associations.record_end(ended_at, Ok((task_id, client)));
                associations.cleanup(ended_at + Duration::from_millis(999));
                assert_eq!(associations.active.len(), 1);
                assert_eq!(associations.ended.len(), 1);

                associations.cleanup(ended_at + Duration::from_secs(1));
                assert!(associations.active.is_empty());
                assert!(associations.ended.is_empty());
                associations.tasks.shutdown().await;
            }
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
            receive_until_stopped(pending::<std::io::Result<()>>(), &mut stop)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn association_cap_preserves_existing_clients_and_recovers_after_cleanup() {
        let backend = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let server = UdpSocket::bind("0.0.0.0:0").await.unwrap();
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
        let mut associations = Associations::new(server, NonZeroUsize::new(1));
        let first = "127.0.0.1:1".parse().unwrap();
        let second = "127.0.0.1:2".parse().unwrap();
        let mut bytes = [0; 32];

        associations.forward(first, &target, b"first").unwrap();
        let (length, peer) = backend.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"first");
        associations.forward(second, &target, b"dropped").unwrap();
        assert!(!associations.active.contains_key(&second));
        associations.forward(first, &target, b"existing").unwrap();
        let (length, same_peer) = backend.recv_from(&mut bytes).await.unwrap();
        assert_eq!(peer, same_peer);
        assert_eq!(&bytes[..length], b"existing");

        *associations.active[&first].last_active.lock() = Instant::now() - Duration::from_secs(10);
        associations.cleanup(Instant::now());
        assert!(associations.active.is_empty());
        associations.forward(second, &target, b"new").unwrap();
        let (length, _) = backend.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"new");

        associations.limit = None;
        associations.forward(first, &target, b"unlimited").unwrap();
        assert_eq!(associations.active.len(), 2);
        let (length, _) = backend.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], b"unlimited");
        associations.tasks.shutdown().await;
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

    /// Sends to a closed port and returns once the socket holds the refusal, so that the port
    /// can be bound again.
    async fn induce_refusal(socket: &UdpSocket) {
        socket.send(b"induce").await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), socket.ready(Interest::ERROR))
            .await
            .expect("ICMP refusal did not arrive")
            .unwrap();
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
    async fn listener_frees_the_slot_of_a_failed_lookup_after_grace() {
        for second_client_claims_slot in [false, true] {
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
                let (claimant, other) = if second_client_claims_slot {
                    (&second, &first)
                } else {
                    (&first, &second)
                };

                let start = Instant::now();
                first.send_to(b"initial", server_addr).await.unwrap();

                let mut buf = [0u8; 2048];
                let (n, peer) = loop {
                    claimant.send_to(b"next", server_addr).await.unwrap();
                    if let Ok(Ok(received)) =
                        tokio::time::timeout(Duration::from_millis(25), backend.recv_from(&mut buf))
                            .await
                    {
                        break received;
                    }
                };
                assert_eq!(&buf[..n], b"next");
                assert!(
                    start.elapsed() >= Duration::from_secs(1),
                    "slot freed after {:?}, second client: {second_client_claims_slot}",
                    start.elapsed()
                );

                backend.send_to(b"reply", peer).await.unwrap();
                let n = claimant.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"reply");
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), other.recv(&mut buf))
                        .await
                        .is_err(),
                    "the other client received the reply"
                );
            })
            .await
            .unwrap_or_else(|_| {
                panic!("no recovery within 10 s, second client: {second_client_claims_slot}")
            });
        }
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

            induce_refusal(&forward_socket).await;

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
