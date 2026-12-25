// Forked from tokio's copy.rs and copy_bidirectional.rs.
//
// Changes:
// - Customizable buffer size
// - Don't bother initializing buffer
// - Read and write whenever there's a space
// - Circular buffer

use futures::ready;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::coop;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use crate::util::allocate_vec;

const DEFAULT_BUF_SIZE: usize = 16384;

#[derive(Debug)]
struct CopyBuffer {
    read_done: bool,
    need_flush: bool,
    start_index: usize,
    cache_length: usize,
    size: usize,
    buf: Box<[u8]>,
}

impl CopyBuffer {
    pub fn new(size: usize, need_initial_flush: bool) -> Self {
        let buf = allocate_vec(size);
        Self {
            read_done: false,
            need_flush: need_initial_flush,
            start_index: 0,
            cache_length: 0,
            size,
            buf: buf.into_boxed_slice(),
        }
    }

    pub fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
    {
        let coop = ready!(coop::poll_proceed(cx));

        loop {
            let mut read_pending = false;
            let mut write_pending = false;

            while !self.read_done && self.cache_length < self.size {
                let unused_start_index = (self.start_index + self.cache_length) % self.size;
                let unused_end_index_exclusive = if unused_start_index < self.start_index {
                    self.start_index
                } else {
                    self.size
                };

                let me = &mut *self;
                let mut buf =
                    ReadBuf::new(&mut me.buf[unused_start_index..unused_end_index_exclusive]);
                match reader.as_mut().poll_read(cx, &mut buf) {
                    Poll::Ready(val) => {
                        val?;
                        let n = buf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.cache_length += n;
                        }
                        coop.made_progress();
                    }
                    Poll::Pending => {
                        read_pending = true;
                        break;
                    }
                }
            }

            // If our buffer has some data, let's write it out!
            // Loop and try to write out as much as possible to minimize forwarding
            // latency, and so that we increase the chance we have an optimal read
            // with start_index at zero.
            while self.cache_length > 0 {
                let used_start_index = self.start_index;
                let used_end_index_exclusive =
                    std::cmp::min(self.start_index + self.cache_length, self.size);

                let me = &mut *self;
                match writer
                    .as_mut()
                    .poll_write(cx, &me.buf[used_start_index..used_end_index_exclusive])
                {
                    Poll::Ready(val) => {
                        let written = val?;
                        if written == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "write zero byte into writer",
                            )));
                        } else {
                            self.cache_length -= written;
                            if self.cache_length == 0 {
                                self.start_index = 0;
                            } else {
                                self.start_index = (self.start_index + written) % self.size;
                            }
                            self.need_flush = true;
                            coop.made_progress();
                        }
                    }
                    Poll::Pending => {
                        write_pending = true;
                        break;
                    }
                }
            }

            if self.need_flush {
                ready!(writer.as_mut().poll_flush(cx))?;
                self.need_flush = false;
                coop.made_progress();
            }

            // If we've written all the data and we've seen EOF, finish the transfer.
            if self.read_done && self.cache_length == 0 {
                return Poll::Ready(Ok(()));
            }

            // Previously we kept going until both read and write were pending, but
            // this might starve other tasks.
            if read_pending || write_pending {
                // If we got here,
                // 1) we hit read_pending on the current iteration.
                // 2) all data has been written successfully
                // 3) there is no data left to write and we need to read more.
                return Poll::Pending;
            }
        }
    }
}

enum TransferState {
    Running,
    ShuttingDown,
    Done,
}

struct CopyBidirectional<'a, A: ?Sized, B: ?Sized> {
    a: &'a mut A,
    b: &'a mut B,
    a_buf: CopyBuffer,
    b_buf: CopyBuffer,
    a_to_b: TransferState,
    b_to_a: TransferState,
}

fn transfer_one_direction<A, B>(
    cx: &mut Context<'_>,
    state: &mut TransferState,
    buf: &mut CopyBuffer,
    r: &mut A,
    w: &mut B,
) -> Poll<io::Result<()>>
where
    A: AsyncRead + Unpin + ?Sized,
    B: AsyncWrite + Unpin + ?Sized,
{
    let mut r = Pin::new(r);
    let mut w = Pin::new(w);

    loop {
        match state {
            TransferState::Running => {
                ready!(buf.poll_copy(cx, r.as_mut(), w.as_mut()))?;
                *state = TransferState::ShuttingDown;
            }
            TransferState::ShuttingDown => {
                ready!(w.as_mut().poll_shutdown(cx))?;
                *state = TransferState::Done;
            }
            TransferState::Done => return Poll::Ready(Ok(())),
        }
    }
}

impl<A, B> Future for CopyBidirectional<'_, A, B>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Unpack self into mut refs to each field to avoid borrow check issues.
        let CopyBidirectional {
            a,
            b,
            a_buf,
            b_buf,
            a_to_b,
            b_to_a,
        } = &mut *self;

        let a_to_b = transfer_one_direction(cx, a_to_b, &mut *a_buf, &mut *a, &mut *b);
        let b_to_a = transfer_one_direction(cx, b_to_a, &mut *b_buf, &mut *b, &mut *a);

        match (a_to_b, b_to_a) {
            (Poll::Ready(Err(e)), _) | (_, Poll::Ready(Err(e))) => Poll::Ready(Err(e)),
            (Poll::Ready(Ok(())), Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
            _ => Poll::Pending,
        }
    }
}

/// Copies data in both directions between `a` and `b`.
///
/// This function returns a future that will read from both streams,
/// writing any data read to the opposing stream.
/// This happens in both directions concurrently.
///
/// If an EOF is observed on one stream, [`shutdown()`] will be invoked on
/// the other, and reading from that stream will stop. Copying of data in
/// the other direction will continue.
///
/// The future will complete successfully once both directions of communication has been shut down.
/// A direction is shut down when the reader reports EOF,
/// at which point [`shutdown()`] is called on the corresponding writer. When finished,
/// it will return a tuple of the number of bytes copied from a to b
/// and the number of bytes copied from b to a, in that order.
///
/// [`shutdown()`]: crate::io::AsyncWriteExt::shutdown
///
/// # Errors
///
/// The future will immediately return an error if any IO operation on `a`
/// or `b` returns an error. Some data read from either stream may be lost (not
/// written to the other stream) in this case.
///
/// # Return value
///
/// Returns a tuple of bytes copied `a` to `b` and bytes copied `b` to `a`.
pub async fn copy_bidirectional<A, B>(
    a: &mut A,
    b: &mut B,
    a_need_initial_flush: bool,
    b_need_initial_flush: bool,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_bidirectional_with_sizes(
        a,
        b,
        a_need_initial_flush,
        b_need_initial_flush,
        DEFAULT_BUF_SIZE,
        DEFAULT_BUF_SIZE,
    )
    .await
}

/// Copies data in both directions between `a` and `b` using buffers of the specified size.
///
/// This method is the same as the [`copy_bidirectional()`], except that it allows you to set the
/// size of the internal buffers used when copying data.
pub async fn copy_bidirectional_with_sizes<A, B>(
    a: &mut A,
    b: &mut B,
    a_need_initial_flush: bool,
    b_need_initial_flush: bool,
    a_to_b_buf_size: usize,
    b_to_a_buf_size: usize,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    CopyBidirectional {
        a,
        b,
        // this is correctly reversed - CopyBuffer will copy from a (reader) to b (writer) using
        // a_buf, which means that the need_flush signal is for the writer (b), and vice versa for
        // b_buf.
        a_buf: CopyBuffer::new(a_to_b_buf_size, b_need_initial_flush),
        b_buf: CopyBuffer::new(b_to_a_buf_size, a_need_initial_flush),
        a_to_b: TransferState::Running,
        b_to_a: TransferState::Running,
    }
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::Xoshiro256PlusPlus, RngExt, SeedableRng};
    use std::io::ErrorKind;
    use std::task::Waker;
    use std::time::Duration;

    type TestRng = Xoshiro256PlusPlus;
    type Args = (bool, bool, usize, usize);
    type Delay = Option<Pin<Box<tokio::time::Sleep>>>;
    type IoPoll<T> = Poll<io::Result<T>>;

    #[derive(Clone, Copy)]
    struct Chaos {
        pct: u32,
        max: usize,
    }

    #[derive(Clone, Copy)]
    enum Fault {
        Read(usize),
        Write(usize),
        Zero(usize),
        Flush(usize),
        Shutdown,
    }

    fn fault_error(fault: Fault) -> io::Error {
        let (kind, msg) = match fault {
            Fault::Read(_) => (ErrorKind::ConnectionReset, "injected read error"),
            Fault::Write(_) => (ErrorKind::BrokenPipe, "injected write error"),
            Fault::Flush(_) => (ErrorKind::NotConnected, "injected flush error"),
            Fault::Zero(_) => (ErrorKind::WriteZero, "write zero byte into writer"),
            Fault::Shutdown => (ErrorKind::UnexpectedEof, "injected shutdown error"),
        };
        io::Error::new(kind, msg)
    }

    struct Stream {
        rng: TestRng,
        chaos: Chaos,
        data: Vec<u8>,
        pos: usize,
        unflushed: Vec<u8>,
        flushed: Vec<u8>,
        fault: Option<Fault>,
        flushes: usize,
        sent: usize,
        early_flushes: usize,
        block_at: usize,
        shutdown_done: bool,
        // (at, need): past pos >= at, holds until flushed >= need (or shutdown when need == 0).
        hold: Option<(usize, usize)>,
        held: Option<Waker>,
        delays: [Delay; 4],
        ops: usize,
    }

    fn make_stream(seed: u64, data: Vec<u8>, chaos: Chaos, hold: Option<(usize, usize)>) -> Stream {
        Stream {
            rng: TestRng::seed_from_u64(seed),
            chaos,
            data,
            pos: 0,
            unflushed: Vec::new(),
            flushed: Vec::new(),
            fault: None,
            flushes: 0,
            sent: 0,
            early_flushes: 0,
            block_at: usize::MAX,
            shutdown_done: false,
            hold,
            held: None,
            delays: [None, None, None, None],
            ops: 0,
        }
    }

    fn ensure(ok: bool, msg: &'static str) -> io::Result<()> {
        ok.then_some(()).ok_or_else(|| io::Error::other(msg))
    }

    fn sticky_pending(rng: &mut TestRng, pct: u32, d: &mut Delay, cx: &mut Context<'_>) -> bool {
        if d.is_none() && rng.random_range(0..100) < pct {
            *d = Some(Box::pin(tokio::time::sleep(Duration::from_millis(1))));
        }
        let waiting = d.as_mut().is_some_and(|s| s.as_mut().poll(cx).is_pending());
        if !waiting {
            *d = None;
        }
        waiting
    }

    impl AsyncRead for Stream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            b: &mut ReadBuf<'_>,
        ) -> IoPoll<()> {
            let me = self.get_mut();
            me.ops += 1;
            ensure(me.ops < 200_000, "read op limit")?;
            ensure(b.remaining() > 0, "read with full slice")?;
            match me.fault {
                Some(f @ Fault::Read(n)) if me.pos >= n => return Poll::Ready(Err(fault_error(f))),
                _ => {}
            }
            if sticky_pending(&mut me.rng, me.chaos.pct, &mut me.delays[0], cx) {
                return Poll::Pending;
            }
            if me.pos == me.data.len() {
                return Poll::Ready(Ok(()));
            }
            if let Some((at, need)) = me.hold {
                if me.pos >= at && (me.flushed.len() < need || (need == 0 && !me.shutdown_done)) {
                    me.held = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            let space = b.remaining().min(me.data.len() - me.pos);
            let n = me.rng.random_range(1..=me.chaos.max.min(space));
            b.put_slice(&me.data[me.pos..me.pos + n]);
            me.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Stream {
        fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> IoPoll<usize> {
            let me = self.get_mut();
            me.ops += 1;
            ensure(me.ops < 200_000, "write op limit")?;
            ensure(!me.shutdown_done, "written after shutdown")?;
            ensure(!buf.is_empty(), "write of empty slice")?;
            match me.fault {
                Some(f @ Fault::Write(n)) if me.sent >= n => {
                    return Poll::Ready(Err(fault_error(f)))
                }
                Some(Fault::Zero(n)) if me.sent >= n => return Poll::Ready(Ok(0)),
                _ => {}
            }
            if me.unflushed.len() >= me.block_at {
                me.held = Some(cx.waker().clone());
                return Poll::Pending;
            }
            if sticky_pending(&mut me.rng, me.chaos.pct, &mut me.delays[1], cx) {
                return Poll::Pending;
            }
            let n = me.rng.random_range(1..=me.chaos.max.min(buf.len()));
            me.unflushed.extend_from_slice(&buf[..n]);
            me.sent += n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll<()> {
            let me = self.get_mut();
            me.ops += 1;
            ensure(me.ops < 200_000, "flush op limit")?;
            ensure(!me.shutdown_done, "flushed after shutdown")?;
            if sticky_pending(&mut me.rng, me.chaos.pct, &mut me.delays[2], cx) {
                return Poll::Pending;
            }
            match me.fault {
                Some(f @ Fault::Flush(n)) if me.flushes == n => {
                    return Poll::Ready(Err(fault_error(f)))
                }
                _ => {}
            }
            me.flushed.append(&mut me.unflushed);
            me.early_flushes += usize::from(me.sent == 0);
            me.flushes += 1;
            if let Some(w) = me.held.take() {
                w.wake();
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll<()> {
            let me = self.get_mut();
            me.ops += 1;
            ensure(me.ops < 200_000, "shutdown op limit")?;
            ensure(!me.shutdown_done, "shut down twice")?;
            if let Some(f @ Fault::Shutdown) = me.fault {
                return Poll::Ready(Err(fault_error(f)));
            }
            if !me.unflushed.is_empty() {
                let msg = format!("shut down with {} unflushed bytes", me.unflushed.len());
                return Poll::Ready(Err(io::Error::other(msg)));
            }
            if sticky_pending(&mut me.rng, me.chaos.pct, &mut me.delays[3], cx) {
                return Poll::Pending;
            }
            me.shutdown_done = true;
            if let Some(w) = me.held.take() {
                w.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    async fn run_with_timeout(copy: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        tokio::time::timeout(Duration::from_secs(30), copy)
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "copy timed out"))?
    }

    async fn run_copy(a: &mut Stream, b: &mut Stream, args: Args) -> io::Result<()> {
        run_with_timeout(copy_bidirectional_with_sizes(
            a, b, args.0, args.1, args.2, args.3,
        ))
        .await
    }

    async fn run_default(
        a: &mut Stream,
        b: &mut Stream,
        flush_a: bool,
        flush_b: bool,
    ) -> io::Result<()> {
        run_with_timeout(copy_bidirectional(a, b, flush_a, flush_b)).await
    }

    fn random_bytes(rng: &mut TestRng, len: usize) -> Vec<u8> {
        (0..len).map(|_| rng.random::<u8>()).collect()
    }

    fn assert_delivered(actual: &[u8], expected: &[u8], dir: &str) {
        assert!(
            actual == expected,
            "{dir}: {} vs {} bytes",
            actual.len(),
            expected.len()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn seeded_bidirectional_copy() {
        for index in 0..100_u64 {
            let seed = 50_000 + index;
            eprintln!("seeded case {index} seed {seed}");
            let mut rng = TestRng::seed_from_u64(seed);
            let (buf_a, buf_b) = match index {
                0 => (1, 1),
                1 => (1, 64),
                2 => (64, 1),
                _ => (rng.random_range(1..=64), rng.random_range(1..=64)),
            };
            let limit = [64usize, 256, 1024, 4096][(index % 4) as usize];
            let la = rng.random_range(0..=limit);
            let lb = rng.random_range(0..=limit);
            let at = rng.random_range(1..=64);
            let need = rng.random_range(1..=64);
            let (l2, m2) = (la.max(2), lb.max(2));
            let (hold_a, hold_b, len_a, len_b) = match index % 5 {
                0 => (None, None, la, lb),
                1 => (Some((l2 / 2, m2 / 2)), Some((m2 / 2, l2 / 2)), l2, m2),
                2 => (Some((at, 0)), None, la.max(at + 1), lb),
                3 => (None, Some((at, 0)), la, lb.max(at + 1)),
                _ => (Some((at, need)), None, la.max(at + 1), lb.max(need)),
            };
            let data_a = random_bytes(&mut rng, len_a);
            let data_b = random_bytes(&mut rng, len_b);
            let chaos = Chaos {
                pct: if index % 2 == 0 {
                    0
                } else {
                    rng.random_range(1..20)
                },
                max: rng.random_range(1..=64),
            };
            let args = (rng.random_bool(0.5), rng.random_bool(0.5), buf_a, buf_b);
            let mut a = make_stream(seed, data_a.clone(), chaos, hold_a);
            let mut b = make_stream(seed + 1_000, data_b.clone(), chaos, hold_b);
            (a.block_at, b.block_at) = (rng.random_range(16..=128), rng.random_range(16..=128));
            run_copy(&mut a, &mut b, args).await.expect("copy failed");
            assert_delivered(&b.flushed, &data_a, "a->b");
            assert_delivered(&a.flushed, &data_b, "b->a");
            assert!(a.shutdown_done && b.shutdown_done, "shutdown");
        }

        // Both readers start held at 0; only pre-write flushes reach a writer before its first write.
        let cases = [
            (false, false, (0, 0), false),
            (true, false, (1, 0), true),
            (false, true, (0, 1), true),
        ];
        for (case_index, &(flush_a, flush_b, early, ok)) in cases.iter().enumerate() {
            let seed = 90_000 + case_index as u64;
            eprintln!("initial flush seed {seed} flags ({flush_a}, {flush_b})");
            let chaos = Chaos { pct: 30, max: 16 };
            let mut prng = TestRng::seed_from_u64(seed + 1);
            let (pre_a, pre_b) = (random_bytes(&mut prng, 4), random_bytes(&mut prng, 4));
            let (data_a, data_b) = (random_bytes(&mut prng, 64), random_bytes(&mut prng, 64));
            let mut a = make_stream(seed, data_a.clone(), chaos, Some((0, 1)));
            let mut b = make_stream(seed + 10, data_b.clone(), chaos, Some((0, 1)));
            (a.unflushed, b.unflushed) = (pre_a.clone(), pre_b.clone());
            let result = run_default(&mut a, &mut b, flush_a, flush_b).await;
            assert_eq!((a.early_flushes, b.early_flushes), early, "early flushes");
            if !ok {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut, "timeout");
                continue;
            }
            result.expect("initial flush failed to unblock");
            assert_delivered(&a.flushed, &[pre_a, data_b].concat(), "b->a order");
            assert_delivered(&b.flushed, &[pre_b, data_a].concat(), "a->b order");
            assert!(a.shutdown_done && b.shutdown_done, "shutdown");
        }

        // With no timer wakeups, a flush skipped while the reader or writer is pending stalls the copy.
        eprintln!("pinned flush seed 90100");
        let chaos = Chaos { pct: 0, max: 1 };
        let mut prng = TestRng::seed_from_u64(90_101);
        let (data_a, data_b) = (random_bytes(&mut prng, 3), random_bytes(&mut prng, 3));
        let mut a = make_stream(90_100, data_a.clone(), chaos, Some((2, 2)));
        let mut b = make_stream(90_110, data_b.clone(), chaos, Some((2, 2)));
        (a.block_at, b.block_at) = (1, 1);
        run_copy(&mut a, &mut b, (false, false, 3, 3))
            .await
            .expect("pinned copy failed");
        assert_delivered(&b.flushed, &data_a, "a->b");
        assert_delivered(&a.flushed, &data_b, "b->a");
        assert!(a.shutdown_done && b.shutdown_done, "shutdown");

        // Both inputs empty, both writers pre-buffered, both initial flushes requested.
        eprintln!("both initial flushes on empty inputs seed 91000");
        let chaos = Chaos { pct: 30, max: 16 };
        let mut prng = TestRng::seed_from_u64(91_001);
        let (pre_a, pre_b) = (random_bytes(&mut prng, 5), random_bytes(&mut prng, 6));
        let mut a = make_stream(91_000, Vec::new(), chaos, None);
        let mut b = make_stream(91_010, Vec::new(), chaos, None);
        (a.unflushed, b.unflushed) = (pre_a.clone(), pre_b.clone());
        run_default(&mut a, &mut b, true, true)
            .await
            .expect("both initial flushes failed");
        assert_delivered(&a.flushed, &pre_a, "a prefix");
        assert_delivered(&b.flushed, &pre_b, "b prefix");
        assert!(a.shutdown_done && b.shutdown_done, "shutdown");
    }

    #[tokio::test(start_paused = true)]
    async fn io_faults_and_write_zero() {
        let faults = [
            Fault::Read(0),
            Fault::Read(37),
            Fault::Write(0),
            Fault::Write(29),
            Fault::Flush(0),
            Fault::Flush(4),
            Fault::Zero(0),
            Fault::Zero(23),
        ];
        let faults = faults.into_iter().chain([Fault::Shutdown]).enumerate();
        for (row_index, fault) in faults {
            for on_a in [true, false] {
                for attempt in 0..4_u64 {
                    let seed = 700_000 + row_index as u64 * 1000 + u64::from(on_a) * 100 + attempt;
                    eprintln!("fault seed {seed} on_a {on_a} attempt {attempt}");
                    let mut rng = TestRng::seed_from_u64(seed);
                    let chaos = Chaos { pct: 25, max: 32 };
                    let mut a = make_stream(seed, random_bytes(&mut rng, 600), chaos, None);
                    let mut b = make_stream(seed + 1, random_bytes(&mut rng, 700), chaos, None);
                    let target = if on_a { &mut a } else { &mut b };
                    target.fault = Some(fault);
                    // Half of attempts keep the healthy direction's reader stuck forever after 100 bytes.
                    if attempt % 2 == 1 {
                        let held = if matches!(fault, Fault::Read(_)) == on_a {
                            &mut b
                        } else {
                            &mut a
                        };
                        held.hold = Some((100, usize::MAX));
                    }
                    let args = (attempt % 2 == 0, on_a, 7, 11);
                    let Err(err) = run_copy(&mut a, &mut b, args).await else {
                        panic!("expected error, got Ok");
                    };
                    let want = fault_error(fault);
                    let got = (err.kind(), err.to_string());
                    assert_eq!(got, (want.kind(), want.to_string()), "fault");
                }
            }
        }
    }
}
