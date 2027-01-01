//! Radio front-end abstraction for the slot engine.
//!
//! The engine only sees:
//! * a continuously drained downlink sample stream ([`DlStream`], a
//!   [`crate::stream::BufferedStream`] over any `SampleSource`), and
//! * an uplink server ([`UlServer`]) that is fed from the
//!   `rt::InjectionTable` by absolute UL sample index.
//!
//! How the uplink is paced is a property of the backend, captured in
//! [`UlPacing`]: the ZMQ gNB pulls blocks in lockstep with the samples it
//! sends, so the UE paces the serve to real time and never serves past the
//! *commit mark* — the UL sample index up to which the engine guarantees the
//! injection table is final (every UL_TTI request for earlier samples has
//! been issued and built). Serving beyond the mark would emit zeros where a
//! transmission is still being built; serving behind it is what gives the
//! lockstep gNB the uplink it needs before it will send more downlink. A
//! real SDR free-runs on its own clock: the commit mark still bounds the serve
//! (a block is written only once its uplink is final) but nothing paces it —
//! each block is handed to the device stamped with its air time, derived from
//! the shared receive [`TimeBase`] ([`TimedPushUlSink`]), and the device FIFO
//! back-pressures the writer. The fixed RX→TX sample offset of a
//! backend is reported by [`UlServer::tx_rx_offset`] and consumed by
//! `timing::SampleClock`; nothing else about the transport is visible.

use ferrite_common::{Error, Iq, Result};
use ferrite_radio::time::TimeBase;
use ferrite_radio::{GainControl, SampleSink};
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use crate::rt::InjectionTable;
pub use crate::stream::BufferedStream;

/// Downlink stream handed to the engine.
/// The downlink sample streams, one per receive antenna, read in lockstep
/// (the same sample index on every antenna). Antenna 0 carries the timing:
/// cell search and the SSB tracking read it alone, the slot loop reads all.
pub struct DlStream {
    chans: Vec<BufferedStream>,
    scratch: Vec<Iq>,
    /// Receive gain of the front end, when it has one (drives the AGC).
    gain: Option<Box<dyn GainControl + Send>>,
}

impl DlStream {
    /// `chans` must hold at least one stream.
    pub fn new(chans: Vec<BufferedStream>) -> Self {
        assert!(!chans.is_empty(), "at least one receive antenna");
        Self {
            chans,
            scratch: Vec::new(),
            gain: None,
        }
    }

    pub fn single(chan: BufferedStream) -> Self {
        Self::new(vec![chan])
    }

    /// Attach the front end's receive gain control.
    pub fn with_gain_control(mut self, gain: Box<dyn GainControl + Send>) -> Self {
        self.gain = Some(gain);
        self
    }

    pub fn gain_control(&mut self) -> Option<&mut (dyn GainControl + Send + 'static)> {
        self.gain.as_deref_mut()
    }

    pub fn nof_antennas(&self) -> usize {
        self.chans.len()
    }

    /// Samples consumed so far (identical on every antenna).
    pub fn position(&self) -> usize {
        self.chans[0].position()
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        for c in &mut self.chans {
            c.skip(n)?;
        }
        Ok(())
    }

    /// Read antenna 0 into `buf`; the other antennas advance by the same
    /// amount (their samples are dropped).
    pub fn read_exact(&mut self, buf: &mut [Iq]) -> Result<()> {
        self.chans[0].read_exact(buf)?;
        if self.chans.len() > 1 {
            self.scratch.resize(buf.len(), Iq::default());
            for c in &mut self.chans[1..] {
                c.read_exact(&mut self.scratch)?;
            }
        }
        Ok(())
    }

    /// Read `len` samples of every antenna into `out[antenna]`.
    pub fn read_exact_all(&mut self, len: usize, out: &mut Vec<Vec<Iq>>) -> Result<()> {
        out.resize_with(self.chans.len(), Vec::new);
        for (c, o) in self.chans.iter_mut().zip(out.iter_mut()) {
            o.resize(len, Iq::default());
            c.read_exact(o)?;
        }
        Ok(())
    }
}

/// How to pace the uplink serve.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UlPacing {
    /// Lockstep transport (ZMQ): serve at `pace_us` wall-clock per slot and
    /// never past the engine's commit mark ([`UlShared::committed`]).
    Lockstep { pace_us: f64 },
    /// Free-running device clock: serve as fast as the sink accepts.
    FreeRunning,
}

/// One uplink backend: a sink plus its pacing policy and calibration.
pub struct UlServer {
    pub sink: Box<dyn UlSink + Send>,
    pub pacing: UlPacing,
    /// Fixed RX→TX sample offset (see module doc).
    pub tx_rx_offset: i64,
    /// Samples per served block.
    pub block_len: usize,
    /// UL index the first served sample corresponds to.
    pub start_index: i64,
}

/// A sink that serves one block at a time from a fill function (abstracts the
/// pull (ZMQ) vs push (SDR) difference).
pub trait UlSink {
    /// Serve one block: `fill(counter, block)` places samples for absolute UL
    /// index `counter`; advance `counter` by the samples accepted. Returns
    /// `Ok(false)` if nothing was served (no request yet / would block).
    fn serve_block(
        &mut self,
        counter: &mut u64,
        block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [Iq]),
    ) -> Result<bool>;

    /// Transmit antennas (uplink streams) this sink carries.
    fn antennas(&self) -> usize {
        1
    }

    /// [`serve_block`](Self::serve_block) for every antenna: `fill(counter,
    /// blocks)` gets one zeroed block per antenna. A single-stream sink
    /// serves its one block.
    fn serve_antennas(
        &mut self,
        counter: &mut u64,
        block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [&mut [Iq]]),
    ) -> Result<bool> {
        self.serve_block(counter, block, &mut |c, b| fill(c, &mut [b]))
    }
}

/// ZMQ with one socket per transmit antenna (the gNB's `rx_port0..N`).
#[cfg(feature = "zmq")]
pub struct ZmqMultiUlSink(pub ferrite_radio::zmq::ZmqMultiSink);

#[cfg(feature = "zmq")]
impl UlSink for ZmqMultiUlSink {
    fn serve_block(
        &mut self,
        counter: &mut u64,
        block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [Iq]),
    ) -> Result<bool> {
        self.serve_antennas(counter, block, &mut |c, blocks| {
            if let Some(b) = blocks.first_mut() {
                fill(c, b);
            }
        })
    }

    fn antennas(&self) -> usize {
        self.0.antennas()
    }

    fn serve_antennas(
        &mut self,
        counter: &mut u64,
        _block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [&mut [Iq]]),
    ) -> Result<bool> {
        self.0.serve_with(counter, |c, blocks| {
            let mut views: Vec<&mut [Iq]> = blocks.iter_mut().map(Vec::as_mut_slice).collect();
            fill(c, &mut views);
        })
    }
}

/// ZMQ: the gNB pulls; we answer each request with the next block.
#[cfg(feature = "zmq")]
pub struct ZmqUlSink(pub ferrite_radio::zmq::ZmqSink);

#[cfg(feature = "zmq")]
impl UlSink for ZmqUlSink {
    fn serve_block(
        &mut self,
        counter: &mut u64,
        _block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [Iq]),
    ) -> Result<bool> {
        self.0.serve_with(counter, |c, b| fill(c, b))
    }
}

/// Test aid: a sink whose every block is shifted by a fixed frequency
/// (phase-continuous over the UL index), standing in for a transmit LO error
/// over an ideal transport (see `ferrite_radio::impair`).
pub struct MixedUlSink {
    pub inner: Box<dyn UlSink + Send>,
    pub shift_hz: f64,
    pub fs: f64,
}

impl UlSink for MixedUlSink {
    fn serve_block(
        &mut self,
        counter: &mut u64,
        block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [Iq]),
    ) -> Result<bool> {
        let (shift, fs) = (self.shift_hz, self.fs);
        self.inner.serve_block(counter, block, &mut |c, b| {
            fill(c, b);
            ferrite_radio::impair::mix(b, shift, fs, c);
        })
    }

    fn antennas(&self) -> usize {
        self.inner.antennas()
    }

    fn serve_antennas(
        &mut self,
        counter: &mut u64,
        block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [&mut [Iq]]),
    ) -> Result<bool> {
        let (shift, fs) = (self.shift_hz, self.fs);
        self.inner.serve_antennas(counter, block, &mut |c, blocks| {
            fill(c, blocks);
            for b in blocks.iter_mut() {
                ferrite_radio::impair::mix(b, shift, fs, c);
            }
        })
    }
}

/// An untimed push sink: write a full block each call; the device FIFO paces
/// us. Only for sinks without a device time base (a file, a loopback); a real
/// SDR uses [`TimedPushUlSink`].
pub struct PushUlSink<S: SampleSink>(pub S);

impl<S: SampleSink> UlSink for PushUlSink<S> {
    fn serve_block(
        &mut self,
        counter: &mut u64,
        block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [Iq]),
    ) -> Result<bool> {
        let n = ferrite_radio::serve_push(&mut self.0, counter, block, |c, b| fill(c, b))?;
        Ok(n > 0)
    }
}

/// A timed push sink for an SDR: block `counter` goes on the air at device
/// sample `origin + counter`, where `origin` is the device index of downlink
/// stream sample 0 (published by the receive side through the shared
/// [`TimeBase`]). The uplink index is thus tied to the downlink index by the
/// device clock alone, exactly as over the lockstep transport, and the
/// `timing::SampleClock` relation `u = d − TA − tx_rx_offset + guard`
/// holds unchanged.
///
/// A block whose air time is less than `min_lead` samples after the newest
/// received sample could not reach the device in time; it is skipped (the
/// counter jumps ahead, the transmission in it is lost and counted) rather than
/// written late, which the device would drop silently. The first block starts
/// at the receive head plus the lead.
pub struct TimedPushUlSink<S: SampleSink> {
    sink: S,
    time: TimeBase,
    min_lead: u64,
    started: bool,
    /// Late events and the samples they skipped.
    pub late: u64,
    pub skipped: u64,
}

impl<S: SampleSink> TimedPushUlSink<S> {
    /// `min_lead`: the device's write-to-air latency in samples, with margin.
    pub fn new(sink: S, time: TimeBase, min_lead: u64) -> Self {
        Self {
            sink,
            time,
            min_lead,
            started: false,
            late: 0,
            skipped: 0,
        }
    }
}

impl<S: SampleSink> UlSink for TimedPushUlSink<S> {
    fn serve_block(
        &mut self,
        counter: &mut u64,
        block: &mut [Iq],
        fill: &mut dyn FnMut(u64, &mut [Iq]),
    ) -> Result<bool> {
        let origin = self
            .time
            .wait_origin(std::time::Duration::from_secs(5))
            .ok_or_else(|| {
                Error::Radio("no receive time base: the SDR delivered nothing".into())
            })?;
        let latest = self.time.latest().unwrap_or(origin);
        let earliest = latest + self.min_lead;
        let due = origin + *counter;
        if due < earliest {
            // Jump to the first index that can still make it; the caller
            // re-checks its commit gate before the next fill.
            // Two blocks of slack: the receive head advances while we write,
            // and a jump exactly to the edge makes the next block late again.
            let skip = earliest - due + 2 * block.len() as u64;
            *counter += skip;
            if self.started {
                self.late += 1;
                self.skipped += skip;
                if self.late == 1 || self.late.is_multiple_of(200) {
                    log::warn!(
                        "uplink late by {skip} samples ({:.0} µs): skipped ({} late events, {} samples)",
                        skip as f64 / self.sink.sample_rate() * 1e6,
                        self.late,
                        self.skipped
                    );
                }
            } else {
                log::info!(
                    "uplink starts at stream index {counter} (device {})",
                    origin + *counter
                );
            }
            self.started = true;
            return Ok(true);
        }
        self.started = true;
        block.iter_mut().for_each(|s| *s = Iq::default());
        fill(*counter, block);
        let mut off = 0;
        while off < block.len() {
            let n = self
                .sink
                .write_at(&block[off..], origin + *counter + off as u64, false)?;
            if n == 0 {
                break;
            }
            off += n;
        }
        *counter += off as u64;
        Ok(off > 0)
    }
}

/// Worst-case lead, in samples, of the uplink a lockstep transport can be
/// served over the downlink it has delivered, with the decision horizon at
/// `tx_lead_slots`.
///
/// After DL slot `n` is processed the commit mark is `ul_index(n + tx_lead +
/// 1)`, so the mark leads the end of the processed downlink by `tx_lead`
/// slots less `ul_advance`, the uplink advance of TS 38.211 clause 4.3.1
/// (`(N_TA + N_TA,offset)·T_c` in samples) plus the backend `tx_rx_offset`
/// minus the uplink guard. Two more terms eat into it: the engine processes
/// whole slots, so up to `sps − 1` delivered samples belong to a slot it
/// cannot process yet; and the serve hands out whole blocks, so up to
/// `block_len − 1` committed samples wait for the next mark. A lockstep peer
/// that requests uplink block `t` before it delivers downlink block `t` of
/// `N` samples needs this floor to be at least `N`.
pub fn ul_stream_lead_floor(
    tx_lead_slots: u16,
    sps: i64,
    block_len: usize,
    ul_advance: i64,
) -> i64 {
    i64::from(tx_lead_slots) * sps - (sps - 1) - ul_advance - (block_len as i64 - 1)
}

/// The smallest decision horizon (slots) whose [`ul_stream_lead_floor`] is at
/// least `lead_slots` whole slots.
///
/// The MAC builds the uplink of slot `n + tx_lead` at the SLOT.indication of
/// slot `n`, before the PDCCH of slot `n` is decoded, so a grant whose `K1`
/// (TS 38.213 clause 9.2.3) or `K2` (TS 38.214 clause 6.1.2.1) is not above
/// the horizon arrives too late for its slot: the horizon this returns must
/// stay below the smallest `K1`/`K2` the network schedules with.
pub fn tx_lead_for_ul_stream_lead(
    lead_slots: u16,
    sps: i64,
    block_len: usize,
    ul_advance: i64,
) -> u16 {
    let sps = sps.max(1);
    let need = i64::from(lead_slots) * sps + (sps - 1) + ul_advance + (block_len as i64 - 1);
    let slots = (need.max(0) + sps - 1) / sps;
    u16::try_from(slots).unwrap_or(u16::MAX)
}

/// Shared state between the engine and the UL serve thread.
pub struct UlShared {
    /// UL index the serve thread has reached (behind the engine).
    pub served: AtomicI64,
    /// UL index up to which the injection table is final (lockstep gating):
    /// the engine advances it (through the TX builder, so that every build
    /// queued before the mark has landed) once per slot.
    pub committed: AtomicI64,
    pub table: Mutex<InjectionTable>,
    pub stop: std::sync::atomic::AtomicBool,
    /// Lockstep gating active (false during cell search, when nothing bounds
    /// the DL consumption yet and the gNB needs uplink to make progress).
    pub gate: std::sync::atomic::AtomicBool,
}

impl UlShared {
    pub fn new(start: i64) -> Arc<Self> {
        Arc::new(Self {
            served: AtomicI64::new(start),
            committed: AtomicI64::new(start),
            table: Mutex::new(InjectionTable::new()),
            stop: std::sync::atomic::AtomicBool::new(false),
            gate: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

/// Run the UL serve loop (on its own thread) until `shared.stop` is set.
pub fn serve_uplink(mut server: UlServer, shared: Arc<UlShared>, samples_per_slot: i64, fs: f64) {
    let mut block = vec![Iq::default(); server.block_len];
    let mut counter = server.start_index as u64;
    let start = std::time::Instant::now();
    let slot_us = samples_per_slot as f64 / fs * 1e6;
    while !shared.stop.load(Relaxed) {
        // Gate: never serve past the commit mark (a block is served whole,
        // so its end is what must stay within the mark). Both pacings: a
        // free-running device would otherwise be handed zeros for a slot
        // whose transmission is still being built.
        let block_end = counter as i64 + server.block_len as i64;
        let mut waited = 0u32;
        while shared.gate.load(Relaxed)
            && block_end > shared.committed.load(Relaxed)
            && !shared.stop.load(Relaxed)
        {
            std::thread::sleep(std::time::Duration::from_micros(20));
            waited += 1;
            if waited > 500_000 {
                break; // 10 s: the engine is gone
            }
        }
        if let UlPacing::Lockstep { pace_us } = server.pacing {
            // Pace to wall-clock.
            let served = (counter as i64 - server.start_index).max(0) as f64;
            let target = std::time::Duration::from_secs_f64(
                served / samples_per_slot as f64 * pace_us * 1e-6,
            );
            let el = start.elapsed();
            if el < target {
                std::thread::sleep(target - el);
            }
        }
        let before = counter;
        let ok = {
            let table = &shared.table;
            server
                .sink
                .serve_antennas(&mut counter, &mut block, &mut |c, blocks| {
                    for b in blocks.iter_mut() {
                        b.iter_mut().for_each(|s| *s = Iq::default());
                    }
                    table
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .fill_antennas(c as i64, blocks);
                })
        };
        match ok {
            Ok(true) => shared.served.store(counter as i64, Relaxed),
            Ok(false) => {
                // No request pending (ZMQ) — avoid a hot spin.
                if counter == before {
                    std::thread::sleep(std::time::Duration::from_micros(10));
                }
            }
            Err(e) => {
                log::error!("uplink serve failed: {e}");
                break;
            }
        }
    }
    let _ = slot_us;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sink that records every timed write: (device index, samples).
    #[derive(Default)]
    struct Recorder {
        writes: Vec<(u64, Vec<Iq>)>,
        chunk: usize,
    }
    impl SampleSink for Recorder {
        fn sample_rate(&self) -> f64 {
            1e6
        }
        fn write(&mut self, _buf: &[Iq]) -> Result<usize> {
            Err(Error::Radio("untimed write".into()))
        }
        fn write_at(&mut self, buf: &[Iq], at_sample: u64, _end: bool) -> Result<usize> {
            let n = if self.chunk == 0 {
                buf.len()
            } else {
                buf.len().min(self.chunk)
            };
            self.writes.push((at_sample, buf[..n].to_vec()));
            Ok(n)
        }
    }

    fn time_base(origin: u64, latest: u64) -> TimeBase {
        // Drive a Contiguous source once so the base learns origin and head.
        struct One(Option<(u64, usize)>);
        impl ferrite_radio::SampleSource for One {
            fn sample_rate(&self) -> f64 {
                1e6
            }
            fn read(&mut self, buf: &mut [Iq]) -> Result<usize> {
                Ok(self.0.take().map_or(0, |(_, n)| n.min(buf.len())))
            }
            fn timestamp(&self) -> Option<u64> {
                None
            }
        }
        struct Stamped(One, u64);
        impl ferrite_radio::SampleSource for Stamped {
            fn sample_rate(&self) -> f64 {
                1e6
            }
            fn read(&mut self, buf: &mut [Iq]) -> Result<usize> {
                self.0.read(buf)
            }
            fn timestamp(&self) -> Option<u64> {
                Some(self.1)
            }
        }
        let n = (latest - origin) as usize;
        let tb = TimeBase::default();
        let mut c = ferrite_radio::time::Contiguous::new(
            Stamped(One(Some((origin, n))), origin),
            tb.clone(),
        );
        let mut buf = vec![Iq::default(); n];
        ferrite_radio::SampleSource::read(&mut c, &mut buf).unwrap();
        tb
    }

    /// Blocks go out stamped `origin + counter`, in pieces when the device accepts
    /// partial writes, and the fill sees the absolute uplink index.
    #[test]
    fn timed_blocks_carry_the_device_index() {
        let tb = time_base(10_000, 10_500);
        let mut sink = TimedPushUlSink::new(
            Recorder {
                chunk: 3,
                ..Default::default()
            },
            tb,
            100,
        );
        let mut counter = 0u64;
        let mut block = vec![Iq::default(); 8];
        // First call: aligns to head + lead without writing.
        assert!(sink
            .serve_block(&mut counter, &mut block, &mut |_, _| {})
            .unwrap());
        assert_eq!(counter, 616);
        assert!(sink.sink.writes.is_empty());
        // Second call: writes the block at device 10_600.. in 3-sample pieces.
        let mut seen = None;
        assert!(sink
            .serve_block(&mut counter, &mut block, &mut |c, b| {
                seen = Some(c);
                b[2] = Iq::new(1.0, 0.0);
            })
            .unwrap());
        assert_eq!(seen, Some(616));
        assert_eq!(counter, 624);
        let w = &sink.sink.writes;
        assert_eq!(
            w.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            vec![10_616, 10_619, 10_622]
        );
        assert_eq!(w[0].1[2], Iq::new(1.0, 0.0));
        assert_eq!(sink.late, 0);
    }

    /// A block due before the receive head plus the lead is skipped, not written.
    #[test]
    fn late_blocks_are_skipped_and_counted() {
        let tb = time_base(0, 1_000);
        let mut sink = TimedPushUlSink::new(Recorder::default(), tb, 50);
        let mut counter = 1_050u64; // exactly on time: written
        let mut block = vec![Iq::default(); 10];
        assert!(sink
            .serve_block(&mut counter, &mut block, &mut |_, _| {})
            .unwrap());
        assert_eq!(sink.sink.writes.len(), 1);
        counter = 900; // the engine fell behind
        assert!(sink
            .serve_block(&mut counter, &mut block, &mut |_, _| {})
            .unwrap());
        assert_eq!(counter, 1_070);
        assert_eq!((sink.late, sink.skipped), (1, 170));
        assert_eq!(sink.sink.writes.len(), 1);
    }

    // ---- Lockstep uplink lead (a channel emulator that pulls uplink block t
    // before it delivers downlink block t).

    use crate::rt::ReadyWaveform;
    use crate::timing::SampleClock;
    use ferrite_common::{Numerology, SlotPoint};
    use std::sync::atomic::Ordering::Relaxed;

    /// 3.84 Msps at 30 kHz: 1920 samples per slot, served in blocks of 320.
    const FS: f64 = 3.84e6;
    const SPS: i64 = 1920;
    const BLOCK: usize = 320;
    const NUM: Numerology = Numerology::KHZ30;

    /// A clock whose slot boundaries lag the stream origin by `dl_delay`
    /// samples (the propagation delay of the emulated channel), with the
    /// default `N_TA,offset` and an uplink guard.
    fn clock(dl_delay: i64, n_ta_tc: i64, guard: i64) -> SampleClock {
        let mut c = SampleClock::new(FS, NUM, SlotPoint::new(NUM, 0, 0), dl_delay);
        c.n_ta_tc = n_ta_tc;
        c.ul_guard = guard;
        c
    }

    fn advance(c: &SampleClock) -> i64 {
        c.ta_samples() + c.tx_rx_offset - c.ul_guard
    }

    /// Served lead over the delivered downlink, with the commit mark and the
    /// whole-block gate as the engine and the serve thread apply them.
    fn served_lead(c: &SampleClock, lead: u16, received: i64) -> i64 {
        // Every whole slot delivered is processed; the one holding the
        // sample at `received` is not.
        let (open, _) = c.slot_at(received);
        let committed = c.ul_index(open.add(u64::from(lead)));
        committed.div_euclid(BLOCK as i64) * BLOCK as i64 - received
    }

    /// The floor is the minimum of the served lead over every phase of the
    /// slot grid against the block grid, and some phase reaches it.
    #[test]
    fn lead_floor_is_the_minimum_over_every_phase() {
        for lead in 1..=4u16 {
            let mut reached = false;
            for dl_delay in 0..SPS {
                let c = clock(dl_delay, 64 * 16, 4);
                let floor = ul_stream_lead_floor(lead, SPS, BLOCK, advance(&c));
                // The block phase of the mark repeats every BLOCK of delay;
                // within it, every delivered sample of one slot.
                let step = if dl_delay < BLOCK as i64 {
                    1
                } else {
                    BLOCK / 4
                };
                for received in (SPS * 4..SPS * 5).step_by(step) {
                    let l = served_lead(&c, lead, received);
                    assert!(l >= floor, "lead {lead} delay {dl_delay}: {l} < {floor}");
                    reached |= l == floor;
                }
            }
            assert!(reached, "lead {lead}: floor never reached");
        }
    }

    #[test]
    fn horizon_for_a_stream_lead() {
        // 23.04 Msps at 30 kHz, ZMQ blocks of 1920, N_TA,offset = 39936 T_c.
        let adv = ferrite_common::slot::ta::tc_to_samples(39936, 23.04e6);
        assert_eq!(tx_lead_for_ul_stream_lead(0, 11520, 1920, adv), 2);
        assert_eq!(tx_lead_for_ul_stream_lead(1, 11520, 1920, adv), 3);
        assert_eq!(tx_lead_for_ul_stream_lead(2, 11520, 1920, adv), 4);
        for k in 0..4u16 {
            let l = tx_lead_for_ul_stream_lead(k, SPS, BLOCK, 60);
            assert!(ul_stream_lead_floor(l, SPS, BLOCK, 60) >= i64::from(k) * SPS);
            assert!(ul_stream_lead_floor(l - 1, SPS, BLOCK, 60) < i64::from(k) * SPS);
        }
    }

    /// Stands in for the emulator's REQ client: answers every serve at once
    /// and records the served stream.
    struct Recorded(Arc<Mutex<Vec<Iq>>>);
    impl UlSink for Recorded {
        fn serve_block(
            &mut self,
            counter: &mut u64,
            block: &mut [Iq],
            fill: &mut dyn FnMut(u64, &mut [Iq]),
        ) -> Result<bool> {
            fill(*counter, block);
            self.0.lock().unwrap().extend_from_slice(block);
            *counter += block.len() as u64;
            Ok(true)
        }
    }

    /// Outcome of a lockstep run.
    struct Run {
        /// Block whose uplink request the UE could not answer.
        stalled_at: Option<i64>,
        stream: Vec<Iq>,
        /// UL index of the burst.
        burst_at: i64,
        late: bool,
    }

    const BURST: [Iq; 3] = [Iq::new(1.0, 0.0), Iq::new(0.0, 1.0), Iq::new(-1.0, 0.0)];

    /// Drive the real serve thread against an emulated lockstep peer with
    /// downlink blocks of one slot: for each block `t` the peer first waits
    /// for uplink block `t`, then delivers downlink block `t`, upon which the
    /// test plays the engine: every slot now whole is processed, the MAC
    /// builds slot `n + lead` (one burst, in slot 6 + lead), and the commit
    /// mark moves to `ul_index(n + lead + 1)`. The bounded wait for a block
    /// stands in for the peer's request timeout; the outcome does not depend
    /// on thread timing.
    fn lockstep(lead: u16, c: &SampleClock, blocks: i64) -> Run {
        let stream = Arc::new(Mutex::new(Vec::new()));
        let shared = UlShared::new(0);
        let mut open = SlotPoint::new(NUM, 0, 0);
        let lead64 = u64::from(lead);
        shared
            .committed
            .store(c.ul_index(open.add(lead64)), Relaxed);
        shared.gate.store(true, Relaxed);
        let server = UlServer {
            sink: Box::new(Recorded(stream.clone())),
            pacing: UlPacing::FreeRunning,
            tx_rx_offset: 0,
            block_len: BLOCK,
            start_index: 0,
        };
        let th = {
            let shared = shared.clone();
            std::thread::spawn(move || serve_uplink(server, shared, SPS, FS))
        };
        let burst_slot = SlotPoint::new(NUM, 0, 6).add(lead64);
        let burst_at = c.ul_index(burst_slot) + 100;
        let mut late = false;
        let mut stalled_at = None;
        'blocks: for t in 0..blocks {
            let t0 = std::time::Instant::now();
            while shared.served.load(Relaxed) < (t + 1) * SPS {
                if t0.elapsed() > std::time::Duration::from_millis(300) {
                    stalled_at = Some(t);
                    break 'blocks;
                }
                std::thread::sleep(std::time::Duration::from_micros(50));
            }
            let received = (t + 1) * SPS;
            while c.dl_index(open.add(1)) <= received {
                if open.add(lead64) == burst_slot {
                    let now = shared.served.load(Relaxed);
                    late |= burst_at < now;
                    let wf = ReadyWaveform {
                        antenna: 0,
                        pos: burst_at,
                        samples: BURST.to_vec(),
                        tag: "test",
                    };
                    shared.table.lock().unwrap().push(wf, now);
                }
                open = open.add(1);
                shared
                    .committed
                    .store(c.ul_index(open.add(lead64)), Relaxed);
            }
        }
        shared.stop.store(true, Relaxed);
        th.join().unwrap();
        let stream = stream.lock().unwrap().clone();
        Run {
            stalled_at,
            stream,
            burst_at,
            late,
        }
    }

    /// With the horizon a one-slot stream lead asks for, a one-slot lockstep
    /// block is always answered from what is delivered, and the uplink still
    /// lands at its TS 38.211 clause 4.3.1 position with zeros around it.
    #[test]
    fn one_slot_blocks_run_with_a_one_slot_stream_lead() {
        for dl_delay in [0, 7, 500, SPS - 1] {
            let c = clock(dl_delay, 64 * 16, 4);
            let lead = tx_lead_for_ul_stream_lead(1, SPS, BLOCK, advance(&c));
            assert_eq!(lead, 3);
            let r = lockstep(lead, &c, 16);
            assert_eq!(r.stalled_at, None, "delay {dl_delay}");
            assert!(!r.late);
            assert!(r.stream.len() >= 16 * SPS as usize);
            let at = r.burst_at as usize;
            assert_eq!(&r.stream[at..at + BURST.len()], &BURST);
            let nonzero = r.stream.iter().filter(|s| **s != Iq::default()).count();
            assert_eq!(nonzero, BURST.len());
        }
    }

    /// The default horizon of 2 slots leaves less than a slot of lead once
    /// the slot grid lags the block grid: the peer's request for the next
    /// block cannot be answered until it delivers that very block.
    #[test]
    fn one_slot_blocks_stall_at_the_default_horizon() {
        let c = clock(7, 64 * 16, 4);
        assert!(ul_stream_lead_floor(2, SPS, BLOCK, advance(&c)) < SPS);
        let r = lockstep(2, &c, 16);
        assert!(r.stalled_at.is_some());
    }
}
