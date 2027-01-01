//! ZMQ IQ transport, wire-compatible with the srsRAN/OCUDU `zmq` radio driver.
//!
//! Protocol (per direction):
//! * The **transmitter** binds a `REP` socket. It waits for a small request
//!   message, then replies with a block of interleaved `complex<f32>` samples
//!   (native little-endian, arbitrary block length).
//! * The **receiver** is a `REQ` client: send a 1-byte request, receive a block.
//!
//! For a UE against a gNB configured with
//! `device_args: tx_port=tcp://A:2000,rx_port=tcp://A:2001`:
//! * [`ZmqSource`] connects to `tcp://A:2000` and pulls downlink samples;
//! * [`ZmqSink`] binds `tcp://A:2001` and serves uplink samples to the gNB.

use ferrite_common::{Error, Iq, Result};
use num_complex::Complex32;

fn zerr(e: ::zmq::Error) -> Error {
    Error::Radio(format!("zmq: {e}"))
}

/// Downlink receiver: REQ client pulling sample blocks from a gNB's TX REP port.
pub struct ZmqSource {
    socket: ::zmq::Socket,
    _ctx: ::zmq::Context,
    sample_rate: f64,
    /// Leftover samples from the last block not yet consumed by `read`.
    pending: Vec<Iq>,
    pending_pos: usize,
}

impl ZmqSource {
    /// Connect to `endpoint` (e.g. `tcp://127.0.0.1:2000`).
    ///
    /// `recv_timeout_ms` bounds how long a `read` waits for the gNB to produce
    /// samples before returning an error.
    pub fn connect(endpoint: &str, sample_rate: f64, recv_timeout_ms: i32) -> Result<Self> {
        let ctx = ::zmq::Context::new();
        let socket = ctx.socket(::zmq::REQ).map_err(zerr)?;
        socket.set_rcvtimeo(recv_timeout_ms).map_err(zerr)?;
        socket.set_sndtimeo(recv_timeout_ms).map_err(zerr)?;
        socket.set_linger(0).map_err(zerr)?;
        // A REQ socket that timed out waiting for a reply may not send again
        // (EFSM); relaxed + correlate lets a read retry re-issue the request.
        socket.set_req_relaxed(true).map_err(zerr)?;
        socket.set_req_correlate(true).map_err(zerr)?;
        socket.connect(endpoint).map_err(zerr)?;
        Ok(Self {
            socket,
            _ctx: ctx,
            sample_rate,
            pending: Vec::new(),
            pending_pos: 0,
        })
    }

    /// Request one block of samples from the transmitter.
    fn fetch_block(&mut self) -> Result<()> {
        self.socket.send(&[0u8][..], 0).map_err(zerr)?;
        let msg = self.socket.recv_msg(0).map_err(zerr)?;
        let bytes: &[u8] = &msg;
        if !bytes.len().is_multiple_of(8) {
            return Err(Error::Radio(format!(
                "zmq: block of {} bytes is not a whole number of complex<f32>",
                bytes.len()
            )));
        }
        self.pending.clear();
        self.pending_pos = 0;
        self.pending.reserve(bytes.len() / 8);
        for &[r0, r1, r2, r3, i0, i1, i2, i3] in bytes.as_chunks::<8>().0 {
            let re = f32::from_le_bytes([r0, r1, r2, r3]);
            let im = f32::from_le_bytes([i0, i1, i2, i3]);
            self.pending.push(Complex32::new(re, im));
        }
        Ok(())
    }
}

impl crate::SampleSource for ZmqSource {
    fn sample_rate(&self) -> f64 {
        self.sample_rate
    }

    fn read(&mut self, buf: &mut [Iq]) -> Result<usize> {
        if self.pending_pos >= self.pending.len() {
            self.fetch_block()?;
        }
        let avail = &self.pending[self.pending_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.pending_pos += n;
        Ok(n)
    }
}

/// Uplink transmitter: binds a REP socket and serves sample blocks to the gNB's
/// RX REQ client. Until the UE has a real uplink, [`ZmqSink::serve_zeros`] keeps
/// the gNB's receive chain (and therefore its clock) running.
pub struct ZmqSink {
    socket: ::zmq::Socket,
    _ctx: ::zmq::Context,
    sample_rate: f64,
    block_len: usize,
}

impl ZmqSink {
    /// Bind `endpoint` (e.g. `tcp://127.0.0.1:2001`); each request is answered
    /// with `block_len` samples.
    pub fn bind(endpoint: &str, sample_rate: f64, block_len: usize) -> Result<Self> {
        let ctx = ::zmq::Context::new();
        let socket = ctx.socket(::zmq::REP).map_err(zerr)?;
        socket.set_rcvtimeo(100).map_err(zerr)?;
        socket.set_linger(0).map_err(zerr)?;
        socket.bind(endpoint).map_err(zerr)?;
        Ok(Self {
            socket,
            _ctx: ctx,
            sample_rate,
            block_len,
        })
    }

    /// Nominal sample rate in samples/second.
    pub fn sample_rate(&self) -> f64 {
        self.sample_rate
    }

    /// Answer at most one pending request with zero samples. Returns `true` if a
    /// request was served. Call this in a loop (or a dedicated thread).
    pub fn serve_zeros(&mut self) -> Result<bool> {
        match self.socket.recv_msg(0) {
            Ok(_) => {
                let zeros = vec![0u8; self.block_len * 8];
                self.socket.send(&zeros[..], 0).map_err(zerr)?;
                Ok(true)
            }
            Err(::zmq::Error::EAGAIN) => Ok(false),
            Err(e) => Err(zerr(e)),
        }
    }

    /// Answer at most one pending request, filling the reply block via `fill`
    /// (passed the running uplink sample counter and a zero-initialised block).
    /// Advances the counter by the block length. Returns `true` if served.
    ///
    /// Because the gNB requests uplink and transmits downlink in lockstep, the
    /// counter tracks the gNB's receive sample index, letting the caller place a
    /// PRACH occasion at a downlink-derived sample position.
    pub fn serve_with(
        &mut self,
        counter: &mut u64,
        mut fill: impl FnMut(u64, &mut [Complex32]),
    ) -> Result<bool> {
        if !self.recv_request()? {
            return Ok(false);
        }
        let mut block = vec![Complex32::default(); self.block_len];
        fill(*counter, &mut block);
        self.send_block(&block)?;
        *counter += self.block_len as u64;
        Ok(true)
    }

    /// Wait up to the receive timeout (100 ms) for the gNB's next request:
    /// `true` if one arrived, which must then be answered with
    /// [`send_block`](Self::send_block).
    pub fn recv_request(&mut self) -> Result<bool> {
        match self.socket.recv_msg(0) {
            Ok(_) => Ok(true),
            Err(::zmq::Error::EAGAIN) => Ok(false),
            Err(e) => Err(zerr(e)),
        }
    }

    /// Answer the pending request with `block` (interleaved little-endian f32).
    pub fn send_block(&mut self, block: &[Complex32]) -> Result<()> {
        let mut bytes = Vec::with_capacity(block.len() * 8);
        for s in block {
            bytes.extend_from_slice(&s.re.to_le_bytes());
            bytes.extend_from_slice(&s.im.to_le_bytes());
        }
        self.socket.send(&bytes[..], 0).map_err(zerr)
    }

    /// Uplink block length (samples per served request).
    pub fn block_len(&self) -> usize {
        self.block_len
    }
}

/// Uplink transmitter with one REP socket per transmit antenna (the gNB's
/// `rx_port0`, `rx_port1`, …). The gNB requests every port for each block, so
/// a block is filled once for all antennas and each socket gets its own
/// stream.
pub struct ZmqMultiSink {
    sinks: Vec<ZmqSink>,
    /// Sockets whose request for the current block has arrived.
    requested: Vec<bool>,
}

/// Receive timeouts (100 ms each) to wait for the other ports' requests once
/// the first has arrived: a gNB with fewer UL ports never sends them.
const MULTI_SINK_PATIENCE: u32 = 50;

impl ZmqMultiSink {
    /// Bind one REP socket per endpoint.
    pub fn bind(endpoints: &[String], sample_rate: f64, block_len: usize) -> Result<Self> {
        let sinks = endpoints
            .iter()
            .map(|ep| ZmqSink::bind(ep, sample_rate, block_len))
            .collect::<Result<Vec<_>>>()?;
        if sinks.is_empty() {
            return Err(Error::Config(
                "at least one uplink endpoint is needed".into(),
            ));
        }
        Ok(Self {
            requested: vec![false; sinks.len()],
            sinks,
        })
    }

    /// Number of transmit antennas (sockets).
    pub fn antennas(&self) -> usize {
        self.sinks.len()
    }

    /// Serve one block on every socket: once the first port's request is in,
    /// wait for the others (an error if one never comes), call `fill` with
    /// the counter and one zeroed block per antenna, answer each socket with
    /// its block and advance the counter. `Ok(false)` if no request came in
    /// the first port's timeout.
    pub fn serve_with(
        &mut self,
        counter: &mut u64,
        mut fill: impl FnMut(u64, &mut [Vec<Complex32>]),
    ) -> Result<bool> {
        let (Some(first), Some(first_got)) = (self.sinks.first_mut(), self.requested.first_mut())
        else {
            return Ok(false);
        };
        if !*first_got {
            if !first.recv_request()? {
                return Ok(false);
            }
            *first_got = true;
        }
        let ports = self.sinks.len();
        let mut waits = 0u32;
        for (i, (sink, got)) in self
            .sinks
            .iter_mut()
            .zip(self.requested.iter_mut())
            .enumerate()
            .skip(1)
        {
            while !*got {
                if sink.recv_request()? {
                    *got = true;
                } else {
                    waits += 1;
                    if waits >= MULTI_SINK_PATIENCE {
                        return Err(Error::Radio(format!(
                            "uplink: no request on port {i} of {ports} for {} ms; does the gNB have that many rx_ports?",
                            MULTI_SINK_PATIENCE * 100
                        )));
                    }
                }
            }
        }
        let block_len = self.sinks.first().map_or(0, ZmqSink::block_len);
        let mut blocks = vec![vec![Complex32::default(); block_len]; self.sinks.len()];
        fill(*counter, &mut blocks);
        for ((sink, got), block) in self
            .sinks
            .iter_mut()
            .zip(self.requested.iter_mut())
            .zip(&blocks)
        {
            sink.send_block(block)?;
            *got = false;
        }
        *counter += block_len as u64;
        Ok(true)
    }
}

/// Message publisher: binds a `PUB` socket and sends each message to every
/// connected subscriber, dropping it when a subscriber's queue is full. The
/// sensing tap publishes its records with it (nextghq/morty#25).
pub struct ZmqPublisher {
    socket: ::zmq::Socket,
    _ctx: ::zmq::Context,
}

impl ZmqPublisher {
    /// Bind `endpoint` (e.g. `tcp://127.0.0.1:7100`).
    pub fn bind(endpoint: &str) -> Result<Self> {
        let ctx = ::zmq::Context::new();
        let socket = ctx.socket(::zmq::PUB).map_err(zerr)?;
        socket.set_linger(0).map_err(zerr)?;
        socket.bind(endpoint).map_err(zerr)?;
        Ok(Self { socket, _ctx: ctx })
    }

    /// Send one message without blocking. Returns `false` when it was dropped
    /// (a full queue); a `PUB` socket never blocks its sender.
    pub fn send(&self, msg: &[u8]) -> Result<bool> {
        match self.socket.send(msg, ::zmq::DONTWAIT) {
            Ok(()) => Ok(true),
            Err(::zmq::Error::EAGAIN) => Ok(false),
            Err(e) => Err(zerr(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SampleSource;

    /// Loopback: a mock "gNB transmitter" REP socket serves two known blocks;
    /// ZmqSource must deliver the concatenated stream through `read_exact`.
    #[test]
    fn source_pulls_blocks_from_rep_server() {
        let endpoint = "tcp://127.0.0.1:29517";
        let ctx = ::zmq::Context::new();
        let rep = ctx.socket(::zmq::REP).unwrap();
        rep.bind(endpoint).unwrap();

        let server = std::thread::spawn(move || {
            for base in [0u32, 100] {
                let _req = rep.recv_msg(0).unwrap();
                let mut bytes = Vec::new();
                for i in 0..50u32 {
                    bytes.extend(((base + i) as f32).to_le_bytes());
                    bytes.extend((-((base + i) as f32)).to_le_bytes());
                }
                rep.send(&bytes[..], 0).unwrap();
            }
        });

        let mut src = ZmqSource::connect(endpoint, 15.36e6, 2_000).unwrap();
        let mut buf = vec![Complex32::default(); 100];
        assert!(src.read_exact(&mut buf).unwrap());
        for (i, s) in buf.iter().enumerate() {
            let expect = if i < 50 {
                i as f32
            } else {
                (i - 50 + 100) as f32
            };
            assert_eq!(s.re, expect);
            assert_eq!(s.im, -expect);
        }
        server.join().unwrap();
    }

    /// ZmqSink must answer a REQ client with the configured number of zeros.
    #[test]
    fn sink_serves_zeros() {
        let endpoint = "tcp://127.0.0.1:29518";
        let mut sink = ZmqSink::bind(endpoint, 15.36e6, 32).unwrap();

        let ctx = ::zmq::Context::new();
        let req = ctx.socket(::zmq::REQ).unwrap();
        req.set_rcvtimeo(2_000).unwrap();
        req.connect(endpoint).unwrap();
        req.send(&[0u8][..], 0).unwrap();

        // Serve until the request has been handled.
        while !sink.serve_zeros().unwrap() {}
        let msg = req.recv_msg(0).unwrap();
        assert_eq!(msg.len(), 32 * 8);
        assert!(msg.iter().all(|&b| b == 0));
    }

    /// The multi-port sink answers every port's request for a block with that
    /// port's own samples and the same counter.
    #[test]
    fn multi_sink_serves_each_port() {
        let eps = vec![
            "tcp://127.0.0.1:29520".to_string(),
            "tcp://127.0.0.1:29521".to_string(),
        ];
        let mut sink = ZmqMultiSink::bind(&eps, 15.36e6, 4).unwrap();
        assert_eq!(sink.antennas(), 2);
        let ctx = ::zmq::Context::new();
        let reqs: Vec<::zmq::Socket> = eps
            .iter()
            .map(|ep| {
                let s = ctx.socket(::zmq::REQ).unwrap();
                s.set_rcvtimeo(2_000).unwrap();
                s.connect(ep).unwrap();
                s
            })
            .collect();
        for round in 0..2u64 {
            for r in &reqs {
                r.send(&[0u8][..], 0).unwrap();
            }
            let mut counter = round * 4;
            let mut seen = None;
            while !sink
                .serve_with(&mut counter, |c, blocks| {
                    seen = Some(c);
                    for (a, b) in blocks.iter_mut().enumerate() {
                        b[0] = Complex32::new(a as f32 + 1.0, c as f32);
                    }
                })
                .unwrap()
            {}
            assert_eq!((seen, counter), (Some(round * 4), round * 4 + 4));
            for (a, r) in reqs.iter().enumerate() {
                let msg = r.recv_msg(0).unwrap();
                assert_eq!(msg.len(), 4 * 8);
                let re = f32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]);
                let im = f32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
                assert_eq!((re, im), (a as f32 + 1.0, (round * 4) as f32));
            }
        }
        assert!(ZmqMultiSink::bind(&[], 15.36e6, 4).is_err());
    }

    /// A subscriber receives the publisher's messages whole.
    #[test]
    fn publisher_reaches_a_subscriber() {
        let endpoint = "tcp://127.0.0.1:29519";
        let publisher = ZmqPublisher::bind(endpoint).unwrap();
        let ctx = ::zmq::Context::new();
        let sub = ctx.socket(::zmq::SUB).unwrap();
        sub.set_subscribe(b"").unwrap();
        sub.set_rcvtimeo(100).unwrap();
        sub.connect(endpoint).unwrap();
        // A PUB socket drops messages until the subscription has arrived.
        let msg = [7u8, 1, 2, 3];
        for _ in 0..50 {
            publisher.send(&msg).unwrap();
            if let Ok(got) = sub.recv_bytes(0) {
                assert_eq!(got, msg);
                return;
            }
        }
        panic!("no message reached the subscriber");
    }
}
