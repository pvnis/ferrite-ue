//! The DU's downlink schedule side channel ("ISDS", version 1; OCUDU
//! `docs/isac/dl_schedule_side_channel.md`): per sector and slot, the
//! parameters of every downlink PDU the DU hands to its PHY (SSB, PDCCH,
//! PDSCH, NZP CSI-RS), without transport blocks. A passive listener that does
//! not attach regenerates every downlink reference signal from it, the DM-RS
//! of every UE included.
//!
//! The DU publishes on a ZMQ `PUB` socket about `max_proc_delay` slots before
//! the air time; [`ScheduleReceiver`] subscribes and hands the parsed messages
//! to the engine, which keeps them until their slot's samples arrive.

use ferrite_common::{Error, Result};

/// Message magic.
pub const MAGIC: [u8; 4] = *b"ISDS";
/// The version this parser reads.
pub const VERSION: u16 = 1;
/// Transmit point of a slot that every point of the cell sends.
pub const ALL_TRANSMIT_POINTS: u8 = 0xFF;
/// PCI of a message sent before the DU saw the sector's first SSB.
pub const UNKNOWN_PCI: u16 = 0xFFFF;

/// The DU request a message describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// DL_TTI.request: SSB, PDCCH, PDSCH and CSI-RS.
    DlTti,
    /// UL_DCI.request: the PDCCH of uplink grants.
    UlDci,
    Unknown(u8),
}

/// Precoding of a PDU: per PRG, the beam of each port and optionally the
/// `layers × ports` weights.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Precoding {
    pub prg_size: u16,
    pub nof_layers: u8,
    pub nof_ports: u8,
    /// Beam identifier of each port, per PRG.
    pub beams: Vec<Vec<u16>>,
    /// Weights per PRG, layer-major (`[layer * nof_ports + port]`); empty
    /// when the DU sends beam identifiers only.
    pub weights: Vec<Vec<num_complex::Complex32>>,
}

impl Precoding {
    /// Beam of port 0 of the first PRG: the beam of a single-beam PDU.
    pub fn first_beam(&self) -> Option<u16> {
        self.beams.first().and_then(|b| b.first()).copied()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Ssb {
    pub pci: u16,
    pub ssb_index: u8,
    pub l_max: u8,
    pub common_scs_khz: u16,
    pub pattern_case: u8,
    pub k_ssb: u8,
    pub offset_to_point_a: u16,
    pub beta_pss_3db: bool,
    pub precoding: Precoding,
}

/// CCE-to-REG mapping of a CORESET.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CceToReg {
    /// CORESET 0: interleaved, L = 6, R = 2, the BWP span from `bwp_start`.
    Coreset0,
    NonInterleaved,
    Interleaved,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Pdcch {
    pub rnti: u16,
    pub bwp_start: u16,
    pub bwp_size: u16,
    pub start_symbol: u8,
    pub duration: u8,
    /// `frequencyDomainResources`: bit `i` is the 6-RB group `i`.
    pub freq_groups: u64,
    pub mapping: CceToReg,
    pub reg_bundle_size: u8,
    pub interleaver_size: u8,
    pub shift_index: u16,
    pub n_id_dmrs: u16,
    pub n_id_data: u16,
    pub n_rnti: u16,
    pub cce_index: u8,
    pub aggregation_level: u8,
    pub dmrs_power_db: f32,
    pub data_power_db: f32,
    /// DCI payload, one bit per element.
    pub payload: Vec<u8>,
    pub precoding: Precoding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Codeword {
    pub qm: u8,
    pub rv: u8,
    pub base_graph: u8,
    pub tbs_bytes: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Pdsch {
    pub rnti: u16,
    pub bwp_start: u16,
    pub bwp_size: u16,
    /// DM-RS reference point: CRB 0 (`false`) or the BWP's first PRB (`true`).
    pub ref_point_prb0: bool,
    pub start_symbol: u8,
    pub nof_symbols: u8,
    /// DM-RS configuration type, 1 or 2.
    pub dmrs_type: u8,
    /// DM-RS symbols of the slot, bit `l` for symbol `l`.
    pub dmrs_symbol_mask: u16,
    pub dmrs_scrambling_id: u16,
    pub n_scid: u8,
    pub cdm_groups_without_data: u8,
    /// DM-RS ports, bit `p` for port `1000 + p`.
    pub dmrs_ports: u16,
    pub n_id: u16,
    pub mcs_index: Option<u8>,
    pub mcs_table: Option<u8>,
    pub ptrs: bool,
    pub tbs_lbrm_bytes: u32,
    pub dmrs_power_db: f32,
    pub data_power_db: f32,
    pub codewords: Vec<Codeword>,
    /// Allocation in common resource blocks, `(start, length)` runs.
    pub crb_ranges: Vec<(u16, u16)>,
    pub nof_reserved_patterns: u8,
    pub precoding: Precoding,
}

impl Pdsch {
    /// DM-RS ports, ascending.
    pub fn ports(&self) -> Vec<u8> {
        (0..16).filter(|p| self.dmrs_ports >> p & 1 == 1).collect()
    }

    /// DM-RS symbols, ascending.
    pub fn dmrs_symbols(&self) -> Vec<usize> {
        (0..14)
            .filter(|l| self.dmrs_symbol_mask >> l & 1 == 1)
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CsiRs {
    pub start_rb: u16,
    pub nof_rb: u16,
    /// Row of TS 38.211 Table 7.4.1.5.3-1.
    pub row: u8,
    /// Frequency allocation `k_i`, subcarriers in the RB.
    pub k: Vec<u8>,
    pub l0: u8,
    pub l1: u8,
    /// 0 none, 1 FD-CDM2, 2 CDM4, 3 CDM8.
    pub cdm: u8,
    /// 0 density ½ even RBs, 1 ½ odd RBs, 2 one, 3 three.
    pub density: u8,
    pub scrambling_id: u16,
    pub amplitude: f32,
    pub precoding: Precoding,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Pdu {
    Ssb(Ssb),
    Pdcch(Pdcch),
    Pdsch(Pdsch),
    CsiRs(CsiRs),
    /// A PDU type this parser does not know, kept by its type.
    Unknown(u8),
}

/// One message: one DU request of one sector and slot.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub sector: u16,
    pub pci: u16,
    pub numerology: u8,
    pub source: Source,
    /// Transmit point that sends the slot in a multi-TRP cell, or
    /// [`ALL_TRANSMIT_POINTS`].
    pub transmit_point: u8,
    /// The sector listens in the slot and sends none of it.
    pub listens: bool,
    pub sfn: u16,
    pub slot: u16,
    pub dl_grid_rb: u16,
    pub sequence: u32,
    /// Publication time, CLOCK_REALTIME nanoseconds.
    pub time_ns: u64,
    pub pdus: Vec<Pdu>,
}

/// Little-endian reader over one message.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.b.len());
        let Some(end) = end else {
            return Err(Error::Protocol(format!(
                "ISDS: truncated at byte {} (needs {n} more of {})",
                self.at,
                self.b.len()
            )));
        };
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.bytes(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn f32(&mut self) -> Result<f32> {
        Ok(f32::from_le_bytes(self.array()?))
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        self.bytes(n).map(|_| ())
    }
}

fn opt(v: u8) -> Option<u8> {
    (v != 0xFF).then_some(v)
}

fn precoding(r: &mut Reader) -> Result<Precoding> {
    let nof_prg = r.u16()?;
    let prg_size = r.u16()?;
    let nof_layers = r.u8()?;
    let nof_ports = r.u8()?;
    let flags = r.u8()?;
    r.skip(1)?;
    let mut p = Precoding {
        prg_size,
        nof_layers,
        nof_ports,
        ..Precoding::default()
    };
    for _ in 0..nof_prg {
        p.beams
            .push((0..nof_ports).map(|_| r.u16()).collect::<Result<_>>()?);
        if flags & 1 == 1 {
            let n = usize::from(nof_layers) * usize::from(nof_ports);
            let mut w = Vec::with_capacity(n);
            for _ in 0..n {
                let re = r.f32()?;
                let im = r.f32()?;
                w.push(num_complex::Complex32::new(re, im));
            }
            p.weights.push(w);
        }
    }
    Ok(p)
}

fn ssb(r: &mut Reader) -> Result<Ssb> {
    let pci = r.u16()?;
    let ssb_index = r.u8()?;
    let l_max = r.u8()?;
    let common_scs_khz = r.u16()?;
    let pattern_case = r.u8()?;
    let k_ssb = r.u8()?;
    let offset_to_point_a = r.u16()?;
    let beta_pss_3db = r.u8()? == 1;
    r.skip(1)?;
    Ok(Ssb {
        pci,
        ssb_index,
        l_max,
        common_scs_khz,
        pattern_case,
        k_ssb,
        offset_to_point_a,
        beta_pss_3db,
        precoding: precoding(r)?,
    })
}

fn pdcch(r: &mut Reader) -> Result<Pdcch> {
    let rnti = r.u16()?;
    let bwp_start = r.u16()?;
    let bwp_size = r.u16()?;
    let start_symbol = r.u8()?;
    let duration = r.u8()?;
    let mut freq = [0u8; 8];
    freq[..6].copy_from_slice(r.bytes(6)?);
    let mapping = match r.u8()? {
        0 => CceToReg::Coreset0,
        1 => CceToReg::NonInterleaved,
        _ => CceToReg::Interleaved,
    };
    let reg_bundle_size = r.u8()?;
    let interleaver_size = r.u8()?;
    r.skip(1)?;
    let shift_index = r.u16()?;
    let n_id_dmrs = r.u16()?;
    let n_id_data = r.u16()?;
    let n_rnti = r.u16()?;
    let cce_index = r.u8()?;
    let aggregation_level = r.u8()?;
    let dmrs_power_db = r.f32()?;
    let data_power_db = r.f32()?;
    let nbits = usize::from(r.u16()?);
    let packed = r.bytes(nbits.div_ceil(8))?;
    let payload = (0..nbits)
        .map(|i| packed[i / 8] >> (7 - i % 8) & 1)
        .collect();
    Ok(Pdcch {
        rnti,
        bwp_start,
        bwp_size,
        start_symbol,
        duration,
        freq_groups: u64::from_le_bytes(freq),
        mapping,
        reg_bundle_size,
        interleaver_size,
        shift_index,
        n_id_dmrs,
        n_id_data,
        n_rnti,
        cce_index,
        aggregation_level,
        dmrs_power_db,
        data_power_db,
        payload,
        precoding: precoding(r)?,
    })
}

fn pdsch(r: &mut Reader) -> Result<Pdsch> {
    let rnti = r.u16()?;
    let bwp_start = r.u16()?;
    let bwp_size = r.u16()?;
    let ref_point_prb0 = r.u8()? == 1;
    let start_symbol = r.u8()?;
    let nof_symbols = r.u8()?;
    let dmrs_type = r.u8()?;
    let dmrs_symbol_mask = r.u16()?;
    let dmrs_scrambling_id = r.u16()?;
    let n_scid = r.u8()?;
    let cdm_groups_without_data = r.u8()?;
    let dmrs_ports = r.u16()?;
    let n_id = r.u16()?;
    let nof_cw = r.u8()?;
    let mcs_index = opt(r.u8()?);
    let mcs_table = opt(r.u8()?);
    let ptrs = r.u8()? == 1;
    let tbs_lbrm_bytes = r.u32()?;
    let dmrs_power_db = r.f32()?;
    let data_power_db = r.f32()?;
    let mut codewords = Vec::with_capacity(usize::from(nof_cw));
    for _ in 0..nof_cw {
        let qm = r.u8()?;
        let rv = r.u8()?;
        let base_graph = r.u8()?;
        r.skip(1)?;
        codewords.push(Codeword {
            qm,
            rv,
            base_graph,
            tbs_bytes: r.u32()?,
        });
    }
    let nof_ranges = r.u16()?;
    let crb_ranges = (0..nof_ranges)
        .map(|_| Ok((r.u16()?, r.u16()?)))
        .collect::<Result<_>>()?;
    let nof_reserved_patterns = r.u8()?;
    r.skip(1)?;
    Ok(Pdsch {
        rnti,
        bwp_start,
        bwp_size,
        ref_point_prb0,
        start_symbol,
        nof_symbols,
        dmrs_type,
        dmrs_symbol_mask,
        dmrs_scrambling_id,
        n_scid,
        cdm_groups_without_data,
        dmrs_ports,
        n_id,
        mcs_index,
        mcs_table,
        ptrs,
        tbs_lbrm_bytes,
        dmrs_power_db,
        data_power_db,
        codewords,
        crb_ranges,
        nof_reserved_patterns,
        precoding: precoding(r)?,
    })
}

fn csi_rs(r: &mut Reader) -> Result<CsiRs> {
    let start_rb = r.u16()?;
    let nof_rb = r.u16()?;
    let row = r.u8()?;
    let nof_k = r.u8()?;
    let k = r.bytes(usize::from(nof_k))?.to_vec();
    let l0 = r.u8()?;
    let l1 = r.u8()?;
    let cdm = r.u8()?;
    let density = r.u8()?;
    let scrambling_id = r.u16()?;
    let amplitude = r.f32()?;
    Ok(CsiRs {
        start_rb,
        nof_rb,
        row,
        k,
        l0,
        l1,
        cdm,
        density,
        scrambling_id,
        amplitude,
        precoding: precoding(r)?,
    })
}

/// Parses one message.
pub fn parse(b: &[u8]) -> Result<Message> {
    let mut r = Reader { b, at: 0 };
    if r.bytes(4)? != MAGIC {
        return Err(Error::Protocol("ISDS: bad magic".into()));
    }
    let version = r.u16()?;
    if version != VERSION {
        return Err(Error::Protocol(format!("ISDS: version {version}")));
    }
    let header_len = usize::from(r.u16()?);
    let sector = r.u16()?;
    let pci = r.u16()?;
    let numerology = r.u8()?;
    let source = match r.u8()? {
        0 => Source::DlTti,
        1 => Source::UlDci,
        s => Source::Unknown(s),
    };
    let transmit_point = r.u8()?;
    let listens = r.u8()? & 1 == 1;
    let sfn = r.u16()?;
    let slot = r.u16()?;
    let nof_pdus = r.u16()?;
    let dl_grid_rb = r.u16()?;
    let sequence = r.u32()?;
    let time_ns = r.u64()?;
    // A longer header carries fields of a later version that this one skips.
    r.at = header_len;
    let mut pdus = Vec::with_capacity(usize::from(nof_pdus));
    for _ in 0..nof_pdus {
        let kind = r.u8()?;
        r.skip(1)?;
        let len = usize::from(r.u16()?);
        let body = r.bytes(len)?;
        let mut br = Reader { b: body, at: 0 };
        pdus.push(match kind {
            1 => Pdu::Ssb(ssb(&mut br)?),
            2 => Pdu::Pdcch(pdcch(&mut br)?),
            3 => Pdu::Pdsch(pdsch(&mut br)?),
            4 => Pdu::CsiRs(csi_rs(&mut br)?),
            k => Pdu::Unknown(k),
        });
    }
    Ok(Message {
        sector,
        pci,
        numerology,
        source,
        transmit_point,
        listens,
        sfn,
        slot,
        dl_grid_rb,
        sequence,
        time_ns,
        pdus,
    })
}

/// When the schedule messages arrive against the received samples: the lead
/// of each message, in slots, over the slot whose samples the engine has
/// just read (negative: the message came after its slot's samples). A message
/// up to the delay line's length late is still tapped; one later is lost.
#[derive(Clone, Debug, Default)]
pub struct ScheduleTiming {
    /// Messages per lead, from [`Self::MIN_LEAD`] to [`Self::MAX_LEAD`] slots
    /// (the ends gather everything beyond).
    counts: Vec<u64>,
    pub messages: u64,
    /// Messages after their slot's samples, tapped through the delay line.
    pub late: u64,
    /// Messages after the delay line had released their slot.
    pub lost: u64,
}

impl ScheduleTiming {
    pub const MIN_LEAD: i64 = -64;
    pub const MAX_LEAD: i64 = 64;

    /// Counts a message `lead` slots ahead of the samples, with a delay line
    /// of `delay` slots.
    pub fn record(&mut self, lead: i64, delay: u32) {
        if self.counts.is_empty() {
            self.counts = vec![0; (Self::MAX_LEAD - Self::MIN_LEAD + 1) as usize];
        }
        let i = lead.clamp(Self::MIN_LEAD, Self::MAX_LEAD) - Self::MIN_LEAD;
        self.counts[i as usize] += 1;
        self.messages += 1;
        if lead < 0 {
            if -lead > i64::from(delay) {
                self.lost += 1;
            } else {
                self.late += 1;
            }
        }
    }

    /// The lead below which a fraction `q` of the messages fall, in slots.
    pub fn quantile(&self, q: f64) -> Option<i64> {
        let target = (q * self.messages as f64).ceil().max(1.0) as u64;
        let mut acc = 0;
        for (i, c) in self.counts.iter().enumerate() {
            acc += c;
            if acc >= target {
                return Some(i as i64 + Self::MIN_LEAD);
            }
        }
        None
    }

    /// One line for the log.
    pub fn summary(&self) -> String {
        let q = |x| self.quantile(x).map_or("-".into(), |v| v.to_string());
        format!(
            "{} messages, lead over the received samples min {} p1 {} p50 {} max {} slots, {} late (delay line), {} lost",
            self.messages,
            q(0.0),
            q(0.01),
            q(0.5),
            q(1.0),
            self.late,
            self.lost
        )
    }
}

/// Subscribes to the DU's schedule and parses it on its own thread; the
/// engine takes the messages without blocking.
pub struct ScheduleReceiver {
    rx: crossbeam_channel::Receiver<Message>,
}

impl ScheduleReceiver {
    /// Connect a `SUB` socket to `endpoint` and start the receive thread.
    #[cfg(feature = "zmq")]
    pub fn connect(endpoint: &str) -> Result<Self> {
        let sub = ferrite_radio::zmq::ZmqSubscriber::connect(endpoint)?;
        let (tx, rx) = crossbeam_channel::bounded(4096);
        let endpoint = endpoint.to_string();
        std::thread::Builder::new()
            .name("ferrite-isds".into())
            .spawn(move || {
                let (mut parsed, mut bad) = (0u64, 0u64);
                loop {
                    let msg = match sub.recv() {
                        Ok(Some(m)) => m,
                        Ok(None) => continue,
                        Err(e) => {
                            log::warn!("downlink schedule: {e}; the receiver stops");
                            break;
                        }
                    };
                    match parse(&msg) {
                        Ok(m) => {
                            parsed += 1;
                            if parsed == 1 {
                                log::info!(
                                    "downlink schedule: first message from {endpoint} (sector {} pci {} sfn {}.{})",
                                    m.sector,
                                    m.pci,
                                    m.sfn,
                                    m.slot
                                );
                            }
                            if tx.send(m).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            bad += 1;
                            if bad.is_power_of_two() {
                                log::warn!("downlink schedule: {e} ({bad} bad messages)");
                            }
                        }
                    }
                }
            })
            .map_err(Error::Io)?;
        Ok(Self { rx })
    }

    #[cfg(not(feature = "zmq"))]
    pub fn connect(_endpoint: &str) -> Result<Self> {
        Err(Error::Radio(
            "the downlink schedule receiver needs the `zmq` feature".into(),
        ))
    }

    /// The messages received since the last call.
    pub fn drain(&self) -> impl Iterator<Item = Message> + '_ {
        self.rx.try_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(nof_pdus: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"ISDS");
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&40u16.to_le_bytes());
        b.extend_from_slice(&3u16.to_le_bytes()); // sector
        b.extend_from_slice(&1u16.to_le_bytes()); // pci
        b.extend_from_slice(&[1, 0, 1, 0]); // mu, source, tp, flags
        b.extend_from_slice(&517u16.to_le_bytes());
        b.extend_from_slice(&13u16.to_le_bytes());
        b.extend_from_slice(&nof_pdus.to_le_bytes());
        b.extend_from_slice(&51u16.to_le_bytes());
        b.extend_from_slice(&42u32.to_le_bytes());
        b.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b
    }

    fn pdu(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut b = vec![kind, 0];
        b.extend_from_slice(&(body.len() as u16).to_le_bytes());
        b.extend_from_slice(body);
        b
    }

    /// A precoding block of one PRG, one layer on one port, beam 7, no weights.
    fn one_beam() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&273u16.to_le_bytes());
        b.extend_from_slice(&[1, 1, 0, 0]);
        b.extend_from_slice(&7u16.to_le_bytes());
        b
    }

    #[test]
    fn header_fields() {
        let m = parse(&header(0)).unwrap();
        assert_eq!((m.sector, m.pci, m.numerology), (3, 1, 1));
        assert_eq!(
            (m.source, m.transmit_point, m.listens),
            (Source::DlTti, 1, false)
        );
        assert_eq!((m.sfn, m.slot, m.dl_grid_rb), (517, 13, 51));
        assert_eq!((m.sequence, m.time_ns), (42, 0x0102_0304_0506_0708));
        assert!(m.pdus.is_empty());
    }

    #[test]
    fn rejects_other_magic_and_truncation() {
        let mut b = header(0);
        b[0] = b'X';
        assert!(parse(&b).is_err());
        let b = header(1);
        assert!(parse(&b).is_err());
    }

    /// The PDSCH of the DU encoder's unit test (OCUDU
    /// `dl_schedule_encoder_test`), byte for byte, with one PRG of beam 7.
    #[test]
    fn pdsch_fields() {
        let mut body = Vec::new();
        body.extend_from_slice(&0x4601u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&51u16.to_le_bytes());
        body.extend_from_slice(&[0, 1, 13, 1]);
        body.extend_from_slice(&((1u16 << 2) | (1 << 11)).to_le_bytes());
        body.extend_from_slice(&7u16.to_le_bytes());
        body.extend_from_slice(&[1, 2]);
        body.extend_from_slice(&0b11u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&[1, 27, 1, 0]);
        body.extend_from_slice(&1000u32.to_le_bytes());
        body.extend_from_slice(&3.0f32.to_le_bytes());
        body.extend_from_slice(&0.0f32.to_le_bytes());
        body.extend_from_slice(&[8, 2, 1, 0]);
        body.extend_from_slice(&12345u32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&10u16.to_le_bytes());
        body.extend_from_slice(&20u16.to_le_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&one_beam());
        let mut b = header(1);
        b.extend_from_slice(&pdu(3, &body));
        let m = parse(&b).unwrap();
        let Pdu::Pdsch(p) = &m.pdus[0] else {
            panic!("not a PDSCH")
        };
        assert_eq!(p.rnti, 0x4601);
        assert_eq!(p.dmrs_symbols(), vec![2, 11]);
        assert_eq!(
            (p.dmrs_scrambling_id, p.n_scid, p.cdm_groups_without_data),
            (7, 1, 2)
        );
        assert_eq!(p.ports(), vec![0, 1]);
        assert_eq!((p.mcs_index, p.mcs_table), (Some(27), Some(1)));
        assert_eq!(p.codewords[0].tbs_bytes, 12345);
        assert_eq!(p.crb_ranges, vec![(10, 20)]);
        assert_eq!(p.precoding.first_beam(), Some(7));
        assert!((p.dmrs_power_db - 3.0).abs() < 1e-6);
    }

    #[test]
    fn pdcch_payload_unpacks_first_bit_first() {
        let mut body = Vec::new();
        body.extend_from_slice(&0x4601u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&51u16.to_le_bytes());
        body.extend_from_slice(&[0, 1]);
        body.extend_from_slice(&[0x01, 0x01, 0, 0, 0, 0]);
        body.extend_from_slice(&[1, 6, 0, 0]);
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&11u16.to_le_bytes());
        body.extend_from_slice(&12u16.to_le_bytes());
        body.extend_from_slice(&0x4601u16.to_le_bytes());
        body.extend_from_slice(&[4, 4]);
        body.extend_from_slice(&0f32.to_le_bytes());
        body.extend_from_slice(&0f32.to_le_bytes());
        body.extend_from_slice(&9u16.to_le_bytes());
        body.extend_from_slice(&[0b1011_0000, 0b1000_0000]);
        body.extend_from_slice(&one_beam());
        let mut b = header(1);
        b.extend_from_slice(&pdu(2, &body));
        let m = parse(&b).unwrap();
        let Pdu::Pdcch(p) = &m.pdus[0] else {
            panic!("not a PDCCH")
        };
        assert_eq!(p.freq_groups, (1 << 0) | (1 << 8));
        assert_eq!(p.mapping, CceToReg::NonInterleaved);
        assert_eq!((p.n_id_dmrs, p.cce_index, p.aggregation_level), (11, 4, 4));
        assert_eq!(p.payload, vec![1, 0, 1, 1, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn timing_counts_late_and_lost_messages() {
        let mut t = ScheduleTiming::default();
        for lead in [9, 9, 10, 8, -2, -12] {
            t.record(lead, 8);
        }
        assert_eq!((t.messages, t.late, t.lost), (6, 1, 1));
        assert_eq!(t.quantile(0.0), Some(-12));
        assert_eq!(t.quantile(0.5), Some(8));
        assert_eq!(t.quantile(1.0), Some(10));
    }

    #[test]
    fn unknown_pdus_are_kept_by_type() {
        let mut b = header(1);
        b.extend_from_slice(&pdu(9, &[1, 2, 3]));
        assert_eq!(parse(&b).unwrap().pdus, vec![Pdu::Unknown(9)]);
    }
}
