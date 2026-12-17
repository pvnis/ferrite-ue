//! Sensing records of a passive listener, from the DU's downlink schedule
//! ([`crate::dl_schedule`]): the listener does not attach, so it takes every
//! reference signal of a slot from the schedule instead of from its own RRC
//! configuration, the DM-RS of every UE's PDSCH and PDCCH included.
//!
//! What a slot gives, in the tap record format of [`crate::sense_tap`]:
//!
//! - **TRS** (NZP-CSI-RS row 1): the received REs, `rs_id` 0, as the
//!   connected UE's TRS records.
//! - **Two- and four-port CSI-RS** (rows 3 and 4): the channel of each port,
//!   despread per RB, `rs_id` 1 + port.
//! - **PDSCH DM-RS** (configuration type 1, ports 1000 to 1003): per DM-RS
//!   symbol and port, the channel despread over the frequency OCC pair of each
//!   comb tooth, one value per four subcarriers on the comb of the port's CDM
//!   group, one record per run of consecutive CRBs. `rs_id` [`RS_ID_PDSCH_DMRS`]
//!   + port, `seed` the RNTI.
//! - **PDCCH DM-RS**: per CORESET symbol, the channel on the three DM-RS REs of
//!   each REG of the DCI, one record per run of consecutive CRBs. `rs_id`
//!   [`RS_ID_PDCCH_DMRS`], `seed` the RNTI.
//!
//! The DM-RS records are channel estimates (sequence type 4): the listener has
//! divided out the DM-RS and its power offset. A PDSCH's DM-RS carries its
//! precoding, so the channel is the precoded one; the record's transmit beam is
//! a tag of the precoding weights ([`precoder_tag`]), the PDU's first beam
//! without weights.

use crate::cell::CellGeometry;
use crate::dl_schedule::{CceToReg, CsiRs, Message, Pdcch, Pdsch, Pdu, ALL_TRANSMIT_POINTS};
use crate::sense_tap::{
    encode, illuminator_of, slot_start_ns, Header, SenseTapParams, TapLoopState, COMB, COMB_PER_RB,
    DEFAULT_BEAM, SEQUENCE_CHANNEL, SEQUENCE_CSI_RS,
};
use ferrite_common::{Iq, SlotPoint};
use ferrite_phy::csi::{csi_rs_port_channels, CsiRsMeasurement, CsiRsRow};
use ferrite_phy::pdcch::{
    pdcch_dmrs_sequence, Candidate, CceToRegMapping, Coreset, PrecoderGranularity,
};
use ferrite_phy::pdsch::pdsch_dmrs_sequence;

/// `rs_id` of PDSCH DM-RS port 1000 + p is `RS_ID_PDSCH_DMRS + p`.
pub const RS_ID_PDSCH_DMRS: u16 = 0x100;
/// `rs_id` of a PDCCH DM-RS record.
pub const RS_ID_PDCCH_DMRS: u16 = 0x200;

/// What every record of one slot shares.
pub(crate) struct SlotContext<'a> {
    pub params: &'a SenseTapParams,
    pub geom: &'a CellGeometry,
    pub slot: SlotPoint,
    /// The slot unwrapped across SFN cycles.
    pub slot_abs: u64,
    /// TRS period in slots, for the occasion and CPI indices.
    pub trs_period: u32,
    pub state: &'a TapLoopState,
    /// `grids[antenna][symbol][bin]`.
    pub grids: &'a [Vec<Vec<Iq>>],
}

impl SlotContext<'_> {
    fn header(&self, illuminator: u8, symbol: usize) -> Header {
        let occasion = (self.slot_abs / u64::from(self.trs_period.max(1))) as u32;
        Header {
            rs_id: 0,
            comb: COMB,
            sequence: SEQUENCE_CHANNEL,
            nof_tx_ports: 0,
            tx_beam: DEFAULT_BEAM,
            sfn: self.slot.sfn,
            slot: self.slot.slot,
            symbol: symbol as u8,
            illuminator,
            receiver: self.params.receiver,
            nof_ant: self.grids.len() as u8,
            nof_re: 0,
            comb_offset: 0,
            numerology: u16::from(self.slot.numerology.mu),
            occasion_index: occasion,
            cpi_index: occasion / self.params.cpi_occasions.max(1),
            timestamp_ns: slot_start_ns(self.slot),
            seed: 0,
            timing_offset_s: self.state.applied_samples as f64 / self.geom.fs,
            cfo_hz: self.state.cfo_removed_hz,
            gain_db: self.state.gain_db,
            position_m: self.params.position_m,
        }
    }

    /// Received value of CRB-domain subcarrier `sc` of `symbol` on `antenna`.
    fn rx(&self, antenna: usize, symbol: usize, sc: usize) -> Option<Iq> {
        let bin = self.geom.dl_sc_to_bin()(sc);
        self.grids.get(antenna)?.get(symbol)?.get(bin).copied()
    }
}

/// The illuminator of a message's slot: its transmit point's, or for a slot
/// every point sends, the cell's when it has a single point. `None` leaves
/// the slot's records out (a common burst of a multi-TRP cell mixes points).
fn slot_illuminator(params: &SenseTapParams, m: &Message) -> Option<u8> {
    if m.transmit_point != ALL_TRANSMIT_POINTS {
        return illuminator_of(params, Some(m.transmit_point));
    }
    if params.illuminators.len() > 1 {
        return None;
    }
    Some(
        params
            .illuminators
            .first()
            .copied()
            .unwrap_or(params.illuminator),
    )
}

/// The records of every message of the slot.
pub(crate) fn schedule_records(ctx: &SlotContext, messages: &[Message]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for m in messages.iter().filter(|m| !m.listens) {
        let Some(illuminator) = slot_illuminator(ctx.params, m) else {
            continue;
        };
        for pdu in &m.pdus {
            match pdu {
                Pdu::CsiRs(c) => csi_rs_records(ctx, illuminator, c, &mut out),
                Pdu::Pdsch(p) => pdsch_dmrs_records(ctx, illuminator, p, &mut out),
                Pdu::Pdcch(p) => pdcch_dmrs_records(ctx, illuminator, p, &mut out),
                Pdu::Ssb(_) | Pdu::Unknown(_) => {}
            }
        }
    }
    out
}

fn csi_rs_records(ctx: &SlotContext, illuminator: u8, c: &CsiRs, out: &mut Vec<Vec<u8>>) {
    let row = match c.row {
        1 => CsiRsRow::Row1,
        3 => CsiRsRow::Row3,
        4 => CsiRsRow::Row4,
        _ => return,
    };
    // The sensor regenerates the sequence from CRB 0.
    if c.start_rb != 0 {
        log::debug!("passive tap: CSI-RS from CRB {} skipped", c.start_rb);
        return;
    }
    let Some(&k0) = c.k.first() else { return };
    let (k0, symbol, n_rb) = (usize::from(k0), usize::from(c.l0), usize::from(c.nof_rb));
    let beam = c.precoding.first_beam().unwrap_or(DEFAULT_BEAM);
    if row == CsiRsRow::Row1 {
        let mut samples = Vec::with_capacity(ctx.grids.len() * 3 * n_rb);
        for a in 0..ctx.grids.len() {
            for rb in 0..n_rb {
                for i in 0..3 {
                    let Some(v) = ctx.rx(a, symbol, 12 * rb + k0 + 4 * i) else {
                        return;
                    };
                    samples.push(v);
                }
            }
        }
        let h = Header {
            rs_id: 0,
            sequence: SEQUENCE_CSI_RS,
            tx_beam: beam,
            nof_re: (3 * n_rb) as u16,
            comb_offset: k0 as u16,
            seed: u32::from(c.scrambling_id),
            ..ctx.header(illuminator, symbol)
        };
        out.push(encode(&h, &samples));
        return;
    }
    let ports = if row == CsiRsRow::Row3 { 2 } else { 4 };
    let Some(views) = ctx
        .grids
        .iter()
        .map(|g| g.get(symbol).map(Vec::as_slice))
        .collect::<Option<Vec<&[Iq]>>>()
    else {
        return;
    };
    let meas = CsiRsMeasurement {
        row,
        n_id: c.scrambling_id,
        k0,
        symbol,
        start_rb: 0,
        n_rb,
    };
    let h = csi_rs_port_channels(
        &views,
        ctx.geom.dl_sc_to_bin(),
        &meas,
        u32::from(ctx.slot.slot),
        ports,
    );
    for p in 0..ports {
        let samples: Vec<Iq> = (0..views.len())
            .flat_map(|a| h.iter().map(move |hn| hn[a][p]))
            .collect();
        let header = Header {
            rs_id: 1 + p as u16,
            comb: COMB_PER_RB,
            nof_tx_ports: ports as u16,
            tx_beam: beam,
            nof_re: n_rb as u16,
            comb_offset: (k0 + 2 * (p / 2)) as u16,
            seed: u32::from(c.scrambling_id),
            ..ctx.header(illuminator, symbol)
        };
        out.push(encode(&header, &samples));
    }
}

/// The transmit beam a PDSCH's DM-RS records carry: with precoding weights
/// over several ports, a tag of the weights (bit 15 set, never
/// [`DEFAULT_BEAM`]), so that the sensor's beam-change rule starts a new CPI
/// when the precoder changes, as a UE's PMI does; else the PDU's first beam.
pub(crate) fn precoder_tag(p: &crate::dl_schedule::Precoding) -> u16 {
    if p.weights.is_empty() || p.nof_ports <= 1 {
        return p.first_beam().unwrap_or(DEFAULT_BEAM);
    }
    // FNV-1a over the weights quantised to 1/1024.
    let mut h: u32 = 0x811c_9dc5;
    for w in p.weights.iter().flatten() {
        for v in [w.re, w.im] {
            for b in ((v * 1024.0).round() as i32).to_le_bytes() {
                h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
            }
        }
    }
    0x8000 | (h % 0x7FFF) as u16
}

fn amplitude(db: f32) -> f32 {
    10f32.powf(db / 20.0)
}

/// PDSCH DM-RS of configuration type 1 (TS 38.211 §7.4.1.1.2): port
/// `p` of CDM group `λ = ⌊p/2⌋` sits on subcarriers `4n + 2k' + λ` of CRB-domain
/// index `n` counted from the reference point, with `w_f(1) = −1` for odd
/// ports, and takes `r(2n + k')`.
fn pdsch_dmrs_records(ctx: &SlotContext, illuminator: u8, p: &Pdsch, out: &mut Vec<Vec<u8>>) {
    let ports = p.ports();
    if p.dmrs_type != 1 || ports.is_empty() || ports.iter().any(|&q| q >= 4) {
        log::debug!(
            "passive tap: PDSCH of {:#06x} with DM-RS type {} ports {:?} skipped",
            p.rnti,
            p.dmrs_type,
            ports
        );
        return;
    }
    let ref_crb = if p.ref_point_prb0 {
        usize::from(p.bwp_start)
    } else {
        0
    };
    let Some(end_crb) = p.crb_ranges.iter().map(|&(s, n)| usize::from(s + n)).max() else {
        return;
    };
    if p.crb_ranges.iter().any(|&(s, _)| usize::from(s) < ref_crb) {
        return;
    }
    let gain = 1.0 / (2.0 * amplitude(p.dmrs_power_db));
    let beam = precoder_tag(&p.precoding);
    for l in p.dmrs_symbols() {
        let seq = pdsch_dmrs_sequence(
            p.dmrs_scrambling_id,
            p.n_scid,
            u32::from(ctx.slot.slot),
            l as u32,
            6 * (end_crb - ref_crb),
        );
        for &q in &ports {
            let lambda = usize::from(q >> 1 & 1);
            let w1 = if q & 1 == 1 { -1.0 } else { 1.0 };
            for &(start, len) in &p.crb_ranges {
                let (start, len) = (usize::from(start), usize::from(len));
                let mut samples = Vec::with_capacity(ctx.grids.len() * 3 * len);
                for a in 0..ctx.grids.len() {
                    for crb in start..start + len {
                        for i in 0..3 {
                            let n = 3 * (crb - ref_crb) + i;
                            let sc = 12 * crb + 4 * i + lambda;
                            let (Some(y0), Some(y1)) = (ctx.rx(a, l, sc), ctx.rx(a, l, sc + 2))
                            else {
                                return;
                            };
                            let h = y0 * seq[2 * n].conj() + y1 * seq[2 * n + 1].conj() * w1;
                            samples.push(h * gain);
                        }
                    }
                }
                let header = Header {
                    rs_id: RS_ID_PDSCH_DMRS + u16::from(q),
                    nof_tx_ports: ports.len() as u16,
                    tx_beam: beam,
                    nof_re: (3 * len) as u16,
                    comb_offset: (12 * start + lambda) as u16,
                    seed: u32::from(p.rnti),
                    ..ctx.header(illuminator, l)
                };
                out.push(encode(&header, &samples));
            }
        }
    }
}

/// The CORESET a PDCCH PDU describes (TS 38.211 §7.3.2.2).
fn coreset_of(p: &Pdcch) -> Coreset {
    let mapping = match p.mapping {
        CceToReg::NonInterleaved => CceToRegMapping::NonInterleaved,
        CceToReg::Coreset0 => CceToRegMapping::Interleaved {
            reg_bundle_size: 6,
            interleaver_size: 2,
            shift_index: p.shift_index,
        },
        CceToReg::Interleaved => CceToRegMapping::Interleaved {
            reg_bundle_size: usize::from(p.reg_bundle_size),
            interleaver_size: usize::from(p.interleaver_size),
            shift_index: p.shift_index,
        },
    };
    if p.mapping == CceToReg::Coreset0 {
        // CORESET 0 spans the BWP the PDU names, and its DM-RS counts from its
        // lowest RB.
        let start = usize::from(p.bwp_start);
        return Coreset {
            id: 0,
            rbs: (start..start + usize::from(p.bwp_size)).collect(),
            n_symb: usize::from(p.duration),
            mapping,
            precoder_granularity: PrecoderGranularity::SameAsRegBundle,
            dmrs_scrambling_id: p.n_id_dmrs,
            dmrs_ref_crb: start,
        };
    }
    let groups: Vec<bool> = (0..45).map(|i| p.freq_groups >> i & 1 == 1).collect();
    Coreset::from_bitmap(
        1,
        usize::from(p.bwp_start),
        &groups,
        usize::from(p.duration),
        mapping,
        PrecoderGranularity::SameAsRegBundle,
        p.n_id_dmrs,
    )
}

/// PDCCH DM-RS (TS 38.211 §7.4.1.3): subcarriers `4k' + 1` of every REG of
/// the DCI's CCEs, taking `r(3·(n − ref) + k')` of the CORESET symbol.
fn pdcch_dmrs_records(ctx: &SlotContext, illuminator: u8, p: &Pdcch, out: &mut Vec<Vec<u8>>) {
    let coreset = coreset_of(p);
    let al = usize::from(p.aggregation_level);
    let first = usize::from(p.cce_index);
    if al == 0 || coreset.n_rb() == 0 || first + al > coreset.n_cce() {
        log::debug!(
            "passive tap: PDCCH of {:#06x} outside its CORESET skipped",
            p.rnti
        );
        return;
    }
    let regs = coreset.candidate_regs(&Candidate {
        agg_level: al,
        cces: (first..first + al).collect(),
    });
    let Some(&last_rb) = coreset.rbs.last() else {
        return;
    };
    let seq_len = 3 * (last_rb + 1 - coreset.dmrs_ref_crb);
    let gain = 1.0 / amplitude(p.dmrs_power_db);
    let beam = p.precoding.first_beam().unwrap_or(DEFAULT_BEAM);
    for l in 0..coreset.n_symb {
        let symbol = usize::from(p.start_symbol) + l;
        let mut crbs: Vec<usize> = regs
            .iter()
            .filter(|(s, _)| *s == l)
            .map(|&(_, rb)| coreset.rbs[rb])
            .collect();
        crbs.sort_unstable();
        crbs.dedup();
        if crbs.is_empty() {
            continue;
        }
        let seq = pdcch_dmrs_sequence(
            p.n_id_dmrs,
            u32::from(ctx.slot.slot),
            symbol as u32,
            seq_len,
        );
        // Runs of consecutive CRBs.
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for &c in &crbs {
            match runs.last_mut() {
                Some((s, n)) if *s + *n == c => *n += 1,
                _ => runs.push((c, 1)),
            }
        }
        for (start, len) in runs {
            let mut samples = Vec::with_capacity(ctx.grids.len() * 3 * len);
            for a in 0..ctx.grids.len() {
                for crb in start..start + len {
                    for k in 0..3 {
                        let Some(y) = ctx.rx(a, symbol, 12 * crb + 4 * k + 1) else {
                            return;
                        };
                        let r = seq[3 * (crb - coreset.dmrs_ref_crb) + k];
                        samples.push(y * r.conj() * gain);
                    }
                }
            }
            let header = Header {
                rs_id: RS_ID_PDCCH_DMRS,
                nof_tx_ports: 1,
                tx_beam: beam,
                nof_re: (3 * len) as u16,
                comb_offset: (12 * start + 1) as u16,
                seed: u32::from(p.rnti),
                ..ctx.header(illuminator, symbol)
            };
            out.push(encode(&header, &samples));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dl_schedule::{Precoding, Source};
    use ferrite_common::Numerology;

    const FFT: usize = 1024;

    fn geom() -> CellGeometry {
        CellGeometry::from_coreset0(30.72e6, 3.5e9, Numerology { mu: 1 }, -306, 0.0)
    }

    fn message(pdus: Vec<Pdu>, tp: u8) -> Message {
        Message {
            sector: 0,
            pci: 1,
            numerology: 1,
            source: Source::DlTti,
            transmit_point: tp,
            listens: false,
            sfn: 10,
            slot: 4,
            dl_grid_rb: 51,
            sequence: 0,
            time_ns: 0,
            pdus,
        }
    }

    fn pdsch(ports: u16) -> Pdsch {
        Pdsch {
            rnti: 0x4601,
            bwp_start: 0,
            bwp_size: 51,
            ref_point_prb0: false,
            start_symbol: 2,
            nof_symbols: 12,
            dmrs_type: 1,
            dmrs_symbol_mask: 1 << 2,
            dmrs_scrambling_id: 1,
            n_scid: 0,
            cdm_groups_without_data: 2,
            dmrs_ports: ports,
            n_id: 1,
            mcs_index: Some(20),
            mcs_table: Some(1),
            ptrs: false,
            tbs_lbrm_bytes: 0,
            dmrs_power_db: 3.0,
            data_power_db: 0.0,
            codewords: vec![],
            crb_ranges: vec![(4, 6), (20, 2)],
            nof_reserved_patterns: 0,
            precoding: Precoding {
                beams: vec![vec![5]],
                ..Precoding::default()
            },
        }
    }

    /// Writes the DM-RS of `pdsch` port `q` through a flat channel `h` into
    /// symbol 2 of a grid of one antenna.
    fn grid_with_dmrs(g: &CellGeometry, p: &Pdsch, q: u8, h: Iq) -> Vec<Vec<Vec<Iq>>> {
        let mut grid = vec![vec![Iq::new(0.0, 0.0); FFT]; 14];
        let seq = pdsch_dmrs_sequence(1, 0, 4, 2, 6 * 22);
        let beta = amplitude(p.dmrs_power_db);
        let lambda = usize::from(q >> 1 & 1);
        let w1 = if q & 1 == 1 { -1.0 } else { 1.0 };
        let to_bin = g.dl_sc_to_bin();
        for &(s, n) in &p.crb_ranges {
            for crb in usize::from(s)..usize::from(s + n) {
                for i in 0..3 {
                    let m = 3 * crb + i;
                    let sc = 12 * crb + 4 * i + lambda;
                    grid[2][to_bin(sc)] = h * seq[2 * m] * beta;
                    grid[2][to_bin(sc + 2)] = h * seq[2 * m + 1] * beta * w1;
                }
            }
        }
        vec![grid]
    }

    fn ctx<'a>(
        params: &'a SenseTapParams,
        g: &'a CellGeometry,
        state: &'a TapLoopState,
        grids: &'a [Vec<Vec<Iq>>],
    ) -> SlotContext<'a> {
        SlotContext {
            params,
            geom: g,
            slot: SlotPoint::new(Numerology { mu: 1 }, 10, 4),
            slot_abs: 204,
            trs_period: 20,
            state,
            grids,
        }
    }

    fn u16_at(b: &[u8], o: usize) -> u16 {
        u16::from_le_bytes([b[o], b[o + 1]])
    }

    fn sample(b: &[u8], i: usize) -> Iq {
        let o = 128 + 8 * i;
        Iq::new(
            f32::from_le_bytes(b[o..o + 4].try_into().unwrap()),
            f32::from_le_bytes(b[o + 4..o + 8].try_into().unwrap()),
        )
    }

    /// Port 1001 (odd, CDM group 0): the despread channel is the channel the
    /// grid was written with, on every comb tooth of both CRB runs.
    #[test]
    fn pdsch_dmrs_despreads_to_the_channel() {
        let g = geom();
        let h = Iq::new(0.3, -0.4);
        let p = pdsch(0b10);
        let grids = grid_with_dmrs(&g, &p, 1, h);
        let params = SenseTapParams::default();
        let state = TapLoopState::default();
        let recs = schedule_records(
            &ctx(&params, &g, &state, &grids),
            &[message(vec![Pdu::Pdsch(p)], ALL_TRANSMIT_POINTS)],
        );
        assert_eq!(recs.len(), 2);
        let r = &recs[0];
        assert_eq!(u16_at(r, 6), RS_ID_PDSCH_DMRS + 1);
        assert_eq!((u16_at(r, 16), u16_at(r, 18), u16_at(r, 20)), (18, 4, 48));
        assert_eq!(u16_at(r, 48), 5);
        assert_eq!(u32::from_le_bytes(r[40..44].try_into().unwrap()), 0x4601);
        for i in 0..18 {
            assert!(
                (sample(r, i) - h).norm() < 1e-5,
                "RE {i}: {:?}",
                sample(r, i)
            );
        }
        assert_eq!(u16_at(&recs[1], 20), 240);
    }

    /// A port of the other FD-OCC code cancels: port 1000 reads nothing of
    /// port 1001's DM-RS.
    #[test]
    fn pdsch_dmrs_ports_of_one_cdm_group_separate() {
        let g = geom();
        let p = pdsch(0b01);
        let grids = grid_with_dmrs(&g, &pdsch(0b10), 1, Iq::new(1.0, 0.0));
        let params = SenseTapParams::default();
        let state = TapLoopState::default();
        let recs = schedule_records(
            &ctx(&params, &g, &state, &grids),
            &[message(vec![Pdu::Pdsch(p)], ALL_TRANSMIT_POINTS)],
        );
        for i in 0..18 {
            assert!(sample(&recs[0], i).norm() < 1e-5);
        }
    }

    /// Equal weights give equal tags; other weights another; no weights the beam.
    #[test]
    fn precoder_tag_follows_the_weights() {
        use num_complex::Complex32;
        let w = |a: f32| Precoding {
            prg_size: 275,
            nof_layers: 1,
            nof_ports: 4,
            beams: vec![vec![0; 4]],
            weights: vec![vec![
                Complex32::new(0.5, 0.0),
                Complex32::new(0.0, a),
                Complex32::new(-0.5, 0.0),
                Complex32::new(0.0, -a),
            ]],
        };
        let t = precoder_tag(&w(0.5));
        assert_eq!(t, precoder_tag(&w(0.5)));
        assert_ne!(t, precoder_tag(&w(-0.5)));
        assert!(t & 0x8000 != 0 && t != DEFAULT_BEAM);
        assert_eq!(
            precoder_tag(&Precoding {
                beams: vec![vec![7]],
                ..Precoding::default()
            }),
            7
        );
    }

    /// A common burst of a multi-TRP cell names no single illuminator.
    #[test]
    fn common_burst_of_several_points_is_left_out() {
        let g = geom();
        let grids = vec![vec![vec![Iq::new(0.0, 0.0); FFT]; 14]];
        let params = SenseTapParams {
            illuminators: vec![0, 1],
            ..SenseTapParams::default()
        };
        let state = TapLoopState::default();
        let c = ctx(&params, &g, &state, &grids);
        let pdus = vec![Pdu::Pdsch(pdsch(1))];
        assert!(schedule_records(&c, &[message(pdus.clone(), ALL_TRANSMIT_POINTS)]).is_empty());
        let recs = schedule_records(&c, &[message(pdus, 1)]);
        assert_eq!(recs[0][13], 1);
    }

    /// A non-interleaved PDCCH of AL 2 from CCE 0 in a 2-group CORESET of one
    /// symbol: 12 REGs, one run of 12 CRBs from the BWP start.
    #[test]
    fn pdcch_dmrs_covers_the_regs_of_its_cces() {
        let g = geom();
        let p = Pdcch {
            rnti: 0x4601,
            bwp_start: 0,
            bwp_size: 51,
            start_symbol: 0,
            duration: 1,
            freq_groups: 0b11,
            mapping: CceToReg::NonInterleaved,
            reg_bundle_size: 6,
            interleaver_size: 0,
            shift_index: 0,
            n_id_dmrs: 1,
            n_id_data: 1,
            n_rnti: 0x4601,
            cce_index: 0,
            aggregation_level: 2,
            dmrs_power_db: 0.0,
            data_power_db: 0.0,
            payload: vec![],
            precoding: Precoding::default(),
        };
        let h = Iq::new(-0.5, 0.25);
        let mut grid = vec![vec![Iq::new(0.0, 0.0); FFT]; 14];
        let seq = pdcch_dmrs_sequence(1, 4, 0, 3 * 12);
        let to_bin = g.dl_sc_to_bin();
        for crb in 0..12 {
            for k in 0..3 {
                grid[0][to_bin(12 * crb + 4 * k + 1)] = h * seq[3 * crb + k];
            }
        }
        let grids = vec![grid];
        let params = SenseTapParams::default();
        let state = TapLoopState::default();
        let recs = schedule_records(
            &ctx(&params, &g, &state, &grids),
            &[message(vec![Pdu::Pdcch(p)], ALL_TRANSMIT_POINTS)],
        );
        assert_eq!(recs.len(), 1);
        assert_eq!(u16_at(&recs[0], 6), RS_ID_PDCCH_DMRS);
        assert_eq!((u16_at(&recs[0], 16), u16_at(&recs[0], 20)), (36, 1));
        for i in 0..36 {
            assert!((sample(&recs[0], i) - h).norm() < 1e-5);
        }
    }
}
