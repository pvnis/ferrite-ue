//! PDSCH receive front-end (3GPP TS 38.211 §7.3.1, §7.4.1.1).
//!
//! Extracts a PDSCH from a demodulated slot: DM-RS (configuration type 1,
//! single-symbol, 1 or 2 CDM groups without data) drives a per-RB channel
//! estimate with a residual-CFO phase-slope model; the data REs are equalized,
//! soft-demapped (QPSK … 256QAM, §5.1.3) in the §7.3.1.5 mapping order and
//! returned as LLRs for [`crate::coding::dlsch`] after descrambling
//! ([`descramble_llrs`], §7.3.1.1).
//!
//! Mapping order: §7.3.1.5 maps the modulation symbols "in increasing order of
//! first the index `k` over the assigned VRBs ... and then the index `l`" —
//! which, together with the VRB→PRB step, is realised (as in the OCUDU
//! reference and verified against a live gNB) as an outer loop over the OFDM
//! symbols of the allocation and an inner loop over the subcarriers in
//! increasing `k`. That is the order implemented here.

use num_complex::Complex32;
use std::f32::consts::{PI, TAU};

use crate::ofdm::{Ofdm, PhaseCompensation};
use crate::sequence::gold_sequence;

/// VRB-to-PRB mapping of a PDSCH allocation (TS 38.211 §7.3.1.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VrbToPrb {
    /// `PRB = VRB` (`vrb-ToPRB-Interleaver` absent / DCI bit 0).
    NonInterleaved,
    /// Interleaved in RB bundles of `bundle_size` (`L_i` = 2 or 4) over the
    /// BWP `[n_bwp_start, n_bwp_start + n_bwp_size)` (CRBs). For a PDSCH
    /// scheduled by DCI 1_0 in a CSS with CORESET 0 configured, the "BWP" is
    /// CORESET 0 itself: `n_bwp_start = 0` (relative to the CORESET's lowest
    /// RB), `n_bwp_size` = CORESET 0 size, `bundle_size = 2`
    /// ([`VrbToPrb::coreset0`]).
    Interleaved {
        bundle_size: usize,
        n_bwp_start: usize,
        n_bwp_size: usize,
    },
}

impl VrbToPrb {
    /// The CORESET 0 case of §7.3.1.6 (DCI 1_0 in a common search space).
    pub fn coreset0(n_coreset0_rb: usize) -> Self {
        VrbToPrb::Interleaved {
            bundle_size: 2,
            n_bwp_start: 0,
            n_bwp_size: n_coreset0_rb,
        }
    }

    /// `prb[vrb]` over the whole BWP (BWP-relative PRBs), or `None` when
    /// non-interleaved.
    pub fn table(&self) -> Option<Vec<usize>> {
        match *self {
            VrbToPrb::NonInterleaved => None,
            VrbToPrb::Interleaved {
                bundle_size,
                n_bwp_start,
                n_bwp_size,
            } => Some(interleaved_vrb_to_prb(n_bwp_size, n_bwp_start, bundle_size)),
        }
    }
}

/// Interleaved VRB→PRB mapping (TS 38.211 §7.3.1.6) for a BWP of `n_bwp_size`
/// RBs starting at CRB `n_bwp_start`, bundle size `l` (2 or 4). Returns
/// `prb[vrb]` for `vrb ∈ 0..n_bwp_size`, BWP-relative.
///
/// `N_bundle = ⌈(N_size + (N_start mod L)) / L⌉`; bundle 0 has
/// `L − (N_start mod L)` RBs, the last `(N_start + N_size) mod L` (or `L`),
/// the rest `L`. VRB bundle `j = cR + r` (`R = 2`, `C = ⌊N_bundle/R⌋`) maps to
/// PRB bundle `f(j) = rC + c`; the last bundle maps to itself.
pub fn interleaved_vrb_to_prb(n_bwp_size: usize, n_bwp_start: usize, l: usize) -> Vec<usize> {
    // vrb-ToPRB-Interleaver bundle size: n2 or n4 (anything else as n2).
    let l = if l == 4 { 4 } else { 2 };
    let head = n_bwp_start % l;
    let n_bundle = (n_bwp_size + head).div_ceil(l);
    let first = l - head;
    let last = {
        let r = (n_bwp_start + n_bwp_size) % l;
        if r > 0 {
            r
        } else {
            l
        }
    };
    let bundle_start = |b: usize| if b == 0 { 0 } else { first + (b - 1) * l };
    let bundle_size = |b: usize| {
        if b == 0 {
            first.min(n_bwp_size)
        } else if b == n_bundle - 1 {
            last
        } else {
            l
        }
    };
    const R: usize = 2;
    let c_cols = n_bundle / R;
    let mut prb = vec![0usize; n_bwp_size];
    for j in 0..n_bundle {
        let f_j = if j == n_bundle - 1 {
            j
        } else {
            let (c, r) = (j / R, j % R);
            r * c_cols + c
        };
        let (vs, ps) = (bundle_start(j), bundle_start(f_j));
        for i in 0..bundle_size(j) {
            prb[vs + i] = ps + i;
        }
    }
    prb
}

/// Interleaved VRB→PRB mapping for CORESET 0 (§7.3.1.6, `L = 2`, bundles
/// relative to the CORESET's lowest RB). Verified against a live gNB.
pub fn coreset0_vrb_to_prb(n_coreset0_rb: usize) -> Vec<usize> {
    interleaved_vrb_to_prb(n_coreset0_rb, 0, 2)
}

/// A PDSCH allocation (single layer, DM-RS configuration type 1,
/// single-symbol DM-RS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdschAlloc {
    /// First VRB of the allocation, relative to the BWP (from the DCI RIV).
    pub rb_start: usize,
    /// Number of RBs.
    pub n_rb: usize,
    /// CRB of the BWP's first RB (for CORESET 0 scheduling, the CORESET's
    /// lowest RB counts as "CRB 0" and this is 0).
    pub bwp_start_crb: usize,
    /// Reference CRB of the DM-RS sequence (§7.4.1.1.2): the lowest CRB of
    /// CORESET 0 for the SIB1 PDSCH (SI-RNTI in the Type0-PDCCH CSS with
    /// CORESET 0), otherwise CRB 0. DM-RS RE `j` of PRB `p` (BWP-relative)
    /// takes `r(6·(bwp_start_crb + p − dmrs_ref_crb) + j)`.
    pub dmrs_ref_crb: usize,
    /// First OFDM symbol in the slot.
    pub sym_start: usize,
    /// Number of OFDM symbols.
    pub n_sym: usize,
    /// Slot symbols carrying DM-RS (see [`crate::dmrs`]).
    pub dmrs_symbols: Vec<usize>,
    /// Number of DM-RS CDM groups without data (1 or 2): with 2, DM-RS
    /// symbols carry no data; with 1, the odd subcarriers of DM-RS symbols
    /// carry data (type 1 → CDM group 0 on the even subcarriers).
    pub nof_cdm_groups_without_data: usize,
    /// Modulation order `Q_m` (2, 4, 6 or 8).
    pub qm: usize,
    /// VRB→PRB mapping.
    pub vrb_to_prb: VrbToPrb,
    /// DM-RS scrambling selector `n_SCID` (0 or 1, from DCI 1_1; 0 for 1_0).
    pub n_scid: u8,
    /// DM-RS scrambling identity `N_ID^{n_SCID}`: `dmrs-ScramblingID0/1` when
    /// configured, else the cell ID (§7.4.1.1.1).
    pub scrambling_id: u16,
}

impl PdschAlloc {
    /// BWP-relative PRB carrying local VRB `v` (`0..n_rb`) of this allocation.
    pub fn prb_of(&self, v: usize) -> usize {
        match self.vrb_to_prb.table() {
            None => self.rb_start + v,
            Some(t) => t[self.rb_start + v],
        }
    }

    /// BWP-relative PRBs of the allocation, indexed by local VRB.
    pub fn prbs(&self) -> Vec<usize> {
        match self.vrb_to_prb.table() {
            None => (self.rb_start..self.rb_start + self.n_rb).collect(),
            Some(t) => t[self.rb_start..self.rb_start + self.n_rb].to_vec(),
        }
    }

    /// Whether `(symbol, subcarrier-in-RB)` is a data RE of the allocation
    /// before CSI-RS rate matching (type 1 DM-RS: even subcarriers on DM-RS
    /// symbols; odd ones reserved when 2 CDM groups are without data).
    pub fn is_data_re(&self, l: usize, k_in_rb: usize) -> bool {
        if !self.dmrs_symbols.contains(&l) {
            return true;
        }
        self.nof_cdm_groups_without_data == 1 && k_in_rb % 2 == 1
    }

    /// Data REs per PRB over the allocation (before rate matching): the
    /// `N'_RE` of TS 38.214 §5.1.3.2 *before* the min(…, 156) cap.
    pub fn data_re_per_prb(&self) -> usize {
        (self.sym_start..self.sym_start + self.n_sym)
            .map(|l| (0..12).filter(|&k| self.is_data_re(l, k)).count())
            .sum()
    }

    /// DM-RS sequence index of the first DM-RS RE of the BWP's first RB.
    pub fn dmrs_seq_base(&self) -> usize {
        // The reference CRB never exceeds the BWP start in a valid
        // configuration; a broken one gives index 0, not a panic.
        6 * self.bwp_start_crb.saturating_sub(self.dmrs_ref_crb)
    }
}

/// PDSCH DM-RS sequence `r(0..len)` for one OFDM symbol (§7.4.1.1.1):
/// `c_init = (2^17·(14·n_slot + l + 1)·(2·N_ID + 1) + 2·N_ID + n_SCID) mod 2^31`
/// with `N_ID = N_ID^{n_SCID}` (`scrambling_id`).
pub fn pdsch_dmrs_sequence(
    scrambling_id: u16,
    n_scid: u8,
    slot: u32,
    symbol: u32,
    len: usize,
) -> Vec<Complex32> {
    use std::f32::consts::FRAC_1_SQRT_2;
    let n_id = u64::from(scrambling_id);
    let c_init = (((1u64 << 17) * (14 * u64::from(slot) + u64::from(symbol) + 1) * (2 * n_id + 1)
        + 2 * n_id
        + u64::from(n_scid & 1))
        % (1u64 << 31)) as u32;
    let c = gold_sequence(c_init, 2 * len);
    (0..len)
        .map(|m| {
            Complex32::new(
                (1 - 2 * i32::from(c[2 * m])) as f32 * FRAC_1_SQRT_2,
                (1 - 2 * i32::from(c[2 * m + 1])) as f32 * FRAC_1_SQRT_2,
            )
        })
        .collect()
}

/// PDSCH DM-RS with `N_ID = N_cell_ID`, `n_SCID = 0` (DCI 1_0 / SIB1 / Msg2 /
/// Msg4; also the PUSCH DM-RS seed, see [`crate::pusch`]).
pub fn pdsch_dmrs(cell_id: u16, slot: u32, symbol: u32, len: usize) -> Vec<Complex32> {
    pdsch_dmrs_sequence(cell_id, 0, slot, symbol, len)
}

/// Demodulate all 14 OFDM symbols of a slot starting at `slot_start` (samples),
/// numerology `mu`, where the slot is the `slot_in_subframe`-th (`0..2^mu`) of
/// its subframe so the long CP of symbols 0 and `7·2^mu` is applied correctly.
pub fn demod_slot(
    ofdm: &Ofdm,
    samples: &[Complex32],
    slot_start: usize,
    slot_in_subframe: usize,
    mu: u8,
    comp: Option<&PhaseCompensation>,
) -> Option<Vec<Vec<Complex32>>> {
    if slot_in_subframe >= (1usize << mu) {
        return None;
    }
    let n = ofdm.fft_size();
    let mut grids = Vec::with_capacity(14);
    let mut off = slot_start;
    for l in 0..14 {
        let sym = slot_in_subframe * 14 + l;
        let cp = ofdm.cp_len(sym, mu);
        if off + cp + n > samples.len() {
            return None;
        }
        let mut g = ofdm.demodulate_symbol(&samples[off..], cp);
        if let Some(c) = comp {
            c.apply(&mut g, sym);
        }
        grids.push(g);
        off += cp + n;
    }
    Some(grids)
}

/// Max-log soft demapper for the square QAM constellations of TS 38.211
/// §5.1.3 (`Q_m` = 2/4/6/8). Per axis, the `m = Q_m/2` bits label a PAM level
/// `(1−2b_0)·(2^{m−1} − (1−2b_1)·(2^{m−2} − …))` scaled by `1/√norm`; the I
/// axis carries the even bits, the Q axis the odd bits.
pub(crate) struct Demapper {
    /// Bits per axis.
    m: usize,
    /// `√norm`: 2, 10, 42, 170.
    scale: f32,
    /// PAM level value per `m`-bit label.
    levels: [f32; 16],
}

impl Demapper {
    pub(crate) fn new(qm: usize) -> Self {
        // Qm from the MCS tables: 2, 4, 6 or 8 (anything else as QPSK, which
        // fails the CRC instead of panicking).
        let qm = if matches!(qm, 2 | 4 | 6 | 8) { qm } else { 2 };
        let m = qm / 2;
        let scale = [2.0f32, 10.0, 42.0, 170.0][m - 1].sqrt();
        let mut levels = [0f32; 16];
        for (label, lv) in levels.iter_mut().enumerate().take(1 << m) {
            let bit = |i: usize| 1.0 - 2.0 * ((label >> (m - 1 - i)) & 1) as f32;
            // Innermost first: v = 2 − s_{m−1}; v = 2^k − s·v ...
            let mut v = 1.0f32;
            for i in (1..m).rev() {
                v = (1 << (m - i)) as f32 - bit(i) * v;
            }
            *lv = bit(0) * v;
        }
        Self { m, scale, levels }
    }

    /// Append the `Q_m` LLRs (positive ⇒ bit 0) for the zero-forced symbol
    /// `y`, weighted by the channel reliability `w = |h|²`. Returns the squared
    /// error to the nearest constellation point (normalized units) for EVM.
    pub(crate) fn demap(&self, y: Complex32, w: f32, out: &mut Vec<f32>) -> f32 {
        let n = 1usize << self.m;
        let mut err = 0f32;
        // Interleave the axes' LLRs: bit 2i from I, bit 2i+1 from Q.
        let mut axis_llr = [[0f32; 4]; 2];
        for (axis, x) in [y.re, y.im].into_iter().enumerate() {
            let x = x * self.scale;
            let mut nearest = f32::MAX;
            for (i, llr) in axis_llr[axis].iter_mut().enumerate().take(self.m) {
                let (mut d0, mut d1) = (f32::MAX, f32::MAX);
                for (label, &lv) in self.levels.iter().enumerate().take(n) {
                    let d = (x - lv) * (x - lv);
                    if (label >> (self.m - 1 - i)) & 1 == 0 {
                        d0 = d0.min(d);
                    } else {
                        d1 = d1.min(d);
                    }
                    nearest = nearest.min(d);
                }
                *llr = 0.25 * (d1 - d0) * w;
            }
            err += nearest / (self.scale * self.scale);
        }
        for (&i_llr, &q_llr) in axis_llr[0].iter().zip(&axis_llr[1]).take(self.m) {
            out.push(i_llr);
            out.push(q_llr);
        }
        err
    }
}

/// Result of PDSCH extraction.
#[derive(Clone, Debug)]
pub struct PdschLlrs {
    /// Soft bits (positive ⇒ 0) in mapping order, length `n_data_re · Q_m`,
    /// *before* descrambling.
    pub llrs: Vec<f32>,
    /// Mean normalized DM-RS correlation (≈1 when the DM-RS model is right).
    pub dmrs_metric: f32,
    /// RMS error-vector magnitude of the equalized data symbols vs the nearest
    /// constellation point (0 = perfect constellation).
    pub evm: f32,
    /// Number of data resource elements.
    pub n_data_re: usize,
    /// Estimated residual-CFO phase slope (rad per OFDM symbol) from the DM-RS
    /// symbols (receive-side diagnostic).
    pub cfo_slope: f32,
}

/// DM-RS coherence within each RB: `n` despread estimates of one RB (single
/// REs, or OCC pairs) agree when the DM-RS matches and are random when it
/// does not. `num = Σ_RB |Σ_i e_i|²`, `den = n·Σ_RB Σ_i |e_i|²` (summed over
/// every RB, symbol, antenna and port, so the strong paths weigh most);
/// `num / den` is 1 for a clean matching DM-RS and `1/n` for noise, mapped
/// to 1 … 0 (about the fraction of DM-RS energy that is signal). Local to
/// an RB, it does not care how the channel varies across the band: a
/// timing offset (another TRP of the cell), delay spread or polarisation
/// mixing. A coherent sum over the allocation did, and dropped decodable
/// PDSCHs from the farther TRP (metric 0.22, then 0.05 with multipath
/// cross-pol, at EVM 0.07).
fn rb_coherence(num: f32, den: f32, n: usize) -> f32 {
    if den <= 0.0 || n < 2 {
        return 0.0;
    }
    let floor = 1.0 / n as f32;
    ((num / den - floor) / (1.0 - floor)).clamp(0.0, 1.0)
}

/// Local least-squares fits of the despread DM-RS REs of one antenna and
/// port, two subcarriers apart: for each RE `j` of a run of `len`, the
/// window start and the weights `w` with `ĥ_p(j) = Σ w_k·u_{start+k}`.
///
/// With `occ`, the CDM group's other port is scheduled too and RE `i` holds
/// `u_i = h_p(i) + (−1)^i·h_q(i)` (the FD-OCC): both ports' channels are fit,
/// which separates them. Each channel is a quadratic in frequency over a
/// window of seven REs (twelve subcarriers) around `j`, shifted inside the
/// run at its ends; a run of one RB (six REs) fits straight lines.
fn fit_weights(len: usize, occ: bool) -> Vec<(usize, Vec<f32>)> {
    let (win, order) = if len >= 7 {
        (7usize, 3usize)
    } else {
        (len, 2usize.min(len / 2))
    };
    (0..len)
        .map(|j| {
            let start = j.saturating_sub(win / 2).min(len - win);
            // Columns: d^n and (−1)^i·d^n for n < order, d = i − j.
            let cols = if occ { 2 * order } else { order };
            let row = |i: usize| -> Vec<f64> {
                let d = i as f64 - j as f64;
                let sgn = if i.is_multiple_of(2) { 1.0 } else { -1.0 };
                (0..cols)
                    .map(|c| d.powi((c % order) as i32) * if c < order { 1.0 } else { sgn })
                    .collect()
            };
            let rows: Vec<Vec<f64>> = (start..start + win).map(row).collect();
            // Normal equations AᵀA x = Aᵀu; the weights of x₀ (h_p at d = 0)
            // are the first row of (AᵀA)⁻¹Aᵀ.
            let mut m = vec![vec![0f64; 2 * cols]; cols];
            for (r, mr) in m.iter_mut().enumerate() {
                for c in 0..cols {
                    mr[c] = rows.iter().map(|x| x[r] * x[c]).sum();
                }
                mr[cols + r] = 1.0;
            }
            // Gauss–Jordan with partial pivoting on [AᵀA | I].
            for c in 0..cols {
                let piv = (c..cols)
                    .max_by(|&a, &b| m[a][c].abs().total_cmp(&m[b][c].abs()))
                    .unwrap_or(c);
                m.swap(c, piv);
                let d = m[c][c];
                if d.abs() < 1e-12 {
                    continue;
                }
                for x in m[c].iter_mut() {
                    *x /= d;
                }
                let pr = m[c].clone();
                for (r, mr) in m.iter_mut().enumerate() {
                    if r != c {
                        let f = mr[c];
                        for (x, y) in mr.iter_mut().zip(&pr) {
                            *x -= f * y;
                        }
                    }
                }
            }
            let inv0: Vec<f64> = m[0][cols..].to_vec();
            let w = rows
                .iter()
                .map(|x| x.iter().zip(&inv0).map(|(a, b)| a * b).sum::<f64>() as f32)
                .collect();
            (start, w)
        })
        .collect()
}

#[cfg(test)]
thread_local! {
    /// Tests: force the per-sample (`Some(true)`) or per-RB model.
    static FORCE_CHANNEL_MODEL: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

fn force_channel_model() -> Option<bool> {
    #[cfg(test)]
    {
        FORCE_CHANNEL_MODEL.with(|f| f.get())
    }
    #[cfg(not(test))]
    {
        None
    }
}

/// Extract, equalize and soft-demap a single-antenna PDSCH on DM-RS port 0
/// (port 1000) into LLRs: [`extract_pdsch_mimo`] with one antenna and one
/// layer, whose 1×1 MMSE with the bias removed is the zero-forcing
/// equaliser, with the same frequency interpolation within each RB.
///
/// `grids[l]` is the demodulated grid of slot symbol `l`; `sc_to_bin` maps a
/// BWP-relative subcarrier index (`12·prb + k`) to an FFT bin; `slot` is the
/// slot in the frame (DM-RS seed). `rm_skip(l, prb, k_in_rb)` marks REs the
/// PDSCH is rate-matched around (ZP/NZP CSI-RS, TS 38.214 §5.1.4; see
/// [`crate::csi::CsiRsPattern`]): skipping them keeps the LLR sequence aligned
/// with the transmitted codeword (the TBS is unaffected — only the
/// rate-matched length `E` shrinks).
pub fn extract_pdsch(
    grids: &[Vec<Complex32>],
    sc_to_bin: impl Fn(usize) -> usize,
    alloc: &PdschAlloc,
    slot: u32,
    rm_skip: Option<&dyn Fn(usize, usize, usize) -> bool>,
) -> PdschLlrs {
    extract_pdsch_mimo(&[grids], sc_to_bin, alloc, slot, rm_skip, &[0])
}

/// Mean delay of the channel relative to the FFT window, measured on the
/// PDSCH DM-RS (type 1, CDM group `cdm_group`, every DM-RS symbol and every
/// receive antenna of `grids[antenna][symbol]`).
///
/// A delay τ (in samples at FFT size `fft_size`, positive = the signal arrives
/// later than the window assumes) rotates subcarrier k by e^{−j2πkτ/N}. The
/// estimate correlates DM-RS REs four subcarriers apart within each RB: they
/// carry the same frequency OCC sign, so the products are unaffected by a
/// second port in the CDM group, and a PRB-wise precoder cancels. The range
/// is ±N/8 samples.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ChannelDelay {
    /// Delay in samples.
    pub samples: f32,
    /// |Σ products| / Σ |products|, 1 for a clean single-path channel.
    pub coherence: f32,
}

/// See [`ChannelDelay`]. `None` without DM-RS energy.
pub fn dmrs_delay(
    grids: &[Vec<Vec<Complex32>>],
    sc_to_bin: impl Fn(usize) -> usize,
    alloc: &PdschAlloc,
    slot: u32,
    cdm_group: usize,
    fft_size: usize,
) -> Option<ChannelDelay> {
    let prb = alloc.prbs();
    let seq_base = alloc.dmrs_seq_base();
    let ref_len = seq_base + 6 * (prb.iter().copied().max()? + 1);
    let mut acc = Complex32::new(0.0, 0.0);
    let mut mag = 0f32;
    for &l in &alloc.dmrs_symbols {
        let full_ref =
            pdsch_dmrs_sequence(alloc.scrambling_id, alloc.n_scid, slot, l as u32, ref_len);
        for grid in grids.iter().filter_map(|a| a.get(l)) {
            for &p in &prb {
                let z: [Complex32; 6] = std::array::from_fn(|j| {
                    grid[sc_to_bin(12 * p + 2 * j + cdm_group)]
                        * full_ref[seq_base + 6 * p + j].conj()
                });
                for (a, b) in z.iter().zip(&z[2..]) {
                    let c = b * a.conj();
                    acc += c;
                    mag += c.norm();
                }
            }
        }
    }
    (mag > 0.0).then(|| ChannelDelay {
        samples: -acc.arg() * fft_size as f32 / (4.0 * TAU),
        coherence: acc.norm() / mag,
    })
}

/// Multi-antenna, multi-layer PDSCH extraction: `grids[a][l]` is the
/// resource grid of symbol `l` on receive antenna `a`; `ports` the DM-RS
/// ports of the layers, up to four (type 1, `maxLength = 1`: ports 0/1 share CDM group 0
/// with the frequency OCC `[+1, +1]` / `[+1, −1]` over each RE pair, ports
/// 2/3 the same in group 1, TS 38.211 §7.4.1.1.2). Per RB and layer the
/// channel of every antenna is estimated from the DM-RS (de-rotated by the
/// residual-CFO slope measured over every antenna and port),
/// the noise variance from the spread of the pair estimates, and every data
/// RE is equalised with a regularised zero-forcing (MMSE) combiner; the
/// LLRs come out in codeword order (layer 0, 1, … of each RE, TS 38.211
/// §7.3.1.3).
pub fn extract_pdsch_mimo<G: AsRef<[Vec<Complex32>]>>(
    grids: &[G],
    sc_to_bin: impl Fn(usize) -> usize,
    alloc: &PdschAlloc,
    slot: u32,
    rm_skip: Option<&dyn Fn(usize, usize, usize) -> bool>,
    ports: &[u8],
) -> PdschLlrs {
    let n_ant = grids.len();
    let n_lay = ports.len().clamp(1, crate::mimo::MAX_DIM);
    let ports: Vec<u8> = ports.iter().take(n_lay).copied().collect();
    let n_rb = alloc.n_rb;
    let prb = alloc.prbs();
    let dmrs_syms = &alloc.dmrs_symbols;
    let seq_base = alloc.dmrs_seq_base();
    let ref_len = seq_base + 6 * (prb.iter().copied().max().map_or(0, |p| p + 1));
    let n_sym = dmrs_syms.len();
    let empty = PdschLlrs {
        llrs: Vec::new(),
        dmrs_metric: 0.0,
        evm: 1.0,
        n_data_re: 0,
        cfo_slope: 0.0,
    };
    if n_ant == 0 || n_sym == 0 || n_rb == 0 {
        return empty;
    }
    // h[((si · n_ant + a) · n_lay + p) · n_rb + rb]: per DM-RS symbol, antenna, layer, RB.
    let idx = |si: usize, a: usize, p: usize, rb: usize| ((si * n_ant + a) * n_lay + p) * n_rb + rb;
    let mut h = vec![Complex32::new(0.0, 0.0); n_sym * n_ant * n_lay * n_rb];
    // The six despread DM-RS REs of each (symbol, antenna, layer, RB), the
    // port's OCC removed: e[idx(…)·6 + j] at subcarrier 2j + Δ of the RB.
    let mut e = vec![Complex32::new(0.0, 0.0); 6 * h.len()];
    // DM-RS coherence within each RB over its three OCC pairs, every
    // antenna and port energy-weighted ([`rb_coherence`]).
    let (mut coh_num, mut coh_den) = (0f32, 0f32);
    for (si, &l) in dmrs_syms.iter().enumerate() {
        let full_ref =
            pdsch_dmrs_sequence(alloc.scrambling_id, alloc.n_scid, slot, l as u32, ref_len);
        for a in 0..n_ant {
            let grid = &grids[a].as_ref()[l];
            for (rb, &p_rb) in prb.iter().enumerate() {
                for (p, &port) in ports.iter().enumerate() {
                    let delta = usize::from(port / 2);
                    let occ = if port % 2 == 1 { -1.0f32 } else { 1.0 };
                    let mut pairs = [Complex32::new(0.0, 0.0); 3];
                    for (n, pair) in pairs.iter_mut().enumerate() {
                        let y0 = grid[sc_to_bin(12 * p_rb + 4 * n + delta)];
                        let y1 = grid[sc_to_bin(12 * p_rb + 4 * n + 2 + delta)];
                        let r0 = full_ref[seq_base + 6 * p_rb + 2 * n];
                        let r1 = full_ref[seq_base + 6 * p_rb + 2 * n + 1];
                        *pair = (y0 * r0.conj() + occ * y1 * r1.conj()) / 2.0;
                        let base = 6 * idx(si, a, p, rb) + 2 * n;
                        e[base] = y0 * r0.conj();
                        e[base + 1] = occ * y1 * r1.conj();
                    }
                    let mean = (pairs[0] + pairs[1] + pairs[2]) / 3.0;
                    h[idx(si, a, p, rb)] = mean;
                    coh_num += (3.0 * mean).norm_sqr();
                    coh_den += 3.0 * pairs.iter().map(|x| x.norm_sqr()).sum::<f32>();
                }
            }
        }
    }
    // Coherence over every antenna and port, energy-weighted: a fade on
    // one path does not lower it (antenna 0 / port 0 alone dropped a
    // decodable two-layer PDSCH whenever that one path faded).
    let dmrs_metric = rb_coherence(coh_num, coh_den, 3);

    let boost = match alloc.nof_cdm_groups_without_data {
        0 | 1 => 1.0f32,
        2 => std::f32::consts::FRAC_1_SQRT_2,
        _ => 1.0 / 3f32.sqrt(),
    };
    let demapper = Demapper::new(alloc.qm);
    let is_data = |l: usize, rb: usize, k: usize| {
        alloc.is_data_re(l, k) && !rm_skip.is_some_and(|f| f(l, prb[rb], k))
    };

    // Average the de-rotated per-symbol estimates for a candidate CFO slope:
    // havg[(a · n_lay + p) · n_rb + rb].
    let havg_for = |slope: f32, havg: &mut Vec<Complex32>| {
        havg.clear();
        havg.resize(n_ant * n_lay * n_rb, Complex32::new(0.0, 0.0));
        for (si, &ls) in dmrs_syms.iter().enumerate() {
            let derot = Complex32::from_polar(1.0, -slope * ls as f32);
            for a in 0..n_ant {
                for p in 0..n_lay {
                    for rb in 0..n_rb {
                        havg[(a * n_lay + p) * n_rb + rb] += h[idx(si, a, p, rb)] * derot;
                    }
                }
            }
        }
        for v in havg.iter_mut() {
            *v *= boost / n_sym as f32;
        }
    };
    let mut havg: Vec<Complex32> = Vec::new();
    // The channel's change per subcarrier around each RB-mean estimate, from
    // the neighbouring PRBs' means (central difference; one-sided at the
    // edge of a contiguous run, none for an isolated PRB). A channel held
    // flat over the RB lost ~0.7 rad at its edges to an echo 7 samples late
    // (EVM 0.30 noise-free on four layers; 0.06–0.14 in the twin while its
    // CSI showed 38 dB).
    // Per RB (slope, curvature) per subcarrier: h(x) = h̄ + s·x + c·x², x in
    // subcarriers from the RB-mean's centre; the curvature only with both
    // neighbours.
    let freq_slope = |havg: &[Complex32]| -> Vec<(Complex32, Complex32)> {
        let zero = Complex32::new(0.0, 0.0);
        let mut d = vec![(zero, zero); havg.len()];
        for ap in 0..n_ant * n_lay {
            let row = &havg[ap * n_rb..(ap + 1) * n_rb];
            for rb in 0..n_rb {
                let prev = rb > 0 && prb[rb - 1] + 1 == prb[rb];
                let next = rb + 1 < n_rb && prb[rb] + 1 == prb[rb + 1];
                d[ap * n_rb + rb] = match (prev, next) {
                    (true, true) => (
                        (row[rb + 1] - row[rb - 1]) / 24.0,
                        (row[rb + 1] - 2.0 * row[rb] + row[rb - 1]) / 288.0,
                    ),
                    (false, true) => ((row[rb + 1] - row[rb]) / 12.0, zero),
                    (true, false) => ((row[rb] - row[rb - 1]) / 12.0, zero),
                    (false, false) => (zero, zero),
                };
            }
        }
        d
    };
    // The other port of each layer's CDM group, when it is also scheduled
    // (its FD-OCC leaks into this port's pair estimates).
    let partner: Vec<Option<usize>> = (0..n_lay)
        .map(|p| ports.iter().position(|&q| q == ports[p] ^ 1))
        .collect();
    // Contiguous runs of PRBs: [start, end) indices into `prb`.
    let runs: Vec<(usize, usize)> = {
        let mut r = Vec::new();
        let mut start = 0;
        for rb in 1..=n_rb {
            if rb == n_rb || prb[rb] != prb[rb - 1] + 1 {
                r.push((start, rb));
                start = rb;
            }
        }
        r
    };
    // Noise variance per RE from the DM-RS: per symbol, antenna and port,
    // each despread RE minus its local least-squares fit (a quadratic per
    // port of the CDM group over seven REs, [`fit_weights`]), normalised by
    // the residual's exact variance for white noise. A channel that turns
    // across the band does not count as noise (second differences of pair
    // estimates read a 1 rad/RB echo as noise, and the over-regularised MMSE
    // left the layers mixed: EVM 0.04 instead of 0.004 on four layers).
    let noise = {
        let (mut acc, mut dof) = (0f64, 0f64);
        for &(s0, s1) in &runs {
            let (lo, hi) = (6 * s0, 6 * s1);
            for occ in [false, true] {
                let w = fit_weights(hi - lo, occ);
                // Residual r_i = u_i − Σ_k H_ik u_k with H_ik = w_ik(1 + s_i s_k)
                // (both ports' fits) or w_ik; Var r_i = σ²(1 − 2H_ii + Σ_k H_ik²).
                let hrow = |jj: usize| -> (usize, Vec<f32>) {
                    let (start, wj) = &w[jj];
                    let r = wj
                        .iter()
                        .enumerate()
                        .map(|(k, &x)| {
                            let same = (start + k) % 2 == jj % 2;
                            if occ {
                                x * if same { 2.0 } else { 0.0 }
                            } else {
                                x
                            }
                        })
                        .collect();
                    (*start, r)
                };
                for p in (0..n_lay).filter(|&p| partner[p].is_some() == occ) {
                    for si in 0..n_sym {
                        for a in 0..n_ant {
                            let u: Vec<Complex32> = (s0..s1)
                                .flat_map(|rb| {
                                    e[6 * idx(si, a, p, rb)..6 * idx(si, a, p, rb) + 6]
                                        .iter()
                                        .copied()
                                })
                                .collect();
                            for jj in 0..hi - lo {
                                let (start, hr) = hrow(jj);
                                let fit: Complex32 =
                                    hr.iter().zip(&u[start..]).map(|(c, x)| x * *c).sum();
                                let hii = hr.get(jj - start).copied().unwrap_or(0.0);
                                let f = 1.0 - 2.0 * hii + hr.iter().map(|c| c * c).sum::<f32>();
                                if f > 0.05 {
                                    acc += f64::from((u[jj] - fit).norm_sqr());
                                    dof += f64::from(f);
                                }
                            }
                        }
                    }
                }
            }
        }
        if dof > 0.0 {
            ((acc / dof) as f32).max(1e-6)
        } else {
            1e-6
        }
    };
    // Two channel models. Per RB (RB mean, slope and curvature from the
    // neighbouring RBs) averages six REs but cannot follow a channel that
    // turns fast within an RB: an echo turning it ~1 rad per RB broke it
    // (EVM 0.08, 4 layers 0.25). Per DM-RS sample, a local quadratic fit
    // over seven REs of the port's CDM group (separating the group's two
    // ports, [`fit_weights`]) interpolated per subcarrier, follows such a
    // channel but averages less noise. Both are computed; the per-sample
    // model is used when the two differ by more than the per-sample
    // estimate's own noise explains.
    // hfull[(a · n_lay + p) · 12 · n_rb + 12 · rb + k]: the channel at every
    // subcarrier of the allocation, from the DM-RS samples.
    let per_sample = |slope: f32, hfull: &mut Vec<Complex32>| -> f32 {
        let zero = Complex32::new(0.0, 0.0);
        let derot: Vec<Complex32> = dmrs_syms
            .iter()
            .map(|&ls| Complex32::from_polar(boost / n_sym as f32, -slope * ls as f32))
            .collect();
        // The despread DM-RS REs (six per RB, two subcarriers apart) averaged
        // over the DM-RS symbols. With the group's other port q scheduled too,
        // RE j holds h_p(j) + (−1)^j·h_q(j) (the FD-OCC): a least-squares fit
        // of a quadratic in each port over seven neighbouring REs separates
        // them ([`fit_weights`]).
        let mut samp: Vec<Vec<Complex32>> = (0..n_ant * n_lay)
            .map(|ap| {
                let (a, p) = (ap / n_lay, ap % n_lay);
                let mut v = vec![zero; n_rb * 6];
                for (si, d) in derot.iter().enumerate() {
                    for rb in 0..n_rb {
                        let ev = &e[6 * idx(si, a, p, rb)..6 * idx(si, a, p, rb) + 6];
                        for (x, y) in v[rb * 6..rb * 6 + 6].iter_mut().zip(ev) {
                            *x += *d * y;
                        }
                    }
                }
                v
            })
            .collect();
        // Σ w² of the fits, averaged: the estimate's variance per unit noise
        // per DM-RS symbol.
        let (mut w2, mut nw) = (0f32, 0usize);
        {
            for (ap, v) in samp.iter_mut().enumerate() {
                let occ = partner[ap % n_lay].is_some();
                let raw = v.clone();
                for &(s0, s1) in &runs {
                    let (lo, hi) = (6 * s0, 6 * s1);
                    let w = fit_weights(hi - lo, occ);
                    for jj in 0..hi - lo {
                        let (start, wj) = &w[jj];
                        v[lo + jj] = wj.iter().zip(&raw[lo + start..]).map(|(c, u)| u * *c).sum();
                        w2 += wj.iter().map(|c| c * c).sum::<f32>();
                        nw += 1;
                    }
                }
            }
        }
        // Linear interpolation (extrapolation at a run's ends) per subcarrier.
        hfull.clear();
        hfull.resize(n_ant * n_lay * 12 * n_rb, zero);
        for ap in 0..n_ant * n_lay {
            let (mp, step) = (6usize, 2.0f32);
            let first = f32::from(ports[ap % n_lay] / 2);
            let v = &samp[ap];
            for &(s0, s1) in &runs {
                let (lo, hi) = (mp * s0, mp * s1);
                for rb in s0..s1 {
                    for k in 0..12 {
                        // Position in samples from the run's first sample.
                        let x = ((12 * (rb - s0) + k) as f32 - first) / step;
                        let val = if hi - lo < 2 {
                            v[lo]
                        } else {
                            let i = (x.floor().max(0.0) as usize).min(hi - lo - 2);
                            let t = x - i as f32;
                            v[lo + i] + (v[lo + i + 1] - v[lo + i]) * t
                        };
                        hfull[ap * 12 * n_rb + 12 * rb + k] = val;
                    }
                }
            }
        }
        boost * boost * w2 / (nw.max(1) * n_sym) as f32
    };
    // The per-RB model, written per subcarrier: the RB mean (centred on the
    // DM-RS REs, subcarrier 5 + Δ) plus the frequency slope and curvature.
    let per_rb = |havg: &mut Vec<Complex32>, hfull: &mut Vec<Complex32>| {
        let mut hslope = freq_slope(havg);
        // Undo the FD-OCC leakage between the two ports of a CDM group: the
        // despread pair of port p carries (h_q(k) − h_q(k+2))/2 = −s_q of its
        // partner q (same group, other OCC), which a channel that turns
        // across the band makes large (the twin's far TRP: −1.3 dB at 7
        // samples). Add the partner's slope back, then refit the slopes.
        if partner.iter().any(Option::is_some) {
            for a in 0..n_ant {
                for (p, q) in partner.iter().enumerate() {
                    let Some(q) = *q else { continue };
                    for rb in 0..n_rb {
                        havg[(a * n_lay + p) * n_rb + rb] += hslope[(a * n_lay + q) * n_rb + rb].0;
                    }
                }
            }
            hslope = freq_slope(havg);
        }
        hfull.clear();
        hfull.resize(n_ant * n_lay * 12 * n_rb, Complex32::new(0.0, 0.0));
        for ap in 0..n_ant * n_lay {
            let centre = 5.0 + f32::from(ports[ap % n_lay] / 2);
            for rb in 0..n_rb {
                let i = ap * n_rb + rb;
                let (sl, c) = hslope[i];
                for k in 0..12 {
                    let off = k as f32 - centre;
                    hfull[ap * 12 * n_rb + 12 * rb + k] = havg[i] + sl * off + c * off * off;
                }
            }
        }
    };
    let mut hfull: Vec<Complex32> = Vec::new();
    let equalize = |slope: f32,
                    out: &mut Vec<f32>,
                    havg: &mut Vec<Complex32>,
                    hfull: &mut Vec<Complex32>|
     -> f32 {
        havg_for(slope, havg);
        let mut hrb = Vec::new();
        per_rb(havg, &mut hrb);
        let var = per_sample(slope, hfull);
        // Mean squared difference of the two models against the per-sample
        // estimate's noise (per-RB adds a sixth of it).
        let mism = hrb
            .iter()
            .zip(hfull.iter())
            .map(|(a, b)| (a - b).norm_sqr())
            .sum::<f32>()
            / hrb.len().max(1) as f32;
        let use_samples = force_channel_model().unwrap_or(mism > 3.0 * noise * var);
        if !use_samples {
            std::mem::swap(hfull, &mut hrb);
        }
        out.clear();
        let (mut err, mut n) = (0f32, 0usize);
        for (l, _) in grids[0]
            .as_ref()
            .iter()
            .enumerate()
            .take(alloc.sym_start + alloc.n_sym)
            .skip(alloc.sym_start)
        {
            let rot = Complex32::from_polar(1.0, slope * l as f32);
            for rb in 0..n_rb {
                for k in 0..12 {
                    if !is_data(l, rb, k) {
                        continue;
                    }
                    // H (n_ant × n_lay) at subcarrier k of this RB and symbol.
                    let hh =
                        |a: usize, p: usize| hfull[(a * n_lay + p) * 12 * n_rb + 12 * rb + k] * rot;
                    // G = Hᴴ H + σ² I and its inverse (n_lay ≤ 4).
                    let mut g = crate::mimo::zeros();
                    for p in 0..n_lay {
                        for q in 0..n_lay {
                            let mut s = Complex32::new(0.0, 0.0);
                            for a in 0..n_ant {
                                s += hh(a, p).conj() * hh(a, q);
                            }
                            g[p][q] = s;
                        }
                        g[p][p] += noise;
                    }
                    let Some(ginv) = crate::mimo::inverse(&g, n_lay) else {
                        // Erase this RE's bits (zero LLRs): skipping it would
                        // shift every later bit of the codeword.
                        out.resize(out.len() + n_lay * alloc.qm, 0.0);
                        continue;
                    };
                    // Per-layer gain: 1 / [G⁻¹]ₚₚ (= |h|² for one layer, one antenna).
                    let gains: Vec<f32> = (0..n_lay)
                        .map(|p| (1.0 / ginv[p][p].re.max(1e-12)) - noise)
                        .map(|v| v.max(1e-9))
                        .collect();
                    {
                        let bin = sc_to_bin(12 * prb[rb] + k);
                        // z = Hᴴ y, x̂ = G⁻¹ z, unbiased by the diagonal of G⁻¹ Hᴴ H.
                        let mut z = [Complex32::new(0.0, 0.0); crate::mimo::MAX_DIM];
                        for p in 0..n_lay {
                            for a in 0..n_ant {
                                z[p] += hh(a, p).conj() * grids[a].as_ref()[l][bin];
                            }
                        }
                        for p in 0..n_lay {
                            let mut x = Complex32::new(0.0, 0.0);
                            let mut bias = Complex32::new(0.0, 0.0);
                            for q in 0..n_lay {
                                x += ginv[p][q] * z[q];
                                bias += ginv[p][q]
                                    * (g[q][p]
                                        - if q == p {
                                            Complex32::new(noise, 0.0)
                                        } else {
                                            Complex32::new(0.0, 0.0)
                                        });
                            }
                            let x = if bias.norm_sqr() > 1e-12 { x / bias } else { x };
                            err += demapper.demap(x, gains[p], out);
                            n += 1;
                        }
                    }
                }
            }
        }
        (err / n.max(1) as f32).sqrt()
    };

    // Residual-CFO slope (see `extract_pdsch`): each DM-RS symbol's phase
    // relative to the first, energy-weighted over every antenna, port and RB
    // (`arg Σ h[si]·conj(h[0])`), so a path in a deep fade does not decide it
    // and the per-RB channel phase cancels. Antenna 0 / port 0 alone gave a
    // random slope whenever that one path faded, and the whole PDSCH failed.
    let sym_phase: Vec<f32> = (0..n_sym)
        .map(|si| {
            (0..n_ant)
                .flat_map(|a| (0..n_lay).map(move |p| (a, p)))
                .flat_map(|(a, p)| (0..n_rb).map(move |rb| (a, p, rb)))
                .map(|(a, p, rb)| h[idx(si, a, p, rb)] * h[idx(0, a, p, rb)].conj())
                .sum::<Complex32>()
                .arg()
        })
        .collect();
    let mut data: Vec<f32> = Vec::new();
    let slope = if n_sym >= 3 {
        let (l0, l1, l2) = (
            dmrs_syms[0] as f32,
            dmrs_syms[1] as f32,
            dmrs_syms[2] as f32,
        );
        let mut best = (0f32, f32::MAX);
        for k in -3..=3 {
            let s = (sym_phase[1] - sym_phase[0] + k as f32 * TAU) / (l1 - l0);
            let pred = sym_phase[0] + s * (l2 - l0);
            let e = ((pred - sym_phase[2] + PI).rem_euclid(TAU) - PI).abs();
            if e < best.1 {
                best = (s, e);
            }
        }
        best.0
    } else if n_sym == 2 {
        let gap = dmrs_syms[1] as f32 - dmrs_syms[0] as f32;
        let base = (sym_phase[1] - sym_phase[0]) / gap;
        let mut best = (base, f32::MAX);
        for k in -3..=3 {
            let s = base + k as f32 * TAU / gap;
            let e = equalize(s, &mut data, &mut havg, &mut hfull);
            if e < best.1 {
                best = (s, e);
            }
        }
        best.0
    } else {
        0.0
    };
    let evm = equalize(slope, &mut data, &mut havg, &mut hfull);
    let n_data_re = data.len() / (alloc.qm * n_lay).max(1);
    PdschLlrs {
        llrs: data,
        dmrs_metric,
        evm,
        n_data_re,
        cfo_slope: slope,
    }
}

/// PDSCH data-scrambling `c_init` (§7.3.1.1): `n_RNTI·2^15 + q·2^14 + n_ID`
/// (codeword `q = 0`). `n_ID` is `dataScramblingIdentityPDSCH` when configured
/// and the RNTI is a C-RNTI/MCS-C-RNTI/CS-RNTI in a USS, else `N_cell_ID`.
pub fn pdsch_scramble_c_init(rnti: u16, n_id: u16) -> u32 {
    (u32::from(rnti) << 15) | u32::from(n_id)
}

/// Descramble PDSCH LLRs in place (§7.3.1.1): flip the sign where the gold
/// sequence bit is 1.
pub fn descramble_llrs(llrs: &mut [f32], c_init: u32) {
    let c = gold_sequence(c_init, llrs.len());
    for (llr, &b) in llrs.iter_mut().zip(&c) {
        if b == 1 {
            *llr = -*llr;
        }
    }
}

#[cfg(test)]
mod tests {
    /// A fractional delay on the DM-RS of a two-port, two-antenna PDSCH is
    /// measured in samples, whatever the per-RB channel phase.
    #[test]
    fn dmrs_delay_measures_a_fractional_delay() {
        let (cell_id, slot, n_rb, n_fft) = (42u16, 3u32, 12usize, 512usize);
        let alloc = PdschAlloc {
            rb_start: 0,
            n_rb,
            bwp_start_crb: 0,
            dmrs_ref_crb: 0,
            sym_start: 2,
            n_sym: 12,
            dmrs_symbols: vec![2, 11],
            nof_cdm_groups_without_data: 1,
            qm: 2,
            vrb_to_prb: VrbToPrb::NonInterleaved,
            n_scid: 0,
            scrambling_id: cell_id,
        };
        for tau in [0.0f32, 0.4, -0.7, 3.25] {
            let mut grids = vec![vec![vec![Complex32::new(0.0, 0.0); 12 * n_rb]; 14]; 2];
            for &l in &alloc.dmrs_symbols {
                let d = pdsch_dmrs_sequence(cell_id, 0, slot, l as u32, 6 * n_rb);
                for p in 0..n_rb {
                    // Per-RB (precoder) phase, two ports with OCC on k' = 1.
                    let h0 = Complex32::from_polar(1.0, 0.7 * p as f32);
                    let h1 = Complex32::from_polar(0.5, -1.1 * p as f32);
                    for j in 0..6 {
                        let k = 12 * p + 2 * j;
                        let occ = if j % 2 == 1 { -1.0 } else { 1.0 };
                        let ramp = Complex32::from_polar(1.0, -TAU * k as f32 * tau / n_fft as f32);
                        for (a, g) in grids.iter_mut().enumerate() {
                            let x = d[6 * p + j] * (h0 + occ * h1 * (a as f32 + 1.0));
                            g[l][k] = x * ramp;
                        }
                    }
                }
            }
            let m = dmrs_delay(&grids, |sc| sc, &alloc, slot, 0, n_fft).unwrap();
            assert!((m.samples - tau).abs() < 0.01, "tau {tau}: {}", m.samples);
            assert!(m.coherence > 0.99, "coherence {}", m.coherence);
        }
    }

    use super::*;

    #[test]
    fn dmrs_are_unit_qpsk() {
        let d = pdsch_dmrs(1, 1, 2, 60);
        assert_eq!(d.len(), 60);
        for s in &d {
            assert!((s.norm() - 1.0).abs() < 1e-5);
        }
    }

    #[test]
    fn dmrs_depends_on_symbol_slot_and_scid() {
        assert_ne!(pdsch_dmrs(1, 1, 2, 20), pdsch_dmrs(1, 1, 7, 20));
        assert_ne!(pdsch_dmrs(1, 1, 2, 20), pdsch_dmrs(1, 2, 2, 20));
        assert_ne!(
            pdsch_dmrs_sequence(1, 0, 1, 2, 20),
            pdsch_dmrs_sequence(1, 1, 1, 2, 20)
        );
        assert_eq!(pdsch_dmrs_sequence(7, 0, 3, 2, 20), pdsch_dmrs(7, 3, 2, 20));
    }

    #[test]
    fn coreset0_interleaver_matches_reference() {
        // 24 RB, L = 2: 12 bundles, R = 2, C = 6; f(j = 2c + r) = 6r + c.
        let t = coreset0_vrb_to_prb(24);
        assert_eq!(&t[0..2], &[0, 1]); // bundle 0 → 0
        assert_eq!(&t[2..4], &[12, 13]); // bundle 1 (c=0,r=1) → 6
        assert_eq!(&t[4..6], &[2, 3]); // bundle 2 (c=1,r=0) → 1
        assert_eq!(&t[22..24], &[22, 23]); // last bundle → itself
        let mut sorted = t.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..24).collect::<Vec<_>>(), "permutation");
        // Odd CORESET size: last bundle is a single RB.
        let t = coreset0_vrb_to_prb(45);
        assert_eq!(t[44], 44);
        let mut sorted = t.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..45).collect::<Vec<_>>());
    }

    #[test]
    fn general_interleaver_handles_bwp_start_offset() {
        // BWP start 3, size 20, L = 4: first bundle holds 1 RB (4 − 3 mod 4),
        // N_bundle = ⌈(20 + 3)/4⌉ = 6, last = (3 + 20) mod 4 = 3 RBs.
        let t = interleaved_vrb_to_prb(20, 3, 4);
        let mut sorted = t.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..20).collect::<Vec<_>>(), "permutation");
        assert_eq!(t[0], 0, "first bundle maps to itself (j = 0 → f = 0)");
        // Bundle 1 (c=0, r=1) → f = 1·3 + 0 = 3: VRB 1..5 → PRB 1 + 2·4 = 9..13.
        assert_eq!(&t[1..5], &[9, 10, 11, 12]);
        // Last bundle (3 RBs) maps to itself.
        assert_eq!(&t[17..20], &[17, 18, 19]);
    }

    #[test]
    fn data_re_bookkeeping() {
        let alloc = PdschAlloc {
            rb_start: 0,
            n_rb: 1,
            bwp_start_crb: 0,
            dmrs_ref_crb: 0,
            sym_start: 2,
            n_sym: 12,
            dmrs_symbols: vec![2, 7, 11],
            nof_cdm_groups_without_data: 2,
            qm: 2,
            vrb_to_prb: VrbToPrb::NonInterleaved,
            n_scid: 0,
            scrambling_id: 1,
        };
        assert_eq!(alloc.data_re_per_prb(), 9 * 12);
        let one = PdschAlloc {
            nof_cdm_groups_without_data: 1,
            ..alloc.clone()
        };
        assert_eq!(one.data_re_per_prb(), 9 * 12 + 3 * 6);
        assert!(one.is_data_re(2, 1) && !one.is_data_re(2, 0));
    }

    /// A PDSCH that arrives two samples off the UE's FFT window (another
    /// TRP of the cell, farther away) leaves a phase ramp across the PRBs:
    /// the DM-RS metric must still see a matching DM-RS (it gates decoding
    /// at 0.3), on one antenna and on four, while a DM-RS of another slot
    /// stays far below the gate.
    #[test]
    fn dmrs_metric_survives_timing_offset_and_multipath() {
        let (cell_id, slot, n_rb, n_fft, tau) = (3u16, 7u32, 51usize, 768usize, 2.0f32);
        let alloc = PdschAlloc {
            rb_start: 0,
            n_rb,
            bwp_start_crb: 0,
            dmrs_ref_crb: 0,
            sym_start: 2,
            n_sym: 12,
            dmrs_symbols: vec![2, 7, 11],
            nof_cdm_groups_without_data: 1,
            qm: 2,
            vrb_to_prb: VrbToPrb::NonInterleaved,
            n_scid: 0,
            scrambling_id: cell_id,
        };
        let grids_for = |dmrs_slot: u32, n_ant: usize| {
            let mut grids = vec![vec![vec![Complex32::new(0.0, 0.0); 12 * n_rb]; 14]; n_ant];
            for &l in &alloc.dmrs_symbols {
                let d = pdsch_dmrs_sequence(cell_id, 0, dmrs_slot, l as u32, 6 * n_rb);
                for p in 0..n_rb {
                    for j in 0..6 {
                        let k = 12 * p + 2 * j;
                        let ramp = Complex32::from_polar(1.0, -TAU * k as f32 * tau / n_fft as f32);
                        for (a, g) in grids.iter_mut().enumerate() {
                            let h = Complex32::from_polar(0.3, 0.9 * a as f32);
                            g[l][k] = d[6 * p + j] * h * ramp;
                        }
                    }
                }
            }
            grids
        };
        let single = |dmrs_slot: u32| {
            extract_pdsch(&grids_for(dmrs_slot, 1)[0], |sc| sc, &alloc, slot, None).dmrs_metric
        };
        let mimo = |dmrs_slot: u32| {
            extract_pdsch_mimo(&grids_for(dmrs_slot, 4), |sc| sc, &alloc, slot, None, &[0])
                .dmrs_metric
        };
        assert!(single(slot) > 0.9, "1 antenna: {}", single(slot));
        assert!(mimo(slot) > 0.9, "4 antennas: {}", mimo(slot));
        assert!(
            single(slot + 1) < 0.2,
            "1 antenna, wrong DM-RS: {}",
            single(slot + 1)
        );
        assert!(
            mimo(slot + 1) < 0.2,
            "4 antennas, wrong DM-RS: {}",
            mimo(slot + 1)
        );

        // Two layers (ports 0/1, FD-OCC) through two paths of comparable
        // power 12 samples apart, mixed per antenna and port: the channel
        // of every port swings across the band (the cross-pol multipath
        // case, where the coherent sum over the PRBs gave 0.05).
        let two_layer = |dmrs_slot: u32| {
            let mut grids = vec![vec![vec![Complex32::new(0.0, 0.0); 12 * n_rb]; 14]; 4];
            for &l in &alloc.dmrs_symbols {
                let d = pdsch_dmrs_sequence(cell_id, 0, dmrs_slot, l as u32, 6 * n_rb);
                for p in 0..n_rb {
                    for j in 0..6 {
                        let k = 12 * p + 2 * j;
                        let path =
                            |t: f32| Complex32::from_polar(1.0, -TAU * k as f32 * t / n_fft as f32);
                        for (a, g) in grids.iter_mut().enumerate() {
                            let h = |q: usize| {
                                Complex32::from_polar(0.3, 0.9 * (a + q) as f32) * path(tau)
                                    + Complex32::from_polar(0.25, 2.1 * (a * q) as f32 + 0.4)
                                        * path(tau + 12.0)
                            };
                            let occ = if j % 2 == 1 { -1.0 } else { 1.0 };
                            g[l][k] = d[6 * p + j] * (h(0) + occ * h(1));
                        }
                    }
                }
            }
            extract_pdsch_mimo(&grids, |sc| sc, &alloc, slot, None, &[0, 1]).dmrs_metric
        };
        assert!(
            two_layer(slot) > 0.8,
            "2 layers, multipath: {}",
            two_layer(slot)
        );
        assert!(
            two_layer(slot + 1) < 0.2,
            "2 layers, wrong DM-RS: {}",
            two_layer(slot + 1)
        );
    }

    /// Three and four layers on four antennas: ports 0–3 over both CDM
    /// groups (two groups without data, so the DM-RS carry the 3 dB boost of
    /// TS 38.214 Table 4.1-1), a full-rank mixing channel and a residual
    /// CFO; the MMSE combiner separates every layer and the LLRs come out in
    /// layer order per RE.
    #[test]
    fn mimo_extraction_recovers_four_layers() {
        let (cell_id, slot, n_rb) = (5u16, 6u32, 24usize);
        let alloc = PdschAlloc {
            rb_start: 1,
            n_rb,
            bwp_start_crb: 0,
            dmrs_ref_crb: 0,
            sym_start: 2,
            n_sym: 12,
            dmrs_symbols: vec![2, 11],
            nof_cdm_groups_without_data: 2,
            qm: 2,
            vrb_to_prb: VrbToPrb::NonInterleaved,
            n_scid: 0,
            scrambling_id: cell_id,
        };
        let prbs = alloc.prbs();
        let mut seed = 0x4A4Au64;
        let mut bit = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ((seed >> 33) & 1) as u8
        };
        let qpsk = |b0: u8, b1: u8| {
            let v = |b: u8| if b == 0 { 1.0 } else { -1.0 };
            Complex32::new(v(b0), v(b1)) * std::f32::consts::FRAC_1_SQRT_2
        };
        // A well-conditioned 4×4 mix: dominant diagonal, complex cross terms.
        let h: Vec<Vec<Complex32>> = (0..4)
            .map(|a| {
                (0..4)
                    .map(|q| {
                        if a == q {
                            Complex32::from_polar(1.0, 0.4 * q as f32)
                        } else {
                            Complex32::from_polar(0.3, 1.3 * (a + 2 * q) as f32)
                        }
                    })
                    .collect()
            })
            .collect();
        // An echo 7 samples (FFT 768) after the direct path at −1.3 dB, mixed
        // differently: the channel turns ~0.7 rad per RB (the twin's far TRP).
        let echo: Vec<Vec<Complex32>> = (0..4)
            .map(|a| {
                (0..4)
                    .map(|q| Complex32::from_polar(0.86, 0.7 * (3 * a + q) as f32 + 0.2))
                    .collect()
            })
            .collect();
        for (n_lay, echo_gain) in [(3usize, 0.0f32), (4, 0.0), (4, 1.0)] {
            let mut grids = vec![vec![vec![Complex32::new(0.0, 0.0); 12 * 32]; 14]; 4];
            let mut tx = Vec::new();
            for l in alloc.sym_start..alloc.sym_start + alloc.n_sym {
                let rot = Complex32::from_polar(1.0, 0.2 * l as f32);
                let dmrs = alloc
                    .dmrs_symbols
                    .contains(&l)
                    .then(|| pdsch_dmrs_sequence(cell_id, 0, slot, l as u32, 6 * 32));
                for &p in &prbs {
                    for k in 0..12 {
                        let x: Vec<Complex32> = if let Some(d) = &dmrs {
                            // Port q sits on CDM group q/2 (RE offset Δ = q/2)
                            // with the OCC −1 on k' = 1 for odd ports.
                            let (n, kp, delta) = (k / 4, (k / 2) % 2, k % 2);
                            let r = d[6 * p + 2 * n + kp] * std::f32::consts::SQRT_2;
                            (0..n_lay)
                                .map(|q| match (q / 2 == delta, q % 2 == 1 && kp == 1) {
                                    (false, _) => Complex32::new(0.0, 0.0),
                                    (true, true) => -r,
                                    (true, false) => r,
                                })
                                .collect()
                        } else if alloc.is_data_re(l, k) {
                            (0..n_lay)
                                .map(|_| {
                                    let (b0, b1) = (bit(), bit());
                                    tx.extend([b0, b1]);
                                    qpsk(b0, b1)
                                })
                                .collect()
                        } else {
                            continue;
                        };
                        for (a, g) in grids.iter_mut().enumerate() {
                            let ramp = Complex32::from_polar(
                                echo_gain,
                                -TAU * (12 * p + k) as f32 * 7.0 / 768.0,
                            );
                            let y: Complex32 = (0..n_lay)
                                .map(|q| (h[a][q] + echo[a][q] * ramp) * x[q])
                                .sum();
                            g[l][12 * p + k] = y * rot;
                        }
                    }
                }
            }
            let ports: Vec<u8> = (0..n_lay as u8).collect();
            let out = extract_pdsch_mimo(&grids, |sc| sc, &alloc, slot, None, &ports);
            assert_eq!(out.llrs.len(), tx.len(), "{n_lay} layers");
            assert_eq!(out.n_data_re, n_rb * alloc.data_re_per_prb());
            let errors = out
                .llrs
                .iter()
                .zip(&tx)
                .filter(|(&l, &b)| (l < 0.0) as u8 != b)
                .count();
            assert_eq!(errors, 0, "{n_lay} layers: evm {}", out.evm);
            assert!(
                out.evm < 0.05,
                "{n_lay} layers, echo {echo_gain}: evm {}",
                out.evm
            );
            assert!(out.dmrs_metric > 0.9, "{n_lay} layers: {}", out.dmrs_metric);
            assert!(
                (out.cfo_slope - 0.2).abs() < 0.02,
                "slope {}",
                out.cfo_slope
            );
        }
    }

    /// Two layers on two antennas through a full-rank channel: the per-port
    /// DM-RS (OCC over RE pairs) separates the layers and the MMSE combiner
    /// recovers both bit streams; a single layer over two antennas (MRC) and
    /// the 1x1 case go through the same path.
    /// A noise-free two-path channel (direct path plus an echo `tau` samples
    /// later at FFT size 768, −1.3 dB) on `n_ant` antennas and the layers of
    /// `ports`; returns (EVM, bit errors, bits).
    fn echo_run(
        n_ant: usize,
        ports: &[u8],
        tau: f32,
        cdm_wo_data: usize,
        snr_db: f32,
    ) -> (f32, usize, usize) {
        let (cell_id, slot, n_rb) = (3u16, 4u32, 20usize);
        let alloc = PdschAlloc {
            rb_start: 1,
            n_rb,
            bwp_start_crb: 0,
            dmrs_ref_crb: 0,
            sym_start: 2,
            n_sym: 12,
            dmrs_symbols: vec![2, 7, 11],
            nof_cdm_groups_without_data: cdm_wo_data,
            qm: 4,
            vrb_to_prb: VrbToPrb::NonInterleaved,
            n_scid: 0,
            scrambling_id: cell_id,
        };
        let prbs = alloc.prbs();
        let dm = Demapper::new(4);
        let n_lay = ports.len();
        let beta = if cdm_wo_data >= 2 {
            std::f32::consts::SQRT_2
        } else {
            1.0
        };
        let mut seed = 0x5151u64;
        let mut bit = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ((seed >> 33) & 1) as u8
        };
        // H[a][q](k): direct path plus the echo, per antenna and layer.
        let chan = |a: usize, q: usize, k: usize| {
            // Direct path: dominant diagonal, complex cross terms (full rank).
            let d = if a == q {
                Complex32::from_polar(1.0, 0.4 * q as f32)
            } else {
                Complex32::from_polar(0.3, 1.3 * (a + 2 * q) as f32)
            };
            let e = Complex32::from_polar(0.86, 0.7 * (a + 2 * q) as f32 + 0.2);
            d + e * Complex32::from_polar(1.0, -TAU * k as f32 * tau / 768.0)
        };
        let mut grids = vec![vec![vec![Complex32::new(0.0, 0.0); 12 * 24]; 14]; n_ant];
        let mut tx = Vec::new();
        for l in alloc.sym_start..alloc.sym_start + alloc.n_sym {
            let dmrs = alloc
                .dmrs_symbols
                .contains(&l)
                .then(|| pdsch_dmrs_sequence(cell_id, 0, slot, l as u32, 6 * 24));
            for &p in &prbs {
                for kk in 0..12 {
                    let k = 12 * p + kk;
                    let x: Vec<Complex32> = if alloc.is_data_re(l, kk) {
                        (0..n_lay)
                            .map(|_| {
                                let b: Vec<u8> = (0..4).map(|_| bit()).collect();
                                tx.extend_from_slice(&b);
                                let label = |axis: usize| {
                                    (usize::from(b[axis]) << 1) | usize::from(b[2 + axis])
                                };
                                Complex32::new(dm.levels[label(0)], dm.levels[label(1)]) / dm.scale
                            })
                            .collect()
                    } else if let Some(d) = &dmrs {
                        // DM-RS on CDM group kk mod 2, OCC on the second RE of a pair.
                        let (n, kp) = (kk / 4, (kk / 2) % 2);
                        let r = d[6 * p + 2 * n + kp] * beta;
                        ports
                            .iter()
                            .map(|&q| {
                                if usize::from(q / 2) != kk % 2 {
                                    Complex32::new(0.0, 0.0)
                                } else if q % 2 == 1 && kp == 1 {
                                    -r
                                } else {
                                    r
                                }
                            })
                            .collect()
                    } else {
                        continue;
                    };
                    for (a, g) in grids.iter_mut().enumerate() {
                        g[l][k] = (0..n_lay).map(|q| chan(a, q, k) * x[q]).sum();
                    }
                }
            }
        }
        // AWGN per RE at `snr_db` below the mean received power of one layer.
        let sigma = (10f32.powf(-snr_db / 10.0) / 2.0).sqrt();
        let mut ns = 0x9e37u64;
        let mut gauss = move || {
            ns ^= ns << 13;
            ns ^= ns >> 7;
            ns ^= ns << 17;
            let u1 = ((ns >> 11) as f32 / (1u64 << 53) as f32).max(1e-9);
            ns ^= ns << 13;
            ns ^= ns >> 7;
            ns ^= ns << 17;
            let u2 = (ns >> 11) as f32 / (1u64 << 53) as f32;
            (-2.0 * u1.ln()).sqrt() * (TAU * u2).cos()
        };
        if snr_db < 99.0 {
            for g in grids.iter_mut() {
                for row in g.iter_mut() {
                    for x in row.iter_mut() {
                        *x += Complex32::new(gauss(), gauss()) * sigma;
                    }
                }
            }
        }
        let out = extract_pdsch_mimo(&grids, |sc| sc, &alloc, slot, None, ports);
        let errors = out
            .llrs
            .iter()
            .zip(&tx)
            .filter(|(&l, &b)| (l < 0.0) as u8 != b)
            .count();
        assert_eq!(out.llrs.len(), tx.len());
        (out.evm, errors, tx.len())
    }

    /// Channel estimation on an echo (−1.3 dB) that turns the channel 1–1.4
    /// rad per RB, one to four layers, with and without noise: the
    /// per-sample model decodes noise-free echoes the per-RB model breaks
    /// on (both CDM-group ports separated), and the automatic choice is
    /// never worse than the better model by more than about 10 % of bit
    /// errors, on noisy slow channels as well.
    #[test]
    fn channel_model_follows_fast_echoes() {
        let run = |f: Option<bool>, n_ant: usize, ports: &[u8], tau: f32, cdm: usize, snr: f32| {
            FORCE_CHANNEL_MODEL.with(|c| c.set(f));
            let r = echo_run(n_ant, ports, tau, cdm, snr);
            FORCE_CHANNEL_MODEL.with(|c| c.set(None));
            r
        };
        for (n_ant, ports, cdm, clean_tau) in [
            (1usize, vec![0u8], 1usize, 14.0f32),
            (1, vec![1], 1, 14.0),
            (1, vec![2], 2, 14.0),
            (2, vec![0, 1], 1, 10.0),
            (4, vec![0, 1, 2, 3], 2, 10.0),
        ] {
            // Noise-free: no bit errors at `clean_tau` (0.98 rad/RB at 10, 1.37 at 14).
            let (evm, e, _) = run(None, n_ant, &ports, clean_tau, cdm, 100.0);
            assert_eq!(e, 0, "{n_ant} ant {ports:?} tau {clean_tau}: evm {evm}");
            // Where the per-RB model already fails (0.98 rad/RB).
            let (_, e_rb, _) = run(Some(false), n_ant, &ports, 10.0, cdm, 100.0);
            assert!(
                e_rb > 0,
                "{n_ant} ant {ports:?}: the per-RB model no longer fails"
            );
            // Noisy slow channels: the automatic choice is about the better one.
            for (tau, snr) in [(0.0f32, 10.0f32), (3.0, 20.0), (7.0, 20.0)] {
                let (_, e_auto, _) = run(None, n_ant, &ports, tau, cdm, snr);
                let (_, e_rb, _) = run(Some(false), n_ant, &ports, tau, cdm, snr);
                let (_, e_s, _) = run(Some(true), n_ant, &ports, tau, cdm, snr);
                let best = e_rb.min(e_s);
                assert!(
                    e_auto * 100 <= best * 110 + 5,
                    "{n_ant} ant {ports:?} tau {tau} snr {snr}: auto {e_auto}, per-RB {e_rb}, per-sample {e_s}"
                );
            }
        }
    }

    #[test]
    fn mimo_extraction_recovers_two_layers() {
        let cell_id = 1u16;
        let slot = 3u32;
        let n_rb = 8usize;
        let alloc = PdschAlloc {
            rb_start: 2,
            n_rb,
            bwp_start_crb: 0,
            dmrs_ref_crb: 0,
            sym_start: 2,
            n_sym: 12,
            dmrs_symbols: vec![2, 7, 11],
            nof_cdm_groups_without_data: 1,
            qm: 4,
            vrb_to_prb: VrbToPrb::NonInterleaved,
            n_scid: 0,
            scrambling_id: cell_id,
        };
        let prbs = alloc.prbs();
        let dm = Demapper::new(4);
        let mut seed = 0xBEEFu64;
        let mut bit = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ((seed >> 33) & 1) as u8
        };
        let sym = |b: &[u8]| {
            let label = |axis: usize| (usize::from(b[axis]) << 1) | usize::from(b[2 + axis]);
            Complex32::new(dm.levels[label(0)], dm.levels[label(1)]) / dm.scale
        };
        let run = |hm: Vec<Vec<Complex32>>, bit: &mut dyn FnMut() -> u8| -> (PdschLlrs, Vec<u8>) {
            let (n_ant, n_lay) = (hm.len(), hm[0].len());
            let slope = 0.3f32;
            let mut grids = vec![vec![vec![Complex32::new(0.0, 0.0); 12 * 24]; 14]; n_ant];
            let mut tx_bits = Vec::new();
            for l in alloc.sym_start..alloc.sym_start + alloc.n_sym {
                let rot = Complex32::from_polar(1.0, slope * l as f32);
                let dmrs = alloc
                    .dmrs_symbols
                    .contains(&l)
                    .then(|| pdsch_dmrs_sequence(cell_id, 0, slot, l as u32, 6 * 24));
                for &p in &prbs {
                    for k in 0..12 {
                        // Layer symbols at this RE: DM-RS (ports 0/1, OCC on k' = 1) or data.
                        let x: Vec<Complex32> = if let (Some(d), true) = (&dmrs, k % 2 == 0) {
                            let (n, kp) = (k / 4, (k / 2) % 2);
                            let r = d[6 * p + 2 * n + kp];
                            (0..n_lay)
                                .map(|q| if q == 1 && kp == 1 { -r } else { r })
                                .collect()
                        } else if alloc.is_data_re(l, k) {
                            (0..n_lay)
                                .map(|_| {
                                    let b: Vec<u8> = (0..4).map(|_| bit()).collect();
                                    tx_bits.extend_from_slice(&b);
                                    sym(&b)
                                })
                                .collect()
                        } else {
                            continue;
                        };
                        for (a, g) in grids.iter_mut().enumerate() {
                            let y: Complex32 = (0..n_lay).map(|q| hm[a][q] * x[q]).sum();
                            g[l][12 * p + k] = y * rot;
                        }
                    }
                }
            }
            let ports: Vec<u8> = (0..n_lay as u8).collect();
            (
                extract_pdsch_mimo(&grids, |sc| sc, &alloc, slot, None, &ports),
                tx_bits,
            )
        };
        let errors = |out: &PdschLlrs, tx: &[u8]| {
            out.llrs
                .iter()
                .zip(tx)
                .filter(|(&l, &b)| (l < 0.0) as u8 != b)
                .count()
        };
        // 2x2 full rank.
        let h22 = vec![
            vec![Complex32::new(0.9, 0.1), Complex32::new(0.2, -0.3)],
            vec![Complex32::new(-0.25, 0.4), Complex32::new(0.8, 0.2)],
        ];
        let (out, tx) = run(h22, &mut bit);
        assert_eq!(out.llrs.len(), tx.len());
        assert!(out.dmrs_metric > 0.5, "dmrs metric {}", out.dmrs_metric);
        assert!(
            (out.cfo_slope - 0.3).abs() < 0.03,
            "slope {}",
            out.cfo_slope
        );
        assert_eq!(errors(&out, &tx), 0, "2x2: evm {}", out.evm);
        assert_eq!(out.n_data_re, n_rb * alloc.data_re_per_prb());
        // 2x2 identity (the ZMQ wiring).
        let (out, tx) = run(
            vec![
                vec![Complex32::new(1.0, 0.0), Complex32::new(0.0, 0.0)],
                vec![Complex32::new(0.0, 0.0), Complex32::new(1.0, 0.0)],
            ],
            &mut bit,
        );
        assert_eq!(errors(&out, &tx), 0, "identity: evm {}", out.evm);
        assert!(
            out.dmrs_metric > 0.9,
            "identity: dmrs metric {}",
            out.dmrs_metric
        );
        // Antenna 0 sees nothing of layer 0 (that path in a deep fade): the
        // DM-RS still match (the metric covers every antenna and port, so
        // the PDSCH is not dropped before decoding) and the MMSE combiner
        // still recovers both layers.
        let (out, tx) = run(
            vec![
                vec![Complex32::new(0.0, 0.0), Complex32::new(0.7, 0.3)],
                vec![Complex32::new(0.8, -0.2), Complex32::new(0.1, 0.6)],
            ],
            &mut bit,
        );
        assert!(
            out.dmrs_metric > 0.5,
            "faded path: dmrs metric {}",
            out.dmrs_metric
        );
        assert_eq!(errors(&out, &tx), 0, "faded path: evm {}", out.evm);
        // One layer, two antennas (MRC) and the plain 1x1 case.
        let (out, tx) = run(
            vec![
                vec![Complex32::new(0.7, 0.2)],
                vec![Complex32::new(-0.3, 0.6)],
            ],
            &mut bit,
        );
        assert_eq!(errors(&out, &tx), 0, "mrc: evm {}", out.evm);
        let (out, tx) = run(vec![vec![Complex32::from_polar(0.8, 0.4)]], &mut bit);
        assert_eq!(errors(&out, &tx), 0, "1x1: evm {}", out.evm);
        assert!(out.evm < 0.05, "1x1 evm {}", out.evm);
    }

    #[test]
    fn demapper_constellations_match_38_211() {
        // 16QAM: bits (b0 b1 b2 b3) = (0 0 1 1) → I = (2+1)/√10, Q = (2+1)/√10.
        let d = Demapper::new(4);
        assert_eq!(d.levels[0b01], 3.0); // b0=0, b2=1 → +3
        assert_eq!(d.levels[0b00], 1.0);
        assert_eq!(d.levels[0b10], -1.0);
        assert_eq!(d.levels[0b11], -3.0);
        // 64QAM label (b0 b2 b4) = (0 1 0) → 4 + (2 − 1) = 5.
        let d = Demapper::new(6);
        assert_eq!(d.levels[0b010], 5.0);
        assert_eq!(d.levels[0b011], 7.0);
        assert_eq!(d.levels[0b001], 1.0); // 4 − (2 + 1)
        assert_eq!(d.levels[0b000], 3.0); // 4 − (2 − 1)
                                          // 256QAM label (0 1 1 1) → 8 + (4 + (2 + 1)) = 15.
        let d = Demapper::new(8);
        assert_eq!(d.levels[0b0111], 15.0);
        assert_eq!(d.levels[0b0100], 11.0); // 8 + (4 − (2 − 1))
    }

    /// Modulate random bits at every Q_m, demap the clean symbols and check the
    /// LLR signs recover the bits in §5.1.3 bit order.
    /// A rate-0.93 256-QAM single-codeblock TB (the MCS 27 / 2-PRB case OCUDU
    /// schedules at CQI 15) must decode from a clean and from a 34 dB SNR
    /// (EVM 2 %) constellation within the worker's iteration budget.
    #[test]
    fn high_rate_256qam_decodes() {
        use crate::coding::dlsch::{dlsch_decode_single_bits, dlsch_encode_single};
        use crate::pusch::qam_modulate;
        let tbs = 1416usize;
        let r = 948.0 / 1024.0;
        let qm = 8usize;
        let n_re = 192usize;
        let e = n_re * qm;
        let mut seed = 0x1234_5678u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as f32 / (1u64 << 53) as f32
        };
        let tb: Vec<u8> = (0..tbs).map(|_| (rnd() < 0.5) as u8).collect();
        let coded = dlsch_encode_single(&tb, e, r, qm, 0);
        assert_eq!(coded.len(), e);
        for (evm, iters) in [(0.0f32, 12usize), (0.02, 12), (0.02, 30)] {
            let d = Demapper::new(qm);
            let mut llr = Vec::with_capacity(e);
            for sym in coded.chunks(qm) {
                let mut y = qam_modulate(sym);
                if evm > 0.0 {
                    let g = |r1: f32, r2: f32| {
                        (-2.0 * r1.max(1e-9).ln()).sqrt() * (std::f32::consts::TAU * r2).cos()
                    };
                    y += Complex32::new(g(rnd(), rnd()), g(rnd(), rnd())) * (evm / 2f32.sqrt());
                }
                d.demap(y, 1.0, &mut llr);
            }
            let (bits, _conv, crc) = dlsch_decode_single_bits(&llr, tbs, r, qm, 0, iters);
            assert!(
                crc && bits == tb,
                "rate 0.93 256-QAM failed at evm {evm} with {iters} iterations"
            );
        }
    }

    #[test]
    fn demapper_roundtrip_all_orders() {
        let mut seed = 0x1234_5678_9ABCu64;
        let mut bit = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ((seed >> 33) & 1) as u8
        };
        for qm in [2usize, 4, 6, 8] {
            let d = Demapper::new(qm);
            let m = qm / 2;
            for _ in 0..200 {
                let bits: Vec<u8> = (0..qm).map(|_| bit()).collect();
                let label = |axis: usize| {
                    (0..m).fold(0usize, |a, i| (a << 1) | usize::from(bits[2 * i + axis]))
                };
                let y = Complex32::new(d.levels[label(0)], d.levels[label(1)]) / d.scale;
                let mut out = Vec::new();
                let err = d.demap(y, 1.0, &mut out);
                assert!(err < 1e-6);
                assert_eq!(out.len(), qm);
                for (i, (&l, &b)) in out.iter().zip(&bits).enumerate() {
                    assert!((l < 0.0) as u8 == b, "qm={qm} bit {i}: llr {l} for bit {b}");
                }
            }
        }
    }

    /// Full RE-level loop: map DM-RS + 16QAM data onto a slot with a residual
    /// CFO phase ramp and 2 CDM groups without data, then extract; the LLR signs
    /// must reproduce the bits in mapping order (symbol-outer, k-inner).
    #[test]
    fn extract_recovers_bits_under_cfo_ramp() {
        let (n_rb, slot, cell_id) = (6usize, 3u32, 17u16);
        let alloc = PdschAlloc {
            rb_start: 2,
            n_rb,
            bwp_start_crb: 0,
            dmrs_ref_crb: 0,
            sym_start: 2,
            n_sym: 12,
            dmrs_symbols: vec![2, 7, 11],
            nof_cdm_groups_without_data: 1,
            qm: 4,
            vrb_to_prb: VrbToPrb::coreset0(24),
            n_scid: 0,
            scrambling_id: cell_id,
        };
        let prbs = alloc.prbs();
        let dm = Demapper::new(4);
        let mut seed = 0xACE1u64;
        let mut bit = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ((seed >> 33) & 1) as u8
        };
        let h = Complex32::from_polar(0.8, 0.4);
        let slope = 0.9f32; // rad/symbol residual CFO
        let mut grids = vec![vec![Complex32::new(0.0, 0.0); 12 * 24]; 14];
        let mut tx_bits = Vec::new();
        for (l, grid) in grids
            .iter_mut()
            .enumerate()
            .take(alloc.sym_start + alloc.n_sym)
            .skip(alloc.sym_start)
        {
            let rot = h * Complex32::from_polar(1.0, slope * l as f32);
            let dmrs = alloc
                .dmrs_symbols
                .contains(&l)
                .then(|| pdsch_dmrs(cell_id, slot, l as u32, 6 * 24));
            for &p in &prbs {
                for k in 0..12 {
                    let s = if let (Some(d), true) = (&dmrs, k % 2 == 0) {
                        d[6 * p + k / 2]
                    } else if alloc.is_data_re(l, k) {
                        let b: Vec<u8> = (0..4).map(|_| bit()).collect();
                        tx_bits.extend_from_slice(&b);
                        let label =
                            |axis: usize| (usize::from(b[axis]) << 1) | usize::from(b[2 + axis]);
                        Complex32::new(dm.levels[label(0)], dm.levels[label(1)]) / dm.scale
                    } else {
                        continue;
                    };
                    grid[12 * p + k] = s * rot;
                }
            }
        }
        let out = extract_pdsch(&grids, |sc| sc, &alloc, slot, None);
        assert!(out.dmrs_metric > 0.99, "dmrs metric {}", out.dmrs_metric);
        assert!(out.evm < 0.05, "evm {}", out.evm);
        assert!(
            (out.cfo_slope - slope).abs() < 0.02,
            "slope {}",
            out.cfo_slope
        );
        assert_eq!(out.llrs.len(), tx_bits.len());
        assert_eq!(out.n_data_re, n_rb * alloc.data_re_per_prb());
        let errors = out
            .llrs
            .iter()
            .zip(&tx_bits)
            .filter(|(&l, &b)| (l < 0.0) as u8 != b)
            .count();
        assert_eq!(errors, 0);

        // Rate matching around a CSI-RS RE drops exactly those LLRs.
        let skip = |l: usize, _prb: usize, k: usize| l == 4 && k == 1;
        let rm = extract_pdsch(&grids, |sc| sc, &alloc, slot, Some(&skip));
        assert_eq!(rm.n_data_re, out.n_data_re - n_rb);
    }
}
