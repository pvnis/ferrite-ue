//! CSI-RS (TS 38.211 §7.4.1.5): the NZP-CSI-RS sequence, the per-RB RE
//! patterns of Table 7.4.1.5.3-1 rows 1/2/3/4 (used both to measure the
//! downlink SINR for the CQI report, TS 38.214 §5.2, and to rate-match the
//! PDSCH around ZP/NZP resources, TS 38.214 §5.1.4), the SINR→CQI mapping,
//! and the two-port channel measurement with rank / PMI selection against
//! the Type I single-panel codebook (TS 38.214 Table 5.2.2.2.1-1).

use crate::sequence::gold_sequence;
use ferrite_common::SlotPoint;
pub use ferrite_ran::codebook::{Codebook, Pmi};
use num_complex::Complex32;
use std::f32::consts::FRAC_1_SQRT_2;

/// Row of Table 7.4.1.5.3-1 (single-port rows and the 2/4-port rows OCUDU uses).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsiRsRow {
    /// 1 port, density 3: `k ∈ {k0, k0+4, k0+8}` in one symbol.
    Row1,
    /// 1 port, density 1 (or 0.5): the single subcarrier `k0`.
    Row2,
    /// 2 ports, density 1: one FD-CDM2 group on subcarriers `k0, k0+1`
    /// (`other` bitmap, bit `i` → `k0 = 2i`), one symbol.
    Row3,
    /// 4 ports, density 1: subcarriers `4j..4j+4` (CDM group of 4), one symbol.
    Row4,
}

/// Per-RB subcarrier mask (bit `k` = subcarrier `k` of every RB) of a CSI-RS
/// resource (TS 38.211 §7.4.1.5.3), from the row and the
/// `frequencyDomainAllocation` bits: for `row1` the 4-bit field with the lowest
/// set bit `i` meaning `k0 = i`; `row2` the 12-bit field with `k0` = lowest set
/// bit; `row3` the 6-bit `other` field with `k0 = 2i`; `row4` the 3-bit field
/// selecting the 4-subcarrier group `j`.
/// `freq_bits` holds the field with bit 0 = the field's lowest bit (`b_0`).
pub fn csi_rs_re_mask(row: CsiRsRow, freq_bits: u16) -> u16 {
    let bit = freq_bits.trailing_zeros().min(15) as u16;
    match row {
        CsiRsRow::Row1 => 0b_0001_0001_0001 << bit,
        CsiRsRow::Row2 => 1 << bit,
        CsiRsRow::Row3 => 0b11 << (2 * bit).min(10),
        CsiRsRow::Row4 => 0b1111 << (4 * bit),
    }
}

/// Subcarrier `k0` of a resource from its `frequencyDomainAllocation` bits
/// (the lowest set bit `i`: `k0 = i` for rows 1/2, `2i` for row 3, `4i` for
/// row 4).
pub fn csi_rs_k0(row: CsiRsRow, freq_bits: u16) -> usize {
    let bit = freq_bits.trailing_zeros().min(15) as usize;
    match row {
        CsiRsRow::Row1 | CsiRsRow::Row2 => bit,
        CsiRsRow::Row3 => 2 * bit,
        CsiRsRow::Row4 => 4 * bit,
    }
}

/// Whether `slot` is a CSI-RS occasion of a resource with
/// `periodicityAndOffset` (`period_slots`, `offset_slots`).
pub fn csi_rs_slots(period_slots: u32, offset_slots: u32, slot: SlotPoint) -> bool {
    slot.is_occasion(period_slots, offset_slots)
}

/// A periodic CSI-RS resource's footprint for PDSCH rate matching: slot
/// periodicity and the REs it occupies per RB in each of its symbols over
/// `[start_rb, start_rb + n_rb)` (CRBs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsiRsPattern {
    pub period_slots: u32,
    pub offset_slots: u32,
    /// OFDM symbols of the resource (`firstOFDMSymbolInTimeDomain` and, for
    /// two-symbol rows, `firstOFDMSymbolInTimeDomain2`).
    pub symbols: Vec<usize>,
    /// First CRB (`startingRB`) and number of RBs (`nrofRBs`).
    pub start_rb: usize,
    pub n_rb: usize,
    /// Per-RB subcarrier mask (see [`csi_rs_re_mask`]).
    pub re_mask: u16,
}

impl CsiRsPattern {
    /// Whether RE `(symbol, crb, k_in_rb)` of `slot` belongs to this resource.
    pub fn occupies(&self, slot: SlotPoint, symbol: usize, crb: usize, k_in_rb: usize) -> bool {
        csi_rs_slots(self.period_slots, self.offset_slots, slot)
            && self.symbols.contains(&symbol)
            && (self.start_rb..self.start_rb + self.n_rb).contains(&crb)
            && (self.re_mask >> (k_in_rb % 12)) & 1 == 1
    }
}

/// Whether any of `patterns` occupies RE `(symbol, crb, k)` in `slot` — the
/// `rm_skip` predicate of [`crate::pdsch::extract_pdsch`] (with the caller
/// translating its BWP-relative PRB to a CRB).
pub fn csi_rs_rate_match(
    patterns: &[CsiRsPattern],
    slot: SlotPoint,
    symbol: usize,
    crb: usize,
    k_in_rb: usize,
) -> bool {
    patterns
        .iter()
        .any(|p| p.occupies(slot, symbol, crb, k_in_rb))
}

/// The NZP-CSI-RS sequence `r(0..len)` for one OFDM symbol (§7.4.1.5.2):
/// `c_init = (2^10·(14·n_slot + l + 1)·(2·n_ID + 1) + n_ID) mod 2^31`, QPSK.
/// Index `m' = ⌊n·α⌋ + k' + ⌊k̄·ρ/12⌋` is `3·n + i` for density 3 (row 1) and
/// `n` for density 1 (row 2), with `n` the CRB index; pass `len` to cover the
/// highest CRB of the resource.
pub fn csi_rs_sequence(n_id: u16, slot: u32, symbol: u32, len: usize) -> Vec<Complex32> {
    let c_init = (((1u64 << 10)
        * (14 * u64::from(slot) + u64::from(symbol) + 1)
        * (2 * u64::from(n_id) + 1)
        + u64::from(n_id))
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

/// An NZP-CSI-RS resource used for channel measurement: single-port rows 1/2
/// (SINR / CQI) or the two-port row 3 (rank, PMI and CQI).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CsiRsMeasurement {
    /// Row 1 (density 3), row 2 (density 1) or row 3 (two ports).
    pub row: CsiRsRow,
    /// `scramblingID`.
    pub n_id: u16,
    /// Subcarrier `k0` within the RB.
    pub k0: usize,
    /// OFDM symbol.
    pub symbol: usize,
    /// First CRB and number of RBs of the resource.
    pub start_rb: usize,
    pub n_rb: usize,
}

/// Measure the downlink SINR (dB) from a single-port NZP-CSI-RS in one
/// symbol's demodulated grid (`sc_to_bin` maps a CRB-domain subcarrier,
/// `12·crb + k`, to an FFT bin; `slot` is the slot in the frame).
///
/// Row 1 (density 3): per-RB least-squares channel from its 3 REs; the signal
/// power is the mean `|ĥ_rb|²` and the noise the residual of each RE about its
/// RB estimate (robust to a slow phase slope across RBs). Row 2 (one RE per
/// RB): the noise is the half-difference power between adjacent RBs'
/// estimates.
pub fn measure_csi_rs_sinr(
    grid: &[Complex32],
    sc_to_bin: impl Fn(usize) -> usize,
    res: &CsiRsMeasurement,
    slot: u32,
) -> f32 {
    let density = match res.row {
        CsiRsRow::Row1 => 3,
        CsiRsRow::Row2 => 1,
        // Multi-port resources go through [`measure_csi_rs_ports`]: report
        // "no signal" here rather than abort the timeline thread.
        CsiRsRow::Row3 | CsiRsRow::Row4 => return f32::NEG_INFINITY,
    };
    let seq = csi_rs_sequence(
        res.n_id,
        slot,
        res.symbol as u32,
        density * (res.start_rb + res.n_rb),
    );
    let rbs = res.start_rb..res.start_rb + res.n_rb;
    let (mut sig, mut noise, mut n_noise) = (0.0f32, 0.0f32, 0usize);
    if density == 3 {
        for n in rbs {
            let mut h = [Complex32::new(0.0, 0.0); 3];
            for (i, hi) in h.iter_mut().enumerate() {
                *hi = grid[sc_to_bin(12 * n + res.k0 + 4 * i)] * seq[3 * n + i].conj();
                // |seq| = 1
            }
            let rb_h = (h[0] + h[1] + h[2]) / 3.0;
            sig += rb_h.norm_sqr();
            for hi in &h {
                noise += (hi - rb_h).norm_sqr();
                n_noise += 1;
            }
        }
    } else {
        let h: Vec<Complex32> = rbs
            .map(|n| grid[sc_to_bin(12 * n + res.k0)] * seq[n].conj())
            .collect();
        sig = h.iter().map(|x| x.norm_sqr()).sum();
        for w in h.windows(2) {
            noise += (w[1] - w[0]).norm_sqr() / 2.0;
            n_noise += 1;
        }
    }
    sig /= res.n_rb.max(1) as f32;
    noise /= n_noise.max(1) as f32;
    if noise <= 1e-9 {
        return 40.0; // essentially noiseless (lossless channel)
    }
    10.0 * (sig / noise).log10()
}

/// The channel state measured on a multi-port CSI-RS occasion: the
/// effective post-equalisation SINR behind the CQI, and the rank and Type I
/// single-panel PMI the UE recommends.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CsiEstimate {
    pub sinr_db: f32,
    pub cqi: u8,
    pub ri: u8,
    pub pmi: Pmi,
    /// Mean spectral efficiency (bit/s/Hz per RB) of the best PMI of each
    /// rank 1–4 (0 for ranks not searched): the margin behind `ri`.
    pub rank_se: [f32; 4],
    /// The noise variance relative to the mean channel power per antenna
    /// and port, in dB (the SNR the rank choice saw is its negative).
    pub noise_rel_db: f32,
}

/// Type I single-panel precoder `W` (TS 38.214 §5.2.2.2.1, codebook mode 1)
/// for `rank` 1–4, one column (`P` port weights) per layer.
///
/// * Two ports (Table 5.2.2.2.1-1): rank 1 `[1, φ_n]ᵀ/√2`, rank 2
///   `[[1, 1], [φ_n, −φ_n]]/2`, `φ_n = e^{jπn/2}`, `n = i2`.
/// * `P = 2·N1·N2` ports (Tables 5.2.2.2.1-5 / -6): the beam
///   `v_{l,m}[i1·N2 + i2'] = e^{j2π l i1/(O1 N1)} e^{j2π m i2'/(O2 N2)}` on
///   the first polarisation and `±φ_n v` on the second; rank 1
///   `[v_{l,m}; φ_n v_{l,m}]/√P` with `(l, m) = (i1,1, i1,2)`, rank 2
///   `[[v_{l,m}, v_{l',m'}]; [φ_n v_{l,m}, −φ_n v_{l',m'}]]/√(2P)` with
///   `(l', m') = (l + k1, m + k2)` from `i1,3` (Table 5.2.2.2.1-3).
/// * Ranks 3 and 4 with fewer than 16 ports (Tables 5.2.2.2.1-7 / -8):
///   layers on the beams `v_{l,m}, v_{l',m'}, v_{l,m}[, v_{l',m'}]` with
///   polarisation `φ_n, φ_n, −φ_n[, −φ_n]`, `(k1, k2)` from Table
///   5.2.2.2.1-4, scaled by `1/√(rank·P)` (OCUDU's `make_type1_sp_mode1`).
pub fn type1_precoder(cb: Codebook, rank: u8, pmi: Pmi) -> Vec<Vec<Complex32>> {
    let phi = Complex32::from_polar(1.0, std::f32::consts::FRAC_PI_2 * f32::from(pmi.i2));
    let Some((n1, n2, o1, o2)) = cb.panel() else {
        // Two ports (one port has no PMI: a single unit weight).
        if cb == Codebook::OnePort {
            return vec![vec![Complex32::new(1.0, 0.0)]];
        }
        return if rank >= 2 {
            let half = Complex32::new(0.5, 0.0);
            vec![vec![half, phi * 0.5], vec![half, -phi * 0.5]]
        } else {
            let a = Complex32::new(FRAC_1_SQRT_2, 0.0);
            vec![vec![a, phi * FRAC_1_SQRT_2]]
        };
    };
    let p = 2 * n1 * n2;
    let beam = |l: usize, m: usize, pol: Complex32, scale: f32| -> Vec<Complex32> {
        let mut w = vec![Complex32::new(0.0, 0.0); p];
        for ih in 0..n1 {
            for iv in 0..n2 {
                let ph = std::f32::consts::TAU
                    * ((l * ih) as f32 / (o1 * n1) as f32 + (m * iv) as f32 / (o2 * n2) as f32);
                let c = Complex32::from_polar(scale, ph);
                w[ih * n2 + iv] = c;
                w[p / 2 + ih * n2 + iv] = pol * c;
            }
        }
        w
    };
    let (l, m) = (usize::from(pmi.i11), usize::from(pmi.i12));
    let scale = 1.0 / ((usize::from(rank.max(1)) * p) as f32).sqrt();
    match rank {
        0 | 1 => vec![beam(l, m, phi, scale)],
        2 => {
            let (k1, k2) = cb.rank2_offsets(pmi.i13);
            vec![beam(l, m, phi, scale), beam(l + k1, m + k2, -phi, scale)]
        }
        _ => {
            let (k1, k2) = cb.rank34_offsets(pmi.i13);
            let (a, b) = ((l, m), (l + k1, m + k2));
            [(a, phi), (b, phi), (a, -phi), (b, -phi)]
                .into_iter()
                .take(usize::from(rank.min(4)))
                .map(|((l, m), pol)| beam(l, m, pol, scale))
                .collect()
        }
    }
}

/// Every PMI the codebook allows at `rank` (the UE's search space).
pub fn pmi_hypotheses(cb: Codebook, rank: u8) -> Vec<Pmi> {
    let Some(r) = cb.pmi_ranges(rank) else {
        return vec![Pmi::default()];
    };
    let mut out = Vec::new();
    for i11 in 0..r.i11 {
        for i12 in 0..r.i12 {
            for i13 in 0..r.i13 {
                for i2 in 0..r.i2 {
                    out.push(Pmi { i11, i12, i13, i2 });
                }
            }
        }
    }
    out
}

/// The per-port channel of a two- or four-port NZP-CSI-RS (rows 3 and 4),
/// `h[rb][antenna][port]` over the resource's RBs, from each antenna's
/// demodulated grid of its symbol. Per RB and CDM group the two REs
/// `k0 + 2g + k'` carry `r(2n + k')` (α = 2ρ, TS 38.211 §7.4.1.5.3) times the
/// group's two ports under `w_f = [+1, ±1]`; dividing out the sequence and
/// despreading gives each port's channel, taken as flat over the two
/// subcarriers (a path delayed by τ leaks `(1 − e^{−j2π·Δf·τ})/2` into its
/// partner port: 4 % at 0.4 µs and 30 kHz).
pub fn csi_rs_port_channels(
    grids: &[&[Complex32]],
    sc_to_bin: impl Fn(usize) -> usize,
    res: &CsiRsMeasurement,
    slot: u32,
    ports: usize,
) -> Vec<Vec<Vec<Complex32>>> {
    let seq = csi_rs_sequence(
        res.n_id,
        slot,
        res.symbol as u32,
        2 * (res.start_rb + res.n_rb),
    );
    let zero = Complex32::new(0.0, 0.0);
    (res.start_rb..res.start_rb + res.n_rb)
        .map(|n| {
            grids
                .iter()
                .map(|grid| {
                    let mut hp = vec![zero; ports];
                    for g in 0..ports / 2 {
                        let k = 12 * n + res.k0 + 2 * g;
                        let y0 = grid[sc_to_bin(k)] * seq[2 * n].conj();
                        let y1 = grid[sc_to_bin(k + 1)] * seq[2 * n + 1].conj();
                        // Even port w_f = [+1, +1], odd port [+1, −1]; |seq| = 1.
                        hp[2 * g] = (y0 + y1) / 2.0;
                        hp[2 * g + 1] = (y0 - y1) / 2.0;
                    }
                    hp
                })
                .collect()
        })
        .collect()
}

/// Noise variance of the per-RB port channel estimates `h[rb][a][p]`,
/// measured in the delay domain. One estimate per RB samples the channel
/// every 12 subcarriers, so a windowed DFT over the RBs shows delays modulo
/// `1/(12·Δf)` (2.8 µs at 30 kHz). The channel sits in its first part (0 to
/// the delay spread, plus a small timing error that wraps to the end); the
/// bins from 36 % to 79 % of that span (1.0–2.2 µs at 30 kHz) hold only
/// noise. Differences between adjacent RBs counted a frequency-selective
/// channel as noise: a −1.3 dB echo 7 samples late read as 8.5 dB SNR on a
/// link at about 25 dB, and the UE reported rank 2 where rank 4 was there.
/// `None` below 16 RBs.
fn delay_domain_noise(h: &[Vec<Vec<Complex32>>], n_ant: usize, ports: usize) -> Option<f32> {
    let n = h.len();
    if n < 16 {
        return None;
    }
    // Hann window: its side lobes keep the channel's leakage ~50 dB down by
    // the noise bins.
    let w: Vec<f32> = (0..n)
        .map(|k| 0.5 - 0.5 * (std::f32::consts::TAU * (k as f32 + 0.5) / n as f32).cos())
        .collect();
    let w2: f32 = w.iter().map(|x| x * x).sum();
    let bins = (n * 36).div_ceil(100)..(n * 79) / 100;
    if bins.is_empty() {
        return None;
    }
    let mut acc = 0.0f32;
    let mut count = 0usize;
    for a in 0..n_ant {
        for p in 0..ports {
            for d in bins.clone() {
                let x: Complex32 = h
                    .iter()
                    .zip(&w)
                    .enumerate()
                    .map(|(k, (hk, wk))| {
                        let ph = -std::f32::consts::TAU * ((d * k) % n) as f32 / n as f32;
                        hk[a][p] * *wk * Complex32::from_polar(1.0, ph)
                    })
                    .sum();
                acc += x.norm_sqr();
                count += 1;
            }
        }
    }
    Some(acc / (count.max(1) as f32 * w2))
}

/// Measure a multi-port NZP-CSI-RS on every receive antenna — `grids[a]` is
/// antenna `a`'s demodulated grid of the resource's symbol — and choose the
/// rank and PMI of `codebook` that maximise the sum of the per-layer
/// `log2(1 + SINR)` over the RBs (TS 38.214 §5.2.2.1: the UE reports the
/// RI/PMI yielding the highest throughput under the codebook).
///
/// Two ports are row 3 (ports 3000/3001 FD-CDM2 on `k0, k0+1`), four ports
/// row 4 (CDM groups on `k0, k0+1` and `k0+2, k0+3`: ports 3000/3001 and
/// 3002/3003); the sequence index is `m' = 2n + k'` in both (α = 2ρ, TS
/// 38.211 §7.4.1.5.3). Per RB, antenna and CDM group the two port channels
/// come from despreading `w_f = [+1, ±1]`; the noise variance comes from
/// the delay domain of every (antenna, port) estimate
/// ([`delay_domain_noise`]; capped at 30 dB SNR). The per-layer SINRs are the post-MMSE values of the
/// precoded channel (the MRC gain at rank 1); the CQI maps the
/// capacity-equivalent SINR of the chosen rank and PMI. `max_rank` caps the
/// rank (`ri-Restriction`); so do the receive antennas (up to four) and the
/// ports.
pub fn measure_csi_rs_ports(
    grids: &[&[Complex32]],
    sc_to_bin: impl Fn(usize) -> usize,
    res: &CsiRsMeasurement,
    slot: u32,
    codebook: Codebook,
    max_rank: u8,
) -> CsiEstimate {
    let none = CsiEstimate {
        sinr_db: f32::NEG_INFINITY,
        cqi: 0,
        ri: 1,
        pmi: Pmi::default(),
        rank_se: [0.0; 4],
        noise_rel_db: 0.0,
    };
    let ports = usize::from(codebook.nof_ports());
    let row_ok = matches!((res.row, ports), (CsiRsRow::Row3, 2) | (CsiRsRow::Row4, 4));
    let n_ant = grids.len().min(crate::mimo::MAX_DIM);
    if n_ant == 0 || res.n_rb == 0 || !row_ok {
        return none;
    }
    // h[rb][antenna][port].
    let h = csi_rs_port_channels(&grids[..n_ant], sc_to_bin, res, slot, ports);
    let entries = || h.iter().flat_map(|hn| hn.iter().flatten());
    let sig = entries().map(|x| x.norm_sqr()).sum::<f32>() / (h.len() * n_ant * ports) as f32;
    let noise = delay_domain_noise(&h, n_ant, ports)
        .unwrap_or_else(|| {
            // Too few RBs to split the delay domain: adjacent-RB differences
            // (biased up by frequency selectivity).
            let (mut noise, mut n_noise) = (0.0f32, 0usize);
            for w in h.windows(2) {
                for a in 0..n_ant {
                    for p in 0..ports {
                        noise += (w[1][a][p] - w[0][a][p]).norm_sqr() / 2.0;
                        n_noise += 1;
                    }
                }
            }
            noise / n_noise.max(1) as f32
        })
        // At most 30 dB: what the PDSCH receiver turns into SINR is capped
        // by its channel estimates (and the gNB's IQ compression) well below
        // thermal noise on a strong link; at 40 dB the CQI promised MCSs
        // that four layers then failed.
        .max(sig * 1e-3)
        .max(1e-12);
    let mut best: Option<(f32, u8, Pmi, f32)> = None;
    let mut rank_se = [0.0f32; 4];
    let top = max_rank
        .clamp(1, crate::mimo::MAX_DIM as u8)
        .min(n_ant.min(ports) as u8);
    for rank in 1..=top {
        for pmi in pmi_hypotheses(codebook, rank) {
            let w = type1_precoder(codebook, rank, pmi);
            let mut se = 0.0f32;
            for hn in &h {
                // Precoded channel per antenna and layer: g[a][l] = Σ_p H[a][p]·W[p][l].
                let g = |a: usize, l: usize| -> Complex32 {
                    hn[a].iter().zip(&w[l]).map(|(x, y)| x * y).sum()
                };
                // Post-MMSE SINR per layer: 1 / [(I + GᴴG/σ²)⁻¹]_ll − 1
                // (the MRC gain |g|²/σ² at rank 1).
                let Some(sinrs) = crate::mimo::mmse_sinrs(g, n_ant, usize::from(rank), noise)
                else {
                    continue;
                };
                se += sinrs[..usize::from(rank)]
                    .iter()
                    .map(|s| (1.0 + s).log2())
                    .sum::<f32>();
            }
            let slot_se = &mut rank_se[usize::from(rank) - 1];
            *slot_se = slot_se.max(se / h.len().max(1) as f32);
            if best.is_none_or(|b| se > b.0) {
                // Effective SINR for the CQI: the SINR whose capacity is the
                // mean capacity over RBs and layers (one codeword spans
                // them all). The linear mean let the strong RBs / layer hide
                // the weak ones: CQI 13–15 on a fading 2×2 channel the
                // resulting 64-QAM then failed on (19 of 96 TBs, T5 indoor).
                let layers = (h.len() * usize::from(rank)) as f32;
                best = Some((se, rank, pmi, (se / layers).exp2() - 1.0));
            }
        }
    }
    let Some((_, ri, pmi, sinr)) = best else {
        return none;
    };
    let sinr_db = 10.0 * sinr.max(1e-9).log10();
    CsiEstimate {
        sinr_db,
        cqi: sinr_to_cqi(sinr_db),
        ri,
        pmi,
        rank_se,
        noise_rel_db: 10.0 * (noise / sig.max(1e-30)).log10(),
    }
}

/// Map an effective SINR (dB) to a wideband CQI index (CQI table 1, 4-bit). Rough
/// AWGN thresholds; the gNB clamps the resulting MCS to its configured cap anyway.
pub fn sinr_to_cqi(sinr_db: f32) -> u8 {
    // Threshold (dB) above which each CQI index 1..15 is reported.
    const T: [f32; 15] = [
        -6.0, -4.0, -2.0, 0.0, 2.0, 4.0, 6.0, 8.0, 10.0, 12.0, 14.0, 16.0, 18.0, 20.0, 22.0,
    ];
    let mut cqi = 0u8;
    for (i, &t) in T.iter().enumerate() {
        if sinr_db >= t {
            cqi = (i + 1) as u8;
        }
    }
    cqi
}

#[cfg(test)]
mod tests {
    /// The TRS patterns OCUDU configures (row 1, k0 = 2, symbols 4 and 8,
    /// period 20 slots, offsets 12/13) must mark REs 2/6/10 of every RB in
    /// slot 2 of odd frames at 15 kHz, and nothing elsewhere.
    #[test]
    fn trs_rate_match_occasions() {
        use super::*;
        use ferrite_common::{Numerology, SlotPoint};
        let mu0 = Numerology::from_scs_khz(15).unwrap();
        let pats: Vec<CsiRsPattern> = [(4usize, 12u32), (8, 12), (4, 13), (8, 13)]
            .into_iter()
            .map(|(l, off)| CsiRsPattern {
                period_slots: 20,
                offset_slots: off,
                symbols: vec![l],
                start_rb: 0,
                n_rb: 52,
                re_mask: 0b010001000100,
            })
            .collect();
        let trs_slot = SlotPoint::new(mu0, 279, 2);
        assert!(trs_slot.is_occasion(20, 12), "index {} ", trs_slot.index());
        assert!(csi_rs_rate_match(&pats, trs_slot, 4, 0, 2));
        assert!(csi_rs_rate_match(&pats, trs_slot, 8, 51, 10));
        assert!(!csi_rs_rate_match(&pats, trs_slot, 4, 0, 3));
        assert!(!csi_rs_rate_match(&pats, trs_slot, 5, 0, 2));
        assert!(!csi_rs_rate_match(
            &pats,
            SlotPoint::new(mu0, 128, 8),
            4,
            0,
            2
        ));
        assert!(csi_rs_rate_match(
            &pats,
            SlotPoint::new(mu0, 279, 3),
            8,
            3,
            6
        ));
    }

    use super::*;
    use ferrite_common::Numerology;

    /// A four-port row-4 CSI-RS built from known per-port channels (each CDM
    /// group's REs `k0 + 2g + k'` carrying `r(2n + k')` times its two ports
    /// under `w_f = [+1, ±1]`) despreads back into those channels, per RB,
    /// antenna and port.
    #[test]
    fn port_channels_of_a_four_port_csi_rs() {
        let (n_id, slot, symbol, k0, n_rb) = (1u16, 12u32, 4usize, 4usize, 6usize);
        let seq = csi_rs_sequence(n_id, slot, symbol as u32, 2 * n_rb);
        // h[antenna][port][rb]: distinct values everywhere.
        let h = |a: usize, p: usize, n: usize| {
            Complex32::new(1.0 + a as f32 + 0.1 * n as f32, p as f32 - 0.2 * n as f32)
        };
        let grids: Vec<Vec<Complex32>> = (0..2)
            .map(|a| {
                let mut g = vec![Complex32::new(0.0, 0.0); 12 * n_rb];
                for n in 0..n_rb {
                    for grp in 0..2 {
                        let (e, o) = (h(a, 2 * grp, n), h(a, 2 * grp + 1, n));
                        g[12 * n + k0 + 2 * grp] = seq[2 * n] * (e + o);
                        g[12 * n + k0 + 2 * grp + 1] = seq[2 * n + 1] * (e - o);
                    }
                }
                g
            })
            .collect();
        let views: Vec<&[Complex32]> = grids.iter().map(Vec::as_slice).collect();
        let res = CsiRsMeasurement {
            row: CsiRsRow::Row4,
            n_id,
            k0,
            symbol,
            start_rb: 0,
            n_rb,
        };
        let got = csi_rs_port_channels(&views, |sc| sc, &res, slot, 4);
        assert_eq!(got.len(), n_rb);
        for (n, hn) in got.iter().enumerate() {
            for (a, ha) in hn.iter().enumerate() {
                for (p, v) in ha.iter().enumerate() {
                    assert!(
                        (v - h(a, p, n)).norm() < 1e-5,
                        "rb {n} antenna {a} port {p}: {v}"
                    );
                }
            }
        }
    }

    /// A perfectly-received CSI-RS (grid = h·sequence at the RE locations) measures a
    /// very high SINR and maps to the maximum CQI — for both single-port rows and a
    /// resource that does not start at CRB 0.
    #[test]
    fn measure_lossless_csi_rs() {
        let (n_id, slot, symbol) = (1u16, 3u32, 4usize);
        let h = Complex32::new(0.8, -0.6); // an arbitrary flat channel
        for (row, start_rb, n_rb, k0) in [
            (CsiRsRow::Row1, 0usize, 24usize, 1usize),
            (CsiRsRow::Row1, 5, 20, 2),
            (CsiRsRow::Row2, 3, 30, 7),
        ] {
            let density = if row == CsiRsRow::Row1 { 3 } else { 1 };
            let seq = csi_rs_sequence(n_id, slot, symbol as u32, density * (start_rb + n_rb));
            let mut grid = vec![Complex32::new(0.0, 0.0); 12 * (start_rb + n_rb)];
            for n in start_rb..start_rb + n_rb {
                for i in 0..density {
                    grid[12 * n + k0 + 4 * i] = h * seq[density * n + i];
                }
            }
            let res = CsiRsMeasurement {
                row,
                n_id,
                k0,
                symbol,
                start_rb,
                n_rb,
            };
            let sinr = measure_csi_rs_sinr(&grid, |sc| sc, &res, slot);
            assert!(sinr >= 30.0, "lossless SINR should be high, got {sinr}");
            assert_eq!(sinr_to_cqi(sinr), 15);
        }
    }

    #[test]
    fn noisy_csi_rs_measures_finite_sinr() {
        let (n_id, slot, symbol, n_rb, k0) = (5u16, 1u32, 4usize, 24usize, 1usize);
        let seq = csi_rs_sequence(n_id, slot, symbol as u32, 3 * n_rb);
        let mut grid = vec![Complex32::new(0.0, 0.0); 12 * n_rb];
        let mut seed = 0xC51u64;
        let mut noise = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (((seed >> 40) as f32) / (1u64 << 24) as f32 - 0.5) * 0.3
        };
        for n in 0..n_rb {
            for i in 0..3 {
                grid[12 * n + k0 + 4 * i] = seq[3 * n + i] + Complex32::new(noise(), noise());
            }
        }
        let res = CsiRsMeasurement {
            row: CsiRsRow::Row1,
            n_id,
            k0,
            symbol,
            start_rb: 0,
            n_rb,
        };
        let sinr = measure_csi_rs_sinr(&grid, |sc| sc, &res, slot);
        assert!((5.0..30.0).contains(&sinr), "sinr {sinr}");
    }

    #[test]
    fn cqi_thresholds() {
        assert_eq!(sinr_to_cqi(-10.0), 0);
        assert_eq!(sinr_to_cqi(0.5), 4);
        assert_eq!(sinr_to_cqi(100.0), 15);
    }

    /// The bring-up cell's pattern (read from the gNB's FAPI output): TRS row 1
    /// density 3 k0 = 1 (k ∈ {1, 5, 9}), NZP row 2 k = 1, ZP row 4 group 1
    /// (k ∈ 4..8).
    #[test]
    fn re_masks_match_live_cell() {
        assert_eq!(csi_rs_re_mask(CsiRsRow::Row1, 0b0010), 0b_0010_0010_0010);
        assert_eq!(csi_rs_re_mask(CsiRsRow::Row2, 1 << 1), 0b_0000_0000_0010);
        assert_eq!(csi_rs_re_mask(CsiRsRow::Row4, 0b010), 0b_0000_1111_0000);
    }

    #[test]
    fn pattern_rate_matching_predicate() {
        let n = Numerology::KHZ30;
        let p = CsiRsPattern {
            period_slots: 40,
            offset_slots: 22,
            symbols: vec![4, 8],
            start_rb: 0,
            n_rb: 52,
            re_mask: csi_rs_re_mask(CsiRsRow::Row1, 0b0010),
        };
        // SFN 1 slot 2 → index 22 → occasion; SFN 3 slot 2 → 62 → occasion.
        assert!(csi_rs_slots(40, 22, SlotPoint::new(n, 1, 2)));
        assert!(p.occupies(SlotPoint::new(n, 3, 2), 4, 10, 5));
        assert!(!p.occupies(SlotPoint::new(n, 3, 2), 4, 10, 4));
        assert!(!p.occupies(SlotPoint::new(n, 3, 2), 5, 10, 5));
        assert!(!p.occupies(SlotPoint::new(n, 3, 3), 4, 10, 5));
        assert!(!p.occupies(SlotPoint::new(n, 3, 2), 4, 52, 5));
        assert!(csi_rs_rate_match(
            std::slice::from_ref(&p),
            SlotPoint::new(n, 1, 2),
            8,
            51,
            9
        ));
    }

    /// Two-port row-3 occasion on two antennas through the channel `hm[a][p]`.
    fn two_port_grids(
        hm: [[Complex32; 2]; 2],
        res: &CsiRsMeasurement,
        slot: u32,
    ) -> Vec<Vec<Complex32>> {
        let seq = csi_rs_sequence(
            res.n_id,
            slot,
            res.symbol as u32,
            2 * (res.start_rb + res.n_rb),
        );
        let mut g = vec![vec![Complex32::new(0.0, 0.0); 12 * 52]; 2];
        for n in res.start_rb..res.start_rb + res.n_rb {
            for (a, ga) in g.iter_mut().enumerate() {
                // Port 0 w_f = [+1, +1], port 1 w_f = [+1, −1]; sequence index 2n + k'.
                ga[12 * n + res.k0] = (hm[a][0] + hm[a][1]) * seq[2 * n];
                ga[12 * n + res.k0 + 1] = (hm[a][0] - hm[a][1]) * seq[2 * n + 1];
            }
        }
        g
    }

    fn two_port_res() -> CsiRsMeasurement {
        CsiRsMeasurement {
            row: CsiRsRow::Row3,
            n_id: 1,
            k0: 2,
            symbol: 4,
            start_rb: 3,
            n_rb: 40,
        }
    }

    /// OCUDU's two-port resource: `other "000010"` → `k0 = 2`, REs 2 and 3.
    #[test]
    fn row3_re_mask_and_k0_from_the_other_bitmap() {
        assert_eq!(csi_rs_re_mask(CsiRsRow::Row3, 0b000010), 0b1100);
        assert_eq!(csi_rs_k0(CsiRsRow::Row3, 0b000010), 2);
        assert_eq!(csi_rs_re_mask(CsiRsRow::Row3, 0b100000), 0b1100_0000_0000);
        assert_eq!(csi_rs_k0(CsiRsRow::Row4, 0b010), 4);
        assert_eq!(csi_rs_k0(CsiRsRow::Row1, 0b0100), 2);
    }

    /// Rank / PMI selection on the two-port codebook: the lab's identity
    /// channel yields rank 2 at the maximum CQI; a rank-one channel yields
    /// rank 1 with the `i2` that co-phases the two ports; the rank cap and a
    /// single receive antenna force rank 1.
    #[test]
    fn two_port_measurement_picks_rank_and_pmi() {
        let r = two_port_res();
        let c = Complex32::new;
        let measure = |hm, ants: usize, max_rank| {
            let g = two_port_grids(hm, &r, 7);
            let views: Vec<&[Complex32]> = g.iter().take(ants).map(Vec::as_slice).collect();
            measure_csi_rs_ports(&views, |sc| sc, &r, 7, Codebook::TwoPort, max_rank)
        };
        let i2 = |i2| Pmi {
            i2,
            ..Pmi::default()
        };
        let identity = [[c(1.0, 0.0), c(0.0, 0.0)], [c(0.0, 0.0), c(1.0, 0.0)]];
        let e = measure(identity, 2, 2);
        assert_eq!(e.ri, 2, "{e:?}");
        assert!(e.sinr_db > 29.9 && e.cqi == 15, "{e:?}");
        assert_eq!(measure(identity, 2, 1).ri, 1);
        // Precoded channel diag(1, 0.1) (H = diag(1, 0.1)·W⁻¹ for the
        // rank-2 i2 = 0 precoder W = [[1, 1], [1, −1]]/2), layers at about
        // 30 and 10 dB under the 30 dB ceiling: rank 2 still carries more
        // than rank 1, but the reported SINR is the capacity-equivalent one
        // of the codeword (≈ 23 dB), not the linear mean the strong layer
        // dominates (≈ 30 dB).
        let skewed = [[c(1.0, 0.0), c(1.0, 0.0)], [c(0.1, 0.0), c(-0.1, 0.0)]];
        let e = measure(skewed, 2, 2);
        assert_eq!(e.ri, 2, "{e:?}");
        assert!(e.sinr_db > 20.0 && e.sinr_db < 26.0, "{e:?}");
        assert_eq!(measure(identity, 1, 2).ri, 1);
        // Ports in phase: i2 = 0 (φ = 1).
        let e = measure(
            [[c(1.0, 0.0), c(1.0, 0.0)], [c(0.5, 0.0), c(0.5, 0.0)]],
            2,
            2,
        );
        assert_eq!((e.ri, e.pmi), (1, i2(0)), "{e:?}");
        // Ports in antiphase: i2 = 2 (φ = −1).
        let e = measure(
            [[c(1.0, 0.0), c(-1.0, 0.0)], [c(0.5, 0.0), c(-0.5, 0.0)]],
            2,
            2,
        );
        assert_eq!((e.ri, e.pmi), (1, i2(2)), "{e:?}");
        // Port 1 lagging by 90° (h1 = −j·h0): φ = j co-phases them, i2 = 1.
        let e = measure(
            [[c(1.0, 0.0), c(0.0, -1.0)], [c(0.5, 0.0), c(0.0, -0.5)]],
            2,
            2,
        );
        assert_eq!((e.ri, e.pmi), (1, i2(1)), "{e:?}");
        // Codebook columns: unit total power per layer, rank-2 columns orthogonal.
        check_codebook(Codebook::TwoPort, &[4, 2]);
        // A non-row-3 resource or no antennas: no estimate.
        let r1 = CsiRsMeasurement {
            row: CsiRsRow::Row1,
            ..r
        };
        assert_eq!(
            measure_csi_rs_ports(&[], |sc| sc, &r1, 7, Codebook::TwoPort, 2).ri,
            1
        );
    }

    /// Every codebook column has total power 1/rank, the columns of one
    /// matrix are orthogonal, and the search space has the expected size
    /// (`sizes[r - 1]` hypotheses at rank `r`).
    fn check_codebook(cb: Codebook, sizes: &[usize]) {
        for (rank, &n) in (1u8..).zip(sizes) {
            let hyps = pmi_hypotheses(cb, rank);
            assert_eq!(hyps.len(), n, "{cb:?} rank {rank}");
            for pmi in hyps {
                let w = type1_precoder(cb, rank, pmi);
                assert_eq!(w.len(), usize::from(rank));
                for col in &w {
                    assert_eq!(col.len(), usize::from(cb.nof_ports()));
                    let p: f32 = col.iter().map(|x| x.norm_sqr()).sum();
                    assert!((p - 1.0 / f32::from(rank)).abs() < 1e-5, "{pmi:?}: {p}");
                }
                for (i, a) in w.iter().enumerate() {
                    for b in &w[i + 1..] {
                        let dot: Complex32 = a.iter().zip(b).map(|(x, y)| x.conj() * y).sum();
                        assert!(dot.norm() < 1e-5, "rank {rank} {pmi:?}: {dot}");
                    }
                }
            }
        }
    }

    /// Grids of a 4-port row-4 resource seen through `h[antenna][port]`.
    fn four_port_grids(
        h: &[[Complex32; 4]],
        res: &CsiRsMeasurement,
        slot: u32,
    ) -> Vec<Vec<Complex32>> {
        let seq = csi_rs_sequence(
            res.n_id,
            slot,
            res.symbol as u32,
            2 * (res.start_rb + res.n_rb),
        );
        let mut g = vec![vec![Complex32::new(0.0, 0.0); 12 * 52]; h.len()];
        for n in res.start_rb..res.start_rb + res.n_rb {
            for (a, ga) in g.iter_mut().enumerate() {
                for grp in 0..2 {
                    let (p0, p1) = (h[a][2 * grp], h[a][2 * grp + 1]);
                    ga[12 * n + res.k0 + 2 * grp] = (p0 + p1) * seq[2 * n];
                    ga[12 * n + res.k0 + 2 * grp + 1] = (p0 - p1) * seq[2 * n + 1];
                }
            }
        }
        g
    }

    const FOUR: Codebook = Codebook::SinglePanel { n1: 2, n2: 1 };

    /// The 4-port (N1 = 2, N2 = 1, O1 = 4) codebook: TS 38.214 Table
    /// 5.2.2.2.1-5 value, power / orthogonality, and the measurement picks
    /// the beam and co-phasing of a rank-one channel and rank 2 on a full
    /// rank one.
    #[test]
    fn four_port_codebook_and_measurement() {
        let c = Complex32::new;
        // Rank 1, i1,1 = 1, i2 = 1: ½·[1, e^{jπ/4}, j, j·e^{jπ/4}].
        let w = type1_precoder(
            FOUR,
            1,
            Pmi {
                i11: 1,
                i2: 1,
                ..Pmi::default()
            },
        );
        let e = Complex32::from_polar(1.0, std::f32::consts::FRAC_PI_4);
        let want = [c(1.0, 0.0), e, c(0.0, 1.0), c(0.0, 1.0) * e].map(|x| x * 0.5);
        for (got, want) in w[0].iter().zip(want) {
            assert!((got - want).norm() < 1e-6, "{:?}", w[0]);
        }
        check_codebook(FOUR, &[32, 32, 16, 16]);
        check_codebook(Codebook::SinglePanel { n1: 4, n2: 1 }, &[64, 128, 96, 96]);

        let res = CsiRsMeasurement {
            row: CsiRsRow::Row4,
            ..two_port_res()
        };
        let measure = |h: &[[Complex32; 4]], max_rank| {
            let g = four_port_grids(h, &res, 7);
            let views: Vec<&[Complex32]> = g.iter().map(Vec::as_slice).collect();
            measure_csi_rs_ports(&views, |sc| sc, &res, 7, FOUR, max_rank)
        };
        // A rank-one channel matched to beam (l = 3, i2 = 2): h = conj(w)ᵀ on
        // both antennas (different gains) → that PMI at rank 1.
        let target = Pmi {
            i11: 3,
            i2: 2,
            ..Pmi::default()
        };
        let wt = type1_precoder(FOUR, 1, target);
        let row = |g: f32| [0, 1, 2, 3].map(|p| wt[0][p].conj() * g);
        let est = measure(&[row(1.0), row(0.6)], 2);
        assert_eq!((est.ri, est.pmi), (1, target), "{est:?}");
        assert!(est.cqi == 15, "{est:?}");
        // Two antennas seeing different port pairs: full rank → rank 2.
        let h = [
            [c(1.0, 0.0), c(0.0, 0.0), c(0.0, 0.0), c(0.0, 0.0)],
            [c(0.0, 0.0), c(0.0, 0.0), c(1.0, 0.0), c(0.0, 0.0)],
        ];
        assert_eq!(measure(&h, 2).ri, 2);
        assert_eq!(measure(&h, 1).ri, 1);
        // A 4-port codebook on a row-3 resource is not measured.
        let r3 = CsiRsMeasurement {
            row: CsiRsRow::Row3,
            ..res
        };
        let g = four_port_grids(&h, &r3, 7);
        let views: Vec<&[Complex32]> = g.iter().map(Vec::as_slice).collect();
        assert_eq!(
            measure_csi_rs_ports(&views, |sc| sc, &r3, 7, FOUR, 2).sinr_db,
            f32::NEG_INFINITY
        );
    }

    /// Four receive antennas on a four-port resource: a full-rank channel
    /// gives rank 4 (or the `ri-Restriction` cap), a channel with one weak
    /// eigen-direction rank 3, and two antennas never more than rank 2.
    #[test]
    fn four_antennas_reach_rank_four() {
        let c = Complex32::new;
        let res = CsiRsMeasurement {
            row: CsiRsRow::Row4,
            ..two_port_res()
        };
        let measure = |h: &[[Complex32; 4]], max_rank| {
            let g = four_port_grids(h, &res, 7);
            let views: Vec<&[Complex32]> = g.iter().map(Vec::as_slice).collect();
            measure_csi_rs_ports(&views, |sc| sc, &res, 7, FOUR, max_rank)
        };
        // Each antenna sees one port: H = I (full rank, equal gains).
        let eye: Vec<[Complex32; 4]> = (0..4)
            .map(|a| [0, 1, 2, 3].map(|p| c(if a == p { 1.0 } else { 0.0 }, 0.0)))
            .collect();
        let e = measure(&eye, 4);
        assert_eq!(e.ri, 4, "{e:?}");
        assert!(e.cqi >= 13, "{e:?}");
        assert_eq!(measure(&eye, 3).ri, 3);
        assert_eq!(measure(&eye, 2).ri, 2);
        assert!(measure(&eye[..2], 4).ri <= 2);
        // A rank-3 channel: the matrix spans three of the four directions
        // (the fourth antenna repeats the third), so a fourth layer only
        // adds interference.
        let mut deficient = eye.clone();
        deficient[3] = deficient[2];
        let e = measure(&deficient, 4);
        assert_eq!(e.ri, 3, "{e:?}");
    }

    /// A frequency-selective 4×4 channel at a known SNR: a direct path and a
    /// −1.3 dB echo 7 samples later (FFT 768, the twin's far TRP), plus
    /// white noise 25 dB below the channel on each estimate. The noise must
    /// come out near 25 dB (adjacent-RB differences read about 8 dB) and the
    /// rank stay high.
    #[test]
    fn frequency_selective_channel_keeps_its_snr() {
        let res = CsiRsMeasurement {
            row: CsiRsRow::Row4,
            ..two_port_res()
        };
        let slot = 7;
        let mut seed = 0x5EED_1234u64;
        let mut uniform = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            ((seed >> 11) as f64 / (1u64 << 53) as f64) as f32
        };
        let mut gauss = move || {
            let (u1, u2) = (uniform().max(1e-9), uniform());
            let r = (-2.0 * u1.ln()).sqrt();
            let t = std::f32::consts::TAU * u2;
            Complex32::new(r * t.cos(), r * t.sin()) * std::f32::consts::FRAC_1_SQRT_2
        };
        let direct: Vec<[Complex32; 4]> = (0..4).map(|_| [(); 4].map(|_| gauss())).collect();
        let echo: Vec<[Complex32; 4]> = (0..4)
            .map(|_| [(); 4].map(|_| gauss() * 10f32.powf(-1.3 / 20.0)))
            .collect();
        let chan = |a: usize, p: usize, sc: usize| {
            let ph = -std::f32::consts::TAU * sc as f32 * 7.0 / 768.0;
            direct[a][p] + echo[a][p] * Complex32::from_polar(1.0, ph)
        };
        // Mean |h|² per (antenna, port) is 1 + 10^-0.13; an estimate
        // despreads two REs, halving the RE noise.
        let sig = 1.0 + 10f32.powf(-0.13);
        let est_noise = sig * 10f32.powf(-2.5);
        let re_sigma = (2.0 * est_noise).sqrt();
        let seq = csi_rs_sequence(
            res.n_id,
            slot,
            res.symbol as u32,
            2 * (res.start_rb + res.n_rb),
        );
        let mut g = vec![vec![Complex32::new(0.0, 0.0); 12 * 52]; 4];
        for n in res.start_rb..res.start_rb + res.n_rb {
            for (a, ga) in g.iter_mut().enumerate() {
                for grp in 0..2 {
                    let k = 12 * n + res.k0 + 2 * grp;
                    let (p0, p1) = (chan(a, 2 * grp, k), chan(a, 2 * grp + 1, k));
                    ga[k] = (p0 + p1) * seq[2 * n] + gauss() * re_sigma;
                    ga[k + 1] = (p0 - p1) * seq[2 * n + 1] + gauss() * re_sigma;
                }
            }
        }
        let views: Vec<&[Complex32]> = g.iter().map(Vec::as_slice).collect();
        let e = measure_csi_rs_ports(&views, |sc| sc, &res, slot, FOUR, 4);
        // The channel power is measured, not the nominal `sig`: compare SNRs.
        assert!(
            (-e.noise_rel_db - 25.0).abs() < 3.0,
            "SNR {:.1} dB, want ~25: {e:?}",
            -e.noise_rel_db
        );
        assert!(e.ri >= 3, "{e:?}");
    }
}
