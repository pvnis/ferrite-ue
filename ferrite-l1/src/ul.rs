//! Uplink waveform construction: PRACH (TS 38.211 §6.3.3), PUSCH (§6.3.1 +
//! UCI multiplexing TS 38.212 §6.2.7) and PUCCH (§6.3.2) from UL_TTI PDUs.
//!
//! Each builder returns the samples and the UL stream index at which they
//! start, computed from the [`SampleClock`] (slot start − timing advance, plus
//! the symbol offset).

use crate::cell::CellGeometry;
use crate::config::{PhyConfig, PucchFormat, PucchResource};
use crate::fapi::*;
use crate::timing::SampleClock;
use ferrite_common::{slot::ta::tc_to_samples, Iq, SlotPoint};
use ferrite_phy::coding::dlsch::{dlsch_encode, seg_params};
use ferrite_phy::dmrs::{pusch_dmrs_symbols, MappingType};
use ferrite_phy::prach;
use ferrite_phy::prach_config as pc;
use ferrite_phy::pucch;
use ferrite_phy::pusch::{self, PuschAlloc};
use ferrite_phy::Ofdm;

/// TS 38.213 Table 9.2.1-1: common PUCCH resources before dedicated config —
/// (format, first symbol, nof symbols, PRB offset (None = ⌊N_BWP/4⌋), initial CS set).
/// One row of Table 9.2.1-1.
type PucchCommonRow = (u8, u8, u8, Option<u16>, &'static [u8]);
const PUCCH_COMMON: [PucchCommonRow; 16] = [
    (0, 12, 2, Some(0), &[0, 3]),
    (0, 12, 2, Some(0), &[0, 4, 8]),
    (0, 12, 2, Some(3), &[0, 4, 8]),
    (1, 10, 4, Some(0), &[0, 6]),
    (1, 10, 4, Some(0), &[0, 3, 6, 9]),
    (1, 10, 4, Some(2), &[0, 3, 6, 9]),
    (1, 10, 4, Some(4), &[0, 3, 6, 9]),
    (1, 4, 10, Some(0), &[0, 6]),
    (1, 4, 10, Some(0), &[0, 3, 6, 9]),
    (1, 4, 10, Some(2), &[0, 3, 6, 9]),
    (1, 4, 10, Some(4), &[0, 3, 6, 9]),
    (1, 0, 14, Some(0), &[0, 6]),
    (1, 0, 14, Some(0), &[0, 3, 6, 9]),
    (1, 0, 14, Some(2), &[0, 3, 6, 9]),
    (1, 0, 14, Some(4), &[0, 3, 6, 9]),
    (1, 0, 14, None, &[0, 3, 6, 9]),
];

/// `beta_offset_harq_ack` by index (TS 38.213 Table 9.3-1).
fn beta_offset_harq(index: u8) -> f32 {
    const T: [f32; 16] = [
        1.0, 2.0, 2.5, 3.125, 4.0, 5.0, 6.25, 8.0, 10.0, 12.625, 15.875, 20.0, 31.0, 50.0, 80.0,
        126.0,
    ];
    *T.get(index as usize).unwrap_or(&20.0)
}

pub struct UlBuilder {
    pub ofdm: Ofdm,
    pub geom: CellGeometry,
    pub cfg: PhyConfig,
    pub ul_center_hz: f64,
    pub cell_id: u16,
    /// Transmit antennas (uplink streams); only a multi-port SRS uses more
    /// than the first.
    pub tx_antennas: usize,
}

/// `DELTA_PREAMBLE` (TS 38.321 Table 7.3-1): the format's power offset to the
/// preamble target, `+3·µ` dB for the short formats at PRACH numerology `µ`.
pub fn delta_preamble_db(format: pc::PreambleFormat, mu_ra: f32) -> f32 {
    use pc::PreambleFormat as F;
    match format {
        F::F0 | F::F3 => 0.0,
        F::F1 => -3.0,
        F::F2 => -6.0,
        F::A1 | F::B1 | F::A1B1 => 8.0 + 3.0 * mu_ra,
        F::A2 | F::B2 | F::C2 | F::A2B2 => 5.0 + 3.0 * mu_ra,
        F::A3 | F::B3 | F::B4 | F::A3B3 => 3.0 + 3.0 * mu_ra,
        F::C0 => 11.0 + 3.0 * mu_ra,
    }
}

/// Set a waveform's level. With a transmitter calibration (`full_scale_dbm`,
/// the dBm of a 0 dBFS signal) and a power in dBm, the RMS over the
/// transmitted (non-zero) samples is set so that the device radiates
/// `power_dbm`, with peaks kept inside full scale; otherwise the waveform is
/// peak-normalised to `ul_amplitude`. Returns the gain applied.
pub fn scale_waveform(
    w: &mut [Iq],
    ul_amplitude: f32,
    full_scale_dbm: Option<f32>,
    power_dbm: Option<f32>,
) -> f32 {
    let pk = w.iter().map(|c| c.norm()).fold(0.0f32, f32::max).max(1e-9);
    let g = match (full_scale_dbm, power_dbm) {
        (Some(fs), Some(p)) => {
            let (sum, n) = w
                .iter()
                .map(|c| c.norm_sqr())
                .filter(|&e| e > 0.0)
                .fold((0.0f64, 0usize), |(s, n), e| (s + f64::from(e), n + 1));
            if n == 0 {
                return 1.0;
            }
            let rms = (sum / n as f64).sqrt() as f32;
            let g = 10f32.powf((p - fs) / 20.0) / rms.max(1e-9);
            if g * pk > 1.0 {
                log::debug!(
                    "UL power {p:.1} dBm needs peak {:.2} FS: clipped to full scale",
                    g * pk
                );
                1.0 / pk
            } else {
                g
            }
        }
        _ => ul_amplitude / pk,
    };
    for s in w.iter_mut() {
        *s *= g;
    }
    g
}

/// A built waveform and its absolute UL start index.
pub struct Waveform {
    pub start: i64,
    pub samples: Vec<Iq>,
    pub tag: &'static str,
    /// Transmit antenna: 0, except for a multi-port SRS's other ports.
    pub antenna: usize,
}

impl UlBuilder {
    pub fn new(geom: CellGeometry, cfg: PhyConfig, ul_center_hz: f64, cell_id: u16) -> Self {
        Self {
            ofdm: Ofdm::new(geom.fft),
            geom,
            cfg,
            ul_center_hz,
            cell_id,
            tx_antennas: 1,
        }
    }

    /// Set the number of transmit antennas (at least one).
    pub fn with_tx_antennas(mut self, n: usize) -> Self {
        self.tx_antennas = n.max(1);
        self
    }

    /// Set the waveform's level (see [`scale_waveform`]).
    fn scale(&self, w: &mut [Iq], power_dbm: Option<f32>) {
        scale_waveform(
            w,
            self.cfg.ul_amplitude,
            self.cfg.tx_full_scale_dbm,
            power_dbm,
        );
    }

    /// PRACH preamble on `occ`.
    pub fn prach(
        &self,
        clock: &SampleClock,
        occ: &PrachOccasion,
        preamble: u8,
        power_dbm: Option<f32>,
    ) -> Result<Waveform, String> {
        let p = &self.cfg.prach;
        let params = p
            .phy
            .format_params(occ.time_index)
            .map_err(|e| format!("{e:?}"))?;
        let fm = pc::prach_frequency_mapping(params.delta_f_ra_hz, self.geom.numerology.mu)
            .map_err(|e| format!("{e:?}"))?;
        // UL BWP start relative to the UL stream centre, in PUSCH-SCS RBs.
        let bwp_start_rel = self.cfg.ul_bwp.start_crb as i32
            - self.geom.ul.offset_crb as i32
            - self.geom.ul.n_rb as i32 / 2;
        let first_sc = pc::prach_subcarrier_offset(
            &fm,
            p.phy.msg1_frequency_start,
            occ.freq_index,
            bwp_start_rel,
        );
        let restricted = match p.restricted_set {
            0 => prach::RestrictedSet::Unrestricted,
            1 => prach::RestrictedSet::TypeA,
            _ => prach::RestrictedSet::TypeB,
        };
        let mut w = prach::prach_preamble_waveform(
            params.format,
            self.geom.numerology.mu,
            p.root_sequence_index,
            preamble,
            p.zero_correlation_zone,
            restricted,
            self.geom.fs,
            first_sc,
        )
        .map_err(|e| format!("{e:?}"))?;
        // TS 38.321 Table 7.3-1: Δ_PREAMBLE by format (+3 dB per PRACH numerology step).
        let mu_ra = (params.delta_f_ra_hz / 15_000.0).log2().round().max(0.0) as f32;
        let delta_preamble_db = delta_preamble_db(params.format, mu_ra);
        self.scale(&mut w, power_dbm.map(|p| p + delta_preamble_db));
        // Occasion start: `start_tc` from the subframe start (TS 38.211 §5.3.2).
        let subframe_slot = occ.slot.sub(occ.slot.slot_in_subframe() as u64);
        // TS 38.211 §4.3.1: the PRACH is transmitted with N_TA = 0 (the
        // uplink guard and N_TA_offset still apply); the RAR's TA command is
        // what sets N_TA for the connection.
        let start = clock.with_n_ta(0).ul_index(subframe_slot)
            + tc_to_samples(occ.start_tc as i64, self.geom.fs);
        Ok(Waveform {
            antenna: 0,
            start,
            samples: w,
            tag: "prach",
        })
    }

    /// PUSCH for `grant` carrying `tb` (+ UCI).
    pub fn pusch(
        &self,
        clock: &SampleClock,
        grant: &UlGrant,
        tb: &[u8],
        uci: &UciPayload,
        power_dbm: Option<f32>,
    ) -> Result<Vec<Waveform>, String> {
        let mapping = if grant.time.mapping_type_a {
            MappingType::TypeA
        } else {
            MappingType::TypeB
        };
        let dmrs = pusch_dmrs_symbols(
            mapping,
            self.cfg.ssb.dmrs_typea_pos,
            grant.dmrs_add_pos,
            grant.time.start_symbol as usize,
            grant.time.n_symbols as usize,
        )
        .map_err(|e| format!("{e:?}"))?;
        if grant.cdm_groups_wo_data != 2 {
            // The modulator leaves DM-RS symbols empty of data (2 CDM groups w/o data);
            // 1-group mapping would need data on the odd subcarriers.
            return Err(
                "PUSCH with 1 CDM group without data is not supported by the modulator".into(),
            );
        }
        if grant.transform_precoding.is_some() && !pusch::tp_prb_valid(grant.n_prb as usize) {
            return Err(format!(
                "transform-precoded PUSCH over {} PRBs (not 2^a·3^b·5^c)",
                grant.n_prb
            ));
        }
        let alloc = PuschAlloc {
            rb_start: (self.cfg.ul_bwp.start_crb as usize + grant.prb_start as usize)
                .checked_sub(self.geom.ul.offset_crb as usize)
                .ok_or("UL BWP starts below the UL carrier")?,
            n_rb: grant.n_prb as usize,
            sym_start: grant.time.start_symbol as usize,
            n_sym: grant.time.n_symbols as usize,
            dmrs_symbols: dmrs,
            qm: grant.mcs.qm as usize,
            carrier_rb: self.geom.ul.n_rb as usize,
            crb_offset: self.geom.ul.offset_crb as usize,
            transform_precoding: grant
                .transform_precoding
                .map(|t| pusch::TransformPrecoding {
                    n_id_rs: t.n_id_rs,
                    group_hopping: t.group_hopping,
                    sequence_hopping: t.sequence_hopping,
                }),
        };
        let r_x1024 = grant
            .mcs
            .r_x1024
            .ok_or("reserved MCS without a stored code rate")?;
        let r = r_x1024 as f64 / 1024.0;
        let tbs_bits = grant.tbs_bits as usize;
        let bits: Vec<u8> = tb
            .iter()
            .flat_map(|&b| (0..8).map(move |i| (b >> (7 - i)) & 1))
            .collect();
        if bits.len() != tbs_bits {
            return Err(format!(
                "TB is {} bits, grant TBS is {tbs_bits}",
                bits.len()
            ));
        }
        // β_offset indices by payload size (TS 38.213 §9.3): ACK 1-2 / 3-11 / >11
        // bits, CSI part 1 up to 11 / above.
        let betas = self.cfg.pusch.beta_offsets;
        let o_ack = uci.harq_ack.len();
        let beta_ack = betas.map_or(20.0, |b| {
            beta_offset_harq(match o_ack {
                0..=2 => b.ack_index1,
                3..=11 => b.ack_index2,
                _ => b.ack_index3,
            })
        });
        let beta_csi = betas.map_or(6.25, |b| {
            pusch::beta_offset_csi(if uci.csi1.len() <= 11 {
                b.csi1_index1
            } else {
                b.csi1_index2
            })
        });
        let alpha = [0.5, 0.65, 0.8, 1.0][self.cfg.pusch.uci_scaling as usize & 3];
        let sp = seg_params(tbs_bits, r);
        let layout = pusch::uci_pusch_layout(
            &alloc,
            &pusch::UciSizes {
                o_ack,
                o_csi1: uci.csi1.len(),
                beta_ack,
                beta_csi1: beta_csi,
                alpha,
                sum_kr: sp.c * sp.k,
            },
        )?;
        let e = layout
            .ulsch_e(&alloc)
            .ok_or("the UCI does not fit the PUSCH")?;
        let ulsch = dlsch_encode(&bits, e, r, alloc.qm, grant.rv);
        let slot = grant.pusch_slot;
        let mut w = pusch::pusch_modulate_slot_uci_csi(
            &self.ofdm,
            &ulsch,
            &alloc,
            self.cell_id,
            slot.slot as u32,
            slot.slot_in_subframe() as usize,
            self.geom.numerology.mu,
            grant.rnti.0,
            self.ul_center_hz,
            self.geom.fs,
            &uci.harq_ack,
            &uci.csi1,
            &layout,
        );
        self.scale(&mut w, power_dbm);
        let tag = if grant.transform_precoding.is_some() {
            "pusch-tp"
        } else {
            "pusch"
        };
        let start = clock.ul_index(slot);
        self.precode(grant.precoding, grant.transform_precoding.is_some(), w)
            .map(|per_antenna| {
                per_antenna
                    .into_iter()
                    .map(|(antenna, samples)| Waveform {
                        antenna,
                        start,
                        samples,
                        tag,
                    })
                    .collect()
            })
    }

    /// Spread a single-layer PUSCH (data and DM-RS alike, TS 38.211
    /// §6.3.1.5 / §6.4.1.1.3) over the antennas with the grant's codebook
    /// precoder: `(antenna, samples)` for every antenna with a non-zero
    /// weight. The weights carry the TS 38.213 §7.1.1 power scaling (a
    /// non-coherent TPMI puts 1/N of the power on one port). Unprecoded on
    /// antenna 0 without a precoding, or (with a warning) when the grant has
    /// more ports than there are transmit streams.
    fn precode(
        &self,
        precoding: Option<PuschPrecoding>,
        transform_precoding: bool,
        w: Vec<Iq>,
    ) -> Result<Vec<(usize, Vec<Iq>)>, String> {
        let Some(p) = precoding else {
            return Ok(vec![(0, w)]);
        };
        if usize::from(p.ports) > self.tx_antennas {
            log::warn!(
                "PUSCH precoded over {} ports with {} transmit stream(s): sent unprecoded",
                p.ports,
                self.tx_antennas
            );
            return Ok(vec![(0, w)]);
        }
        let weights =
            ferrite_phy::pusch::codebook_precoder_rank1(p.ports, p.tpmi, transform_precoding)
                .ok_or_else(|| format!("unsupported TPMI {} for {} ports", p.tpmi, p.ports))?;
        Ok(weights
            .iter()
            .enumerate()
            .filter(|(_, g)| g.norm_sqr() > 0.0)
            .map(|(a, g)| (a, w.iter().map(|s| s * g).collect()))
            .collect())
    }

    /// Resolve a PUCCH resource reference to a concrete resource.
    fn pucch_resource(&self, r: PucchResourceRef) -> Option<PucchResource> {
        match r {
            PucchResourceRef::Dedicated(id) => self
                .cfg
                .pucch
                .resources
                .iter()
                .find(|x| x.id == id)
                .copied(),
            PucchResourceRef::Common { r_pucch } => {
                let row = PUCCH_COMMON[self.cfg.pucch.resource_common.unwrap_or(11) as usize & 15];
                let n_bwp = self.cfg.ul_bwp.n_rb;
                let rb_off = row.3.unwrap_or(n_bwp / 4);
                let n_cs = row.4.len() as u16;
                let r = r_pucch as u16;
                // TS 38.213 §9.2.1: the two hops mirror around the BWP; a BWP too
                // narrow for the row has no such resource.
                let mirror = |x: u16| n_bwp.checked_sub(1 + rb_off + x);
                let (prb1, prb2, cs) = if r / 8 == 0 {
                    (
                        rb_off + r / n_cs,
                        mirror(r / n_cs)?,
                        row.4[(r % n_cs) as usize],
                    )
                } else {
                    let r8 = r - 8;
                    (
                        mirror(r8 / n_cs)?,
                        rb_off + r8 / n_cs,
                        row.4[(r8 % n_cs) as usize],
                    )
                };
                let format = if row.0 == 0 {
                    PucchFormat::F0 {
                        initial_cyclic_shift: cs,
                    }
                } else {
                    PucchFormat::F1 {
                        initial_cyclic_shift: cs,
                        time_domain_occ: 0,
                    }
                };
                Some(PucchResource {
                    id: 255,
                    starting_prb: prb1,
                    second_hop_prb: Some(prb2),
                    format,
                    start_symbol: row.1,
                    n_symbols: row.2,
                })
            }
        }
    }

    /// PUCCH in `slot` on `resource` with `uci`.
    pub fn pucch(
        &self,
        clock: &SampleClock,
        slot: SlotPoint,
        resource: PucchResourceRef,
        uci: &UciPayload,
        crnti: u16,
        power_dbm: Option<f32>,
    ) -> Result<Waveform, String> {
        let res = self
            .pucch_resource(resource)
            .ok_or("unknown PUCCH resource")?;
        let n_id = self.cfg.pucch.hopping_id.unwrap_or(self.cell_id);
        let bwp0 = (self.cfg.ul_bwp.start_crb as usize)
            .checked_sub(self.geom.ul.offset_crb as usize)
            .ok_or("UL BWP starts below the UL carrier")?;
        let carrier_rb = self.geom.ul.n_rb as usize;
        let mu = self.geom.numerology.mu;
        let sr = uci.sr == Some(true);
        let w = match res.format {
            PucchFormat::F0 {
                initial_cyclic_shift,
            } => {
                let cfg = pucch::PucchF0 {
                    prb: bwp0 + res.starting_prb as usize,
                    second_hop_prb: res.second_hop_prb.map(|p| bwp0 + p as usize),
                    start_symbol: res.start_symbol as usize,
                    nof_symbols: res.n_symbols as usize,
                    init_cyclic_shift: initial_cyclic_shift as usize,
                    n_id,
                    carrier_rb,
                };
                pucch::pucch_f0_modulate_slot(
                    &self.ofdm,
                    &cfg,
                    &uci.harq_ack,
                    sr,
                    slot.slot as u32,
                    mu,
                    self.ul_center_hz,
                    self.geom.fs,
                )
                .ok_or("F0 UCI combination unsupported")?
            }
            PucchFormat::F1 {
                initial_cyclic_shift,
                time_domain_occ,
            } => {
                let cfg = pucch::PucchF1 {
                    prb1: bwp0 + res.starting_prb as usize,
                    prb2: bwp0 + res.second_hop_prb.unwrap_or(res.starting_prb) as usize,
                    start_symbol: res.start_symbol as usize,
                    nof_symbols: res.n_symbols as usize,
                    init_cyclic_shift: initial_cyclic_shift as usize,
                    occ_index: time_domain_occ as usize,
                    n_id,
                    carrier_rb,
                };
                // F1: 1-2 HARQ-ACK bits, or an empty payload = positive SR.
                let bits: &[u8] = if uci.harq_ack.is_empty() {
                    &[]
                } else {
                    &uci.harq_ack[..uci.harq_ack.len().min(2)]
                };
                pucch::pucch_f1_modulate_slot(
                    &self.ofdm,
                    &cfg,
                    bits,
                    slot.slot as u32,
                    mu,
                    self.ul_center_hz,
                    self.geom.fs,
                )
            }
            PucchFormat::F2 { n_prb } => {
                let cfg = pucch::PucchF2 {
                    prb_start: bwp0 + res.starting_prb as usize,
                    nof_prb: n_prb as usize,
                    start_symbol: res.start_symbol as usize,
                    nof_symbols: res.n_symbols as usize,
                    rnti: crnti,
                    n_id: self.cell_id,
                    n_id0: self.cell_id,
                    carrier_rb,
                };
                // UCI bit order (TS 38.212 §6.3.1.1): HARQ-ACK, SR, CSI part 1.
                let mut bits = uci.harq_ack.clone();
                if let Some(s) = uci.sr {
                    bits.push(u8::from(s));
                }
                bits.extend_from_slice(&uci.csi1);
                if bits.len() < 3 || bits.len() > 11 {
                    return Err(format!(
                        "PUCCH F2 payload of {} bits unsupported",
                        bits.len()
                    ));
                }
                pucch::pucch_f2_modulate_slot(
                    &self.ofdm,
                    &cfg,
                    &bits,
                    slot.slot as u32,
                    mu,
                    self.ul_center_hz,
                    self.geom.fs,
                )
            }
            PucchFormat::F3 { n_prb } => {
                let cfg = pucch::PucchF3 {
                    prb_start: bwp0 + res.starting_prb as usize,
                    nof_prb: n_prb as usize,
                    start_symbol: res.start_symbol as usize,
                    nof_symbols: res.n_symbols as usize,
                    rnti: crnti,
                    n_id: self.cell_id,
                    hopping_id: self.cfg.pucch.hopping_id.unwrap_or(self.cell_id),
                    additional_dmrs: self.cfg.pucch.format3.additional_dmrs,
                    pi2_bpsk: self.cfg.pucch.format3.pi2_bpsk,
                    carrier_rb,
                };
                let mut bits = uci.harq_ack.clone();
                if let Some(s) = uci.sr {
                    bits.push(u8::from(s));
                }
                bits.extend_from_slice(&uci.csi1);
                if bits.len() < 3 || bits.len() > 11 {
                    return Err(format!("PUCCH F3 payload of {} bits unsupported (polar UCI coding not implemented)", bits.len()));
                }
                pucch::pucch_f3_modulate_slot(
                    &self.ofdm,
                    &cfg,
                    &bits,
                    slot.slot as u32,
                    mu,
                    self.ul_center_hz,
                    self.geom.fs,
                )
                .ok_or("PUCCH F3 configuration unsupported")?
            }
            _ => return Err("PUCCH format 4 not supported".into()),
        };
        let mut w = w;
        self.scale(&mut w, power_dbm);
        Ok(Waveform {
            antenna: 0,
            start: clock.ul_index(slot),
            samples: w,
            tag: "pucch",
        })
    }

    /// SRS resource `resource_id` in `slot` (TS 38.211 §6.4.1.4).
    pub fn srs(
        &self,
        clock: &SampleClock,
        slot: SlotPoint,
        resource_id: u8,
        power_dbm: Option<f32>,
    ) -> Result<Vec<Waveform>, String> {
        let r = self
            .cfg
            .srs
            .iter()
            .find(|r| r.id == resource_id)
            .ok_or("unknown SRS resource")?;
        let mut ports = ferrite_phy::srs::srs_modulate_slot(
            &self.ofdm,
            &r.params,
            self.geom.ul.n_rb as usize,
            self.geom.ul.offset_crb as usize,
            slot.slot as u32,
            self.geom.numerology.mu,
            self.ul_center_hz,
            self.geom.fs,
        )
        .ok_or("unsupported SRS configuration")?;
        if ports.len() > self.tx_antennas {
            // Fewer streams than ports: every port on the first (all antennas
            // coupled into one path; the ports stay separable by their
            // cyclic shifts and combs).
            let mut sum = vec![Iq::default(); ports.first().map_or(0, Vec::len)];
            for w in &ports {
                sum.iter_mut().zip(w).for_each(|(s, x)| *s += x);
            }
            ports = vec![sum];
        }
        self.scale_ports(&mut ports, power_dbm);
        let start = clock.ul_index(slot);
        Ok(ports
            .into_iter()
            .enumerate()
            .map(|(antenna, samples)| Waveform {
                start,
                samples,
                tag: "srs",
                antenna,
            })
            .collect())
    }

    /// [`scale`](Self::scale) with one gain for every port: set on the
    /// per-sample power summed over the ports, so the total follows
    /// `power_dbm` (or its peak the amplitude) and the ports keep their split.
    fn scale_ports(&self, ports: &mut [Vec<Iq>], power_dbm: Option<f32>) {
        let len = ports.iter().map(Vec::len).max().unwrap_or(0);
        let mut total: Vec<Iq> = (0..len)
            .map(|k| {
                let e: f32 = ports
                    .iter()
                    .filter_map(|w| w.get(k))
                    .map(|x| x.norm_sqr())
                    .sum();
                Iq::new(e.sqrt(), 0.0)
            })
            .collect();
        let g = scale_waveform(
            &mut total,
            self.cfg.ul_amplitude,
            self.cfg.tx_full_scale_dbm,
            power_dbm,
        );
        for w in ports.iter_mut() {
            w.iter_mut().for_each(|s| *s *= g);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a calibration the peak goes to `ul_amplitude`; with one the RMS of
    /// the transmitted samples follows the power, and a power the peak cannot
    /// carry is clipped to full scale.
    #[test]
    fn waveform_levels() {
        let mut w: Vec<Iq> = (0..100)
            .map(|i| {
                if i < 50 {
                    Iq::new(0.0, 0.0)
                } else {
                    Iq::new(0.2, 0.0)
                }
            })
            .collect();
        w[60] = Iq::new(0.4, 0.0);
        scale_waveform(&mut w, 0.5, None, Some(10.0));
        assert!((w[60].re - 0.5).abs() < 1e-6, "peak normalised");
        // Calibration: 0 dBFS = 10 dBm. Target -10 dBm → RMS 0.1 over the 50 active samples.
        let mut w: Vec<Iq> = (0..100)
            .map(|i| {
                if i < 50 {
                    Iq::new(0.0, 0.0)
                } else {
                    Iq::new(0.2, 0.0)
                }
            })
            .collect();
        scale_waveform(&mut w, 0.5, Some(10.0), Some(-10.0));
        let rms = (w[50..].iter().map(|c| c.norm_sqr()).sum::<f32>() / 50.0).sqrt();
        assert!((rms - 0.1).abs() < 1e-4, "rms {rms}");
        assert!(w[..50].iter().all(|c| *c == Iq::default()));
        // 20 dBm would need RMS 3.16: clipped so the peak is full scale.
        let mut w = vec![Iq::new(0.2, 0.0); 10];
        scale_waveform(&mut w, 0.5, Some(10.0), Some(20.0));
        assert!((w[0].re - 1.0).abs() < 1e-6);
    }

    /// A four-port SRS: one waveform per antenna with four streams, one
    /// (the ports summed) with a single stream; the calibrated total power is
    /// the same either way and split evenly across the antennas.
    #[test]
    fn multi_port_srs_per_antenna_or_summed() {
        use ferrite_common::{DuplexMode, Numerology};
        let nm = Numerology::KHZ30;
        let mut cfg = PhyConfig::initial(DuplexMode::Tdd, nm, nm, 1, 24, 2, 2, 0, 0);
        cfg.ul_carrier = crate::config::Carrier {
            offset_crb: 0,
            n_rb: 52,
        };
        cfg.tx_full_scale_dbm = Some(10.0);
        cfg.srs = vec![crate::config::SrsResourceConfig {
            id: 3,
            params: ferrite_phy::srs::SrsResourceParams {
                k_tc: 2,
                comb_offset: 0,
                cyclic_shift: 5,
                start_position: 0,
                nrof_symbols: 1,
                repetition_factor: 1,
                freq_domain_position: 0,
                freq_domain_shift: 0,
                c_srs: 11,
                b_srs: 0,
                b_hop: 0,
                sequence_id: 9,
                nrof_ports: 4,
            },
            period_slots: 20,
            offset_slots: 0,
        }];
        let geom = CellGeometry::new(30.72e6, 3.5e9, &cfg);
        let slot = SlotPoint::new(nm, 0, 9);
        let clock = SampleClock::new(30.72e6, nm, slot, 0);
        let energy = |w: &[Iq]| w.iter().map(|x| x.norm_sqr()).sum::<f32>();
        let b = UlBuilder::new(geom.clone(), cfg.clone(), 3.5e9, 1).with_tx_antennas(4);
        let four = b.srs(&clock, slot, 3, Some(-10.0)).unwrap();
        assert_eq!(
            four.iter().map(|w| w.antenna).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert!(four
            .iter()
            .all(|w| w.start == four[0].start && w.tag == "srs"));
        let per: Vec<f32> = four.iter().map(|w| energy(&w.samples)).collect();
        let total: f32 = per.iter().sum();
        assert!(
            per.iter().all(|e| (e / total - 0.25).abs() < 0.01),
            "{per:?}"
        );
        let one = UlBuilder::new(geom, cfg, 3.5e9, 1)
            .srs(&clock, slot, 3, Some(-10.0))
            .unwrap();
        assert_eq!((one.len(), one[0].antenna), (1, 0));
        let ratio = energy(&one[0].samples) / total;
        assert!((ratio - 1.0).abs() < 0.05, "summed / split energy {ratio}");
        assert!(b.srs(&clock, slot, 7, None).is_err());
    }

    /// Codebook PUSCH: a non-coherent TPMI sends the layer on its one port at
    /// 1/N of the power; a coherent one on every port, 1/N each; without a
    /// precoding, or with fewer streams than ports, unprecoded on antenna 0.
    #[test]
    fn pusch_codebook_precoding() {
        use ferrite_common::{DuplexMode, Numerology};
        let nm = Numerology::KHZ30;
        let cfg = PhyConfig::initial(DuplexMode::Tdd, nm, nm, 1, 24, 2, 2, 0, 0);
        let geom = CellGeometry::new(30.72e6, 3.5e9, &cfg);
        let b4 = UlBuilder::new(geom.clone(), cfg.clone(), 3.5e9, 1).with_tx_antennas(4);
        let w: Vec<Iq> = (0..64)
            .map(|i| Iq::from_polar(0.3, 0.1 * i as f32))
            .collect();
        let energy = |v: &[Iq]| v.iter().map(|x| x.norm_sqr()).sum::<f32>();
        let e0 = energy(&w);
        let p = |ports, tpmi| Some(PuschPrecoding { ports, tpmi });
        let out = b4.precode(p(4, 2), false, w.clone()).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 2);
        assert!((energy(&out[0].1) / e0 - 0.25).abs() < 1e-5);
        // TPMI 18 = ½[1 j −1 −j]: every port, the phase on port 1 turned by 90°.
        let out = b4.precode(p(4, 18), false, w.clone()).unwrap();
        assert_eq!(
            out.iter().map(|(a, _)| *a).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert!(out
            .iter()
            .all(|(_, s)| (energy(s) / e0 - 0.25).abs() < 1e-5));
        let rot = out[1].1[5] / out[0].1[5];
        assert!((rot - Iq::new(0.0, 1.0)).norm() < 1e-5, "{rot}");
        // Two ports of four streams: TPMI 1 = [0 1]/√2.
        let out = b4.precode(p(2, 1), false, w.clone()).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 1);
        assert!((energy(&out[0].1) / e0 - 0.5).abs() < 1e-5);
        assert!(b4.precode(p(4, 28), false, w.clone()).is_err());
        assert!(b4.precode(p(4, 12), true, w.clone()).is_err());
        // Unprecoded.
        let out = b4.precode(None, false, w.clone()).unwrap();
        assert_eq!((out.len(), out[0].0), (1, 0));
        assert!((energy(&out[0].1) - e0).abs() < 1e-5);
        let b1 = UlBuilder::new(geom, cfg, 3.5e9, 1);
        let out = b1.precode(p(4, 2), false, w).unwrap();
        assert_eq!((out.len(), out[0].0), (1, 0));
        assert!((energy(&out[0].1) - e0).abs() < 1e-5);
    }

    /// TS 38.321 Table 7.3-1 spot checks.
    #[test]
    fn preamble_deltas() {
        assert_eq!(delta_preamble_db(pc::PreambleFormat::F0, 0.0), 0.0);
        assert_eq!(delta_preamble_db(pc::PreambleFormat::F1, 0.0), -3.0);
        assert_eq!(delta_preamble_db(pc::PreambleFormat::B4, 1.0), 6.0);
        assert_eq!(delta_preamble_db(pc::PreambleFormat::C0, 0.0), 11.0);
    }
}
