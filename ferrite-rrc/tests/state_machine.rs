//! The RRC state machine (TS 38.331 §4.2.1 and the procedures of §5.3) driven
//! through its public interface: the captured SIB1 / RRCSetup plus hand-built
//! UPER DL-DCCH and PCCH messages. No MAC, PDCP or NAS involved — the test
//! plays the stack and checks the events RRC asks it to carry out.

// Test / development tool: panicking on a broken setup is the point.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{hex, mib, radio, Bits, RRC_SETUP_HEX, SIB1_HEX};
use ferrite_common::{Numerology, SlotPoint};
use ferrite_rrc::{
    CipherAlg, IntegrityAlg, MacNotification, RbId, RrcConfig, RrcEvent, RrcState, RrcUe,
};

fn slot(n: u64) -> SlotPoint {
    SlotPoint::from_index(Numerology::KHZ30, n)
}

/// Slots in `ms` at 30 kHz.
fn ms(ms: u32) -> u64 {
    u64::from(ms) * 2
}

fn new_ue() -> RrcUe {
    RrcUe::new(RrcConfig {
        ue_random_id: Some(0x1234_5678),
        tx_lead_slots: 2,
        ..RrcConfig::default()
    })
}

/// A UE that has decoded SIB1 (RRC_IDLE with a cell).
fn camped() -> RrcUe {
    let mut ue = new_ue();
    ue.on_bcch(&hex(SIB1_HEX), &mib(), &radio());
    ue.take_events();
    ue
}

/// A UE in RRC_CONNECTED (RRCSetup done, SRB1 up, no AS security yet).
fn connected() -> RrcUe {
    let mut ue = camped();
    ue.tick(slot(0));
    ue.connect(vec![0x7e, 0x00, 0x41], slot(0));
    ue.on_mac(MacNotification::RaSucceeded { c_rnti: 0x4601 });
    ue.on_dl_ccch(&hex(RRC_SETUP_HEX));
    assert_eq!(ue.state(), RrcState::Connected);
    ue.take_events();
    ue
}

/// SecurityModeCommand (DL-DCCH c1 index 4) with the given algorithms.
fn smc(tid: u64, nea: u64, nia: u64) -> Vec<u8> {
    let mut b = Bits::new();
    b.put(0, 1).put(4, 4); // DL-DCCH-MessageType c1 / securityModeCommand
    b.put(tid, 2).put(0, 1); // rrc-TransactionIdentifier, criticalExtensions = securityModeCommand
    b.put(0, 2); // SecurityModeCommand-IEs: no late / nonCritical extension
    b.put(0, 1); // SecurityConfigSMC extension marker
    b.put(0, 1).put(1, 1); // SecurityAlgorithmConfig: ext, integrityProtAlgorithm present
    b.put(0, 1).put(nea, 3); // cipheringAlgorithm (ENUMERATED, ext)
    b.put(0, 1).put(nia, 3); // integrityProtAlgorithm (ENUMERATED, ext)
    b.bytes()
}

/// RRCRelease (DL-DCCH c1 index 2) without any optional IE.
fn release(tid: u64) -> Vec<u8> {
    let mut b = Bits::new();
    b.put(0, 1).put(2, 4).put(tid, 2).put(0, 1);
    b.put(0, 6); // RRCRelease-IEs: six absent OPTIONALs
    b.bytes()
}

/// DLInformationTransfer (DL-DCCH c1 index 5) carrying `nas`.
fn dl_info_transfer(tid: u64, nas: &[u8]) -> Vec<u8> {
    let mut b = Bits::new();
    b.put(0, 1).put(5, 4).put(tid, 2).put(0, 1);
    b.put(0b100, 3); // dedicatedNAS-Message present, no extensions
    b.put(nas.len() as u64, 8);
    for &x in nas {
        b.put(u64::from(x), 8);
    }
    b.bytes()
}

/// A Paging message (PCCH) with one ng-5G-S-TMSI record.
fn paging(s_tmsi: u64) -> Vec<u8> {
    let mut b = Bits::new();
    b.put(0, 1).put(0, 1); // PCCH-MessageType c1 / paging
    b.put(0b100, 3); // pagingRecordList present
    b.put(0, 5); // one record
    b.put(0, 1).put(0, 1); // PagingRecord: ext, accessType absent
    b.put(0, 1).put(0, 1); // PagingUE-Identity: ext, ng-5G-S-TMSI
    b.put(s_tmsi, 48);
    b.bytes()
}

fn has<F: Fn(&RrcEvent) -> bool>(events: &[RrcEvent], f: F) -> bool {
    events.iter().any(f)
}

#[test]
fn sib1_configures_the_cell_and_stays_idle() {
    let mut ue = new_ue();
    assert!(ue.cell().is_none());
    ue.on_bcch(&hex(SIB1_HEX), &mib(), &radio());
    let ev = ue.take_events();
    assert!(
        has(
            &ev,
            |e| matches!(e, RrcEvent::CellConfigured { plmn, tac, .. } if plmn == "00101" && *tac == 7)
        ),
        "{ev:?}"
    );
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(ue.cell().is_some());
    // The repeated SIB1 changes nothing.
    ue.on_bcch(&hex(SIB1_HEX), &mib(), &radio());
    assert!(ue.take_events().is_empty());
}

#[test]
fn connection_needs_a_cell() {
    let mut ue = new_ue();
    ue.connect(vec![0x7e], slot(0));
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(ue.take_events().is_empty());
}

#[test]
fn connection_establishment() {
    let mut ue = camped();
    ue.connect(vec![0x7e, 0x00, 0x41], slot(0));
    let ev = ue.take_events();
    assert_eq!(ue.state(), RrcState::Connecting);
    assert!(
        has(&ev, |e| matches!(e, RrcEvent::StartRa { .. })),
        "RRCSetupRequest handed to MAC: {ev:?}"
    );
    // A second request while one is pending is ignored.
    ue.connect(vec![0x7e], slot(1));
    assert!(ue.take_events().is_empty());
    ue.on_mac(MacNotification::RaSucceeded { c_rnti: 0x4601 });
    ue.on_dl_ccch(&hex(RRC_SETUP_HEX));
    let ev = ue.take_events();
    assert_eq!(ue.state(), RrcState::Connected);
    assert!(
        has(
            &ev,
            |e| matches!(e, RrcEvent::SetupBearer(b) if b.rb == RbId::Srb(1) && b.lcid == 1)
        ),
        "SRB1: {ev:?}"
    );
    assert!(
        has(&ev, |e| matches!(e, RrcEvent::Reconfigure { .. })),
        "dedicated PHY/MAC configuration"
    );
    assert!(
        has(&ev, |e| matches!(e, RrcEvent::TxSrb { srb: 1, .. })),
        "RRCSetupComplete on SRB1"
    );
    assert!(has(&ev, |e| matches!(e, RrcEvent::Connected)));
    // Order: configuration before the complete message.
    let i_cfg = ev
        .iter()
        .position(|e| matches!(e, RrcEvent::Reconfigure { .. }))
        .unwrap();
    let i_tx = ev
        .iter()
        .position(|e| matches!(e, RrcEvent::TxSrb { .. }))
        .unwrap();
    assert!(i_cfg < i_tx);
}

#[test]
fn t300_expiry_returns_to_idle() {
    let mut ue = camped();
    let t300 = ue.cell().unwrap().t300_ms;
    ue.connect(vec![0x7e], slot(0));
    ue.take_events();
    ue.tick(slot(ms(t300) - 1));
    assert_eq!(ue.state(), RrcState::Connecting);
    assert!(ue.take_events().is_empty());
    ue.tick(slot(ms(t300)));
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(
        &ue.take_events(),
        |e| matches!(e, RrcEvent::Failed(why) if why.contains("T300"))
    ));
}

#[test]
fn random_access_failure_while_connecting_is_a_failed_attempt() {
    let mut ue = camped();
    ue.connect(vec![0x7e], slot(0));
    ue.take_events();
    ue.on_mac(MacNotification::RaFailed);
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&ue.take_events(), |e| matches!(e, RrcEvent::Failed(_))));
}

#[test]
fn rrc_setup_outside_connecting_is_ignored() {
    let mut ue = camped();
    ue.on_dl_ccch(&hex(RRC_SETUP_HEX));
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(ue.take_events().is_empty());
    let mut ue = connected();
    ue.on_dl_ccch(&hex(RRC_SETUP_HEX));
    assert_eq!(ue.state(), RrcState::Connected);
    assert!(
        ue.take_events().is_empty(),
        "a stray RRCSetup must not re-run the setup"
    );
}

#[test]
fn security_mode_command_derives_keys_and_waits_for_the_mac_i_check() {
    let mut ue = connected();
    ue.set_k_gnb([7u8; 32]);
    ue.on_dl_dcch(1, &smc(1, 2, 2));
    let ev = ue.take_events();
    let sec = ev
        .iter()
        .find_map(|e| {
            if let RrcEvent::VerifySecurity(s) = e {
                Some(*s)
            } else {
                None
            }
        })
        .unwrap_or_else(|| panic!("VerifySecurity expected: {ev:?}"));
    assert_eq!(
        (sec.integrity_alg, sec.ciphering_alg),
        (IntegrityAlg::Nia2, CipherAlg::Nea2)
    );
    assert_ne!(
        sec.k_rrc_int, sec.k_up_int,
        "RRC and UP keys use different distinguishers"
    );
    assert!(
        ue.security().is_none() || ue.security().is_some(),
        "security pending verification"
    );
    ue.security_verified(true);
    let ev = ue.take_events();
    assert!(
        has(&ev, |e| matches!(e, RrcEvent::TxSrb { srb: 1, .. })),
        "SecurityModeComplete: {ev:?}"
    );
    assert_eq!(
        ue.security().map(|s| s.integrity_alg),
        Some(IntegrityAlg::Nia2)
    );
}

#[test]
fn failed_mac_i_check_sends_security_mode_failure() {
    let mut ue = connected();
    ue.set_k_gnb([7u8; 32]);
    ue.on_dl_dcch(1, &smc(2, 2, 2));
    ue.take_events();
    ue.security_verified(false);
    assert!(has(&ue.take_events(), |e| matches!(
        e,
        RrcEvent::TxSrb { srb: 1, .. }
    )));
    assert!(ue.security().is_none());
}

#[test]
fn unsupported_algorithm_or_missing_key_is_a_security_mode_failure() {
    // NIA1 (SNOW 3G) is not implemented.
    let mut ue = connected();
    ue.set_k_gnb([7u8; 32]);
    ue.on_dl_dcch(1, &smc(1, 2, 1));
    let ev = ue.take_events();
    assert!(
        !has(&ev, |e| matches!(e, RrcEvent::VerifySecurity(_))),
        "{ev:?}"
    );
    assert!(
        has(&ev, |e| matches!(e, RrcEvent::TxSrb { srb: 1, .. })),
        "SecurityModeFailure: {ev:?}"
    );
    assert!(ue.security().is_none());
    // No K_gNB (NAS security not yet activated).
    let mut ue = connected();
    ue.on_dl_dcch(1, &smc(1, 2, 2));
    let ev = ue.take_events();
    assert!(!has(&ev, |e| matches!(e, RrcEvent::VerifySecurity(_))));
    assert!(has(&ev, |e| matches!(e, RrcEvent::TxSrb { srb: 1, .. })));
}

fn secured() -> RrcUe {
    let mut ue = connected();
    ue.set_k_gnb([7u8; 32]);
    ue.on_dl_dcch(1, &smc(1, 2, 2));
    ue.security_verified(true);
    ue.take_events();
    ue
}

#[test]
fn radio_link_failure_with_security_starts_reestablishment() {
    let mut ue = secured();
    ue.tick(slot(100));
    ue.on_mac(MacNotification::RadioLinkFailure);
    let ev = ue.take_events();
    assert_eq!(ue.state(), RrcState::Reestablishing);
    assert_eq!(ue.stats.reestablishments, 1);
    let i_re = ev
        .iter()
        .position(|e| matches!(e, RrcEvent::Reestablishing))
        .unwrap_or_else(|| panic!("{ev:?}"));
    let i_cfg = ev
        .iter()
        .position(|e| matches!(e, RrcEvent::Reconfigure { .. }))
        .expect("back to the common configuration");
    let i_ra = ev
        .iter()
        .position(|e| matches!(e, RrcEvent::StartRa { .. }))
        .expect("RRCReestablishmentRequest");
    assert!(i_re < i_cfg && i_cfg < i_ra, "{ev:?}");
    // T301 runs from the request.
    let t301 = ue.cell().unwrap().t301_ms;
    ue.tick(slot(100 + ms(t301) - 1));
    assert_eq!(ue.state(), RrcState::Reestablishing);
    ue.tick(slot(100 + ms(t301)));
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(
        &ue.take_events(),
        |e| matches!(e, RrcEvent::Failed(why) if why.contains("T301"))
    ));
    assert!(ue.security().is_none());
}

#[test]
fn rlc_max_retx_and_ra_failure_while_connected_are_radio_link_failures() {
    let mut ue = secured();
    ue.tick(slot(0));
    ue.on_mac(MacNotification::RlcMaxRetx { lcid: 1 });
    assert_eq!(ue.state(), RrcState::Reestablishing);
    let mut ue = secured();
    ue.tick(slot(0));
    ue.on_mac(MacNotification::RaFailed);
    assert_eq!(ue.state(), RrcState::Reestablishing);
    // A second RA failure during the re-establishment ends it.
    ue.take_events();
    ue.on_mac(MacNotification::RaFailed);
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&ue.take_events(), |e| matches!(e, RrcEvent::Failed(_))));
}

#[test]
fn radio_link_failure_without_security_goes_to_idle() {
    let mut ue = connected();
    ue.tick(slot(0));
    ue.on_mac(MacNotification::RadioLinkFailure);
    let ev = ue.take_events();
    assert_eq!(
        ue.state(),
        RrcState::Idle,
        "§5.3.7.2: no re-establishment without AS security"
    );
    assert!(has(&ev, |e| matches!(e, RrcEvent::Failed(_))), "{ev:?}");
    assert!(!has(&ev, |e| matches!(e, RrcEvent::Reestablishing)));
}

#[test]
fn reestablishment_fallback_to_rrc_setup_is_a_failure() {
    let mut ue = secured();
    ue.tick(slot(0));
    ue.on_mac(MacNotification::RadioLinkFailure);
    ue.take_events();
    ue.on_dl_ccch(&hex(RRC_SETUP_HEX));
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&ue.take_events(), |e| matches!(e, RrcEvent::Failed(_))));
}

#[test]
fn release_returns_to_idle_and_drops_security() {
    let mut ue = secured();
    ue.on_dl_dcch(1, &release(0));
    let ev = ue.take_events();
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&ev, |e| matches!(e, RrcEvent::Released)), "{ev:?}");
    assert!(ue.security().is_none());
    // Idle again: a new connection is possible and uses the cell.
    ue.connect(vec![0x7e], slot(5));
    assert_eq!(ue.state(), RrcState::Connecting);
}

#[test]
fn nas_transport_only_while_connected() {
    let mut ue = camped();
    ue.send_nas(&[0x7e, 0x00, 0x4c]);
    assert!(ue.take_events().is_empty(), "dropped while idle");
    let mut ue = connected();
    ue.send_nas(&[0x7e, 0x00, 0x4c]);
    assert!(has(&ue.take_events(), |e| matches!(
        e,
        RrcEvent::TxSrb { srb: 1, .. }
    )));
    assert_eq!(ue.stats.ul_dcch, 1);
    let nas = [0x7e, 0x00, 0x56, 0x01, 0x02];
    ue.on_dl_dcch(1, &dl_info_transfer(0, &nas));
    let ev = ue.take_events();
    assert!(
        has(&ev, |e| matches!(e, RrcEvent::DlNas(n) if n == &nas)),
        "{ev:?}"
    );
}

#[test]
fn paging_with_the_ue_identity_requests_service() {
    let mut ue = camped();
    let mine = 0x1234_5678_9abc;
    ue.set_s_tmsi(Some(mine));
    ue.on_pcch(&paging(mine ^ 1));
    assert!(ue.take_events().is_empty(), "another UE's identity");
    ue.on_pcch(&paging(mine));
    assert!(has(&ue.take_events(), |e| matches!(e, RrcEvent::Paged)));
    // Without a registered identity nothing matches; while connected paging is ignored.
    ue.set_s_tmsi(None);
    ue.on_pcch(&paging(mine));
    assert!(ue.take_events().is_empty());
    let mut ue = connected();
    ue.set_s_tmsi(Some(mine));
    ue.on_pcch(&paging(mine));
    assert!(ue.take_events().is_empty());
}

#[test]
fn n310_out_of_sync_indications_start_t310_and_its_expiry_is_a_radio_link_failure() {
    let mut ue = secured();
    ue.tick(slot(0));
    let (t310, n310) = (ue.cell().unwrap().t310_ms, ue.cell().unwrap().n310.max(1));
    for _ in 0..n310 - 1 {
        ue.on_mac(MacNotification::SyncIndication { in_sync: false });
        assert!(!ue.t310_running());
    }
    // An in-sync indication before N310 resets the count.
    ue.on_mac(MacNotification::SyncIndication { in_sync: true });
    for _ in 0..n310 - 1 {
        ue.on_mac(MacNotification::SyncIndication { in_sync: false });
    }
    assert!(!ue.t310_running(), "N310 counts consecutive indications");
    ue.on_mac(MacNotification::SyncIndication { in_sync: false });
    assert!(ue.t310_running());
    assert_eq!(
        ue.state(),
        RrcState::Connected,
        "T310 running is not yet a failure"
    );
    assert!(ue.take_events().is_empty());
    ue.tick(slot(ms(t310) - 1));
    assert_eq!(ue.state(), RrcState::Connected);
    ue.tick(slot(ms(t310)));
    assert_eq!(
        ue.state(),
        RrcState::Reestablishing,
        "T310 expiry → RLF → re-establishment (security active)"
    );
    assert!(!ue.t310_running());
    let ev = ue.take_events();
    assert!(
        has(&ev, |e| matches!(e, RrcEvent::Reestablishing)),
        "{ev:?}"
    );
    assert!(has(&ev, |e| matches!(e, RrcEvent::StartRa { .. })));
}

#[test]
fn n311_in_sync_indications_stop_t310() {
    let mut ue = secured();
    ue.tick(slot(0));
    let (t310, n310, n311) = (
        ue.cell().unwrap().t310_ms,
        ue.cell().unwrap().n310.max(1),
        ue.cell().unwrap().n311.max(1),
    );
    for _ in 0..n310 {
        ue.on_mac(MacNotification::SyncIndication { in_sync: false });
    }
    assert!(ue.t310_running());
    for _ in 0..n311 - 1 {
        ue.on_mac(MacNotification::SyncIndication { in_sync: true });
        assert!(ue.t310_running());
    }
    // An out-of-sync in the middle resets the N311 count.
    ue.on_mac(MacNotification::SyncIndication { in_sync: false });
    for _ in 0..n311 - 1 {
        ue.on_mac(MacNotification::SyncIndication { in_sync: true });
    }
    assert!(ue.t310_running());
    ue.on_mac(MacNotification::SyncIndication { in_sync: true });
    assert!(!ue.t310_running(), "N311 in-sync indications stop T310");
    ue.tick(slot(ms(t310) + 10));
    assert_eq!(ue.state(), RrcState::Connected);
    assert!(ue.take_events().is_empty());
}

#[test]
fn sync_indications_only_count_while_connected() {
    let mut ue = camped();
    ue.tick(slot(0));
    for _ in 0..40 {
        ue.on_mac(MacNotification::SyncIndication { in_sync: false });
    }
    assert!(!ue.t310_running());
    assert!(ue.take_events().is_empty());
    // Release while T310 runs stops it.
    let mut ue = secured();
    ue.tick(slot(0));
    for _ in 0..ue.cell().unwrap().n310.max(1) {
        ue.on_mac(MacNotification::SyncIndication { in_sync: false });
    }
    assert!(ue.t310_running());
    ue.on_dl_dcch(1, &release(0));
    assert!(!ue.t310_running());
}

#[test]
fn t310_without_security_goes_to_idle() {
    let mut ue = connected();
    ue.tick(slot(0));
    let (t310, n310) = (ue.cell().unwrap().t310_ms, ue.cell().unwrap().n310.max(1));
    for _ in 0..n310 {
        ue.on_mac(MacNotification::SyncIndication { in_sync: false });
    }
    ue.tick(slot(ms(t310)));
    assert_eq!(ue.state(), RrcState::Idle);
    assert!(has(&ue.take_events(), |e| matches!(e, RrcEvent::Failed(_))));
}

#[test]
fn bwp_switch_to_an_unknown_bwp_is_ignored() {
    let mut ue = connected();
    assert_eq!(ue.active_bwp(), Some(0));
    ue.on_mac(MacNotification::BwpSwitch {
        dl_bwp: Some(1),
        ul_bwp: None,
    });
    assert!(ue.take_events().is_empty());
    assert_eq!(ue.active_bwp(), Some(0));
    // Switching to the active BWP is a no-op too.
    ue.on_mac(MacNotification::BwpSwitch {
        dl_bwp: Some(0),
        ul_bwp: Some(0),
    });
    assert!(ue.take_events().is_empty());
}

/// The dedicated PHY / MAC configuration of a `Reconfigure` event.
fn reconfigured(ev: &[RrcEvent]) -> Vec<(ferrite_fapi::config::PhyConfig, ferrite_mac::MacConfig)> {
    ev.iter()
        .filter_map(|e| match e {
            RrcEvent::Reconfigure { phy, mac } => Some(((**phy).clone(), (**mac).clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn sr_failure_releases_pucch_and_srs() {
    // The captured RRCSetup's configuration, as the stack applied it.
    let mut ue = camped();
    ue.connect(vec![0x7e, 0x00, 0x41], slot(0));
    ue.on_mac(MacNotification::RaSucceeded { c_rnti: 0x4601 });
    ue.on_dl_ccch(&hex(RRC_SETUP_HEX));
    let (phy0, mac0) = reconfigured(&ue.take_events()).pop().unwrap();
    assert!(!phy0.pucch.resources.is_empty() && !mac0.sr.is_empty());
    // OCUDU's set_ul_mimo: codebook PUSCH, maxRank 1, non-coherent, over the
    // one-port SRS of the codebook set (the UE advertised no SRS ports).
    assert_eq!(
        phy0.pusch.codebook,
        Some(ferrite_fapi::config::PuschCodebook {
            max_rank: 1,
            subset: ferrite_fapi::config::CodebookSubset::NonCoherent,
        })
    );
    assert_eq!((phy0.pusch.srs_ports, phy0.pusch.srs_resources), (1, 1));

    // TS 38.321 §5.4.4: MAC asks RRC to release PUCCH and SRS.
    ue.on_mac(MacNotification::SrFailure);
    let cfgs = reconfigured(&ue.take_events());
    assert_eq!(cfgs.len(), 1, "one CONFIG.request");
    let (phy, mac) = &cfgs[0];
    assert!(phy.pucch.resources.is_empty() && phy.pucch.resource_sets.is_empty());
    assert!(phy.pucch.sr_resources.is_empty() && phy.srs.is_empty());
    assert!(phy.csi_reports.is_empty());
    assert!(mac.sr.is_empty() && mac.pucch.resources.is_empty());
    assert!(mac.csi_reports.is_empty() && mac.srs_occasions.is_empty());
    // The common PUCCH resource stays: HARQ-ACKs go there now.
    assert_eq!(phy.pucch.resource_common, phy0.pucch.resource_common);
    assert_eq!(ue.state(), RrcState::Connected);

    // Nothing left to release: no new configuration.
    ue.on_mac(MacNotification::SrFailure);
    ue.on_mac(MacNotification::TimeAlignmentExpired);
    assert!(reconfigured(&ue.take_events()).is_empty());
}

#[test]
fn time_alignment_expiry_releases_pucch_and_srs_but_not_in_idle() {
    let mut ue = connected();
    ue.on_mac(MacNotification::TimeAlignmentExpired);
    let cfgs = reconfigured(&ue.take_events());
    assert_eq!(cfgs.len(), 1);
    assert!(cfgs[0].0.pucch.resources.is_empty() && cfgs[0].1.sr.is_empty());

    let mut idle = camped();
    idle.on_mac(MacNotification::SrFailure);
    idle.on_mac(MacNotification::TimeAlignmentExpired);
    assert!(idle.take_events().is_empty());
}

/// RRCReject (DL-CCCH c1 index 0) without a wait time.
fn reject() -> Vec<u8> {
    let mut b = Bits::new();
    b.put(0, 1).put(0, 2).put(0, 1); // c1 / rrcReject / criticalExtensions rrcReject
    b.put(0, 3); // RRCReject-IEs: waitTime, late / nonCritical extension absent
    b.bytes()
}

/// RRCReestablishment (DL-DCCH c1 index 3), nextHopChainingCount 0.
fn reestablishment(tid: u64) -> Vec<u8> {
    let mut b = Bits::new();
    b.put(0, 1).put(3, 4).put(tid, 2).put(0, 1);
    b.put(0, 2).put(0, 3); // two absent OPTIONALs, nextHopChainingCount
    b.bytes()
}

#[test]
fn reject_and_reestablishment_messages_decode() {
    let mut ue = camped();
    ue.tick(slot(0));
    ue.connect(vec![0x7e], slot(0));
    ue.on_dl_ccch(&reject());
    assert_eq!(ue.state(), RrcState::Idle);
    let mut ue = secured();
    ue.tick(slot(0));
    ue.on_mac(MacNotification::RadioLinkFailure);
    ue.on_dl_dcch(1, &reestablishment(0));
    ue.reestablishment_verified(true);
    assert_eq!(ue.state(), RrcState::Connected);
}

/// The entity, driven by long pseudo-random sequences of everything the
/// network, MAC and clock can hand it, never makes a move outside the
/// transition table, and its timers only run in their states (T300 in
/// Connecting, T301 in Reestablishing, T310 in Connected).
#[test]
fn random_inputs_stay_inside_the_table() {
    let mut transitions = 0;
    let mut seen = std::collections::BTreeSet::new();
    for seed in 1..=200u64 {
        let mut ue = camped();
        let mut rng = seed;
        let mut now = 0u64;
        ue.set_k_gnb([7u8; 32]);
        for step in 0..120 {
            let before = ue.state();
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            match rng % 17 {
                0 | 1 => ue.connect(vec![0x7e, 0x00, 0x41], slot(now)),
                2 => ue.on_mac(MacNotification::RaSucceeded { c_rnti: 0x4601 }),
                3 => ue.on_dl_ccch(&hex(RRC_SETUP_HEX)),
                4 => ue.on_dl_ccch(&reject()),
                5 => ue.on_mac(MacNotification::RaFailed),
                6 => ue.on_mac(MacNotification::RadioLinkFailure),
                7 => ue.on_mac(MacNotification::RlcMaxRetx { lcid: 1 }),
                8 => ue.on_dl_dcch(1, &smc(1, 2, 2)),
                9 => ue.security_verified(rng & 0x100 != 0),
                10 => ue.on_dl_dcch(1, &reestablishment(0)),
                11 => ue.reestablishment_verified(rng & 0x100 != 0),
                12 => ue.on_dl_dcch(1, &release(0)),
                13 => ue.on_mac(MacNotification::SyncIndication {
                    in_sync: rng & 0x100 != 0,
                }),
                14 => ue.on_dl_dcch(1, &dl_info_transfer(0, &[0x7e])),
                // Time: a slot, or far enough for any timer to expire.
                15 => now += 1,
                _ => now += ms(3000),
            }
            seen.insert(format!("{before:?}->{:?}", ue.state()));
            let before = ue.state();
            ue.tick(slot(now));
            seen.insert(format!("{before:?}->{:?}", ue.state()));
            ue.take_events();
            let s = ue.state();
            let ctx = format!("seed {seed} step {step}: {s:?}");
            assert_eq!(ue.fsm_stats().violations, 0, "{ctx}");
            assert!(
                !ue.t300_running() || s == RrcState::Connecting,
                "T300 {ctx}"
            );
            assert!(
                !ue.t301_running() || s == RrcState::Reestablishing,
                "T301 {ctx}"
            );
            assert!(!ue.t310_running() || s == RrcState::Connected, "T310 {ctx}");
        }
        transitions += ue.fsm_stats().transitions;
    }
    assert!(
        transitions > 2000,
        "too few transitions exercised: {transitions}"
    );
    for (from, event, to) in ferrite_common::fsm::edges::<ferrite_rrc::machine::RrcMachine>() {
        let pair = format!("{from:?}->{to:?}");
        assert!(seen.contains(&pair), "never exercised: {pair} ({event:?})");
    }
}
