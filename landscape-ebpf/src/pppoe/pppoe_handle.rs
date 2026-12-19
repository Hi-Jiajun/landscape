use std::os::fd::{AsFd, AsRawFd};
use std::sync::Arc;

use libbpf_rs::{
    MapCore,
    skel::{OpenSkel, SkelBuilder},
};

use crate::{
    bpf_error::LdEbpfResult,
    chain::stage::{FamilyProg, FromLanStageType, StageFamily},
    chain::wan_link::WanLinkDataplane,
    landscape::{OwnedOpenObject, pin_and_reuse_map},
    stages::pppoe::XdpPppoeHandle,
    xdp_attach::SkbPending,
};

pub use crate::skel::tc_pppoe::types::pppoe_egress_tmpl as PppoeEgressTmpl;

/// RFC 791 IPv4 minimum MTU lower bound and RFC 2516 PPPoE inner MTU ceiling.
pub const MIN_PPPOE_INNER_MTU: u16 = 68;
pub const MAX_PPPOE_INNER_MTU: u16 = 1492;

/// Normalize a caller-provided PPPoE inner MTU into the safe `[68, 1492]` range.
/// `0` means "unspecified" and resolves to the RFC 2516 default `1492`.
pub(crate) fn normalize_pppoe_mtu(mtu: u16) -> u16 {
    if mtu == 0 { MAX_PPPOE_INNER_MTU } else { mtu.clamp(MIN_PPPOE_INNER_MTU, MAX_PPPOE_INNER_MTU) }
}

/// Per-link terminal TC egress stage: the encap program lives at the
/// end of this link's WAN egress chain with the link's session
/// template baked into rodata, so it only touches packets that
/// traversed this chain (multi-link-per-iface safe once the chains
/// are chain-keyed).
struct TcPppoeStage {
    dp: Arc<WanLinkDataplane>,
    _skel: crate::skel::tc_pppoe::TcPppoeSkel<'static>,
    _backing: OwnedOpenObject,
}

impl Drop for TcPppoeStage {
    fn drop(&mut self) {
        for family in StageFamily::ALL {
            self.dp.tc().remove_from_lan(FromLanStageType::Pppoe, family);
        }
    }
}

pub struct PppoeHandle {
    dp: Arc<WanLinkDataplane>,
    _tc: TcPppoeStage,
    _xdp: XdpPppoeHandle,
    _ifindex: u32,
    session_id: u16,
}

unsafe impl Send for PppoeHandle {}
unsafe impl Sync for PppoeHandle {}

impl Drop for PppoeHandle {
    fn drop(&mut self) {
        // Remove this link's session; the last link out also detaches
        // and forgets the shared SKB fallback program.
        self.dp.attach().release_pppoe_skb_fallback(self._ifindex, self.session_id);
    }
}

pub fn create_pppoe_handle(
    dp: Arc<WanLinkDataplane>,
    ifindex: u32,
    tmpl: PppoeEgressTmpl,
    mtu: u16,
) -> LdEbpfResult<PppoeHandle> {
    let session_id = u16::from_be(tmpl.session_id);

    let tc = attach_tc_pppoe(&dp, tmpl, mtu)?;
    let xdp = crate::stages::pppoe::init_xdp_pppoe(&dp, session_id)?;
    dp.attach().acquire_pppoe_skb_fallback(
        ifindex,
        session_id,
        dp.id(),
        prepare_pppoe_skb_fallback,
    )?;

    Ok(PppoeHandle {
        dp: dp.clone(),
        _tc: tc,
        _xdp: xdp,
        _ifindex: ifindex,
        session_id,
    })
}

fn attach_tc_pppoe(
    dp: &Arc<WanLinkDataplane>,
    tmpl: PppoeEgressTmpl,
    mtu: u16,
) -> LdEbpfResult<TcPppoeStage> {
    let paths = dp.backbone().paths();

    let builder = crate::skel::tc_pppoe::TcPppoeSkelBuilder::default();
    let (backing, obj) = OwnedOpenObject::new();
    let mut open_skel = crate::bpf_ctx!(builder.open(obj), "open tc_pppoe skeleton")?;

    let rodata = open_skel.maps.rodata_data.as_deref_mut().unwrap();
    rodata.pppoe_tmpl = tmpl;
    rodata.pppoe_mtu = normalize_pppoe_mtu(mtu);

    pin_and_reuse_map(
        &mut open_skel.maps.tc_pipe_exits_wan_ingress,
        &paths.tc_pipe_exits_wan_ingress_path(),
    )?;
    pin_and_reuse_map(
        &mut open_skel.maps.tc_pipe_exits_wan_egress,
        &paths.tc_pipe_exits_wan_egress_path(),
    )?;

    let skel = crate::bpf_ctx!(open_skel.load(), "load tc_pppoe skeleton")?;

    // Egress-only terminal stage (decap happens at the intro dispatch).
    let next_egress_fd = skel.maps.wan_egress_next_stage.as_fd().as_raw_fd();
    for (family, prog_fd) in [
        (StageFamily::V4, skel.progs.tc_pppoe_wan_egress_v4.as_fd().as_raw_fd()),
        (StageFamily::V6, skel.progs.tc_pppoe_wan_egress_v6.as_fd().as_raw_fd()),
    ] {
        dp.tc().inject_from_lan(
            FromLanStageType::Pppoe,
            family,
            FamilyProg { prog_fd, next_stage_map_fd: next_egress_fd },
        )?;
    }

    Ok(TcPppoeStage { dp: dp.clone(), _skel: skel, _backing: backing })
}

/// The shared per-iface SKB fallback decap program; each link publishes
/// its own session into the instance's `pppoe_sessions` map.
fn prepare_pppoe_skb_fallback() -> LdEbpfResult<(SkbPending, libbpf_rs::MapHandle)> {
    let builder = crate::skel::pppoe_skb_fallback::PppoeSkbFallbackSkelBuilder::default();
    let (backing, obj) = OwnedOpenObject::new();
    let open_skel = crate::bpf_ctx!(builder.open(obj), "open pppoe_skb_fallback skeleton")?;
    let skel = crate::bpf_ctx!(open_skel.load(), "load pppoe_skb_fallback skeleton")?;

    let info = skel.maps.pppoe_sessions.info().map_err(|e| {
        crate::bpf_error::LandscapeEbpfError::Context {
            context: "pppoe_sessions map info failed".to_string(),
            source: e,
        }
    })?;
    let map = libbpf_rs::MapHandle::from_map_id(info.info.id).map_err(|e| {
        crate::bpf_error::LandscapeEbpfError::Context {
            context: "pppoe_sessions map handle from id failed".to_string(),
            source: e,
        }
    })?;

    Ok((SkbPending::new(backing, skel), map))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_pppoe_mtu_enforces_default_and_safe_bounds() {
        assert_eq!(normalize_pppoe_mtu(0), 1492);
        assert_eq!(normalize_pppoe_mtu(1), 68);
        assert_eq!(normalize_pppoe_mtu(67), 68);
        assert_eq!(normalize_pppoe_mtu(68), 68);
        assert_eq!(normalize_pppoe_mtu(1280), 1280);
        assert_eq!(normalize_pppoe_mtu(1480), 1480);
        assert_eq!(normalize_pppoe_mtu(1492), 1492);
        assert_eq!(normalize_pppoe_mtu(1500), 1492);
        assert_eq!(normalize_pppoe_mtu(u16::MAX), 1492);
    }
}
