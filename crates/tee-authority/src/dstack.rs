use anyhow::Context as _;
use dcap_qvl::quote::Quote;
use dstack_sdk::dstack_client_v1::InfoResponse;
use mpc_attestation::{EventLog, TcbInfo};
use serde::Deserialize;

/// The MessagePack attestation that [`DstackClient::attest`](dstack_sdk::DstackClient::attest)
/// returns, reduced to its TDX evidence.
#[derive(Deserialize)]
pub(crate) struct VersionedAttestation {
    pub(crate) platform: PlatformEvidence,
}

#[derive(Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "lowercase")]
pub(crate) enum PlatformEvidence {
    Tdx {
        quote: Vec<u8>,
        event_log: Vec<TdxEvent>,
    },
}

#[derive(Deserialize)]
pub(crate) struct TdxEvent {
    imr: u32,
    event_type: u32,
    digest: Vec<u8>,
    event: String,
    event_payload: Vec<u8>,
}

impl TryFrom<TdxEvent> for EventLog {
    type Error = anyhow::Error;

    fn try_from(event: TdxEvent) -> anyhow::Result<Self> {
        Ok(Self {
            imr: event.imr,
            event_type: event.event_type,
            digest: event.digest.try_into()?,
            event: event.event,
            event_payload: hex::encode(event.event_payload),
        })
    }
}

pub(crate) fn tcb_info(
    info: InfoResponse,
    quote: &[u8],
    event_log: Vec<TdxEvent>,
) -> anyhow::Result<TcbInfo> {
    let report = *Quote::parse(quote)?
        .report
        .as_td10()
        .context("the quote does not carry a TDX report")?;
    let os_image_hash = if info.os_image_hash.is_empty() {
        None
    } else {
        Some(info.os_image_hash.try_into()?)
    };
    Ok(TcbInfo {
        mrtd: report.mr_td.into(),
        rtmr0: report.rt_mr0.into(),
        rtmr1: report.rt_mr1.into(),
        rtmr2: report.rt_mr2.into(),
        rtmr3: report.rt_mr3.into(),
        os_image_hash,
        compose_hash: info.compose_hash.try_into()?,
        device_id: info.device_id.try_into()?,
        app_compose: info.app_compose,
        event_log: event_log
            .into_iter()
            .map(EventLog::try_from)
            .collect::<anyhow::Result<_>>()?,
    })
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use dstack_sdk::dstack_client_v1::AttestResponse;
    use mpc_attestation::attestation::DstackAttestation;
    use serde_json::json;
    use test_utils::attestation::LATEST;

    /// The asset is dstack's capture of a `/v1/Attest` response on TDX hardware.
    #[test]
    fn VersionedAttestation__should_decode_an_event_log_that_replays_to_the_quote_rtmr3() {
        // Given
        let response: AttestResponse =
            serde_json::from_str(include_str!("../assets/tdx-lite-v1-attest.json")).unwrap();

        // When
        let VersionedAttestation {
            platform: PlatformEvidence::Tdx { quote, event_log },
        } = rmp_serde::from_slice(&response.attestation).unwrap();
        let event_log: Vec<_> = event_log
            .into_iter()
            .map(|event| EventLog::try_from(event).unwrap())
            .collect();

        // Then
        let report = *Quote::parse(&quote).unwrap().report.as_td10().unwrap();
        assert_eq!(
            DstackAttestation::verify_event_log_rtmr3(&event_log, report.rt_mr3),
            Ok(())
        );
    }

    #[test]
    fn tcb_info__should_match_the_tcb_info_of_the_v0_guest_api() {
        // Given
        let expected = LATEST.tcb_info();
        let info = serde_json::from_value(json!({
            "app_id": "",
            "instance_id": "",
            "compose_hash": expected.compose_hash,
            "device_id": expected.device_id,
            "os_image_hash": expected.os_image_hash,
            "app_compose": expected.app_compose,
        }))
        .unwrap();
        let event_log = expected
            .event_log
            .iter()
            .map(|event| TdxEvent {
                imr: event.imr,
                event_type: event.event_type,
                digest: event.digest.to_vec(),
                event: event.event.clone(),
                event_payload: hex::decode(&event.event_payload).unwrap(),
            })
            .collect();

        // When
        let tcb_info = tcb_info(info, &LATEST.quote().0, event_log).unwrap();

        // Then
        assert_eq!(tcb_info, expected);
    }
}
