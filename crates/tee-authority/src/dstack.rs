use anyhow::Context as _;
use dcap_qvl::quote::Quote;
use dstack_sdk::dstack_client_v1::InfoResponse;
use mpc_attestation::{EventLog, TcbInfo};
use serde::Deserialize;

/// dstack's attestation as its v1 `Attest` encodes it (MessagePack), reduced to the TDX evidence.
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
    use serde_json::json;
    use sha2::{Digest as _, Sha384};
    use test_utils::attestation::LATEST;

    /// The asset is dstack's capture of a `/v1/Attest` response on TDX hardware.
    #[test]
    fn VersionedAttestation__should_decode_a_v1_attest_response() {
        // Given
        let response: AttestResponse =
            serde_json::from_str(include_str!("../assets/tdx-lite-v1-attest.json")).unwrap();

        // When
        let VersionedAttestation {
            platform: PlatformEvidence::Tdx { quote, event_log },
        } = rmp_serde::from_slice(&response.attestation).unwrap();

        // Then
        let replayed_rtmr3 = event_log
            .iter()
            .filter(|event| event.imr == 3)
            .fold([0; 48], |rtmr3, event| {
                Sha384::digest([&rtmr3[..], &event.digest].concat()).into()
            });
        let report = *Quote::parse(&quote).unwrap().report.as_td10().unwrap();
        assert_eq!(replayed_rtmr3, report.rt_mr3);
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
        let tcb_info = tcb_info(info, &Vec::from(LATEST.quote()), event_log).unwrap();

        // Then
        assert_eq!(format!("{tcb_info:?}"), format!("{expected:?}"));
    }
}
