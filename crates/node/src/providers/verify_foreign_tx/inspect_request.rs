use anyhow::{Context, bail};
use foreign_chain_inspector::contract_interface_conversions::ConversionError;
use foreign_chain_inspector::http_client::HttpClient;
use foreign_chain_inspector::inspection_request::InspectionRequest;
use foreign_chain_inspector::{ForeignChainInspector, RpcQuorum, Verdict};
use near_mpc_contract_interface::types as dtos;
use std::fmt::Debug;
use std::hash::Hash;
use std::time::Duration;

use crate::providers::verify_foreign_tx::{ForeignChainInspectors, MeasuredFanOut};

pub(crate) const FOREIGN_CHAIN_INSPECTION_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) async fn inspect_request(
    inspectors: &ForeignChainInspectors<HttpClient>,
    quorum: &RpcQuorum,
    request: &dtos::ForeignChainRpcRequest,
) -> anyhow::Result<Vec<dtos::ExtractedValue>> {
    match request {
        dtos::ForeignChainRpcRequest::Ethereum(request) => {
            extract_values(inspectors.ethereum.as_ref(), "Ethereum", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Solana(request) => {
            extract_values(inspectors.solana.as_ref(), "Solana", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Fogo(request) => {
            extract_values(inspectors.fogo.as_ref(), "Fogo", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Bitcoin(request) => {
            extract_values(inspectors.bitcoin.as_ref(), "bitcoin", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Abstract(request) => {
            extract_values(
                inspectors.abstract_chain.as_ref(),
                "abstract",
                quorum,
                request,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Bnb(request) => {
            extract_values(inspectors.bnb.as_ref(), "BNB", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Base(request) => {
            extract_values(inspectors.base.as_ref(), "Base", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Arbitrum(request) => {
            extract_values(inspectors.arbitrum.as_ref(), "Arbitrum", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::HyperEvm(request) => {
            extract_values(inspectors.hyper_evm.as_ref(), "HyperEVM", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Polygon(request) => {
            extract_values(inspectors.polygon.as_ref(), "Polygon", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Avalanche(request) => {
            extract_values(inspectors.avalanche.as_ref(), "Avalanche", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Adi(request) => {
            extract_values(inspectors.adi.as_ref(), "ADI", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Starknet(request) => {
            extract_values(inspectors.starknet.as_ref(), "Starknet", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Ton(_request) => {
            bail!("ForeignChainRpcRequest::Ton is unsupported")
        }
        dtos::ForeignChainRpcRequest::Aptos(request) => {
            extract_values(inspectors.aptos.as_ref(), "Aptos", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Sui(request) => {
            extract_values(inspectors.sui.as_ref(), "Sui", quorum, request).await
        }
        _ => bail!("unsupported foreign chain request"),
    }
}

async fn extract_values<'request, Inspector, Request>(
    fan_out: Option<&MeasuredFanOut<Inspector>>,
    chain: &str,
    quorum: &RpcQuorum,
    request: &'request Request,
) -> anyhow::Result<Vec<dtos::ExtractedValue>>
where
    Inspector: ForeignChainInspector + Clone + Send + Sync + 'static,
    Inspector::TransactionId: Clone + Send + 'static,
    Inspector::Finality: Clone + Send + 'static,
    Inspector::Extractor: Clone + Send + 'static,
    Inspector::ExtractedValue:
        Into<dtos::ExtractedValue> + Clone + PartialEq + Eq + Hash + Debug + Send + 'static,
    InspectionRequest<Inspector::TransactionId, Inspector::Finality, Inspector::Extractor>:
        TryFrom<&'request Request, Error = ConversionError>,
{
    let fan_out = fan_out.with_context(|| format!("no inspector configured for {chain}"))?;
    let InspectionRequest {
        tx_id,
        finality,
        extractors,
    } = InspectionRequest::try_from(request)?;
    let verdict = fan_out
        .extract_with_quorum(
            quorum,
            FOREIGN_CHAIN_INSPECTION_TIMEOUT,
            tx_id,
            finality,
            extractors,
        )
        .await?;
    Ok(require_extracted(verdict)?
        .into_iter()
        .map(Into::into)
        .collect())
}

fn require_extracted<V>(verdict: Verdict<V>) -> anyhow::Result<Vec<V>> {
    verdict
        .into_extracted()
        .map_err(|failing| anyhow::anyhow!("the transaction failed verification: {failing}"))
}
