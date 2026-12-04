use std::fmt::Debug;
use std::hash::Hash;

use foreign_chain_inspector::abstract_chain::inspector::AbstractExtractor;
use foreign_chain_inspector::adi::inspector::AdiExtractor;
use foreign_chain_inspector::aptos::inspector::{AptosExtractor, AptosFinality};
use foreign_chain_inspector::arbitrum::inspector::ArbitrumExtractor;
use foreign_chain_inspector::avalanche::inspector::AvalancheExtractor;
use foreign_chain_inspector::base::inspector::BaseExtractor;
use foreign_chain_inspector::bitcoin::inspector::BitcoinExtractor;
use foreign_chain_inspector::bnb::inspector::BnbExtractor;
use foreign_chain_inspector::contract_interface_conversions::ConversionError;
use foreign_chain_inspector::ethereum::inspector::EthereumExtractor;
use foreign_chain_inspector::http_client::HttpClient;
use foreign_chain_inspector::hyperevm::inspector::HyperEvmExtractor;
use foreign_chain_inspector::polygon::inspector::PolygonExtractor;
use foreign_chain_inspector::starknet::inspector::{StarknetExtractor, StarknetFinality};
use foreign_chain_inspector::sui::inspector::{SuiExtractor, SuiFinality};
use foreign_chain_inspector::svm::inspector::{SvmChain, SvmExtractor, SvmFinality, SvmInspector};
use foreign_chain_inspector::{EthereumFinality, ForeignChainInspector, RpcQuorum, Verdict};
use near_mpc_contract_interface::types as dtos;
use std::time::Duration;

use crate::providers::verify_foreign_tx::{ForeignChainInspectors, MeasuredFanOut};

pub(crate) const FOREIGN_CHAIN_INSPECTION_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) trait InspectWithFanOut {
    type Output;
    type Error: From<NoInspector> + From<ConversionError>;

    async fn inspect<Inspector: InspectInFanOut>(
        self,
        fan_out: &MeasuredFanOut<Inspector>,
        quorum: &RpcQuorum,
        tx_id: Inspector::TransactionId,
        finality: Inspector::Finality,
        extractors: Vec<Inspector::Extractor>,
    ) -> Result<Self::Output, Self::Error>;
}

/// Bounds every chain inspector must satisfy.
pub(crate) trait InspectInFanOut:
    ForeignChainInspector<
        TransactionId: Clone + Send + 'static,
        Finality: Clone + Send + 'static,
        Extractor: Clone + Send + 'static,
        ExtractedValue: Clone
                            + Eq
                            + Hash
                            + Debug
                            + Send
                            + 'static
                            + Into<dtos::ExtractedValue>
                            + TryFrom<dtos::ExtractedValue, Error = ConversionError>,
    > + Clone
    + Send
    + Sync
    + 'static
{
}

impl<Inspector> InspectInFanOut for Inspector where
    Inspector: ForeignChainInspector<
            TransactionId: Clone + Send + 'static,
            Finality: Clone + Send + 'static,
            Extractor: Clone + Send + 'static,
            ExtractedValue: Clone
                                + Eq
                                + Hash
                                + Debug
                                + Send
                                + 'static
                                + Into<dtos::ExtractedValue>
                                + TryFrom<dtos::ExtractedValue, Error = ConversionError>,
        > + Clone
        + Send
        + Sync
        + 'static
{
}

pub(crate) struct ExtractValues;

impl InspectWithFanOut for ExtractValues {
    type Output = Vec<dtos::ExtractedValue>;
    type Error = anyhow::Error;

    async fn inspect<Inspector: InspectInFanOut>(
        self,
        fan_out: &MeasuredFanOut<Inspector>,
        quorum: &RpcQuorum,
        tx_id: Inspector::TransactionId,
        finality: Inspector::Finality,
        extractors: Vec<Inspector::Extractor>,
    ) -> anyhow::Result<Vec<dtos::ExtractedValue>> {
        let values = require_extracted(
            fan_out
                .extract_with_quorum(
                    quorum,
                    FOREIGN_CHAIN_INSPECTION_TIMEOUT,
                    tx_id,
                    finality,
                    extractors,
                )
                .await?,
        )?;
        Ok(values.into_iter().map(Into::into).collect())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("no inspector configured for {0:?}")]
pub(crate) struct NoInspector(dtos::ForeignChain);

pub(crate) async fn inspect_request<Inspection: InspectWithFanOut>(
    inspectors: &ForeignChainInspectors<HttpClient>,
    quorum: &RpcQuorum,
    request: &dtos::ForeignChainRpcRequest,
    inspection: Inspection,
) -> Result<Inspection::Output, Inspection::Error> {
    let chain = request.chain();
    match request {
        dtos::ForeignChainRpcRequest::Ethereum(request) => {
            let inspector = inspectors.ethereum.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<EthereumExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Solana(request) => {
            let inspector = inspectors.solana.as_ref().ok_or(NoInspector(chain))?;
            execute_svm_request(inspector, quorum, request, inspection).await
        }
        dtos::ForeignChainRpcRequest::Fogo(request) => {
            let inspector = inspectors.fogo.as_ref().ok_or(NoInspector(chain))?;
            execute_svm_request(inspector, quorum, request, inspection).await
        }
        dtos::ForeignChainRpcRequest::Bitcoin(request) => {
            let inspector = inspectors.bitcoin.as_ref().ok_or(NoInspector(chain))?;
            let transaction_id = request.tx_id.0.into();
            let block_confirmations = request.confirmations.0.into();
            let extractors: Vec<BitcoinExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(
                    inspector,
                    quorum,
                    transaction_id,
                    block_confirmations,
                    extractors,
                )
                .await
        }
        dtos::ForeignChainRpcRequest::Abstract(request) => {
            let inspector = inspectors
                .abstract_chain
                .as_ref()
                .ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<AbstractExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Bnb(request) => {
            let inspector = inspectors.bnb.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<BnbExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Base(request) => {
            let inspector = inspectors.base.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<BaseExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Arbitrum(request) => {
            let inspector = inspectors.arbitrum.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<ArbitrumExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::HyperEvm(request) => {
            let inspector = inspectors.hyper_evm.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<HyperEvmExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Polygon(request) => {
            let inspector = inspectors.polygon.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<PolygonExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Avalanche(request) => {
            let inspector = inspectors.avalanche.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<AvalancheExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Adi(request) => {
            let inspector = inspectors.adi.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.into();
            let finality: EthereumFinality = request.finality.clone().try_into()?;
            let extractors: Vec<AdiExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;
            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Starknet(request) => {
            let inspector = inspectors.starknet.as_ref().ok_or(NoInspector(chain))?;

            let transaction_id = request.tx_id.0.0.into();
            let finality: StarknetFinality = request.finality.clone().try_into()?;
            let extractors: Vec<StarknetExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;

            inspection
                .inspect(inspector, quorum, transaction_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Ton(_) => Err(NoInspector(chain).into()),
        dtos::ForeignChainRpcRequest::Aptos(request) => {
            let inspector = inspectors.aptos.as_ref().ok_or(NoInspector(chain))?;

            let tx_id = request.tx_id.0.into();
            let finality: AptosFinality = request.finality.clone().try_into()?;
            let extractors: Vec<AptosExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;

            inspection
                .inspect(inspector, quorum, tx_id, finality, extractors)
                .await
        }
        dtos::ForeignChainRpcRequest::Sui(request) => {
            let inspector = inspectors.sui.as_ref().ok_or(NoInspector(chain))?;

            let tx_id = request.tx_id.0.into();
            let finality: SuiFinality = request.finality.clone().try_into()?;
            let extractors: Vec<SuiExtractor> = request
                .extractors
                .iter()
                .cloned()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?;

            inspection
                .inspect(inspector, quorum, tx_id, finality, extractors)
                .await
        }
        _ => Err(NoInspector(chain).into()),
    }
}

async fn execute_svm_request<Chain, Inspection: InspectWithFanOut>(
    inspector: &MeasuredFanOut<SvmInspector<HttpClient, Chain>>,
    quorum: &RpcQuorum,
    request: &dtos::SvmRpcRequest,
    inspection: Inspection,
) -> Result<Inspection::Output, Inspection::Error>
where
    Chain: SvmChain + Clone + Send + Sync + 'static,
{
    let tx_id = request.tx_id.0.into();
    let finality: SvmFinality = request.finality.clone().try_into()?;
    let extractors: Vec<SvmExtractor> = request
        .extractors
        .iter()
        .cloned()
        .map(TryInto::try_into)
        .collect::<Result<_, _>>()?;

    inspection
        .inspect(inspector, quorum, tx_id, finality, extractors)
        .await
}

fn require_extracted<V>(verdict: Verdict<V>) -> anyhow::Result<Vec<V>> {
    verdict
        .into_extracted()
        .map_err(|failing| anyhow::anyhow!("the transaction failed verification: {failing}"))
}

#[cfg(test)]
#[expect(non_snake_case)]
pub(crate) mod tests;
