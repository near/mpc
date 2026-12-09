use foreign_chain_inspector::contract_interface_conversions::ConversionError;
use foreign_chain_inspector::http_client::HttpClient;
use foreign_chain_inspector::inspection_request::InspectionRequest;
use foreign_chain_inspector::{ForeignChainInspector, RpcQuorum, Verdict};
use near_mpc_contract_interface::types as dtos;
use std::fmt::Debug;
use std::hash::Hash;
use std::time::Duration;

use crate::providers::verify_foreign_tx::{ForeignChainInspectors, MeasuredFanOut};

#[cfg(test)]
pub(crate) mod chain_fixtures;

pub(crate) const FOREIGN_CHAIN_INSPECTION_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) trait InspectWithFanOut {
    type Output;
    type Error: From<NoInspector> + From<ConversionError>;

    async fn inspect<Inspector: InspectInFanOut>(
        self,
        fan_out: &MeasuredFanOut<Inspector>,
        quorum: &RpcQuorum,
        request: InspectionRequest<
            Inspector::TransactionId,
            Inspector::Finality,
            Inspector::Extractor,
        >,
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
        InspectionRequest {
            tx_id,
            finality,
            extractors,
        }: InspectionRequest<
            Inspector::TransactionId,
            Inspector::Finality,
            Inspector::Extractor,
        >,
    ) -> anyhow::Result<Vec<dtos::ExtractedValue>> {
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
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum NoInspector {
    #[error("no inspector configured for {chain}")]
    NotConfigured { chain: &'static str },
    #[error("ForeignChainRpcRequest::Ton is unsupported")]
    Ton,
    #[error("unsupported foreign chain request")]
    UnsupportedChain,
}

pub(crate) async fn inspect_request<Inspection: InspectWithFanOut>(
    inspectors: &ForeignChainInspectors<HttpClient>,
    quorum: &RpcQuorum,
    request: &dtos::ForeignChainRpcRequest,
    inspection: Inspection,
) -> Result<Inspection::Output, Inspection::Error> {
    match request {
        dtos::ForeignChainRpcRequest::Ethereum(request) => {
            inspect_with_fan_out(
                inspectors.ethereum.as_ref(),
                "Ethereum",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Solana(request) => {
            inspect_with_fan_out(
                inspectors.solana.as_ref(),
                "Solana",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Fogo(request) => {
            inspect_with_fan_out(
                inspectors.fogo.as_ref(),
                "Fogo",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Bitcoin(request) => {
            inspect_with_fan_out(
                inspectors.bitcoin.as_ref(),
                "bitcoin",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Abstract(request) => {
            inspect_with_fan_out(
                inspectors.abstract_chain.as_ref(),
                "abstract",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Bnb(request) => {
            inspect_with_fan_out(inspectors.bnb.as_ref(), "BNB", quorum, request, inspection).await
        }
        dtos::ForeignChainRpcRequest::Base(request) => {
            inspect_with_fan_out(
                inspectors.base.as_ref(),
                "Base",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Arbitrum(request) => {
            inspect_with_fan_out(
                inspectors.arbitrum.as_ref(),
                "Arbitrum",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::HyperEvm(request) => {
            inspect_with_fan_out(
                inspectors.hyper_evm.as_ref(),
                "HyperEVM",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Polygon(request) => {
            inspect_with_fan_out(
                inspectors.polygon.as_ref(),
                "Polygon",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Avalanche(request) => {
            inspect_with_fan_out(
                inspectors.avalanche.as_ref(),
                "Avalanche",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Adi(request) => {
            inspect_with_fan_out(inspectors.adi.as_ref(), "ADI", quorum, request, inspection).await
        }
        dtos::ForeignChainRpcRequest::Starknet(request) => {
            inspect_with_fan_out(
                inspectors.starknet.as_ref(),
                "Starknet",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Ton(_) => Err(NoInspector::Ton.into()),
        dtos::ForeignChainRpcRequest::Aptos(request) => {
            inspect_with_fan_out(
                inspectors.aptos.as_ref(),
                "Aptos",
                quorum,
                request,
                inspection,
            )
            .await
        }
        dtos::ForeignChainRpcRequest::Sui(request) => {
            inspect_with_fan_out(inspectors.sui.as_ref(), "Sui", quorum, request, inspection).await
        }
        _ => Err(NoInspector::UnsupportedChain.into()),
    }
}

async fn inspect_with_fan_out<'request, Inspector, Request, Inspection>(
    fan_out: Option<&MeasuredFanOut<Inspector>>,
    chain: &'static str,
    quorum: &RpcQuorum,
    request: &'request Request,
    inspection: Inspection,
) -> Result<Inspection::Output, Inspection::Error>
where
    Inspector: InspectInFanOut,
    Inspection: InspectWithFanOut,
    InspectionRequest<Inspector::TransactionId, Inspector::Finality, Inspector::Extractor>:
        TryFrom<&'request Request, Error = ConversionError>,
{
    let fan_out = fan_out.ok_or(NoInspector::NotConfigured { chain })?;
    let request = InspectionRequest::try_from(request)?;
    inspection.inspect(fan_out, quorum, request).await
}

fn require_extracted<V>(verdict: Verdict<V>) -> anyhow::Result<Vec<V>> {
    verdict
        .into_extracted()
        .map_err(|failing| anyhow::anyhow!("the transaction failed verification: {failing}"))
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::providers::verify_foreign_tx;
    use dtos::ForeignChain::*;
    use dtos::ForeignChainRpcRequest as Request;
    use mpc_node_config::ForeignChainsConfig as Config;
    use rstest::rstest;
    use std::collections::BTreeSet;
    use std::num::NonZeroUsize;

    fn any_quorum() -> RpcQuorum {
        RpcQuorum {
            required: NonZeroUsize::MIN,
            whitelisted: BTreeSet::new(),
        }
    }

    /// Converts the expected values to the chain's own type and back, without any RPC call.
    struct RoundTripExpectedValues<'values>(&'values [dtos::ExtractedValue]);

    impl InspectWithFanOut for RoundTripExpectedValues<'_> {
        type Output = Vec<dtos::ExtractedValue>;
        type Error = anyhow::Error;

        async fn inspect<Inspector: InspectInFanOut>(
            self,
            _: &MeasuredFanOut<Inspector>,
            _: &RpcQuorum,
            _: InspectionRequest<
                Inspector::TransactionId,
                Inspector::Finality,
                Inspector::Extractor,
            >,
        ) -> anyhow::Result<Vec<dtos::ExtractedValue>> {
            let values = self
                .0
                .iter()
                .cloned()
                .map(Inspector::ExtractedValue::try_from)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(values.into_iter().map(Into::into).collect())
        }
    }

    fn evm() -> dtos::EvmRpcRequest {
        dtos::EvmRpcRequest {
            tx_id: dtos::EvmTxId([0; 32]),
            extractors: [].into(),
            finality: dtos::EvmFinality::Finalized,
        }
    }

    fn svm() -> dtos::SvmRpcRequest {
        dtos::SvmRpcRequest {
            tx_id: dtos::SvmTxId([0; 64]),
            finality: dtos::SvmFinality::Finalized,
            extractors: [].into(),
        }
    }

    fn starknet() -> dtos::StarknetRpcRequest {
        dtos::StarknetRpcRequest {
            tx_id: dtos::StarknetTxId(dtos::StarknetFelt([0; 32])),
            finality: dtos::StarknetFinality::AcceptedOnL1,
            extractors: [].into(),
        }
    }

    fn aptos() -> dtos::AptosRpcRequest {
        dtos::AptosRpcRequest {
            tx_id: dtos::AptosTxId([0; 32]),
            finality: dtos::AptosFinality::Committed,
            extractors: [].into(),
        }
    }

    fn sui() -> dtos::SuiRpcRequest {
        dtos::SuiRpcRequest {
            tx_id: dtos::SuiTxId([0; 32]),
            finality: dtos::SuiFinality::Checkpointed,
            extractors: [].into(),
        }
    }

    #[rstest]
    #[case::ethereum(Request::Ethereum(evm()), |c: &mut Config| c.ethereum = None, "Ethereum")]
    #[case::abstract_chain(
        Request::Abstract(evm()),
        |c: &mut Config| c.abstract_chain = None,
        "abstract"
    )]
    #[case::bnb(Request::Bnb(evm()), |c: &mut Config| c.bnb = None, "BNB")]
    #[case::base(Request::Base(evm()), |c: &mut Config| c.base = None, "Base")]
    #[case::arbitrum(Request::Arbitrum(evm()), |c: &mut Config| c.arbitrum = None, "Arbitrum")]
    #[case::hyper_evm(Request::HyperEvm(evm()), |c: &mut Config| c.hyper_evm = None, "HyperEVM")]
    #[case::polygon(Request::Polygon(evm()), |c: &mut Config| c.polygon = None, "Polygon")]
    #[case::avalanche(Request::Avalanche(evm()), |c: &mut Config| c.avalanche = None, "Avalanche")]
    #[case::adi(Request::Adi(evm()), |c: &mut Config| c.adi = None, "ADI")]
    #[case::solana(Request::Solana(svm()), |c: &mut Config| c.solana = None, "Solana")]
    #[case::fogo(Request::Fogo(svm()), |c: &mut Config| c.fogo = None, "Fogo")]
    #[case::starknet(Request::Starknet(starknet()), |c: &mut Config| c.starknet = None, "Starknet")]
    #[case::aptos(Request::Aptos(aptos()), |c: &mut Config| c.aptos = None, "Aptos")]
    #[case::sui(Request::Sui(sui()), |c: &mut Config| c.sui = None, "Sui")]
    #[tokio::test]
    async fn inspect_request__should_name_the_chain_when_only_its_inspector_is_missing(
        #[case] request: Request,
        #[case] remove_inspector: fn(&mut Config),
        #[case] chain: &str,
    ) {
        // Given
        let mut config = verify_foreign_tx::tests::every_chain_config();
        remove_inspector(&mut config);
        let inspectors = ForeignChainInspectors::build(&config).unwrap();
        let quorum = RpcQuorum {
            required: NonZeroUsize::MIN,
            whitelisted: BTreeSet::new(),
        };

        // When
        let error = inspect_request(&inspectors, &quorum, &request, ExtractValues)
            .await
            .unwrap_err();

        // Then
        assert_eq!(
            error.to_string(),
            format!("no inspector configured for {chain}")
        );
    }

    #[rstest]
    #[case::ethereum(
        Config {
            ethereum: verify_foreign_tx::tests::chain_config(Ethereum),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Ethereum),
        chain_fixtures::evm_values()
    )]
    #[case::abstract_chain(
        Config {
            abstract_chain: verify_foreign_tx::tests::chain_config(Abstract),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Abstract),
        chain_fixtures::evm_values()
    )]
    #[case::bnb(
        Config {
            bnb: verify_foreign_tx::tests::chain_config(Bnb),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Bnb),
        chain_fixtures::evm_values()
    )]
    #[case::base(
        Config {
            base: verify_foreign_tx::tests::chain_config(Base),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Base),
        chain_fixtures::evm_values()
    )]
    #[case::arbitrum(
        Config {
            arbitrum: verify_foreign_tx::tests::chain_config(Arbitrum),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Arbitrum),
        chain_fixtures::evm_values()
    )]
    #[case::polygon(
        Config {
            polygon: verify_foreign_tx::tests::chain_config(Polygon),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Polygon),
        chain_fixtures::evm_values()
    )]
    #[case::hyper_evm(
        Config {
            hyper_evm: verify_foreign_tx::tests::chain_config(HyperEvm),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::HyperEvm),
        chain_fixtures::evm_values()
    )]
    #[case::avalanche(
        Config {
            avalanche: verify_foreign_tx::tests::chain_config(Avalanche),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Avalanche),
        chain_fixtures::evm_values()
    )]
    #[case::adi(
        Config {
            adi: verify_foreign_tx::tests::chain_config(Adi),
            ..Default::default()
        },
        chain_fixtures::evm_request(dtos::ForeignChainRpcRequest::Adi),
        chain_fixtures::evm_values()
    )]
    #[case::starknet(
        Config {
            starknet: verify_foreign_tx::tests::chain_config(Starknet),
            ..Default::default()
        },
        chain_fixtures::starknet_request(),
        chain_fixtures::starknet_values()
    )]
    #[case::aptos(
        Config {
            aptos: verify_foreign_tx::tests::chain_config(Aptos),
            ..Default::default()
        },
        chain_fixtures::aptos_request(),
        chain_fixtures::aptos_values()
    )]
    #[case::sui(
        Config {
            sui: verify_foreign_tx::tests::chain_config(Sui),
            ..Default::default()
        },
        chain_fixtures::sui_request(),
        chain_fixtures::sui_values()
    )]
    #[case::solana(
        Config {
            solana: verify_foreign_tx::tests::chain_config(Solana),
            ..Default::default()
        },
        chain_fixtures::svm_request(dtos::ForeignChainRpcRequest::Solana),
        chain_fixtures::svm_values()
    )]
    #[case::fogo(
        Config {
            fogo: verify_foreign_tx::tests::chain_config(Fogo),
            ..Default::default()
        },
        chain_fixtures::svm_request(dtos::ForeignChainRpcRequest::Fogo),
        chain_fixtures::svm_values()
    )]
    #[tokio::test]
    async fn inspect_request__should_convert_the_expected_values_of_every_chain_one_to_one(
        #[case] only_the_request_chain: Config,
        #[case] request: dtos::ForeignChainRpcRequest,
        #[case] expected_values: Vec<dtos::ExtractedValue>,
    ) {
        // Given
        let inspectors = ForeignChainInspectors::build(&only_the_request_chain).unwrap();

        // When
        let round_trip = inspect_request(
            &inspectors,
            &any_quorum(),
            &request,
            RoundTripExpectedValues(&expected_values),
        )
        .await;

        // Then
        assert_eq!(round_trip.unwrap(), expected_values);
    }

    #[tokio::test]
    async fn inspect_request__should_report_a_ton_request_as_unsupported() {
        // Given
        let inspectors =
            ForeignChainInspectors::build(&verify_foreign_tx::tests::every_chain_config()).unwrap();

        // When
        let outcome = inspect_request(
            &inspectors,
            &any_quorum(),
            &chain_fixtures::ton_request(),
            ExtractValues,
        )
        .await;

        // Then
        assert_eq!(
            outcome.unwrap_err().to_string(),
            "ForeignChainRpcRequest::Ton is unsupported"
        );
    }
}
