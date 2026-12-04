use std::collections::BTreeSet;
use std::fmt::Debug;
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::time::Duration;

use near_mpc_contract_interface::types::ProviderId;

use crate::{
    FanOut, ForeignChainInspectionError, ForeignChainInspector, ProviderAnswer, RpcQuorum,
    TimeProviderCall, Verdict,
};

/// Outcome of a transaction inspection when responding providers agree and reach [`RpcQuorum`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConclusiveOutcome {
    /// The transaction is final and produces the expected values.
    Verified,
    /// The transaction did not produce the expected values at the requested finality. A later
    /// inspection can still return [`Self::Verified`].
    Negative,
}

/// Reason an inspection did not reach a [`ConclusiveOutcome`]. The transaction state remains
/// unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inconclusive {
    /// Responding providers returned conflicting [`ConclusiveOutcome`]s.
    ProvidersDisagree,
    /// Fewer than [`RpcQuorum::required`] whitelisted providers agreed on a [`ConclusiveOutcome`].
    SubQuorum {
        agreeing: usize,
        required: NonZeroUsize,
    },
}

impl<Inspector, Recorder> FanOut<Inspector, Recorder>
where
    Inspector: ForeignChainInspector + Clone + Send + Sync + 'static,
    Inspector::TransactionId: Clone + Send + 'static,
    Inspector::Finality: Clone + Send + 'static,
    Inspector::Extractor: Clone + Send + 'static,
    Inspector::ExtractedValue: Send + 'static + Clone + PartialEq + Eq + Hash + Debug,
    Recorder: TimeProviderCall + Clone + 'static,
{
    /// Queries every provider like [`FanOut::extract_with_quorum`], but compares
    /// [`ConclusiveOutcome`]s instead of [`Verdict`]s.
    ///
    /// Extracted values equal to `expected_values` produce [`ConclusiveOutcome::Verified`]. Any
    /// other [`Verdict`], [`ForeignChainInspectionError::NotFinalized`], or
    /// [`ForeignChainInspectionError::NotEnoughBlockConfirmations`] produces
    /// [`ConclusiveOutcome::Negative`]. This method ignores other errors, such as timeouts,
    /// rejected calls, and malformed responses.
    pub async fn inspect_outcome(
        &self,
        quorum: &RpcQuorum,
        timeout: Duration,
        tx_id: Inspector::TransactionId,
        finality: Inspector::Finality,
        extractors: Vec<Inspector::Extractor>,
        expected_values: &[Inspector::ExtractedValue],
    ) -> Result<ConclusiveOutcome, Inconclusive> {
        let answers = self
            .query_every_provider(timeout, tx_id, finality, extractors)
            .await;
        judge_outcomes(&answers, expected_values, quorum)
    }
}

fn judge_outcomes<Value: PartialEq + Debug>(
    answers: &[ProviderAnswer<Value>],
    expected_values: &[Value],
    quorum: &RpcQuorum,
) -> Result<ConclusiveOutcome, Inconclusive> {
    let outcomes: Vec<(&ProviderId, ConclusiveOutcome)> = answers
        .iter()
        .filter_map(|ProviderAnswer { provider, answer }| {
            provider_outcome(answer, expected_values)
                .inspect(|outcome| {
                    // Omit extracted values because they have no size cap.
                    let reason = answer
                        .as_ref()
                        .map_or_else(ToString::to_string, ToString::to_string);
                    tracing::info!(%provider, ?outcome, %reason, "fan-out: provider outcome")
                })
                .inspect_err(|error| crate::log_provider_error(provider, error))
                .ok()
                .map(|outcome| (provider, outcome))
        })
        .collect();

    let agreed = outcomes.first().map(|(_, outcome)| *outcome);
    if outcomes.iter().any(|(_, outcome)| Some(*outcome) != agreed) {
        tracing::warn!(
            ?outcomes,
            "fan-out: providers returned conflicting outcomes"
        );
        return Err(Inconclusive::ProvidersDisagree);
    }

    let whitelisted_agreeing = outcomes
        .iter()
        .map(|(provider, _)| *provider)
        .filter(|provider| quorum.whitelisted.contains(*provider))
        .collect::<BTreeSet<_>>()
        .len();
    match agreed {
        Some(outcome) if whitelisted_agreeing >= quorum.required.get() => {
            tracing::info!(
                ?outcome,
                whitelisted_agreeing,
                required = quorum.required,
                "fan-out: outcome reached quorum",
            );
            Ok(outcome)
        }
        _ => {
            tracing::warn!(
                whitelisted_agreeing,
                required = quorum.required,
                ?agreed,
                "fan-out: outcome did not reach quorum",
            );
            Err(Inconclusive::SubQuorum {
                agreeing: whitelisted_agreeing,
                required: quorum.required,
            })
        }
    }
}

fn provider_outcome<'answer, Value: PartialEq>(
    answer: &'answer Result<Verdict<Value>, ForeignChainInspectionError>,
    expected_values: &[Value],
) -> Result<ConclusiveOutcome, &'answer ForeignChainInspectionError> {
    match answer {
        Ok(Verdict::Extracted(values)) if values.as_slice() == expected_values => {
            Ok(ConclusiveOutcome::Verified)
        }
        Ok(
            Verdict::Extracted(_)
            | Verdict::TransactionFailed
            | Verdict::TransactionNotFound
            | Verdict::NonCanonicalBlock { .. }
            | Verdict::LogIndexOutOfBounds
            | Verdict::AccountNotFound,
        )
        | Err(
            ForeignChainInspectionError::NotFinalized
            | ForeignChainInspectionError::NotEnoughBlockConfirmations { .. },
        ) => Ok(ConclusiveOutcome::Negative),
        // A single provider never returns InspectorResponseMismatch or SubQuorum. Listing them keeps
        // the match exhaustive.
        Err(
            error @ (ForeignChainInspectionError::RpcRequestFailed(_)
            | ForeignChainInspectionError::Timeout
            | ForeignChainInspectionError::RpcRequestRejected(_)
            | ForeignChainInspectionError::MalformedRpcResponse(_)
            | ForeignChainInspectionError::InconsistentRpcResponse { .. }
            | ForeignChainInspectionError::LogNotBoundToReceipt { .. }
            | ForeignChainInspectionError::InspectorResponseMismatch
            | ForeignChainInspectionError::SubQuorum { .. }),
        ) => Err(error),
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::{BlockConfirmations, HexBytes};
    use rstest::rstest;
    use tracing_test::traced_test;

    const EXPECTED_VALUES: [u8; 2] = [1, 2];

    fn answer(
        provider: usize,
        result: Result<Verdict<u8>, ForeignChainInspectionError>,
    ) -> ProviderAnswer<u8> {
        ProviderAnswer {
            provider: provider_id(provider),
            answer: result,
        }
    }

    fn provider_id(index: usize) -> ProviderId {
        ProviderId(format!("provider-{index}"))
    }

    fn quorum(required: usize, whitelisted: &[usize]) -> RpcQuorum {
        RpcQuorum {
            required: NonZeroUsize::new(required).unwrap(),
            whitelisted: whitelisted
                .iter()
                .map(|&index| provider_id(index))
                .collect(),
        }
    }

    fn expected() -> Result<Verdict<u8>, ForeignChainInspectionError> {
        Ok(Verdict::Extracted(EXPECTED_VALUES.to_vec()))
    }

    fn other_values() -> Result<Verdict<u8>, ForeignChainInspectionError> {
        Ok(Verdict::Extracted(vec![1, 3]))
    }

    fn non_canonical() -> Result<Verdict<u8>, ForeignChainInspectionError> {
        Ok(Verdict::NonCanonicalBlock {
            block_number: 1,
            receipt_hash: HexBytes(vec![1]),
            canonical_hash: HexBytes(vec![2]),
        })
    }

    fn not_enough_confirmations() -> Result<Verdict<u8>, ForeignChainInspectionError> {
        Err(ForeignChainInspectionError::NotEnoughBlockConfirmations {
            expected: BlockConfirmations::from(6),
            got: BlockConfirmations::from(1),
        })
    }

    fn timeout() -> Result<Verdict<u8>, ForeignChainInspectionError> {
        Err(ForeignChainInspectionError::Timeout)
    }

    #[rstest]
    #[case::equal_values(expected(), Ok(ConclusiveOutcome::Verified))]
    #[case::other_values(other_values(), Ok(ConclusiveOutcome::Negative))]
    #[case::fewer_values(Ok(Verdict::Extracted(vec![1])), Ok(ConclusiveOutcome::Negative))]
    #[case::values_in_another_order(
        Ok(Verdict::Extracted(vec![2, 1])),
        Ok(ConclusiveOutcome::Negative)
    )]
    #[case::transaction_failed(Ok(Verdict::TransactionFailed), Ok(ConclusiveOutcome::Negative))]
    #[case::transaction_not_found(
        Ok(Verdict::TransactionNotFound),
        Ok(ConclusiveOutcome::Negative)
    )]
    #[case::log_index_out_of_bounds(
        Ok(Verdict::LogIndexOutOfBounds),
        Ok(ConclusiveOutcome::Negative)
    )]
    #[case::account_not_found(Ok(Verdict::AccountNotFound), Ok(ConclusiveOutcome::Negative))]
    #[case::non_canonical_block(non_canonical(), Ok(ConclusiveOutcome::Negative))]
    #[case::not_finalized(
        Err(ForeignChainInspectionError::NotFinalized),
        Ok(ConclusiveOutcome::Negative)
    )]
    #[case::not_enough_block_confirmations(
        not_enough_confirmations(),
        Ok(ConclusiveOutcome::Negative)
    )]
    #[case::rpc_request_failed(
        Err(ForeignChainInspectionError::RpcRequestFailed("down".to_string())),
        Err(())
    )]
    #[case::timeout(timeout(), Err(()))]
    #[case::rpc_request_rejected(
        Err(ForeignChainInspectionError::RpcRequestRejected("HTTP status 401".to_string())),
        Err(())
    )]
    #[case::malformed_rpc_response(
        Err(ForeignChainInspectionError::MalformedRpcResponse("garbage".to_string())),
        Err(())
    )]
    #[case::inconsistent_rpc_response(
        Err(ForeignChainInspectionError::InconsistentRpcResponse {
            requested_hash: HexBytes(vec![1]),
            returned_hash: HexBytes(vec![2]),
        }),
        Err(())
    )]
    #[case::inspector_response_mismatch(
        Err(ForeignChainInspectionError::InspectorResponseMismatch),
        Err(())
    )]
    #[case::sub_quorum(
        Err(ForeignChainInspectionError::SubQuorum {
            agreeing: 1,
            required: NonZeroUsize::MIN,
        }),
        Err(())
    )]
    #[case::log_not_bound_to_receipt(
        Err(ForeignChainInspectionError::LogNotBoundToReceipt {
            log_index: 0,
            log_transaction_hash: HexBytes(vec![1]),
            log_block_hash: HexBytes(vec![2]),
            log_block_number: 3,
            receipt_transaction_hash: HexBytes(vec![4]),
            receipt_block_hash: HexBytes(vec![5]),
            receipt_block_number: 6,
        }),
        Err(())
    )]
    fn provider_outcome__should_classify_answer_into_outcome_or_error(
        #[case] answer: Result<Verdict<u8>, ForeignChainInspectionError>,
        #[case] expected: Result<ConclusiveOutcome, ()>,
    ) {
        // When
        let outcome = provider_outcome(&answer, &EXPECTED_VALUES);

        // Then
        assert_eq!(outcome.map_err(|_| ()), expected);
    }

    #[rstest]
    #[case::failed_and_not_found(vec![
        Ok(Verdict::TransactionFailed),
        Ok(Verdict::TransactionNotFound),
    ])]
    #[case::other_values_and_not_finalized(vec![
        other_values(),
        Err(ForeignChainInspectionError::NotFinalized),
    ])]
    #[case::different_other_values(vec![other_values(), Ok(Verdict::Extracted(vec![9]))])]
    #[case::non_canonical_and_too_few_confirmations(vec![
        non_canonical(),
        not_enough_confirmations(),
    ])]
    fn judge_outcomes__should_agree_when_reasons_differ(
        #[case] results: Vec<Result<Verdict<u8>, ForeignChainInspectionError>>,
    ) {
        // Given
        let answers: Vec<ProviderAnswer<u8>> = results
            .into_iter()
            .enumerate()
            .map(|(provider, result)| answer(provider, result))
            .collect();

        // When
        let outcome = judge_outcomes(&answers, &EXPECTED_VALUES, &quorum(2, &[0, 1]));

        // Then
        assert_eq!(outcome, Ok(ConclusiveOutcome::Negative));
    }

    #[test]
    #[traced_test]
    fn judge_outcomes__should_log_provider_outcome_reasons_without_values() {
        // Given
        let answers = vec![
            answer(0, Ok(Verdict::TransactionNotFound)),
            answer(1, Ok(Verdict::Extracted(vec![7, 9]))),
        ];

        // When
        let outcome = judge_outcomes(&answers, &EXPECTED_VALUES, &quorum(2, &[0, 1]));

        // Then
        assert_eq!(outcome, Ok(ConclusiveOutcome::Negative));
        assert!(logs_contain("reason=the transaction was not found"));
        assert!(logs_contain("reason=extracted 2 values"));
        assert!(!logs_contain("[7, 9]"));
    }

    #[rstest]
    #[case::verified(expected(), ConclusiveOutcome::Verified)]
    #[case::negative(Ok(Verdict::TransactionNotFound), ConclusiveOutcome::Negative)]
    fn judge_outcomes__should_ignore_provider_errors(
        #[case] found: Result<Verdict<u8>, ForeignChainInspectionError>,
        #[case] expected_outcome: ConclusiveOutcome,
    ) {
        // Given
        let answers = vec![
            answer(0, found),
            answer(
                1,
                Err(ForeignChainInspectionError::RpcRequestRejected(
                    "HTTP status 401".to_string(),
                )),
            ),
            answer(2, timeout()),
        ];

        // When
        let outcome = judge_outcomes(&answers, &EXPECTED_VALUES, &quorum(1, &[0, 1, 2]));

        // Then
        assert_eq!(outcome, Ok(expected_outcome));
    }

    #[rstest]
    #[case::negative_against_verified(Ok(Verdict::TransactionNotFound))]
    #[case::other_values_against_verified(other_values())]
    fn judge_outcomes__should_be_inconclusive_when_a_non_whitelisted_provider_disagrees(
        #[case] non_whitelisted: Result<Verdict<u8>, ForeignChainInspectionError>,
    ) {
        // Given
        let answers = vec![
            answer(0, expected()),
            answer(1, expected()),
            answer(2, non_whitelisted),
        ];

        // When
        let outcome = judge_outcomes(&answers, &EXPECTED_VALUES, &quorum(2, &[0, 1]));

        // Then
        assert_eq!(outcome, Err(Inconclusive::ProvidersDisagree));
    }

    #[rstest]
    #[case::whitelisted_provider_fails(vec![answer(0, expected()), answer(1, timeout())], 1)]
    #[case::agreeing_provider_outside_the_whitelist_does_not_count(
        vec![answer(0, expected()), answer(1, timeout()), answer(2, expected())],
        1,
    )]
    #[case::duplicate_provider_counts_once(vec![answer(0, expected()), answer(0, expected())], 1)]
    #[case::every_provider_fails(vec![answer(0, timeout()), answer(1, timeout())], 0)]
    #[case::no_provider_answers(vec![], 0)]
    fn judge_outcomes__should_be_inconclusive_below_quorum(
        #[case] answers: Vec<ProviderAnswer<u8>>,
        #[case] expected_agreeing: usize,
    ) {
        // Given
        let required_quorum = quorum(2, &[0, 1]);

        // When
        let outcome = judge_outcomes(&answers, &EXPECTED_VALUES, &required_quorum);

        // Then
        assert_eq!(
            outcome,
            Err(Inconclusive::SubQuorum {
                agreeing: expected_agreeing,
                required: required_quorum.required,
            })
        );
    }
}
