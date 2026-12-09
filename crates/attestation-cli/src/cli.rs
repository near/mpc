use std::path::PathBuf;
use std::sync::LazyLock;

use clap::{ArgGroup, Args, Parser, Subcommand};
use dcap_qvl::collateral::TcbEvaluationDataSet;
use mpc_primitives::hash::NodeImageHash;

use crate::built_info;

static VERSION: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{} (commit {}) ({})",
        built_info::PKG_VERSION,
        built_info::GIT_COMMIT_HASH_SHORT.unwrap_or("unknown"),
        built_info::RUSTC_VERSION,
    )
});

#[derive(Parser)]
#[command(name = "attestation-cli")]
#[command(about = "Standalone verification tool for MPC node TEE attestations")]
#[command(version = VERSION.as_str())]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Verify a node's attestation the way the MPC contract does.
    Verify(VerifyArgs),

    /// Report where a node's platform stands against Intel's TCB requirements.
    TcbStatus(TcbStatusArgs),
}

#[derive(Args)]
pub struct TcbStatusArgs {
    #[command(flatten)]
    pub source: Source,

    /// Evaluate only this Intel TCB evaluation data set: `standard`, `early`, or
    /// a set number. Left out, `standard`, `early` and every set between them
    /// are evaluated.
    #[arg(
        long = "evaluation-data-set",
        value_name = "SET",
        value_parser = parse_evaluation_data_set
    )]
    pub evaluation_data_set: Option<TcbEvaluationDataSet>,

    /// Evaluate collateral validity as of this UNIX timestamp instead of now.
    /// Intel serves only current collateral, so this makes the served row
    /// readable for a saved quote whose snapshot has expired; the Intel rows and
    /// the exit code stay present-day verdicts and are not meaningful with it set.
    #[arg(long = "as-of")]
    pub as_of: Option<u64>,
}

/// Where to read the node's `/public_data` payload from.
#[derive(Args)]
#[command(group(ArgGroup::new("source").required(true)))]
pub struct Source {
    /// Fetch attestation data from a node's /public_data HTTP endpoint
    #[arg(long, group = "source")]
    pub url: Option<url::Url>,

    /// Read attestation data from a saved JSON file (same format as /public_data response)
    #[arg(long, group = "source")]
    pub file: Option<PathBuf>,
}

#[derive(Args)]
pub struct VerifyArgs {
    #[command(flatten)]
    pub source: Source,

    /// Allowed MPC Docker image hash (hex-encoded SHA256, repeatable)
    #[arg(long = "allowed-image-hash", required = true)]
    pub allowed_image_hashes: Vec<NodeImageHash>,

    /// Path to the launcher docker-compose YAML file (SHA256 is computed by the CLI)
    #[arg(long = "launcher-compose-file")]
    pub launcher_compose_file: PathBuf,

    /// Path to expected TCB measurements JSON file. If not provided, accepts the compiled-in
    /// measurements of any production OS image. The contract and node check against the
    /// measurements voted in on chain instead.
    #[arg(long = "expected-measurements")]
    pub expected_measurements: Option<PathBuf>,
}

fn parse_evaluation_data_set(set: &str) -> Result<TcbEvaluationDataSet, String> {
    match set {
        "standard" => Ok(TcbEvaluationDataSet::Standard),
        "early" => Ok(TcbEvaluationDataSet::Early),
        number => number
            .parse()
            .map(TcbEvaluationDataSet::Number)
            .map_err(|err| format!("expected `standard`, `early` or a set number: {err}")),
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case::standard("standard", TcbEvaluationDataSet::Standard)]
    #[case::early("early", TcbEvaluationDataSet::Early)]
    #[case::number("21", TcbEvaluationDataSet::Number(21))]
    fn parse_evaluation_data_set__should_accept_a_tier_or_a_set_number(
        #[case] set: &str,
        #[case] expected: TcbEvaluationDataSet,
    ) {
        // When
        let parsed = parse_evaluation_data_set(set);

        // Then
        assert_eq!(parsed, Ok(expected));
    }

    #[rstest]
    #[case::unknown_tier("latest")]
    #[case::capitalized_tier("Early")]
    #[case::negative_number("-1")]
    fn parse_evaluation_data_set__should_reject_anything_else(#[case] set: &str) {
        // When
        let parsed = parse_evaluation_data_set(set);

        // Then
        assert_eq!(
            parsed,
            Err(
                "expected `standard`, `early` or a set number: invalid digit found in string"
                    .to_owned()
            )
        );
    }
}
