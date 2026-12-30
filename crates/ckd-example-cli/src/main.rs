use ckd_example_cli::{ckd, cli};
use clap::Parser as _;

fn main() {
    let args = cli::Args::parse();
    ckd::run(args).unwrap();
}
