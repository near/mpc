use anyhow::Context;
use mpc_node_config::{LogConfig, LogFormat};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, fmt, registry};

pub(crate) const LOG_FILE_PREFIX: &str = "mpc";

pub(crate) fn log_dir(home_dir: &Path) -> PathBuf {
    home_dir.join("logs")
}

pub(crate) fn rolling_appender(
    log_dir: &Path,
    max_log_files: NonZeroUsize,
) -> anyhow::Result<RollingFileAppender> {
    std::fs::create_dir_all(log_dir)
        .with_context(|| format!("failed to create log directory {}", log_dir.display()))?;
    RollingFileAppender::builder()
        .rotation(Rotation::HOURLY)
        .filename_prefix(LOG_FILE_PREFIX)
        .max_log_files(max_log_files.get())
        .build(log_dir)
        .with_context(|| format!("failed to open log directory {}", log_dir.display()))
}

pub fn init_logging(log_config: &LogConfig, home_dir: &Path) -> anyhow::Result<WorkerGuard> {
    let filter = env_filter(log_config.filter.as_deref())?;
    let appender = rolling_appender(&log_dir(home_dir), log_config.max_log_files)?;
    let (file_writer, guard) = tracing_appender::non_blocking(appender);

    let (stdout_layer, file_layer) = match log_config.format {
        LogFormat::Json => (
            fmt::layer().json().boxed(),
            fmt::layer()
                .json()
                .with_writer(file_writer)
                .with_ansi(false)
                .boxed(),
        ),
        LogFormat::Plain => (
            fmt::layer().boxed(),
            fmt::layer()
                .with_writer(file_writer)
                .with_ansi(false)
                .boxed(),
        ),
    };
    registry()
        .with(filter)
        .with(stdout_layer)
        .with(file_layer)
        .try_init()
        .context("failed to install the tracing subscriber")?;
    Ok(guard)
}

fn env_filter(filter: Option<&str>) -> anyhow::Result<EnvFilter> {
    match filter {
        Some(f) => {
            let filter =
                EnvFilter::try_new(f).with_context(|| format!("invalid log filter: {f}"))?;
            Ok(filter)
        }
        None => EnvFilter::builder()
            .with_default_directive(LevelFilter::ERROR.into())
            .from_env()
            .context("invalid filter"),
    }
}
