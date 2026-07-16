use crate::tracing::LOG_FILE_PREFIX;
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use futures::StreamExt as _;
use serde::Serialize;
use std::time::Duration;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{io, net::TcpListener, sync::Semaphore};
use tokio_util::io::ReaderStream;

const MAX_CONCURRENT_LOG_DOWNLOADS: usize = 5;
const STREAM_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct LogServerState {
    log_dir: PathBuf,
    downloads: Arc<Semaphore>,
}

#[derive(Serialize)]
struct LogFile {
    name: String,
    size: u64,
}

struct LogFileName(String);

impl LogFileName {
    fn parse(name: &str) -> Option<Self> {
        let date = name.strip_prefix(LOG_FILE_PREFIX)?.strip_prefix('.')?;
        let is_date = !date.is_empty() && date.bytes().all(|b| b.is_ascii_digit() || b == b'-');
        is_date.then(|| Self(name.to_owned()))
    }
}

async fn list_logs(State(state): State<LogServerState>) -> Result<Json<Vec<LogFile>>, StatusCode> {
    let mut logs = Vec::new();
    let mut entries = tokio::fs::read_dir(&state.log_dir).await.map_err(|err| {
        tracing::warn!(?err, log_dir = ?state.log_dir, "failed to list log directory");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    while let Some(entry) = entries.next_entry().await.map_err(|err| {
        tracing::warn!(?err, "failed to read entry");
        StatusCode::INTERNAL_SERVER_ERROR
    })? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if LogFileName::parse(&name).is_none()
            || !entry.file_type().await.is_ok_and(|ft| ft.is_file())
        {
            continue;
        }
        let Ok(metadata) = entry.metadata().await else {
            continue; // one unreadable entry shouldn't 500 the whole listing
        };
        logs.push(LogFile {
            name,
            size: metadata.len(),
        });
    }
    logs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Json(logs))
}

async fn fetch_log(
    State(state): State<LogServerState>,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, StatusCode> {
    let name = LogFileName::parse(&name).ok_or(StatusCode::BAD_REQUEST)?;
    let permit = state
        .downloads
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let path = state.log_dir.join(&name.0);

    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(target_os = "linux")]
    open_opts.custom_flags(0o400000);

    let file = open_opts.open(&path).await.map_err(|err| {
        tracing::warn!(?err, name = name.0, "failed to open log file");
        match err.kind() {
            io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    })?;
    let metadata = file
        .metadata()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !metadata.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }

    let reader_stream = ReaderStream::new(file);
    let stream = futures::stream::unfold(Some((reader_stream, permit)), |state| async move {
        let (mut reader_stream, permit) = state?;
        match tokio::time::timeout(STREAM_CHUNK_TIMEOUT, reader_stream.next()).await {
            Ok(Some(Ok(chunk))) => Some((Ok(chunk), Some((reader_stream, permit)))),
            Ok(Some(Err(err))) => Some((Err(err), None)),
            Ok(None) => None,
            Err(_) => {
                tracing::warn!("log download timed out");
                Some((
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "download timed out",
                    )),
                    None,
                ))
            }
        }
    });
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        Body::from_stream(stream),
    ))
}

fn log_router(log_dir: PathBuf) -> Router {
    Router::new()
        .route("/logs", get(list_logs))
        .route("/logs/{name}", get(fetch_log))
        .with_state(LogServerState {
            log_dir,
            downloads: Arc::new(Semaphore::new(MAX_CONCURRENT_LOG_DOWNLOADS)),
        })
}

pub(crate) async fn start_log_server(
    bind_address: SocketAddr,
    log_dir: PathBuf,
) -> Result<(), io::Error> {
    let router = log_router(log_dir);
    let tcp_listener = TcpListener::bind(&bind_address).await?;
    tokio::spawn(async move {
        tracing::info!(?bind_address, "starting log server");
        if let Err(err) = axum::serve(tcp_listener, router).await {
            tracing::error!(?err, "log server failed");
        }
    });
    Ok(())
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::tracing::rolling_appender;
    use mpc_node_config::start::default_max_log_files;
    use rstest::rstest;
    use std::io::Write as _;

    #[test]
    fn log_file_name_parse__should_accept_files_written_by_the_appender() {
        // Given
        let dir = tempfile::tempdir().unwrap();
        let mut appender = rolling_appender(dir.path(), default_max_log_files()).unwrap();
        appender.write_all(b"line\n").unwrap();

        // When
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();

        // Then
        assert!(!names.is_empty());
        assert!(names.iter().all(|name| LogFileName::parse(name).is_some()));
    }

    #[rstest]
    #[case::config_file("mpc-config.toml")]
    #[case::secrets("secrets.json")]
    #[case::bare_prefix("mpc")]
    #[case::empty_date("mpc.")]
    #[case::traversal("mpc.2026-11-28-18/../secrets.json")]
    #[case::dot_dot("mpc...")]
    #[case::backslash("mpc.2026\\..\\x")]
    #[case::encoded_separator("mpc.2026%2f..")]
    fn log_file_name_parse__should_reject_names_the_appender_does_not_write(#[case] name: &str) {
        // Given / When
        let parsed = LogFileName::parse(name);

        // Then
        assert!(parsed.is_none());
    }
}
