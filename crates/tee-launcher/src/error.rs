#[derive(thiserror::Error, Debug)]
pub enum LauncherError {
    #[error("failed to run dstack-util: {0}")]
    DstackUtilSpawn(std::io::Error),

    #[error("dstack-util extend failed ({}): {}", .0.status, String::from_utf8_lossy(&.0.stderr))]
    DstackUtilExtendFailed(std::process::Output),

    #[error("MPC_HASH_OVERRIDE invalid: {0}")]
    InvalidHashOverride(String),

    #[error("Invalid image name (must contain only [a-zA-Z0-9/_.-]): {0}")]
    InvalidImageName(String),

    #[error("failed to run docker: {0}")]
    DockerSpawn(std::io::Error),

    #[error("docker {args} failed ({}): {}", output.status, String::from_utf8_lossy(&output.stderr))]
    DockerFailed {
        args: String,
        output: std::process::Output,
    },

    #[error("Failed to read {path}: {source}")]
    FileRead {
        path: String,
        source: std::io::Error,
    },

    #[error("Failed to write {path}: {source}")]
    FileWrite {
        path: String,
        source: std::io::Error,
    },

    #[error("Failed to create temp file: {0}")]
    TempFileCreate(std::io::Error),

    #[error("Failed to parse {path}: {source}")]
    JsonParse {
        path: String,
        source: serde_json::Error,
    },

    #[error("Failed to parse {path}: {source}")]
    TomlParse {
        path: String,
        source: toml::de::Error,
    },

    #[error(
        "User config sets reserved key [{0}] to a value other than the launcher's; remove it from mpc_node_config"
    )]
    ReservedConfigKey(String),

    #[error("Image pull failed: {0}")]
    ImageDigestValidationFailed(#[from] ImageDigestValidationFailed),
}

#[derive(thiserror::Error, Debug)]
pub enum ImageDigestValidationFailed {
    #[error("docker pull failed for {reference}: {detail}")]
    DockerPullFailed { reference: String, detail: String },
}
