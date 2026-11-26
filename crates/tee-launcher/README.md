# TEE Launcher (Rust)

Secure launcher for initializing and attesting a Docker-based MPC node inside a TEE-enabled environment (e.g., Intel TDX via dstack).

This is the production launcher.

## What it does

1. Loads a TOML configuration file from `/tapp/user_config`
2. Selects an approved manifest digest (from on-disk approved list, override, or default)
3. Pulls the image directly by manifest digest (`docker pull <image>@sha256:<digest>`)
4. In TEE mode: extends RTMR3 with the manifest digest by running the guest's `dstack-util extend`
   (dstack 0.6 removed `EmitEvent`)
5. Writes the MPC node config to a shared volume
6. Launches the MPC container via `docker compose up -d --force-recreate`, so every launch
   starts a new container. In TEE mode the container runs as a non-root user on a read-only
   root filesystem

## CLI Arguments

All arguments are read from environment variables (set via docker-compose `environment`):

| Variable | Required | Description |
|----------|----------|-------------|
| `PLATFORM` | Yes | `TEE` or `NONTEE` |
| `DOCKER_CONTENT_TRUST` | Yes | Must be `1` |
| `DEFAULT_IMAGE_DIGEST` | Yes | Fallback `sha256:...` digest when the approved-hashes file is absent |
| `MPC_CONTRACT_ID` | Yes | Account id of the MPC contract the node serves |
| `NEAR_GENESIS_HASH` | Yes | Genesis hash of the chain the MPC contract runs on |

## Configuration (TOML)

The launcher reads its configuration from `/tapp/user_config` as a TOML file.

```toml
[launcher_config]
image_reference = "nearone/mpc-node"
# Optional: force selection of a specific digest (must be in approved list)
# mpc_hash_override = "sha256:abcd..."
port_mappings = [
  { host = 11780, container = 11780 },
  { host = 2200, container = 2200 },
]

# MPC node configuration. The launcher passes these fields through and adds
# `tee`, `home_dir`, `node.indexer.mpc_contract_id`,
# `node.indexer.genesis_hash` and, on mainnet and testnet, `chain_id` in the
# `near_init` section if there is one, rejecting a config that sets any of them
# to a different value, that sets a `near_init` download URL, that sets
# `near_init.download_config` on any other chain, or whose `near_init` is not a
# table. The result is re-serialized to TOML and written to
# /mnt/shared/mpc-config.toml, on a volume shared with the MPC container, for
# the MPC binary to consume via `start-with-config-file`.
[mpc_node_config]
# ... any fields the MPC node expects
```

### `[launcher_config]`

| Field | Required | Description |
|-------|----------|-------------|
| `image_reference` | Yes | Docker image reference. A tag can be included to identify the configured version (e.g., `"nearone/mpc-node:testnet-release"`), but the manifest digest determines the actual image pulled. Include registry prefix for non-Docker Hub registries. |
| `mpc_hash_override` | No | Force a specific `sha256:` digest (must appear in approved list) |
| `port_mappings` | Yes | Port mappings forwarded to the MPC container (`{ host, container }` pairs) |

### `[mpc_node_config]`

Arbitrary TOML table passed through to the MPC node. The launcher adds the `tee` section, `home_dir`, `node.indexer.mpc_contract_id`, `node.indexer.genesis_hash` and, when the config has a `near_init` section and the genesis hash is that of mainnet or testnet, `near_init.chain_id`, then writes the result to `/mnt/shared/mpc-config.toml`, which the container reads on startup. A user config that sets any of them to a different value is rejected, and so is one that sets `near_init.download_config_url`, `near_init.download_genesis_url` or `near_init.download_genesis_records_url`, that sets `near_init.download_config` when the genesis hash is neither mainnet's nor testnet's, or whose `near_init` is not a table.

## Supported Registries

The launcher pulls images using `docker pull <image>@sha256:<digest>`. Any registry that Docker supports works out of the box. Set the `image_reference` field to include the registry prefix:

| Registry | Example `image_reference` |
|----------|----------------|
| Docker Hub | `nearone/mpc-node` |
| GitHub Container Registry | `ghcr.io/myorg/mpc-node` |
| Google Artifact Registry | `us-docker.pkg.dev/my-project/my-repo/mpc-node` |
| Amazon ECR Public | `public.ecr.aws/myalias/mpc-node` |
| Azure Container Registry | `myregistry.azurecr.io/mpc-node` |
| Self-hosted (Harbor, etc.) | `registry.example.com/myproject/mpc-node` |

### Notes

- The launcher uses `docker pull` which supports both public and private registries. For private registries, configure Docker credentials on the host (e.g., via `docker login` or credential helpers).
- A tag can be included in the `image_reference` field (e.g., `nearone/mpc-node:testnet-release`) to identify the configured version. The manifest digest from the approved hashes file determines the actual image pulled — Docker ignores the tag when a digest is present.

## Image Hash Selection

Priority order:
1. If the approved hashes file (`/mnt/shared/image-digest.bin`) exists and `mpc_hash_override` is set: use the override (must be in the approved list)
2. If the approved hashes file exists: use the newest approved hash (first in list)
3. If the file is absent: fall back to `DEFAULT_IMAGE_DIGEST`

## File Locations

| Path | Description |
|------|-------------|
| `/tapp/user_config` | TOML configuration file |
| `/mnt/shared/image-digest.bin` | JSON file with approved image hashes (written by the MPC node) |
| `/mnt/shared/mpc-config.toml` | MPC node config (written by the launcher) |
| `/var/run/dstack.sock` | dstack unix socket (TEE mode only) |
| `/usr/local/bin/dstack-util` | The guest's `dstack-util`, mounted from `/usr/bin/dstack-util` (TEE mode, dstack 0.6+) |
| `/run/log/dstack/` | dstack runtime event log, written by `dstack-util extend` (TEE mode, dstack 0.6+) |
| `/sys/devices/virtual/misc/tdx_guest/`, `/dev/tdx_guest` | TDX guest interface `dstack-util extend` uses to extend RTMR3 (TEE mode, dstack 0.6+) |

`dstack-util` comes from the guest OS but runs against the launcher image's glibc (both Debian
trixie today); re-check this when bumping the dstack guest OS.

## Building

```bash
cargo build -p tee-launcher --profile=reproducible
```

## Testing

```bash
# Unit tests
cargo nextest run --cargo-profile=test-release -p tee-launcher

# Integration tests (requires network access and Docker Hub)
cargo nextest run --cargo-profile=test-release -p tee-launcher --features external-services-tests
```
