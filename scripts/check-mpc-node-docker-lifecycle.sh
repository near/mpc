#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

USE_RUST_LAUNCHER=false
for arg in "$@"; do
  case "$arg" in
  --rust-launcher)
    USE_RUST_LAUNCHER=true
    ;;
  *)
    echo "Unknown parameter: $arg"
    echo "Usage: $0 [--rust-launcher]"
    exit 1
    ;;
  esac
done

: "${NODE_IMAGE_NAME:=mpc-node}"
: "${RUST_LAUNCHER_IMAGE_NAME:=mpc-rust-launcher-nontee}"

print_launcher_logs() {
  docker logs --tail 10 "$RUST_LAUNCHER_IMAGE_NAME" 2>&1
}

if $USE_RUST_LAUNCHER; then
  cd "$REPO_ROOT/deployment/cvm-deployment"
  # Use the locally built image instead of pulling from Docker Hub.
  # This ensures the runtime test uses the same image that was just built. See #2704.
  docker tag mpc-rust-launcher:latest nearone/mpc-launcher:ci-local
  # Create a temporary compose in the same directory (so relative volume mounts work)
  sed 's|nearone/mpc-launcher@sha256:[a-f0-9]*|nearone/mpc-launcher:ci-local|' \
    launcher_docker_compose_nontee.yaml > launcher_docker_compose_nontee_local.yaml
  export RUST_LAUNCHER_IMAGE_NAME
  docker compose -f launcher_docker_compose_nontee_local.yaml up -d
  if ! timeout 300 grep -m1 "MPC launched successfully." \
    <(docker logs -f "$RUST_LAUNCHER_IMAGE_NAME" 2>&1); then
    echo "Rust MPC launcher image did not start properly"
    print_launcher_logs
    exit 1
  fi
  CONTAINER_ID=$(docker ps -aqf "name=^mpc-node$")
else
  # Test container startup - fail if container can't start
  # Start container in background and check status after 60 seconds.
  # The data dir is a volume of its own, so checks of several images can run at once
  CONTAINER_ID=$(docker run -d \
    -v /data \
    -e MPC_HOME_DIR="/data" \
    -e MPC_ACCOUNT_ID=test_image.near \
    -e RUST_BACKTRACE="full" \
    -e RUST_LOG="mpc=debug,info" \
    -e MPC_SECRET_STORE_KEY=BD399143F5B3126098B0EAA023A0E730 \
    -e MPC_P2P_PRIVATE_KEY=ed25519:2WBi5gRyJntYA7dCyddiwNV2yNTdr5uZhrP4WX5GNBL5DSVCSR7ESvcXF2DBfY5oPYhzBmHnguPVSXjr6UCi8h1g \
    -e MPC_ACCOUNT_SK=ed25519:6X3Bnghdf89WjHQfHDFYjW2UeNaNqCQ1AUGxX7zgvbJT4KSoeXzuHEdux6A2jsphTZTmS4SUGQRyYqC2ik3UrMP \
    -e NEAR_BOOT_NODES=ed25519:ERguu7jQuYk8pxNsRC6FdezvNsegBPva1GRGqjmtD7i2@10.10.10.10:24567 \
    -e MPC_CONTRACT_ID=v1.signer_test \
    -e MPC_IMAGE_HASH=5ba283860c0efa3d4c3e08a76a2b77fab4725baad4f48504eac858e04af7fd64 \
    -e MPC_LATEST_ALLOWED_HASH_FILE=/tmp/image-digest.bin \
    -e MPC_BACKUP_ENCRYPTION_KEY_HEX=0000000000000000000000000000000000000000000000000000000000000000 \
    -e MPC_ENV=mainnet "${NODE_IMAGE_NAME}")

fi

if [ -z "$CONTAINER_ID" ]; then
  echo "❌ Failed to start container"
  exit 1
fi

echo "Container started: $CONTAINER_ID"

# Check that the container is still running, and was not restarted in the meantime
WAIT_SECS=60
STARTED_AT=$(docker inspect --format '{{.State.StartedAt}}' "$CONTAINER_ID")
sleep $WAIT_SECS
if [ "$(docker inspect --format '{{.State.Running}} {{.State.StartedAt}}' "$CONTAINER_ID")" != "true $STARTED_AT" ]; then
  docker logs --tail 100 "$CONTAINER_ID" 2>&1
  echo "❌ Container cannot initialize/start properly"
  exit 1
fi

echo "✅ Container started successfully"

if $USE_RUST_LAUNCHER; then
  # The launcher, not Docker, restarts a node that fails
  docker kill "$CONTAINER_ID"
  sleep 20
  if [ "$(docker inspect --format '{{.State.Running}}' "$CONTAINER_ID")" != true ]; then
    print_launcher_logs
    echo "❌ Rust MPC launcher did not restart the failed MPC node"
    exit 1
  fi

  docker compose -f launcher_docker_compose_nontee_local.yaml stop
  if ! timeout 90 docker wait "$CONTAINER_ID" >/dev/null; then
    print_launcher_logs
    echo "❌ Stopping the Rust MPC launcher did not stop the MPC node"
    exit 1
  fi
fi

docker rm -f -v "$CONTAINER_ID"

if $USE_RUST_LAUNCHER; then
  docker compose -f launcher_docker_compose_nontee_local.yaml down -v --rmi local
  rm -f launcher_docker_compose_nontee_local.yaml
fi
