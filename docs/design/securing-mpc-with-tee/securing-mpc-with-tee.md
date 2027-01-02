# Integrate TEE into MPC network

# Introduction and Background

This document describes the high level design for integrating a Trusted Execution Environment (TEE) into the existing Multi-Party Computation (MPC) network. For the generic TEE lifecycle patterns (attestation, governance, upgrade) shared across all TEE services, see [TEE Lifecycle](../tee-lifecycle.md).

## Multi-Party Computation (MPC)

NEAR's Multi-Party Computation (MPC) network enables secure, decentralized key management and cryptographic operations without relying on a single trusted party. By distributing trust across independent participants, the MPC network removes single points of failure and strengthens both security and resilience.

For additional information about the MPC network see [Chain-signatures](https://docs.near.org/chain-abstraction/chain-signatures).

## **T**rusted **E**xecution **E**nvironment (TEE)

A **t**rusted **e**xecution **e**nvironment (TEE) is an environment isolated from the host operating system. A TEE provides security guarantees about confidentiality and integrity of the code and memory executed inside it.

## Benefits of TEEs in MPC

The security guarantees provided by TEEs are attractive to the MPC network for two reasons:

1. They help enforce **backward secrecy**. Since TEEs can guarantee that former nodes never gain lasting possession of plain text secret-shares, collusion attacks after departure become infeasible.
2. They allow to _relax the threat models_ (e.g. honest-but-curious instead of malicious adversaries). This allows the adoption of significantly more efficient MPC protocols.

Our primary goal is to ensure that every MPC node runs inside a TEE—specifically Intel TDX in the current phase. Running nodes within TEEs enhances network security by providing strong assurances of both integrity and confidentiality.

# System Design

## High-Level System Components

The MPC network is composed of the following key components:

![](attachments/system_overview.png " =611x573")

### External Clients

- Application/Users with a NEAR account
- Send signature requests to the MPC Signer contract.

### MPC Signer Contract

- Maintains a record of all participants in the MPC network.
- Provides on-chain synchronization for MPC nodes, ensuring consistency across the network.
- Acts as the coordination layer between external clients and MPC nodes.

### MPC Nodes

- Execute the MPC algorithm to collectively generate cryptographic signatures.
- Submit generated signatures back to the blockchain via the contract.
- Operate in a decentralized manner to enhance security and resilience.

## TEE Design Overview

This is a more detailed component view of the MPC solution, covering both on-chain and off-chain elements, and focusing on the MPC node and how it is secured using **Intel TDX**.

![](attachments/system_design_dtx.png)

### MPC Signer Contract (On-Chain)

- Maintains the list of approved MPC Docker image hashes.
- Enforces TDX remote attestation for MPC nodes.
- Exposes existing MPC methods for network operation.

### Participants (On-Chain)

- Authorized members of the network.
- Approve and vote on new MPC Docker image hashes.
- Handle governance responsibilities (e.g., voting participants in or out).

### TDX Server

- A Confidential Virtual Machine (CVM) host running on **Intel TDX-capable hardware**.
- Provides hardware-enforced isolation between the TDX VM (running the MPC node stack) and the untrusted host environment.
- Generates **measurement registers (MRTD, RTMRs)** that reflect the loaded software stack.
- Produces **attestation quotes** that can be verified remotely by the MPC Signer Contract and Participants.
- Ensures confidentiality and integrity of both data and code running inside the CVM.
- More Details can be found here [Intel TDX](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/overview.html)

### Dstack

- Acts as the runtime TDX orchestrator for the CVM.
- Abstracts and orchestrates many of the TDX interfaces.
- Performs initial **RTMR measurements**.
- Manages encryption and decryption of the filesystem.
- Starts the Launcher.
- Provides **quote generation APIs** and external logs.
- More details can be found here: [Dstack](https://github.com/Dstack-TEE/dstack).

### Gramine Key Provider

- Generates a sealing key for encrypting the TDX VM filesystem.
- Derives the encryption key from TDX VM measurements (including the Launcher compose file, but excluding the MPC node hash).
- Ensures secrets at rest remain protected.
- More details can be found here: [Gramine Key Provider](https://github.com/MoeMahhouk/gramine-sealing-key-provider).

### Launcher

- Verifies the MPC Docker image hash against an approved hash value.
- Measures the verified hash into **RTMR3**.
- Starts the MPC node container.

### MPC Node

- Executes MPC operations.
- Synchronizes the approved MPC Docker image hash with the on-chain contract state.
- Produces remote attestation quotes for the contract, the operator and the other MPC nodes.

#### Node Behavior

##### Participant Set Management

A node must only participate in the MPC protocol if it is in the set of active participants of the current running or resharing epoch. The TLS key of a node acts as a unique identifier for this purpose _(implemented in [#1032](https://github.com/near/mpc/pull/1032/files#diff-c54adafe6cebf73c37af97ce573a28c60593be635aa568ec93e912b8f286aa83R181))_.

##### Connection Management

Due to limitations of the current implementation, nodes need to drop and re-establish all connections whenever there is a change in the participant set. Before the migration feature was added, this was only possible when the epoch ID changed, which happened only during a protocol state change.

Now, nodes are able to recognize and re-establish connections when the participant set changes without an epoch incrementing. This enables node migrations without requiring a full resharing process _(implemented in [#1061](https://github.com/near/mpc/pull/1061) and [#1032](https://github.com/near/mpc/pull/1032))_.

##### Migration Handling

When a node is removed from the participant set during a migration process, all remaining nodes must remove any triples and pre-signatures that involve the removed node _(implemented in [#1032](https://github.com/near/mpc/pull/1032))_.

#### Web Endpoints

The MPC node exposes web endpoints over which the backup service can submit requests. These endpoints require mutual TLS authentication using the published P2P keys.

The exposed endpoints are:

- **GET /get_keyshares** - Returns the encrypted keyshares if a valid backup service is registered in the contract for the node's account and the contract has confirmed the node as that account's active node.
- **PUT /set_keyshares** - Accepts encrypted keyshares from the backup service to restore a recovering node.

### Operators

- Manage the CVM and the MPC nodes.

> **Note:** In this MPC solution, _Participants_ also act as _Operators_.

## **Launcher** Pattern

We are using modified version of the **Launcher Pattern** described below in order to allow secure upgrades of the MPC node. See also [TEE Lifecycle: Boot](../tee-lifecycle.md#boot) for the generalized description.

![](attachments/system_design_dtx_with_steps.png)

1. **Participants → MPC Signer Contract**

   - Participants approve a new MPC Docker image hash.

2. **Operator**

   - Starts the CVM.

3. **Dstack → Gramine Key Provider**

   - Retrieves the decryption key.
   - The key is derived from the Launcher's docker-compose measurements.

4. **Dstack**

   - Decrypts the drive.
   - Pulls the Launcher from DockerHub.
   - Extends **RTMR3** with the Launcher's measurements.
   - Starts the Launcher.

5. **Launcher**

   - If an MPC image hash exists on disk, it uses that hash.
   - Otherwise, it falls back to a hard-coded initial MPC hash:
     - Pulls the MPC Docker image.
     - Verifies the MPC Docker image hash against the initial hash.
     - Measures the hash into **RTMR3**.
     - Starts the MPC container.

6. **MPC Node → MPC Signer Contract**

   - Checks if the MPC node is running the latest approved version on-chain.
   - If not, it pulls the latest hash from the MPC Signer Contract and saves it to disk.
   - (Note: The CVM disk is encrypted with the key retrieved in step 3).
   - In this case, the **Operator** must restart the CVM, causing steps 2–6 to be re-run.

7. **MPC Node → MPC Signer Contract**
   - Registers its remote attestation information on-chain.

# High Level Flows

In this section, a more detailed description of the main flows is provided:

- MPC Node Boot flow - Describes the boot sequence from the MPC Node's perspective.
- Voting for a new MPC node hash - describes the flow for voting for a new MPC docker image hash on the contract, and the effects on the MPC node.
- Adding a new participant - describes the flow to add a new participant on the contract, including remote attestation from the node.

## MPC boot flow

```mermaid
sequenceDiagram
    title MPC Boot Flow

    participant operator
    participant dstack
    participant launcher
    participant MPC_NODE
    participant contract

    operator ->> dstack: Start the CVM
    dstack ->> dstack: Boot CVM, extend RTMR3 with docker_compose,\nstart the launcher
    launcher ->> launcher: Retrieve MPC_NODE code (local image or DockerHub)
    launcher ->> launcher: Verify hash against approved MPC_NODE hash\n(from Allowed Hash file or DEFAULT_IMAGE_DIGEST)
    launcher ->> launcher: Extend RTMR3 with MPC_NODE hash
    launcher ->> launcher: Start MPC_NODE in separate container

    MPC_NODE ->> contract: Verify if running MPC_NODE hash is approved
    alt Approved
        MPC_NODE ->> contract: Send quote + measurements + signing key
    else Not approved
        MPC_NODE ->> contract: Request latest MPC_NODE hash
        contract ->> MPC_NODE: Return MPC_NODE hash
        MPC_NODE ->> MPC_NODE: Store hash in Allowed Hash file on disk
    end

```

### MPC Boot Flow (Step-by-Step)

1. **Operator → Dstack**: The operator starts the CVM.
2. **Dstack**: Boots the CVM, extends RTMR3 with the `docker_compose`, and starts the Launcher container.
3. **Launcher**: Retrieves the MPC node code (either from a local image or DockerHub) and verifies its hash against the approved MPC node hash:
   - If the "Allowed hash" encrypted file exists on disk, use it.
   - Otherwise, fall back to the `DEFAULT_IMAGE_DIGEST` in the `docker_compose`.
4. **Launcher**: Extends RTMR3 with the verified MPC node hash.
5. **Launcher**: Starts the MPC node in a separate container.
6. **MPC Node → Contract**: Verifies whether the running MPC node hash matches the approved version recorded in the contract.
   - **If approved:**
     - The MPC node sends its attestation Information(Quote+reportData, collateral, TCBinfo), and signing key to the contract.
   - **If not approved:**
     - The MPC node requests the latest approved MPC node hash from the contract.
     - The contract returns the approved hash.
     - The MPC node stores this hash value in the encrypted "Allowed hash" file on disk.
     - The **Operator** will need to restart the CVM (so it can be updated).

## Voting for a new MPC node hash

```mermaid
sequenceDiagram
    title Voting for New MPC_NODE Hash

    participant operator
    participant MPC_NODE
    participant contract

    operator ->> contract: Vote for a new MPC_NODE (Docker image) hash

    alt Not enough votes
        contract ->> contract: Increment vote counter (+1)
    else Enough votes
        contract ->> contract: Update Allowed_MPC_NODE list
        contract ->> contract: Update contract state to use new binary
        contract ->> contract: Start timer for all nodes to switch to new MPC_NODE
    end

    MPC_NODE ->> MPC_NODE: Detect update required\nWrite new hash from contract to disk\n(see node boot flow)
    operator ->> operator: Restart CVM (see node boot flow)

    alt Node sends updated attestation within time window
        contract ->> contract: Validate and update attestation info
    else Node fails to update
        contract ->> contract: Remove Node\n(only if threshold is maintained)
    end
```

### Voting for a New MPC Node Hash (Step-by-Step)

1. **Operator → Contract**: The operator votes for a new MPC node Docker image hash.
2. **Contract**:

   - If there are **not enough votes yet**, increment the vote counter by +1.
   - If there **are enough votes** (threshold reached):

     1. Update the `Allowed_MPC_NODE` list with the new hash.
     2. Update the contract state to require this new hash.
     3. Start a timer for all nodes to upgrade to the new MPC node version.

3. **MPC Node**: Detects it must be updated. It then pulls and writes the new hash from the contract to disk (as described in the _Node Boot Flow_).
4. **Operator**: Restarts the CVM (see _Node Boot Flow_ for details).
5. **MPC Node → Contract**:
   - If the node sends an updated remote attestation **within the required time period**, the contract validates and updates the node's attestation info.
   - Otherwise, if the node does not comply, the contract stops accepting signature requests until the node attests again or a vote removes it from the participant set (see [Participants with invalid attestation](#participants-with-invalid-attestation)).

## Adding a New Participant

```mermaid
sequenceDiagram
    title Add a New Participant

    participant operator
    participant MPC_NODE
    participant contract
    participant current_operators

    operator ->> MPC_NODE: Start CVM
    MPC_NODE ->> operator: Node boots and is ready

    operator ->> MPC_NODE: Get TLS public key + node account public key
    operator ->> operator: Add node account public key to account as access key
    operator ->> MPC_NODE: Wait for node to sync
    MPC_NODE ->> operator: Signal sync complete
    operator ->> operator: Restart CVM if needed (see MPC boot flow)

    MPC_NODE ->> contract: Submit remote attestation

    opt If MPC_NODE fails to submit remote attestation
        operator ->> MPC_NODE: Retrieve quote, event log, and collateral
        operator ->> contract: Submit remote attestation on node's behalf
    end

    loop Until a threshold of current participants voted
        current_operators ->> contract: Call "vote_new_parameters"
    end

```

### Adding a New Participant (Step-by-Step)

1. **Operator ↔ MPC Node**: Start the CVM and waits for the MPC node to boot.
2. **Operator → MPC Node**: Retrieve the TLS public key and the node account public key.
3. **Operator**: Adds the node account public key to their operator account as an access key.
4. **Operator ↔ MPC Node**: Wait for the node to fully sync. If needed, restart the CVM (see _MPC Boot Flow_).
5. **MPC Node → Contract**: Submits its remote attestation.
6. **(Optional – if the MPC Node fails to submit remote attestation):**
   - Operator ↔ MPC Node: Collects the quote, event log, and collateral from the node.
   - Operator → Contract: Submits the remote attestation on behalf of the node.
7. **Loop (until a threshold of current participants voted for the same proposal):**
   - Current operators → Contract: Call `vote_new_parameters` to update the active participant set. The new operator cannot vote.

# Design Details

This section is intended for readers who want to **deep dive into the technical design choices** of the MPC solution.
It expands on the high-level architecture by covering specific implementation details such as key handling,
smart contract APIs, MPC node behavior, attestation generation and verification, and upgrade mechanisms.

## Smart Contract

This section describes the API and functionality with respect to TEE.

### Smart Contract APIs

- New methods: Voting on the whitelisted docker images, retrieving whitelisted hashes, submitting participant (attestation) info, and removing participants with invalid/stale attestation.
- Existing vote_new_parameters API: keep the same interface , but voting will also include a verification of the remote attestation information of each node.

```rust
pub struct Contract {

    /// (Prospective) Participants can submit their tee participant information through this
    /// endpoint.
    pub fn submit_participant_info(
           &mut self,
           #[serializer(borsh)] proposed_participant_attestation: Attestation,
           #[serializer(borsh)] tls_public_key: PublicKey,
       ) -> Result<(), Error>

    /// Propose a new set of parameters (participants and threshold) for the MPC network.
    /// If a threshold number of votes are reached on the exact same proposal, this will transition
    /// the contract into the Resharing state.
    ///
    /// The epoch_id must be equal to 1 plus the current epoch ID (if Running) or prospective epoch
    /// ID (if Resharing). Otherwise the vote is ignored. This is to prevent late transactions from
    /// accidentally voting on outdated proposals.
    pub fn vote_new_parameters(
           &mut self,
           prospective_epoch_id: EpochId,
           proposal: GovernanceThresholdParameters,
       ) -> Result<(), Error>

    ///If the vote threshold is reached and the new Docker image hash
    ///   is allowed by the TEE's RTMR3 measurement, the proposed hash is added
    ///   to the whitelist of approved MPC Docker images.
    pub fn vote_mpc_node_manifest_digest(&mut self, mpc_node_manifest_digest: NodeImageHash) -> Result<(), Error>

    ///Returns all whitelisted Docker image hashes that have been approved
    ///     by the DAO and verified by the TEE.
    pub fn allowed_docker_image_hashes(&self) -> Vec<AllowedMpcDockerImageHash>

    /// Verifies whether every current participant has an accepted TEE state and returns the
    /// result. While one does not, the contract stops accepting new signature requests or
    /// responses, unless `Config::enforce_attested_connections` is set. No participant is
    /// removed: requests resume once every participant has an accepted TEE state again, or once a
    /// vote replaces the participant set.
    pub fn verify_tee(&mut self) -> Result<bool, Error>
}
```

_Note_: submit_participant_info must be called by the node itself - the quote's report_data binds hash(tls_public_key, account_public_key) to env::signer_account_pk(), so a submission signed by any other key fails verification. The node's function-call access key attaches no deposit; storing a new entry instead consumes an attestation-storage grant prepaid for the node's account by whoever onboards it, and a re-attestation consumes none. See `docs/design/operator-prepaid-attestation-storage.md`.

## MPC Node changes:

- Generate sign key (TLS p2p key) and account key by the node.
- Export public keys via <ip>/public_data HTTP endpoint
- Export remote attestation information via the same endpoint.
- Send remote attestation to the contract (via submit_participant_info)
  - On each boot (after state sync is completed)
  - Every hour.
- Show an attestation to each MPC node it connects to, and check the other node's ([metrics](../../guide/node-operator-metrics.md#evidence-between-nodes))
- Call verify_tee every 2 days - in order to trigger a re-validation of attestation information on the contract.
- Monitor contract state - and if a new MPC docker image hash was voted successfully, pull that image and store on disk (so that the Launcher will use it for next boot)

### Secret key Handling

The MPC node has two key pairs to protect on disk:

- Account key

- P2P TLS Key

In contrast to the pre-TEE design, where those keys were generated by the operator, in the TEE base design, both keys will be generated inside the CVM.

The private key never leaves the CVM. While the public key can be exported from the CVM via an HTTP endpoint <IP>/public_data

The Operator will then register the node's account key as an additional **function-call access key** on the node's NEAR account, scoped to the MPC signer contract (`--contract-account-id`) with an `unlimited` allowance and an **empty method-names list**. An empty list grants the key access to **all** methods on the MPC contract, while keeping it unable to transfer funds or call any other contract.

We grant access to all contract methods rather than an explicit allow-list because the set of methods a node must call changes across releases (for example, `register_foreign_chains_config` was added for foreign-chain support). A hand-maintained list silently drifts out of date, after which the node fails — with no obvious error — on any newly added method the key was never granted. See the operator guide ([running-an-mpc-node-in-tdx-external-guide.md](../../guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md#updating-an-existing-key-to-allow-all-methods)) for the exact `near` CLI commands, and for rotating an existing restricted key (access-key permissions are immutable in NEAR, so the key must be deleted and re-added).

> **⚠️ Security tradeoff:** Allowing all methods widens the *in-contract* blast
> radius — a compromised node key can now call **any** contract method,
> not just the previously allow-listed set. It still
> cannot transfer funds or call any other contract. We accept this because the
> key never leaves the CVM, so it is only exposed if the TEE is broken or the
> node has a code-execution exploit.

Node-only contract APIs (`respond`, `respond_ckd`, `respond_verify_foreign_tx`, the key-event calls, `register_foreign_chains_config`) reject the operator key: the contract requires the signer key to be the attested node account key.

At each start, the node also generates a boot key, which exists only in memory. When it shows another MPC node its attestation, it signs their connection with that key. This shows the other node that the attested code itself is at the other end, not just someone who holds the TLS key.

## Remote Attestation

This section covers both sides of the **remote attestation process** in the MPC solution:

1. **Attestation Generation by the MPC Node** – how the node produces a TDX attestation quote and supporting evidence using Dstack. This ensures that the node’s runtime environment, configuration, and MPC Docker image are correctly measured and can be proven to external verifiers.

2. **Attestation Verification by the Contract** – how the MPC Signer Contract validates the attestation data submitted by nodes. The contract checks measurement registers (MRTD, RTMRs), event logs, and cryptographic signatures against expected values to guarantee that only verified and approved MPC nodes participate in the network.

### Attestation Generation by MPC Node

The node will use the Dstack APIs in order to generate the remote attestation information including:

- A TDX quote (including RTMRs and reportData)

  - reportData == Version (2 bytes, big endian) || SHA3-384(node's TLS P2P public key || node's account public key), zero-padded to 64 bytes

  - The quote for the other MPC nodes has a version of its own, and the node's boot public key in place of the account public key

- Collateral (TCB Info, QE Identity, PCK CRL) — fetched from a configurable PCCS endpoint chain. See [PCCS Collateral Handling](#pccs-collateral-handling) below for endpoint configuration, freshness, and TLS trust.

- Dstack TCP info + Event log. containing a list of Dstack configuration and list of events that extended the RTMRs.

For more information see Phala's attestation web page: <https://docs.phala.com/phala-cloud/attestation/overview>

### PCCS Collateral Handling

Beyond the TDX quote itself, attestation requires PCCS-supplied collateral — TCB Info, QE Identity, and the PCK CRL — so that verifiers can check the quote's chain of trust and the platform's TCB level. The node configures, fetches, and validates this collateral with the following design:

- **Endpoint configuration and fallback.** Operators list one or more PCCS endpoints in `pccs_endpoints`. The node tries each in order until one returns valid collateral. When the field is unspecified, the node falls back to a single default endpoint (Phala).

- **TLS trust.** PCCS endpoints use standard public-CA trust roots by default. Each entry optionally accepts a TLS override: `tls.override = "ca_cert_pem"` (with a `tls.ca_cert_pem` PEM body) adds a self-signed root as an additional trust anchor — the default public-CA roots remain active. `tls.override = "insecure"` disables TLS validation entirely. Both overrides are intended for self-hosted local PCCS deployments only.

- **Freshness validation.** Collateral older than 31 days is rejected, just past Intel's 30-day re-issuance window. The threshold applies uniformly to `tcb_info.issueDate`, `qe_identity.issueDate`, and the PCK CRL `thisUpdate`. A stale response from one endpoint causes the node to fall back to the next.

- **Collateral on disk.** The node keeps the collateral of the attestation that it shows other MPC nodes on disk, and uses it again after a restart, so that it can connect while no endpoint answers. That attestation has to pass the check that those nodes run on it, which rejects expired collateral.

- **Freshness threshold is part of the attested image.** That value is hard-coded in the node binary rather than in operator config. Governance voters approve an image hash that already encodes this policy, so an operator cannot relax freshness without going through image-hash voting.

- **Evaluation data set.** The fetch asks for Intel's `standard` TCB evaluation data set, the one the contract judges a submission against. Intel publishes sets ahead of promotion, the newest under `update=early` and each by its `tcbEvaluationDataNumber`; a node has no reason to submit collateral judged more strictly than the contract requires, so only the [`attestation-cli tcb-status`](../../../crates/attestation-cli/README.md#tcb-status) diagnostic fetches them, as advance warning that a coming promotion will demote the platform.

For the operator-facing setup details (TOML schema, self-hosted PCCS recipe), see [Customizing PCCS endpoints](../../guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md#customizing-pccs-endpoints-optional) and [Appendix: Self-hosting a local PCCS](../../guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md#appendix-self-hosting-a-local-pccs) in the operator deployment guide.

## Attestation verification on the contract:

See also [TEE Lifecycle: Attestation](../tee-lifecycle.md#attestation) for the generalized verification steps.

Review Dstack [RMTR calculation and attestation](https://github.com/Dstack-TEE/dstack/blob/6b77340cf530b4532c5815039a74bb3a60302378/attestation.md) for more information

Those are the high level steps the contract does in order to verify the attestation quote generated by the MPC node.

1. Verify TDX quote (according to intel spec, mainly validating signatures and chain of trust).
2. Verify Reportdata  == Version || SHA3-384(node's TLS P2P public key || node's account public key)

   byte Version=2 bytes, big endian.

3. Verify MRDT and RTMRs 0-2 against expected hard coded values.
4. Replay RTMR3 from the event log, and verify it matches the RTMR3 from the quote.
5. Re-create and verify app_compose and docker_compose against expect whitelist docker_compose values.
6. Check for specific events in the event log and compare against expected values in the contract.

## Detailed Attestation verification

### MRTD and RTMRs:0-2

For a specific Dstack version, and specific memory size and CPU number, MRTD and RTMRs:0-2 should be fixed.

In the contract we will have hard coded approved values for MRTD and RTMRs:0-2.

In order to simplify the attestation code in the contract, we enforce the following configuration:

- vCPU number = 8
- Memory size =64GB

Those values are measured into RTMR2, and can't be changed.

### **RMTR3 expected Events**

The event log consists of a sorted list of entries of the form `imr: [0-3], event_type: <int>, digest: <hex string/sha384>, event: <string>, event_payload: <hex string>`.

For example `{"imr":3,"event_type":134217729,"digest":"0f96812....","event":"mpc-hash","event_payload":"c97d9523b67...."}` is the event we defined to measure the mpc image digest the launcher starts.

The contract will replay (recalculate) the expected RTMR3 value from the event log, and make sure it matches the **signed** RTMR3 from the TDX quote.
Then it will look for specific events in the RTMR3 log, and make sure the a value measured into RTMR3, matches expected values.

List of important RTMR3 events:

- SGX Key Provider
- MPC_docker_image_hash
- App compose / Docker Compose

**SGX Key Provider**
Check that the `event_payload` of the key-provider event equals the expected hash:

```json
{
  "name": "local-sgx",
  "id": "<mr_enclave of the provider>"
}
```

**MPC_docker_image_hash**

The contract keep a list of approved MPC docker image hashes.
The contract will check that the event_log contains an RTMR3 entry `mpc-hash `that matches one of the approved hashes.

**Docker Compose**

Check that the event log contains an entry `compose-hash` that matches one of the approved (Launcher) docker_compose items in the contract.

**Details**

The Contract has a parameterized template of the launcher docker_compose file ([`launcher_docker_compose.yaml.template`](https://github.com/near/mpc/blob/main/crates/contract/assets/launcher_docker_compose.yaml.template)) with four placeholders: `{{LAUNCHER_IMAGE_HASH}}` for the launcher image hash, `{{DEFAULT_IMAGE_DIGEST_HASH}}` for the MPC node image hash, `{{MPC_CONTRACT_ID}}` for the contract's own account id and `{{NEAR_GENESIS_HASH}}` for the genesis hash of its chain.

Compose hashes are derived on-chain as the cross-product of allowed launcher image hashes and allowed MPC image hashes. When a new MPC image hash is voted in (`vote_mpc_node_manifest_digest`), compose hashes are derived for all existing launcher hashes. When a new launcher hash is voted in (`vote_add_launcher_hash`), compose hashes are derived for all existing MPC hashes. This decouples launcher upgrades from contract deployments.
A valid Docker compose file to start the MPC node might look like the following

```yaml
version: '3.8'

services:
  web:
    image: barakeinavnear/launcher:latest
    container_name: launcher
    environment:
      - DOCKER_CONTENT_TRUST=1
      - DEFAULT_IMAGE_DIGEST=sha256:4b08c2745a33aa28503e86e33547cc5a564abbb13ed73755937ded1429358c9d

volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /var/run/dstack.sock:/var/run/dstack.sock
      - /tapp:/tapp:ro
      - shared-volume:/mnt/shared:ro
volumes:
  shared-volume:
    name: shared-volume
```

Given this Docker compose file, the resulting `app-compose.json` might look like this. On the host, the app-compose file can be found in `<dstack checkout>/vmm-data/run/vm/*/shared/app-compose.json` while in the guest it is available at `/tapp/` and `/dstack/`.

```json
{
  "manifest_version": 2,
  "name": "launcher-mpc-node-0",
  "runner": "docker-compose",
  "docker_compose_file": "version: '3.8'\n\nservices:\n  web:\n    image: barakeinavnear/launcher:latest\n    container_name: launcher\n    environment:\n      - DOCKER_CONTENT_TRUST=1\n      - DEFAULT_IMAGE_DIGEST=sha256:4b08c2745a33aa28503e86e33547cc5a564abbb13ed73755937ded1429358c9d\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n      - /var/run/dstack.sock:/var/run/dstack.sock\n      - /tapp:/tapp:ro\n      - shared-volume:/mnt/shared:ro\nvolumes:\n  shared-volume:\n    name: shared-volume",
  "docker_config": {},
  "kms_enabled": false,
  "gateway_enabled": false,
  "public_logs": true,
  "public_sysinfo": true,
  "local_key_provider_enabled": true,
  "allowed_envs": [],
  "no_instance_id": true
}
```

The specific format of `app-compose.json` depends on dstack (and version of dstack).
This may change in the future (see dstack update section).

# MPC Node Upgradability

See also [TEE Lifecycle: Upgrade](../tee-lifecycle.md#upgrade) for the generalized upgrade pattern.

## Bootstrapping

On first boot, the launcher uses the environment variable `DEFAULT_IMAGE_DIGEST` (specified in the \`docker-compose.yaml\`) to determine which version of the MPC node to start. A key requirement here is that the default MPC image hash is included in the TDX quote measurement. Since the env variables are part of the `docker-compose.yaml` , which is measured as part of the dstack-specific `app-compose.yaml` file, this meets our requirement. Providing different default image hashes via this measured environment variables allows future MPC participants to start with a current MPC node version. At the same time, it allows us to detect if an MPC operator tries to join the MPC network with an arbitrary MPC image since this will fail remote attestation.

The contract can compute the expected TDX identity given an image hash. Since image hashes are voted for, the contract can compute the TDX identity for all valid image hashes. The expected TDX identity is compared against the identity of newly joining node.

## Upgrade of the MPC Node

Follow the launcher approach specified in <https://phalanetwork.notion.site/NEAR-One-MPC-node-in-Dstack-1c20317e04a1809bb955d6ec2dad9bfc>. The upgrade flow works as follows:

- A Participant proposes a new version of docker image hash onchain (in the smart contract).
- All Participants vote, and at some point there are sufficient votes for the proposed docker image hash and the vote passes.
- At this point, all nodes detect that a new version of docker image hash has been voted (because they index the chain) and write this new docker image hash to a file on disk with a hardcoded filename (`new_docker_image_hash` for example)

- Upon restart:
  - the Launcher pulls docker image from a registry.
  - Verifies that the hash of the pulled docker image matches what is stored locally on `new_docker_image_hash`
  - Extends RTMR3 with the new `new_docker_image_hash`
  - Launches the MPC docker image

## Participants with invalid attestation

After a new MPC docker image hash has been successfully voted by Threshold participants.
The old MPC docker image hash will still be valid for 7 days.
After 7 days, any call to the contract API `verify_tee` will removing the old MPC hash from the approved list, and trigger a check for the validity of the registered attestation for each one of the participants.

_Note_ - Each MPC node will periodically call the `verify_tee` every 2 days.

If any participant fails this check (since it did not submit a remote attestation with the new MPC docker image hash), the contract stops accepting signing requests. No participant is removed automatically: requests resume once every participant attestation is valid again, or once a vote replaces the participant set.

Once every allowed node image supports it, participants can vote to stop only that participant's node instead, by setting `enforce_attested_connections` in the contract's config. The contract then keeps accepting requests and refuses the responses, and the key generation and resharing calls, of each node whose own attestation is invalid, until that node attests again. Nodes also show each other an attestation on every connection, and close it if the other's is invalid. Before they vote, participants can see in the [metrics of their nodes](../../guide/node-operator-metrics.md#evidence-between-nodes) whom this would cut off.

# CVM Upgrades

In the previous sections, we described how MPC node upgrades are
performed.\
The current design allows upgrading the MPC Docker image through
on-chain voting, while keeping the same sealing key derived by the [Gramine Key Provider](#gramine-key-provider) across upgrades.

This works because:

-   The MPC Docker image hash is measured into **RTMR3**.
-   The sealing key is derived from:
    -   The Launcher's docker-compose measurements.
    -   The OS measurements.
    -   The platform TCB, through CPUSVN, which `EGETKEY` mixes into every
        derived key. Host BIOS and CPU microcode updates raise it.
-   The MPC node hash itself is **not** part of the sealing key
    derivation material.

As a result, MPC node upgrades do **not** change the sealing key, and
existing encrypted key shares remain accessible after upgrade.

However, there may be a need to upgrade:

-   The **Launcher image**.
-   The **Operating System (CVM base image)**.
-   The **Dstack runtime version**.

Unlike MPC node upgrades, these components are part of the measurement
chain used to derive the sealing key.\
Changing them will result in a **different sealing key**, meaning
previously sealed key shares cannot be decrypted.

Therefore, CVM upgrades require a controlled migration process.

## Upgrade Impact Summary


| Component        | Expected Frequency | Affects Sealing Key |
|------------------|-------------------|---------------------|
| MPC Node Image  | High              | No                  |
| Launcher Image  | Low               | Yes                 |
| OS Measurements | Very Low          | Yes                 |
| Host firmware (BIOS / CPU microcode) | Whenever Intel publishes a TCB recovery | Yes |

## Governance Changes

To support CVM upgrades, the contract must support governance over:

-   Approved **Launcher image hashes**.
-   Approved **OS measurement identities** (MRTD, RTMR0-2, key-provider event digest).

### Launcher Upgrade APIs

> Implemented in PR [#2343](https://github.com/near/mpc/pull/2343).

Contract methods:

``` rust
// requires a vote by a threshold of participants
pub fn vote_add_launcher_hash(
    &mut self,
    launcher_hash: LauncherImageHash
) -> Result<(), Error>
// requires a vote by ALL participants
pub fn vote_remove_launcher_hash(
    &mut self,
    launcher_hash: LauncherImageHash
) -> Result<(), Error>

// view: list currently approved launcher hashes (pre-existing)
pub fn allowed_launcher_image_hashes(&self) -> Vec<LauncherImageHash>
// view: list pending votes
pub fn launcher_hash_votes(&self) -> LauncherHashVotes
```

Once the voting threshold is reached:

-   The new Launcher hash is added to the list of approved Launcher
    images.
-   The contract accepts attestation quotes containing either the old or
    new Launcher measurement.
-   Multiple Launcher versions may temporarily coexist during migration.

> Launcher hashes no current participant uses are removed automatically after a TTL, without a
> unanimous vote — see [launcher-image eviction](../../archive/design/auto-remove-launcher-hashes-design.md).

### OS Measurement Upgrade

> Implemented in PR [#2447](https://github.com/near/mpc/pull/2447).
> Decision: use explicit voting APIs, keeping OS upgrades decoupled from contract deployment.
> The `key_provider_event_digest` is bundled into the measurement struct because updating the SGX local key store may affect the sealing key, so it is grouped with the other measurements that affect the sealing key.

Contract methods:

``` rust
// requires a vote by a threshold of participants
pub fn vote_add_os_measurement(
    &mut self,
    measurement: ContractExpectedMeasurements
) -> Result<(), Error>

// requires a vote by ALL of participants
pub fn vote_remove_os_measurement(
    &mut self,
    measurement: ContractExpectedMeasurements
) -> Result<(), Error>

// view: list currently approved measurements
pub fn allowed_os_measurements(&self) -> Vec<ContractExpectedMeasurements>
// view: list pending votes
pub fn os_measurement_votes(&self) -> MeasurementVotes

pub struct ContractExpectedMeasurements {
    pub mrtd: Sha384Digest,
    pub rtmr0: Sha384Digest,
    pub rtmr1: Sha384Digest,
    pub rtmr2: Sha384Digest,
    pub key_provider_event_digest: Sha384Digest,
}
```


## CVM Upgrade Flow

Upgrading the Launcher or OS requires deploying a new CVM instance and
migrating the key shares, since the sealing key will change.

```mermaid
sequenceDiagram
    title CVM Upgrade Flow

    participant Participants
    participant Contract
    participant Operator
    participant OldNode
    participant NewNode
    participant Migration

    Participants ->> Contract: Vote to approve new Launcher hash and/or OS measurements
    alt Not enough votes
        Contract ->> Contract: Increment vote counter
    else Threshold reached
        Contract ->> Contract: Add new Launcher/OS measurements to approved list
        Note over Contract: Both old and new measurements are temporarily accepted
    end

    Operator ->> NewNode: Deploy new CVM with new Launcher/OS
    NewNode ->> Contract: Submit remote attestation
    Contract ->> Contract: Verify attestation matches approved measurements
    Contract -->> NewNode: Mark node as valid

    Note over Operator: Follow migration flow (see node-migration-guide.md)
    Operator ->> Migration: Initiate migration from OldNode to NewNode
    Migration ->> OldNode: Pull encrypted keyshares
    Migration ->> NewNode: Restore keyshares
    NewNode ->> Contract: Migration complete

    Note over OldNode: Old node is deactivated

    Participants ->> Contract: Vote to remove old measurements
    alt Not enough votes
        Contract ->> Contract: Increment vote counter
    else All participants votes reached
        Contract ->> Contract: Remove old measurements
        Note over Contract: Only new measurements accepted
    end
```

1.  **Governance Approval**\
    Participants vote to approve the new Launcher image hash and/or new
    OS measurements.\
    After the voting threshold is reached, the contract temporarily
    supports both the old and new measurements.

2.  **Deploy New CVM**\
    The operator deploys a new node using the approved Launcher/OS
    version and submits remote attestation.\
    The contract validates the new measurement set.

3.  **Key Share Migration**\
    The operator follows the migration flow to migrate the key share
    from the old node to the new node via the migration service.

    For full details see:

    -   Node migration guide: `./docs/guide/node-migration-guide.md`
    -   Migration service design: `./docs/archive/design/migration-service.md`

4.  **Remove Old Measurements**\
    After all nodes have been migrated, participants vote to remove the
    old Launcher and/or OS measurements from the approved list.

This completes the CVM upgrade cycle.


# Threat Model

This section outlines the threat model and key security considerations behind the solution design.

## Assets

- TLS key
- Node Account key
- key share
- triples / pre signatures

At run time - Assets are protected by TDX HW that encrypts the CVM memory and provides an isolated execution environment.

At rest - Assets are saved encrypted on the disk. The key that encrypts the disk is generated by the SGX Local Key Store, and is derived based on the CVM measurements.

## Key Management Assumptions

There are two distinct Near Account Keys with different responsibilities:

- **Node key**
  - Used by the MPC node to perform specific contract calls (e.g., submitting attestation quotes, updating state).
  - Stays within the TEE boundary.
  - Integrity and correct usage depend on the TEE guarantees and the node execution environment.
- **Operator key**
  - Held by the operator outside of the TEE.
  - Used for governance actions such as DAO voting and approving new MPC Docker image hashes.
  - Requires explicit trust in the operator to safeguard this key, since it is not TEE-protected.

---

## Trust Assumptions

- **Operator**
  - Trusted to protect the operator key.
  - Not trusted with the TLS (`tls_public_key`) key or the `Node Account Key`, which never leaves the TEE.
  - Not trusted to securely run the MPC node.
- **dstack**
  - Trusted as the software framework used to deploy MPC nodes.
- **MPC node code & NEAR node**
  - Code is Trusted.

---

## TEE Model Assumptions

- We conservatively assume the TEE protects **integrity** but not **confidentiality**.
  - In principle, TEEs are designed to guarantee both confidentiality (e.g., preventing the host from reading Enclave/CVM memory) and integrity.
  - However, due to a history of practical exploits (e.g., side-channel attacks such as cache timing, speculative execution leaks, and microarchitectural vulnerabilities), we choose not to rely on confidentiality guarantees.
  - This conservative stance mainly affects the types of MPC protocol optimizations we may choose to apply in the future, since we cannot assume secret values remain fully hidden from a powerful host adversary.
- Standard TEE threat model applies:
  - A privileged attacker with host-level (root) access can interrupt execution, inspect memory (but can't decrypt the CVM memory), and control scheduling.
  - Side-channel and hardware-based attacks are considered out of scope.

---

## Identified Risks

- **Rollback & asset reuse**
  - An entire MPC node disk may be replaced with a previous snapshot, leading to reuse of cryptographic assets (e.g., triples).
  - Currently, these assets are persisted on disk — mitigation will be required in future iterations.
