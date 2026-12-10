# attestation-cli

Standalone verification tool for MPC node TEE attestations. It performs the same Intel TDX (DCAP) attestation verification that the NEAR contract and MPC nodes use, allowing external auditors, operators, and developers to independently validate that an MPC node is running trusted code inside genuine hardware.

Two subcommands: `verify` answers "is this node's attestation acceptable?", and `tcb-status` answers "does this node's platform still clear Intel's TCB bar, and will it clear the sets Intel has published but not yet promoted?".

## Building

From the repository root:

```bash
cargo build -p attestation-cli --release
```

The binary is at `target/release/attestation-cli`.

To install it on your PATH:

```bash
cargo install --path crates/attestation-cli
```

## Prerequisites

Before running verification you need:

1. **Allowed MPC Docker image hash(es)** — SHA256 hex strings identifying trusted MPC node Docker images. These are the same hashes registered in the MPC signer contract. You can query them from the contract:

   ```bash
   near view v1.signer state ''
   ```

   Look for the `allowed_image_hashes` field in the contract state.

2. **Launcher docker-compose YAML file** — The launcher compose file used by the TEE environment. The CLI computes the SHA256 hash internally and compares it against the hash attested by the node.

3. **(Optional) Expected measurements JSON file** — A `tcb_info.json` file containing the expected TDX measurements (MRTD, RTMR0-2, key-provider event digest). If not provided, the CLI accepts the compiled-in measurements of the production OS images: dstack 0.6.7 (`crates/mpc-attestation/assets/tcb_info.json`), dstack 0.6.5 (`crates/mpc-attestation/assets/tcb_info_dstack_0.6.5.json`) until every node has moved to 0.6.7, and dstack 0.5.8 (`crates/mpc-attestation/assets/tcb_info_dstack_0.5.8.json`) until every node has moved to 0.6. The contract instead checks against the measurements voted in on chain (`allowed_os_measurements`).

## Usage

```
attestation-cli verify [OPTIONS]
```

### Required flags

| Flag | Description |
|------|-------------|
| `--allowed-image-hash <HEX>` | Allowed MPC Docker image hash (repeatable for multiple hashes) |
| `--launcher-compose-file <PATH>` | Path to the launcher docker-compose YAML file |

### Data source (one required)

| Flag | Description |
|------|-------------|
| `--url <URL>` | Fetch attestation data live from a node's `/public_data` HTTP endpoint |
| `--file <PATH>` | Read attestation data from a saved JSON file |

### Optional flags

| Flag | Description |
|------|-------------|
| `--expected-measurements <PATH>` | Path to expected TCB measurements JSON file (defaults to the compiled-in measurements of the dstack 0.6.7, 0.6.5 and 0.5.8 production OS images) |

## Examples

### Verify a live node

```bash
attestation-cli verify \
  --url http://<node-host>:8080/public_data \
  --allowed-image-hash abc123...def \
  --launcher-compose-file launcher-compose.yaml
```

### Verify from a saved file

First save the node's response:

```bash
curl -o public_data.json http://<node-host>:8080/public_data
```

Then verify offline:

```bash
attestation-cli verify \
  --file public_data.json \
  --allowed-image-hash abc123...def \
  --launcher-compose-file launcher-compose.yaml
```

### Multiple allowed image hashes

```bash
attestation-cli verify \
  --url http://<node-host>:8080/public_data \
  --allowed-image-hash abc123...def \
  --allowed-image-hash 789012...345 \
  --launcher-compose-file launcher-compose.yaml
```

### Custom expected measurements

```bash
attestation-cli verify \
  --file public_data.json \
  --allowed-image-hash abc123...def \
  --launcher-compose-file launcher-compose.yaml \
  --expected-measurements tcb_info.json
```

The measurements file uses the same format as `crates/mpc-attestation/assets/tcb_info.json`:

```json
{
  "mrtd": "<96-char hex>",
  "rtmr0": "<96-char hex>",
  "rtmr1": "<96-char hex>",
  "rtmr2": "<96-char hex>",
  "rtmr3": "...",
  "event_log": [
    {
      "imr": 2,
      "event_type": 13,
      "digest": "<96-char hex>",
      "event": "key-provider",
      "event_payload": "..."
    }
  ],
  ...
}
```

The CLI extracts MRTD, RTMR0-2, and the `key-provider` event digest from this file.

## Reading the output

On success:

```
=== MPC Node Attestation Verification ===

TLS Public Key (P2P):   ed25519:<base58-encoded key>
Account Public Key:     ed25519:<base58-encoded key>
Attestation Type:       Dstack (TDX)

--- Extracted Values ---
MPC Image Hash:         <64-char hex>
Launcher Compose Hash:  <64-char hex>
Expiry Timestamp:       2025-07-15 12:00:00 UTC (unix: 1752577200)

Verdict: PASS
```

On failure the output includes the error details and ends with `Verdict: FAIL`.

| Field | Meaning |
|-------|---------|
| TLS Public Key (P2P) | The node's ed25519 key used for P2P TLS connections |
| Account Public Key | The node's ed25519 key used for NEAR account signing |
| Attestation Type | TEE attestation type (Dstack = Intel TDX via Dstack) |
| MPC Image Hash | SHA256 of the MPC Docker image running inside the TEE |
| Launcher Compose Hash | SHA256 of the docker-compose file used by the launcher |
| Expiry Timestamp | When the attestation expires: the collateral's earliest expiration date |

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Verification passed |
| 1 | Verification failed or input error |

`tcb-status` has an exit-code rule of its own, described [below](#tcb-status).

## Collateral handling

Attestation verification requires DCAP collateral (certificates, CRLs, TCB info) to validate the Intel TDX quote. The CLI uses the collateral **embedded in the node's attestation payload** (the same collateral that was fetched when the node generated its attestation). This is the same approach used by the MPC contract and node.

`verify` does not currently support fetching fresh collateral from Intel's Provisioning Certification Service (PCS) or overriding CRLs. If the embedded collateral is stale, the verification may fail with a DCAP-related error. See [#2320](https://github.com/near/mpc/issues/2320) and [#2286](https://github.com/near/mpc/issues/2286) for planned improvements. `tcb-status` does fetch fresh collateral, so it is the way to tell a stale snapshot apart from a genuinely rejected platform.

## `tcb-status`

```
attestation-cli tcb-status [OPTIONS]
```

Reports where a node's platform stands against Intel's TCB requirements. The contract accepts an attestation only when DCAP returns `UpToDate`, and that verdict depends on Intel's TCB info, which Intel revises on its own schedule: a node accepted yesterday can be rejected today with nothing changed on the operator's side.

The node's quote is evaluated against its own boot-time collateral and against every set Intel publishes from `standard` to `early`, and every verdict is reported:

| Collateral source | What it tells you |
|-------------------|-------------------|
| served by the node | What the node's own boot-time collateral says. `/public_data` serves the attestation built at CVM boot, so this can lag reality by days. |
| Intel `standard` | What the contract will decide the next time the node re-attests. The fetch sends `update=standard`, as the node does, but goes straight to Intel rather than through the node's PCCS, so the two can differ in cache freshness. |
| Intel set `N` | What the contract will decide once Intel promotes set `N`, one of the sets it publishes between `standard` and `early`, fetched by number with `tcbEvaluationDataNumber=<N>`. `early` is the newest set, not necessarily the next to be promoted, so a set between can demote the platform sooner and for a smaller update. There is one such row per set, and none when `early` is only one set ahead. |
| Intel `early` | What the contract will decide once Intel promotes the set it already publishes under `update=early`. A platform demoted here, or in a row between, is still accepted today, which is the point: it is the only advance warning of a TCB recovery. |

Every verdict comes from `dcap-qvl`, the same verification the contract runs. Contacting Intel is anonymous: no PCS subscription key and no node credentials.

The command exits 0 when the deciding Intel row reads `UpToDate`, and 1 otherwise, including when that row's collateral could not be fetched or did not verify.

It takes the same `--url` / `--file` data source as `verify`. Unlike `verify`, network access is always required: `--file` chooses where the quote comes from, not whether Intel is contacted.

`--evaluation-data-set <standard|early|N>` evaluates only that set, where `N` is a TCB evaluation data number, and that set then decides the exit code. Left out, every set from `standard` to `early` is evaluated and `standard` decides, so a demoted row ahead of it still exits 0: the platform is accepted until Intel promotes.

`--as-of <unix-timestamp>` evaluates collateral validity at a past instant instead of now. Intel serves only current collateral, so this is for reading a saved quote whose boot-time snapshot has since expired. The Intel rows and the exit code stay present-day verdicts, so neither is meaningful with it set.

```bash
attestation-cli tcb-status --url http://<node-host>:8080/public_data
```

```
=== MPC Node Platform TCB Status ===

--- Platform, as the quote reports it ---
FMSPC:                  B0C06F000000
tee_tcb_svn:            0b010400000000000000000000000000
TDX module:             TDX_01 at ISV SVN 11
TDX TCB components:     [11, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
SGX TCB components:     [4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0]
PCESVN:                 11

--- served by the node: TCB recovery set 20, issued 2026-11-18T00:19:50Z ---
Status:                 UpToDate

--- Intel `standard`: TCB recovery set 20, issued 2026-12-08T08:47:35Z ---
Status:                 UpToDate

--- Intel set 21: TCB recovery set 21, issued 2026-12-08T09:01:50Z ---
Status:                 OutOfDate
Advisory IDs:           INTEL-SA-01314, INTEL-SA-01397
  TDX module TDX_01 ISV SVN is 11, needs 13 -> update the TDX module (SEAM loader)

--- Intel `early`: TCB recovery set 22, issued 2026-12-08T08:04:30Z ---
Status:                 OutOfDate
Advisory IDs:           INTEL-SA-01439, INTEL-SA-01442, INTEL-SA-01314, INTEL-SA-01397, INTEL-SA-01419, INTEL-SA-01436
  TDX module TDX_01 ISV SVN is 11, needs 15 -> update the TDX module (SEAM loader)
  SGX TCB component 0 is 4, needs 5 -> update BIOS/microcode
  SGX TCB component 1 is 4, needs 5 -> update BIOS/microcode
  SGX TCB component 4 is 4, needs 6 -> update BIOS/microcode
  TDX TCB component 2 is 4, needs 5 -> update BIOS/microcode

This platform clears TCB recovery set 20 but not set 21, which Intel publishes and has yet to promote.
```

The node above is accepted today and stops being accepted when Intel promotes set 21, with nothing changed on the operator's side. That is the point of the rows ahead of `standard`: the firmware update their shortfall lines call for takes planning, and the two rows above them only ever report a demotion that has already happened. The closing line names the lowest set that demotes the platform. Here set 21 asks only for a newer TDX module, while the `early` row alone would point at set 22's higher bar, which also needs BIOS/microcode. [What to do about it](../../docs/guide/tdx-tcb-status.md#when-you-are-about-to-be-out-of-date).

For a scheduled check, evaluate the early set alone, so the demotion that has yet to land is what fails the check:

```bash
attestation-cli tcb-status --url http://<node-host>:8080/public_data \
  --evaluation-data-set early
```

A non-zero exit there means the platform will be demoted at some upcoming promotion, not that it is rejected today. Run without the flag to see which set demotes it first, or pass that set's number to check against it alone.

The served row can also lag the `standard` row by days, or by a whole set. The node itself is not stuck when it does: it re-attests every hour with freshly fetched collateral. What is frozen is `/public_data`, which keeps returning the snapshot built at CVM boot. So a stale served row does not mean the node is submitting stale attestations, and the `standard` row is the one that predicts what the next submission will be judged against.

A quote is judged in two independent halves, and either one can demote the platform.

- **TDX module half.** `tee_tcb_svn[0]`, the module's ISV SVN, matched against the identity that `tee_tcb_svn[1]` selects. A newer Intel TDX module (SEAM) raises it, usually shipped inside a vendor BIOS.
- **Platform half.** The rest of `tee_tcb_svn`, plus the PCK certificate's SGX components and PCESVN. BIOS and CPU microcode raise those.

The shortfall lines say which half is short, so you know which update you need.

## Troubleshooting

**"tee_participant_info is null in the response"**
The node's `/public_data` response does not contain attestation data. The node may not be running in a TEE environment.

**"attestation is a Mock — cannot produce verification result"**
The node is using a mock attestation (development/test mode). Only genuine Dstack (TDX) attestations can be verified.

**"MPC image hash ... is not in the allowed list"**
The MPC Docker image running on the node does not match any of the `--allowed-image-hash` values you provided. Verify you are using the correct hashes.

**"launcher compose hash ... is not in the allowed list"**
The SHA256 of the `--launcher-compose-file` you provided does not match the compose file attested by the node. Make sure you are using the exact same launcher compose file.

**"failed to load expected measurements"**
The `--expected-measurements` file could not be read or parsed. Ensure it is valid JSON in the `tcb_info.json` format.

**`tcb-status` reports `Rejected` for "served by the node"**
The collateral in the node's boot-time snapshot has expired. The Intel rows are evaluated against freshly fetched collateral, so their verdicts still stand; restart the CVM to make the served row meaningful again.

**DCAP verification errors (quote validation, certificate chain, etc.)**
These indicate the TDX attestation quote failed cryptographic verification. This could mean the attestation is invalid, expired, or the measurements do not match.
