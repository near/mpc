# Attested P2P connections (RA-TLS)

**Status:** Draft\
**Date:** 2026-12-24\
**Purpose:** describe how MPC nodes check each other's TEE attestation on every P2P connection, and
the choices behind it. Tracking issue: [#5160](https://github.com/near/mpc/issues/5160).

## Background

MPC nodes run in Intel TDX confidential VMs (CVMs) managed by dstack. A node proves what it runs
with an
[attestation](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/attestation/src/attestation.rs#L38-L42),
made of:

- a TDX quote, in which a key that Intel certifies signs the CVM's measurements and report data
  that the CVM chooses: a hash of the node's TLS and account public keys;
- the collateral: Intel's signed data for checking the quote;
- the TCB info that dstack reports: the CVM's measurements, event log and app compose.

Nodes submit attestations to the contract, which checks them against allowlists that participants
vote on: OS measurements, launcher compose hashes and node image hashes. This document calls code
that matches all three approved. Nodes outside a CVM, in tests and localnet, submit mock
attestations instead.

Every pair of nodes is connected by two mutually authenticated TLS connections, one per direction:
on each, the dialing node sends MPC messages and the listening node receives them. A node accepts a
peer whose TLS key belongs to a participant
([`verify_peer_identity`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/node/src/p2p.rs#L1017-L1029)),
and never looks at the peer's attestation. So:

- A participant whose attestation expired, or whose image is no longer allowed, keeps taking part
  in MPC computations.
- Whoever holds a participant's TLS private key can act as that participant.
- To keep a stale node out of signing,
  [`verify_tee`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/contract/src/api/attestation.rs#L285-L316)
  makes the contract refuse every request and response while any participant's attestation is
  invalid. One stale node halts signing until its operator or a governance vote acts
  ([T11](./threat-model-diagram.md#3-threat-to-mitigation-matrix)).

## Goals

- A node exchanges messages only with peers that show, on that connection, that they run approved
  code in a CVM.
- A participant with an invalid attestation can't stop the others from signing, as long as they
  are enough to sign.

Out of scope:

- What an excluded node already holds, such as its key shares.
- Telling which machine a CVM runs on ([#1238](https://github.com/near/mpc/issues/1238)), or
  whether its disk was copied or rolled back
  ([T6](./threat-model-diagram.md#3-threat-to-mitigation-matrix)).
- Transactions signed with a leaked account key: the contract can't tell them from the node's.
- How nodes submit attestations, and which attestations the contract accepts.

## Attacker model

The attacker controls the machines of one or more participants outside their CVMs: host OS,
hypervisor and network. It can run any code outside a CVM, start CVMs with any image and set their
clocks, and may hold those participants' TLS private keys, leaked for example by a flawed image. It
wants to take part in MPC computations without running approved code in a CVM. It can't forge TDX
quotes, run its own code in a CVM that passes the allowlists, or read or change memory inside a CVM;
if it can, attestation can't help
([T13](./threat-model-diagram.md#t13--rogue-migration-service-with-cvm-confidentiality-break)).
Mutual TLS already keeps network attackers without a TLS key from reading or injecting messages,
though not from dropping them.

## The design in short

**When two nodes connect, each proves to the other that approved code in a CVM is at its end of
that TLS connection, and checks the other's proof against the allowlists in the contract. A node
that fails the check is disconnected, and the other nodes keep signing without it.**

Each time the node process starts, it generates an Ed25519 key pair that it keeps only in memory,
the boot key, and gets one quote whose report data is a hash of its TLS public key and the boot
public key. On each connection, both ends derive the same value from the TLS session's secrets with
an exporter ([RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)). Each end then
sends its evidence: the attestation with that quote, the boot public key, and the boot key's
signature over its role and the exporter value.

```mermaid
sequenceDiagram
    participant D as Dialer
    participant L as Listener
    Note over D,L: At start, each gets a quote over<br/>hash(TLS public key, boot public key)
    D->>L: TLS 1.3 handshake, each side presents its TLS key
    Note over D,L: Each checks that the peer's TLS key is a participant's
    D->>L: Network protocol version handshake
    Note over D,L: Each derives the same exporter value from the TLS session
    par
        D->>L: Attestation, boot public key,<br/>boot key's signature over (dialer, exporter value)
    and
        L->>D: Attestation, boot public key,<br/>boot key's signature over (listener, exporter value)
    end
    Note over D,L: Each verifies the peer's evidence,<br/>using the allowlists in the contract
    D->>L: MPC messages from the dialer
```

The receiver checks the attestation with
[`Attestation::verify_locally`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/mpc-attestation/src/attestation.rs#L396),
expecting report data built from the TLS key the peer presented in the handshake and the boot
public key it sent, then checks the signature. Until both pass, the connection carries nothing else
and can't replace an earlier one from the same peer, so a leaked TLS key can't take over the real
node's connection.

The receiver re-checks every open connection with
[`VerifiedAttestation::re_verify`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/mpc-attestation/src/attestation.rs#L274)
when an allowlist changes or its evidence expires, and closes it if that fails. Both checks take
the time from the newest block the node has indexed, not from the CVM's clock, which the host can
set. A host can still hold blocks back from its node, which delays the time and the allowlist
changes that node sees.

A leader already picks a computation's participants only among peers it considers alive, which
requires a connection in both directions, so excluding a peer needs no change to the MPC protocols.
Until participants vote enforcement on, a failed check is only reported. From then on it closes the
connection, and the contract stops pausing: it refuses the responses, and the key generation and
resharing calls, of a node whose own attestation is invalid.

## Decisions

**Check a proof made for the connection, not the attestation in the contract.** Looking up the
peer's attestation in the contract would need no protocol change. But that attestation binds only
keys the node keeps on disk, and the node attests them again with every image it runs, so a TLS
key leaked by a flawed image keeps passing after that image is removed. Binding the boot key in that
attestation instead would make every restart wait for a transaction before peers accept the node.
In return, the nodes and the contract check different attestations with their own copies of the
quote verifier (`dcap-qvl`), so they can disagree about a node. Under enforcement, one that only
its peers reject is cut off. One that only the contract rejects still takes part in computations,
since its evidence shows approved code in a CVM, but its responses are refused, so the requests it
leads wait for a
[backup leader](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/node/src/requests/queue.rs#L45-L47).
A fix to the verifier reaches the nodes with a new image, not with the vote that updates the
contract's copy.

**Sign each connection with a key that never leaves memory.** In TLS 1.3, the only version the mesh
allows, no two connections share an exporter value, even if the attacker is one end of each
([RFC 9266](https://www.rfc-editor.org/rfc/rfc9266#section-2)). The boot key exists only in the
memory of the code its quote vouches for, so its signature over that value shows that approved code
is at the other end of this connection. This rests on two rules for approved code: it quotes only
report data built from its own keys, which the attestations in the contract already rely on, and it
signs with the boot key only its role and its own connections' exporter values. The report data
also gets a new version, so that a version 1 quote, which binds the account key kept on disk next
to the TLS key, can't pass for a boot key's quote. Quoting each connection's exporter value instead
would need no boot key, but every reconnect would then wait on the host's quote service, and any
participant could make a node generate quotes at will. In return, a node makes one more quote when
it starts.

**Send the evidence after the TLS handshake, not in the certificate.** Classic RA-TLS, as in dstack,
puts the quote into the TLS certificate. A quote there can't cover the exporter value, which exists
only after the handshake. The IETF draft
[Intra-handshake (aka Early) Attestation Considered Harmful](https://www.ietf.org/archive/id/draft-intra-handshake-fail-24.html)
also finds evidence carried inside the handshake open to relay attacks, and points to attesting
after it instead. In return, connecting takes one more round trip, and the exchange needs a new
network protocol version.

**One setting decides what a node sends and what it accepts.** A node's TEE authority is either
dstack, which gets TDX quotes in a CVM, or local, which makes mock attestations. Under dstack a
node sends and accepts only TDX evidence; under the local authority it sends and accepts mock
evidence. So a node that accepts mock evidence can't connect to nodes under dstack, which reject
what it sends, although the contract still accepts mock attestations
([#823](https://github.com/near/mpc/issues/823)). Nor can a host switch a CVM with approved code to
mock evidence: its launcher sets dstack, and
[the operator's config can't change it](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/tee-launcher/src/config.rs#L7-L23).
In return, a network that mixes both kinds of node can't turn enforcement on.

**Reuse the collateral, keep it on disk, and refresh it on open connections.** A node sends the
collateral that passed its own check and expires last, and keeps it on disk, so it can connect
without asking a collateral server, even after a restart while that server is down. When it gets
collateral that expires later, it sends that over the connections it dialed, and each peer verifies
again the quote of every connection between them. Closing a connection when its collateral expires
would need no refresh, but each such reconnect interrupts the computations running on it. A refresh
can only extend a connection: one that fails, or expires sooner, changes nothing. A receiver accepts
any unexpired collateral that passes, as the contract does. In return, a node can keep presenting
older collateral until it expires: a platform that newer collateral marks out of date passes for up
to 30 more days, and a certificate that Intel's root CRL revokes for up to a year.

**Under enforcement, the contract checks the caller instead of pausing.** The pause is also what
keeps a participant with an invalid attestation from responding to requests: the
[caller check](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/contract/src/api/authorization.rs#L36-L63)
doesn't look at whether the caller's attestation still passes. With enforcement on, that check
does. A pause would then add nothing: a node takes part in computations only while its evidence
passes, and responds only while its attestation in the contract does. It would still let a single
participant halt signing
([#4955](https://github.com/near/mpc/pull/4955#issuecomment-6857354855)). Pausing only while too
few participants hold a valid attestation, as proposed on
[#1087](https://github.com/near/mpc/issues/1087#issuecomment-6631971044), would refuse requests at
once in that case alone: the contract can't see which nodes are offline or rejected by their peers.
In return, when too few participants can sign, requests wait for their timeout, as they do when
nodes are offline; a pause that participants control is tracked in
[#4832](https://github.com/near/mpc/issues/4832).

## What it costs

- Per connection, each side makes one signature and verifies the peer's evidence.
- About 30 KB of evidence each way, going by the dstack `0.6.8` test attestation.
- Nothing per message. The exchange costs no gas; under enforcement, each response also pays for
  re-verifying the caller's attestation.

## Good to know

- Only participants reach the exchange, since the TLS key check comes first, and the exchange is
  bounded in size and time. A leaked TLS key still lets its holder keep the real node from
  reconnecting, by filling the few connections a node accepts per participant with exchanges that
  stall until they time out.
- While enforcement is on, a node that can't get its quote at start, or has no unexpired
  collateral, can't set up connections until it does. If no node has unexpired collateral, for
  example because Intel publishes none in time, signing stops; the attestations in the contract
  expire with the same collateral, so it stops without this design too.
- Evidence signed with a boot key that a flawed image leaked is accepted until that image leaves
  the allowlist. Restarting the node doesn't change that, since a quote carries no time.
- Key generation and resharing wait until every participant they involve is connected
  ([`leader_wait_for_all_connected`](https://github.com/near/mpc/blob/5e8872a2555555619a941217c8a951b5095facc2/crates/node/src/network.rs#L280-L287)).
  Each of them also confirms the result to the contract. A participant rejected by its peers or by
  the contract blocks them until it attests again or a vote removes it; the resharing that removes
  it doesn't involve it.
- Nodes can disagree about a peer: briefly, while one has not yet read an allowlist change, or for a
  whole rollout, if two releases verify quotes differently. A leader may then pick a peer that
  another node rejects; that computation fails and is retried.
- A node that rejects a peer tells it which check failed before closing the connection.

## Implementation plan

One PR per step; each step waits for the one before.

1. `mpc-attestation`: report data version 2, the version 1 layout with the hash taken over the TLS
   and boot public keys; the signed message: a fixed label, the signer's role and the exporter
   value, which is exported under a label of its own; and the evidence with its verification.
   Verification must not panic on any evidence, since a panic aborts the node; tests feed it
   arbitrary evidence.
2. The check when a connection opens, report-only: the boot key and its quote at start, TLS session
   resumption turned off so that every handshake presents both TLS keys, and the exchange behind a
   new network protocol version. A node connects only once it has read the allowlists. Failed checks
   and connections without evidence are only logged and counted, on both sides, with an alert on
   that count. Peers on older versions, and mock evidence that a node under dstack receives, are
   counted apart, outside the alert. The
   [node operator metrics guide](../guide/node-operator-metrics.md) lists the counts. Tests run both
   ends over an in-memory TLS connection, and an e2e test checks that a node sending invalid mock
   evidence is reported.
3. The check while a connection stays open, report-only: the collateral kept on disk, the refresh,
   behind a network protocol version of its own, and the re-checks. Mock evidence is refreshed the
   same way, before it expires. Failed re-checks are counted and documented as in step 2, with peers
   too old to refresh counted apart. Tests cover a refresh that extends, fails or expires sooner,
   and re-checks at expiry and after an allowlist change.
4. Enforcement, behind a new field of the contract's `Config`, which participants vote on through
   the existing config update and a node reads before it connects. A contract without the field
   counts as not enforcing, so nodes can upgrade first. While the field is set, a connection
   that hasn't passed the check is closed, whenever it was opened and whatever protocol version the
   peer claims, and the contract checks the caller instead of pausing. Turning it on lifts a pause
   in force; turning it off applies the pause rule again at once. e2e tests check that a node with
   invalid evidence is cut off and that the others keep signing. The docs that describe the pause
   are updated: the threat model (T11),
   [Securing MPC with TEE](./securing-mpc-with-tee/securing-mpc-with-tee.md),
   [TEE lifecycle](./tee-lifecycle.md), the [TDX TCB status guide](../guide/tdx-tcb-status.md), the
   [TDX operator guide](../guide/running-an-mpc-node-in-tdx-external-guide/running-an-mpc-node-in-tdx-external-guide.md),
   the [node operator metrics guide](../guide/node-operator-metrics.md) and the
   [attestation verifier contract](./attestation-verifier-contract.md) design.

A network votes enforcement on once only node images with step 4 are allowed and, for every node it
wants to keep, the counts from steps 2 and 3 have stayed at zero through an image upgrade and a
collateral renewal. Voting it off needs no release, and comes before allowing an older image again,
since a node on such an image ignores the value.

## Open question

Should enforcement wait for [#398](https://github.com/near/mpc/issues/398), so that leaders pick
only participants that see each other as connected? Without it, computations that need two peers
that disagree keep failing.

## Possible follow-ups

- Use the same exchange where other CVMs talk to the node, such as the backup service.
