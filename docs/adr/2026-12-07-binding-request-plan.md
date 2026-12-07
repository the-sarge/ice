# Outbound Binding requests implementation plan

Accepted 7 December 2026. Track 3 of 4 in the [ICE architecture deepening program](2026-12-07-architecture-deepening-program.md). The plan defines one independent change, B1. Each slice’s evidence budget permits one initial review and at most one replacement under the shared review policy. Publication discussion holds the audit evidence.

## Outcome and current shape

Outbound ICE connectivity checks use one private construction step. The selectors still decide when to ping or nominate, which role to send and how to handle a construction error. The sent packets and timing remain compatible with the four existing paths.

`selection.go:103,227,384` and `agent.go:2216` independently assemble credentials, the role and tie-breaker, peer-reflexive priority, optional attributes, integrity and fingerprint. The priority correction and DTLS piggyback support each required edits at all four sites. `piggyback.go:206` can advance queued state when attributes are requested. `agent.go:1630` records the role and nomination from the built message. The currently captured packets agree on priority (`selection_test.go:1862`).

## Decision

Build from the concrete selector’s role, the local candidate and the caller’s nomination intent. Use the existing STUN types and role encoder. Each new check gets a fresh transaction ID, remote-then-local username, peer-reflexive priority, optional piggyback attributes requested once, remote-password integrity and final fingerprint. Both nomination paths include USE-CANDIDATE. An enabled positive renomination value additionally emits the configured nomination attribute before integrity. Ordinary nomination, enabled-zero and disabled-positive retain their present wire shape. Preserve the existing ordering of role, priority, nomination and extension attributes in their respective paths. Preserve the send path’s consent check, pending-request metadata and stats, and each caller’s existing logged or returned construction errors.

**Owner’s design.** A private Agent construction step owns the wire ordering. Each of the four senders supplies only the facts that vary and retains its scheduling and sending decision. The role selected by the caller can differ from what a fresh read of the Agent flag would suggest. The existing STUN library owns encoding, integrity, fingerprint and decoding.

**Do not do this.** Inferring the role anew or deriving USE-CANDIDATE solely from a positive value would change packets. Revisit: none: rejected on merit. A generic STUN message factory would also have to model incoming transaction IDs on responses and same-packet server-discovery retries. Revisit only if those operations acquire an independent demonstrated construction obligation. A helper for appending the final attributes alone would leave the priority correction spread across four callers. Revisit: none: rejected on merit.

## Slice graph

| Slice | Disposition | Blocked by | Deliverable |
|---|---|---|---|
| B1 | New | None | Four outbound request paths share private construction |

### B1 — Compose the four outbound ICE checks

**Representation and ownership.** Supported domain: the existing controlling check, controlled check, ordinary nomination and renomination entry points. The private constructor owns common attributes and ordering. The existing STUN message and attribute types own wire representation. The canonical-subset guarantee covers the messages produced by these callers. Arbitrary inbound STUN encodings and discovery traffic are outside it. Sender policy and the piggyback queue retain their current owners. No persisted authority, new configuration, exported interface or transitional implementation is needed. Closure is not triggered: the four construction choices and the two optional-attribute decisions are covered by direct packet capture using existing test seams.

**Evidence and acceptance.** Characterize the four callers before refactoring. Decode a captured packet per caller using distinct credentials. Decode both consecutively captured nomination requests on the same pair and assert different transaction IDs. Verify request class, method, username, role/tie-breaker, priority, USE-CANDIDATE presence by intent and integrity with the remote password, plus a valid final fingerprint. For the existing extension branch, cover enabled-positive with a custom attribute and queued piggyback data, enabled-zero and disabled-positive. Inspect order before integrity and verify a single queue advance per build. Preserve existing build-error cases and pending-request handling. A pure builder test misses a caller passing the wrong role. The capture seam establishes outgoing behavior and existing connectivity tests exercise interoperability. No new public builder, fixtures for arbitrary STUN grammar, live servers or mutation campaign.

**Validation.** Run the modified capture cases, then `go test -run 'Test(BindingRequestPriorityAttr|SendNominationRequest|PiggybackingStateMachine|ControllingSelector_PingCandidate_BuildError|ControlledSelector_PingCandidate_BuildError)' .`. The work terminates on the listed wire cases, existing error paths and standard repository gates.

**Context and blast radius.** Read the four builders, `icecontrol.go:68`, `piggyback.go:206`, `agent.go:1630`, the named capture and renomination tests, and their current diff if newer than the contract. Existing work is new on the merged baseline. Call sites and the single private constructor fit one context. Effects to check are selector role, queue advancement, credentials, nomination tracking and error reporting. No changes to codecs, inbound parsing, key selection, transport timing, public options, or external dependencies are needed. Stop if a caller needs a wire-format or timing change to share construction.

**Slice audit.** Splitting out a helper first leaves it unused or keeps two construction paths for the same rule. Merging with pair accounting joins unrelated wire and traffic-statistics obligations. Both alternatives: none: rejected on merit. Existing callers are the entire dependency frontier for this slice. Private construction is shipped behavior, existing integrity enforcement stays with STUN, capture tests are verification aids, and tracking is metadata. No maintained verification tool or temporary seam.

## Operating discipline

The shared [review-loop](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/REVIEW-LOOP.md) and [contract-closure](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/CONTRACT-CLOSURE.md) baselines govern. Follow `$implement-architecture-slice` and the [program index](2026-12-07-architecture-deepening-program.md#delivery). Use the shared [design-cost policy](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/DESIGN-COST.md) for a scoped re-audit. Local certification is `task preflight BASE_REF=origin/main` on the pushed head. Wait for the post-ready `ci-required` result on that head, check the base, squash merge, write the dev-journal completion account and update the issue and OmniFocus pointers.
