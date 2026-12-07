# Candidate-pair traffic accounting implementation plan

Accepted 7 December 2026. Track 2 of 4 in the [ICE architecture deepening program](2026-12-07-architecture-deepening-program.md). The plan defines one independent change, P1. Each slice’s evidence budget permits one initial review and at most one replacement under the shared review policy. Publication discussion holds the audit evidence.

## Outcome and current shape

Application traffic still belongs to one candidate-pair ID when a signaled remote supersedes a peer-reflexive remote at the same transport address. A write that crossed the replacement must appear in the current pair's application packet and byte totals.

`transport.go:157` and `transport.go:212` acquire a pair before performing I/O and credit the returned byte count afterward. `candidate_base.go:420` similarly credits a received packet on a loaded selected pair. `agent.go:1101` copies atomics to a fresh pair, then `agent.go:1164` publishes it under the same ID. A completion on the retired record can therefore disappear from the published statistics. The pair-info getter supplies the ID (`transport.go:172`), while `agent.go:2036` returns a detached copy of the two endpoints. A custom binding handler can retain a live pair (`selection.go:162`).

## Decision

Keep one application traffic-accounting record for the lifetime of each live logical pair. Both endpoint versions read and update its packet totals, byte totals and last-application-packet timestamps in both directions. Initialize live ownership before exposing a pair, retain independent zero-value behavior for standalone/detached pairs, and preserve the existing atomic alignment requirements on 386. Earlier live views may see advancing traffic totals while their original remote stays fixed. Retain loop-local copying for consent, nomination, connectivity-check statistics and other transition state. Keep selected and nominated holder updates, prior priority and the normal role-change invalidation. New, unrelated pair IDs start independent traffic histories.

**Owner’s design.** The pair owns accounting. Give both versions access to that owner. This removes the handoff of live counters without requiring writes to look up the pair again or serialize on the Agent loop. Preserve the current meaning of a positive partial write, inclusion of bytes actually written, and the distinct connection-level counters.

**Do not do this.** Mutating the original remote in place changes earlier views and queued callbacks. Serializing I/O on the loop or taking a second lookup per packet adds work and lifecycle coupling to the steady-state path. Sharing the entire pair makes consent and role state live across endpoint views. Revisit: none: rejected on merit. Defer any redesign of selector holders or receive-cache publication until it has an independent demonstrated requirement.

## Slice graph

| Slice | Disposition | Blocked by | Deliverable |
|---|---|---|---|
| P1 | New | None | Continuous accounting on the published pair across replacement |

### P1 — Keep packet accounting across remote replacement

**Owner, domain and closure.** The trusted domain is an in-process live pair, its successive endpoint views, and application packet completions accepted by the existing update methods. The pair’s shared traffic record alone mutates the six application measurements. The Agent owns selection, replacement and consent, and the connection keeps its existing independent totals. The canonical-subset guarantee is per completed update observed after synchronization. It adds no atomic multi-field snapshot guarantee while traffic is in flight. No persisted authority or temporary second representation is introduced. Concurrent independent producers and publication can discard completed updates, so use these semantic classes.

| Semantic class | Disposition and terminating evidence | Status |
|---|---|---|
| Ordinary and ID-targeted writes obtained an old view | Finish each write once after replacement. Compare successful byte count, current pair ID, counters and activity timestamp. | Regression first |
| Receive credit against an earlier view | Credit through the receive accounting seam using the retained view, and read from the published pair. Existing receive tests cover packet ingestion. | In scope |
| New identity, detached view or zero value | Fresh or detached traffic histories start independently. Zero value remains safe for existing update/getter methods. Nonpositive updates retain existing semantics. | Preserve |
| Selection and role changes | Earlier and later callback payloads retain their respective remote descriptions in FIFO order. Existing selection, priority, consent and remote-cache tests still pass. | Preserve |

**Evidence and acceptance.** Begin with a blocked three-byte `WriteToPair` against an existing ID. Replace the peer-reflexive remote through Agent admission, resume the write, and assert one additional packet and three additional bytes in the selected-pair stats. Use that case once through `Conn.Write` as well. Cover receive credit once on the old view and retain the old endpoint and distinct new view across a queued callback. Confirm isolated fresh/zero values and the allocation-free UDP read/write contract. A successful write alone misses the defect, while an isolated counter test misses replacement wiring. The packet-level test does not require packet traffic to be counted after a failed zero-byte write.

**Validation.** Run the new focused cases, then `go test -run 'Test(HandlePeerReflexive|ConnWritesRejectExpiredConsent|UDPConnReadWriteDoesNotAllocate)' .`. Existing local preflight covers races and the Linux/386 cross-build. Preserve 64-bit atomic alignment by construction. Evidence ends with the listed examples and ordinary repository gates, with no extra platform matrix, timing threshold or mutation.

**Context, blast radius and stop.** Read this slice, the application fields and accessors in `candidatepair.go:24–61,199–255`, the two write paths, receive credit, `agent.go:1101–1207,2036–2052,2123–2131`, the stats getters and the referenced tests. Limit history to changes in those operations since this plan. The unmerged `conn-packet-counts` branch proposes connection-level packet getters. Its diff does not address candidate-pair replacement and is outside the baseline. Wire packets, exported method shapes, consent checks, cache policy and transport acquisition remain owned by their existing modules. The change must fit one traffic record and its callers. Stop if stable endpoints, independent public zero values, or the no-per-packet-allocation contract require expanding the public model or moving I/O onto the Agent loop.

**Slice audit.** Splitting sent and received traffic would leave two owners for one application accounting contract. Merging with relay admission would couple a reporting change to connection lifetimes. Both alternatives: none: rejected on merit. The accounting fix has no dependency on how candidates were gathered. Changed pair behavior is shipped, atomic updates enforce concurrency correctness, tests are verification aids and tracking is metadata. No transitional adapter or maintained proof tool is needed.

## Operating discipline

The shared [review-loop](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/REVIEW-LOOP.md) and [contract-closure](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/CONTRACT-CLOSURE.md) baselines govern. Follow `$implement-architecture-slice` and the [program index](2026-12-07-architecture-deepening-program.md#delivery). Use the shared [design-cost policy](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/DESIGN-COST.md) for a scoped re-audit. Local certification is `task preflight BASE_REF=origin/main` on the pushed head. Wait for the post-ready `ci-required` result on that head, check the base, squash merge, write the dev-journal completion account and update the issue and OmniFocus pointers.
