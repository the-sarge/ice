# Selected pair statistics implementation plan

Accepted 12 December 2026. Track 6 of 6 in the [ICE connectivity program](2026-12-12-architecture-deepening-program.md). Report recorded connectivity checks consistently in both candidate pair views. The independent slice is S1. The [December 7 decisions](2026-12-07-architecture-deepening-program.md) on relay ownership, application accounting, outbound checks and gathering notifications stand. See the program tracker for the publication discussion and audit history.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam to remove |
|---|---|---|---|---|
| S1 | New | Report recorded check measurements in selected pair statistics | None | None |

## S1. Report recorded check measurements in selected pair statistics

**Current shape.** `agent_stats.go:12–60` populates connectivity measurements for a checklist entry. `agent_stats.go:65–112` reads the selected pair directly and omits three counts and six timestamps. After a round trip the selected view counted one received response with neither response timestamp. `stats.go:10–72,108–124` exposes the same result type. Application accounting is already owned by the logical pair (`candidatepair.go:211–244`).

**Decision.** Use one materialization of CandidatePairStats from a pair on the Agent loop. Use it from both getters. Supply RequestsSent, RequestsReceived and ResponsesSent plus FirstRequestTimestamp, LastRequestTimestamp, FirstResponseTimestamp, LastResponseTimestamp, FirstRequestReceivedTimestamp and LastRequestReceivedTimestamp from the same accessors as the checklist. Preserve ResponsesReceived, IDs, state, nomination, traffic and round-trip measurements. Timestamp remains the collection time of that reading.

**Preservation and non-goals.** Keep direct selected lookup, checklist order, missing selection and closed-loop behavior. Preserve legitimate zero values and the existing application traffic ownership across endpoint replacement. Keep unsupported fields unchanged. No coherent snapshot promise during concurrent updates.

**Rejected alternatives.** Do not do this. Copying a second field list invites drift. Scanning the checklist for the selected pair adds work and identity matching. Updating a second statistics cache on each packet creates independent state. Revisit each alternative — none: rejected on merit.

**Owner’s design, adopted.** Candidate pairs keep the existing measurement writers. The Agent statistics module owns the sole field mapping for both loop-confined reads. Each reading owns its collection timestamp. This keeps the decision in the existing module.

**Scope and authority.** New slice, no blocker or unmerged prerequisite. Use existing in-memory authority only. No newly authoritative persisted fact, transitional representation, double open or removal slice. Existing behavior outside this contract remains in place.

**Blast radius.** Previously missing zero values can become populated for callers. Preserve result types and selection cost independent of checklist length. Extra reads occur only at collection. No change to concurrent updates, wire data or packet costs. Preserve exported signatures, schemas, authentication, trust assumptions and dependencies. No known untraced effect inside this scope.

**Representation contract.** Canonical-subset guarantee for the two existing getters reading the same selected checklist pair with no intervening updates. The pair accessors own measurement values and CandidatePairStats defines the public representation. Collection timestamps can differ. Callers may read an idle pair through either getter. The risk is misleading reporting. This domain and the finite evidence below apply to both acceptance criteria.

**Artifact classes.** The read projection is shipped behavior. There is no new safety enforcement. Tests and local fixtures are verification aids. No maintained aid or blocking exception is approved. Plans, issues, tasks and receipts are process metadata.

**Contract closure.** Contract closure is not triggered. This is a read-only projection over a fixed field set. A quiet pair with independently known measurements and the existing absence cases exercise the decision directly.

### Evidence for S1

**Regression first.** Start `TestSelectedPairCheckMeasurements` with a selected checklist pair. Record distinguishable request and response measurements through existing pair update methods. With the pair idle, assert independently expected nonzero counts and distinguishable first and last instants in both public getters, then compare the other populated fields apart from collection time. Equality alone misses a common omission or transposed fields.

**Preservation checks.** Include a fresh pair with no checks and a missing selection. Keep existing checklist, selected pair and replacement accounting tests. Inspect the direct selected lookup and error returns. This seam covers projection. Concurrent snapshot consistency remains outside the guarantee.

**Evidence budget.** Use one representative for each stated behavior and distinct failure or ordering above. Reuse controls that already demonstrate a case. Stop after these observations and the ordinary repository checks. No guard mutation, repetition campaign, extra timing threshold, platform expansion, hosted experiment or maintained test infrastructure.

**Dispatch context.** Read the two getters, exposed fields, pair measurement accessors and named tests. A single read projection is sufficient. The earlier traffic-accounting plan is a preservation constraint only. Include this slice and its operating discipline, the referenced invariants and only the intervening diff in these paths. There is no unresolved predecessor review. One fresh context covers the owner change, focused tests, review fixes and verification.

**Slice decision audit.** Splitting counters and timestamps would leave the same field mapping inconsistent and duplicate the fixture. Merging N1 adds protocol decisions unnecessary to read a quiet pair. The previously merged traffic record stays in place. Do not do this split or merge. Revisit either — none: rejected on merit.

**Approach stops.** Stop if matching the recorded fields requires new measurement writers, a changed public result, packet-path synchronization or changing the previously accepted replacement semantics.

### Acceptance criteria for S1

- [ ] Both getters expose the three counters and six check timestamps with independently expected values and agree on an idle pair except for collection time.
- [ ] No selection still returns false with an empty result. The selected lookup stays direct and no second measurement writer is introduced.

### Validation for S1

Run the new regression first, then the focused controls together with it.

```sh
go test . -run '^Test(SelectedPairCheckMeasurements|CandidatePairsStats|SelectedCandidatePairStats|ConnWriteToPairRetainsAccountingAcrossRemoteReplacement|CandidatePairReceiveAccountingAcrossRemoteReplacement)$'
```

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern each slice, including review and verification findings, approach stops and semantic-family closure. No `Review-loop exception:` entry applies. Use the shared design-cost reference in a scoped re-audit. The review budget is one initial review and at most one ordinary replacement under those protocols.

Use `task preflight` against the current base for local certification of the final pushed head, including the full suite and race detector. Verify post-ready `ci-required` on that same head and diagnose failures before reruns. Follow the shared merge procedure. After merge, record the dev-journal completion account and reconcile issue and OmniFocus pointers before completing the slice task.
