# Gather completion notifications implementation plan

Accepted 7 December 2026. Track 4 of 4 in the [ICE architecture deepening program](2026-12-07-architecture-deepening-program.md). The plan defines one independent change, G1. Each slice’s evidence budget permits one initial review and at most one replacement under the shared review policy. Publication discussion holds the audit evidence.

## Outcome and current shape

Describe and characterize the existing completion behavior through `Gather` and `OnCandidate`. A pass that reaches completion queues a nil candidate. Superseding an unfinished pass suppresses its completion. Already queued notifications remain ordered and can be delivered after a later call returns. A nil notification has no per-call identity.

`gather.go:309` currently promises a completion for each pass. `gather.go:344–376` cancels the prior pass and joins its workers outside the Agent loop before the next workers reuse muxes. `agent.go:1393` checks cancellation before local admission. `agent.go:2096` checks context, generation and gathering state on the loop before queueing completion. `agent_handlers.go:88` drains queued values in arrival order and `agent_handlers.go:37` looks up the handler at delivery. First gather preserves preexisting remote state. Later gathers with unchanged local credentials preserve the ICE generation. Changing either local credential on a later pass restarts ICE (`gather.go:386`).

## Decision

Update the public comments and add two deterministic characterization cases. Keep cancellation, credential transitions, worker ordering, generation checks, callback queue and shutdown semantics in their existing owners. The Agent loop decides when a pass has completed. The notifier delivers previously queued values in order. This slice ships an accurate caller contract and locks in the observed overlap behavior through ordinary tests.

**Owner’s design.** The existing context, snapshot and completion signal already distinguish pass lifetime from ICE generation. A new pass object would leave the observable callback ambiguity intact. Revisit a broader design only if a caller needs completion correlated to a particular call or a reproducible stale mutation reveals a missing lifetime rule.

**Do not do this.** Emitting a nil marker for every canceled pass, discarding queued notifications, tagging callbacks with a new pass ID or changing close/join behavior would change the callback contract. Revisit only on an accepted per-call reporting requirement. Timing sleeps in place of a deterministic handoff make the two cases indistinguishable under load. Revisit: none: rejected on merit.

## Slice graph

| Slice | Disposition | Blocked by | Deliverable |
|---|---|---|---|
| G1 | New | None | Two overlap cases and accurate public comments |

### G1 — Document and characterize overlapping gathers

**Representation, owners and scope.** Supported domain: two successive calls on one Agent, an installed callback, the current in-memory candidate stream and existing worker/notification queues. The trusted representation is the Agent’s on-loop completion decision followed by FIFO delivery. Example-level characterization of the two named overlaps is sufficient. No runtime code, persisted state, new mutation owner, transitional seam or exported interface change. Contract closure is not triggered: the two histories below directly distinguish all behavior this documentation change promises about those overlaps.

**Evidence and acceptance.**

1. Gate the first pass in local mux gathering. Use a two-invocation test mux with distinct first- and second-pass ports and an ordered record of entry and release. The existing single-use gate closes its entry channel on each invocation. Start the second pass with the same credentials before releasing the first. Observe the first worker exit before the second uses the mux. After the replacement worker finishes, snapshot credentials and candidates before closing the Agent. After callbacks drain, expect one completion, retained credentials, the second port and no first-port candidate in either the stream or saved list.
2. Hold the first candidate callback while the first pass completes and queues its nil. Start and finish a second gather that produces a distinguishable fresh host candidate on a different port, then release the handler. The remainder of the callback stream must be first nil, second-pass candidate, second nil. Both completion markers arrive after the second call returns. Record the actual producer completions and handler release. The candidate between the untagged nil values makes FIFO order observable.

Write both examples first as characterization tests. Use test channels, capture the pass completion signal on the Agent loop and wait for it outside the loop. Release the handler before graceful close drains callbacks. Read the observable stream through the public handler. A direct call to `completeGathering` can exercise an old generation but misses same-generation cancellation and delayed delivery. A wall-clock timeout may detect a hung test but does not establish ordering. The public comments on `Gather` and `OnCandidate` must describe both cases. No per-call outcomes are added.

**Validation.** Run the two new tests, then `go test -run 'Test(CompleteGatheringIgnoresOldGeneration|RegatherCompletesWithoutRestart|GatherUsesStartingUfragAcrossRestart|FirstGatherSet0generation)' .` and standard repository gates. The evidence ends with one deterministic example per case. Existing tests cover credential changes and remote-state preservation without multiplying each overlap by every network type.

**Context and blast radius.** Read `gather.go:309–434`, `agent.go:288–303,1386–1412,2096–2108`, `agent_handlers.go:23–41,78–110`, and the four named tests with the gated mux in `gather_test.go:2495`. No open implementation is carried forward. Limit governing changes to these admission, notification and worker sites. The scope fits one context because runtime semantics, close behavior, I/O, dependencies and data formats are unchanged. Stop if a new test requires changing runtime scheduling or an identifiable per-call completion. A failing characterization requires diagnosis and re-audit before changing the public promise.

**Slice audit.** Splitting comments from executable examples would release an ambiguous promise without evidence. Merging with relay admission would require unrelated TURN ownership decisions. Both alternatives: none: rejected on merit. A host-only mux provides the test adapter, so relay admission is not a dependency. The comments are shipped public documentation, tests and existing fixtures are verification aids, and the handoff is process metadata. No separately maintained harness.

## Operating discipline

The shared [review-loop](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/REVIEW-LOOP.md) and [contract-closure](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/CONTRACT-CLOSURE.md) baselines govern. Follow `$implement-architecture-slice` and the [program index](2026-12-07-architecture-deepening-program.md#delivery). Use the shared [design-cost policy](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/DESIGN-COST.md) for a scoped re-audit. Local certification is `task preflight BASE_REF=origin/main` on the pushed head. Wait for the post-ready `ci-required` result on that head, check the base, squash merge, write the dev-journal completion account and update the issue and OmniFocus pointers.
