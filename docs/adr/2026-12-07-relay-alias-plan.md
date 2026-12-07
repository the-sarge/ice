# Relay alias admission implementation plan

Accepted 7 December 2026. Track 1 of 4 in the [ICE architecture deepening program](2026-12-07-architecture-deepening-program.md). The plan defines one independent change, R1. Each slice’s evidence budget permits one initial review and at most one replacement under the shared review policy. Publication discussion holds the audit evidence.

## Outcome and current shape

A TURN allocation can advertise several local relay addresses. If one address duplicates a candidate already registered on a different connection, ICE must still be able to use a later unique address on the new allocation. The TURN control transport must survive as long as its admitted relay needs it.

`gather.go:1474` supplies the allocation connection and a separate TURN client/control cleanup callback. `gather.go:1587` assigns that callback by address position. `agent.go:1354` disposes of gathered duplicates and returns success, which is indistinguishable to the gatherer from admission. `candidate_relay.go:92` invokes the callback even on a candidate that never started. `agent.go:1312` protects connections by exact handle identity after candidate cleanup. A fresh mux handle can require release even if another handle uses the same underlying socket.

## Decision

Keep endpoint ownership with relay gathering through filtering and candidate preparation. On the Agent loop, use the existing generation and duplicate decisions to distinguish actual admission from rejection before disposal or publication. Transfer the TURN control cleanup to the first admitted alias as part of that admission. A rejection cannot dispose of an allocation that another alias may use. If no alias takes ownership, release the supplied allocation and control resources in the relay path. Once ownership transfers, subsequent rejections and failed submissions leave teardown to the admitted owner. Preserve candidate construction failure handling, admission order, extensions, priority, pair formation, notifications, and existing group teardown behavior. The control hook has one owner even with multiple accepted aliases. Existing candidate aborts can each close the same raw packet connection during group shutdown.

**Owner’s design.** Make relay admission decide the fate of its own batch using the loop’s registration decision. Keep only admission facts across execution contexts and attach the hook before a candidate becomes observable. Construction and TURN I/O can remain outside the loop. An independently returned success flag arrives too late if duplicate disposal has already released the allocation.

**Do not do this.** Reassign cleanup after publication, treat a nil registration error as acceptance, or compare mux handles by address. Those choices respectively permit teardown before transfer, conflate acceptance with discard, or leak independently releasable handles. Revisit: none: rejected on merit. A redesign of all registration would couple public virtual registration and active TCP reentrancy to relay cleanup. Revisit only if another transport shows the same ownership defect. A universal single raw-socket close for several accepted aliases would change the teardown contract. Revisit only if a supported transport requires it.

## Slice graph

| Slice | Disposition | Blocked by | Deliverable |
|---|---|---|---|
| R1 | New | None | One independently usable change to relay admission and teardown |

### R1 — Keep accepted relay aliases writable

**Owner, domain and closure.** Actor: the local gathering worker with one allocated relay endpoint. Admission and publication belong to the Agent loop. The endpoint owns untransferred resources, then the first admitted relay owns the control hook. Trusted representations are the filtered alias list, the existing candidate equality rule and loop-owned admission result. The guarantee covers this canonical internal domain, including cancellation and a generation change. No persisted authority, public representation, transport acquisition change, or temporary dual owner is introduced. Distinct reachable rejection and ownership states can break connection lifetime, so the following classes bound closure.

| Class at the admission seam | Disposition and evidence | Status |
|---|---|---|
| All aliases filtered before registration | Release supplied resources immediately. Retain the existing rewrite-family filter test. | In scope |
| First alias duplicates a live candidate, later alias accepted | The old and new connections both remain writable. The new control hook waits for teardown and fires once. Use distinct counting connections and the real registration path. | Regression first |
| No alias admitted because of duplicates, stale generation, cancellation, or construction failure | Release this endpoint’s supplied resources, publish nothing from it and leave any original candidate intact. Exercise one representative per distinct exit using existing error-path cases where applicable. | In scope |
| Accepted alias followed by another accepted or rejected alias | Reuse the allocation and preserve the first accepted owner. Observe a write, then the control callback on teardown. A later error or cancellation cannot release resources twice. | In scope |
| Incomplete synthetic endpoint | Retain the existing ignored-input behavior. | Existing example |

**Evidence and acceptance.** Start with duplicate-first plus unique-second in the existing relay rewrite fixture. Observe the local list, actual I/O on a socket that fails writes after close, separate control and allocation counters, and the original candidate’s usability. Finalize the remaining rows with one example per distinct disposition or early exit. Use existing tests for normal multi-alias teardown, virtual duplicates, gathered duplicates and mux-handle independence. A close counter alone misses an advertised dead route. This fixture exercises the real Agent loop and registration with a substitute transport. Existing TURN gathering tests cover the outer acquisition path. No live TURN deployment, stress repetitions, mutation campaign or new maintained harness is required.

**Validation.** Run the new focused cases, then `go test -run 'Test(AddRelayCandidatesWithRewrite|CreateRelayCandidateErrorPaths|AddVirtualCandidateRejectsDuplicateWithoutClosing|AddCandidateClosesDuplicate|GatherCandidatesRelayProducesRelay)' .` and the standard exact-head gates. Receipt condition: the supported usable route can write and the ownership dispositions above hold.

**Context, blast radius and stop.** Read this slice, `gather.go:1474–1617`, `agent.go:1312–1413`, `candidate_relay.go:92`, candidate abort in `candidate_base.go:453`, and the cited test families. Compare only admission/disposal changes since this plan. The scope fits one context because only the relay allocation crosses the handoff. Preserve virtual duplicate ownership, the active TCP on-loop entry and existing mux release behavior. No dependency, wire format, access-control or data-path allocation change is needed. Stop if correctness requires changing public registration, all mux lifetimes or introducing a second cleanup owner.

**Slice audit.** Splitting disposition from ownership transfer would allow a green helper while the advertised route remains unusable. Merging with gathering-completion work would add a separate notification contract. Both alternatives: none: rejected on merit. The existing TCP mux append branch concerns mux address rewriting and supplies no required relay change. No incoming slice owns relay registration. The production admission and cleanup changes are shipped behavior and lifecycle enforcement, the tests and fixtures are verification aids, and this plan and its trackers are process metadata. No separately maintained verification aid or transitional seam is authorized.

## Operating discipline

The shared [review-loop](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/REVIEW-LOOP.md) and [contract-closure](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/CONTRACT-CLOSURE.md) baselines govern. Follow `$implement-architecture-slice` and the [program index](2026-12-07-architecture-deepening-program.md#delivery). Use the shared [design-cost policy](https://github.com/the-sarge/skills/blob/230e910452d7d26571ba914e19c5b5324baaa653/_shared/DESIGN-COST.md) for a scoped re-audit. Local certification is `task preflight BASE_REF=origin/main` on the pushed head. Wait for the post-ready `ci-required` result on that head, check the base, squash merge, write the dev-journal completion account and update the issue and OmniFocus pointers.
