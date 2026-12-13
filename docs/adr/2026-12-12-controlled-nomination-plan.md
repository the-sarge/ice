# Numbered nomination order implementation plan

Accepted 12 December 2026. Track 3 of 6 in the [ICE connectivity program](2026-12-12-architecture-deepening-program.md). Keep the newest valid numbered choice when checks finish out of order. The independent slice is N1. The [December 7 decisions](2026-12-07-architecture-deepening-program.md) on relay ownership, application accounting, outbound checks and gathering notifications stand. See the program tracker for the publication discussion and audit history.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam to remove |
|---|---|---|---|---|
| N1 | New | Prevent late checks from reversing numbered nominations | None | None |

## N1. Prevent late checks from reversing numbered nominations

**Current shape.** `selection.go:303–346,421–469` accepts strictly increasing numbered requests, yet a waiting pair retains only a flag (`candidatepair.go:100`). `selection.go:371–413` then consults priority. With two pending nominations, higher-priority 5 beat newer 10 in both success orders. With two valid pairs 10 won. A subsequent distinct check could revive 5, whereas replaying a consumed response did not.

**Decision.** The controlled selector owns numbered choice on the Agent loop. Distinguish the highest value admitted from the highest value already applied. Use explicit presence so zero is valid. After the first value, a new numbered request must exceed the admitted maximum. Keep the latest accepted pending number per logical pair. On immediate validity or a matching later success, consume that choice once. Apply it only when it advances the applied maximum, including when it confirms the current pair without switching. Preserve the route until a newer choice is usable. A previously accepted lower choice may carry traffic first, even while a higher one waits. An older success cannot roll back the selected numbered route.

**Preservation and non-goals.** Carry pending identity through same-address remote replacement (`agent.go:1102–1109,1159–1169`). A fresh selector after role or generation change starts clean (`agent.go:2230–2258`, `gather.go:392–409`). Preserve unnumbered priority comparisons, mixed-request admission, ICE Lite immediate handling, the custom handler’s independent choice, controlling-side scheduling, transaction and address checks, configured attributes, acknowledgement, timing and piggyback delivery. The controlled selector consumes a pending ordinary intent on its first eligible success, even if priority prevents a switch. Keep the current immediate and deferred ordinary priority rules. Applying or confirming a numbered choice supersedes earlier pending ordinary intents. When both forms are waiting on a pair, retire any superseded intent and consume the pending number once. Never fall through from that spent choice to an older ordinary request. An ordinary nomination newly received after numbered application is a fresh decision under the existing priority rules. Preserve those semantics across replacement and discard pending selector intent on reset. This is the project’s numbered extension policy.

**Rejected alternatives.** Do not do this. A pending boolean loses order. A global last-received value alone can suppress the only valid pending path. Ordering by response arrival reverses newer choices. Replacing the pair’s remote in place changes retained endpoint views. Revisit each alternative — none: rejected on merit.

**Owner’s design, adopted.** One controlled selector on the Agent loop owns numbered admission, pending values keyed by stable pair ID and applied order. Use the existing selection transition at `agent.go:569` for an actual switch. The ordinary nomination flag must not mirror pending numbered state. This keeps the decision in the existing module.

**Scope and authority.** New slice, no blocker or unmerged prerequisite. Use existing in-memory authority only. No newly authoritative persisted fact, transitional representation, double open or removal slice. Existing behavior outside this contract remains in place.

**Blast radius.** Bound state by the current checklist, remove consumed or retired intents and discard selector state on reset. No per-payload work or new asynchronous delivery. Keep the current transaction checks before promotion and the existing callback order, retaining pair statistics even when a choice is stale. Preserve exported signatures, schemas, authentication, trust assumptions and dependencies. No known untraced effect inside this scope.

**Representation contract.** Canonical-subset guarantee for accepted 24-bit nomination values held in uint32 decoded by `renomination.go:32` at the configured attribute and for valid pair identities and matched response transactions supplied by the Agent. Preserve ordinary handling of absent or undecodable values. No wire grammar, counter wrap or new retry contract. Peers may reorder valid choices and replies. Preserve the existing authentication and response matching gates. This domain and the finite evidence below apply to both acceptance criteria.

**Artifact classes.** The changed behavior is shipped. The owner’s invariant check is required safety enforcement within that behavior. Tests and local fixtures are verification aids. No maintained aid or blocking exception is approved. Plans, issues, tasks and receipts are process metadata.

**Contract closure.** A stale decision can reverse a working route across independent validity, replacement and reset paths. The selector must advance applied numbered order monotonically within one selector lifetime.

| Supported class | Disposition at the controlled selector | Terminating evidence | Status |
|---|---|---|---|
| Pending A5 and B10, A has higher priority | Allow A then B or B alone. End at B regardless of success order. | Drive both reply orders and inspect callback sequence and selected pair. | Covered by plan |
| Already valid or same pair | Advance immediately. A larger value on the selected pair advances order without another callback. | Admit A5, validate B10, finish A. Separately, with B selected, accept a pending A15, confirm B20, then validate A. | Covered by plan |
| Stale, equal or consumed | Keep acknowledgement rules. A later fresh check has no spent choice. A duplicate response remains unmatched. | Distinct second A success versus replay of the original response. Preserve timing on the legitimate success. | Covered by plan |
| Replacement and reset | Use the current endpoint for the same ID. Drop old numbered intent on selector reset. | Replace the remote before success. Separately change role and restart, then admit a lower fresh value. | Covered by plan |
| Spent ordinary intent | A second valid success can update measurements without exercising a spent choice. | Select ordinary A, apply B10, then complete another outstanding A transaction. Expect only A then B callbacks, B retained and valid timing updates. | Covered by plan |
| Overlapping pending intents | A newer applied number supersedes ordinary intent received earlier. A fresh ordinary nomination remains eligible. | Hold ordinary A and A5 pending. Apply B10 first. Finish A and another distinct A success. Expect only B until a genuinely new ordinary A request wins by priority. Also exercise the deferred branch at `selection.go:398–410,452–469` with A5 still waiting. After B10 applies, admit fresh ordinary intent for higher-priority A before its first success. That success consumes stale A5 and honors fresh ordinary priority. Expect B then A. A further distinct success updates measurements without another switch. | Covered by plan |
| Lite and custom | Preserve immediate Lite selection without a triggered check and the existing custom handler decision. | Use the named compatibility tests. | Covered by plan |

### Evidence for N1

**Regression first.** Start `TestControlledNumberedOrder` with two real pairs, the local packet capture adapter, distinct transactions and reversed successes. Observe selection notifications through the Agent as well as final IDs. Assert the working path stays selected while its challenger waits. A direct comparator test misses delayed success. Final selection alone misses rollback followed by recovery.

**Preservation checks.** Cover the matrix once at the handler seam including an absent versus zero initial value. Use distinct outstanding transactions for the spent and overlapping ordinary cases. Check callbacks and response measurements even when selection is unchanged. Existing tests cover symmetric response matching, priority, custom hooks and controlling-side order. No live network or new protocol conformance harness.

**Evidence budget.** Use one representative for each stated behavior and distinct failure or ordering above. Reuse controls that already demonstrate a case. Stop after these observations and the ordinary repository checks. No guard mutation, repetition campaign, extra timing threshold, platform expansion, hosted experiment or maintained test infrastructure.

**Dispatch context.** Read the cited ranges, `selection.go:414–482`, `renomination_test.go:137–192`, `selection_test.go:1085–1296`, and the named compatibility tests as needed. Limit the change to one selector lifetime and its selection calls. Keep outbound request construction and traffic accounting closed. Include this slice and its operating discipline, the referenced invariants and only the intervening diff in these paths. There is no unresolved predecessor review. One fresh context covers the owner change, focused tests, review fixes and verification.

**Slice decision audit.** Splitting immediate admission from later success would leave different ordering authorities. Joining S1 to inspect statistics during selection adds independent reporting work. This outcome is visible directly through selection without changing either statistics getter. Do not do this split or merge. Revisit either — none: rejected on merit.

**Approach stops.** Stop if stable pair ID is insufficient, a pending number must outlive the selector, or the change requires new packet formats, retry policy, custom handler precedence or controlling-side behavior.

### Acceptance criteria for N1

- [ ] A5 and B10 end on B in both success orders. A late or repeated success cannot undo a newer applied choice or emit an extra switch.
- [ ] Confirmed current choices advance order. Replacement, reset and ordinary selection retain the matrix dispositions. A spent or superseded ordinary choice cannot trigger a late switch. A fresh ordinary request and valid check side effects remain effective.

### Validation for N1

Run the new regression first, then the focused controls together with it.

```sh
go test . -run '^Test(ControlledNumberedOrder|RenominationAcceptance|ControlledSelectorNominationAcceptance|ControlledSelectorNominationDisabled|ControllingRenominationResponseOrder|BindingRequestHandler|HandleSuccessResponse_AsymmetricDiscarded|LiteControlledSelector_NoPingCandidate|RemoteReplacementPreservesQueuedSelectionCallbacksFIFO)$'
```

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern each slice, including review and verification findings, approach stops and semantic-family closure. No `Review-loop exception:` entry applies. Use the shared design-cost reference in a scoped re-audit. The review budget is one initial review and at most one ordinary replacement under those protocols.

Use `task preflight` against the current base for local certification of the final pushed head, including the full suite and race detector. Verify post-ready `ci-required` on that same head and diagnose failures before reruns. Follow the shared merge procedure. After merge, record the dev-journal completion account and reconcile issue and OmniFocus pointers before completing the slice task.
