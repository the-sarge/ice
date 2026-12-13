# Checking time on restart implementation plan

Accepted 12 December 2026. Track 1 of 6 in the [ICE connectivity program](2026-12-12-architecture-deepening-program.md). Give a new ICE generation its full initial checking interval, even during ongoing checks. The independent slice is D1. The [December 7 decisions](2026-12-07-architecture-deepening-program.md) on relay ownership, application accounting, outbound checks and gathering notifications stand. See the program tracker for the publication discussion and audit history.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam to remove |
|---|---|---|---|---|
| D1 | New | Give a restarted generation its full checking interval | None | None |

## D1. Give a restarted generation its full checking interval

**Current shape.** `gather.go:309–320,328–356,392–409` installs initial credentials separately and restarts on a subsequent local credential change. The Agent loop can remain in Checking. At `agent.go:429–466` the scheduler notices only a change of state. Failure clears candidates, pairs and pending requests (`agent.go:517–549`). With a ten-second allowance, a one-second check interval and an empty restart pass at 8.5 seconds, failure occurred at second 11 even when both credentials changed. Publishing a host can instead force contact and rearm the interval (`agent.go:997–1002,1335–1348,499–508`). Immediate publication at 8.5 seconds shifts the unfixed failure to 10.5 seconds.

**Decision.** The Agent loop owns the start of initial checking for the current generation. Invalidate that start at the successful restart transition. Establish it on the first checking cycle for that generation, keeping normal entry into Checking, even if several restarts precede a cycle. A queued wakeup evaluates current loop state. Preserve elapsed time on a rejected or unchanged gather, a new candidate, a role switch or a remote-only update. Use the existing strictly-greater-than comparison on a checking cycle and the existing interval calculation. A restart before checking starts does not run down a clock. Do not delay the start for candidates or replacement remote credentials.

**Preservation and non-goals.** Preserve first-gather remote state, role changes, disabled failure, explicit and default full/Lite timeouts, consent, post-connection disconnection recovery, ordinary restart cleanup, worker cancellation and FIFO notification semantics. Keep the current scheduler. Changing either local credential in a later successful pass is the project’s restart trigger.

**Rejected alternatives.** Do not do this. Faking a state change duplicates notifications. Extending the deadline on each pass or candidate can postpone failure indefinitely. A separate reset channel can race a queued contact. Generation changes are known on the loop already. Revisit each alternative — none: rejected on merit.

**Owner’s design, adopted.** The Agent owns both the generation transition and the initial checking clock on its loop. The scheduler supplies wakeups only. The notifier retains delivery ownership. This keeps the decision in the existing module.

**Scope and authority.** New slice, no blocker or unmerged prerequisite. Use existing in-memory authority only. No newly authoritative persisted fact, transitional representation, double open or removal slice. Existing behavior outside this contract remains in place.

**Blast radius.** One initial timestamp lifecycle per agent replaces inference from the prior state label alone. No independent timer, wait, callback, wire change or external clock. Failed still releases resources. The different failure time is observable to callers. Preserve exported signatures, schemas, authentication, trust assumptions and dependencies. No known untraced effect inside this scope.

**Representation contract.** Canonical-subset guarantee for validated Gather calls and serialized Agent checking cycles in the existing full and Lite modes. Gather resolves credentials and commits the generation. The loop reads that generation and the configured durations. No guarantee about wall-clock scheduling latency. Callers may restart while a check is pending. The risk is premature failure, without any change to credential verification. This domain and the finite evidence below apply to both acceptance criteria.

**Artifact classes.** The changed behavior is shipped. The owner’s invariant check is required safety enforcement within that behavior. Tests and local fixtures are verification aids. No maintained aid or blocking exception is approved. Plans, issues, tasks and receipts are process metadata.

**Contract closure.** Focused tests suffice. There is a material restart consequence but the elapsed-time decision has one serialized entry and a small set of directly controllable transitions. Contract closure is not triggered.

### Evidence for D1

**Regression first.** Start with `TestInitialCheckingGeneration` using Go virtual time, Gather, StartDial and the state callback. Hold connectivity unsuccessful. Advance 8.5 seconds into a ten-second allowance with one-second checks, restart with both credentials changed and publish a fresh host through a local adapter. Sample state at second 11 after draining pending work. No scheduled contact at that instant is required. Assert no premature failure, no duplicate Checking event, and eventual failure on the first scheduled check strictly beyond a full new window. Anchor that expectation to the first new cycle. Keep one fresh host candidate observable until failure, then confirm release. A state callback alone misses premature candidate deletion.

**Preservation checks.** Repeat the credential decision once with only the password changed. Contrast a same-credential pass, a rejected pass, a role change and a remote-only update with the original schedule. Exercise disabled failure beyond the ordinary deadline. Use the existing first-gather, restart, regather, failure-cleanup and Lite default tests for the remaining controls. Virtual time covers the logic. Production wakeup latency is outside the guarantee.

**Evidence budget.** Use one representative for each stated behavior and distinct failure or ordering above. Reuse controls that already demonstrate a case. Stop after these observations and the ordinary repository checks. No guard mutation, repetition campaign, extra timing threshold, platform expansion, hosted experiment or maintained test infrastructure.

**Dispatch context.** Read the generation and checking ranges above, `agent.go:408–427,2230–2258`, `agent_options_test.go:136–247`, and the named tests. One loop decision and its generation trigger fit together. The earlier first-gather branch addressed remote initialization, already separate on main. Include this slice and its operating discipline, the referenced invariants and only the intervening diff in these paths. There is no unresolved predecessor review. One fresh context covers the owner change, focused tests, review fixes and verification.

**Slice decision audit.** Splitting credential detection from expiry would leave a signal with no observable effect. Joining H1 because it also uses Gather would couple timing to independent address policy. The clock works with an empty candidate set, and H1 can be demonstrated before checks begin. Do not do this split or merge. Revisit either — none: rejected on merit.

**Approach stops.** Stop if resetting the clock requires a new goroutine, a public state transition, different timeout defaults, delayed start until signaling arrives, or changes to the accepted gather completion contract.

### Acceptance criteria for D1

- [ ] The restarted generation remains in Checking with its fresh candidate at the second-11 observation. Cleanup occurs on the first cycle strictly beyond the allowance measured from the first new cycle.
- [ ] Unchanged or rejected gathers and changes without a local restart do not buy additional time. Disabled failure stays disabled and the state callback receives no synthetic transition.

### Validation for D1

Run the new regression first, then the focused controls together with it.

```sh
go test . -run '^Test(InitialCheckingGeneration|ConnectionStateConnectingToFailed|ConnectionStateFailedDeleteAllCandidates|AgentRestart|FirstGatherSet0generation|RegatherCompletesWithoutRestart|ICELiteDisconnectedTimeoutDefault|GatherQueuedCompletionDeliversFIFOAfterNextGather)$'
```

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern each slice, including review and verification findings, approach stops and semantic-family closure. No `Review-loop exception:` entry applies. Use the shared design-cost reference in a scoped re-audit. The review budget is one initial review and at most one ordinary replacement under those protocols.

Use `task preflight` against the current base for local certification of the final pushed head, including the full suite and race detector. Verify post-ready `ci-required` on that same head and diagnose failures before reruns. Follow the shared merge procedure. After merge, record the dev-journal completion account and reconcile issue and OmniFocus pointers before completing the slice task.
