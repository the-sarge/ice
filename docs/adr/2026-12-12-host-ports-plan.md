# Advertised host ports implementation plan

Accepted 12 December 2026. Track 5 of 6 in the [ICE connectivity program](2026-12-12-architecture-deepening-program.md). Preserve distinct public ports while keeping the original UDP listener for traffic. The independent slice is W1. The [December 7 decisions](2026-12-07-architecture-deepening-program.md) on relay ownership, application accounting, outbound checks and gathering notifications stand. See the program tracker for the publication discussion and audit history.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam to remove |
|---|---|---|---|---|
| W1 | New | Keep distinct advertised ports on shared UDP hosts | None | None |

## W1. Keep distinct advertised ports on shared UDP hosts

**Current shape.** `gather.go:753–758,793–836` checks a pass-local host key with the original port before applying `rewriteCandidatePort` at `gather.go:447–456`. `address_rewrite_rule.go:294–326` already owns rule precedence. `candidate_base.go:620–640,800–809` compares resolved transport and advertised values. Two listeners on local port 1234 mapping to the same public IP with ports 4321 and 4322 published only the first port. Reversing listener order reversed the survivor.

**Decision.** In shared UDP host gathering, resolve the final port using the existing mapper, original listener IP, empty mux interface name and original port before checking for duplicates. Add that result to the existing comparison. Keep the original port as well as the advertised address, location flag and any existing family or name distinction. Acquire from the original listener (`udp_mux_multi.go:50–59`), construct the resolved transport with the original port and publish the computed port once. Keep the existing insertion point after addCandidate returns without error. Preserve identical mappings with the same original port as one proposal.

**Preservation and non-goals.** Retain current matching precedence, fallback to the original port, privacy filtering, failure cleanup and direct or relay handling. Keep listener selection and the general candidate equality contract unchanged. No new listener identity policy or new port rule syntax.

**Rejected alternatives.** Do not do this. Comparing only advertised endpoints merges distinct original ports. Using the external port to acquire a handle or construct its resolved transport can misroute traffic. Relying solely on later deduplication opens avoidable handles and risks closing shared resources. Revisit each alternative — none: rejected on merit.

**Owner’s design, adopted.** The existing address mapper alone selects the port. The UDP host gatherer owns one local duplicate comparison before acquisition. The candidate stores the public result. The mux remains authoritative for the original listener. This keeps the decision in the existing module.

**Scope and authority.** New slice, no blocker or unmerged prerequisite. Use existing in-memory authority only. No newly authoritative persisted fact, transitional representation, double open or removal slice. Existing behavior outside this contract remains in place.

**Blast radius.** One extra comparison dimension and earlier lookup on the gather worker. An additional distinct candidate may legitimately allocate its own handle and form a pair. Keep the same cleanup and no new per-packet or global state. Preserve exported signatures, schemas, authentication, trust assumptions and dependencies. No known untraced effect inside this scope.

**Representation contract.** Canonical-subset guarantee for valid shared UDP host listener addresses and accepted host rewrite rules. WithAddressRewriteRules validates port mappings through sanitizeAddressRewriteRule and validPortMapping (`agent_options.go:128–144,190–224`). The existing rewrite mapper owns precedence and resolution over accepted rules. The mux provides original addresses. The supported comparison is scoped to one host pass, without changing equality across passes. Operators may list overlapping listeners in either order. Preserve usable endpoints without changing who can bind. This domain and the finite evidence below apply to both acceptance criteria.

**Artifact classes.** The changed behavior is shipped. The owner’s invariant check is required safety enforcement within that behavior. Tests and local fixtures are verification aids. No maintained aid or blocking exception is approved. Plans, issues, tasks and receipts are process metadata.

**Contract closure.** Contract closure is not triggered. The order-sensitive route loss is material but the single private comparison and its port combinations are directly testable at the host interface.

### Evidence for W1

**Regression first.** Start `TestMuxHostPortIdentity` with two real child muxes over distinct local packet adapters behind MultiUDPMuxDefault. Configure two local IPs with port 1234, a common public IP and 4321 versus 4322. Run both input orders. Check callback and stored endpoint sets, then send through each candidate and inspect which child wrote. A stub that always returns the first listener cannot establish routing.

**Preservation checks.** Check original 1234 versus 1235 mapping to the same public port retains both. Check identical original and public port mappings acquire once. Force one acquisition or admission failure and verify the relevant handle cleanup and no false successful entry. Reuse existing rule validation, host append, direct port and mux lookup tests. The test covers local routing. External NAT availability is outside its scope.

**Evidence budget.** Use one representative for each stated behavior and distinct failure or ordering above. Reuse controls that already demonstrate a case. Stop after these observations and the ordinary repository checks. No guard mutation, repetition campaign, extra timing threshold, platform expansion, hosted experiment or maintained test infrastructure.

**Dispatch context.** Use the cited ranges, `gather.go:742–837`, `udp_mux_multi.go:23–90`, `gather_test.go:2720–2790,3806–3847` and named controls. One call to an existing rule owner and one local key fit one change. The older TCP append branch governs a different listener. Include this slice and its operating discipline, the referenced invariants and only the intervening diff in these paths. There is no unresolved predecessor review. One fresh context covers the owner change, focused tests, review fixes and verification.

**Slice decision audit.** Splitting rule resolution from comparison would provide no observable correction. Merging H1 just to touch the same key is unnecessary. The reproducer uses one family and the existing policy. Preserve whatever family discrimination is present at integration. Do not do this split or merge. Revisit either — none: rejected on merit.

**Approach stops.** Stop if both routes cannot survive without changing global equality, extending mapper syntax, changing relay ownership or publishing an original address suppressed by the configured rules.

### Acceptance criteria for W1

- [ ] Both listener orders publish 4321 and 4322 and each sends through the corresponding original listener.
- [ ] Distinct original ports remain distinct. A true duplicate opens only one handle and admission failure retains existing cleanup.

### Validation for W1

Run the new regression first, then the focused controls together with it.

```sh
go test . -run '^Test(MuxHostPortIdentity|AddressRewritePort|AddressRewriteMapper|AddressRewritePortValidation|GatherAddressRewriteAppendHostMux|MultiUDPMuxUsage|MultiUDPMux_GetConn_NoUDPMuxAvailable)$'
```

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern each slice, including review and verification findings, approach stops and semantic-family closure. No `Review-loop exception:` entry applies. Use the shared design-cost reference in a scoped re-audit. The review budget is one initial review and at most one ordinary replacement under those protocols.

Use `task preflight` against the current base for local certification of the final pushed head, including the full suite and race detector. Verify post-ready `ci-required` on that same head and diagnose failures before reruns. Follow the shared merge procedure. After merge, record the dev-journal completion account and reconcile issue and OmniFocus pointers before completing the slice task.
