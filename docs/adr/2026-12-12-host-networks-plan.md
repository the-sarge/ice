# Host network selection implementation plan

Accepted 12 December 2026. Track 2 of 6 in the [ICE connectivity program](2026-12-12-architecture-deepening-program.md). Admit newly gathered host candidates only for requested transport and IP family combinations. The independent slice is H1. The [December 7 decisions](2026-12-07-architecture-deepening-program.md) on relay ownership, application accounting, outbound checks and gathering notifications stand. See the program tracker for the publication discussion and audit history.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam to remove |
|---|---|---|---|---|
| H1 | New | Enforce the requested network for new host candidates | None | None |

## H1. Enforce the requested network for new host candidates

**Current shape.** `gather.go:58,124–145,215–221` normalizes the requested set. `net.go:63–77` discovers families, while `gather.go:538–581,591–660` reduces choices to transports. Shared UDP receives no set at `gather.go:549–554,742–775`. IPv4 loopback exposed UDP4 alongside TCP4 both for a TCP4-only request with a UDP mux and for a direct TCP4 plus UDP6 request. A later TCP4 pass can open an unnecessary UDP handle even if publication suppresses the duplicate.

**Decision.** The host gathering module must decide eligibility once per proposed result from the pass’s exact network set, before duplicate bookkeeping or connection acquisition. Carry the immutable pass policy to direct UDP, shared UDP and passive TCP, including multi-listener variants. Use the network type that the candidate will expose. Resolve a literal replacement with existing IP normalization. For a name, including masked mDNS, use the underlying interface or listener family while keeping the name. Preserve the original bind address. Keep candidate type, resolved transport and the family used for duplicate comparison consistent. A shared IPv6 mDNS candidate must not retain the IPv4 placeholder from `candidate_host.go:29–69`. For a masked shared UDP candidate, derive its NetworkType from the listener before publication. Leave its resolved address unset. Calling `setIPAddr` at `candidate_base.go:800–809` would also change equality, String and selected LocalAddr (`candidate_base.go:620–656`, `transport.go:232–238`). Keep the direct mDNS path’s existing local resolution.

**Detached selection.** `GetSelectedCandidatePair` copies both endpoints (`agent.go:2143–2159`). The copy helper reconstructs a masked host from the name and short transport (`candidate_base.go:734–760,782–789,1014–1018`). An unresolved name carries no family on the wire. Preserve the live host’s already determined network type when detaching the local masked candidate, alongside the ID and advertised name. Keep the resolved address unset on this shared path. The copy translates the authoritative value without making a second eligibility decision. Preserve remote and other candidate copies, existing copy errors and wire serialization.

**Preservation and non-goals.** Check each eligible append result separately. An excluded replacement cannot fall back to revealing its original. Keep rule order, discovery limits, location protection, existing IP and listener filters, defaults and the ability to use mux listeners absent from the interface snapshot. For passive TCP apply candidate eligibility before the single or bulk call and preserve the top-level LocalAddr check when available. Child binding compatibility hidden by `tcp_mux_multi.go:65–79` or other adapters is outside the network-type decision. Preserve existing paths and queued callbacks from earlier passes. Leave TURN transport, relay admission, reflexive gathering, mDNS traffic, active TCP, virtual and remote candidates alone. [IPv4-mapped interface classification (#22)](https://github.com/the-sarge/ice/issues/22) remains separate. Native four-byte masks and mapped sixteen-byte masks are an upstream interface parsing question.

**Rejected alternatives.** Do not do this. Multiplying two sets invents transports. Filtering only in `OnCandidate` leaves inadmissible paths stored and paired. Filtering all stored paths would remove previously negotiated candidates. Requiring membership in the interface snapshot would remove legitimate mux listeners. Revisit each alternative — none: rejected on merit.

**Owner’s design, adopted.** The pass’s host gathering module owns the exact network eligibility decision. The existing network type resolver translates the chosen address and protocol. The Agent loop keeps candidate admission, pairing and notifications at `agent.go:1335–1355`. This keeps the decision in the existing module.

**Scope and authority.** New slice, no blocker or unmerged prerequisite. Use existing in-memory authority only. No newly authoritative persisted fact, transitional representation, double open or removal slice. Existing behavior outside this contract remains in place.

**Blast radius.** Earlier rejection removes unnecessary binds and handles. Read only pass-local input on workers. No mutable policy on the Agent, extra listener enumeration, public option, packet work or new exposure of masked locations. Excluding ineligible networks can shrink the host list. Conversely, keeping a second eligible family for a name and port that previously collapsed at `gather.go:753–810` may add a handle, candidate, callback and matching pairs even with defaults. Both families can advertise the same name and port while their priorities or foundations differ. Keep existing signaling and remote resolution. Existing connectivity must survive. Preserve exported signatures, schemas, authentication, trust assumptions and dependencies. No known untraced effect inside this scope.

**Representation contract.** Canonical-subset guarantee for normalized NetworkType values in a successful local host pass, valid interface or mux addresses and existing rewrite outputs. Gather options own the allowed set. `networktype.go:122` and the host candidate constructor own network representation. Retain the current handling of invalid inputs and name resolution. Callers may combine families or mask locations. The risks are publishing an excluded address or exposing a hidden original. This domain and the finite evidence below apply to both acceptance criteria.

**Artifact classes.** The changed behavior is shipped. The owner’s invariant check is required safety enforcement within that behavior. Tests and local fixtures are verification aids. No maintained aid or blocking exception is approved. Plans, issues, tasks and receipts are process metadata.

**Contract closure.** A false admission can publish a prohibited route. Independent producers and address transformations warrant closure. The invariant is that each new host proposal is eligible in this pass before acquiring its transport. The host decision below covers the supported paths.

| Supported class | Disposition at host eligibility | Terminating evidence | Status |
|---|---|---|---|
| Direct UDP and passive TCP | Check exact combinations before listen or TCP acquisition, retaining bound-address checks. | On IPv4 request TCP4 plus UDP6. Observe only TCP4. Invert protocols to catch unwanted TCP4. | Covered by plan |
| Shared UDP and mux-only addresses | Apply the same decision before GetConn, including when UDP is absent. | TCP4 only acquires no UDP handle. A UDP4-only pass accepts only the IPv4 listener of a dual-family adapter. | Covered by plan |
| Rewrite changes family | Evaluate each output without widening discovery or revealing a replaced address. | UDP4 with an IPv6 replacement yields no host from it. Append retains the allowed original. | Covered by plan |
| Masked name or FQDN | Use backing family and distinguish eligible families sharing a name and port. | Observe UDP6 for a masked IPv6 listener. When both qualify, count both handles, stored identities and callbacks. Check the shared name and port in Address, Port and Marshal. Check that String reveals no listener IP and selected LocalAddr still has no resolved address on the masked shared path. Compare the detached local ID, family, masked name and port from GetSelectedCandidatePair with the live selected UDP6 host. | Covered by plan |
| Repeated pass | Preserve previously admitted identities, suppress new ineligible work. | Gather UDP4 then TCP4 with unchanged credentials. Check the original ID remains and the UDP open count does not increase. | Covered by plan |

### Evidence for H1

**Regression first.** Start `TestHostNetworkEligibility` with the two IPv4 failures above using public Gather and recording local adapters. Compare per-pass OnCandidate deliveries after completion, GetLocalCandidates by identity and acquisition counts. Storage alone misses a discarded handle. Callbacks alone miss suppressed candidates. For masked names, configure effective query-and-gather mode at the gathering seam if multicast is unavailable.

**Preservation checks.** Use the matrix cases once plus existing host, relay, reflexive, append, passive binding and repeated-gather controls. Inspect matching network types before pairing. With a corresponding remote candidate present, confirm that a rejected network produces no pair. Local adapters establish the host choice. Live multicast availability and external reachability are outside the guarantee.

**Evidence budget.** Use one representative for each stated behavior and distinct failure or ordering above. Reuse controls that already demonstrate a case. Stop after these observations and the ordinary repository checks. No guard mutation, repetition campaign, extra timing threshold, platform expansion, hosted experiment or maintained test infrastructure.

**Dispatch context.** Read the cited sections, `gather.go:458–496,674–710,775–837`, the named tests and the prior gather notification guardrail. Include the detached selection ranges above. The scope is one host proposal decision, its two producers and preservation of the resulting type in the existing copy path. Older branches for partial UDP binds and TCP append handling do not implement this policy. Include this slice and its operating discipline, the referenced invariants and only the intervening diff in these paths. There is no unresolved predecessor review. One fresh context covers the owner change, focused tests, review fixes and verification.

**Slice decision audit.** Splitting shared and direct gathering would leave one option with inconsistent meaning in a single pass. Merging W1 because it also touches the duplicate key would conflate network eligibility with port identity. H1 works with unchanged ports. W1 works with a single permitted family. Preserve the other key dimensions whichever lands first. Do not do this split or merge. Revisit either — none: rejected on merit.

**Approach stops.** Stop if an eligible path requires wider discovery, an altered public network option, unmasking a name, a new rewrite language, post-publication filtering or changing another candidate class.

### Acceptance criteria for H1

- [ ] The matrix admits only requested host combinations before acquisition and retains eligible alternatives, including named addresses of the correct family. The masked local IPv6 selection retains that family and masking in its detached view.
- [ ] No rejected proposal enters the stored list, pairing or callbacks. Changing options alone preserves earlier paths and queued deliveries.

### Validation for H1

Run the new regression first, then the focused controls together with it.

```sh
go test . -run '^Test(HostNetworkEligibility|TransportFilteringHostMatrix|TransportFilteringRelayMatrix|TransportFilteringSrflxMatrix|GatherCandidatesLocalTCPMuxSkipsUnboundInterfaces|GatherAddressRewriteAppendHostMux|MDNSLocalAddressFromTCPMux|RegatherCompletesWithoutRestart|GetSelectedCandidatePair)$'
```

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern each slice, including review and verification findings, approach stops and semantic-family closure. No `Review-loop exception:` entry applies. Use the shared design-cost reference in a scoped re-audit. The review budget is one initial review and at most one ordinary replacement under those protocols.

Use `task preflight` against the current base for local certification of the final pushed head, including the full suite and race detector. Verify post-ready `ci-required` on that same head and diagnose failures before reruns. Follow the shared merge procedure. After merge, record the dev-journal completion account and reconcile issue and OmniFocus pointers before completing the slice task.
