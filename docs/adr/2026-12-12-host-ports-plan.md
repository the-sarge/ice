# Advertised host ports implementation plan

Track 5 of 6 in the [ICE connectivity program](2026-12-12-architecture-deepening-program.md). [Track #35](https://github.com/the-sarge/ice/issues/35) owns live state. [Review evidence and open findings for PR #46](https://github.com/the-sarge/ice/pull/46#issuecomment-7664584876) explain the rework. The [December 7 decisions](2026-12-07-architecture-deepening-program.md) stand. This contract supersedes the independent delivery of W1. No other track is a prerequisite.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam |
|---|---|---|---|---|
| W0 | New | Attribute shared UDP check responses to the sender | None | None |
| W1 | Rework [#36](https://github.com/the-sarge/ice/issues/36) in [PR #46](https://github.com/the-sarge/ice/pull/46) | Keep distinct advertised ports on shared UDP hosts | W0 | None |

## W0. Attribute shared UDP check responses to the sender

**Outcome and current shape.** A local candidate that sends a connectivity check owns the local side of its response even if another handle reads it. A wildcard socket lists multiple addresses, yet GetConn reuses one [UDP mux registration](../../GLOSSARY.md#shared-sockets) per family and ufrag (udp_mux.go:156–238). Both shared handle forms read that registration’s queue (shared_packet_conn.go:30–209, udp_muxed_conn.go:89–139). A host can have a resolved transport port of 1234 and an advertised port of 4321 or 4322. Candidate equality distinguishes the advertised ports (candidate_base.go:620–640). Response symmetry compares transport endpoints and network only (selection.go:29–33). A reader for 4322 can therefore consume the success for 4321 and select the wrong pair. Even before W1, separately admitted hosts with this shape can exercise the entire transaction path.

**Owner’s design, adopted.** The Agent loop owns pending Binding requests and their match, retirement and effect on the current checklist. Extend the existing record (agent.go:35–44,1745–1777) with one private sender reference for each local UDP host on a mux-configured Agent, including custom handles. This follows the Agent-only option at agent_options.go:573–579 and the exclusion of direct UDP hosts at gather.go:557–562. Document and test that invariant. Resolve the actual host’s embedded candidateBase on send, including triggered checks sent from a base. Receive dispatch supplies that base directly (candidate_host.go:11–14, candidate_base.go:456–475). A private projection on the base can identify the same object through either view. Use the existing connection to recognize the underlying non-nil `*udpMuxedConn` through both sharedPacketConn and sharedAddrPortConn. Compare registration object identity, never interface equality on arbitrary PacketConns. No new Candidate or UDPMux interface requirement. Record the borrowed invariant in a comment or the shared-reader test. A wrapper’s refcount grants no transaction authority.

**Match before pair effects.** Keep the STUN library’s decoding and integrity checks, class and error-code filters. Resolve the pending transaction on the loop after authentication and before choosing a pair for consent, selector or error effects. Keep the current network, local transport and remote symmetry checks on the actual reader, including canonical address handling. For a recorded sender accept the same base or a different UDP host reader with demonstrably the same registration and symmetric transport. Reject an independent registration even at identical endpoints. Never substitute the sender before validating the receiving path. Use the sender with the current remote lookup and current pair, including after remote replacement (agent.go:756–764,1095–1176,1690–1700). Require exact live local identity through the same base for the pair. Never retain a stale pair pointer. An absent or retired sender cannot lend its transaction to a replacement.

**One decision.** Factor the existing pending lookup and consumption (agent.go:1819–1856) into a single loop-confined decision with class-specific prerequisites before removal. Carry the resolved match through success handling in both full selectors (selection.go:169–214,370–417). Adapt private callers and direct selector tests to exercise that decision. No second selector lookup of the transaction, second index, async handoff or parallel fallback on a failed sender check. Keep the Lite selector’s success no-op. Keep ordinary remote liveness behavior for authenticated unmatched traffic separate from pair credit. Never let an unmatched response revoke a sibling through the receiving candidate. For an opaque mux connection (udp_mux.go:25–30), require the exact sender base. A hidden shared queue can lose a cross-reader response, but cannot credit a different candidate. Cross-reader delivery through opaque handles is outside the guarantee. Keep direct UDP, TCP, relay and other non-host behavior unchanged. Preserve inbound requests, indications, application data, wire construction, and nomination ordering. No guarantee of destination attribution for unsolicited traffic or of external NAT reachability.

**Contract closure.** Incorrect selection or loss of consent is material across independently reachable success, error and cleanup paths. Canonical-subset guarantee for existing ICE Binding transactions with one live transaction ID, validated by the existing STUN decoder and Agent, and UDP host handles described above. The invariant is that the validated transaction can affect only its sending local path. The Agent owns the following dispositions. The mux supplies identity only.

| Semantic class | Required disposition and enforcement | Evidence |
|---|---|---|
| Controlling success including USE-CANDIDATE, controlled success with pending intent | After match check consent on the sender, consume once, and credit only its current pair for state, RTT, responses, consent and selection under the existing selector rules | Deliver A’s success through B on a shared queue in each full role. Check A’s effects, unchanged B and replay |
| Wrong socket at equal endpoints, wrong network or address, invalid integrity | Reject before consumption or pair effects. A valid subsequent delivery can succeed | Independent registration then correct reader, opaque sibling then exact sender, integrity rejection, existing asymmetric controls |
| Revoked or expired sender versus revoked or expired sibling | Only the sender’s consent gates a matched success (agent.go:1932–1961). Expiry revokes that sender. An ineligible sibling cannot veto it | One expired sender and one ineligible reader case |
| Authenticated 403 and local revocation | Require a current pair. Revoke it and purge its requests by sender identity plus existing endpoint checks (agent.go:781–793). A sibling transaction survives unless selected-pair failure clears the generation | Two outstanding requests, revoke unselected A via B, complete B. Retain selected-failure control |
| Authenticated 487 | Use the sent role, preserve role and tie-breaker behavior, requeue only the sender’s current pair when present. Preserve the existing no-pair role correction without creating a pair (agent.go:2052–2127) | Cross-reader conflict with distinct pair states and existing conflict tests |
| Timeout, replay, unknown ID, restart, failure, shutdown, remote replacement | Keep expiry and resets (agent.go:538–546,1819–1833, gather.go:400–405). No cross-generation credit. Clear obsolete slice slots on removal so references cannot pin retired hosts. A replaced remote at the same endpoint uses the live pair | Expire a pending record, replay across reset, replace a remote before success. Inspect shutdown and failure cleanup |

**Artifacts and cost.** Sender attribution is shipped behavior. Match and consent enforcement are required safety checks. Tests are verification aids. The plan and receipts are traceability metadata. One reference per pending record is authorized here only, bounded by existing pending storage. No persisted fact, additional lifetime owner, registry, lock, timer, goroutine, new per-packet allocation requirement, public signature, schema, dependency or transitional seam. Preserve transaction expiry and asymptotic lookup cost. Clear pending references at final loop shutdown (agent.go:291–302) as well as on filtering, consumption and reset. Neither a pending record nor a late response may extend registration lifetime or reacquire a handle. No untraced effect accepted.

**Evidence and dispatch context.** In a native `!js` test file start TestMuxBindingResponseSender on a mux-configured Agent with two real handles acquired for one wildcard registration. Admit distinct advertised hosts over equal resolved transports directly through the existing Agent admission seam (agent.go:1338–1365,1451 onward), independent of W1. Send through the normal request path and deterministically hand an authenticated response to the sibling base on the Agent loop. Observe the wrong pair first. Cross both built-in handle representations across the two success cases. This tests identity and consequences without relying on goroutine scheduling. It cannot establish gathering or network delivery. Use one representative per matrix behavior, reusing existing controls. No mutation is needed because wrong-reader and wrong-registration examples directly distinguish the guard. No timing campaign or new harness. Use this section, operating discipline, cited paths, direct success call sites in agent_test.go, selection_test.go and renomination_test.go, the selectors’ send sites and agent.go:2313–2350, plus the shared-reader finding linked above. One pending record and its consumers fit one context. No gathering diff required.

**Slice audit.** Do not do this — split success from errors or purge. That would leave the same request attributed to different pairs. Do not merge with W1. Direct admission already exposes the defect and the gathering contract adds independent mapper, privacy and allocation work. Do not infer identity from a port, ufrag, candidate ID, reader order or shared address. Those can coincide across independent sockets. Do not dispatch by transaction in the mux. It lacks the Agent’s consent and restart state and would need a second registry. Revisit each alternative only if the mux acquires an authoritative per-request delivery contract. Revisit the split and merge alternatives only if the transaction and candidate admission interfaces cease to be independently exercisable.

**Stop conditions.** Stop for a need to weaken symmetry or integrity, change consent or role policy, rely on opaque queue identity, add public or persistent authority, alter unsolicited request routing, or move lifecycle ownership. No W1 code is required to merge W0.

### Acceptance criteria for W0

- [ ] With a proven shared built-in registration and symmetric transport, both full roles apply a matched success once to the sending candidate’s current pair even when its sibling reads the response. An independent socket or opaque sibling cannot consume the transaction.
- [ ] Consent expiry, revocation, 403, 487, replacement and retirement have the dispositions in the matrix. No additional pending store, stale local credit or sibling purge is introduced.

### Validation for W0

```sh
go test . -run '^Test(MuxBindingResponseSender|ResponseSymmetric|HandleSuccessResponse_AsymmetricDiscarded|RoleConflictErrorResponse|ConsentExpiry|ConsentRevocationIsPairScoped|ControlledNumberedOrder)$'
```

## W1. Keep distinct advertised ports on shared UDP hosts

**Current shape.** `gather.go:753–758,793–836` checks a pass-local host key with the original port before applying `rewriteCandidatePort` at `gather.go:447–456`. `address_rewrite_rule.go:294–326` already owns rule precedence. `candidate_base.go:620–640,800–809` compares resolved transport and advertised values. Two listeners on local port 1234 mapping to the same public IP with ports 4321 and 4322 published only the first port. Reversing listener order reversed the survivor.

**Decision.** In shared UDP host gathering, resolve the final port using the existing mapper, original listener IP, empty mux interface name and original port before checking for duplicates. Add that result to the existing comparison. Keep the original port as well as the advertised address, location flag and any existing family or name distinction. Acquire from the original listener (`udp_mux_multi.go:50–59`), construct the resolved transport with the original port and publish the computed port once. Keep the existing insertion point after addCandidate returns without error. Preserve identical mappings with the same original port as one proposal.

**Preservation and non-goals.** Retain current matching precedence, fallback to the original port, privacy filtering, failure cleanup and direct or relay handling. Keep listener selection and the general candidate equality contract unchanged. No new listener identity policy or new port rule syntax.

**Rejected alternatives.** Do not do this. Comparing only advertised endpoints merges distinct original ports. Using the external port to acquire a handle or construct its resolved transport can misroute traffic. Relying solely on later deduplication opens avoidable handles and risks closing shared resources. Revisit each alternative — none: rejected on merit.

**Owner’s design, adopted.** The existing address mapper alone selects the port. The UDP host gatherer owns one local duplicate comparison before acquisition. The candidate stores the public result. The mux remains authoritative for the original listener. This keeps the decision in the existing module.

**Scope and authority.** Blocked by W0. Rework the two-file draft in [PR #46](https://github.com/the-sarge/ice/pull/46). Keep the mapper and key change in gather.go and independent-listener controls in mux_host_port_test.go subject to review on the merged base. The draft exposes two paths a wildcard registration cannot safely distinguish before W0. It is neither a baseline nor a prerequisite. The new test uses native fixtures and must match their `//go:build !js` constraint ([PR #46 build evidence](https://github.com/the-sarge/ice/pull/46#issuecomment-7664574437)). Use existing in-memory authority only. No newly authoritative persisted fact, transitional representation, double open or removal slice. Existing behavior outside this contract remains in place.

**Blast radius.** One extra comparison dimension and earlier lookup on the gather worker. An additional distinct candidate may legitimately allocate its own handle and form a pair. Keep the same cleanup and no new per-packet or global state. Preserve exported signatures, schemas, authentication, trust assumptions and dependencies. No known untraced effect inside this scope.

**Representation contract.** Canonical-subset guarantee for valid shared UDP host listener addresses and accepted host rewrite rules. WithAddressRewriteRules validates port mappings through sanitizeAddressRewriteRule and validPortMapping (`agent_options.go:128–144,190–224`). The existing rewrite mapper owns precedence and resolution over accepted rules. The mux provides original addresses. The supported comparison is scoped to one host pass, without changing equality across passes. Operators may list overlapping listeners in either order. Preserve usable endpoints without changing who can bind. This domain and the finite evidence below apply to both acceptance criteria.

**Artifact classes.** The changed behavior is shipped. The owner’s invariant check is required safety enforcement within that behavior. Tests and local fixtures are verification aids. No maintained aid or blocking exception is approved. Plans, issues, tasks and receipts are process metadata.

**Contract closure.** Contract closure is not triggered. The order-sensitive route loss is material but the single private comparison and its port combinations are directly testable at the host interface.

### Evidence for W1

**Integration first on resume.** Exercise one built-in wildcard UDP mux listing both local IPs in the same gathering pass with the two port mappings below. Verify distinct stored and delivered hosts. With its real shared handles, send a USE-CANDIDATE check for 4321 and deterministically deliver the authenticated success through the 4322 base as in W0. Assert 4321 selected and credited, 4322 unchanged. Before the gathering change one port is missing. Without W0 the wrong pair can win. This single test joins gathering to the established response invariant without repeating W0’s matrix. Preserve independent-socket routing separately. Use the existing WebAssembly test compile command below to check the native test constraint.

**Regression first.** Start `TestMuxHostPortIdentity` with two real child muxes over distinct local packet adapters behind MultiUDPMuxDefault. Configure two local IPs with port 1234, a common public IP and 4321 versus 4322. Run both input orders. Check callback and stored endpoint sets, then send through each candidate and inspect which child wrote. A stub that always returns the first listener cannot establish routing.

**Preservation checks.** Check original 1234 versus 1235 mapping to the same public port retains both. Check identical original and public port mappings acquire once. Force one acquisition or admission failure and verify the relevant handle cleanup and no false successful entry. Reuse existing rule validation, host append, direct port and mux lookup tests. The test covers local routing. External NAT availability is outside its scope.

**Evidence budget.** Use one representative for each stated behavior and distinct failure or ordering above. Reuse controls that already demonstrate a case. Stop after these observations and the ordinary repository checks. No guard mutation, repetition campaign, extra timing threshold, hosted experiment or maintained test infrastructure. The one JavaScript test compilation checks the demonstrated build failure.

**Dispatch context.** Use the cited ranges, `gather.go:742–837`, `udp_mux_multi.go:23–90`, `gather_test.go:2720–2790,3806–3847` and named controls. One call to an existing rule owner and one local key fit one change. The older TCP append branch governs a different listener. Include this slice and its operating discipline, the referenced invariants and only the intervening diff in these paths. Include W0’s accepted sender invariant, the two-file draft diff and the two unresolved findings linked above. Follow the existing source review through scoped verification and the owed replacement review. Record the integration review decision under the shared base-update rule. One fresh context covers the owner change, focused tests, review fixes and verification.

**Slice decision audit.** Splitting rule resolution from comparison would provide no observable correction. Merging H1 just to touch the same key is unnecessary. The reproducer uses one family and the existing policy. Preserve H1’s exact family eligibility. Do not merge W0 into W1. Its independent response and consent contract would double the ownership surface. Revisit only if independent host admission ceases to exist. Do not do this split or merge. Revisit either — none: rejected on merit.

**Approach stops.** Stop if both routes cannot survive without changing global equality, extending mapper syntax, changing relay ownership or publishing an original address suppressed by the configured rules.

### Acceptance criteria for W1

- [ ] Both listener orders publish 4321 and 4322 and each sends through the corresponding original listener.
- [ ] Distinct original ports remain distinct. A true duplicate opens only one handle and admission failure retains existing cleanup.
- [ ] A wildcard registration publishes both ports and credits a cross-reader success to 4321 alone. The new test does not break JavaScript test compilation.

### Validation for W1

Run the new regression first, then the focused controls together with it.

```sh
GOOS=js GOARCH=wasm go test -c -o /dev/null .
go test . -run '^Test(MuxHostPortIdentity|AddressRewritePort|AddressRewriteMapper|AddressRewritePortValidation|GatherAddressRewriteAppendHostMux|MultiUDPMuxUsage|MultiUDPMux_GetConn_NoUDPMuxAvailable)$'
```

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern each slice, including review and verification findings, approach stops and semantic-family closure. No `Review-loop exception:` entry applies. Use the shared design-cost reference in a scoped re-audit. The review budget is one initial review and at most one ordinary replacement under those protocols. Resuming a draft preserves prior review history. No maintained verification aid or exception to the shared evidence budgets is approved.

Use `task preflight` against the current base for local certification of the final pushed head, including the full suite and race detector. Verify post-ready `ci-required` on that same head and diagnose failures before reruns. Follow the shared merge procedure. After merge, record the dev-journal completion account and reconcile issue and OmniFocus pointers before completing the slice task.
