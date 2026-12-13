# Shared socket lifetime implementation plan

Accepted 12 December 2026. Track 4 of 6 in the [ICE connectivity program](2026-12-12-architecture-deepening-program.md). Keep replacement routes usable when an older registration retires. UDP and TCP share the outcome and have independent owners. M1 and M2 can start in either order. Each section is its own contract. The [December 7 decisions](2026-12-07-architecture-deepening-program.md) on relay ownership, application accounting, outbound checks and gathering notifications stand. See the program tracker for the publication discussion and audit history.

## Slice graph

| Slice | Disposition | Delivers | Blocked by | Temporary seam to remove |
|---|---|---|---|---|
| M1 | New | Keep replacement UDP routes alive after a late close | None | None |
| M2 | New | Protect a replacement TCP reader from stale cleanup | None | None |

## M1. Keep replacement UDP routes alive after a late close

**Current shape.** `udp_mux.go:203–273` installs a close watcher that removes by fragment across both IP families. `shared_packet_conn.go:52–65,155–169` increments and releases references independently of lookup. `udp_muxed_conn.go:209–240` signals close before the watcher necessarily runs. `udp_mux.go:541–556,627–659` routes known peers by address first, then new checks by fragment. After explicit removal and same-key reuse, closing the old handle can route both kinds of packet to OnUnhandledPacket. Immediate reacquisition can return a closed connection.

**Decision.** The UDP mux must serialize acquisition with final release for a registration identified by its actual connection, fragment key and family. Guarantee that acquisition either retains a still-live registration or installs a fresh one. Retire only the matching owner. A delayed close or an in-flight learn from a detached registration must not claim or erase its successor’s route. Remove a learned address only while its stored owner still matches. Make same-owner learning idempotent. The mux must coordinate forward route publication, membership in the owner’s retirement index and ownership transfer as a single decision. `udp_muxed_conn.go:181–186,251–278` checks presence separately from append. Concurrent first learns can strip the reverse entry at `udp_mux.go:541–556` and defeat retirement enumeration at `udp_mux.go:265–272`. Preserve consistent lock order. Keep explicit RemoveConnByUfrag as a bulk detach across families for that key. Make the departing owner’s learned routes ineligible for new lookup before making the fragment slot reusable. At `udp_mux.go:245–273` the two maps are currently updated in separate lock sections. A successor can otherwise acquire the slot while address-first lookup still chooses its predecessor. Do not close outstanding handles merely because the fragment was removed.

**Preservation and non-goals.** Keep handoff of learned destinations among live connections, URL-specific keys (`udp_mux_universal.go:119`), multiple handles, optional AddrPort capability, local deadlines, write aborts and shutdown. The Agent’s restart and explicit removal calls remain at `gather.go:392–409` and `agent.go:1576`. A packet already routed before retirement need not be replayed. No new packet demultiplexing policy.

**Rejected alternatives.** Do not do this. A key-only delete, checking a close channel without coordinating release, or waiting for the old cleanup before acquiring leaves either a reuse race or a new caller obligation. Sharing TCP’s lifecycle would misinterpret a waiting inbound connection. Revisit each alternative — none: rejected on merit.

**Owner’s design, adopted.** UDPMuxDefault owns UDP registration and its learned routes. Coordinate the last-reference decision with lookup at that owner. Shared handles cancel their own operations and report release once. Keep the existing explicit bulk operation separate. Avoid lock inversion between registration, address and connection locks. No blocking close or new wait on the Agent loop. This keeps the decision in the existing module.

**Scope and authority.** New slice, no blocker or unmerged prerequisite. Use existing in-memory authority only. No newly authoritative persisted fact, transitional representation, double open or removal slice. Existing behavior outside this contract remains in place.

**Blast radius.** A late signal carries connection identity, never authority over a reused key. Acquiring and closing may coordinate on the mux. Keep steady-state packet costs and lock order safe, avoid callbacks under locks and preserve shutdown rejection. No new routing namespace, payload inspection or changes to TCP adoption. Preserve exported signatures, schemas, authentication, trust assumptions and dependencies. No known untraced effect inside this scope.

**Representation contract.** Canonical-subset guarantee for built-in UDP mux registrations, both families, existing URL-derived keys, shared wrappers and canonical remote address keys. The mux maps own identity and `canonicalAddrPort` owns address normalization. Existing STUN decoding owns the username. Exclude third-party mux internals and arbitrary packet grammars. Independent users can release or reuse keys while data arrives. Protect current route ownership across those orderings. This domain and the finite evidence below apply to both acceptance criteria.

**Artifact classes.** The changed behavior is shipped. The owner’s invariant check is required safety enforcement within that behavior. Tests and local fixtures are verification aids. No maintained aid or blocking exception is approved. Plans, issues, tasks and receipts are process metadata.

**Contract closure.** Multiple release and routing paths can lose traffic or corrupt a live registration. The UDP mux must restrict retirement to its departing owner and exclude a retired owner from new publication.

| Supported class | Disposition at the UDP mux | Terminating evidence | Status |
|---|---|---|---|
| Same key after explicit detach | Preserve the replacement when the old handle closes. | With A open, overlap explicit removal and reacquisition. Once B acquires, before it writes, send a fresh Binding request from a source A learned. Observe B alone receiving it. Repeat from a new source after A closes. Neither A nor the unhandled callback may intercept. | Covered by plan |
| Learned address or transfer | Remove only the retiring owner’s routes. Reject late publication by a detached owner. | Teach B a destination, retire A, deliver a reply without refreshing. Include a controlled stale learn against B’s route. | Covered by plan |
| Concurrent first learns by one owner | Keep one effective reverse entry for the live owner and no stale route after retirement. | Coordinate two handles learning one canonical destination. Retire A, reuse the key and send a fresh Binding request from that destination to B before B writes. Assert B receives it and the reverse membership was unique. | Covered by plan |
| Family and key isolation | Implicit release affects only that registration. Explicit removal keeps its bulk semantics. | Hold the other family on a wildcard listener. Contrast a different key and explicit removal. | Covered by plan |
| Multiple references and immediate reuse | Keep the other handle usable, retire the last once and acquire a live successor. | Close one of two handles twice. Close the last, immediately reacquire and write before delayed cleanup. | Covered by plan |
| Shutdown | Reject new acquisition and avoid a leaked waiter or restored mapping. | Close the mux with a handle held, release it and check closed acquisition. | Covered by plan |

### Evidence for M1

**Regression first.** Begin `TestUDPRegistrationLifetime` with the built-in mux over a local packet adapter. Acquire A, explicitly remove it, acquire B under the same fragment, establish delivery, then close A. Synchronize retirement with a controlled event order or virtual scheduling. Assert actual reads by B and no misdelivery to the unhandled callback. Do not rely on sleeps or successful writes alone.

**Preservation checks.** Use one instance per matrix distinction, including fresh Binding traffic and learned data without a new write. Compare immediate reacquisition with cleanup first. Check a URL-specific registration survives cleanup of an unrelated plain key. Use the existing shared-reference, route replacement, AddrPort, abort and allocation cases. The replacement fixture in `udp_mux_test.go:651–682` installs synthetic connections. If it needs live registrations, adapt its setup while preserving the transfer and back-reference assertions. Internal map checks can establish ordering but cannot substitute for delivery. No frequency claim.

**Evidence budget.** Use one representative for each stated behavior and distinct failure or ordering above. Reuse controls that already demonstrate a case. Stop after these observations and the ordinary repository checks. No guard mutation, repetition campaign, extra timing threshold, platform expansion, hosted experiment or maintained test infrastructure.

**Dispatch context.** Read the cited spans, `udp_mux.go:287–313,676–689`, `udp_muxed_conn.go:138–186,242–280`, shared wrapper constructors and the named tests. Follow one registration through two lookup tables. The partial-listener-bind branch changes construction of a multi-mux, outside this lifetime. Include this slice and its operating discipline, the referenced invariants and only the intervening diff in these paths. There is no unresolved predecessor review. One fresh context covers the owner change, focused tests, review fixes and verification.

**Slice decision audit.** Splitting learned routes from fragment lookup would leave one public receive path broken after the same close. Joining M2 would add a stream timer and pre-claim state unnecessary for UDP. Both slices can coordinate with their respective mux at final release independently. A shared wrapper edit must preserve the untouched transport and compose with a previously merged sibling. Do not do this split or merge. Revisit either — none: rejected on merit.

**Approach stops.** Stop if the design requires an Agent wait, an exported handle contract change, unbounded tombstones, serializing payload I/O under lifecycle locks, or moving TCP ownership into this change.

### Acceptance criteria for M1

- [x] B receives both a new check and an already learned reply after A closes. Repeated learning keeps the route enumerable for cleanup. A retired owner cannot intercept a successor’s check, overwrite or delete a transferred route.
- [x] Immediate reacquisition is writable. Independent handles, sibling families, explicit detach and shutdown retain the listed behavior.

### Validation for M1

Run the new regression first, then the focused controls together with it.

```sh
go test . -run '^Test(UDPRegistrationLifetime|UDPMux_GetConn_SharedRefcount|UDPMux_AddrPortReadWrite|UDPMuxGetConnAddrPortCapability|UDPMuxDefault_registerConnForAddress_ReplacesExisting|UDPMuxDefault_abortWriteBlocksNewWritesUntilDeadlineCleared|UDPConnReadWriteDoesNotAllocate|TCPMux_GetConnByUfrag_SharedRefcount)$'
```

## M2. Protect a replacement TCP reader from stale cleanup

**Current shape.** `tcp_mux.go:124–191` claims or creates a connection, then a close watcher removes by fragment and local IP. `tcp_mux.go:381–411` looks up the current entry in both families. `tcp_mux.go:293–312` also admits a connection before a caller claims it. `tcp_packet_conn.go:124–139,308–336` starts an expiry callback and can close a reader. Under delayed cleanup a replacement read a closed pipe while a third handle retrieved the 36-byte request. With cleanup first the replacement received it.

**Decision.** At the TCP mux serialize adoption, acquisition, expiry and final release for the precise connection, family, fragment and local address. Retire only if that entry is still current. Distinguish a live unclaimed connection with zero handles from a released one. An arrival before acquisition remains available until claimed or expired. When claim wins, a late timer must not invalidate it. When expiry wins, subsequent lookup acquires a live entry. Preserve the first framed packet on valid adoption. Retain explicit removal by fragment across addresses and families (`tcp_mux.go:353–379`). Detach before potentially blocking close outside the mux lock.

**Preservation and non-goals.** Keep existing timeouts, per-handle cancellation, last-release semantics, handling of separate local addresses, listener shutdown and rejection after close. Preserve the normal AddConn failure path for a connection already retired. No lossless replay promise for a stream racing explicit teardown. Keep buffering, framing, TCP dialing and UDP routing unchanged.

**Rejected alternatives.** Do not do this. Removing by host and fragment alone can close a replacement. Assuming zero references means dead discards inbound-first connections. Depending only on timer cancellation misses an already running expiry. A third acquisition is not a recovery contract. Revisit each alternative — none: rejected on merit.

**Owner’s design, adopted.** TCPMuxDefault owns the current registration and the claim or retire decision. The timer reports expiry of its own connection. The packet connection keeps stream I/O and physical close, and `shared_packet_conn.go:52–65,155–169` gives each handle one release. Resolve lifecycle decisions with lookup before physical teardown. This keeps the decision in the existing module.

**Scope and authority.** New slice, no blocker or unmerged prerequisite. Use existing in-memory authority only. No newly authoritative persisted fact, transitional representation, double open or removal slice. Existing behavior outside this contract remains in place.

**Blast radius.** Keep any synchronization out of blocking reads, writes, close and worker waits. Do not call back into the mux while holding an inverted packet lock. Shutdown must drain existing workers without reviving a retired registration. `tcp_mux.go:326–348` marks the mux closed and clears the maps before waiting. The same closed-state decision must gate public acquisition and inbound lookup or creation under the mux lock. When shutdown wins, close the late stream outside the lock without publishing an entry, timer or watcher. No new framing, cross-stream access, extra reader, retry or UDP lifetime change. Preserve exported signatures, schemas, authentication, trust assumptions and dependencies. No known untraced effect inside this scope.

**Representation contract.** Canonical-subset guarantee for the built-in TCP mux’s supported family, local IP key, decoded username fragment, connection identity, existing claim timer and framed first message. TCP mux lookup owns the key, and existing stream framing and STUN parsing own the inputs. Preserve existing zone treatment. A peer may connect before the local claimant. Protect the current reader under delayed close and expiry. This domain and the finite evidence below apply to both acceptance criteria.

**Artifact classes.** The changed behavior is shipped. The owner’s invariant check is required safety enforcement within that behavior. Tests and local fixtures are verification aids. No maintained aid or blocking exception is approved. Plans, issues, tasks and receipts are process metadata.

**Contract closure.** Lookup, stream arrival, expiry and late release reach the same reader through different paths. The TCP mux may retire only the registration whose lifetime actually ended.

| Supported class | Disposition at the TCP mux | Terminating evidence | Status |
|---|---|---|---|
| Delayed removal after same-key reuse | Keep the replacement and route its first framed request to it. | Compare cleanup after replacement against cleanup first. Read the complete request from B without a third acquisition. | Covered by plan |
| Last handle and immediate lookup | Retain live shared references. Do not reissue a released connection. | Close one shared handle, then the last and immediately reacquire before a late cleanup. | Covered by plan |
| Inbound connection before claim | Allow zero-reference adoption. Claim defeats stale expiry. | Adopt the waiting stream, exercise the old expiry opportunity and read the packet. | Covered by plan |
| Unclaimed expiry | Release the abandoned connection. Later lookup is independent. | Let expiry win, verify the old stream closes and reacquire successfully. | Covered by plan |
| Address isolation and shutdown | Preserve other local entries on individual close, bulk remove by fragment and drain on shutdown. | Exercise a sibling local address, explicit removal and closed-mux acquisition. Hold an accepted stream’s first frame until shutdown marks the mux closed. Release it and observe stream closure, no published entry and worker drainage without advancing the adoption timer. | Covered by plan |

### Evidence for M2

**Regression first.** Start `TestTCPRegistrationLifetime` with a local stream adapter and real framed Binding request. Arrange explicit removal, re-register the same key and control the order of old cleanup and arrival. Assert the exact first packet reaches the replacement and record close errors. A successful GetConnByUfrag alone misses a reader closed asynchronously.

**Preservation checks.** Use one case per distinct matrix ordering. Coordinate cleanup by the identity of the old connection, even when the old implementation closes it during explicit removal. Control the timer with virtual time or an existing synchronization seam, without depending on scheduler luck. Reuse the existing early-stream expiry, shared-reference, unused-close and first-packet-timeout tests. Local framing tests do not establish external network timing.

**Evidence budget.** Use one representative for each stated behavior and distinct failure or ordering above. Reuse controls that already demonstrate a case. Stop after these observations and the ordinary repository checks. No guard mutation, repetition campaign, extra timing threshold, platform expansion, hosted experiment or maintained test infrastructure.

**Dispatch context.** Read the cited spans, `tcp_mux.go:413–428`, `tcp_packet_conn.go:142–185,225–238`, shared wrapper release and the named tests. One registration plus its adoption timer fits one change. Older active TCP deadline and gather-debug branches supply no reader ownership behavior. Include this slice and its operating discipline, the referenced invariants and only the intervening diff in these paths. There is no unresolved predecessor review. One fresh context covers the owner change, focused tests, review fixes and verification.

**Slice decision audit.** Separating expiry from acquisition leaves an apparently live reader vulnerable to a timer that has already fired. Merging M1 adds a learned datagram address map absent from TCP. An existing shared wrapper is not a prerequisite. Keep the other transport’s release semantics intact in either merge order. Do not do this split or merge. Revisit either — none: rejected on merit.

**Approach stops.** Stop if safe adoption needs a new public lifetime, a different timeout policy, changes to framing or buffering, waiting for I/O under the mux lock or a coordinated UDP redesign.

### Acceptance criteria for M2

- [ ] With either cleanup order the intended replacement reads the request without a third acquisition. A different live local address survives an individual close.
- [ ] A valid claim survives stale expiry, an abandoned stream expires, and immediate reuse and shutdown satisfy the matrix.

### Validation for M2

Run the new regression first, then the focused controls together with it.

```sh
go test . -run '^Test(TCPRegistrationLifetime|TCPMux_Recv|TCPMux_GetConnByUfrag_SharedRefcount|TCPMux_NoDeadlockWhenClosingUnusedPacketConn|TCPMux_FirstPacketTimeout|TCPMux_NoLeakForConnectionFromStun|UDPMux_GetConn_SharedRefcount)$'
```

## Operating discipline

The shared review-loop and contract-closure protocols supplied by `$implement-architecture-slice` govern each slice, including review and verification findings, approach stops and semantic-family closure. No `Review-loop exception:` entry applies. Use the shared design-cost reference in a scoped re-audit. The review budget is one initial review and at most one ordinary replacement under those protocols.

Use `task preflight` against the current base for local certification of the final pushed head, including the full suite and race detector. Verify post-ready `ci-required` on that same head and diagnose failures before reruns. Follow the shared merge procedure. After merge, record the dev-journal completion account and reconcile issue and OmniFocus pointers before completing the slice task.
