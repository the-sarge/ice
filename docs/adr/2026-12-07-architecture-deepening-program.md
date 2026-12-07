# ICE architecture deepening program

Accepted 7 December 2026. The four implementation plans are normative. The tracking issue and OmniFocus parent own live status and issue mappings. Plan issue pointers are pending at publication. Historical evidence belongs in the publication discussion.

## Tracks and frontier

| Priority | Track and plan | Slice | Intended pull requests | Blocked by | Initial state | Parent issue |
|---|---|---|---:|---|---|---|
| 1 | [Relay alias admission](2026-12-07-relay-alias-plan.md) | R1 | 1 | None | Frontier | pending |
| 2 | [Candidate-pair traffic accounting](2026-12-07-pair-accounting-plan.md) | P1 | 1 | None | Frontier | pending |
| 3 | [Outbound Binding requests](2026-12-07-binding-request-plan.md) | B1 | 1 | None | Frontier | pending |
| 4 | [Gather completion notifications](2026-12-07-gather-completion-plan.md) | G1 | 1 | None | Frontier | pending |

There are no cross-track or internal blocking edges. Each slice delivers one behavior through its existing callers. Recommended order is R1, P1, B1, G1. R1 protects a usable route, P1 corrects accounting on a working route, B1 reduces repeated wire construction, and G1 clarifies an existing callback promise. All four can start in parallel in separate worktrees. Several touch separate sections of `agent.go` or `gather_test.go`. If another slice merges first, integrate the actual new base before exact-head certification as required.

## Outcomes closed in design

The [relay plan](2026-12-07-relay-alias-plan.md) narrows generic registration redesign to relay ownership. The [pair plan](2026-12-07-pair-accounting-plan.md) retains separate endpoint views. The [Binding request plan](2026-12-07-binding-request-plan.md) limits consolidation to outgoing ICE connectivity checks. The [gathering plan](2026-12-07-gather-completion-plan.md) closes the proposed runtime restructuring with no runtime change. Its documentation and characterization tests comprise G1.

## Delivery

Dispatch each frontier child through `$implement-architecture-slice` in a fresh context. Each plan identifies its state owner, supported domain, finite evidence, acceptance gate, rejected alternatives and approach stops. The accepted boundary is one child, one change and one pull request. Tests support those outcomes. No track introduces an external dependency, a persisted authority or a separately maintained verification product.

The shared review-loop and contract-closure policies linked in each track govern finding disposition, bounded review and verification, approach stops, meaningful evidence and exact-head certification. Use the repository Taskfile and hosted `ci-required` workflow. Diagnose failures before reruns. Merge the locally certified, hosted-green head against its verified base. After merge write the dev-journal completion account, update the child and program tracker, and complete the corresponding OmniFocus task. Separate administrative pointer updates from code-head evidence.
