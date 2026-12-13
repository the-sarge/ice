# ICE connectivity program — 12 December 2026

The six plans below own the accepted decisions and acceptance evidence for eight changes. Each slice is one intended pull request and one fresh implementation context. The program tracker and OmniFocus parent own live state and links. See [program #39](https://github.com/the-sarge/ice/issues/39) for current assignments.

## Tracks and dependencies

| Priority | Track and plan | Parent | Slices | Size | Blocked by | Handoff snapshot |
|---|---|---|---|---|---|---|
| 1 | [Checking time on restart](2026-12-12-checking-timeout-plan.md) | [#26](https://github.com/the-sarge/ice/issues/26) | D1 | 1 | None | Complete |
| 2 | [Host network selection](2026-12-12-host-networks-plan.md) | [#28](https://github.com/the-sarge/ice/issues/28) | H1 | 1 | None | Complete |
| 3 | [Numbered nomination order](2026-12-12-controlled-nomination-plan.md) | [#30](https://github.com/the-sarge/ice/issues/30) | N1 | 1 | None | Complete |
| 4 | [Shared socket lifetime](2026-12-12-shared-sockets-plan.md) | [#32](https://github.com/the-sarge/ice/issues/32) | M1, M2 | 2 | None | Complete |
| 5 | [Advertised host ports](2026-12-12-host-ports-plan.md) | [#35](https://github.com/the-sarge/ice/issues/35) | W2, W1 | 2 | W1 requires W2 | W2 pending registration |
| 6 | [Selected pair statistics](2026-12-12-pair-statistics-plan.md) | [#37](https://github.com/the-sarge/ice/issues/37) | S1 | 1 | None | Complete |

W2 is the sole remaining frontier after publication and child verification. It preserves pending checks on independent sibling pairs. W1 follows W2 and permits separate advertised ports only for proven independent listeners. Shared and opaque collisions retain one mapping. No cross-track edges or parallel work remain. The other six changes are complete. Retain [draft PR #46 for #36](https://github.com/the-sarge/ice/pull/46) for rework. After publication verify the merged plan commit, register W2 as a marked child with the exact commit and slice link, update #36 to that same exact plan commit and its W1 section link, block #36 on W2, and reconcile track #35, program #39 and OmniFocus. The snapshot alone does not authorize dispatch.

## Outcomes closed without implementation

Keep the public interfaces, Agent loop and [four December 7 decisions](2026-12-07-architecture-deepening-program.md). The [glossary](../../GLOSSARY.md) supplies the domain terms. No general file split, registration redesign, combined TCP and UDP lifecycle or statistics cache is needed. [IPv4-mapped interface classification (#22)](https://github.com/the-sarge/ice/issues/22) remains independent of H1.

## Delivery

Dispatch only verified child issues through `$implement-architecture-slice`. Keep decisions in the named state owner, preserve behavior outside the accepted change and introduce no second authority or transitional seam. The shared review-loop and contract-closure protocols govern the evidence, stops, exact-head certification, hosted checks and merge. After each merge, write the dev-journal completion account, reconcile the child, parent and tracker, then complete the matching OmniFocus task. The publication discussion holds the slice audit and review history.
