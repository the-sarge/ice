# ICE connectivity program — 12 December 2026

The six plans below own the accepted decisions and acceptance evidence for seven independent changes. Each slice is one intended pull request and one fresh implementation context. The program tracker and OmniFocus parent own live state and links. Parent links are pending at publication.

## Tracks and dependencies

| Priority | Track and plan | Parent | Slices | Size | Blocked by | At publication |
|---|---|---|---|---|---|---|
| 1 | [Checking time on restart](2026-12-12-checking-timeout-plan.md) | pending | D1 | 1 | None | Frontier |
| 2 | [Host network selection](2026-12-12-host-networks-plan.md) | pending | H1 | 1 | None | Frontier |
| 3 | [Numbered nomination order](2026-12-12-controlled-nomination-plan.md) | pending | N1 | 1 | None | Frontier |
| 4 | [Shared socket lifetime](2026-12-12-shared-sockets-plan.md) | pending | M1, M2 | 2 | None | Frontier |
| 5 | [Advertised host ports](2026-12-12-host-ports-plan.md) | pending | W1 | 1 | None | Frontier |
| 6 | [Selected pair statistics](2026-12-12-pair-statistics-plan.md) | pending | S1 | 1 | None | Frontier |

Recommended order is D1, H1, N1, M1, M2, W1, S1. Start with D1 because an expiring clock can discard a fresh generation. There are no internal or cross-track blocking edges. All seven slices can proceed in parallel in separate worktrees. H1 and W1 touch the host comparison in `gather.go`. M1 and M2 may meet in `shared_packet_conn.go`. Preserve the other slice’s decisions when integrating either order and apply the shared base-update rules.

## Outcomes closed without implementation

Keep the public interfaces, Agent loop and [four December 7 decisions](2026-12-07-architecture-deepening-program.md). The [glossary](../../GLOSSARY.md) supplies the domain terms. No general file split, registration redesign, combined TCP and UDP lifecycle or statistics cache is needed. [IPv4-mapped interface classification (#22)](https://github.com/the-sarge/ice/issues/22) remains independent of H1.

## Delivery

Dispatch only verified child issues through `$implement-architecture-slice`. Keep decisions in the named state owner, preserve behavior outside the accepted change and introduce no second authority or transitional seam. The shared review-loop and contract-closure protocols govern the evidence, stops, exact-head certification, hosted checks and merge. After each merge, write the dev-journal completion account, reconcile the child, parent and tracker, then complete the matching OmniFocus task. The publication discussion holds the slice audit and review history.
