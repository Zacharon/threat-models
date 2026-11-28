# Administrative reporting progress

The [Defensive control review template](defensive-control-review.md) gives reviewers a worksheet and six invented cases for labeling coverage, evidence provenance and due dates.

The batch started on `arch/normalize-20261127` at `8faad756509b1fd4ebd745d30c1bc4ea60f93c56`. The canonical `main` checkout had the same HEAD and a clean worktree at the preflight check.

## Architecture coverage

| Surface | Responsibility and boundary |
| --- | --- |
| Worksheet | A reviewer opens the Markdown document and copies the blank table. The reviewer supplies the as-of date and records the coverage decision, source reference and review dates. |
| Provenance | A local source ID and date identify the record cited by the reviewer. The evidence state preserves the reason for uncertain coverage, and the note captures the next administrative action. |
| Scheduling | The next-review date determines the displayed due label relative to the worksheet's as-of date. The evidence's scope and validity determine its freshness. |
| Repository wiring | Markdown rendering is the only presentation dependency. The worksheet accepts human-entered content and has zero runtime callers, generated outputs, schema migrations or new permissions. |

The module inventory is limited to this administrative reporting surface. Broader runtime dependencies, caller overlap and coverage assertions are outside the authorized scope.

## Architecture decisions

| Choice | Alternatives considered | Rationale |
| --- | --- | --- |
| Standalone Markdown worksheet | Extend generated reports, or omit the worksheet | A copyable form fills the administrative need with no dependency on data collection, rendering code or generated report contracts. Omitting it would leave the coverage and provenance labels implicit. |
| Record coverage, evidence state and review dates | Use one status for the whole row, or omit review dates | A single status loses the reason coverage is unknown. Review dates give each row a follow-up deadline independent of evidence freshness. |

## Optimization task pool

| Item | Disposition |
| --- | --- |
| Copyable local worksheet with provenance and due dates | Delivered in this batch. |
| Automated report conversion | Deferred until a recurring input format and a human need for conversion are established. |
| Broader system map, runtime verification and functional changes | Outside the scope of this batch. |

## Verification

| Check | Evidence |
| --- | --- |
| Checkout and canonical status | Read-only Git status and HEAD checks showed clean worktrees at the shared starting commit. |
| Negative baseline | The scratch verifier exited `1` before the edit because the reporting documents were absent. |
| Synthetic examples | `python -I -B check_admin_report.py <worksheet> <progress>` exited `0` in the scratch directory. It checked the six records, dates before, on and after the as-of date, and the relative link. |
| Repository tests and application entry points | NOT RUN. Static discovery showed that the suite can resolve neighboring checkouts and the application can regenerate project reports. |
| Independent review | NOT RUN. No independent review result was obtained for this batch. |
