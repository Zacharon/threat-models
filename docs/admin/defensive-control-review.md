# Defensive control review template

Use this worksheet to record what a local source supports and when each control needs another review. Use one row per control and assign a review owner to keep dates and follow-ups current.

## Record a review

1. Add an **as-of date**, a **review owner** and a stable **control ID** for each row. State the control in terms a reviewer can check against a record.
2. Record the evidence state, the reference to the local source, and the part of the control the source supports. Use a local record ID and source date when available. Record why an unavailable source could not be checked. Use `None recorded` when there is no known source.
3. Set coverage to **Covered** when current evidence supports the full stated control. Use **Gap recorded** when current evidence explicitly documents an unmet part of the control. Use **Unknown** when evidence is missing, unavailable, partial or stale.
4. Record **last review** when someone actually reviewed the row, even if coverage stayed unknown. Use `Never reviewed` for an initial entry. Enter **next review** in `YYYY-MM-DD` format or use `Unscheduled` when no date has been set.
5. Compare the next review with the as-of date. A date before the as-of date is **Overdue**, a date on it is **Due today**, and a later date is **Scheduled**. Use **Unscheduled** when the date is unset. Check evidence freshness independently of the next review date.

| Evidence state | When to use it |
| --- | --- |
| Current | The reviewer could check the source for the stated scope and period. |
| Missing | There is no known source for the row. |
| Unavailable | A source is known, and the reviewer could not access or verify it. |
| Partial | The source supports only part of the control or leaves part of the review period unverified. |
| Stale | The source documents an earlier period and its stated validity has ended. |

## Blank worksheet

Review as of **YYYY-MM-DD**

Review owner **Role or name**

| Control ID | Control | Coverage | Evidence state | Local source and date | Last review | Next review | Review due | Evidence note or next action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| | | | | | | | | |

## Worked example

Every record, date, and role below is invented.

Review as of **2026-11-28**

Review owner **Operations coordinator**

| Control ID | Control | Coverage | Evidence state | Local source and date | Last review | Next review | Review due | Evidence note or next action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SYN-01 | November handover checklist acknowledged | Covered | Current | SYN-EVD-01, 2026-11-12 | 2026-11-14 | 2026-12-10 | Scheduled | Both designated roles acknowledged the November checklist. |
| SYN-02 | November inventory reviewed by two roles | Gap recorded | Current | SYN-EVD-02, 2026-11-19 | 2026-11-19 | 2026-11-28 | Due today | The signed review lists one acknowledgement and explicitly records the second as outstanding. |
| SYN-03 | October restore exercise signed off | Unknown | Missing | None recorded | Never reviewed | 2026-12-02 | Scheduled | Ask the exercise coordinator for the sign-off or record where the search ended. |
| SYN-04 | November maintenance checklist filed | Unknown | Unavailable | SYN-EVD-04, date unverified | 2026-11-21 | 2026-11-27 | Overdue | The index names the checklist and the referenced copy could not be opened. Ask the records custodian for a readable copy. |
| SYN-05 | October training acknowledgements complete for both teams | Unknown | Partial | SYN-EVD-05, 2026-10-30 | 2026-11-07 | 2026-12-04 | Scheduled | The register covers Team A. Obtain the Team B register. |
| SYN-06 | Exception register reviewed for the current quarter | Unknown | Stale | SYN-EVD-06, 2026-08-26 | 2026-11-04 | 2026-11-26 | Overdue | The earlier review was valid through 2026-09-30. Obtain the current quarter's review. |
