# DIRECTION

How this repository was specified, what was decided, what went wrong while
building it, and how to check each claim the README makes.

## 1. Goal brief

The owner's definition, verbatim:

> Threat Model Repository: Create a GitHub repo with Mermaid diagrams using frameworks like MITRE ATT&CK, the cyber kill chain, or STRIDE to show end-to-end application security.

Direction given with it, summarised: model three real sibling repositories
(a one-time secret sharing app, a GitHub Actions security gate, a Terraform
module for a private S3 bucket) instead of an imaginary web app. Use STRIDE
per element on a data-flow diagram as the core, ATT&CK for the techniques
that actually apply with ids looked up and not remembered, and a kill chain
for one or two end-to-end scenarios per system. Every mitigation links to
evidence in the modelled repository or says "gap". Keep a machine-readable
source of truth and a script that validates it, with negative controls. List
the gaps the modelling exposed, with a concrete change for each, and do not
edit the modelled repositories. Say what was and was not validated.

## 2. Decisions

| Decision | Alternatives | Why |
|---|---|---|
| The model is YAML (`models/<system>/model.yaml`) and all Markdown is generated from it | Write Markdown tables by hand and lint them; keep diagrams in separate `.mmd` files | A threat table that is typed twice drifts. Generating the page, the data-flow diagram and the kill chain diagrams from one file means the diagram cannot show an element the table does not have. `--check` fails on any difference |
| Data-flow diagrams are built from `boundaries`, `elements` and `flows` | Hand-drawn Mermaid | Same reason. It also lets the validator check that every threat sits on a real element and that its STRIDE category applies to that element type |
| STRIDE per element is enforced: spoofing and repudiation on external entities, all six on processes, tampering, repudiation, disclosure and denial of service on stores, tampering, disclosure and denial of service on flows | Free choice of category per row | It is the method the README claims. A fixture puts spoofing on a data store and must be rejected. Repudiation is allowed on stores because the only stores it is used on are logs |
| An evidence pointer is `{repo, path, contains}`, read with `git show <commit>:<path>` | Check the working tree; check only that the path exists; link by line number | Reading at the commit means the result does not depend on what is checked out or uncommitted. `contains` ties the pointer to the text the row relies on, so a file that is later gutted fails. Line numbers break on any edit above them |
| Commits are pinned in `sources.yaml` | Track each repository's HEAD | The models describe code as it was read. If a repository moves on, the pointers still resolve at the pinned commit and the run notes that HEAD differs |
| Evidence paths are printed as text, not links | Link to `github.com/<owner>/<repo>/blob/<commit>/<path>` now | The modelled repositories were not published when this was written, so every link would be dead. Setting `url` in `sources.yaml` turns them all into links on the next run |
| When a modelled repository is not on disk, its pointers are skipped with a message, and `reports/` is not rewritten | Fail; pass silently | CI does not have the repositories. A silent pass would be a lie, and a failure would make CI useless. The committed report is the record of the last run that did resolve them. `--require-siblings` turns the skip into a failure |
| ATT&CK: Enterprise matrix, version 20.1, snapshot of every technique id with name, tactics and retired flag | Commit only the ids used; commit the whole STIX bundle; call the ATT&CK site at run time | The whole index is about 100 KB and lets the validator reject any wrong id, not only ones outside a hand-picked list. The bundle is about 55 MB. A network call would make the check unrepeatable |
| The validator checks the technique name as well as the id | Check ids only | A real id with the wrong name next to it is the likelier mistake, and it is invisible to an id-only check |
| Each model must say why each technique applies | A bare id list | Mapping for the sake of mapping is the failure this field prevents. A technique described but not used, or used but not described, fails |
| Lockheed Martin Cyber Kill Chain, all seven stages per scenario, with "not applicable" allowed | Unified Kill Chain; only the stages that fit | The seven stages are the ones a hiring manager knows. Forcing a command channel into a cloud API attack would be false, so the stage is kept and marked. The Unified Kill Chain is named in the README as the next step |
| A kill chain step can only be "stopped", "narrowed" or "detected" by a threat row that has an evidence-backed mitigation | Free text | Otherwise a diagram could show a control that no row backs. A fixture claims a stop by a gap and must be rejected |
| Kill chain diagrams are flowcharts generated from the steps | Hand-written sequence diagrams | One generator, one syntax to validate, colour by outcome |
| Risk is likelihood 1 to 3 times impact 1 to 3, rated with existing controls, with a required sentence of reasoning | CVSS; DREAD; a bare High, Medium, Low | CVSS scores vulnerabilities, not design threats. A three by three scale is coarse enough to defend and the sentence is what a reader can argue with |
| Finding severity is separate from threat risk, and each finding has a required `known` field | Reuse the risk score; list gaps without saying whether the repository already admits them | Severity is about what the change is worth. `known` stops a limit the author already wrote down from being presented as a discovery |
| Each finding carries a `resolution` (resolved, partly resolved or open) with a note and evidence at the pinned commit | Delete a finding once it is fixed; keep fixes in a separate changelog | The findings were sent to the modelled repositories and acted on. Deleting them would hide what the modelling found; a changelog would drift. The validator requires evidence for anything not open, and refuses a gap threat whose finding is marked resolved |
| Findings carry a global `rank`, and ranks must follow severity | Sort by severity and id | "Most serious first" needs an order inside each severity, and that is a judgement that should be written down |
| The finding about missing branch rulesets lives in the cloud-baseline model and names two repositories | A fourth model for cross-repository findings | It belongs to a threat row in that model. A finding lists the repositories it applies to |
| Negative controls are one valid fixture plus files that each describe one change to it | Twelve full copies of a model | Each control shows the single fault that must be caught, and a fixture cannot fail for an unrelated reason without the test noticing: it asserts that only the expected check failed |
| Tests build a small git repository in a temporary folder for evidence checks | Depend on the real modelled repositories | The evidence checks then run in CI. Tests that need the real repositories skip with a message when they are absent |
| Two Mermaid checks: a structural check in Python that always runs, and Mermaid's own parser through Node when installed | Only a structural check; `mermaid-cli`, which downloads a browser | The structural check knows only the subset generated here. The real parser knows the grammar. A browser download was ruled out by disk space, and parsing does not need one: `jsdom` supplies the DOM that Mermaid asks for |
| No CWE or CAPEC mapping | Add a CWE column | The brief names three frameworks. A fourth id column would need its own pinned snapshot to meet the same standard |
| `demo.py` is the entry point, with a thin Makefile | Make only | `make` is not installed on the build machine |

### Dependencies and tools

| What | Version | Used for | How it is pinned |
|---|---|---|---|
| Python | 3.11 or newer (3.11 used) | Everything | `uv venv --python 3.11` locally, `setup-python` in CI |
| PyYAML | 6.0.3 | Reading the models | `requirements.txt`, compiled with hashes by `uv pip compile --universal --generate-hashes` |
| pytest | 9.0.3 | Tests | Same file. Its transitive packages (colorama on Windows, iniconfig, packaging, pluggy, pygments) are hash-locked there too |
| git | any recent | Reading files at a commit | Not pinned |
| Node.js | 20 or newer (24 used) | Optional: runs the Mermaid parser | `setup-node` in CI |
| mermaid | 12.3.0 | Parsing diagrams | `tools/mermaid-check/package-lock.json`, installed with `npm ci --ignore-scripts` |
| jsdom | 31.0.1 | The DOM Mermaid needs to load | Same lockfile |
| uv | 0.12.15 | Creating the environment and compiling requirements | Local tool, not needed to run anything |
| actionlint | 1.7.12 | Linting the workflow | Run locally by path. Not run in CI: see section 4 |
| actions/checkout, actions/setup-python, actions/setup-node | v7.0.1, v7.1.0, v7.1.0 | CI | Full commit ids, each looked up with `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` |

## 3. Corrections

> **Status: no owner review of this code yet.** This repository was built by an AI agent from the brief above in one autonomous run. Entries below are real or absent. The owner adds entries as they review.

## 4. What the AI got wrong

Real failures from this run, in the order they happened.

1. **ATT&CK ids from memory were out of date.** Before writing any model I
   listed the candidate ids I expected to use against the freshly built
   snapshot. Two were already retired in the pinned 20.1 snapshot: T1562.008
   (Disable or Modify Cloud Logs; the current id is T1685.002 Disable or
   Modify Cloud Log) and T1656 (Impersonation; the current id is T1684.001).
   Both were revoked in v19.0, not in 20.1: MITRE's
   [v18.1 to v19.0 changelog](https://attack.mitre.org/docs/changelogs/v18.1-v19.0/changelog.json)
   lists them, and T1562 Impair Defenses, under "revocations". The first
   version of this entry said 20.1; the cross-vendor review caught it (item
   17 below). The Defense Evasion tactic I expected does not exist in the
   pinned release. Had the models been written first, those ids would have
   gone in. This is why `tests/fixtures/bad/02-retired-technique.yaml` exists.
2. **I assumed the wrong Mermaid major version.** I expected 11.x. `npm view
   mermaid version` returned 12.3.0, which is what is pinned.
3. **The first YAML drafts had quoting errors.** Two element names contained
   commas inside a flow mapping, and one `contains` value contained braces.
   Both would have been parsed as extra keys or failed to parse. Found on a
   read-through before the first run.
4. **A kill chain rule was too strict as first written.** It required the
   threat behind any control to be "mitigated" or "partial". One real step is
   narrowed by a control on an accepted threat that has an evidence-backed
   mitigation. The rule now requires a mitigation with evidence, and still
   refuses a "stopped" outcome from an accepted or gap row.
5. **One of 154 evidence pointers failed on the first run.** It quoted
   "required reviewers" from `cloud-baseline/docs/deploy-with-oidc.md`, where
   the phrase is split across a line break. The validator reported it and the
   pointer now quotes a line that is in the file. The other 153 resolved first
   time, which is weaker evidence than it sounds: a pointer that resolves
   shows the text is there, not that I read it correctly.
6. **A README sentence claimed more than I knew.** The first draft said the
   pinned ATT&CK release "retired the Defense Evasion tactic". I only know the
   tactic is absent from this release, not which release removed it. A second
   sentence said AWS documentation had been read on the build date. Netlify's
   and GitHub's were, for the claims the findings depend on. AWS's was not.
   Both sentences were rewritten before the first commit.
7. **Writing the test files in one shell command failed.** A long command
   with several here-documents stopped with a quoting error and wrote
   nothing. The files were then written one at a time.
8. **The hygiene test failed on its own source.** On the first full test run,
   66 tests passed and 1 failed: the test that searches committed files for
   machine paths matched two of its own patterns in its own file (a folder
   name written out in full, and a drive-letter pattern loose enough to match
   `uses:\s` in a regular expression). The folder name is now built from two
   pieces and the pattern requires an upper-case drive letter.
9. **A required README phrase was split by a line wrap.** On the second full
   run, 70 tests passed and 1 failed: the README test looks for the exact
   words "not yet run on GitHub", and the paragraph had wrapped between
   "run" and "on". The paragraph was rewrapped.
10. **The test suite is slow.** About two minutes, because several tests run
   the whole validator, and each run starts Node once and calls `git show`
   once per file. Not fixed.
11. **actionlint is not run in CI.** It was run locally on the workflow and
    reported nothing. The two sibling repositories that lint workflows in CI
    download a checksum-pinned actionlint to do it. This repository does not,
    so in CI the workflow is checked only by the tests in
    `tests/test_repository.py` (pins, permissions, triggers).

### Caught by the cross-vendor review

After the first report, the orchestrator had the repository reviewed by a
model from another vendor (GPT-6.1 Sol). It returned six findings, all
marked confirmed. I checked each against the files and, where it rested on
an outside fact, against the source, before changing anything. I agreed
with all six. The owner has not reviewed these fixes; they are logged here,
not under Corrections.

12. **Supply-chain rows were marked Mitigated when they were not.** SP-04,
    CB-10 and SA-18 said pins and checksums closed the threat. They stop a
    later swap, not a version that was malicious when it was chosen, and a
    compromised tool inside the job can report a false pass without any
    credential. SA-18's own rationale already admitted that, and SP-04's
    residual admitted the unpinned `apk upgrade`. CB-10 also claimed a
    compromised tool "reaches nothing", which is wrong: a false pass reaches
    AWS at the next apply. All three are now Partly mitigated with the
    verdict-integrity risk stated. Impact went from 2 to 3 on CB-10 and SA-18
    under the README rubric ("the security control itself is silently
    defeated"); SP-04 was already 3. Checking SA-18 again turned up something
    the review did not say: the same development dependencies run on the
    owner's workstation, where the Netlify CLI is signed in, so its residual
    now points at SA-01 and the row is linked to F-SA-2.
13. **KC-CB-2 claimed CI stopped the attack.** cloud-baseline has no
    ruleset, so the failing check cannot block a merge. The stage is now
    "detected", and the chain continues through a maintainer merging over the
    red check and someone applying main. F-CB-4 also said a direct push to
    main "skips the check entirely". Both modelled workflows run on `push` to
    `main`, so a direct push is checked, after it has landed. Fixed.
14. **SA-08's HTTP first-visit residual was wrong for the hosting address.**
    Chromium's HSTS preload list (`net/http/transport_security_state_static.json`,
    read 2026-11-16) has `{"name": "app", "policy": "public-suffix", "mode":
    "force-https", "include_subdomains": true}`, and hstspreload.org reports
    `app` as preloaded. So every `*.netlify.app` host is HTTPS-only in
    browsers that use a preload list. The residual now applies only to a
    custom domain, which would not be preloaded.
15. **CB-12's likelihood broke the published rubric.** Its own rationale
    named one precondition, "a merged change or the deploy role itself", and
    the rubric puts one precondition at 2. It was rated 1. Now 2, which makes
    it High (6).
16. **F-SA-4 said there was no purge.** At the pinned commit,
    `docs/operations.md` already describes emptying the store by hand (list
    it, delete the keys). The finding now says there is no *selective*
    purge, cites that procedure, and states its cost: it destroys real
    unread secrets with the junk. SA-09's residual said the same and was
    fixed too.
17. **DIRECTION.md dated two ATT&CK revocations to the wrong release.** See
    item 1.

Found by me while rechecking after the review, not by the reviewer:

18. **The committed report depended on other repositories' checkouts.** It
    recorded whether each modelled repository was checked out at its pinned
    commit. secure-app and secure-pipeline gained commits during the review
    round, so the fresh-clone check rewrote `reports/` with no change to this
    repository, breaking the rule that a rerun must not churn the diff, and
    `test_committed_report_matches_a_fresh_run...` failed in the main
    checkout. Pointers are read at the pinned commit either way, so the
    result never depended on it. That flag and its note are now printed by
    the run and left out of `reports/` (`tm.cli.committed_record`), and a new
    test moves a stand-in repository forward by one commit and requires the
    committed record to stay the same.

### Re-pin to the modelled repositories' final commits

The orchestrator sent final commit ids after those repositories had worked
through the findings (secure-app 6c8084b, secure-pipeline abf7b6a,
cloud-baseline fb91d61). I re-pinned, re-read every threat and finding
against the code at those commits, and recorded a resolution for each
finding. What went wrong or needed correcting:

19. **Twelve evidence pointers stopped resolving.** Renamed tests (three),
    rewritten documents (five), a renamed constant (two), a changed request
    shape and a changed store lookup. The validator listed each one, which is
    what it is for.
    Each was re-pointed to the new text, or the row was rewritten where the
    control itself had changed.
20. **My suggested fix for F-SA-3 was worse than the one built.** I proposed a
    short checksum in the link fragment. The repository instead derived a
    verifier from the key and had the server check it before claiming
    anything, which also stops an id alone from burning a secret. The
    resolution note says so.
21. **Several rows were out of date in ways no pointer caught.** SP-09 said
    vulnerabilities with no published fix do not fail the build; at the new
    commit they do (`unfixed = "fail"`). KC-SP-2 said nothing flags
    `continue-on-error`. SA-13 did not know about the verifier. A pointer
    only checks that its own text is still there, so a row can go stale
    around a pointer that still resolves. Every row was re-read for that
    reason, not only the twelve that failed.
22. **The fixes introduced risks, and two of them are new findings.**
    SP-14: the admin bypass on the new code-owner ruleset is the normal path
    for a solo owner (accepted). SA-19 and F-SA-5: every function falls back
    to the preview store when Netlify gives no deploy context, and Netlify
    does not document whether scheduled functions get one. CB-16 and F-CB-6:
    the opt-in admin lock locks out the role running Terraform if it is not
    listed, and nothing checks that before the apply. I also examined the
    claim markers now kept for an hour after expiry, and found no threat:
    they exist only for ids that were really read.
23. **Ratings moved both ways.** Down: SP-02 (likelihood 2 to 1), SA-03 (2 to
    1), SA-12 (impact 2 to 1), CB-11 (likelihood 2 to 1), CB-12 (impact 3 to
    2). Up or new: SP-14 High, SA-19 Low, CB-16 Low. CB-05 stays High
    although the admin lock exists, because the lock is off by default and a
    default deployment still has the gap. On the question I raised in round
    2, F-CB-3's severity stays medium: it rated the value of the change to a
    document, and CB-12, the row that had become High, is now Medium (4) with
    the boundary.
24. **I left a modelled README overclaiming after marking F-SP-1 partly
    resolved.** secure-pipeline's gate policy section still said the gate
    "cannot be weakened by a typo or a quiet edit" and that a dated exception
    is "the only way past" a HIGH or CRITICAL finding, which F-SP-1's own
    "what remains" contradicts. The soc2-evidence-map re-pin caught it, not
    this repository. The README was corrected in secure-pipeline dfdd97b, the
    pin moved there, and F-SP-1 now cites the corrected sentence (247 of 247
    pointers). Its status stays partly resolved: the README now states the
    limit, but the limit itself is unchanged.

### Review pass, 2026-11-20

A review pass over all six portfolio repositories (claims against evidence,
then a code review) found these here.

25. **Three secure-app flows still described the app before the verifier.**
    F3 carried "ciphertext, IV, lifetime" with no verifier hash, F9 "id after
    a click" with no verifier, and F11 "read, claim, delete" with neither the
    verifier check nor the recheck after the claim. SA-06's control said only
    the ciphertext, IV and lifetime are in the request, while its own
    evidence string quotes the request shape with `verifierHash`. Item 21
    above warned that a row can go stale around a pointer that still
    resolves; flow labels have no pointer at all, so nothing could catch
    this. The labels and the control text now match the code.
26. **Generated lists named one file twice.** Two pointers into one file, for
    different quoted text, printed the same path twice ("Where it can be
    seen: `secure-pipeline/README.md`, `secure-pipeline/README.md`"). The
    renderer now lists each file once (`pointer_list` in `tm/render.py`).
    `test_a_file_cited_twice_is_listed_once` fails without that change and
    `test_generated_finding_lists_repeat_no_file` checks the committed
    FINDINGS.md.
27. **Re-pinned to two documentation-only commits.** secure-app and
    cloud-baseline each corrected wording in the same review pass. Their
    diffs touch only `docs/threat-model.md` and DIRECTION.md (secure-app)
    and `docs/deploy-with-oidc.md` and DIRECTION.md (cloud-baseline). Every
    pointer was re-checked at the new commits, and the rows that cite those
    documents were re-read against the new text.

28. **An independent review by another AI vendor found more**, each checked
    here first. SA-03 and F-SA-1 treated the deploy-context store choice as
    isolation from preview code; it is made by the app's own code, so a
    Deploy Preview of changed code could open any store on the site. The
    rows now say that keeping previews off is the control, and the diagram
    shows the second store. The secure-app summary, SA-06 and flows F3 and
    F12 now list everything the server receives (format version, IV,
    lifetime, verifier hash), not "only the ciphertext". SA-04 and KC-SA-1
    called a dead link a detection; the same 404 covers an expired or
    mistyped link, so the last stage of KC-SA-1 is now "proceeds". The
    cloud-baseline diagram now has the deploy role's OIDC exchange (F15) and
    the apply to the log bucket (F16). FINDINGS.md no longer says every
    finding was sent: F-SA-5 and F-CB-6 were not.
29. **My own fix in item 26 was incomplete.** `pointer_list` dropped repeats
    of the same rendered text, so two pointers to one file with different
    labels still named it twice. It now groups by file and keeps each label
    once; the test has a labelled case that failed before the change.
30. **The modelled repositories changed again during the same pass**, after
    the same review found code defects there: secure-app now brakes on the
    expired backlog and keeps a leading U+FEFF, and secure-pipeline keeps
    repository-root files out of every CI job. SA-03, SA-09, F-SA-1 and
    F-SP-1 were re-read and updated against those commits, and F-SP-1 now
    says that "every path the gate reads" was not true of the repository
    root before that fix, a gap this model did not find.

31. **A review of the item 28 repairs found one more gap in the same
    place.** The model drew the drafts' create path to the second store
    (F21) but sent every reveal to the production store, and SA-08 described
    every request as ciphertext and metadata, although a reveal carries the
    id and the verifier. F22 now draws the reveal path to the second store,
    and SA-08 names both request shapes.

32. **SA-09's title said "cap"**, the word secure-app itself retired for an
    hourly threshold. It now says the threshold brake closes intake, which a
    below-threshold sweep lifts.

33. **Follow-up round, 2026-11-22.** A third review found SA-09's mitigation
    and residual still saying the sweep counts unread secrets and that a
    purge reopens intake. They now follow secure-app's code: the first sweep
    whose count is below the threshold clears the brake, a purge lowers that
    count, and the owner's switch still governs intake. Re-pinned to the
    follow-up commits of secure-app and secure-pipeline. A review of that
    change found the wording still too broad: the brake goes only when that
    sweep's delete of it succeeds, and a purge deletes selected secret
    records while claim markers and keys whose delete failed still count.
    SA-09 says both; re-pinned again to the commits that fixed the same
    sentences in secure-app and secure-pipeline.

Things that are limits and not mistakes are in the README under "What this
does not prove".

## 5. Verification

Each claim in the README, and the command that checks it. Run them from the
repository root with the environment active.

| Claim | Command | What to look for |
|---|---|---|
| Every number in "The numbers" | `python demo.py --check` | Exit 0. The block is generated from the YAML and `--check` fails if the README differs. `python demo.py --json` prints the same counts under `models` |
| Evidence pointers resolved | `python demo.py --require-siblings` with the modelled repositories next to this folder | "N of N pointers resolved" on the evidence line, and `reports/validation.md` unchanged |
| A pointer that does not resolve fails the run | `python -m pytest -q tests/test_negative_controls.py -k dangling` | Passes |
| An ATT&CK id that is not in the release fails the run | `python -m pytest -q tests/test_negative_controls.py -k "fake or retired or wrong"` | Passes |
| A threat with no status fails the run | `python -m pytest -q tests/test_negative_controls.py -k status` | Passes |
| Every negative control, as run by the entry point | `python demo.py` | The "Negative controls" list is all PASS (evidence ones SKIP without the modelled repositories) |
| The Markdown cannot drift from the YAML | `python -m pytest -q tests/test_docs_and_cli.py -k "changed_model or hand_edited"` | Passes. Each test edits a copy and requires `--check` to fail |
| ATT&CK version and source | `python -c "import json;d=json.load(open('data/attack/enterprise-techniques.json',encoding='utf-8'));print(d['version'],d['source_url'],d['source_sha256'])"` | Version, URL and hash of the bundle the snapshot was built from |
| The snapshot can be rebuilt | Download the URL above, then `python tools/build_attack_snapshot.py <file> --retrieved 2026-11-16` and `git diff --stat data/` | No difference |
| Every diagram passes the structural check | `python demo.py --check` | "Mermaid diagrams pass the structural check" is PASS |
| Every diagram parses with Mermaid | `cd tools/mermaid-check && npm ci --ignore-scripts`, then `python demo.py --check --require-mermaid-parser` | "Mermaid diagrams parse with the Mermaid parser" is PASS and names the Mermaid version |
| The parser can reject a diagram | `python -m pytest -q tests/test_mermaid.py -k rejects` | Passes |
| Skips are reported, not hidden | `python demo.py --check --siblings <an empty folder>` | Exit 0, an evidence line starting SKIPPED, and a "NOT CHECKED in this run" line |
| Text and JSON come from the same result | `python -m pytest -q tests/test_docs_and_cli.py -k json` | Passes |
| The workflow pins actions and has a read-only token | `python -m pytest -q tests/test_repository.py -k workflow` and `actionlint` | Passes, and actionlint prints nothing |
| No machine path or private name in any file | `python -m pytest -q tests/test_repository.py -k machine_path` | Passes |
| Each finding's status at the pinned commit | `python demo.py --require-siblings`, then read FINDINGS.md | Every resolved or partly resolved finding names files at the pinned commit, and the evidence line counts them. A finding with no status, or called resolved with no evidence, fails the run (`tests/fixtures/bad/13` to `15`) |
| The whole suite | `python -m pytest -q` | All pass. Tests that need the modelled repositories or the Mermaid parser are listed as skipped when those are absent |

Fresh-clone check: recorded at the end of this file.

## 6. Out of scope

- Attacking anything. No scan, probe or exploit was run against any system.
- Editing the modelled repositories. Findings are proposals.
- Deploying, applying or pushing anything, in this repository or the others.
- A model of `vuln-fix-log`. Its six planted flaws are application bugs with
  their own write-ups. It would add a fourth table without adding a method.
- CWE, CAPEC, OWASP ASVS or D3FEND mappings.
- The Mobile and ICS ATT&CK matrices.
- Rendering the diagrams. They are parsed, not drawn.
- Checking that a rating or a technique choice is right. The validator checks
  form and consistency. Judgement is written down so it can be reviewed.

## Fresh-clone check

Fourth run, after the re-pin, at commit 16493d4, same method, with all three
modelled repositories checked out at their pinned commits: `python demo.py`
without them or the parser PASS, with 246 pointers reported as not checked;
with both, PASS, 246 of 246 resolved, 13 diagrams parsed by mermaid 12.3.0,
and `git status` empty afterwards; `--check --json` verdict "pass", 10
checks, 18 negative controls, nothing skipped; pytest 75 passed with the
modelled repositories, 73 passed and 2 skipped without. The clone was
deleted afterwards.

Second run, after the cross-vendor review fixes, at commit 138b7b3. Same
method as the first run below. Results: `python demo.py` without the
modelled repositories or the parser PASS, with 155 pointers reported as not
checked; with both, PASS, 155 of 155 resolved, 13 diagrams parsed by mermaid
12.3.0; `--check --json` verdict "pass" with nothing skipped; pytest 71
passed with the modelled repositories, 69 passed and 2 skipped without. One
problem: the write-mode run changed `reports/`, because two modelled
repositories had gained commits (section 4, item 18). That was fixed after
this run, so this run's results are recorded here and not taken as proof of
the fix.

Third run, at commit 8ce9962, same method, with secure-app and
secure-pipeline both checked out ahead of their pinned commits: `python
demo.py` without the modelled repositories PASS; with them and the parser,
PASS, 155 of 155 resolved, 13 diagrams parsed, the two "checked out at a
later commit" notes printed, and `git status` empty afterwards; `--check
--json` verdict "pass" with nothing skipped; pytest 72 passed with the
modelled repositories, 70 passed and 2 skipped without. The clone was
deleted afterwards.

First run, from the fifth commit: on 2026-11-16 on Windows, in a new clone in
a temporary folder with a new Python 3.11 environment and
`pip install --require-hashes -r requirements.txt`. The clone was deleted
afterwards.

| Step | Result |
|---|---|
| `python demo.py`, modelled repositories absent, Mermaid parser not installed | Verdict PASS, exit 0. Evidence check SKIPPED (154 pointers not checked), Mermaid parser SKIPPED, three controls skipped, all named on the "NOT CHECKED" line. Nothing rewritten, `reports/` left alone |
| `npm ci --ignore-scripts` in `tools/mermaid-check` | Installed from the lockfile |
| `python demo.py --require-siblings --require-mermaid-parser`, pointed at the modelled repositories | Verdict PASS. 154 of 154 pointers resolved, 13 diagrams parsed by mermaid 12.3.0, every negative control PASS. `git status` empty afterwards, so the committed reports and pages are what a rerun writes |
| `python demo.py --check --json`, same setup | Valid JSON, verdict "pass", 10 checks, 15 negative controls, nothing skipped |
| `python -m pytest -q` with the modelled repositories and the parser | 71 passed |
| `python -m pytest -q` without the modelled repositories, as in CI | 69 passed, 2 skipped. The two skipped tests are the ones that resolve pointers in the real repositories, and each says so |

Not part of this check: Linux. Every command above ran on Windows only. The
workflow has not run, so the Ubuntu path is untested.

A note on the commit history: the five commits before this one were made from
one working tree after the suite had been run on it, not with a separate test
run between each. The first three commits contain no tests, and the test that
reads this file passes only from the fifth.
