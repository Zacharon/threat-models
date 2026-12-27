# threat-models

Threat models of real systems, kept as data and checked by a script.

Each model here is of a repository whose code you can read: a one-time secret
sharing app, a GitHub Actions security gate, and a Terraform module for a
private S3 bucket. Every mitigation in a model points at the file or test that
implements it, at a recorded commit, or the row says plainly that there is no
control. `python demo.py` fails if a pointer does not resolve, if a MITRE
ATT&CK id is not in the pinned ATT&CK release, or if the Markdown you are
reading no longer matches the data.

The models found things. [FINDINGS.md](FINDINGS.md) lists the gaps, most
serious first, each with a suggested change. The findings went back to the
modelled repositories, which acted on most of them. The models were then
re-pinned to those repositories' final commits, and each finding now says
whether the code there resolves it, with the file that shows it.

**Who wrote this.** An AI agent (Claude) wrote the models, the code and this
README in one run, under the direction of the repository owner, Zachary Hatch.
The owner has not yet reviewed it: see [DIRECTION.md](DIRECTION.md), section 3.
Nothing here is real customer data, and the validator's test fixtures are
synthetic.

**What has and has not been run.** Everything below was run on a Windows
laptop. This repository is public, and its workflow first
**ran on GitHub** on 2026-12-14 and passed
([run 49345669837](https://github.com/Zacharon/threat-models/actions/runs/49345669837)). The three
modelled repositories are public too, so each evidence path in the model
tables and in [FINDINGS.md](FINDINGS.md) links to that file at the pinned
commit (see [sources.yaml](sources.yaml)).

## The numbers

<!-- BEGIN GENERATED: numbers -->
| Model | Threats | Mitigated | Partly | Gap | Accepted | High risk | ATT&CK techniques | Kill chains | Evidence pointers | Findings |
|---|---|---|---|---|---|---|---|---|---|---|
| [cloud-baseline](models/cloud-baseline/README.md) | 16 | 3 | 11 | 1 | 1 | 5 | 15 | 2 | 84 | 6 |
| [secure-app](models/secure-app/README.md) | 19 | 9 | 8 | 1 | 1 | 3 | 16 | 2 | 91 | 5 |
| [secure-pipeline](models/secure-pipeline/README.md) | 14 | 3 | 8 | 1 | 2 | 4 | 9 | 2 | 74 | 4 |
| **All** | 49 | 15 | 27 | 3 | 4 | 12 | 30 distinct | 6 | 249 | 15 |

ATT&CK version: Enterprise 20.1, 867 technique and sub-technique ids in the committed snapshot.

Evidence pointers in the last committed run with the modelled repositories on disk ([reports/validation.md](reports/validation.md)): 249 of 249 resolved, 0 failed, 0 skipped.
<!-- END GENERATED: numbers -->

These lines are written by `python demo.py` from the YAML. The count of
resolved pointers comes from the last run that had the modelled repositories
on disk.

## How it works

```mermaid
flowchart LR
  Y[("models/*/model.yaml<br/>threats, STRIDE, ATT&CK ids,<br/>mitigations, evidence pointers")]
  S[("sources.yaml<br/>one commit id per<br/>modelled repository")]
  A[("data/attack<br/>ATT&CK technique snapshot,<br/>version and SHA-256 recorded")]
  R[("the modelled repositories<br/>read with git show at the<br/>pinned commit")]
  V(["python demo.py"])
  M["models/*/README.md<br/>FINDINGS.md<br/>blocks in this README"]
  P["reports/validation.json<br/>reports/validation.md"]
  X{{"Mermaid parser in Node<br/>tools/mermaid-check"}}
  Y --> V
  S --> V
  A --> V
  R -.->|"skipped with a message<br/>when not on disk"| V
  V -->|"generates"| M
  V -->|"writes"| P
  M -->|"every diagram"| X
```

The YAML is the source of truth. The Markdown is output. `python demo.py
--check` writes nothing and fails if the two differ, which is what CI runs.

## How to read a model

Each model is one generated page under `models/`. Top to bottom:

1. **Scope and assets.** What is being protected, and what was left out.
2. **Data-flow diagram.** Boxes are external entities, rounded boxes are
   processes, cylinders are data stores. Each outlined group is a trust zone.
   An arrow that leaves a group crosses a trust boundary, and that is where
   to look first.
3. **STRIDE grid.** One row per element, one column per STRIDE category. It
   shows which questions have a threat row and which were asked and came up
   empty.
4. **Threat table.** One row per threat. The "Mitigation and evidence" cell
   names each control and the file or test that implements it, or says
   **Gap**. The status is one of four:

   | Status | Meaning | What the validator requires |
   |---|---|---|
   | Mitigated | A control exists and nothing material remains | At least one mitigation, each with an evidence pointer |
   | Partly mitigated | A control exists and something remains | The same, plus text saying what remains |
   | Gap | No control exists | No mitigation listed, text saying what is missing, and a finding that proposes a change |
   | Accepted | No control, or a limited one, on purpose | The reason |

5. **ATT&CK mapping.** The adversary techniques that apply, and why.
6. **Kill chains.** One or two attacks walked end to end. Green is where the
   chain breaks. Red is a stage where nothing acts.
7. **Findings, and where the system holds up.** Both matter. A model that
   finds a weakness in every corner is as suspect as one that finds none.

## The models

<!-- BEGIN GENERATED: index -->
### [A private S3 bucket, its reader role and the Terraform change path](models/cloud-baseline/README.md)

A Terraform module creates a data bucket, an access-log bucket and a read-only IAM role, with the security settings fixed in the module and a policy-as-code gate in CI. This model covers the bucket and its IAM as they would exist once applied, and the path a change takes from a pull request to an apply.

16 threats (3 mitigated, 11 partly mitigated, 1 gap, 1 accepted), 15 ATT&CK techniques, 2 kill chains, 6 findings. Modelled at `cloud-baseline` commit `ffd793406114`.

```mermaid
flowchart LR
  subgraph Z1["Z1 Internet"]
    X1["X1 Anonymous client"]
  end
  subgraph Z2["Z2 Identities in the AWS account that<br/>the module does not create"]
    X2["X2 Named reader<br/>principal"]
    X3["X3 Any other identity in<br/>the account"]
  end
  subgraph Z3["Z3 AWS IAM and STS"]
    P1(["P1 STS: the reader role,<br/>and the deploy role<br/>through GitHub OIDC"])
  end
  subgraph Z4["Z4 AWS S3: the two buckets"]
    D1[("D1 Data bucket")]
    P2(["P2 S3 log delivery"])
    D2[("D2 Access-log bucket")]
  end
  subgraph Z5["Z5 GitHub: repository and CI runner, no<br/>cloud credentials"]
    X4["X4 Contributor"]
    D3[("D3 Terraform code:<br/>module, examples, policy<br/>rules")]
    P3(["P3 CI gate: fmt,<br/>validate, TFLint,<br/>terraform test, Trivy,<br/>Checkov"])
  end
  subgraph Z6["Z6 Deploy path, documented only"]
    P4(["P4 Deploy job: plan and<br/>apply"])
    D4[("D4 Terraform state")]
  end
  subgraph Z7["Z7 Upstream: provider registry, scanner<br/>releases, rule bundle"]
    X5["X5 Upstream publishers"]
  end
  X1 -->|"F1 unauthenticated request"| D1
  X2 -->|"F2 sts AssumeRole"| P1
  P1 -->|"F3 list and read with<br/>temporary credentials"| D1
  X3 -->|"F4 any S3 call their own<br/>policies allow"| D1
  D1 -->|"F5 access records"| P2
  P2 -->|"F6 log objects"| D2
  X3 -->|"F7 read or delete logs"| D2
  X4 -->|"F8 pull request"| D3
  D3 -->|"F9 HCL and an offline plan"| P3
  X5 -->|"F10 provider, tools, rule<br/>bundle"| P3
  D3 -->|"F11 merged code"| P4
  P4 -->|"F12 apply: bucket<br/>configuration"| D1
  P4 -->|"F13 apply: role, policy,<br/>trust"| P1
  P4 -->|"F14 state"| D4
  P4 -->|"F15<br/>AssumeRoleWithWebIdentity<br/>with the job's OIDC token"| P1
  P4 -->|"F16 apply: log bucket<br/>configuration"| D2
```

### [Burn Note, a one-time secret sharing web app](models/secure-app/README.md)

A sender's browser encrypts a secret's content with AES-256-GCM and sends a Netlify Function the ciphertext, with its IV, lifetime, format version and the hash of a verifier derived from the key, never the key or the plaintext. The key goes in the link fragment. The recipient's browser fetches the ciphertext once, the server deletes it, and the browser decrypts it.

19 threats (9 mitigated, 8 partly mitigated, 1 gap, 1 accepted), 16 ATT&CK techniques, 2 kill chains, 5 findings. Modelled at `secure-app` commit `b7ede54abce5`.

```mermaid
flowchart LR
  subgraph Z1["Z1 Sender device"]
    X1["X1 Sender"]
    P1(["P1 Create page script"])
  end
  subgraph Z2["Z2 Link channel: chat, mail, clipboard"]
    D1[("D1 Link at rest: chat<br/>history, clipboard,<br/>browser history")]
  end
  subgraph Z3["Z3 Recipient device"]
    X2["X2 Recipient"]
    P2(["P2 Reveal page script"])
  end
  subgraph Z4["Z4 Internet"]
    X3["X3 Anonymous client"]
  end
  subgraph Z5["Z5 Netlify edge"]
    P3(["P3 CDN: static files and<br/>headers"])
    P4(["P4 Per-IP rate limit"])
  end
  subgraph Z6["Z6 Netlify Functions"]
    P5(["P5 Function create"])
    P6(["P6 Function reveal"])
    P7(["P7 Function sweep,<br/>hourly"])
  end
  subgraph Z7["Z7 Netlify storage"]
    D2[("D2 Blobs store secrets")]
    D3[("D3 Function log")]
    D5[("D5 Blobs store secrets-<br/>nonproduction")]
  end
  subgraph Z8["Z8 Owner workstation and repository"]
    X4["X4 Owner"]
    P8(["P8 Deploy with the<br/>Netlify CLI"])
    D4[("D4 Working tree and<br/>node_modules")]
  end
  X1 -->|"F1 plaintext typed"| P1
  P3 -->|"F2 pages and scripts"| P1
  P1 -->|"F3 POST version,<br/>ciphertext, IV, lifetime,<br/>verifier hash"| P4
  P4 -->|"F4 requests under the<br/>limit"| P5
  P5 -->|"F5 create-only write"| D2
  P1 -->|"F6 link with id and key in<br/>the fragment"| D1
  D1 -->|"F7 link opened"| P2
  P3 -->|"F8 pages and scripts"| P2
  P2 -->|"F9 POST id and verifier<br/>after a click"| P4
  P4 -->|"F10 requests under the<br/>limit"| P6
  P6 -->|"F11 verify, claim,<br/>recheck, delete"| D2
  P6 -->|"F12 version, ciphertext<br/>and IV"| P2
  P2 -->|"F13 plaintext shown"| X2
  P7 -->|"F14 delete expired and set<br/>the intake flag"| D2
  P6 -->|"F15 event and one-way id<br/>tag"| D3
  X3 -->|"F16 any request"| P4
  X4 -->|"F17 deploy command"| P8
  D4 -->|"F18 source and bundled<br/>dependencies"| P8
  P8 -->|"F19 static files and<br/>function bundles"| P3
  X4 -->|"F20 kill switch through<br/>the CLI"| D2
  P5 -->|"F21 create-only write,<br/>draft and branch deploys<br/>of this code"| D5
  P6 -->|"F22 verify, claim,<br/>recheck, delete, draft and<br/>branch deploys of this<br/>code"| D5
```

### [The GitHub Actions security gate, as an attack surface](models/secure-pipeline/README.md)

A workflow runs seven scanner stages, a negative control and the tests on every pull request, and a branch ruleset is meant to make those checks required before a merge. This model treats the pipeline itself as the target: the thing an attacker must defeat, corrupt or go around to land code on main.

14 threats (3 mitigated, 8 partly mitigated, 1 gap, 2 accepted), 9 ATT&CK techniques, 2 kill chains, 4 findings. Modelled at `secure-pipeline` commit `500daeaeb7e4`.

```mermaid
flowchart LR
  subgraph Z1["Z1 Contributor"]
    X1["X1 Contributor"]
    D1[("D1 Pull request head:<br/>code, workflow, gate,<br/>policy, exceptions")]
  end
  subgraph Z2["Z2 Upstream: actions, PyPI, scanner<br/>releases, base image, vulnerability<br/>database"]
    X2["X2 Upstream publishers"]
  end
  subgraph Z3["Z3 GitHub-hosted runner"]
    P1(["P1 Job setup: checkout,<br/>pip, scanner install"])
    P2(["P2 The gate: python -m<br/>gate, run by<br/>scripts/run_gate.py"])
  end
  subgraph Z4["Z4 GitHub repository and settings"]
    P3(["P3 Actions: triggers,<br/>token, check runs"])
    D2[("D2 Check runs and code<br/>scanning results")]
    D3[("D3 Settings: ruleset,<br/>Actions permissions")]
    P4(["P4 Merge decision:<br/>ruleset evaluation"])
    D4[("D4 main branch")]
  end
  subgraph Z5["Z5 Maintainer"]
    X3["X3 Maintainer"]
  end
  X1 -->|"F1 push commits and open a<br/>pull request"| D1
  D1 -->|"F2 pull_request event"| P3
  P3 -->|"F3 job with a read-only<br/>token"| P1
  X2 -->|"F4 actions, packages,<br/>scanners, base image,<br/>vulnerability database"| P1
  D1 -->|"F5 gate code, policy,<br/>exceptions and the tree to<br/>scan"| P2
  P1 -->|"F6 pinned tools"| P2
  P2 -->|"F7 exit code and SARIF"| D2
  D2 -->|"F8 required check results"| P4
  D3 -->|"F9 the live ruleset"| P4
  X3 -->|"F10 presses merge"| P4
  P4 -->|"F11 merge"| D4
  X3 -->|"F12 edits settings"| D3
```
<!-- END GENERATED: index -->

## Method, and why each framework is used where it is

Three frameworks, each for the one job it is good at.

**STRIDE per element, on a data-flow diagram, finds the threats.** STRIDE is a
checklist of six ways a system fails (spoofing, tampering, repudiation,
information disclosure, denial of service, elevation of privilege). Applied
per element, it turns "what could go wrong?" into a finite list of questions:
this is a data store, so could it be tampered with, read, or made unavailable?
It is the core of each model because it is systematic. It asks about the
boring elements too, and the grid shows the questions that had no answer. Its
weakness is that it lists weaknesses of a design and says nothing about how
likely anyone is to use them.

**MITRE ATT&CK names what an attacker would do.** ATT&CK is a catalogue of
techniques seen in real intrusions. A threat row gets a technique id only
where the technique is what the attacker would be doing, with a sentence
saying why. It is used for vocabulary and realism, not for discovery: ATT&CK
has good coverage of cloud accounts, CI pipelines and supply chains, and
almost none of application bugs such as cross-site scripting or a race
condition. Rows like that say "none fits" instead of borrowing a technique
that sounds close. Ids, names and tactics are checked against a committed
snapshot of one ATT&CK release (see below), because ids change: the pinned
release has no Defense Evasion tactic any more, and T1562 Impair Defenses,
with every sub-technique under it, is retired.

**The Lockheed Martin Cyber Kill Chain shows where controls sit in time.** A
STRIDE table is flat. The kill chain orders one attack into seven stages
(reconnaissance, weaponization, delivery, exploitation, installation, command
and control, actions on objectives) and asks at each one: what stops the
attacker here? That shows whether the controls are spread along the chain or
all waiting at the same step. The seven stages were written for malware
intrusions, and they fit cloud and CI attacks loosely: there is often no
installation and no command channel. Those stages are marked "not applicable"
instead of being forced. The Unified Kill Chain fits such attacks better and
was not used, because its eighteen phases would need more scenarios than one
or two per system to say anything.

### Risk rating

Each threat gets a likelihood and an impact from 1 to 3, rated with the
existing controls in place, and one sentence of reasoning. Risk is the
product. 6 or 9 is High, 3 or 4 is Medium, 1 or 2 is Low.

| | Likelihood | Impact |
|---|---|---|
| 3 | Anyone on the internet, or any contributor, can do it with ordinary tools | Secrets or data are disclosed or destroyed, or the security control itself is silently defeated |
| 2 | Needs a position or a precondition: stolen credentials, write access, a merged change, a compromised supplier, a person's cooperation | Bounded loss: one user's data, an outage, a control weakened but still visible |
| 1 | Needs a platform flaw, precise timing, or several of the above at once | Nuisance, or metadata only |

This is the author's judgement, written down so it can be argued with. It is
not a calculation, and the reasoning column in each model matters more than
the number. Finding severity (high, medium, low) is a separate judgement
about how much the suggested change is worth, reasoned in each finding.

### ATT&CK version

The snapshot in
[data/attack/enterprise-techniques.json](data/attack/enterprise-techniques.json)
was built by
[tools/build_attack_snapshot.py](tools/build_attack_snapshot.py) from MITRE's
published STIX bundle. The file records the ATT&CK version, the URL it came
from and the SHA-256 of the bundle. It holds every Enterprise technique and
sub-technique id with its name, tactics and whether it is retired. The
validator rejects an id that is not in it, an id that is retired, and a name
that does not match the id.

## Findings

<!-- BEGIN GENERATED: findings -->
15 findings: 1 high, 7 medium, 7 low. At the pinned commits: 5 resolved, 6 partly resolved, 4 open. Full text, suggested changes and what shows each status are in [FINDINGS.md](FINDINGS.md).

| # | Severity | Repository | Finding | Status at the pinned commit |
|---|---|---|---|---|
| 1 | High | `secure-pipeline` | [F-SP-1](FINDINGS.md#f-sp-1): A pull request that edits the gate is judged by its own edited gate, and merging needs no second person | Partly resolved. CODEOWNERS owns every path on the gate's own path list, a separate ruleset requires code-owner review on them, the policy stage fails if that review is switched off or a gate file has no owner, and the job summary names gate files a pull request touches. What remains: with one maintainer the owner bypasses that review on every gate change (SP-14), the checks on such a change still come from the edited gate, and neither ruleset is applied. Since secure-pipeline dfdd97b the README's gate policy section states that limit instead of calling the gate proof against "a quiet edit". Up to dfdd97b that list did not cover what the gate could read from the repository root, which CODEOWNERS does not own: a root-level yaml.py ran inside the gate (found by a review on 2026-11-20, not by this model). Since c5a277b every CI step keeps the root off the front of Python's import path and pytest reads only tests/pytest.ini. |
| 2 | Medium | `secure-pipeline` | [F-SP-2](FINDINGS.md#f-sp-2): The workflow check does not notice a gate step that has been made non-blocking | Resolved. continue-on-error, a swallowed exit code and a job-level `if:` are findings, an allowlist now defines what the workflow may contain, and the insecure fixture carries all three so the negative control requires them. |
| 3 | Medium | `secure-pipeline` | [F-SP-3](FINDINGS.md#f-sp-3): Nothing checks that the ruleset is live, and today it is not applied | Open. Still nothing reads the live rulesets. The repository's DIRECTION.md says this needs a token with admin read access that could not be tested there. The README now states it as a known limit and a next step, and neither ruleset is applied. |
| 4 | Medium | `cloud-baseline` | [F-CB-1](FINDINGS.md#f-cb-1): The bucket policies do not protect the bucket's own configuration, its old versions or its logs | Partly resolved. An optional admin lock now denies every bucket configuration action in a list classified against AWS's S3 service reference, plus deleting object versions and logs, to every identity not listed. What remains: it is off by default and the scanned example does not set it, so a default deployment still has the gap; uploads with a customer-provided key are not denied; none of it has been evaluated by AWS; and a wrong list is a lockout (CB-16, F-CB-6). |
| 5 | Medium | `cloud-baseline` | [F-CB-2](FINDINGS.md#f-cb-2): The data bucket's policy restricts transport, not who may read | Open. Not built. The README's known limits now say it plainly: any identity in the account with broad S3 read in its own policy can read the bucket, and the admin lock's pattern would extend to reads. |
| 6 | Medium | `secure-app` | [F-SA-1](FINDINGS.md#f-sa-1): Draft and superseded deploys run their own function code against the production store | Partly resolved. Drafts and branch deploys of this code now get a separate store chosen from the deploy context (a Deploy Preview of changed code could still open any store, so previews stay off), the documents say to delete every deploy a fix replaces and to keep Deploy Previews off if the site is linked to GitHub, and live-check can ask an old permalink whether its API still answers. What remains: an earlier production deploy reaches the live store until it is deleted, each permalink is a separate rate-limit domain, none of it has been observed on Netlify, and the fallback added a smaller gap (F-SA-5). |
| 7 | Medium | `cloud-baseline` | [F-CB-3](FINDINGS.md#f-cb-3): The documented deploy path trusts any branch, applies a plan nobody scanned and puts no ceiling on the role it edits | Resolved. docs/deploy-with-oidc.md now limits the production environment to main with a deployment-branch policy and a ref check in the job, scans the saved plan and applies that same file, and requires a permissions boundary on the deploy role and on every role it creates; the module gained reader_permissions_boundary_arn for that. It is documentation, as it was: nothing is wired up or evaluated by AWS, and its plan scan lacks one check demo.py adds. |
| 8 | Medium | `cloud-baseline`, `secure-app` | [F-CB-4](FINDINGS.md#f-cb-4): Two of the three repositories have a CI gate and nothing that makes it block a merge | Partly resolved. Both repositories now commit a branch ruleset with no bypass actors that requires their CI job, each with a check that the required name matches the workflow. Neither ruleset is applied, so today a red check still blocks nothing. |
| 9 | Low | `secure-app` | [F-SA-2](FINDINGS.md#f-sa-2): The deploy bundles the workstation's node_modules without reinstalling from the lockfile | Resolved. A confirmed deploy reinstalls node_modules from the lockfile with `npm ci --ignore-scripts`, then runs the tests and checks, then deploys. That path has not been run, and the deploy is still from the workstation rather than from a commit CI passed. |
| 10 | Low | `cloud-baseline` | [F-CB-5](FINDINGS.md#f-cb-5): The reader role's trust policy has no conditions | Partly resolved. A principal in another account is now rejected unless reader_external_id is set, and the trust policy then requires it. MFA and session-name conditions are described in the README, not built. |
| 11 | Low | `secure-app` | [F-SA-3](FINDINGS.md#f-sa-3): A link whose key has one wrong character deletes the secret before the error is seen | Resolved. The fix took a different route from the checksum suggested here, and a better one. The page derives a verifier from the key with HKDF under its own label, the server stores only its SHA-256 and compares in constant time before claiming anything, so a wrong key gets the same 404 and burns nothing. The app's threat model now explains why its earlier "Mitigated" for T18 covered truncation only. |
| 12 | Low | `secure-app` | [F-SA-4](FINDINGS.md#f-sa-4): Filling the storage cap closes intake for up to seven days, and there is no selective purge | Partly resolved. scripts/purge.mjs deletes stored secrets whose expiry falls in a chosen range, never claim markers, and prints a plan unless confirmed. docs/operations.md documents it with its cost: it also deletes real unread secrets in that range. What remains: its Netlify CLI calls have not been run and the JSON it parses has not been seen, and the seven-day lifetime is still accepted when the store is near the threshold. |
| 13 | Low | `secure-pipeline` | [F-SP-4](FINDINGS.md#f-sp-4): The secrets stage finds a committed secret after it is public, and the documents do not say what to do then | Resolved. The README now says to rotate a committed secret first and clean history second, and that GitHub's push protection, on by default for personal accounts, blocks many provider-format secrets before the push. |
| 14 | Low | `secure-app` | [F-SA-5](FINDINGS.md#f-sa-5): A function that gets no deploy context falls back to the preview store, and nothing on a deployed site would show it | Open. Found by modelling the pinned commit. Not yet sent to the repository. |
| 15 | Low | `cloud-baseline` | [F-CB-6](FINDINGS.md#f-cb-6): Nothing checks that the role running Terraform is in the admin list before the lock is applied | Open. Found by modelling the pinned commit. Not yet sent to the repository. |
<!-- END GENERATED: findings -->

None of the modelled repositories was changed from here. Each finding was a
proposal to that repository, and its status is what the pinned commit shows:
resolved where the suggested change, or a better one, is in the code or
document; partly resolved where something stated remains; open where nothing
changed. Two findings, F-SA-5 and F-CB-6, are about risks the fixes
themselves introduced.

## Run it

Needs Python 3.11 or newer and git. Node.js 20 or newer is optional and adds
the real Mermaid parser.

```
python -m venv .venv
.venv/Scripts/python -m pip install --require-hashes -r requirements.txt    # Windows
.venv/bin/python -m pip install --require-hashes -r requirements.txt        # Linux, macOS

python demo.py                 # validate, regenerate Markdown, write reports/
python demo.py --check         # validate only; fail if generated Markdown is stale
python demo.py --json          # the same result as JSON
python -m pytest -q
```

To resolve evidence pointers, the modelled repositories must be on disk at the
commits in [sources.yaml](sources.yaml). By default they are looked for next
to this folder (`../secure-app`, `../secure-pipeline`, `../cloud-baseline`).
`--siblings PATH` or `THREAT_MODELS_SIBLINGS` points somewhere else. When they
are absent, the run says so, counts the pointers it did not check, and leaves
the committed report alone. `--require-siblings` turns that skip into a
failure.

To parse the diagrams with Mermaid itself:

```
cd tools/mermaid-check
npm ci --ignore-scripts
```

After that `python demo.py` runs the parser automatically.
`--require-mermaid-parser` fails the run when it is not installed.

Exit codes: 0 everything passed, 1 a check or a negative control failed, 2 an
input was missing or unreadable.

## What the validator proves, and what it cannot

It proves that the documents are consistent with themselves and with the code
they cite:

- every threat has a status, and no row claims a mitigation without pointing
  at something;
- every pointer names a file that exists at the pinned commit and contains the
  quoted text;
- every ATT&CK id is real and current in the pinned release, and carries its
  right name;
- every kill chain has its stages in order, and no stage claims to be stopped
  by a row that is a gap;
- the Markdown matches the YAML;
- every diagram is syntactically valid Mermaid.

Each of those rules has a negative control: a fixture that breaks the rule,
and a test that requires the validator to reject it for that reason. They run
in `python demo.py` and in the tests, and the committed result is in
[reports/validation.md](reports/validation.md).

It cannot prove that a threat model is right. A pointer shows that a file
contains a string, not that the control works. That is the job of the tests
in the modelled repositories, which is why many pointers name a test. Nothing
checks whether a threat is missing, whether a rating is fair, or whether an
ATT&CK technique is the best fit. Those are judgements, and the reasoning is
written next to each one so a reader can disagree.

## What this does not prove

- **No penetration test.** Nobody attacked anything. Every threat and every
  finding comes from reading code and documentation.
- **No live system.** The secret sharing app is not deployed. The Terraform
  has not been applied, and no AWS account exists for this work. The pipeline is
  the exception: since 2026-12-26 it runs on pull requests, its branch rule is
  active, and GitHub has
  [refused a merge](https://github.com/Zacharon/secure-pipeline/tree/main/evidence/merge-block)
  because the checks failed. The findings describe the pinned commit from before
  that day, so F-SP-3 still says the rule is not applied. Several findings
  depend on how Netlify, GitHub and AWS behave. The Netlify and GitHub
  statements were checked against their documentation on 2026-11-16. The AWS
  statements are from the author's knowledge of AWS documentation and were
  not rechecked.
- **No proof of concept.** No finding was exploited. Severity is argued, not
  demonstrated.
- **"Resolved" means read, not tested.** A finding is marked resolved when the
  change is in the modelled repository's code or documents at the pinned
  commit and a pointer shows it. Their own tests are cited where they exist,
  but none of them was run from here, and several fixes are documentation
  that nothing executes.
- **No second reviewer.** One author wrote the models, and the same author
  wrote the checks. The validator catches inconsistency, not a blind spot.
- **Diagrams are parsed, not rendered.** The structural check and the Mermaid
  parser confirm the syntax. Nothing here draws a diagram, and GitHub renders
  with its own Mermaid version, which may differ from the one pinned in
  `tools/mermaid-check`. The diagrams use only flowchart syntax that has been
  stable across Mermaid releases, to keep that risk small.
- **Not compliance.** A threat model is a design review. It is not an audit
  and makes no compliance claim.

## What I would do next

1. Have CI check out the modelled repositories at the pinned commits, so the
   evidence check runs there instead of being skipped.
2. Send the two findings that came out of the re-pin (F-SA-5, F-CB-6) to their
   repositories, and recheck the open ones (F-SP-3, F-CB-2) when those
   repositories change.
3. After the app is deployed, rerun its live check and move the rows that
   depend on Netlify's behaviour from "documented" to "observed".
4. Add a second scenario per system using the Unified Kill Chain, and compare
   what it shows that the seven-stage chain hides.

## Layout

| Path | What it is |
|---|---|
| `models/<system>/model.yaml` | The model: assets, elements, flows, threats, kill chains, findings |
| `models/<system>/README.md` | Generated from the YAML |
| `FINDINGS.md` | Generated: every finding, ranked |
| `sources.yaml` | The commit each model was written against |
| `data/attack/` | The ATT&CK technique snapshot |
| `tm/` | The validator and the renderer |
| `tools/build_attack_snapshot.py` | Rebuilds the snapshot from a STIX bundle |
| `tools/mermaid-check/` | Parses diagrams with Mermaid in Node |
| `tests/fixtures/` | One valid model and the one-change cases that must be rejected |
| `reports/` | The last validation run that had the modelled repositories on disk |
| `DIRECTION.md` | The brief, the decisions, what went wrong, and how to check each claim |

## License

MIT. See [LICENSE](LICENSE).

The MIT license covers this repository's own code and text. The ATT&CK snapshot in
`data/attack/` is MITRE's work, used under MITRE's terms: see
[data/attack/NOTICE.md](data/attack/NOTICE.md).

The history of this repository was rewritten on 2026-12-01 to add that notice to every
commit; [docs/history-rewrite-2026-12-01.md](docs/history-rewrite-2026-12-01.md) maps the old
commit ids to the new ones.
