# History rewrite, 2026-12-01

The ATT&CK snapshot in `data/attack/` is MITRE's work, and MITRE's terms ask for its copyright
notice and license in every copy. Until 2026-12-01 the notice was missing, so the history was
rewritten to add `data/attack/NOTICE.md` to every commit that holds the snapshot. Nothing else
changed: the final tree is byte-for-byte the same, and messages, authors and dates are kept.

Commit ids written before that date (in DIRECTION.md, and in other repositories that pinned this
one) refer to the old history. This table maps them.

| Old | New | Subject |
|---|---|---|
| `00ba7a1` | `01540b0` | Add the pinned ATT&CK technique snapshot and its builder |
| `5870ab6` | `9442774` | Add the validator, the renderer and the negative-control fixtures |
| `b85fff9` | `b064e06` | Add the three threat models, the findings and the generated pages |
| `b46c451` | `6994bbb` | Add the tests and the CI workflow |
| `c1fff08` | `27c81f3` | Add DIRECTION.md: decisions, failures and verification commands |
| `5aa7b1c` | `3830ac2` | Record the fresh-clone check in DIRECTION.md |
| `51c6ce8` | `f0aa991` | Fix five model errors found by the cross-vendor review |
| `138b7b3` | `88d88bb` | Log the cross-vendor review findings and correct the ATT&CK revocation date |
| `8ce9962` | `f74b547` | Keep other repositories' checkout state out of the committed report |
| `8d6746c` | `746ccb6` | Record the third fresh-clone run in DIRECTION.md |
| `0a32880` | `38b032f` | Re-pin to the modelled repositories' final commits and record each finding's status |
| `16493d4` | `719c0b7` | Log the re-pin in DIRECTION.md |
| `f1e3f22` | `be806c6` | Record the fourth fresh-clone run in DIRECTION.md |
| `1a96b66` | `5c40415` | Re-pin secure-pipeline to dfdd97b and cite its corrected README in F-SP-1 |
| `545789c` | `a3c519c` | Bring the secure-app flows up to the verifier, list each cited file once, re-pin |
| `dc5a2c4` | `8dd7db0` | Correct model text from an independent review, merge labels per file, re-pin |
| `cc9ccd1` | `feaba67` | Draw the drafts' reveal path, state both request shapes, re-pin |
| `66396b8` | `0d0c8d5` | Call SA-09's brake a threshold, and re-pin |
| `8fb9f68` | `815f9af` | Describe SA-09's brake recovery from the code, and re-pin |
| `8faad75` | `9710787` | SA-09: the brake goes only when its delete succeeds; purge scope; re-pin |
| `336debc` | `9ad2ef1` | Link evidence to the public repositories at their pinned commits |
| `b79f943` | `2dcd2a6` | Reproduce MITRE's ATT&CK copyright and license with the snapshot |
