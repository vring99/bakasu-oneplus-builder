# SM8850 manifest update

On 2026-12-11 the user approved following the current upstream manifests for
three missing Canary configurations:

| Previous entry | Current entry | OnePlusOSS source revision |
| --- | --- | --- |
| oneplus_15_Canary | oneplus_15 | oneplus/sm8850_b_16.0.0_oneplus_15 |
| oneplus_15t_Canary | oneplus_15t | oneplus/sm8850_b_16.0_oneplus_15t |
| oneplus_pad_4_Canary | oneplus_pad_4 | oneplus/sm8850_b_16.0_pad_4 |
| oneplus_pad_3_pro_Canary | oneplus_pad_3_pro | oneplus/sm8850_b_16.0_pad_3_pro |

All four XML files exist in branch `oneplus/sm8850` of
`OnePlusOSS/kernel_manifest` and `Numbersf/kernel_manifest`. The builder retains
its existing official-first manifest lookup. The formal source baseline is
different from the historical Canary source; this is not claimed to be a
byte-identical filename migration.

The full Snapdragon matrix remains 51 targets. Scheduler, IPv6, SUSFS, build
time, packing and signing settings are unchanged. Unrelated Canary entries are
not renamed. The supplemental 6.12 entry uses the same current filenames.

The user separately approved following the official Pad 3 Pro manifest after
that old Canary entry also failed. Its one-target retry is separate from the
already-dispatched three-target retry.

For the ongoing 35355 batch only these four failed targets are replaced.
Isolated retry branches limit the existing Snapdragon entry to the three
initial rows or the one Pad 3 Pro row; neither is a full-release matrix. Successful jobs and
artifacts from the original run remain valid. Pro stays pinned to
`e0013c7274449a86d09b3f31bffd220fe11e00ec`, version 35355 / 4.3.0.

## Unavailable Test-Harness Prebuilts

The new XML files name a missing `ks-kernel.lnx.5.0.r3-rel` upstream branch
for `asuite` and `tradefederation/prebuilts`. Direct fetches also rejected their
fixed objects in the named CLO repositories; deleting only the upstream
attribute was therefore not accepted as a fix.

Current upstream Numbersf/Action-Build (SukiSU-Nova) explicitly excludes those
two Android test-harness projects after `repo init` and before `repo sync`.
Verified upstream commit: `af51d063a8d685d95609980116d6ed4fc82b43ae`,
`.github/workflows/Build Kernel OnePlus.yml`, the two scoped `sed` exclusions.
`scripts/prepare_sm8850_manifest.py` follows that same narrow exclusion,
guarding the exact four target names, project names, paths, remote, bad upstream
and observed fixed revisions. All other manifest nodes, including kernel,
vendor modules, DTBs and actual build tools, are retained unchanged. Unknown
revisions fail for review rather than being silently removed.

This is a source-sync build-environment repair, not a Pro runtime change or a
replacement kernel revision. It must be dispatched from the repair commit;
rerunning the earlier workflow would not contain it.
