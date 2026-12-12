# Verify release provenance

For a successful manual **Release** run on `main`, copy its run ID from the
Actions URL. With an authenticated GitHub CLI, run these commands in an empty
directory after replacing `RUN_ID` with that number and `COMMIT_SHA`
with the full commit SHA you expect for the release.

```bash
repo=rdbartram/gotthard-core
gh run download RUN_ID --repo "$repo" --name gotthard-core
for file in libgotthard_core.rlib libgotthard_testkit.rlib sbom.cdx.json; do
  gh attestation verify "$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest COMMIT_SHA || exit 1
done
```

Use the files only if all three checks succeed. Each check binds the file digest
to the release workflow, branch and expected source commit.

## Generate the inventory locally

Run `scripts/sbom.sh` on macOS or Linux (arm64 or x86-64) with Python 3.11+,
curl, shasum and tar. It checks the pinned Syft archive against its SHA-256
digest and writes `target/sbom.cdx.json`. The inventory covers both workspace
members and all locked dependencies, including development and platform-specific
packages that may be absent from a particular build.
