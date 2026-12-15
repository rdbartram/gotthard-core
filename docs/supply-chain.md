# Verify release provenance

For a successful manual **Release** run on `main`, copy its run ID from the
Actions URL. With an authenticated GitHub CLI, run these commands in an empty
directory after replacing `RUN_ID` with that number and `COMMIT_SHA`
with the full commit SHA you expect for the release.

```bash
repo=rdbartram/gotthard-core
gh run download RUN_ID --repo "$repo" --name gotthard-core
for file in libgotthard_core.rlib sbom.cdx.json; do
  gh attestation verify "$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest COMMIT_SHA || exit 1
done
```

Use the files only if both checks succeed. Each check binds the file digest
to the release workflow, branch and expected source commit.

## Generate the inventory locally

The release workflow builds the library and generates its CycloneDX inventory on
the same Ubuntu 24.04 x86-64 runner. Both use the native Rust target,
`x86_64-unknown-linux-gnu`, and the default features of `gotthard-core`.
The SBOM lists the normal dependencies selected for that target. Build and dev
dependencies, other targets, and the `testkit` feature are outside its scope.

Run `scripts/sbom.sh` on macOS or Linux (arm64 or x86-64) with Cargo, Python
3.11+, curl, shasum and tar. It verifies the pinned Syft archive against its
SHA-256 digest and writes `target/sbom.cdx.json`. A native local run describes
the local Rust target. Use the release runner target to reproduce the release inventory.
