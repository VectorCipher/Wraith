# Offline RC1 signing and verification

Before pushing, configure the repository environment named
`release-candidate` under GitHub Settings → Environments. Restrict deployment
to the selected branch `release/v0.3.0` and require an authorized reviewer.
Ensure an eligible reviewer can approve the deployment. A workflow reference
alone does not configure protection rules. Do not add private signing keys.

A push to that branch in VectorCipher/Wraith runs the existing test matrix.
After it succeeds, an unprivileged job builds the offline package. Review the
commit and hashes before approving the signing job. The signing runner has no
repository checkout. It accepts exactly the three reviewed RC1 files, rejects
digest mismatches and uses GitHub OIDC to obtain a short-lived Sigstore
identity. The signed SLSA provenance statement covers the ZIP, CycloneDX
inventory and checksum file together. The inventory is a signed subject,
not a separate SBOM predicate. The workflow records the attestation with
GitHub. Public attestations can appear in a public transparency log.
It does not create a tag or a GitHub Release.

Download the artifact named `verified-offline-rc-<commit>-<attempt>` from the
successful run. Extract the outer Actions download into an empty directory.
Keep the three files and the accompanying Sigstore bundle together. Ignore
the intermediate unsigned artifact. Never use an unsigned local rebuild as
the publication source.

With an authenticated GitHub CLI in Bash, set `COMMIT` to the full reviewed
commit SHA from the successful run, then verify from the extracted directory.

```bash
set -euo pipefail
: "${COMMIT:?Set COMMIT to the reviewed release commit}"
base=wraith-offline-0.3.0-rc.1
for file in "$base.zip" "$base.cdx.json" "$base.sha256"; do
  gh attestation verify "$file" --repo VectorCipher/Wraith \
    --bundle "$base.sigstore.json" \
    --signer-workflow VectorCipher/Wraith/.github/workflows/report-safety.yml \
    --source-ref refs/heads/release/v0.3.0 --source-digest "$COMMIT" \
    --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners
done
sha256sum --check --strict "$base.sha256"
```

Stop on any failure. If an input changes, review the source diff, reproduce
the package and independently compare its hashes before changing the three
reviewed digests in the workflow. Rerun all jobs if the intermediate artifact
has expired. Record the successful run URL and full commit before promotion.

References include [GitHub's attestation action](https://github.com/actions/attest)
and the [GitHub CLI verification manual](https://cli.github.com/manual/gh_attestation_verify).
