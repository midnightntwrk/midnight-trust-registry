# Required build and test check

Trust Registry uses **Registry Build and Test Gate** as the stable CI result for
pull requests. It is published by GitHub Actions even when Light is intentionally
skipped. The existing **scan** check is independent and stays required.

The CI workflow compares the exact pull request merge with its base. Allowlisted
root Markdown files and Markdown under `docs/` may skip Light, except for the
standalone local journey guide checked by a Light test. The documentation site,
which supplies embedded application content, is not exempt.
Release inputs, workflows, deletions or renames outside the allowlist, and
unclassified files require Light. Failed classification, cancellation of a
required job, or unexpected skipped Light does not pass the gate. Quality and
documentation workflows continue to report their separate results.

## Administrator rollout

1. Land the workflow through normal review. On both `develop` and `main`,
   observe a docs-only canary with the named gate green and Light skipped,
   and a release-impact canary with Light and the named gate green.
2. Verify a failing or cancelled needed Light job does not satisfy the named
   context, and confirm the canaries were checked against the latest base.
3. Repository administrators add **Registry Build and Test Gate**, from the
   GitHub Actions app, alongside **scan** on both protected branches. Keep
   strict up-to-date checks, signatures, review, and conversation rules.
4. Recheck the effective protection and confirm an awaiting or failing named
   context blocks merging. Do not require the conditional **light** job.
