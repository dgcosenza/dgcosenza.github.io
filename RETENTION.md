# Container Image Retention & Cleanup Policy

Maintained by **Daniel G. Cosenza from FNX Labs**.

Every repository in the [FNX Labs Container Image Catalog](https://dgcosenza.github.io/) rebuilds daily with `--no-cache` against digest-pinned **Debian 13 (`trixie-slim`)** (or `scratch`) and publishes bit-for-bit identical signed OCI digests to **Docker Hub**, **GitHub Container Registry (GHCR)**, and **GitLab Container Registry**.

To keep all three registries fast, auditable, and free of unbounded historical bloat while guaranteeing zero disruption for consumers, automated retention and cleanup runs on a predictable weekly schedule.

---

## Retention Schedule & Windows

| Artifact / Tag Class | Examples | Retention Window | Minimum Retained Floor |
| :--- | :--- | :--- | :--- |
| **Floating & series tags** | `latest`, `latest-11.8`, `2022-latest`, `11.8`, `12.3`, `8.4`, `8`, `2025`, `2`, `18`, `nightly` | **Indefinite** (never deleted; updated daily) | Always kept |
| **Upstream version tags** | `35.0.4`, `2.4.0`, `11.8.10`, `qemu-v11.0.2`, `0.74-3`, `3.22a`, `1.27b` | **Current + 2 previous upstream versions** per track *(at least 30 days)* | **3 versions** per track |
| **Daily date-stamped snapshots** | `35.0.4-20261219`, `12.3.4-20261219`, `17.0.0-dev-20261219` | **30 days** | **14 most recent** snapshots per track |
| **Commit SHA & staging tags** | `sha-7812344`, `11.8-sha-7812344` | **14 days** | **7 most recent** SHA tags per track |
| **Untagged layers & orphaned OCI referrers** | Superseded `amd64`/`arm64` child manifests & unreferenced `sha256-*` Cosign/SBOM/SLSA artifacts | **14 days** after their parent index/tag expires | Live children & signatures always protected |
| **GitHub Releases, SBOMs & SLSA bundles** | Signed `checksums.txt`, `.sigstore.json`, `.intoto.jsonl`, SPDX & CycloneDX SBOMs | **Indefinite** | Permanent audit trail on GitHub Releases |

---

## Cleanup Cadence & Enforcement

- **Schedule:** Automated cleanup runs **every Sunday between `03:00` and `05:15 UTC`** (staggered per repository across all 67 repositories) plus GitLab's native weekly Container Registry cleanup policy and background garbage collection.
- **Registries covered:**
  - **GitHub Container Registry (GHCR):** automated weekly pruning via least-privilege `GITHUB_TOKEN` (`packages: write`) with live OCI manifest-index inspection so no retained multi-arch child manifest (`linux/amd64`, `linux/arm64`) or active Cosign/SBOM/SLSA referrer is ever removed.
  - **Docker Hub:** automated weekly tag pruning following identical rules and retention floors.
  - **GitLab Container Registry (`gitlab.com/dgcosenza/containers`):** native GitLab Container Registry Cleanup Policy (`cadence: 7d`, `older_than: 30d`, `keep_n: 25`, protecting all floating, series, and version tags) with automatic server-side garbage collection.

---

## Safety Guarantees

1. **Zero broken pulls on active tags:** Any digest referenced by a kept tag (`latest`, series tag, retained upstream version, or retained snapshot) is protected across all its child architecture manifests.
2. **Zero broken signatures or attestations:** Cosign OIDC signatures, SPDX/CycloneDX SBOM attestations, and SLSA Build L3 referrers attached to any retained multi-arch index or per-architecture manifest (`linux/amd64`, `linux/arm64`) are recursively traversed and protected across both the native OCI 1.1 Referrers API (`/v2/<repo>/referrers/<digest>`) and OCI 1.1 fallback referrer tag indexes (`sha256-<hex>`).
3. **Fail-closed inspection:** If a registry manifest lookup fails transiently during cleanup, orphaned-manifest pruning is skipped automatically for that image rather than risking a false deletion.
4. **Minimum rollback floors:** Even if upstream releases or rebuilds pause for more than 30 days, at least **14 daily snapshots** and **3 upstream versions** per track remain pullable.

---

## Guidance for Consumers

- **Tracking daily security updates:** Pull `:latest` or a release-series tag (such as `:11.8`, `:12.3`, `:8.4`, or `:8`) and verify Cosign OIDC + SLSA Build L3 provenance before deployment.
- **Pinning by immutable digest (`@sha256:<digest>`):**
  - If your deployment automation promotes verified digests at least once every **30 days**, pinning directly against Docker Hub, GHCR, or GitLab Container Registry works seamlessly within the rolling retention window.
  - If you require **multi-month or indefinite immutability** for a specific historical digest, mirror the verified digest into your own private OCI registry (such as Harbor or a pull-through cache).
- **Machine-readable policy:** Consumers and automation tools can inspect the active policy programmatically at:
  - <https://dgcosenza.github.io/retention-policy.json>
  - <https://dgcosenza.github.io/catalog.json> (`.retention_policy`)
  - Dynamic badge endpoint: <https://dgcosenza.github.io/badges/catalog/retention.json>

---

## License

Licensed under the [MIT License](https://github.com/dgcosenza/dgcosenza.github.io/blob/main/LICENSE) - copyright **Daniel G. Cosenza from FNX Labs**.
