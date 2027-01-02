# Container Image Retention & Cleanup Policy

Maintained by **Daniel G. Cosenza from FNX Labs**.

Every repository in the [FNX Labs Container Image Catalog](https://catalog.fnxlabs.net.ar/) rebuilds daily with `--no-cache` against digest-pinned **Debian 13 (`trixie-slim`)** (or `scratch`) and publishes bit-for-bit identical signed OCI digests to **Docker Hub**, **GitHub Container Registry (GHCR)**, and **GitLab Container Registry**.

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

- **Schedule:** Automated cleanup runs **every Sunday between `03:00` and `06:15 UTC`** (staggered per repository across all 81 repositories) plus GitLab's native weekly Container Registry cleanup policy and background garbage collection.
- **Registries covered:**
  - **GitHub Container Registry (GHCR):** automated weekly pruning via least-privilege `GITHUB_TOKEN` (`packages: write`) with live OCI manifest-index inspection so no retained multi-arch child manifest (`linux/amd64`, `linux/arm64`) or active Cosign/SBOM/SLSA referrer is ever removed.
  - **Docker Hub:** automated weekly tag pruning following identical rules and retention floors.
  - **GitLab Container Registry (`gitlab.com/dgcosenza/containers`):** native GitLab Container Registry Cleanup Policy (`cadence: 7d`, `older_than: 30d`, `keep_n: 25`, protecting all floating, series, and version tags) with automatic server-side garbage collection.

<details>
<summary>Per-Repository Staggered Sunday UTC Schedule (81 Repositories)</summary>

| Repository | Sunday Schedule (UTC) | Cron (`retention.yml`) |
| :--- | :--- | :--- |
| [`apprise-api-docker`](https://github.com/dgcosenza/apprise-api-docker/blob/main/.github/workflows/retention.yml) | `03:00 UTC` | `0 3 * * 0` |
| [`arcane-docker`](https://github.com/dgcosenza/arcane-docker/blob/main/.github/workflows/retention.yml) | `06:11 UTC` | `11 6 * * 0` |
| [`atuin-docker`](https://github.com/dgcosenza/atuin-docker/blob/main/.github/workflows/retention.yml) | `03:02 UTC` | `2 3 * * 0` |
| [`azerothcore-docker`](https://github.com/dgcosenza/azerothcore-docker/blob/main/.github/workflows/retention.yml) | `03:04 UTC` | `4 3 * * 0` |
| [`binfmt-docker`](https://github.com/dgcosenza/binfmt-docker/blob/main/.github/workflows/retention.yml) | `03:06 UTC` | `6 3 * * 0` |
| [`bookstack-docker`](https://github.com/dgcosenza/bookstack-docker/blob/main/.github/workflows/retention.yml) | `03:08 UTC` | `8 3 * * 0` |
| [`brave-docker`](https://github.com/dgcosenza/brave-docker/blob/main/.github/workflows/retention.yml) | `03:10 UTC` | `10 3 * * 0` |
| [`caddy-docker`](https://github.com/dgcosenza/caddy-docker/blob/main/.github/workflows/retention.yml) | `03:12 UTC` | `12 3 * * 0` |
| [`carbon-docker`](https://github.com/dgcosenza/carbon-docker/blob/main/.github/workflows/retention.yml) | `05:12 UTC` | `12 5 * * 0` |
| [`casaos-docker`](https://github.com/dgcosenza/casaos-docker/blob/main/.github/workflows/retention.yml) | `05:37 UTC` | `37 5 * * 0` |
| [`cloudflared-docker`](https://github.com/dgcosenza/cloudflared-docker/blob/main/.github/workflows/retention.yml) | `03:14 UTC` | `14 3 * * 0` |
| [`cockpit-docker`](https://github.com/dgcosenza/cockpit-docker/blob/main/.github/workflows/retention.yml) | `04:43 UTC` | `43 4 * * 0` |
| [`dosbox-docker`](https://github.com/dgcosenza/dosbox-docker/blob/main/.github/workflows/retention.yml) | `03:16 UTC` | `16 3 * * 0` |
| [`dosbox-staging-docker`](https://github.com/dgcosenza/dosbox-staging-docker/blob/main/.github/workflows/retention.yml) | `03:18 UTC` | `18 3 * * 0` |
| [`dosbox-x-docker`](https://github.com/dgcosenza/dosbox-x-docker/blob/main/.github/workflows/retention.yml) | `03:20 UTC` | `20 3 * * 0` |
| [`duckdns-docker`](https://github.com/dgcosenza/duckdns-docker/blob/main/.github/workflows/retention.yml) | `03:22 UTC` | `22 3 * * 0` |
| [`excalidraw-docker`](https://github.com/dgcosenza/excalidraw-docker/blob/main/.github/workflows/retention.yml) | `03:24 UTC` | `24 3 * * 0` |
| [`fail2ban-docker`](https://github.com/dgcosenza/fail2ban-docker/blob/main/.github/workflows/retention.yml) | `03:26 UTC` | `26 3 * * 0` |
| [`ffmpeg-docker`](https://github.com/dgcosenza/ffmpeg-docker/blob/main/.github/workflows/retention.yml) | `03:28 UTC` | `28 3 * * 0` |
| [`filezilla-docker`](https://github.com/dgcosenza/filezilla-docker/blob/main/.github/workflows/retention.yml) | `03:30 UTC` | `30 3 * * 0` |
| [`firefox-docker`](https://github.com/dgcosenza/firefox-docker/blob/main/.github/workflows/retention.yml) | `03:32 UTC` | `32 3 * * 0` |
| [`flame-docker`](https://github.com/dgcosenza/flame-docker/blob/main/.github/workflows/retention.yml) | `03:34 UTC` | `34 3 * * 0` |
| [`fnxnt-docker`](https://github.com/dgcosenza/fnxnt-docker/blob/main/.github/workflows/retention.yml) | `03:36 UTC` | `36 3 * * 0` |
| [`fnxvm-docker`](https://github.com/dgcosenza/fnxvm-docker/blob/main/.github/workflows/retention.yml) | `03:38 UTC` | `38 3 * * 0` |
| [`freshrss-docker`](https://github.com/dgcosenza/freshrss-docker/blob/main/.github/workflows/retention.yml) | `03:40 UTC` | `40 3 * * 0` |
| [`frp-docker`](https://github.com/dgcosenza/frp-docker/blob/main/.github/workflows/retention.yml) | `05:40 UTC` | `40 5 * * 0` |
| [`gitea-docker`](https://github.com/dgcosenza/gitea-docker/blob/main/.github/workflows/retention.yml) | `03:42 UTC` | `42 3 * * 0` |
| [`grafana-docker`](https://github.com/dgcosenza/grafana-docker/blob/main/.github/workflows/retention.yml) | `05:17 UTC` | `17 5 * * 0` |
| [`harbor-docker`](https://github.com/dgcosenza/harbor-docker/blob/main/.github/workflows/retention.yml) | `03:44 UTC` | `44 3 * * 0` |
| [`headscale-docker`](https://github.com/dgcosenza/headscale-docker/blob/main/.github/workflows/retention.yml) | `05:34 UTC` | `34 5 * * 0` |
| [`healthchecks-docker`](https://github.com/dgcosenza/healthchecks-docker/blob/main/.github/workflows/retention.yml) | `03:46 UTC` | `46 3 * * 0` |
| [`homeassistant-docker`](https://github.com/dgcosenza/homeassistant-docker/blob/main/.github/workflows/retention.yml) | `03:48 UTC` | `48 3 * * 0` |
| [`hugo-docker`](https://github.com/dgcosenza/hugo-docker/blob/main/.github/workflows/retention.yml) | `05:06 UTC` | `6 5 * * 0` |
| [`ignis-docker`](https://github.com/dgcosenza/ignis-docker/blob/main/.github/workflows/retention.yml) | `05:08 UTC` | `8 5 * * 0` |
| [`jellyfin-docker`](https://github.com/dgcosenza/jellyfin-docker/blob/main/.github/workflows/retention.yml) | `03:50 UTC` | `50 3 * * 0` |
| [`korvus-docker`](https://github.com/dgcosenza/korvus-docker/blob/main/.github/workflows/retention.yml) | `05:54 UTC` | `54 5 * * 0` |
| [`librespeed-docker`](https://github.com/dgcosenza/librespeed-docker/blob/main/.github/workflows/retention.yml) | `03:52 UTC` | `52 3 * * 0` |
| [`mariadb-docker`](https://github.com/dgcosenza/mariadb-docker/blob/main/.github/workflows/retention.yml) | `03:54 UTC` | `54 3 * * 0` |
| [`minecraft-server-docker`](https://github.com/dgcosenza/minecraft-server-docker/blob/main/.github/workflows/retention.yml) | `03:56 UTC` | `56 3 * * 0` |
| [`mssql-fts-docker`](https://github.com/dgcosenza/mssql-fts-docker/blob/main/.github/workflows/retention.yml) | `03:58 UTC` | `58 3 * * 0` |
| [`mysql-docker`](https://github.com/dgcosenza/mysql-docker/blob/main/.github/workflows/retention.yml) | `04:00 UTC` | `0 4 * * 0` |
| [`netbox-docker`](https://github.com/dgcosenza/netbox-docker/blob/main/.github/workflows/retention.yml) | `04:02 UTC` | `2 4 * * 0` |
| [`nextcloud-docker`](https://github.com/dgcosenza/nextcloud-docker/blob/main/.github/workflows/retention.yml) | `04:04 UTC` | `4 4 * * 0` |
| [`nextcloud-spreed-signaling-docker`](https://github.com/dgcosenza/nextcloud-spreed-signaling-docker/blob/main/.github/workflows/retention.yml) | `04:06 UTC` | `6 4 * * 0` |
| [`nginx-docker`](https://github.com/dgcosenza/nginx-docker/blob/main/.github/workflows/retention.yml) | `04:08 UTC` | `8 4 * * 0` |
| [`nginx-proxy-manager-docker`](https://github.com/dgcosenza/nginx-proxy-manager-docker/blob/main/.github/workflows/retention.yml) | `04:10 UTC` | `10 4 * * 0` |
| [`oauth2-proxy-docker`](https://github.com/dgcosenza/oauth2-proxy-docker/blob/main/.github/workflows/retention.yml) | `04:12 UTC` | `12 4 * * 0` |
| [`pairdrop-docker`](https://github.com/dgcosenza/pairdrop-docker/blob/main/.github/workflows/retention.yml) | `04:14 UTC` | `14 4 * * 0` |
| [`phpmyadmin-docker`](https://github.com/dgcosenza/phpmyadmin-docker/blob/main/.github/workflows/retention.yml) | `04:16 UTC` | `16 4 * * 0` |
| [`pihole-docker`](https://github.com/dgcosenza/pihole-docker/blob/main/.github/workflows/retention.yml) | `04:18 UTC` | `18 4 * * 0` |
| [`plex-docker`](https://github.com/dgcosenza/plex-docker/blob/main/.github/workflows/retention.yml) | `04:20 UTC` | `20 4 * * 0` |
| [`postgresql-docker`](https://github.com/dgcosenza/postgresql-docker/blob/main/.github/workflows/retention.yml) | `04:22 UTC` | `22 4 * * 0` |
| [`prometheus-docker`](https://github.com/dgcosenza/prometheus-docker/blob/main/.github/workflows/retention.yml) | `05:56 UTC` | `56 5 * * 0` |
| [`qbittorrent-docker`](https://github.com/dgcosenza/qbittorrent-docker/blob/main/.github/workflows/retention.yml) | `04:24 UTC` | `24 4 * * 0` |
| [`rathole-docker`](https://github.com/dgcosenza/rathole-docker/blob/main/.github/workflows/retention.yml) | `05:46 UTC` | `46 5 * * 0` |
| [`redis-docker`](https://github.com/dgcosenza/redis-docker/blob/main/.github/workflows/retention.yml) | `04:26 UTC` | `26 4 * * 0` |
| [`retransmission-docker`](https://github.com/dgcosenza/retransmission-docker/blob/main/.github/workflows/retention.yml) | `05:58 UTC` | `58 5 * * 0` |
| [`retroarch-docker`](https://github.com/dgcosenza/retroarch-docker/blob/main/.github/workflows/retention.yml) | `04:28 UTC` | `28 4 * * 0` |
| [`rsnapshot-docker`](https://github.com/dgcosenza/rsnapshot-docker/blob/main/.github/workflows/retention.yml) | `04:30 UTC` | `30 4 * * 0` |
| [`rustdesk-docker`](https://github.com/dgcosenza/rustdesk-docker/blob/main/.github/workflows/retention.yml) | `04:32 UTC` | `32 4 * * 0` |
| [`samba-docker`](https://github.com/dgcosenza/samba-docker/blob/main/.github/workflows/retention.yml) | `04:34 UTC` | `34 4 * * 0` |
| [`scummvm-docker`](https://github.com/dgcosenza/scummvm-docker/blob/main/.github/workflows/retention.yml) | `04:36 UTC` | `36 4 * * 0` |
| [`smokeping-docker`](https://github.com/dgcosenza/smokeping-docker/blob/main/.github/workflows/retention.yml) | `04:38 UTC` | `38 4 * * 0` |
| [`stirling-pdf-docker`](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/.github/workflows/retention.yml) | `04:40 UTC` | `40 4 * * 0` |
| [`synchronet-docker`](https://github.com/dgcosenza/synchronet-docker/blob/main/.github/workflows/retention.yml) | `04:42 UTC` | `42 4 * * 0` |
| [`syncthing-docker`](https://github.com/dgcosenza/syncthing-docker/blob/main/.github/workflows/retention.yml) | `04:44 UTC` | `44 4 * * 0` |
| [`syslog-ng-docker`](https://github.com/dgcosenza/syslog-ng-docker/blob/main/.github/workflows/retention.yml) | `04:46 UTC` | `46 4 * * 0` |
| [`tailscale-docker`](https://github.com/dgcosenza/tailscale-docker/blob/main/.github/workflows/retention.yml) | `05:28 UTC` | `28 5 * * 0` |
| [`tautulli-docker`](https://github.com/dgcosenza/tautulli-docker/blob/main/.github/workflows/retention.yml) | `04:48 UTC` | `48 4 * * 0` |
| [`traefik-docker`](https://github.com/dgcosenza/traefik-docker/blob/main/.github/workflows/retention.yml) | `04:50 UTC` | `50 4 * * 0` |
| [`transmission-docker`](https://github.com/dgcosenza/transmission-docker/blob/main/.github/workflows/retention.yml) | `04:52 UTC` | `52 4 * * 0` |
| [`unbound-docker`](https://github.com/dgcosenza/unbound-docker/blob/main/.github/workflows/retention.yml) | `04:54 UTC` | `54 4 * * 0` |
| [`uptime-kuma-docker`](https://github.com/dgcosenza/uptime-kuma-docker/blob/main/.github/workflows/retention.yml) | `04:56 UTC` | `56 4 * * 0` |
| [`valkey-docker`](https://github.com/dgcosenza/valkey-docker/blob/main/.github/workflows/retention.yml) | `04:58 UTC` | `58 4 * * 0` |
| [`vhs-docker`](https://github.com/dgcosenza/vhs-docker/blob/main/.github/workflows/retention.yml) | `05:10 UTC` | `10 5 * * 0` |
| [`vscode-docker`](https://github.com/dgcosenza/vscode-docker/blob/main/.github/workflows/retention.yml) | `05:00 UTC` | `0 5 * * 0` |
| [`wireguard-docker`](https://github.com/dgcosenza/wireguard-docker/blob/main/.github/workflows/retention.yml) | `05:02 UTC` | `2 5 * * 0` |
| [`wormhole-docker`](https://github.com/dgcosenza/wormhole-docker/blob/main/.github/workflows/retention.yml) | `05:14 UTC` | `14 5 * * 0` |
| [`zen-browser-docker`](https://github.com/dgcosenza/zen-browser-docker/blob/main/.github/workflows/retention.yml) | `05:04 UTC` | `4 5 * * 0` |
| [`zerotier-docker`](https://github.com/dgcosenza/zerotier-docker/blob/main/.github/workflows/retention.yml) | `05:22 UTC` | `22 5 * * 0` |
| [`zola-docker`](https://github.com/dgcosenza/zola-docker/blob/main/.github/workflows/retention.yml) | `05:52 UTC` | `52 5 * * 0` |

</details>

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
  - <https://catalog.fnxlabs.net.ar/retention-policy.json>
  - <https://catalog.fnxlabs.net.ar/catalog.json> (`.retention_policy`)
  - Dynamic badge endpoint: <https://catalog.fnxlabs.net.ar/badges/catalog/retention.json>

---

## License

Licensed under the [MIT License](https://github.com/dgcosenza/dgcosenza.github.io/blob/main/LICENSE) - copyright **Daniel G. Cosenza from FNX Labs**.
