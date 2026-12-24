# PaNasMs module registry

This repository publishes the signed module catalog for PaNasMs (Pavlo's NAS Management System),
together with the ARM64 and AMD64 module packages. The PaNasMs core lists this catalog on its
Modules page and installs and updates modules from it. The core source is in the
[main repository](https://github.com/PaNasMs/panasms), and the [project website](https://panasms.github.io/)
has installation and setup guides. This repository does not contain the core source or any
private signing key.

## Available modules

See the [signed catalog](https://panasms.github.io/module-registry/) for current versions and downloads.

| Module | What it does |
| --- | --- |
| Files | File manager with a folder tree, removable devices, uploads, background copy and move, trash and thumbnails. It can also browse connected Google Drive and Dropbox accounts. |
| [PaNas Drive](https://github.com/PaNasMs/module-drive) | Server API for syncing selected NAS folders. Supports device tokens, resumable uploads and file recovery. Requires Drive 0.1.1 or later and core `>=0.2.41,<0.3.0`. |
| Terminal | Browser terminal that runs as the signed-in Linux user. Available to administrators. |
| Cloud Sync | Folder synchronization with Google Drive, OneDrive and Dropbox accounts. |
| Containers | Docker images, container lifecycle, shared networks, persistent folders and Docker storage settings. Available to administrators. |
| File Drop | Receive Android Quick Share files with PIN confirmation for every transfer. |

Each release declares its compatible core version and uses module API 1. File Drop
requires core `>=0.2.22,<0.3.0`. Current releases have ARM64 and AMD64 packages.
Each signed manifest lists the Debian packages the module needs, such as `rclone`
for Files and Cloud Sync.

Cloud Sync tasks run in upload, download or two-way mode. Upload and download modes do not
propagate deletions and keep replaced versions at the destination. The first two-way sync needs
one of the two folders to be empty, and rclone's deletion limit stays in force. While idle, the
module waits for inotify events and cloud change cursors instead of rescanning local folders.
Authorize each account on the NAS. OneDrive requires a core that lists it under
**Settings → External connections**. For personal OneDrive accounts, use Cloud Sync
0.1.52 or later to get the bundled transfer client. See the [OneDrive setup
guide](https://github.com/PaNasMs/module-cloud-sync#onedrive) for permissions and
Personal Vault restrictions. Cloud Sync does not support Synology Drive.

Containers checks for Docker Engine and Compose and offers to install missing components. It
groups Compose-managed containers in the list but does not deploy arbitrary Compose projects yet.

## Install a module

Open **Modules** in the PaNasMs panel and click the install or update icon next to a module. You
can also download a release archive from the catalog page and upload it on the Modules page.
Before installing, the core checks the module signature, payload hashes, API and core
compatibility, architecture and dependencies. Do not install packages from a signer you do not
trust.

## Catalog format

- `catalog.json` is deterministic UTF-8 JSON with a trailing newline and `schemaVersion: 1`.
- `catalog.sig` is an Ed25519 envelope with `algorithm`, `signer` and a base64 `signature`. The
  signature covers the exact bytes of `catalog.json`.
- Each `modules[].releases[]` entry has the signed module manifest, a base64 manifest signature,
  an immutable archive URL, its SHA-256, its size and the channel. The catalog keeps one entry per
  module, version and architecture, sorted newest first. All published versions stay available.
- A manifest signature covers compact, sorted-key UTF-8 JSON without a trailing newline, which
  matches the core package format.
- Clients must use a public key they trust through a separate channel. Downloading a key from this
  site does not establish trust. The core package pins the `panasms-local` and `panasms-ci` key
  identifiers.
- Before installation a client must verify the catalog signature, compatibility, archive length
  and SHA-256, the manifest signature and every payload hash. Registry metadata alone must never
  authorize installation or execution. The PaNasMs client verifies signatures, offers only stable
  releases and selects the variant for the NAS architecture. The signed document keeps schema 1 and adds integer Unix seconds
  in `issuedAt` and `expiresAt`. Existing clients ignore the new fields. They still check the same
  signature but need a core upgrade to enforce freshness.

## Catalog renewal and key rotation

The importer signs a 30-day catalog and opens a renewal PR ten days before expiry even
when no release changed. Review and merge it before the deadline. Check both timestamps,
the signer and the diff against the previous signed catalog. A renewal alone changes only
the two timestamps and signature. The last undated snapshot is pinned by digest for the
publisher migration. Publish the dated snapshot before upgrading clients.

Keep the NAS clock synchronized. New clients reject expired metadata, dates over five
minutes ahead and a different snapshot at or below the last accepted timestamp. A failed
refresh leaves installed modules running. Restore service by publishing a newer valid
snapshot. If a signing job stops between writes, discard the unpublished workspace and
retry from main. Never combine a catalog and signature from different runs.

For planned rotation, distribute a new public key under a distinct signer ID through a
signed core update first. Include the ID in the official source allowlist, including saved
source configurations. Commit the public key to this repository as `keys/<signer>.pem`.
Check a test client with each key. Change the publishing secret
and signer together, then publish a fresh catalog. Keep historical manifest keys while
their releases remain trusted. Clients missing the new key must upgrade core first.

For compromise, stop publishing and revoke the CI credential. Use the independent core
update channel to withdraw the affected public key and install the replacement. Remove
the compromised key from the NAS trust directory and verify both catalog and direct
archive rejection. Audit installed modules separately. Rebuild affected releases under
new versions from verified source and publish with the replacement key. Never restore
an untrusted key to satisfy an old client. Preserve the NAS watermark across recovery.

## Repository layout

| Path | Contents |
| --- | --- |
| `catalog.json`, `catalog.sig` | Signed catalog |
| `entries/` | One release entry per module, version and architecture |
| `provenance/` | Source repository, tag, release and asset SHA-256 for each imported package |
| `keys/` | Public keys for `panasms-local` and `panasms-ci` |
| `site/` | Static catalog page published to GitHub Pages |
| `scripts/registry.py` | Import, sign, build and verify the catalog |
| `scripts/publish.py` | Automated import of module releases |
| `tests/` | Unit tests for both scripts |

## Automated releases

Source repositories:

- [Files](https://github.com/PaNasMs/module-files)
- [Terminal](https://github.com/PaNasMs/module-terminal)
- [Cloud Sync](https://github.com/PaNasMs/module-cloud-sync)
- [PaNas Drive](https://github.com/PaNasMs/module-drive)
- [Containers](https://github.com/PaNasMs/module-containers)
- [File Drop](https://github.com/PaNasMs/module-file-drop)
- [Integration Widgets Pack](https://github.com/PaNasMs/module-integration-widgets)
- [Module SDK](https://github.com/PaNasMs/module-sdk)

To release a module, update its manifest and package version and push a `vX.Y.Z` tag. The
module's CI tests and builds the source for ARM64 and AMD64 and publishes an immutable release with
unsigned payloads.

The **Import module releases** workflow (`import.yml`) checks the source repositories every 15
minutes, and you can also start it by hand. GitHub may delay scheduled runs. The workflow:

1. verifies the source release, checks each payload against its asset architecture and checks
   the payload hashes;
2. signs the installable archives with the `panasms-ci` key;
3. uploads all architecture variants before it finalizes the immutable registry release;
4. verifies every public catalog asset;
5. opens a catalog pull request and starts validation on its branch.

A maintainer reviews the catalog PR, waits for its CI and automated reviews, and merges it.
The push to `main` then starts the Pages deployment. While a catalog PR remains open, scheduled
imports wait and retry any missing validation dispatch. The next import includes new releases
after that PR is merged or closed.

The signing job never runs code from a module payload. The `CI_PUBLISHING_ENABLED` repository
variable turns publication on or off, and it is on for this registry. The **Validate and publish
registry** workflow (`pages.yml`) runs the tests and an online catalog build for every pull request
and push to `main`. It also validates catalog branches through workflow dispatch and publishes
the site from `main`. Branch validation checks existing release entries against `origin/main`.

Publication runs one job at a time, and a failed run can safely run again. The importer verifies and reuses archives
that are already published and never overwrites them. Existing entries stay in the catalog. If
someone changes the catalog by hand at the same time, the importer retries. CI pins action commits
and uses lockfiles.

## Signing keys

The CI signing key is a secret that only this repository can use. The `panasms-local` key stays
offline. A new installation trusts a key only after its core package delivers it, so rotating a
key means shipping the new public key in a core update before any catalog is signed with it.
Releases signed with the local key remain valid. Older ARM64-only releases also remain valid and
unchanged.

## Development

```sh
python3 -m unittest discover -s tests -v
python3 scripts/registry.py verify --online
gh workflow run import.yml --repo PaNasMs/module-registry
```

## License

Current original registry software and new metadata use
[Sustainable Use License 1.0](LICENSE) (`SUL-1.0`). See [NOTICE](NOTICE) for
attribution, third-party terms and the additional paid-services permission.
See the [licensing guide](https://github.com/PaNasMs/panasms/blob/main/LICENSING.md)
for permitted use and commercial distribution.

Each module release retains the license recorded in its signed manifest and
included LICENSE/NOTICE. Historical PolyForm and PaNasMs custom-license releases
are not relicensed. The registry accepts all three identifiers and displays each
release's actual license.
