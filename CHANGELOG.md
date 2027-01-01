# Changelog

This project follows [Semantic Versioning](https://semver.org/).

## [0.6.1] - 2027-01-01

### Changed

- "Everyone except …" groups are now switched on per user or group, in its properties, instead of
  being made for all of them. On upgrade, those that are shared with or used by an app stay and the
  rest are removed. Switch on any that only other programs read over LDAP.
- App headers and the single sign-on group list include these groups again.

### Added

- Groups made from chosen groups with people or groups left out, such as "devs and ops except two
  people".

## [0.6.0] - 2027-01-01

### Added

- DNS for any number of domains, managed from the web: A, AAAA, CNAME, MX, TXT, SRV, NS and PTR
  records with a TTL, wildcards and reverse zones.
- The server's domain can be changed with `qhctl config set DOMAIN=…`. The certificate, DNS records
  and app addresses follow. The directory base keeps its old name.
- An automatic "everyone except …" group for every user and group, readable over LDAP, and further
  ones that leave out several.
- Uploads show their speed and the time left.
- `--base-dn` for `qhctl install`, to restore a backup from a server whose domain was changed.

### Changed

- A user and a group can no longer be created with the same name, and group names starting with
  `everyone-except-` are reserved.
- Faster sign-in checks: the directory is asked only for the groups of the person signing in.
- DNS answers for a missing name or record carry an SOA record, and EDNS is supported.

## [0.5.2] - 2026-12-28

### Fixed

- Installing and upgrading no longer stop with "image quayhold/ldap did not load as expected".
  The installer compared image IDs, which differ between Docker's two image stores. Every earlier
  release fails this way on a machine whose store differs from the one that built it.
- `--project` accepts capital letters and turns them into small ones, because Docker Compose
  rejects them. A name Compose cannot use is refused before anything is installed.

## [0.5.1] - 2026-12-25

### Fixed

- A web upload into a folder the user may not write to is now refused as not allowed before
  anything else happens. With virus scanning on, such an upload was still scanned, and an infected
  one sent administrators a virus notice for a file that could never have been saved.

## [0.5.0] - 2026-12-25

### Added

- Optional virus scanning with ClamAV of web uploads, upload requests and files saved over the
  network drive. The installer contains no virus signatures:
  import them from files with `qhctl antivirus import`.

## [0.4.0] - 2026-12-24

### Added

- Upload requests: links through which people without an account add files to a folder, with limits
  on size and number, an end date and an optional password.
- Notifications in the web app: shares, received files, storage limits, failed backups and changes
  in watched folders.

## [0.3.0] - 2026-12-24

### Added

- Search across file names and file contents (text, PDF, Word, Excel, PowerPoint, OpenDocument),
  limited to what the person searching may open.

## [0.2.0] - 2026-12-24

### Added

- App portal: publish internal tools under your domain with HTTPS and a DNS record, and choose who
  may open them.
- Single sign-on for those tools, at the proxy or with OpenID Connect.

## [0.1.1] - 2026-12-24

### Fixed

- The published installer was about three times larger than needed; the images inside it are now
  compressed.

## [0.1.0] - 2026-12-23

First release.

### Added

- Directory of users, groups and organisational units, managed from the web.
- SMB 3 network drives and a web file manager sharing one set of permissions.
- Sharing with people and groups, and by public link with expiry and optional password.
- Version history, deleted-file recovery, backup and restore.
- Encrypted backup copies to a folder of your choice, with a recovery key.
- Two-step sign-in for the web app, optionally required by policy.
- Storage limits, dashboards, audit log and DNS.
- Single-file offline installer, and `qhctl` for status, settings, upgrade and repair.
