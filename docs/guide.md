# Quayhold guide

## Build the installer

On a machine with internet access, in this directory:

```bash
docker build --target qhctl --output bin .
```

```bash
./bin/qhctl bundle
```

This writes **one file**, `dist/quayhold-installer-<version>` (about 190 MB), holding the
images, configuration and the installer itself. Its checksum is in `dist/SHA256SUMS`.
The version comes from the `qh-ctl` crate (override with `VERSION=...`).

## Install on the offline host

The host needs Docker Engine with the Compose plugin, and systemd for the boot service.
Docker itself is not included. Copy the installer file over and, as root:

```bash
sudo ./quayhold-installer-0.6.1 install --lan-ip 192.168.1.10
```

`--lan-ip` is optional (it is detected). This unpacks and checks the payload, loads the
images, creates `/opt/quayhold` with `.env` (random passwords) and `certs/` (a private CA and
a server certificate), installs the `qhctl` command and a boot service, and starts
everything. It refuses to run over an existing installation.

Useful options: `--prefix DIR` (instead of `/opt/quayhold`), `--domain`, `--bind-ip`,
`--http-port`, `--https-port`, `--ldaps-port`, `--dot-port`, `--smb-port`, `--dns-port`
(ports 80, 443 and 53 are checked first), `--no-service`, `--no-start`, `--yes`.
Running the installer file with no command installs, or upgrades if an older version is present.

What lives where:

| Path | Content |
|---|---|
| `/opt/quayhold/.env`, `certs/` | Settings, passwords, the CA and server certificate. Never replaced by an upgrade. |
| `/opt/quayhold/payload/` | The installed version's images and files, used by `repair` with no installer file. |
| `/opt/quayhold/backups/` | Settings saved before each upgrade (last five). |
| `/usr/local/bin/qhctl` | The management command. |
| `qhctl.service` | Starts the stack at boot, stops it at shutdown. |
| `/opt/quayhold/backup/` | Mirrored backups, unless `BACKUP_DIR` points elsewhere. |
| Docker volumes `quayhold_*` | Directory, files, DNS records, versions and backups. |

## Manage it with qhctl

```bash
qhctl status                 # services, ports, certificate expiry, service state
qhctl start | stop | restart # whole stack; stop never deletes data
qhctl logs api -f            # service logs
qhctl config                 # settings (passwords hidden)
qhctl config set HTTPS_PORT=8443 DNS_FORWARDER=10.0.0.2   # validates, applies, restarts
```

`status` exits non-zero when anything is wrong, so it works in a monitoring script.
`config set` accepts the ports, `BIND_IP`, `LAN_IP` (also issues a new certificate),
`DNS_FORWARDER`, `NETBIOS_NAME`, `WORKGROUP`, `ANTIVIRUS` (see [Virus scanning](#virus-scanning)) and `BACKUP_DIR` (an existing folder, full path). `DOMAIN` is covered in [Changing the domain](#changing-the-domain).

## DNS

Under **DNS manager** an administrator adds domains and records. The server's own domain is always
there; **New domain** adds any other name, including reverse zones such as
`1.168.192.in-addr.arpa`. Record types are A, AAAA, CNAME, MX, TXT, SRV, NS and PTR, each with an
optional TTL. A name of `@` means the domain itself, and `*` answers for every name that has no
records of its own.

Computers see these records when they use this server for DNS. Names outside all listed domains go
to `DNS_FORWARDER`, or are refused when it is empty. A domain listed here is answered only from its
records, so adding a public domain hides the public one from these computers.

## Changing the domain

```sh
sudo qhctl config set DOMAIN=office.home.arpa
```

The server issues a new certificate from the same CA, so clients need no new certificate. Records
and app addresses under the old name move to the new one. If the new name is already one of your
domains, its records are kept, except where the server's own records use the same name. Afterwards:

- use the new address in browsers, network drives and DNS-over-TLS clients;
- give apps that sign in through Quayhold the new issuer and addresses.

The directory keeps its base (`dc=…`), so LDAP programs need no change of base.

## Upgrade

Copy a newer installer file over and run it:

```bash
sudo ./quayhold-installer-0.6.1 upgrade
```

Settings, passwords, certificates, the CA and all data are kept. The settings are saved to
`backups/` first. If the new version does not start, the previous version and settings are
restored automatically. A downgrade needs `--force`.

## Repair

```bash
sudo qhctl repair --check     # report only
sudo qhctl repair             # fix what is wrong
```

It checks the settings, file permissions, configuration files against the installed
version, certificates, images, the `qhctl` program, the boot service and the containers.
It restores missing or modified files (a modified file is kept as `<file>.modified`),
re-issues a missing or mismatched server certificate from the CA, reloads missing images
from `/opt/quayhold/payload`, and starts stopped services. If `.env` or the CA is missing it
stops and tells you: those hold the secrets for existing data and are never regenerated;
restore them from your backup. To repair a damaged `payload/` as well, run the installer file
of the same version: `sudo ./quayhold-installer-0.6.1 repair`.

## Uninstall

```bash
sudo qhctl uninstall            # removes service and containers; settings and data stay
sudo qhctl uninstall --purge --yes   # also deletes all data
```

`--purge` removes versions and backups too. Mirrored backups in the default folder are moved
next to the installation folder instead of being deleted.

## Renew the server certificate

The server certificate is valid for 825 days (`qhctl status` shows the date).

```bash
sudo qhctl renew
```

`renew` signs a new certificate with the existing CA and restarts Traefik, so clients need no
changes. It takes the names from `DOMAIN` and `LAN_IP` in `.env`. The old pair is kept as
`certs/server.*.old`. The CA lasts ten years, and `renew` never issues past its expiry. To
replace the CA, move `certs/` aside, reinstall, and install the new `ca.crt` on every client.

## First use

1. Install `certs/ca.crt` as a trusted certificate authority on each client.
2. Point clients' DNS at the server.
3. Open `https://quayhold.home.arpa` (or `https://<server address>`) and sign in as `admin` with `ADMIN_PASSWORD` from `/opt/quayhold/.env`.
   Change the password under the key button next to your name.
4. Create units, groups and users under **Users and groups**.

## SMB paths

| Path | Content |
|---|---|
| `\\<server>\home` | Your personal folder |
| `\\<server>\groups\<group>` | Group folders |
| `\\<server>\users\<owner>\<folder>` | Folders others shared with you |

Linux:

```bash
smbclient //192.168.1.10/home -U alice -m SMB3 --client-protection=encrypt
```

## The web app

| Page | What it is for (and the Windows tool it resembles) |
|---|---|
| My files, Shared with me, Group folders | Everyday files, like File Explorer: right-click for Properties and Permissions |
| All files | Administrators: every folder and file on the server |
| Overview | Services, storage, accounts needing attention |
| Performance | Like *Performance Monitor*: processor, memory, disk, network, DNS, most used files |
| Storage limits | Like the disk *Quota* tab: limits per folder, sharing limits |
| Users and groups | Like *Active Directory Users and Computers* |
| Shared folders | Like *Computer Management ▸ Shares* |
| Security policy | Like *Local Security Policy*: password, lockout, file server, audit |
| Event viewer | Web, administration and network drive events, with CSV export |
| Sessions | Web sessions, network drive sessions and open files, with disconnect |
| DNS manager | Domains and their records |

## Permissions

Right-click a folder and choose **Permissions**. There are four levels:

| Level | Meaning |
|---|---|
| Full control | Modify, plus change who has access to this folder and everything in it |
| Modify | Read, create, change and delete |
| Read | Open and copy |
| No access | Overrides what would be inherited from a folder above |

- Rules are inherited by everything inside a folder. The rule closest to a folder wins, per
  user or group.
- **No access** on a *user* blocks that user. On a *group* it only takes away what that group
  gives: a member who also has access through their own entry or another group keeps it.
- **Effective access** shows what a given user can actually do, as the file system sees it.
- Built in and not editable: the owner of a personal folder, the members of a group folder,
  and system administrators.
- Permissions are set on folders, not on single files.

The rules are applied to the disk as POSIX ACLs, which the kernel enforces for network drives
and the web alike. SMB clients cannot rewrite them (`nt acl support = no`), so there is one
way to change access: the web app.

- **Drift is repaired.** Permissions are rebuilt after folders are renamed or moved over SMB,
  on a timer (Security policy ▸ File Server) and on demand (Shared folders ▸ *Check
  permissions now*). Corrections are written to the audit log.
- **Revocations are immediate.** Taking access away, disabling or expiring an account,
  changing a group membership or resetting a password ends the person's open network sessions.
- Deleting a user or group moves its folder to `archive/` in the data volume.
- A damaged rule file is refused with an error; it is never treated as empty.

### What a system administrator can see

Members of the `admins` group can open, download, change and delete **every** file in the web
app, including personal folders, and see and change every permission. Opening someone else's
personal folder this way is recorded in the audit log.

Over SMB, administrators have the same access only if **Security policy ▸ File Server ▸
Administrative share** is turned on. It adds the hidden drive `\\<server>\files$`. It is off by default.

### Network shares

Any folder can be shared: right-click it in the file list and choose **Share on the network**,
or create a new empty one under **Shared folders**. It appears as `\\<server>\<name>`.
Sharing does not change who has access; permissions do. Per share: description, hidden from
browsing, read-only for everyone, allowed computers, user limit, on/off.

## Accounts and directory

Everything is on OpenLDAP + Samba (ldapsam). This gives Active Directory-style
*administration*, not an Active Directory domain: there is no Kerberos, domain join, Group
Policy or nested groups.

### Everyone except…

These are groups that fill themselves. Their members change as soon as accounts or memberships do,
and they work wherever groups do: sharing, network drives, the app portal and LDAP.

**For one user or group.** Tick **Keep an "everyone except …" group** in the properties of a user
or group. The group is called `everyone-except-<name>` and holds everyone else with an account.
Unticking it, or deleting the user or group, removes it together with the access given to it.

**From groups, leaving people out.** Pick **New group** → **Everyone or some groups, except…** (or
the same choice when sharing). Tick the groups whose members should be in it, or none for everyone,
then the people and groups to leave out: for example `devs` and `ops` except two people. The server
names it after its parts, such as `devs-ops-except-alice-bob`. Its rule cannot be edited; make a new
group instead.

From other programs, over LDAP:

```sh
LDAPTLS_CACERT=ca.crt ldapsearch -H ldaps://<server>:636 \
  -D uid=<account>,ou=people,<base> -W -b ou=groups,<base> "(cn=everyone-except-alice)" memberUid
```

`<base>` is `LDAP_BASE_DN` in the installation's `.env`. Members are listed by user name in
`memberUid`; disabled accounts stay listed, so a program should still verify the password.

A user and a group cannot be given the same name. Where an older server already has both, the
group's one is `everyone-except-group-<name>`.

- Its members cannot be edited by hand.
- A group that another automatic group is made from cannot be deleted until that one is deleted.
- A deleted account is dropped from those rules, so a new account with the same name is not left out.
- Leaving someone out does not take away access they have through their own entry or another group.

- **Users**: General, Account, Organization, Member Of, Object and Attributes tabs; reset
  password, disable, unlock, move between units, CSV import and export.
- **Account options**: must change password at next sign-in, user cannot change password,
  password never expires, account expiry date. Enforced on the web, SMB and LDAPS.
- **Password policy**: length, complexity, maximum and minimum age, history.
- **Account lockout policy**: threshold, duration and counter reset time.
- **Groups** and **units** carry descriptions. The attribute view hides password hashes, and a
  unit or the whole directory can be exported as LDIF.

## Storage and sharing limits

Under **Storage limits** set a default size limit and warning level for every personal folder
and every group folder, or a limit on any single folder (including server shares). A limit
counts every file in the folder, whoever put it there. With no limit set, nothing changes.

- A file that would not fit is refused: on the web with a message, on a network drive with
  "not enough space on the disk". Deleting always works. A network drive shows the limit as
  its size.
- Folders are measured every few seconds. Files written at the same moment through separate
  connections can pass a limit slightly; nothing more is accepted once the folder has been
  measured. On very large folders measuring takes longer, so the margin grows.
- Turn off *Refuse files that would exceed a limit* to only report them.
- Reaching a warning level or a limit is recorded in the event viewer.
- **Sharing:** you can turn off sharing by users, or cap how many items each user may
  have shared. Administrators are not limited.

## Sharing files and folders

Right-click a file or folder and choose **Share**.

- **People and groups:** give a person or a group read or change access, optionally for a
  number of days. *Everyone with an account* is one of the groups. The same access applies on
  the web and on network drives. Programs that save by replacing a file need access to the
  folder, not only to the file.
- **Link:** anyone who has the address can download the file, or browse and download the
  folder, without signing in. Links are read-only, have no password, and work only for people
  who can reach the server. A link stops working when it expires, is deleted, or when the
  person who made it can no longer share the item. Treat the address like a key; it also
  appears in the web server's access log.

Administrators can turn links off or limit how long they last (**Storage limits**), and see
and delete every link (**Shared folders ▸ Links**).

## Performance

The **Performance** page shows processor, memory, disk throughput, operations, busy time and
space, network traffic of the network drives, web and DNS services, DNS top names and
clients, and the most used files. Points are kept every 10 seconds for an hour and as
5-minute averages for 30 days.

Processor, memory and disk figures describe the whole machine, including other software
running on it. Network figures are for this stack's own services.

## Audit and monitoring

The **Event viewer** merges web and administration events (sign-ins with client address,
failures, every account, group, unit, share, permission, policy and file change, and
administrators opening personal folders) with network drive activity (connect, create,
rename, delete, failures; *detailed* adds permission and size changes). Filter by log, user,
event, text, level and date; export CSV.

## LDAP for other applications

`ldaps://<server>:636`, base `dc=quayhold,dc=home,dc=arpa` for the default domain. Users are under `ou=people`, groups are
`posixGroup` entries under `ou=groups`. Any user can read the directory except password
hashes.

## Previous versions

A few seconds after a file settles, a copy of it goes into the object store, whether it was
changed on a network drive or in the web app. In the web app, **Previous versions** on a file
lists them, to download or restore; **Deleted files** on a folder brings back what was removed.

- Reading versions needs read access to the file. Restoring needs write access. Deleted files
  are shown to the folder's owner, people with Full control, and administrators.
- A new file that takes the name of a deleted one does not show the old file's versions to
  people who do not manage the folder. Links never give access to versions.
- A change that is overwritten within a few seconds, or within the *minutes between versions*
  setting, is not kept, except when the web app does the overwriting.
- Defaults: 20 versions per file, 90 days, deleted files 30 days, files up to 200 MB, and
  nothing new while less than 10% of the disk is free. Change them under
  **Versions and backup**.
- Identical content is stored once. After an upgrade or installation every existing file gets a
  first version, so plan for **up to as much disk again as the files take**.

## Backup

**Versions and backup** makes a backup daily (seven are kept) or on demand: all files, the
accounts with their password hashes, groups, permissions, settings and DNS records. Version
history is not included. Restore a single folder, or everything.

Backups in the object store are on the same disk as the files. To survive a disk failure, put
a copy on another disk and switch on *Also copy each backup to the backup folder*:

```bash
sudo qhctl config set BACKUP_DIR=/mnt/backup-disk/quayhold
```

That folder holds every file and the password hashes, unencrypted: protect it accordingly.

**Restoring onto a new machine:** install with the same `--domain` (if the domain was changed, also `--base-dn` with the directory base the restore names), set `BACKUP_DIR` to the
folder, sign in with the new administrator password, open **Versions and backup**, and choose
*Restore everything*. Afterwards all passwords, the administrator's too, are those of the day of
the backup. Certificates are new, so clients must trust the new `ca.crt` (or copy the old
`certs/` over and run `qhctl renew`). Restoring replaces accounts and settings; files added
since the backup are left in place.

## Two-step sign-in

Anyone can turn it on under **Your account**: scan the code with an authenticator app, then keep
the ten recovery codes. **Security policy → Web Console** can require it for administrators or for
everyone. An administrator can reset it for someone who has lost both. It protects the web app
only; network drives sign in with the password, as SMB has no place for a code.

## Encrypted backup copies

Everything written to the backup folder is encrypted. The recovery key is made at installation;
print it with `qhctl backup-key` and keep it away from the server. On a new installation, set it
before restoring: `qhctl config set BACKUP_KEY=<key>`. Without the key the copies cannot be read.
The object store inside the server is not encrypted.

## Link passwords

A public link can ask for a password of at least six characters. Ten wrong guesses block that link
for fifteen minutes.

## Apps and single sign-on

**Administration → App registry** adds your team's own tools. Everyone sees the ones they may open
under **Apps**. Administrators can open every app.

**Publish a tool under this server's name.** Give it a short name such as `wiki` and where it runs,
such as `http://192.168.1.20:3000`. Quayhold adds the DNS record and serves it at
`https://wiki.<domain>` with the server certificate. Use an IP address or a full host name; this
server's own services cannot be published, and a tool listening only on `127.0.0.1` cannot be
reached, even on the same machine. Over `https://` the tool's own certificate must be publicly
trusted.

**Require sign-in at the proxy** lets only the chosen people through and tells the tool who they
are in the `Remote-User`, `Remote-Name`, `Remote-Email` and `Remote-Groups` headers. Headers of
those names sent by the browser are removed. The tool must accept connections from the Quayhold
server only (use its firewall): anyone who can reach it directly can claim to be anybody.

**OpenID Connect**, for tools that support it. Enter the tool's redirect address in the registry;
the client secret is shown once. In the tool, set:

| Setting | Value |
|---|---|
| Issuer | `https://<domain>/api/oidc` (with `:<port>` if HTTPS is not on 443) |
| Client ID | the app's short name |
| Client secret | as shown |
| Scopes | `openid profile email` |

The flow is the authorization code flow, with PKCE (S256) if the tool uses it, and RS256 ID tokens.
There are no refresh tokens. The tool's server must resolve the domain to this server and trust
`certs/ca.crt`.

Signing out of Quayhold, or an administrator ending the session, ends proxy sign-in at once and
stops new OpenID Connect tokens. A tool that keeps its own session after OpenID Connect sign-in
keeps it until that expires. Group changes and disabled accounts take effect within about ten
seconds at the proxy.

## Search

**Search** looks in file names and in the text of files, and shows only what you may open: the
same permissions as the web app and network drives, checked at the moment you search. Unsharing a
file takes it out of the results at once.

- Names match on any part (`port` finds `Report.docx`). Contents match on the beginning of words,
  and every word you type has to be there. In contents, accents do not matter.
- Text is read from plain text files of any extension, PDF, Word, Excel, PowerPoint and
  OpenDocument files. Excel is searched for its text, not its numbers. Scanned PDFs have no text to
  find. Languages written without spaces between words match poorly.
- Files over 25 MB are found by name only, and only the first megabyte of text in a file is kept.
- New and changed files appear after a short while (seconds on a small server, longer with many
  files).
- From a folder's search box, press Enter to search that folder and everything below it.
- An administrator's search can reach other people's personal folders; that is recorded in the
  event viewer.

The index holds the text of everyone's files. It stays on the server, readable only by it, is not
part of backups, and is rebuilt from the files when missing. It stops taking new text while the
disk is below the free-space limit used for versions.

## Upload requests

**Share → Request files** on a folder makes a link through which someone without an account adds
files to it. They see the title you typed and your name; not the folder, its name or its contents.

- Only the folder's owner, or someone with Full control, can make one. It stops working when they
  can no longer share the folder, when it ends (it always has an end date), or when it is deleted.
- You set the largest file, the number of files and, optionally, a password. All files together are
  limited to 5 GB, or to the largest file if that is bigger. Storage limits of the folder apply too.
- Nothing is taken while the disk is below the free-space limit set under **Versions and backup**.
- Nothing is ever overwritten: a second `report.pdf` is stored as `report (2).pdf`.
- Names starting with a dot and Windows shortcut and folder-settings files (`.lnk`, `.url`,
  `desktop.ini` and the like) are refused.
- Uploaded files are not checked for viruses. Open them with the same care as mail attachments.
- Turning links off in **Security policy** turns requests off too.

## Notifications

**Notifications** in the sidebar lists, for the last 90 days:

- files and folders someone shares with you, directly or through a group;
- files arriving through your upload requests;
- your storage limit being nearly or fully used (administrators hear about the other folders);
- for administrators, a failed backup;
- changes in folders you **Watch** (the button above a folder). They say how many files were added,
  changed or removed, over the web or a network drive, including your own changes. Changes made
  while the server was restarting are not reported. You can watch up to 20 folders that you have
  been given access to, each with fewer than 50,000 items.

Notifications stay inside the web app; nothing is sent by e-mail.

## Virus scanning

Scanning is off after installing. It needs about 3 GB of memory (4 GB is better) for ClamAV.

```bash
qhctl config set ANTIVIRUS=on      # or off
qhctl antivirus                    # ready or not, and how old the signatures are
qhctl antivirus import /media/usb  # main.cvd, daily.cvd and bytecode.cvd
```

The scanner has no network access and never downloads anything. Get the three signature files from
the ClamAV project (<https://docs.clamav.net>, with their `cvdupdate` tool or `freshclam`), carry
them over and import them. Only files signed by ClamAV and newer than the installed ones are taken.
Until there are signatures, **uploads through the web are refused**. Signature files placed in
`signatures/` before `qhctl bundle` are shipped inside the installer. New viruses appear daily, so
import fresh files often.

- **Web uploads and upload requests** are scanned before they are saved. An infected file is
  refused; the sender of a request is told only that the scanner refused it. If the scanner cannot
  be reached, the upload is refused.
- **The network drive** is scanned after a file is written. An infected file is moved to
  `/data/.quarantine`. Only root on the server and, if the `files$` share is on, administrators can
  open it; there is no list or clean-up of it in the web app. If the scanner cannot be reached, the file is kept
  unscanned.
- The person concerned and the administrators are notified, and the audit log records it.
- Files over 500 MB are not scanned. Upload requests refuse them while scanning is on.
- Files that were on the server before scanning was turned on are not scanned.

## Developing and testing

`frontend/` is the web app (`npm run dev`, or `npm run mock` for sample data with no server).
`crates/api` is the API, `crates/ui` the static server.

`tests/run.sh` installs the newest installer in `dist/` into a throwaway stack on high ports
and runs the end-to-end tests. `tests/upgrade.sh <old installer>` checks that an upgrade from an older version keeps data.

## Limits

- The object store is a single copy on one machine. It is not high availability.
- Version history follows the file name. Editors that save through a temporary file keep it.
- A backup reads files one by one while they are in use; it is not a snapshot of one instant.
- After files are deleted, a network drive can take a few seconds to show the freed space.
- Storage limits are enforced by the application, not by the file system, so treat them as
  close rather than exact. Moving files that are already on the server into a limited folder is
  not checked. Only drives whose own folder has a limit (the personal drive, or a share of a
  limited folder) show the limit as their size.
- Password history and minimum age apply to changes users make themselves on the web.
- To remove the end date from a permission, remove the entry and add it again.
- The API and Samba containers run as root, which they need to switch users. The web container runs unprivileged and holds no data.
- The API holds the LDAP administrator password.
- Web sessions are kept in memory: restarting `api` signs everyone out.
- SMB read access is not audited (opens are, individual reads are not).
- A password lifetime counts from each account's last password change, so turning it on can expire old passwords at once.
- The DNS server answers from its record lists only. It has no zone transfers, DNSSEC or delegation
  of a subdomain to another server.
