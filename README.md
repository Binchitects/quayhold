# Quayhold

A self-hosted file server for teams that runs entirely on your own network, with no internet
connection needed once installed. One account opens the web app and the network drives.

## Features

- **Accounts:** users, groups and organisational units in OpenLDAP, managed from the web,
  plus self-filling groups such as "everyone
  except…" or "these groups except these people".
- **Files:** SMB 3 network drives and a web file manager that share one set of permissions.
- **Upload requests:** a link through which people without an account send you files.
- **Notifications:** what was shared with you, what arrived, and changes in folders you watch.
- **Search:** file names and contents, including PDF and office files, limited to what you may open.
- **Virus scanning:** optional ClamAV checks on web uploads, upload requests and the network drive.
- **Sharing:** with people, groups, or by public link with an expiry date and password.
- **Apps:** a portal for your team's own tools, each with a name, HTTPS and single sign-on (proxy or OpenID Connect).
- **Safety:** version history, deleted-file recovery, and scheduled backups with encrypted copies.
- **Security:** two-step sign-in, account lockout, password policy, audit log, TLS everywhere.
- **Operations:** storage limits, dashboards, built-in DNS for your own domains, and one command line tool, `qhctl`.

## Install

You need a Linux x86-64 host with Docker Engine and the Compose plugin. Download the installer and
`SHA256SUMS` from the [latest release](https://github.com/Binchitects/quayhold/releases/latest),
copy them to the server, and run:

```bash
sha256sum -c SHA256SUMS
```

```bash
chmod +x quayhold-installer-0.6.1
```

```bash
sudo ./quayhold-installer-0.6.1 install
```

The installer carries every image, so the server needs no internet access. It prints the web
address, where to find the first administrator password, and the certificate authority to trust on
client computers.

Container images are also published to `ghcr.io/binchitects/quayhold/`.

## Documentation

- [Guide](docs/guide.md): installing, `qhctl`, permissions, sharing, backup, limits and development.
- [Changelog](CHANGELOG.md)

## Status

Quayhold 0.6.1 is an early release. It has end-to-end tests, but little use outside its own
development, so keep your own copy of anything important.

## License

Quayhold's own code is released under the [MIT License](LICENSE). The installer and images also
contain other software, including Samba (GPL), OpenLDAP, ClamAV (GPL), Traefik and Garage (AGPL), each under its
own licence. See [Third-party software](THIRD-PARTY.md).
