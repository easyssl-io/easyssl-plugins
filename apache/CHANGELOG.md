# Changelog

Every release of the `apache` Plugin, newest first, each tagged `apache/v<version>`.

## 0.2.15

Built against `easyssl-contract` 0.2.8. The systemd unit it restarts Apache
through says "Apache restarted by the Agent", naming no product, since the
Agent may be installed under another name.

## 0.2.14

Built against `easyssl-contract` 0.2.8. When the Agent asks it to stop a
`deploy` or `relocate`, it puts back what it changed before ending. It no
longer trims a large `discover` answer or flags it as truncated: the Agent
0.2.14 trims it to whole installation points, so an older Agent refuses an
answer over 256 KiB. Paths and names in the commands it builds are quoted with
the contract's `ShellQuote`, shared with the Agent.

## 0.2.13

Built against `easyssl-contract` 0.2.6. Relocating a certificate checks, before
writing anything, every certificate and key pair each Apache master it will
reload is to load, the moved one at its new files included, and refuses with
"Nothing was changed", naming the file, when a key does not match its
certificate or cannot be read. Before, a mismatched key of another site made
the reload stop the master, and the undo failed on the same key, taking every
site on the server down.

## 0.2.12

Built against `easyssl-contract` 0.2.6. A Deployment refuses a certificate or
key path that a user other than root or the file's writer could redirect, such
as a symlink in a directory another user owns, with an `unsafe path` error
naming that directory, instead of writing the file it leads to as root.

## 0.2.11

Built against `easyssl-contract` 0.2.6, with Go 1.26.12, which fixes
GO-2026-7037, GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` and
GO-2026-7039 in `mime/multipart`. No change in what it does.

## 0.2.10

Built against `easyssl-contract` 0.2.6. Discovery warns when the user a
certificate or key file would be written as cannot reach it (a directory on the
way it cannot enter), so such a Target is not offered, and a Deployment to one
refuses with that reason instead of failing halfway.

## 0.2.9

Built against `easyssl-contract` 0.2.6. A certificate named on more
configuration lines than the contract's limit, now 200 instead of 100, is
reported with the first 200 and marked as truncated, so the Agent no longer
offers to move it.

## 0.2.8

Built against `easyssl-contract` 0.2.3. A Deployment whose certificate or key
path is a directory fails saying so, instead of reporting hard links, and both
settings say they take a file, not a directory.

## 0.2.7

Built against `easyssl-contract` 0.2.3. A Deployment keeps the stderr of its
commands apart instead of printing both streams on stdout, and writes only
`Syntax OK` to stdout, since what a Deployment writes to stderr is notified to
the administrators. A command that leaves a daemon holding its output no longer
holds the Deployment.

## 0.2.6

Built against `easyssl-contract` 0.2.3. The note a move leaves can no longer
end in a backslash, which Apache would read as continuing the comment into
the directive below it.

## 0.2.5

Built against `easyssl-contract` 0.2.3. A move out of certbot's directory
leaves the relocate request's note on a line of its own above each run of
consecutive lines it changes.

## 0.2.4

Built against `easyssl-contract` 0.2.2. The leaf and chain PEM of all the
certificates in one answer are kept within 96 KiB, dropping chains and then
leaves from the last certificate back, so a host with many certificates no
longer sends an answer an Agent refuses for its size.

## 0.2.3

Built against `easyssl-contract` 0.2.2. A discovered certificate now carries
its leaf (`certificatePem`) and the certificates after it in the certificate
file (`chainPem`), so the Server can describe a certificate easySSL did not
request. A chain kept in a separate `SSLCertificateChainFile` is not
reported yet.

## 0.2.2

Built against `easyssl-contract` 0.2.0, with Go 1.26.11, which fixes
GO-2026-6859 in `net/http`. No change to the Plugin.

## 0.2.1

Built against `easyssl-contract` 0.2.0. No change to the Plugin: the first
release recorded in `releases.json`, with the SHA-256 of each platform's
build, and published as a GitHub Release, as its earlier releases now are too.

## 0.2.0

Built against `easyssl-contract` 0.2.0.

- A certificate under another ACME client's directory (certbot's
  `/etc/letsencrypt`, acme.sh, dehydrated, lego) is no longer refused by this
  Plugin, in discovery or in a Deployment: the Agent knows those clients,
  warns about such a certificate and refuses to deploy there itself.
- Discovery reports every certificate file it can attribute, suggested or not,
  each with the configuration lines that name its certificate and key files
  (`references`, the argument as the file writes it) and its own warnings,
  worded without its path: a name or key type collision is now a warning of
  each certificate in it. A certificate whose names cannot be read is no longer
  suggested. The `Locations` extra data is gone: the references replace it.
- Reads a single-quoted argument in the configuration as httpd does: a key
  file written `'/path'` was read as a path with quotes in it.
- Adds `relocate`, which points the confirmed configuration lines at other
  files, tests, reloads and checks that the master survived, putting every
  file back on any failure.
- A Deployment into a directory a non-root user owns no longer fails with
  `as uid <n>: ` and nothing after it.

## 0.1.0

The first release, built against `easyssl-contract` 0.1.0.

- Discovers the certificates every running Apache serves, reading its
  configuration as httpd reports it, and suggests as a Target only what it
  can replace safely.
- Deploys by writing the full chain and the key in place, keeping each file's
  owner, mode, ACLs and other extended attributes, running the instance's
  configuration test, reloading, and checking over TLS that every place the
  file is served presents the new Certificate. A failure puts the previous
  files back, except a failed reload of a file no running Apache loads yet,
  which leaves the new files in place.
