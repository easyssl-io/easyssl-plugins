# Changelog

Every release of the `generic-cli` Plugin, newest first, each tagged `generic-cli/v<version>`.

## 0.2.12

Built against `easyssl-contract` 0.2.0. The install command's help and
its default script say "the Agent" instead of easySSL, since the Agent may be
installed under another name.

## 0.2.11

Built against `easyssl-contract` 0.2.0. No change in what it does: released
because the code it shares with the other Plugins changed, for stopping a
`deploy` or `relocate`, which it does not use.

## 0.2.10

Built against `easyssl-contract` 0.2.0. No change in what it does: released
because the code it shares with the other Plugins changed, for a check it does
not use.

## 0.2.9

Built against `easyssl-contract` 0.2.0, with Go 1.26.12, which fixes
GO-2026-7037, GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` and
GO-2026-7039 in `mime/multipart`. No change in what it does.

## 0.2.8

Built against `easyssl-contract` 0.2.0. No change in what it does: 0.2.7
rebuilt, released with the nginx and Apache 0.2.8 because the code the Plugins
share changed.

## 0.2.7

Built against `easyssl-contract` 0.2.0. No change to the Plugin: released
because the code the Plugins share changed.

## 0.2.6

Built against `easyssl-contract` 0.2.0. No change to the Plugin: released
because the code the Plugins share changed.

## 0.2.5

Built against `easyssl-contract` 0.2.0. No change to the Plugin: released
because the code the Plugins share changed.

## 0.2.4

Built against `easyssl-contract` 0.2.0. No change to the Plugin: released
because the code the Plugins share changed.

## 0.2.3

Built against `easyssl-contract` 0.2.0. No change to the Plugin: released
because the code the Plugins share changed, so this build is a release
rather than a development build.

## 0.2.2

Built against `easyssl-contract` 0.2.0, with Go 1.26.11, which fixes
GO-2026-6859 in `net/http`. No change to the Plugin.

## 0.2.1

Built against `easyssl-contract` 0.2.0. No change to the Plugin: the first
release recorded in `releases.json`, with the SHA-256 of each platform's
build, and published as a GitHub Release, as its earlier releases now are too.

## 0.2.0

Built against `easyssl-contract` 0.2.0.

- Answers `relocate`: a request with nothing to move succeeds, changing
  nothing, and any move is refused, since this Plugin reads no configuration.

## 0.1.0

The first release, built against `easyssl-contract` 0.1.0.

- Deploys by running a shell script you write, with the Certificate, its
  chain, the full chain and the private key in temporary files named by
  `EASYSSL_CERTIFICATE_PATH`, `EASYSSL_CHAIN_PATH`, `EASYSSL_FULLCHAIN_PATH`
  and `EASYSSL_KEY_PATH`. It discovers nothing.
