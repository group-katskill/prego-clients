# Changelog

All notable changes to `terraform-credentials-prego` are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the crate uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.10.0] - 2026-12-30

Version 1.10.0: the first release of `terraform-credentials-prego` (Linux x86_64).

### Added

- New crate (ADR-0076): the credentials helper protocol of OpenTofu and Terraform. `get <host>` prints
  `{"token": "..."}` for `tf.prego.k8skill.com`, `tf-staging.prego.k8skill.com` and the hosts in `PREGO_TF_HOSTS`,
  and `{}` for any other host. The token is a host-wide registry token (STS `resource` `https://<host>/`) from the
  `prego login` session, `PREGO_API_KEY` or a machine identity. It is cached in `$XDG_RUNTIME_DIR/prego/` (folder
  0700, file 0600, used only when both belong to this user with those modes); without `XDG_RUNTIME_DIR` nothing is
  written to disk. `store` and `forget` are refused. Linux x86_64 in the release archives.
