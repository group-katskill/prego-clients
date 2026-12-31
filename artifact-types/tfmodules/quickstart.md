# OpenTofu and Terraform modules with `prego tf`

**From the next prego release and registry 1.46.0 (ADR-0076). Not in production yet.**

This guide uses tenant `acme`, namespace `infra` and the module `bastion` for the system `aws`. Replace them with your
own.

## Plans and access

- Org, Publisher and Trial can publish. Indie cannot (`403 plan_limit`). Consumer reads through grants.
- Grants use the type "OpenTofu and Terraform modules" (`ecosystem = tfmodule`), with `package_glob` on
  `<name>/<system>` (for example `bastion/*`) and the actions `read`, `publish` and `delete`. There is no yank.
- There is no anonymous read. With no grant, Prego answers as if the module does not exist (`404`).

## The address

`tf.prego.k8skill.com/<tenant>_<namespace>/<name>/<system>`, for example
`tf.prego.k8skill.com/acme_infra/bastion/aws`.

- A tenant or namespace slug has no `_`, so the first part splits in one way only.
- `<tenant>_<namespace>`: at most 64 characters in all. `prego tf publish` checks this before it sends anything.
- `<name>`: 1 to 64 characters from `a-z`, `0-9` and `-`, not starting or ending with `-`.
- `<system>`: 1 to 64 characters from `a-z` and `0-9` only. OpenTofu and Terraform refuse `-` and `_` in it. The
  system is usually the main provider (`aws`, `google`, `azurerm`).

## Publish a version

```sh
prego tf publish ./terraform-aws-bastion --version 1.2.0 --namespace infra
prego tf publish ./modules/bastion --version 1.2.0 --namespace infra --name bastion --system aws
prego tf publish ./modules/bastion --version 1.3.0-rc.1 --name bastion --system aws --dry-run --out bastion.tar.gz
```

- `prego` packs the folder as a `.tar.gz` with sorted paths, a fixed time and owner, and modes 0644 or 0755. The same
  files give the same archive (and the same sha256) on every machine.
- It leaves out `.terraform/`, `.git/` and state files (`*.tfstate`, `*.tfstate.backup`). It refuses symbolic links.
  It prints each path that it left out. A `*.tfvars` file stays in, with a note: variable files can hold secrets.
- The top folder must have a `.tf`, `.tf.json`, `.tofu` or `.tofu.json` file. At most 10,000 files and 64 MiB.
- Without `--name` and `--system`, a folder name `terraform-<system>-<name>` (or `tofu-<system>-<name>`) gives them.
  `--namespace` defaults to `default`.
- The version is SemVer with no leading `v` and no `+build` part. A version does not change: a second publish of it
  is refused (`409`). Publish a new version.
- `--dry-run` packs and prints, and sends nothing. `--out <file>` also writes the archive to a new file.
- `prego tf publish` prints the source line on stdout.

## `tofu init` and `terraform init` in CI

Both tools read the token for a host from the environment variable `TF_TOKEN_<host>`, with `.` as `_` and `-` as
`__`. `prego tf token` gives a short registry token for the module host (from the CI identity, as `prego token`):

```sh
export TF_TOKEN_tf_prego_k8skill_com="$(prego tf token)"
tofu init        # or: terraform init
```

- The token is for the whole host, not for one namespace: one `init` can read modules of every namespace and tenant
  that you have grants for. Prego checks the grants on each request.
- The token lasts as long as your grants allow (often 15 minutes). Get it in the same job, just before `init`.
- `prego tf token` writes nothing to disk.

## `tofu init` and `terraform init` on a laptop

Install `terraform-credentials-prego` (it comes with `install.sh`) and link it into the plugins folder:

```sh
mkdir -p ~/.terraform.d/plugins
ln -s "$(command -v terraform-credentials-prego)" ~/.terraform.d/plugins/terraform-credentials-prego
```

Then add to the CLI configuration (`~/.tofurc` for OpenTofu, `~/.terraformrc` for Terraform):

```hcl
credentials_helper "prego" {
  args = ["--tenant", "acme"]
}
```

- The helper uses the `prego login` session (or `PREGO_API_KEY`, or a machine identity) and gives the tool a short
  registry token for Prego module hosts only. For any other host it answers `{}`, so the tool uses its other
  credentials.
- It caches the token in `$XDG_RUNTIME_DIR/prego/` (a private folder 0700, the file 0600) until shortly before it
  expires. Without `XDG_RUNTIME_DIR` (macOS, most CI) it writes nothing to disk.
- `tofu login` and `terraform login` do not apply: the helper refuses `store` and `forget`. Sign in with `prego
  login`.
- A `TF_TOKEN_...` variable comes before the helper. Unset it when you want the helper.

## Staging

`prego tf token --host tf-staging.prego.k8skill.com` and `TF_TOKEN_tf__staging_prego_k8skill_com`. The helper also
answers for `tf-staging.prego.k8skill.com`; more hosts go in `PREGO_TF_HOSTS` (comma-separated). For a publish to
staging, set `PREGO_TF_HOST` (or `--host`) and the staging STS URL.

## OpenTofu with OCI today

OpenTofu 1.10 and later can read a module from an OCI registry (`oci://` source). Before this type is in production,
OpenTofu users can push a module archive with ORAS to `oci.prego.k8skill.com` (see [OCI](../oci/)). Terraform cannot
read `oci://` sources.

## Errors

| Message | What to do |
| --- | --- |
| `not a module: the top folder has no .tf ...` | Give the module folder, not its parent. |
| `a symbolic link` | Copy the file into the folder, or remove the link. |
| `version X exists` | Versions do not change. Publish a new version. |
| `403 plan_limit` | Modules need the Org, Publisher or Trial plan. |
| `404` from `init` | No grant for the module, or a wrong address. Prego does not say which. |
| `401` from `init` | The token expired or is for another host. Get a new one just before `init`. |
