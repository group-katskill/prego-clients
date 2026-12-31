# terraform-credentials-prego

Credentials helper for OpenTofu and Terraform with the **Prego by KatSkill** module registry
(`tf.prego.k8skill.com`, registry 1.46.0, ADR-0076; not in production yet).

`tofu init` and `terraform init` run it to sign in to the Prego module host. The helper uses the `prego login`
session, an API key (`PREGO_API_KEY`) or a machine identity (SPIFFE, GitLab or GitHub CI OIDC, token file), and gives
the tool a short registry token for Prego module hosts only. For any other host it answers `{}`.

Terraform is a trademark of HashiCorp. This helper works with OpenTofu and with Terraform; it is not an endorsement.

## Install

`install.sh` from the [prego-clients releases](https://github.com/group-katskill/prego-clients/releases) installs it
with the other tools. Then link it into the plugins folder, where both tools look for helpers:

```sh
mkdir -p ~/.terraform.d/plugins
ln -s "$(command -v terraform-credentials-prego)" ~/.terraform.d/plugins/terraform-credentials-prego
```

## Configure

In `~/.tofurc` (OpenTofu) or `~/.terraformrc` (Terraform):

```hcl
credentials_helper "prego" {
  args = ["--tenant", "acme"]
}
```

```hcl
module "bastion" {
  source  = "tf.prego.k8skill.com/acme_infra/bastion/aws"
  version = "~> 1.2"
}
```

Options: `--tenant`, `--sts-url`, `--edge-code`, `--audience` and `--source`, with the same environment variables and
`~/.config/prego/config.toml` keys as the other Prego tools. `PREGO_TF_HOSTS` adds module hosts (comma-separated).

## What it stores

- The short registry token is cached in `$XDG_RUNTIME_DIR/prego/` (folder 0700, file 0600, a name that is a hash of
  the settings) until shortly before it expires. The cache is used only if the folder and the file belong to this
  user and have those modes. Without `XDG_RUNTIME_DIR` (macOS, Windows, most CI), nothing is written to disk.
- `store` (from `tofu login` or `terraform login`) and `forget` (from `logout`) are refused. Sign in with
  `prego login`.
- It never prints a token to stderr.

In CI, set `TF_TOKEN_tf_prego_k8skill_com="$(prego tf token)"` instead. See the
[modules quickstart](https://github.com/group-katskill/prego-clients/blob/main/artifact-types/tfmodules/quickstart.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
