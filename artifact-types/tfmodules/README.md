# OpenTofu and Terraform modules

**Coming with registry 1.46.0 (ADR-0076). Not in production yet.**

Prego hosts OpenTofu and Terraform modules on `tf.prego.k8skill.com`, with the module registry protocol that both
tools use. A team publishes a module version once; the version does not change. Consumers get the module through a
grant, not through a git URL with a deploy key. A CI job uses its own identity (GitHub Actions or GitLab CI OIDC,
SPIFFE), and each version has a publish attestation (ADR-0065): who published it and from which pipeline.

A module address has three parts. The Prego tenant and namespace share the first part, joined with `_`:

```hcl
module "bastion" {
  source  = "tf.prego.k8skill.com/acme_infra/bastion/aws"
  version = "~> 1.2"
}
```

Terraform is a trademark of HashiCorp. Prego works with OpenTofu and with Terraform; this is not an endorsement.

**Plans:** Org, Publisher and Trial can publish modules. Indie cannot. Consumer reads through grants. A module
version is one archive of at most 64 MiB and 10,000 files. Modules count toward the tenant's storage.

Providers (`providers.v1`) are not part of this type.

## Start

- [Modules quickstart](quickstart.md): publish, sign in for `tofu init` and `terraform init` (CI token or the
  credentials helper), grants and the errors.
- [OpenTofu and Terraform modules](../../README.md#opentofu-and-terraform-modules) in the root README.

## Examples

- [`examples/github-publish.yml`](examples/github-publish.yml): a GitHub Actions job that publishes a module at a
  tag.
- [`examples/gitlab-init.yml`](examples/gitlab-init.yml): a GitLab job that runs `tofu init` with a Prego token.
