---
name: prego-onboard-gitlab-ci-job
description: Let a GitLab CI job publish to (or read from) a Prego namespace with its GitLab ID token and no stored secret. Use the Prego tenant admin MCP tools to find or create the GitLab trust config, create an OIDC principal pinned to the project and protected refs, and grant it actions on packages in one namespace.
---

# Onboard a GitLab CI job to Prego

Tools: `caller_get`, `trust_configs_list`, `trust_config_create`, `principals_list`, `principal_create`,
`grants_list`, `grant_create`. Scopes: `admin:read`, `principals:write`, `grants:write`, and `trust_configs:write`
only when the tenant has no GitLab trust config yet.

Ask the person for these values when they are not given:

- the GitLab project path, for example `acme/web`;
- the namespace, for example `default`;
- the package type (`cargo`, `oci`, `npm`, `go`, `python`, ...) and the package names or a prefix (`web-*`);
- the actions: `read`, or `publish` (includes `read`).

## Steps

1. Call `caller_get`. Check that the scopes include `principals:write` and `grants:write`. Check that
   `admin_namespace_id` is the namespace's ID (a machine grants only in its admin namespace). If a scope is missing,
   stop and tell the person which scope a console admin must add.
2. Call `trust_configs_list`. Look for `kind: "oidc"` with `issuer: "https://gitlab.com"` (or the person's self-managed
   GitLab URL). If there is none, call `trust_config_create`:
   `{"kind": "oidc", "name": "gitlab", "issuer": "https://gitlab.com", "jwks_url": "https://gitlab.com/oauth/discovery/keys"}`.
3. Call `principals_list`. If a principal for this project already exists, use it. Else call `principal_create`:
   `{"kind": "oidc", "name": "<project>-ci", "trust_config_id": "<tc id>", "claims_match": {"project_path": "<project path>", "ref_protected": "true"}}`.
   The `ref_protected` pin stops feature branches from using the principal. To let only one branch publish, add
   `"ref": "main"`.
4. Call `grants_list` to see if a grant already covers the need. Else call `grant_create`:
   `{"namespace": "<namespace>", "package_glob": "<glob>", "ecosystem": "<type>", "actions": ["publish"], "grantee": {"principal_id": "<prn id>"}}`.
   A `grant_ceiling` refusal means the caller does not hold that access itself. Tell the person; a console admin can
   make the grant.
5. Give the person the CI job settings. The job asks GitLab for an ID token with the Prego audience, and the Prego
   client tools exchange it:

   ```yaml
   publish:
     id_tokens:
       PREGO_ID_TOKEN:
         aud: prego.k8skill.com
     rules:
       - if: $CI_COMMIT_REF_PROTECTED == "true"
   ```

   The package manager setup is in the Prego client docs for each package type.

## Notes

- Never ask for, store or print a token. The job gets a new ID token on each run.
- Every change is in the tenant audit log (`audit_list`).
- Example calls: `examples/onboard-gitlab-ci-job.json`.
