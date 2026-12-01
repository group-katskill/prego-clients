---
name: prego-grant-read-on-namespace
description: Give an existing Prego principal read access to packages in one namespace, with the Prego tenant admin MCP tools. Finds the principal, checks the grants it already has, and creates one read grant. Use it when a pipeline or service must pull packages it cannot pull yet.
---

# Give a principal read on a namespace

Tools: `caller_get`, `principals_list`, `principal_get`, `grants_list`, `grant_create`. Scopes: `admin:read` and
`grants:write`.

Ask the person for these values when they are not given:

- the principal (its name or `prn_` ID);
- the namespace;
- the package type, or all types;
- the packages: `*` for all, a prefix such as `core-*`, or one name.

## Steps

1. Call `caller_get`. Check that `grants:write` is in the scopes and that the admin namespace is the namespace asked
   for. If not, stop and tell the person what a console admin must change.
2. Find the principal: `principals_list`, then match by name, or `principal_get` with the ID. A device principal (a
   person's `prego login` session) cannot get grants this way.
3. Call `grants_list` and look for a live grant to this principal in this namespace that already has `read` for the
   type and the packages. If one exists, report it and stop.
4. Call `grant_create`:
   `{"namespace": "<namespace>", "package_glob": "<glob>", "ecosystem": "<type>", "actions": ["read"], "grantee": {"principal_id": "<prn id>"}}`.
   - For one package type, set `ecosystem` (leave it out only for Cargo, the default). For all types, set
     `"ecosystem": "any"`. With `any` and `*` the grant also covers package types that Prego adds later, so it needs
     `"broad": true`. Ask the person before you send it.
   - Release Variables need no separate grant: the package grants of the namespace also give access to its variable
     sets (exact rules: [Release Variables guide](../../../artifact-types/release-variables/quickstart.md#access)).
   - Optional: `expires_at` (RFC 3339) for temporary access.
5. Report the grant ID and what it covers. Access starts within about 60 seconds.

## Refusals

- `grant_ceiling`: the caller does not hold read on those packages itself. A console admin can make the grant.
- `admin_namespace`: the namespace is not the caller's admin namespace.
- `plan_limit`: the plan does not include the package type.
- `-32602 unknown tool: grant_create`: the caller has no `grants:write`, or the tenant is on the Consumer plan.

Example calls: `examples/grant-read-on-namespace.json`.
