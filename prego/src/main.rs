//! `prego`: the command-line tool for Prego by KatSkill.

#![forbid(unsafe_code)]

mod a2a;
mod adapter;
mod admin;
mod apispec;
mod args;
mod build;
mod context;
mod docker_config;
mod env;
mod go;
mod keys;
mod login;
mod npm;
mod oci;
mod python;
mod sbom;
mod setup;
mod sign;
mod snippet;
mod sqlite;
mod tf;
mod token;
#[cfg(test)]
mod vectors_tests;
mod verify;

use args::{Command, Parsed};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const GIT_COMMIT: &str = env!("PREGO_GIT_COMMIT");
const USER_AGENT: &str = concat!("prego/", env!("CARGO_PKG_VERSION"));

const HELP: &str = "\
prego: command-line tool for Prego by KatSkill.

Usage: prego [options] <command>

Commands:
  login [--publish] [--no-browser] [--namespace <ns>]...
                                  log in with your console sign-in: open the page, confirm the code. The
                                  session is kept in the OS keychain (on Linux without a desktop, in the
                                  kernel keyring, lost at reboot), never in a file. It gives read access;
                                  --publish asks for read and publish. --namespace asks for that namespace
                                  (default: default); give it up to 10 times. The tools use it when no
                                  workload identity and no PREGO_API_KEY is set. Not for CI
  login --admin [--write] [--no-browser]
                                  log in to an admin session for the tenant admin MCP (registry 1.36.0).
                                  Read access needs any role; --write needs the admin or owner role and a
                                  passkey. It is kept next to the package session, gives only admin MCP
                                  tokens (15 min), ends after 24 h not used or 7 days, and the tools never
                                  use it. At most 3 admin sessions per member
  logout [--admin]                end the login session (with --admin: the admin session) and delete it
                                  from this computer
  status                          show the login sessions: tenant, access, end time (never a token)
  mcp-header                      print the Authorization header of the tenant admin MCP as a JSON object,
                                  for the headersHelper of Claude Code. Needs prego login --admin
  token [--scope <scope>]... [--resource <url>]
                                  print a registry token on stdout. Its lifetime comes from the grants (15 min
                                  by default). With --resource (a registry base URL, for example
                                  https://cargo.prego.k8skill.com/t/acme/default/), the lifetime is the one of
                                  the grants for that namespace. With --scope, get it from the OCI token
                                  realm, for example --scope repository:acme/default/api:pull
  whoami [--namespace <ns>] [--resource <url>]
                                  show the tenant, the identity source, the principal, the token lifetime and
                                  the registry URLs
  setup cargo [--namespace <ns>] [--registry <name>]
                                  print the .cargo/config.toml snippet
  setup docker [--write]          print the ~/.docker/config.json snippet. With --write, add credHelpers for
                                  the Prego OCI hosts to that file (a backup copy is made first)
  oci push <input> <image> [--from <repo>] [--chunk-size <MiB>]
                                  push an image from an OCI image layout directory or a docker save tar
                                  file. Layers are sent in parts (default 64 MiB, at most 95 MiB), so layers
                                  above the 95 MiB limit of docker push work. <image> is
                                  [host/]<tenant>/<namespace>/<repo>[:tag]. --from mounts blobs that are
                                  already in another repository of the tenant
  adapter push <folder> <repo>:<version> [--license <id>] [--base-revision <rev>]
                                  (preview) push an AI model adapter (LoRA and the other peft methods;
                                  Publisher and Trial plans). The folder has adapter_config.json, one .safetensors file
                                  and at most 8 text files (README.md, tokenizer files). prego checks them
                                  first, with the rules of the registry. The license comes from --license,
                                  or from license: in the README.md front matter. A version is written one
                                  time only. <repo> is [host/]<tenant>/<namespace>/<repo>
  adapter get <repo>:<version> <folder>
                                  (preview) write the files of an adapter to a new or empty folder, and
                                  check their SHA-256. Load it with peft (PeftModel.from_pretrained) or vLLM
                                  (--lora-modules name=<folder>)
  go publish [<module dir>] [<tag>] [--namespace <ns>] [--dry-run] [--json]
                                  build the module zip from the git tree of the tag (not from the working
                                  directory) and publish it. The tag defaults to the tag on HEAD
                                  (vX.Y.Z, or <subdir>/vX.Y.Z). --dry-run prints the files and the h1 and
                                  sends nothing. --json prints {module, version, h1, mod_h1}
  go-auth                         the GOAUTH helper for Go 1.24 and later: GOAUTH='prego go-auth'
  setup go [--namespace <ns>] [--prefix <path>]... [--write]
                                  print the go env -w lines for GOPROXY, GONOSUMDB and GOAUTH. With
                                  --write, run them. --prefix gives a module path prefix for GONOSUMDB
  setup npm [--scope @<scope>] [--namespace <ns>] [--client npm|pnpm|yarn|bun] [--user] [--print]
                                  write the scope line and a ${PREGO_NPM_TOKEN} reference (never a token)
                                  to .npmrc (npm, pnpm), .yarnrc.yml (yarn) or bunfig.toml (bun) in the
                                  current directory. --user writes ~/.npmrc. --print writes nothing. The
                                  scope defaults to the tenant's only npm scope
  npm-env                         print export PREGO_NPM_TOKEN='<token>', for eval \"$(prego npm-env)\"
  setup python [--namespace <ns>] [--project <name>]... [--tool uv|poetry|pip] [--print]
                                  write the prego index to pyproject.toml (never a token). uv (default):
                                  [[tool.uv.index]] with explicit = true, and [tool.uv.sources] for the
                                  projects (default: the projects you can read). poetry: [[tool.poetry.source]]
                                  with priority explicit. pip: print the line and the dependency confusion
                                  warning. --print writes nothing
  python publish [--namespace <ns>] <file>...
                                  upload wheels (.whl) and sdists (.tar.gz). Files over 90 MiB are refused
                                  before the upload
  token --python [--url <index url>] [--namespace <ns>]
                                  print a Python token (30 min) on stdout, for keyrings.prego. It is cached
                                  (mode 0600, in $XDG_RUNTIME_DIR) until 1 min before it ends
  env pull <ref> [--format env|json|flat] [--expect <hash>] [--out FILE]
                                  get the Release Variables of a release, merged from the tenant,
                                  namespace and version sets (the most specific wins). <ref> is
                                  <tenant>/<package>@<version> (namespace default) or
                                  <tenant>/<namespace>/<package...>@<version>. The format is env when stdout
                                  is not a terminal: KEY='value' lines, every value shell-quoted, JSON values
                                  as canonical JSON. --expect exits with 3 if the resolved hash is different
                                  (nothing is written)
  env push <ref> --file vars.json | --env-file .env | --set KEY=VALUE | --set-json KEY=<JSON>
           [--message <text>] [--if-current <hash>] [--level tenant|namespace]
                                  push a new version of a set. The push replaces the whole set: the file
                                  (a .env file gives strings only), then --set and --set-json on top.
                                  --if-current refuses the push if the current hash is different. With
                                  --level, <ref> is <tenant> or <tenant>/<namespace>. Needs publish
  env history <ref> [--level ...] list the versions of a set (* is the current one)
  env rollback <ref> --to <n> --reason <text> [--level ...]
                                  make version n the current one (no new version is made)
  env diff <ref> --from <n> --to <m> [--level ...]
                                  show the keys added, removed and changed between two versions
  env hash <file|->               print the sha256 hash of a JSON object of variables (RFC 8785
                                  canonical form), the same as the registry, offline
                                  Release Variables are plain text, readable by everyone who can pull the
                                  release. Do not store passwords, tokens or keys here.
  snippet push <folder|file> <ref> [--tag <tag>] [--message <text>] [--if-current <hash>] [--tar]
                                  push a new version of a snippet: a named set of text files (scripts,
                                  prompts, agent skills, templates). <ref> is <tenant>/<snippet> (namespace
                                  default) or <tenant>/<namespace>/<snippet>. A folder gives all its regular
                                  files (not .git); a file gives a snippet of one file. With --tar, the file
                                  is a .tar.gz or .tar that is sent as it is. At most 100 files, 1 MiB each,
                                  8 MiB together, UTF-8 text only; the mode is 0644, or 0755 when the owner
                                  can run the file. The same files give no new version. --if-current refuses
                                  the push if the current hash is different. Needs publish
  snippet get <ref>[@<version>] [<folder>] [--file <path>] [--tar] [--expect <hash>]
                                  write the files of a version (default current) to a new or empty folder
                                  (default ./<snippet>). <version> is a number, a tag, sha256:<hex> or current.
                                  Each file and the version hash are checked; no file leaves the folder.
                                  --file prints one file on stdout. --tar writes the .tar.gz to the file
                                  <folder> or to stdout. --expect exits with 3 if the version hash is
                                  different, and an encryption mode other than none exits with 2
                                  (nothing is written in both cases)
  snippet ls <tenant>[/<namespace>]
                                  list the snippets that you can read
  snippet log <ref>               list the versions, newest first, with tags (* is the current one)
  snippet diff <ref> <version> <version>
                                  show the files added, removed and changed, and a unified diff
  snippet tag <ref>@<version> <tag>
                                  give a version a tag. A tag is written one time only
  snippet rollback <ref> --to <version> --reason <text>
                                  make an older (or newer) version the current one (no new version is made)
  snippet hash <folder|file> [--tar]
                                  print the version hash (sha256 of the canonical file list), the same as
                                  the registry, offline
                                  A snippet that an agent reads is an instruction to that agent: pin it by
                                  hash (--expect) and grant read only on snippets you trust.
  keys push <file>... <ref> [--type ssh|openpgp|jwk|pem-public-key|x509] [--tag <tag>]
            [--message <text>] [--if-current <hash>] [--not-after <RFC 3339 time>]
                                  push a new version of a key item: one entry for each file (SSH public key
                                  line, OpenPGP public key, public JWK or JWK Set, PEM PUBLIC KEY, X.509
                                  certificate or bundle). The files are the whole entry list of the new
                                  version (a push replaces the list). Without --type, the type of each file
                                  is found from its content. Every file is checked for private key material
                                  first: a private key stops the push, and nothing is sent (the index in
                                  Entry <index> counts from 0). Needs publish
  keys get <ref>[@<version>] [--entry <index>] [--expect <hash>]
                                  show the entries (type, algorithm, fingerprint, validity) and the revoke
                                  state. --entry prints one entry as pushed
  keys ls <tenant>[/<namespace>]  list the key items that you can read
  keys log <ref>                  list the versions, newest first
  keys tag <ref>@<version> <tag>  give a version a tag
  keys rollback <ref> --to <version> --reason <text>
                                  make another version the current one
  keys revoke <ref> --reason <text>
                                  revoke the key item (one-way). Signatures with its keys fail --verify.
                                  Needs delete
  keys fingerprint <file> [--type <type>]
                                  print the fingerprint of each key or certificate, offline
  keys new --alg ed25519|es256 <ref> [--out <file>] [--message <text>]
                                  make a key pair here: the private key goes to <file> (default
                                  ./<name>.private.pem, mode 0600, never replaced, never sent), the public
                                  JWK to ./<name>.pub.jwk and to the key item (added to its current entries)
                                  Keys and Certificates holds public keys and certificates only; Prego never
                                  stores a private key.
  a2a check <folder|file> [--key-file <file>] [--key <key ref>]
                                  check A2A 1.0 Agent Cards offline (schema, then signatures with a local
                                  key file, or with a key from Keys and Certificates)
  a2a push <folder|file> <ref> [--sign <key file> --key <key ref>] [--no-source] [--tag <tag>]
           [--message <text>] [--if-current <hash>]
                                  push a new version of an A2A card set: <file>.json cards at the top level
                                  (names [a-z0-9][a-z0-9._-]{0,127}.json), at most 100 cards, 64 KiB each,
                                  1 MiB together. --sign signs each card (A2A signatures) and the set on this
                                  computer with the private key file; --key is the key item that holds its
                                  public key, in the tenant of the set. --sign adds the Prego source extension (tenant, namespace,
                                  set) to each card first; --no-source leaves it out. Without --sign, the
                                  cards and .prego/set.jws.json must be signed already. Needs publish
  a2a get <ref>[@<version>] [<folder>] [--card <file>] [--expect <hash>] [--verify]
                                  write the cards and .prego/set.jws.json to a new or empty folder (default
                                  ./<set>). --card prints one card. --verify checks the set signature and a
                                  signature on every card with the keys from Keys and Certificates (needs
                                  read on the key item too)
  a2a ls <tenant>[/<namespace>]   list the card sets that you can read
  a2a log <ref>                   list the versions, newest first, with the signers
  a2a diff <ref> <version> <version>
                                  show the cards added, removed and changed
  a2a tag <ref>@<version> <tag>   give a version a tag
  a2a rollback <ref> --to <version> --reason <text>
                                  make another version the current one
  a2a upgrade <file> [-o <file>] [--force]
                                  convert an A2A 0.3 card (also agent.json) to an A2A 1.0 card, offline. It
                                  prints every change and stops at a field it cannot map with certainty.
                                  Default output: agent-card.json next to the input. The output is unsigned
  build push <stream> <file>... [--promote <label>] [--release-url <https url>] [--message <text>]
             [--expires-in <days>]
                                  upload 1 to 32 files as one build of a build stream (<tenant>/<stream>
                                  or <tenant>/<namespace>/<stream>), in parts of at most 95 MiB. prego
                                  computes the sha256 of each file first; Prego checks it again. A build
                                  expires after the namespace window (3 to 360 days, default 30) unless
                                  it is promoted; --expires-in asks for fewer days. --promote <label>
                                  keeps it with that label (a release). CI and SPIFFE identities can
                                  upload; people and API keys only when the namespace allows it. Prints
                                  the build ID on stdout
  build get <stream> <build-id>|--commit <sha>|--run <id>|--label <label>|--latest [--ref <ref>]
            [--out <folder>] [--no-verify]
                                  download the files of one build to a folder (default .) and check the
                                  sha256 of each file against the build's file list. An existing file
                                  is not replaced
  build show <stream> <build-id>|--commit <sha>|--run <id>|--label <label>|--latest [--ref <ref>] [--json]
                                  check one build without a download: the ID, label, promoted state,
                                  commit, ref, attestation, and the sha256, size and name of each file.
                                  Exit codes: 0 found; 3 no such build (or no grant), so a CI job can
                                  skip a push that is already there; 1 another error
  build list <stream> [--commit <sha>] [--ref <ref>] [--run <id>] [--promoted] [--limit <n>] [--json]
                                  list builds, newest first, with the level, commit, ref, and the label
                                  or the expiry
  build promote <stream> <build-id> <label> | build promote <stream> <label> --commit <sha>
                                  keep a build with a label (SemVer or a free label such as v1.4.0). It
                                  does not expire; a label does not move
  apispec push <file|folder> <ref>@<version> [--message <text>] [--tag <tag>]
                                  publish an OpenAPI 3.0 or 3.1 document (JSON or YAML), or a GraphQL
                                  schema (SDL: a .graphql or .gql file, or a folder of them joined in
                                  path order), at most 4 MiB, as a new version of an API spec. A spec
                                  keeps the format of its first version. <ref> is <tenant>/<spec> or
                                  <tenant>/<namespace>/<spec>; the version is SemVer with no leading v.
                                  Swagger 2.0, and GraphQL with a query, mutation, subscription or
                                  fragment, are refused before the upload. The same bytes again: no
                                  change. Needs publish on ecosystem apispec
  apispec get <ref>[@<version>] [--format json|yaml|graphql] [--expect <hash>] [--out <file>]
                                  write the document to stdout or --out (default: the highest version,
                                  the bytes as published, checked against the version hash). OpenAPI:
                                  --format json|yaml gives the other format as a conversion. GraphQL:
                                  always the SDL as published
  apispec diff <ref>@<version> <ref>@<version> [--json]
                                  the registry's informational diff. OpenAPI: paths, operations,
                                  parameters, request bodies, responses, security, servers,
                                  info.version, deprecated, and schema <name> changed. GraphQL: types,
                                  fields, arguments, enum values, union members, directives and
                                  deprecations, by schema coordinate. It does not call a change
                                  breaking
  sbom push <file> <ref>@<version> --subject <subject>
                                  upload an SBOM (CycloneDX JSON 1.4 to 1.7, or SPDX JSON 2.3, at most 32
                                  MiB; - reads stdin) as a version of an SBOM. <ref> is <tenant>/<name> or
                                  <tenant>/<namespace>/<name>; the version is SemVer or a free label, and
                                  it is immutable. <subject> is what the SBOM describes:
                                  <type>:<namespace>/<name>@<version> (cargo:default/core@1.4.0,
                                  oci:default/web@1.4.0) or sha256:<hex>. XML, tag-value, SPDX 2.2 and
                                  older, and SPDX 3.0 are refused before the upload. The same bytes and
                                  subject again: no change. Needs publish on ecosystem sbom
  sbom push <file> --oci [<host>/]<tenant>/<namespace>/<repo>:<tag>|@sha256:<hex>
                                  attach the SBOM to an image as an OCI referrer (artifact type
                                  application/vnd.cyclonedx+json or application/spdx+json). The bytes stay
                                  in the OCI registry; Prego indexes the referrer as the SBOM version
                                  <tenant>/<namespace>/<repo, / as .>@oci-<16 hex of the referrer digest>
                                  with the image digest as its subject, and prego reads it back. The same
                                  SBOM and image again: no change. Needs push on the repository and an
                                  sbom plan
  sbom list <tenant>[/<namespace>] | <tenant>/<namespace>/<name> | <tenant> --subject <subject> [--json]
                                  list the SBOMs of a namespace, the versions of one SBOM (newest first),
                                  or the SBOM versions of a subject, that you can read
  sbom get <ref>[@<version>] [--components [--name <prefix>] [--purl <purl>]] [--json]
                                  show one SBOM version (default: the newest): subject, format, sha256,
                                  components, who pushed it. --components lists its components; --name
                                  is a name prefix, --purl a purl with or without its version
  sbom pull <ref>[@<version>] [--out <file>]
                                  write the SBOM document as uploaded to stdout or --out, checked against
                                  its sha256
  sbom search <tenant> --purl <purl> | --name <name> [--json]
                                  find the SBOMs in the tenant that list a component (for example
                                  --purl pkg:npm/lodash, or with @<version>). Only SBOMs that you can read
  sbom badge <tenant> <subject>... [--json]
                                  one line for each subject: the newest SBOM version, and the CVE counts
                                  after VEX of its latest scan, with the scan age (stale after 30 days).
                                  Only records that you can read; a hidden record shows as none
  vuln push <file> <ref>@<sbom-version> [--format grype|trivy|osv-scanner|cyclonedx-vex]
                                  upload scanner output as a new scan of the vulnerability report of that
                                  SBOM version (Grype, Trivy or OSV-Scanner JSON, or a CycloneDX document
                                  with vulnerabilities; at most 32 MiB). Prints the CVE counts by
                                  severity. The same file again: no change. Needs publish on ecosystem
                                  vuln-report and read on the SBOM
  vuln list <tenant>[/<namespace>] | <ref>@<sbom-version> [--json]
                                  list the reports of a namespace with the latest CVE counts, or the
                                  scans of one report, newest first
  vuln get <ref>@<sbom-version> [--scan <vsc_id>] [--severity <list>] [--vex-status <status>] [--json]
           [--original [--out <file>]]
                                  show a scan (default: the latest) and its findings. --severity is a
                                  list such as high,critical; --vex-status is none, not_affected,
                                  affected, fixed or under_investigation. --original writes the scan file
                                  as uploaded. A report is informational: it shows what the scanner
                                  found, it does not certify that the artifact is safe
  vuln vex <file> <ref>@<sbom-version>
                                  attach an OpenVEX or CSAF VEX document to the report. Its statements
                                  set the status of matching findings in every scan, also later ones
  tf publish <dir> --version X.Y.Z [--namespace <ns>] [--name <name> --system <system>] [--host <host>]
             [--out <file>] [--dry-run]
                                  publish an OpenTofu or Terraform module (ADR-0076; Org, Publisher and
                                  Trial plans). The folder is packed as a reproducible .tar.gz (sorted
                                  paths, fixed time and owner, modes 0644 or 0755), without .terraform/,
                                  .git/ and *.tfstate* files; symbolic links are refused. At most 10,000
                                  files and 64 MiB. Without --name and --system, the folder name
                                  terraform-<system>-<name> gives them. --namespace defaults to default.
                                  Prints the source line <host>/<tenant>_<namespace>/<name>/<system>.
                                  A version does not change: a second publish of it is refused.
                                  --dry-run packs and prints, and sends nothing; --out also writes the
                                  archive. Needs publish
  tf token [--host <host>]        print a registry token for the module host (default
                                  tf.prego.k8skill.com, or PREGO_TF_HOST), for CI:
                                  export TF_TOKEN_tf_prego_k8skill_com=\"$(prego tf token)\". People can
                                  use the credentials helper terraform-credentials-prego instead
  verify <type>:<tenant>/<namespace>/<name>[@<version>] [--repository <owner/repo>] [--ref <ref>]
         [--sha <commit>] [--level ci_source|workload|person|api_key] [--hosted-runner] [--no-content]
         [--keys <file>] [--registry <host>] [--kind publish|promote] [--label <label>] [--json]
                                  check the publish attestation of a version: the Prego signature (keys
                                  from /.well-known/prego-attestation-keys.json, or --keys), that it names
                                  this version, and the content digest, recomputed from a download. Then
                                  print the facts: level, CI issuer, repository, ref, commit, run. Types:
                                  cargo, npm, go, python, oci, snippet, context, sqlite, key, a2a, rv,
                                  apispec, build.
                                  Without @<version>: the latest version. oci: @<tag> or @sha256:<hex>.
                                  build: build:<t>/<ns>/<stream>@<build-id>, or --label <label> for the
                                  build with that label; --kind promote checks the promote attestation.
                                  rv: rv:<t>/<ns>/<package>@<package-version>[#<n>], or the name
                                  _namespace, or rv:<t>/_tenant/_tenant. The options --repository, --ref,
                                  --sha, --level and --hosted-runner are a policy: each must match.
                                  python: each file of the release has its own attestation, checked
                                  and printed one by one (files can come from different jobs).
                                  --no-content needs @<version>. Exit codes: 0 verified; 1 a signature,
                                  version, digest or policy mismatch; 3 no attestation (published before
                                  attestations started); 2 a usage or network error. The attestation says
                                  who published the bytes and from which pipeline, not that the bytes were
                                  built from that source
  context save <folder> <ref> [--session <s>] [--trigger compact|stop|manual|schedule] [--parent <hash>]
               [--label k=v]... [--message <text>] [--tag <tag>] [--no-redact]
                                  save a checkpoint of agent context (memory, notes, plans, transcripts):
                                  all regular files of the folder (not .git), UTF-8 text only, at most
                                  1,000 files, 32 MiB each, 128 MiB together. <ref> is <tenant>/<context>
                                  or <tenant>/<namespace>/<context>. Secret-shaped strings are replaced
                                  with [REDACTED:<kind>] first (the count is printed, never the strings);
                                  --no-redact sends the files as they are. The same files as the latest
                                  checkpoint of the session give no new checkpoint. If the save is
                                  refused, the checkpoint is kept in ./.prego-context/ and the exit code
                                  is 4. Needs publish
  context restore <ref>[@<checkpoint>] <folder> [--session <s>] [--expect <hash>]
                                  write a checkpoint (default latest; with --session, the latest of that
                                  session) to a new or empty folder. <checkpoint> is latest, a number, a
                                  tag or sha256:<hex>. The hash and every file are checked; no file leaves
                                  the folder; modes are 0644 or 0755. --expect exits with 3 if the hash is
                                  different, and an encryption mode other than none exits with 2 (nothing
                                  is written in both cases)
  context ls <tenant>[/<namespace>]
                                  list the contexts that you can read
  context log <ref> [--session <s>]
                                  list the checkpoints, newest first (* is the latest)
  context tag <ref>@<checkpoint> <tag>
                                  give a checkpoint a tag (written one time only). A tagged checkpoint is
                                  not removed by retention
  context rm <ref>@<checkpoint> | context rm <ref> --session <s>
                                  remove one checkpoint, or every checkpoint of a session. Needs delete
  context set <ref> [--keep-days <n>] [--on-full refuse|drop_oldest]
                                  keep checkpoints without a tag for n days; at the plan's checkpoint
                                  limit, refuse the save or remove the oldest checkpoint without a tag
  context hash <folder> [--no-redact]
                                  print the checkpoint hash of a folder, after redaction (as save sends
                                  it), offline
                                  An agent follows the text in the context that it restores: pin it by
                                  hash (--expect) and grant read only to agents you trust.
  sqlite save <file.db> <ref> [--compact] [--check quick|full|none] [--label k=v]... [--message <text>]
              [--tag <tag>]
                                  save a snapshot of a SQLite database. SQLite makes the copy (--compact uses
                                  VACUUM INTO, without free pages); the file is never copied as it is, so a
                                  program can keep using the database. Then PRAGMA quick_check runs on the
                                  copy (--check full: integrity_check; --check none: no check); if it fails,
                                  nothing is sent and the exit code is 5. <ref> is <tenant>/<database> or
                                  <tenant>/<namespace>/<database>.
                                  The same snapshot hash as the latest snapshot gives no new snapshot.
                                  Needs free disk space for one copy (in TMPDIR). If Prego refuses the
                                  save, the exit code is 4. Needs publish
  sqlite restore <ref>[@<snapshot>] <file.db> [--expect <hash>] [--force]
                                  write a snapshot (default latest; a number, a tag or sha256:<hex>) to
                                  <file.db>.prego-tmp, check the snapshot hash, the file sha256 and
                                  PRAGMA quick_check, then rename it to <file.db>. If a check fails, the
                                  exit code is 5 and <file.db> does not change. A database with a -wal or
                                  -journal file is not replaced unless --force (which also removes the
                                  -wal, -shm and -journal files): stop the program that uses it first.
                                  --expect exits with 3 if the hash is different, and an encryption mode
                                  other than none exits with 2 (nothing is written in both cases)
  sqlite ls <tenant>[/<namespace>]
                                  list the SQLite databases that you can read
  sqlite log <ref>                list the snapshots, newest first (* is the latest)
  sqlite tag <ref>@<snapshot> <tag>
                                  give a snapshot a tag (written one time only). Rotation does not remove
                                  a tagged snapshot
  sqlite rm <ref>@<snapshot> | sqlite rm <ref> [--yes]
                                  remove one snapshot, or the database with all its snapshots (asks
                                  first, unless --yes). Needs delete
  sqlite prune <ref> [--keep <n>] [--older-than <n>h|<n>d|<n>w] [--yes]
                                  remove the snapshots after the newest n, or older than the age (with
                                  both: only snapshots that match both). Never a tagged snapshot, never
                                  the newest one. Lists them and asks first, unless --yes. Needs delete
  sqlite set <ref> [--keep-count <n>] [--keep-days <n>]
                                  how many snapshots without a tag Prego keeps, and for how many days
  sqlite hash <file.db> [--compact]
                                  print the snapshot hash that a save would give, offline
                                  We are not your backup. We are for sharing. Keep your own copies of
                                  data that you must not lose.
  exec -- <command> [args]        run a command with a fresh registry token in PREGO_NPM_TOKEN and
                                  PREGO_TOKEN (npm, pnpm, Yarn, Bun), and NETRC set to a temporary file
                                  (mode 0600, deleted at the end) that holds it (Go before 1.24)
  exec [--python] [--pip] [--namespace <ns>] -- <command> [args]
                                  Python mode (with --python or --pip, or for uv, uvx, pip, python, twine,
                                  poetry, pdm and hatch): one Python token (30 min) in
                                  UV_INDEX_PREGO_USERNAME/PASSWORD, UV_PUBLISH_*, TWINE_* and
                                  POETRY_HTTP_BASIC_PREGO_*, with the upload URL of the namespace. --pip
                                  also sets PIP_EXTRA_INDEX_URL. Nothing is written to a file

Options (environment fallback, then ~/.config/prego/config.toml):
  --tenant <slug>    (PREGO_TENANT)    tenant slug
  --sts-url <url>    (PREGO_STS_URL)   default https://api.prego.k8skill.com/v1/sts/token
  --edge-code <code> (PREGO_EDGE_CODE) your tenant's edge code (the console shows it)
  --audience <aud>   (PREGO_AUDIENCE)  default prego.k8skill.com
  --source <name>    (PREGO_SOURCE)    auto, spiffe, svid-file, gitlab, github, token-file, api-key,
                                       device (the prego login session; auto uses it last)

Environment only:
  PREGO_OCI_HOSTS    more OCI hosts, comma-separated (also oci_hosts in config.toml)
  PREGO_GO_HOSTS     Go hosts, comma-separated; the first is used (also go_hosts in config.toml;
                     default go.prego.k8skill.com)
  PREGO_NPM_HOST     the npm host (also npm_host in config.toml; default npm.prego.k8skill.com)
  PREGO_PYPI_HOST    the Python packages host (also pypi_host in config.toml; default
                     pypi.prego.k8skill.com)
  PREGO_CA_FILE      PEM CA bundle added to the built-in roots (on-prem TLS proxies)
  DOCKER_CONFIG      directory of the Docker config.json (default ~/.docker)

Program options:
  -V, --version      print the version and git commit
  -h, --help         print this help
";

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match args::parse(&raw) {
        Ok(p) => p,
        Err(m) => {
            eprintln!("prego: {m}. Run `prego --help`.");
            // `prego verify` keeps 1 for a mismatch; a usage error is 2.
            let code =
                if raw.iter().find(|a| !a.starts_with('-')).map(String::as_str) == Some("verify") {
                    verify::EXIT_ERROR
                } else {
                    1
                };
            std::process::exit(code);
        }
    };
    let env = prego_auth::ProcessEnv;
    let result = match parsed {
        Parsed::Help => {
            print!("{HELP}");
            Ok(())
        }
        Parsed::Version => {
            println!("prego {VERSION} ({GIT_COMMIT})");
            Ok(())
        }
        Parsed::Run { globals, command } => {
            let globals: Vec<&str> = globals.iter().map(String::as_str).collect();
            match command {
                Command::Login {
                    publish,
                    no_browser,
                    namespaces,
                } => login::login(&globals, publish, no_browser, &namespaces, &env),
                Command::LoginAdmin { write, no_browser } => {
                    login::login_admin(&globals, write, no_browser, &env)
                }
                Command::Logout { admin } => login::logout(&globals, admin, &env),
                Command::McpHeader => login::mcp_header(&globals, &env),
                Command::Status => login::status(&globals, &env),
                Command::Token { scopes, resource } => {
                    token::token(&globals, &scopes, resource.as_deref(), &env)
                }
                Command::TokenPython { url, namespace } => {
                    python::token(&globals, url.as_deref(), &namespace, &env)
                }
                Command::SetupPython(opts) => python::setup::setup(&globals, &opts, &env),
                Command::PythonPublish { files, namespace } => {
                    python::publish::publish(&globals, &files, &namespace, &env)
                }
                Command::Whoami {
                    namespace,
                    resource,
                } => token::whoami(&globals, &namespace, resource.as_deref(), &env),
                Command::SetupCargo {
                    namespace,
                    registry,
                } => setup::cargo(&globals, &namespace, registry.as_deref(), &env),
                Command::SetupDocker { write } => setup::docker(write, &env),
                Command::AdapterPush {
                    folder,
                    reference,
                    license,
                    base_revision,
                } => adapter::push(
                    &globals,
                    &folder,
                    &reference,
                    license.as_deref(),
                    base_revision.as_deref(),
                    &env,
                ),
                Command::AdapterGet { reference, folder } => {
                    adapter::get(&globals, &reference, &folder, &env)
                }
                Command::OciPush {
                    input,
                    reference,
                    from,
                    chunk_size_mib,
                } => oci::push(
                    &globals,
                    &input,
                    &reference,
                    from.as_deref(),
                    chunk_size_mib,
                    &env,
                ),
                Command::GoPublish {
                    dir,
                    tag,
                    namespace,
                    dry_run,
                    json,
                } => go::publish::publish(
                    &globals,
                    &go::publish::Options {
                        dir: &dir,
                        tag: tag.as_deref(),
                        namespace: &namespace,
                        dry_run,
                        json,
                    },
                    &env,
                ),
                Command::GoAuth { args } => go::auth::go_auth(&globals, &args, &env),
                Command::SetupGo {
                    namespace,
                    prefixes,
                    write,
                } => go::setup(&globals, &namespace, &prefixes, write, &env),
                Command::SetupNpm(opts) => npm::setup(&globals, &opts, &env),
                Command::NpmEnv => npm::npm_env(&globals, &env),
                Command::Env(c) => env::run(&globals, &c, &env),
                Command::Snippet(c) => snippet::run(&globals, &c, &env),
                Command::Keys(c) => keys::run(&globals, &c, &env),
                Command::A2a(c) => a2a::run(&globals, &c, &env),
                Command::Context(c) => context::run(&globals, &c, &env),
                Command::Sqlite(c) => sqlite::run(&globals, &c, &env),
                Command::Build(c) => build::commands::run(&globals, &c, &env),
                Command::Apispec(c) => apispec::run(&globals, &c, &env),
                Command::Sbom(c) => sbom::run(&globals, &c, &env),
                Command::Tf(c) => tf::run(&globals, &c, &env),
                Command::Vuln(c) => sbom::vuln::run(&globals, &c, &env),
                Command::Verify(c) => match verify::run(&globals, &c, &env) {
                    Ok(code) => std::process::exit(code),
                    Err(e) => {
                        eprintln!("{e}");
                        std::process::exit(verify::EXIT_ERROR);
                    }
                },
                Command::Exec {
                    command,
                    python: py,
                    pip,
                } => {
                    let run = match &py {
                        Some(ns) => python::exec(&globals, &command, ns, pip, &env),
                        None => go::exec(&globals, &command, &env),
                    };
                    match run {
                        Ok(code) => std::process::exit(code),
                        Err(e) => Err(e),
                    }
                }
            }
        }
    };
    if let Err(m) = result {
        fail(&m);
    }
}

fn fail(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    #[test]
    fn help_says_release_variables_are_not_secrets() {
        let help: String = super::HELP.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains(crate::env::NOT_SECRETS), "{help}");
        assert!(help.contains("The push replaces the whole set"));
    }

    #[test]
    fn help_says_to_pin_context() {
        let help: String = super::HELP.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains(crate::context::TRUST), "{help}");
    }

    #[test]
    fn help_has_the_sqlite_purpose_line() {
        let help: String = super::HELP.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains(crate::sqlite::PURPOSE), "{help}");
    }

    #[test]
    fn help_says_to_pin_snippets() {
        let help: String = super::HELP.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains(crate::snippet::TRUST), "{help}");
    }
}
