//! `terraform-credentials-prego`: a credentials helper for OpenTofu and Terraform with the Prego module registry.
//!
//! The tool runs `terraform-credentials-prego [args] get <host>`. See [`helper`].

#![forbid(unsafe_code)]

mod cache;
mod helper;

use std::io::{Read, Write};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const GIT_COMMIT: &str = env!("PREGO_GIT_COMMIT");

const HELP: &str = "\
terraform-credentials-prego: credentials helper for OpenTofu and Terraform with Prego by KatSkill.

OpenTofu or Terraform runs this program. Put it in the plugins folder (~/.terraform.d/plugins/ on Linux
and macOS, %APPDATA%\\terraform.d\\plugins on Windows) or keep it on PATH and link it there, and add to
the CLI configuration (~/.tofurc or ~/.terraformrc):

  credentials_helper \"prego\" {
    args = [\"--tenant\", \"acme\"]
  }

Then `tofu init` and `terraform init` get a short Prego token for tf.prego.k8skill.com.

Usage: terraform-credentials-prego [options] <get|store|forget> <host>

  get      prints {\"token\": \"...\"} for a Prego module host, and {} for any other host, so the tool
           uses its other credentials there.
  store    refused (from `login`): sign in with `prego login`, or set PREGO_API_KEY.
  forget   refused (from `logout`).

Options (environment fallback, then ~/.config/prego/config.toml):
  --tenant <slug>    (PREGO_TENANT)    your tenant slug, required
  --sts-url <url>    (PREGO_STS_URL)   default https://api.prego.k8skill.com/v1/sts/token
  --edge-code <code> (PREGO_EDGE_CODE) your tenant's edge code (the console shows it)
  --audience <aud>   (PREGO_AUDIENCE)  default prego.k8skill.com
  --source <name>    (PREGO_SOURCE)    auto, spiffe, svid-file, gitlab, github, token-file, api-key,
                                       device (the prego login session; auto uses it last)

Environment only:
  PREGO_TF_HOSTS     more module hosts, comma-separated
  PREGO_CA_FILE      PEM CA bundle added to the built-in roots (on-prem TLS proxies)
  XDG_RUNTIME_DIR    the token is cached in $XDG_RUNTIME_DIR/prego/ (0600) until shortly before it
                     expires. Without it, nothing is written to disk.

In CI, set TF_TOKEN_tf_prego_k8skill_com=\"$(prego tf token)\" instead.

Program options:
  -V, --version      print the version and git commit
  -h, --help         print this help
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("-V" | "--version" | "version") => {
            println!("terraform-credentials-prego {VERSION} ({GIT_COMMIT})");
            return;
        }
        Some("-h" | "--help") => {
            print!("{HELP}");
            return;
        }
        None => {
            eprint!("{HELP}");
            std::process::exit(1);
        }
        _ => {}
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // `store` sends the credentials on stdin; read and drop them, so the tool does not see a broken pipe.
    if args.len() >= 2 && args[args.len() - 2] == "store" {
        let mut sink = Vec::new();
        let _ = std::io::stdin()
            .take(helper::MAX_INPUT_BYTES as u64)
            .read_to_end(&mut sink);
    }
    let client = prego_auth::TokenClient::new(concat!(
        "terraform-credentials-prego/",
        env!("CARGO_PKG_VERSION")
    ));
    let outcome = helper::run(
        &args,
        &prego_auth::ProcessEnv,
        &client,
        prego_auth::now_unix(),
    );
    let _ = std::io::stdout()
        .lock()
        .write_all(outcome.stdout.as_bytes());
    if !outcome.stderr.is_empty() {
        eprintln!("{}", outcome.stderr);
    }
    std::process::exit(outcome.code);
}
