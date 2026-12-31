//! The credentials helper protocol of OpenTofu and Terraform.
//!
//! The tool runs `terraform-credentials-prego [args] get <host>` and reads one JSON object on stdout:
//! `{"token": "..."}`, or `{}` when the helper has no credentials for the host. `store <host>` (from `login`) and
//! `forget <host>` (from `logout`) are refused: Prego keeps no long-lived token in the tool.

use prego_auth::{Config, Env, FileConfig, TokenClient};

use crate::cache;

/// The production module host and the staging host.
pub const HOSTS: [&str; 2] = ["tf.prego.k8skill.com", "tf-staging.prego.k8skill.com"];

/// At most this many bytes on stdin (`store` sends the credentials object).
pub const MAX_INPUT_BYTES: usize = 64 * 1024;

pub const REFUSED: &str =
    "terraform-credentials-prego does not store or forget credentials: it gets a short Prego token for each run. \
     Sign in with `prego login`, or set PREGO_API_KEY; manage identities and keys in the Prego console \
     (https://app.prego.k8skill.com)";

#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

impl Outcome {
    fn ok(stdout: String) -> Self {
        Outcome {
            stdout,
            stderr: String::new(),
            code: 0,
        }
    }

    fn fail(stderr: String) -> Self {
        Outcome {
            stdout: String::new(),
            stderr,
            code: 1,
        }
    }
}

/// The hosts that the helper answers for: the Prego hosts and `PREGO_TF_HOSTS` (comma-separated). Lowercase,
/// without a port unless one is given.
pub fn hosts(env: &dyn Env) -> Vec<String> {
    let mut out: Vec<String> = HOSTS.iter().map(|h| h.to_string()).collect();
    if let Some(more) = env.var("PREGO_TF_HOSTS") {
        for h in more.split(',') {
            let h = h.trim().to_ascii_lowercase();
            if !h.is_empty() && !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// Runs one request. `args` are the arguments after the program name: options, then the action and the host.
pub fn run(args: &[&str], env: &dyn Env, client: &TokenClient, now: i64) -> Outcome {
    let Some((host, rest)) = args.split_last() else {
        return Outcome::fail(
            "usage: terraform-credentials-prego [options] get|store|forget <host>".into(),
        );
    };
    let Some((action, flags)) = rest.split_last() else {
        return Outcome::fail(
            "usage: terraform-credentials-prego [options] get|store|forget <host>".into(),
        );
    };
    match *action {
        "get" => get(host, flags, env, client, now),
        "store" | "forget" => Outcome::fail(REFUSED.into()),
        other => Outcome::fail(format!(
            "terraform-credentials-prego: unknown action `{other}` (get, store or forget)"
        )),
    }
}

fn get(host: &str, flags: &[&str], env: &dyn Env, client: &TokenClient, now: i64) -> Outcome {
    let host = host.to_ascii_lowercase();
    if !hosts(env).contains(&host) {
        // Not a Prego host: no credentials here, so the tool uses its other credentials.
        return Outcome::ok("{}\n".into());
    }
    let file = match FileConfig::load(env) {
        Ok(f) => f,
        Err(e) => return Outcome::fail(format!("terraform-credentials-prego: {e}")),
    };
    let config = match Config::from_parts(flags, env, &file) {
        Ok(c) => c,
        Err(e) => return Outcome::fail(format!("terraform-credentials-prego: {e}")),
    };
    let key = cache::key(&host, &config, env);
    let dir = cache::dir(env);
    if let Some(d) = &dir {
        if let Some(token) = cache::load(d, &key, now) {
            return Outcome::ok(answer(&token));
        }
    }
    let resource = format!("https://{host}/");
    match client.registry_token_for(&config, env, Some(&resource)) {
        Ok(t) => {
            if let Some(d) = &dir {
                // A token that cannot be cached is only a lost cache entry.
                let _ = cache::save(d, &key, t.token.expose(), t.fresh_until());
            }
            Outcome::ok(answer(t.token.expose()))
        }
        Err(e) => Outcome::fail(format!("terraform-credentials-prego: {e}")),
    }
}

fn answer(token: &str) -> String {
    format!("{}\n", serde_json::json!({ "token": token }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use prego_auth::MapEnv;

    fn client() -> TokenClient {
        TokenClient::new("test")
    }

    #[test]
    fn other_hosts_get_an_empty_object() {
        let env = MapEnv::new();
        let r = run(&["get", "registry.terraform.io"], &env, &client(), 1_000);
        assert_eq!(r, Outcome::ok("{}\n".into()));
    }

    #[test]
    fn store_and_forget_are_refused() {
        let env = MapEnv::new();
        for a in ["store", "forget"] {
            let r = run(&[a, "tf.prego.k8skill.com"], &env, &client(), 1_000);
            assert_eq!(r.code, 1);
            assert!(r.stderr.contains("prego login"), "{}", r.stderr);
            assert!(r.stdout.is_empty());
        }
        assert_eq!(run(&["list", "h"], &env, &client(), 1).code, 1);
        assert_eq!(run(&["get"], &env, &client(), 1).code, 1);
    }

    #[test]
    fn more_hosts_from_the_environment() {
        let env = MapEnv::new().with("PREGO_TF_HOSTS", " TF.Example.Test ,127.0.0.1:8080,");
        assert_eq!(
            hosts(&env),
            [
                "tf.prego.k8skill.com",
                "tf-staging.prego.k8skill.com",
                "tf.example.test",
                "127.0.0.1:8080"
            ]
        );
    }
}
