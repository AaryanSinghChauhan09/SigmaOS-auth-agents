#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-auth-agents: PolicyKit authentication-agent management.
//!
//! Real implementation over `pkaction` and `pkcheck`
//! (`SIGMAOS_PKACTION`, `SIGMAOS_PKCHECK` overridable): enumerate
//! registered actions with their implicit authorization defaults,
//! check whether the current process/session is authorized for an
//! action, list and revoke temporary authorizations, and inventory
//! polkit rules files (.rules/.pkla under rules.d dirs).
//! Fail-fast on backend errors — authorization is never assumed.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug)]
pub enum AuthError {
    BackendNotFound(&'static str),
    BackendFailed { tool: &'static str, stderr: String },
    Parse(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BackendNotFound(t) => write!(f, "{t} not found"),
            Self::BackendFailed { tool, stderr } => {
                write!(f, "{tool} failed: {}", stderr.trim())
            }
            Self::Parse(m) => write!(f, "polkit output parse error: {m}"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Implicit authorization defaults for one action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionDefaults {
    pub any: String,
    pub inactive: String,
    pub active: String,
}

/// A registered PolicyKit action.
#[derive(Debug, Clone, Default)]
pub struct PolicyAction {
    pub id: String,
    pub description: String,
    pub message: String,
    pub vendor: String,
    pub vendor_url: String,
    pub icon: String,
    pub defaults: ActionDefaults,
    /// Annotations like exec.path / exec.allow_gui.
    pub annotations: BTreeMap<String, String>,
}

/// A polkit rules file on disk.
#[derive(Debug, Clone)]
pub struct RulesFile {
    pub path: PathBuf,
    /// "rules" (JS) or "pkla" (local authority).
    pub kind: String,
    pub size: u64,
}

/// Authentication-agent backend.
pub struct AuthAgents {
    pkaction: PathBuf,
    pkcheck: PathBuf,
}

impl AuthAgents {
    /// Env-overridable: SIGMAOS_PKACTION, SIGMAOS_PKCHECK.
    pub fn new() -> Self {
        Self {
            pkaction: bin("SIGMAOS_PKACTION", "pkaction"),
            pkcheck: bin("SIGMAOS_PKCHECK", "pkcheck"),
        }
    }

    fn run(&self, tool: &'static str, bin: &Path, args: &[&str]) -> Result<String, AuthError> {
        let out = Command::new(bin)
            .args(args)
            .output()
            .map_err(|_| AuthError::BackendNotFound(tool))?;
        if !out.status.success() {
            return Err(AuthError::BackendFailed {
                tool,
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// All registered action ids: `pkaction`.
    pub fn actions(&self) -> Result<Vec<String>, AuthError> {
        let out = self.run("pkaction", &self.pkaction, &[])?;
        Ok(out
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect())
    }

    /// Verbose info for one action: `pkaction --action-id <id> --verbose`.
    pub fn action_info(&self, id: &str) -> Result<PolicyAction, AuthError> {
        let out = self.run(
            "pkaction",
            &self.pkaction,
            &["--action-id", id, "--verbose"],
        )?;
        parse_action_verbose(id, &out)
    }

    /// Check authorization for an action in this process context:
    /// `pkcheck --action-id <id> --process <pid>` (defaults to self).
    /// Returns Ok(true) authorized, Ok(false) not authorized, Err on
    /// backend failure.
    pub fn check(&self, action_id: &str, pid: Option<u32>) -> Result<bool, AuthError> {
        let pid = pid.unwrap_or_else(std::process::id);
        let out = Command::new(&self.pkcheck)
            .args(["--action-id", action_id, "--process", &pid.to_string()])
            .output()
            .map_err(|_| AuthError::BackendNotFound("pkcheck"))?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            Some(2) | Some(3) | Some(4) => Ok(false), // not authorized variants
            _ => Err(AuthError::BackendFailed {
                tool: "pkcheck",
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }),
        }
    }

    /// List temporary authorizations: `pkcheck --list-temp`.
    pub fn temp_authorizations(&self) -> Result<String, AuthError> {
        self.run("pkcheck", &self.pkcheck, &["--list-temp"])
    }

    /// Revoke all temporary authorizations for this session.
    pub fn revoke_temp(&self) -> Result<(), AuthError> {
        self.run("pkcheck", &self.pkcheck, &["--revoke-temp"])
            .map(|_| ())
    }

    /// Inventory polkit rules files under the standard dirs.
    pub fn rules_files(&self) -> Vec<RulesFile> {
        let mut files = Vec::new();
        for dir in [
            "/etc/polkit-1/rules.d",
            "/usr/share/polkit-1/rules.d",
            "/etc/polkit-1/localauthority",
            "/var/lib/polkit-1/localauthority",
        ] {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for e in entries.flatten() {
                let p = e.path();
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                let kind = if name.ends_with(".rules") {
                    "rules"
                } else if name.ends_with(".pkla") {
                    "pkla"
                } else {
                    continue;
                };
                let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                files.push(RulesFile {
                    path: p,
                    kind: kind.to_string(),
                    size,
                });
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        files
    }
}

impl Default for AuthAgents {
    fn default() -> Self {
        Self::new()
    }
}

fn bin(env: &str, default: &str) -> PathBuf {
    std::env::var_os(env)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

/// Parse `pkaction --verbose` output for one action.
///
/// Real shape:
/// ```text
/// com.example.action:
///   description:       Does a thing
///   message:           Authentication is required
///   vendor:            Example
///   vendor_url:        https://example.com/
///   icon:              system-software-package-manager
///   implicit any:      auth_admin_keep
///   implicit inactive: auth_admin_keep
///   implicit active:   yes
///   annotation:        org.freedesktop.policykit.exec.path -> /usr/bin/x
/// ```
pub fn parse_action_verbose(id: &str, text: &str) -> Result<PolicyAction, AuthError> {
    let mut a = PolicyAction {
        id: id.to_string(),
        ..Default::default()
    };
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.ends_with(':') && t.starts_with(id) {
            continue;
        }
        // "key:   value" or "annotation:  k -> v"
        if let Some(rest) = t.strip_prefix("annotation:") {
            if let Some((k, v)) = rest.trim().split_once("->") {
                a.annotations
                    .insert(k.trim().to_string(), v.trim().to_string());
            }
            continue;
        }
        let Some((k, v)) = t.split_once(':') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        match k {
            "description" => a.description = v.to_string(),
            "message" => a.message = v.to_string(),
            "vendor" => a.vendor = v.to_string(),
            "vendor_url" => a.vendor_url = v.to_string(),
            "icon" => a.icon = v.to_string(),
            "implicit any" => a.defaults.any = v.to_string(),
            "implicit inactive" => a.defaults.inactive = v.to_string(),
            "implicit active" => a.defaults.active = v.to_string(),
            _ => {}
        }
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_action_verbose() {
        let text = "com.example.action:\n  description:       Does a thing\n  message:           Auth needed\n  vendor:            Example\n  vendor_url:        https://example.com/\n  icon:              dialog-password\n  implicit any:      auth_admin_keep\n  implicit inactive: auth_admin_keep\n  implicit active:   yes\n  annotation:        org.freedesktop.policykit.exec.path -> /usr/bin/x\n  annotation:        org.freedesktop.policykit.exec.allow_gui -> true\n";
        let a = parse_action_verbose("com.example.action", text).unwrap();
        assert_eq!(a.description, "Does a thing");
        assert_eq!(a.defaults.any, "auth_admin_keep");
        assert_eq!(a.defaults.active, "yes");
        assert_eq!(
            a.annotations
                .get("org.freedesktop.policykit.exec.path")
                .unwrap(),
            "/usr/bin/x"
        );
        assert_eq!(
            a.annotations
                .get("org.freedesktop.policykit.exec.allow_gui")
                .unwrap(),
            "true"
        );
    }

    #[test]
    fn test_backend_missing() {
        std::env::set_var("SIGMAOS_PKACTION", "/nonexistent/pkaction");
        let a = AuthAgents::new();
        assert!(matches!(a.actions(), Err(AuthError::BackendNotFound(_))));
        std::env::remove_var("SIGMAOS_PKACTION");
    }

    #[test]
    fn test_rules_files_real() {
        let a = AuthAgents::new();
        // This host has polkit dirs; at minimum the call shouldn't panic.
        let files = a.rules_files();
        for f in &files {
            assert!(f.path.is_absolute());
            assert!(matches!(f.kind.as_str(), "rules" | "pkla"));
        }
    }
}
