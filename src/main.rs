//! sigma-audit — SigmaOS audit log CLI
#![forbid(unsafe_code)]
//! Tamper-evident append-only audit log backed by `sigmaos_audit_log`.
//! Events persist as JSON under `$XDG_STATE_HOME/sigmaos/audit-log.json`.

use sigmaos_audit_log::{AuditEvent, AuditLog, EventKind};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::exit;

fn state_path() -> PathBuf {
    let base = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let mut p = env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            p.push(".local/state");
            p
        });
    base.join("sigmaos/audit-log.json")
}

fn load() -> AuditLog {
    if let Ok(text) = fs::read_to_string(state_path()) {
        if let Ok(events) = serde_json::from_str::<Vec<AuditEvent>>(&text) {
            return AuditLog::restore(events);
        }
    }
    AuditLog::new()
}

fn save(log: &AuditLog) -> Result<(), String> {
    let path = state_path();
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(log.events()).map_err(|e| e.to_string())?;
    fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn parse_kind(s: &str) -> Result<EventKind, String> {
    match s.to_lowercase().as_str() {
        "package" | "packagechange" | "package-change" => Ok(EventKind::PackageChange),
        "generation" | "generationswitch" | "generation-switch" => Ok(EventKind::GenerationSwitch),
        "capability" | "capabilitypledge" | "capability-pledge" => Ok(EventKind::CapabilityPledge),
        "firewall" | "firewallchange" | "firewall-change" => Ok(EventKind::FirewallChange),
        "auth" => Ok(EventKind::Auth),
        "config" | "configchange" | "config-change" => Ok(EventKind::ConfigChange),
        "process" | "processlifecycle" | "process-lifecycle" => Ok(EventKind::ProcessLifecycle),
        other => Err(format!("invalid event kind '{other}'")),
    }
}

fn usage() -> ! {
    eprintln!("usage: sigma-audit <command> [args]");
    eprintln!("commands:");
    eprintln!("  append <kind> <actor> <description...>   append audit event");
    eprintln!("  list                                     list events");
    eprintln!("  verify                                   verify hash chain");
    eprintln!("  export                                   print events as JSON");
    eprintln!("  status                                   event count + state path");
    eprintln!("kinds: package, generation, capability, firewall, auth, config, process");
    exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let mut log = load();
    let result: Result<(), String> = (|| {
        match args[0].as_str() {
            "append" => {
                if args.len() < 4 {
                    return Err("usage: sigma-audit append <kind> <actor> <description...>".into());
                }
                let kind = parse_kind(&args[1])?;
                let actor = &args[2];
                let description = args[3..].join(" ");
                let seq = log
                    .append(kind, actor, &description)
                    .map_err(|e| e.to_string())?;
                save(&log)?;
                println!("appended event seq={seq}");
            }
            "list" => {
                for e in log.events() {
                    println!(
                        "seq={} kind={:?} actor={} desc={}",
                        e.sequence, e.kind, e.actor, e.description
                    );
                }
                if log.is_empty() {
                    println!("(empty)");
                }
            }
            "verify" => match log.verify_chain() {
                Ok(()) => println!("chain OK ({} events)", log.len()),
                Err(e) => return Err(format!("chain broken: {e}")),
            },
            "export" => {
                let text = serde_json::to_string_pretty(log.events()).map_err(|e| e.to_string())?;
                println!("{text}");
            }
            "status" => {
                println!("events: {}", log.len());
                println!(
                    "chain: {}",
                    if log.verify_chain().is_ok() {
                        "valid"
                    } else {
                        "BROKEN"
                    }
                );
                println!("state: {}", state_path().display());
            }
            other => return Err(format!("unknown command: {other}")),
        }
        Ok(())
    })();
    match result {
        Ok(()) => {}
        Err(e) => {
            eprintln!("sigma-audit: {e}");
            if e.starts_with("unknown command") {
                usage();
            }
            exit(1);
        }
    }
}
