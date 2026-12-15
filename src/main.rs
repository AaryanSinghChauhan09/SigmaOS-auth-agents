#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-auth-agents — PolicyKit action/authorization inspection.
//!
//! usage: sigmaos-auth-agents <command>
//!   actions                     list registered action ids
//!   info <action-id>            verbose action info
//!   check <action-id> [pid]     is this process authorized?
//!   temp                       list temporary authorizations
//!   revoke-temp                revoke all temp authorizations
//!   rules                      list polkit rules files

use std::process::ExitCode;

use auth_agents::AuthAgents;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-auth-agents: {msg}");
    ExitCode::FAILURE
}

const USAGE: &str = "usage: sigmaos-auth-agents <command>\n\
         \n\
         commands:\n\
         \x20 actions\n\
         \x20 info <action-id>\n\
         \x20 check <action-id> [pid]\n\
         \x20 temp\n\
         \x20 revoke-temp\n\
         \x20 rules";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn help() -> ! {
    println!("{USAGE}");
    std::process::exit(0);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        help();
    }
    let agents = AuthAgents::new();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage()
    };
    let rest = &args[1..];

    match cmd {
        "actions" => match agents.actions() {
            Ok(ids) => {
                for id in ids {
                    println!("{id}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        "info" => {
            let Some(id) = rest.first() else { usage() };
            match agents.action_info(id) {
                Ok(a) => {
                    println!("Id: {}", a.id);
                    if !a.description.is_empty() {
                        println!("Description: {}", a.description);
                    }
                    if !a.message.is_empty() {
                        println!("Message: {}", a.message);
                    }
                    if !a.vendor.is_empty() {
                        println!("Vendor: {}", a.vendor);
                    }
                    if !a.icon.is_empty() {
                        println!("Icon: {}", a.icon);
                    }
                    println!("Implicit any: {}", a.defaults.any);
                    println!("Implicit inactive: {}", a.defaults.inactive);
                    println!("Implicit active: {}", a.defaults.active);
                    for (k, v) in &a.annotations {
                        println!("Annotation: {k} -> {v}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "check" => {
            let Some(id) = rest.first() else { usage() };
            let pid = rest.get(1).and_then(|s| s.parse::<u32>().ok());
            match agents.check(id, pid) {
                Ok(true) => {
                    println!("authorized");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    println!("not authorized");
                    ExitCode::from(1)
                }
                Err(e) => fail(e),
            }
        }
        "temp" => match agents.temp_authorizations() {
            Ok(t) => {
                print!("{t}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        "revoke-temp" => match agents.revoke_temp() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(e),
        },
        "rules" => {
            for f in agents.rules_files() {
                println!("{}\t{}\t{}", f.kind, f.size, f.path.display());
            }
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}
