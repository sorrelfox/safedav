//! Kernel-level self-confinement with Landlock.
//!
//! After this runs, the process (and every thread it creates later) can only
//! touch files beneath the WebDAV root, cannot execute any file at all, cannot
//! bind or connect new TCP sockets, cannot signal other processes and cannot
//! connect to abstract UNIX sockets. This holds even if a bug in this program
//! or one of its libraries were exploited.
//!
//! Must be called before the async runtime starts its worker threads: Landlock
//! restrictions apply to the calling thread and the threads it creates afterwards.

use std::path::Path;

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
};

pub fn restrict_to(root: &Path, required: bool) -> Result<(), String> {
    let abi = ABI::V6;
    let fs_all = AccessFs::from_all(abi);
    // Full read/write/create/delete access beneath the root, but no execution.
    let allowed = fs_all & !AccessFs::Execute;

    let status = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(fs_all)
        .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
        .and_then(|r| r.scope(Scope::from_all(abi)))
        .and_then(|r| r.create())
        .and_then(|r| r.add_rules(path_beneath_rules([root], allowed)))
        .and_then(|r| r.restrict_self())
        .map_err(|e| format!("landlock: {e}"))?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => {
            tracing::info!(
                "landlock: fully enforced (filesystem confined to root, no exec, no new sockets)"
            )
        }
        RulesetStatus::PartiallyEnforced => tracing::info!(
            "landlock: partially enforced (older kernel; filesystem confinement is active)"
        ),
        RulesetStatus::NotEnforced => {
            if required {
                return Err(
                    "landlock is not supported by this kernel but server.require_landlock = true"
                        .into(),
                );
            }
            tracing::warn!(
                "landlock: NOT enforced (kernel without Landlock); relying on cap-std and systemd confinement"
            )
        }
    }
    Ok(())
}
