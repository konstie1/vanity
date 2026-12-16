//! Process settings applied before any key exists: no core dumps, lowest CPU priority.
//! Threads started afterwards inherit the priority. Any failure stops the program.

use rustix::process::{
    DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setpriority_process, setrlimit,
};

use crate::error::MinerError;

pub const NICENESS: i32 = 19;

pub fn harden() -> Result<(), MinerError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|_| MinerError::Hardening("PR_SET_DUMPABLE"))?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| MinerError::Hardening("RLIMIT_CORE"))?;
    setpriority_process(None, NICENESS).map_err(|_| MinerError::Hardening("nice"))?;
    Ok(())
}
