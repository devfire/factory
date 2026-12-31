//! Control-plane client commands: the CLI session, run submission and
//! lifecycle, and the workflow and key tooling.

mod base_commit;
mod lifecycle;
mod offline;
mod session;
mod submit;

pub(crate) use lifecycle::{cmd_cancel_run, cmd_decide_approval, cmd_events, cmd_plan, cmd_status};
pub(crate) use offline::{cmd_secret_keygen, cmd_validate};
pub(crate) use session::{cmd_logout, cmd_tenant_use, cmd_whoami};
pub(crate) use submit::{RunCmdArgs, cmd_run};
