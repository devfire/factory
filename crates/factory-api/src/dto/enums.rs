//! Closed string sets on the wire. Each `From` impl matches the domain enum
//! exhaustively, so a new domain variant cannot be left out of the schema.

use factory_core::identity::TenantRole;
use factory_core::mcp::{McpAuthMode, McpAuthStatus, McpTransport};
use factory_core::model::{
    ApprovalStatus, AttemptErrorKind, AttemptStatus, IdempotencyPolicy, TaskStatus,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

macro_rules! wire_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $str:tt),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
        pub enum $name {
            $(#[serde(rename = $str)] $variant,)+
        }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The wire spelling.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $str,)+
                }
            }
        }

        impl std::str::FromStr for $name {
            type Err = String;

            fn from_str(raw: &str) -> Result<Self, Self::Err> {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|v| v.as_str() == raw)
                    .ok_or_else(|| {
                        let expected: Vec<_> = Self::ALL.iter().map(|v| v.as_str()).collect();
                        format!("expected one of: {}", expected.join(", "))
                    })
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.pad(self.as_str())
            }
        }
    };
    ($(#[$meta:meta])* $name:ident from $domain:ident { $($variant:ident => $str:tt),+ $(,)? }) => {
        wire_enum!($(#[$meta])* $name { $($variant => $str),+ });

        impl From<$domain> for $name {
            fn from(value: $domain) -> Self {
                match value {
                    $($domain::$variant => Self::$variant,)+
                }
            }
        }

        impl From<$name> for $domain {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => Self::$variant,)+
                }
            }
        }
    };
}

wire_enum!(
    /// Lifecycle state of a task.
    TaskStatusDto from TaskStatus {
        Blocked => "blocked",
        Ready => "ready",
        Running => "running",
        WaitingApproval => "waiting_approval",
        Succeeded => "succeeded",
        Failed => "failed",
        RetryScheduled => "retry_scheduled",
        OutcomeUnknown => "outcome_unknown",
        Cancelled => "cancelled",
    }
);

wire_enum!(
    /// Whether a task may be repeated after a worker crash.
    IdempotencyPolicyDto from IdempotencyPolicy {
        SafeToRepeat => "safe_to_repeat",
        RequiresReconciliation => "requires_reconciliation",
    }
);

wire_enum!(
    /// State of a plan approval.
    ApprovalStatusDto from ApprovalStatus {
        Pending => "pending",
        Approved => "approved",
        Rejected => "rejected",
        TimedOut => "timed_out",
        Cancelled => "cancelled",
    }
);

wire_enum!(
    /// A member's role in a tenant.
    TenantRoleDto from TenantRole {
        Owner => "owner",
        Admin => "admin",
        Member => "member",
    }
);

wire_enum!(
    /// Remote MCP transport.
    McpTransportDto from McpTransport {
        Http => "http",
        Sse => "sse",
    }
);

wire_enum!(
    /// How Factory authenticates to an MCP server.
    McpAuthModeDto from McpAuthMode {
        None => "none",
        OAuth2 => "oauth2",
    }
);

wire_enum!(
    /// Where an MCP server's authorization stands.
    McpAuthStatusDto from McpAuthStatus {
        NotRequired => "not_required",
        PendingAuth => "pending_auth",
        Connected => "connected",
        Expired => "expired",
        RefreshFailed => "refresh_failed",
    }
);

wire_enum!(
    /// Durable execution status of a single task attempt.
    AttemptStatusDto from AttemptStatus {
        Running => "running",
        Completed => "completed",
        Failed => "failed",
        LeaseExpired => "lease_expired",
        Cancelled => "cancelled",
    }
);

wire_enum!(
    /// Classification of why a task attempt failed before or during execution.
    AttemptErrorKindDto from AttemptErrorKind {
        BudgetExceeded => "BudgetExceeded",
        PrepareFailed => "PrepareFailed",
        HarnessError => "HarnessError",
    }
);

wire_enum!(
    /// Outcome of a health probe.
    HealthStatusDto {
        Ok => "ok",
        Ready => "ready",
    }
);
