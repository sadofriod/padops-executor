//! JSON-RPC message and protocol method types.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// The first protocol version error code.
pub const E_VERSION: i32 = -32010;
/// The policy denied error code.
pub const E_POLICY_DENIED: i32 = -32020;
/// The signature validation error code.
pub const E_SIG: i32 = -32021;
/// The approval timeout error code.
pub const E_APPROVAL_TIMEOUT: i32 = -32022;
/// A trace identifier conflicts with a prior script binding.
pub const E_TRACE_CONFLICT: i32 = -32023;
/// A trace identifier is not 32 lowercase hexadecimal characters.
pub const E_TRACE_INVALID: i32 = -32024;
/// The sandbox unavailable error code.
pub const E_SANDBOX_UNAVAILABLE: i32 = -32030;
/// The session not found error code.
pub const E_SESSION_NOT_FOUND: i32 = -32040;
/// The busy error code.
pub const E_BUSY: i32 = -32050;
/// The internal error code.
pub const E_INTERNAL: i32 = -32099;

/// Execution mode for a script request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecMode {
    /// Run a complete script.
    Script,
    /// Run a single step.
    Step,
}

/// Execution decision returned by policy evaluation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Execute the request.
    Run,
    /// Wait for explicit approval.
    NeedsApproval,
    /// Refuse the request.
    Denied,
}

/// Decision in a signed approval response.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Approve this execution once.
    Once,
    /// Deny this execution.
    Deny,
}

/// Sandbox capabilities advertised by the daemon.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Capabilities {
    /// Available Landlock ABI version, or zero when unavailable.
    pub landlock_abi: u32,
    /// Whether seccomp is available.
    pub seccomp: bool,
    /// Whether unprivileged user namespaces are available.
    pub userns: bool,
    /// Read-only tool names.
    pub ro_tools: Vec<String>,
    /// Whether the daemon supports denying network access.
    #[serde(default)]
    pub network_deny: bool,
    /// Whether the daemon supports execution timeouts.
    #[serde(default)]
    pub exec_timeout: bool,
    /// Whether the daemon supports end-to-end trace identifiers.
    #[serde(default)]
    pub trace_id: bool,
}

/// Client hello parameters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Hello {
    /// Client software version.
    pub client_version: String,
    /// Minimum supported protocol version.
    pub proto_min: u16,
    /// Maximum supported protocol version.
    pub proto_max: u16,
    /// Client public-key identifier.
    pub client_key_id: String,
}

/// Successful daemon hello parameters.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HelloOk {
    /// Daemon software version.
    pub daemon_version: String,
    /// Negotiated protocol version.
    pub proto: u16,
    /// Operating system name.
    pub os: String,
    /// CPU architecture name.
    pub arch: String,
    /// Effective sandbox level.
    pub sandbox_level: u8,
    /// Daemon sandbox capabilities.
    pub capabilities: Capabilities,
}

/// Start an execution session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExecStart {
    /// Requested session identifier.
    pub session_id: Uuid,
    /// Base64-encoded script bytes.
    pub script_b64: String,
    /// Working directory.
    pub cwd: String,
    /// Execution timeout in milliseconds.
    pub timeout_ms: u64,
    /// Execution mode.
    pub mode: ExecMode,
    /// Optional end-to-end trace identifier.
    #[serde(default)]
    pub trace_id: Option<String>,
}

/// Server-side recurring schedule specification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScheduleSpec {
    /// Run daily at local `HH:MM`.
    Daily { at: String },
    /// Run weekly at local `HH:MM` (`weekday`: Monday=1 through Sunday=7).
    Weekly { at: String, weekday: u8 },
    /// Run at the start of every hour.
    Hourly,
    /// Run every N minutes.
    Every { minutes: u64 },
}

/// Create a server-side schedule. Creation always requires approval.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScheduleCreate {
    /// Display name.
    pub name: String,
    /// Base64-encoded script.
    pub script_b64: String,
    /// Working directory.
    pub cwd: String,
    /// Requested privilege escalation.
    #[serde(default)]
    pub escalation: Vec<String>,
    /// Recurrence specification.
    pub schedule: ScheduleSpec,
    /// Optional trace identifier for the schedule's origin.
    #[serde(default)]
    pub trace_id: Option<String>,
}

/// Query recent runs for a schedule.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScheduleRuns {
    /// Schedule identifier.
    pub schedule_id: String,
    /// Maximum number of records (server clamps to 30).
    #[serde(default = "default_schedule_run_limit")]
    pub limit: usize,
}

fn default_schedule_run_limit() -> usize {
    30
}

/// Result of starting an execution session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExecStartResult {
    /// Policy decision.
    pub decision: Decision,
    /// Session identifier.
    pub session_id: Uuid,
    /// Effective sandbox level.
    pub sandbox_level: u8,
    /// Approval identifier when approval is required.
    pub approval_id: Option<String>,
    /// Effective end-to-end trace identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

/// A request for device approval.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovalRequest {
    /// Approval identifier.
    pub approval_id: String,
    /// Device identifier.
    pub device_id: String,
    /// Lowercase hexadecimal SHA-256 digest of the script.
    pub script_sha256: String,
    /// Requested execution mode.
    pub mode: ExecMode,
    /// Requested working directory.
    pub cwd: String,
    /// Requested policy escalations.
    pub escalation: Vec<String>,
    /// Replay-prevention nonce.
    pub nonce: u64,
    /// Expiration time as a Unix timestamp.
    pub expires_at: u64,
    /// Trace identifier associated with the pending execution, not covered by the signature.
    #[serde(default)]
    pub trace_id: Option<String>,
}

/// Signed approval response from a device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ApprovalResponse {
    /// Approval identifier.
    pub approval_id: String,
    /// Approval decision.
    pub decision: ApprovalDecision,
    /// Lowercase hexadecimal SHA-256 digest of the script.
    pub script_sha256: String,
    /// Whether the approving device displayed the complete approval request.
    pub shown: bool,
    /// Replay-prevention nonce.
    pub nonce: u64,
    /// Expiration time as a Unix timestamp.
    pub expires_at: u64,
    /// Signing key identifier.
    pub key_id: String,
    /// Base64-encoded signature.
    pub sig_b64: String,
}

/// A sandbox restriction that denied an operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SandboxDenied {
    /// Denied operation or rule name.
    pub operation: String,
    /// Path involved in the denial, if available.
    pub path: Option<String>,
}

/// Execution session exit information.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExecExit {
    /// Session identifier.
    pub session_id: Uuid,
    /// Process exit code.
    pub code: i32,
    /// Whether the executor terminated the run at its wall-clock deadline.
    #[serde(default)]
    pub timed_out: bool,
    /// Final output sequence number.
    pub last_seq: u64,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// Sandbox denials observed during execution.
    pub sandbox_denied: Vec<SandboxDenied>,
}

/// Request the list of active sessions.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SessionList {}

/// Public information about an active session.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SessionInfo {
    /// Session identifier.
    pub session_id: Uuid,
    /// Session working directory.
    pub cwd: String,
    /// Session execution mode.
    pub mode: ExecMode,
    /// Session start time as a Unix timestamp.
    pub started_at: u64,
}

/// Result of listing active sessions.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SessionListResult {
    /// Active sessions.
    pub sessions: Vec<SessionInfo>,
}

/// Attach to a session starting at an output sequence number.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SessionAttach {
    /// Session identifier.
    pub session_id: Uuid,
    /// First sequence number requested.
    pub from_seq: u64,
}

/// Daemon status information.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Status {
    /// Resident memory in KiB.
    pub rss_kib: u64,
    /// Daemon uptime in seconds.
    pub uptime_s: u64,
    /// Number of active sessions.
    pub sessions: u32,
    /// Effective sandbox level.
    pub sandbox_level: u8,
    /// Daemon software version.
    pub version: String,
}

/// A method-tagged protocol message.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Message {
    /// Client hello.
    Hello(Hello),
    /// Successful daemon hello.
    HelloOk(HelloOk),
    /// Start execution.
    ExecStart(ExecStart),
    /// Execution start result.
    ExecStartResult(ExecStartResult),
    /// Approval request.
    ApprovalRequest(ApprovalRequest),
    /// Approval response.
    ApprovalResponse(ApprovalResponse),
    /// Execution exit.
    ExecExit(ExecExit),
    /// Request active session list.
    SessionList,
    /// Active session list result.
    SessionListResult(SessionListResult),
    /// Attach to a session.
    SessionAttach(SessionAttach),
    /// Daemon status.
    Status(Status),
}

/// A JSON-RPC 2.0 request envelope.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RpcRequest {
    /// JSON-RPC protocol version (must be `2.0`).
    pub jsonrpc: String,
    /// Request identifier.
    pub id: u64,
    /// Method name.
    pub method: String,
    /// Method parameters.
    #[serde(default)]
    pub params: Value,
}

/// A JSON-RPC 2.0 response envelope.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RpcResponse {
    /// JSON-RPC protocol version (must be `2.0`).
    pub jsonrpc: String,
    /// Request identifier.
    pub id: u64,
    /// Successful result, if present.
    pub result: Option<Value>,
    /// Error details, if present.
    pub error: Option<RpcError>,
}

/// JSON-RPC error details.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RpcError {
    /// Application-defined error code.
    pub code: i32,
    /// Human-readable error message.
    pub message: String,
}
