//! Protocol types and framing primitives for the iPad agent.

mod digest;
mod frame;
mod msg;

pub use digest::{approval_digest, script_sha256, verify_script_hash, ApprovalDigestInput};
pub use frame::{
    decode_frame, decode_frame_body, decode_frame_prefix, encode_frame, Frame, FrameError, Stream,
};
pub use msg::{
    ApprovalDecision, ApprovalRequest, ApprovalResponse, Capabilities, Decision, ExecExit,
    ExecMode, ExecStart, ExecStartResult, Hello, HelloOk, Message, RpcError, RpcRequest,
    RpcResponse, SandboxDenied, ScheduleCreate, ScheduleRuns, ScheduleSpec, SessionAttach,
    SessionInfo, SessionList, SessionListResult, Status, E_APPROVAL_TIMEOUT, E_BUSY, E_INTERNAL,
    E_POLICY_DENIED, E_SANDBOX_UNAVAILABLE, E_SESSION_NOT_FOUND, E_SIG, E_TRACE_CONFLICT,
    E_TRACE_INVALID, E_VERSION,
};
