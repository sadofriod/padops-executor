use ipad_proto::{approval_digest, ApprovalDecision, ApprovalDigestInput, ExecMode};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let input = ApprovalDigestInput {
        approval_id: args[1].clone(),
        device_id: args[2].clone(),
        script_sha256: args[3].clone(),
        shown: args[4] == "true",
        mode: if args[5] == "step" {
            ExecMode::Step
        } else {
            ExecMode::Script
        },
        cwd: args[6].clone(),
        escalation: vec![],
        nonce: args[7].parse().unwrap(),
        expires_at: args[8].parse().unwrap(),
        decision: if args[9] == "deny" {
            ApprovalDecision::Deny
        } else {
            ApprovalDecision::Once
        },
        rule_pattern: None,
    };
    let d = approval_digest(&input);
    println!(
        "{}",
        d.iter().map(|b| format!("{:02x}", b)).collect::<String>()
    );
}
