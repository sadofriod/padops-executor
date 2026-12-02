# padops-executor 人工审计范围说明（给外部审计者的一页 brief）

生成于 2026-12-02。仓库存放：https://github.com/sadofriod/padops-executor（Apache-2.0，v0.1.0 已发布）。

## 规模（实测，供报价对比）

| 项 | 数量 |
| --- | --- |
| 源码 LOC（4 个 crate 的 src/） | 6,879 |
| 测试 LOC（tests/） | 3,356（97 passed / 7 ignored） |
| `unsafe` 出现次数 | 23，**全部在 `crates/ipad-sandbox/src/lib.rs`** |
| 直接依赖 | 49（RustCrypto、nix、landlock、seccompiler、portable-pty 等） |
| 产物 | x86_64-unknown-linux-musl 静态二进制，1,586,088 B |

## 要审什么（按风险排序）

1. **签名与防重放**（`crates/ipad-policy/src/lib.rs`、`crates/ipad-execd/src/main.rs` 的 approval 路径）
   待验证断言：客户端用 Secure Enclave 私钥对 `approval_digest` 做 ECDSA-P256-SHA256；服务端用注册的公钥独立验签；nonce 一次性；过期时间被检查；`exec.start` 与 `approval.response` 绑定的字段集合与 canonical JSON 的字段集合完全一致（少一个字段就能篡改而不破坏签名）。
2. **canonical JSON 摘要的确定性**（`crates/ipad-proto/src/digest.rs`）
   待验证断言：字段排序不依赖 HashMap 迭代顺序；数字/转义/Unicode 规范化在两端一致；任何可被攻击者控制的字段（cwd、argv、脚本字节）都在摘要内。
3. **沙箱降权顺序与逃逸面**（`crates/ipad-sandbox/src/lib.rs`，23 处 unsafe 全在这里）
   待验证断言：Landlock ruleset 在 `execve` 前生效；seccomp 过滤器用 TSYNC 作用于所有线程；`capset` 清零与 `setgroups/setgid/setuid` 顺序不会留下可用特权；`network = Deny` 在 Landlock ABI < 4 时拒绝执行而不是静默降级；`/dev/null` 等放行项不能成为写盘旁路。
4. **审计链完整性**（`crates/ipad-execd/src/main.rs` 的 `audit_write` / `audit verify`）
   待验证断言：`hash = sha256(prev_hex || canonical_payload)`；并发写不产生分叉或漏写；`audit.list`/`audit.verify` 不污染链（文档声称如此）；篡改能被 `first_bad_line` 定位。已知局限：整文件替换可重算，README 已写明。
5. **帧解析与资源上限**（`crates/ipad-proto/src/frame.rs`、stdin/stdout 循环）
   待验证断言：60000 字节上限在分配前检查；短读/半包不会 panic；超大 `seq` 或负偏移不会越界；输出帧的 `session_id` 不能跨会话注入。
6. **策略判定顺序**（`crates/ipad-policy/`）
   待验证断言：`exec.start` 的 `needs_approval` / `run` 判定无法被 argv、cwd、引号、`bash -c` 嵌套绕过 `ro_allow` 白名单。

## 明确不在范围（避免重复报告）

- 客户端（iOS App）是闭源，不在此仓库。
- Secure Enclave 本身、iOS Keychain。
- sshd、Tailscale、内核 LSM 自身。
- 审计链的"不可删除"属性——它是 tamper-evident，不是 tamper-proof。
- 内核 < 5.13 或禁用 userns 时的降级行为，属于已知限制（README/SECURITY.md 已写）。

## 期望交付物

逐条发现：严重度（Critical/High/Medium/Low/Info）、`文件:行`、可利用条件、PoC（能跑的脚本或测试用例优先）、修复建议。
对上面 6 组断言逐条给"成立/不成立/未验证"的结论，比只列 bug 更有用。

## 三条路线（按成本）

| 路线 | 成本 | 能买到什么 | 适合时机 |
| --- | --- | --- | --- |
| 自动层 + 自审报告 | $0 | `cargo-audit` / `cargo-geiger` / `cargo-fuzz` 三个 harness（帧解析、策略判定、审计链）+ 一份逐条引用 file:line 的评审（AI 辅助，非人工签字） | 现在 |
| 独立研究者按小时 | $80–150/h × 20–40h ≈ $2–6k | 有署名的审计报告，可公开挂在 README 与 HN 帖里 | 有稳定收入后 |
| 安全公司（Trail of Bits 一类） | $20k 起 | 品牌背书 | 有企业客户时 |

对 $19.99、0 用户的现状，先做第一层是唯一不亏的选择；第二层等有 50+ 付费用户或有人明确说"我付钱但要先看审计"再做。
