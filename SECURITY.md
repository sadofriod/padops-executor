# Security policy

## Reporting a vulnerability

Please report suspected security vulnerabilities privately to
[hello@ashesborn.cloud](mailto:hello@ashesborn.cloud). Include the affected
version or commit, operating system/kernel details, a concise impact
description, and steps or a proof of concept sufficient to reproduce the
issue. Do not include production credentials or other third-party data.

The maintainers will acknowledge a report, assess and reproduce it, coordinate
a fix and disclosure timeline with the reporter, and publish an advisory and
patched release when appropriate. Please allow a reasonable period for
remediation before public disclosure. This mailbox is for security reports;
general usage questions belong in the repository issue tracker.

## Supported scope

Reports are in scope for the server-side components in this repository:
`ipad-execd`, `ipad-sandbox`, `ipad-policy`, `ipad-proto`, and
`installer/install.sh`, including supported Linux behavior. The separately
distributed iOS application and third-party operating systems, kernels,
transport services, and dependencies are not maintained in this repository;
reports involving them are considered when they affect this executor's
security boundary.

Supported releases are the latest public release and, where practical, the
immediately preceding release. Please use a current release when reproducing
an issue.

## Security limitations

- **Root privilege-drop sequence:** when started as root, the child setup
  clears supplementary groups, changes GID and UID to the dedicated
  unprivileged identity (UID/GID 65534), sets `no_new_privs`, clears Linux
  capabilities, sets resource limits, installs seccomp, applies Landlock, and
  then executes the requested program. The daemon itself remains privileged
  if launched as root. Configure ownership and writable paths carefully; this
  sequence is defense in depth, not a substitute for a dedicated service
  account or host isolation.
- **Landlock ABI:** enforcement depends on kernel Landlock support and the
  probed ABI. Filesystem confinement requires Landlock. Network denial needs
  ABI 4 or newer and fails closed if unavailable. Kernel ABI support does not
  guarantee that an outer container or security policy permits all operations.
- **Expected seccomp denials:** the filter returns `EPERM` for operations
  including mount/namespace changes, tracing, kernel/module operations,
  selected process-memory access, and selected newer syscalls. Programs that
  need these operations may fail by design. This filter is a deny-list, not a
  complete syscall allow-list.
- **Read-only filesystem:** the sandbox grants read access to `/`, limited
  write access to required device nodes, and additional access only to
  configured writable paths. It does not create a private filesystem or
  hide readable host files. The child may read any host file that its
  operating-system identity and the path rules permit.
- **Other boundaries:** the hash-chained JSONL audit log is not signed, the
  daemon has no built-in network listener, and macOS child processes are not
  sandboxed. The host kernel and authenticated transport are trusted parts of
  the deployment.
