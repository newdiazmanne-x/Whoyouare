# SAFE Enterprise Software Engineering

**Project:** NTYDO / Whoyouare  
**Framework:** SAFE (project-defined engineering framework)  
**Attribution:** © 2026 Emmanuel Díaz Ortega. All Rights Reserved.

## Status and scope

SAFE is a project-defined set of engineering practices for building,
operating, and maintaining software with clear security boundaries.
It is guidance for this project, not a certification, audit opinion,
or claim of compliance with ISO 27001, SOC 2, NIST, or any regulation.

## SAFE principles

### S — Secure by design

- Use least privilege for users, services, and automation.
- Keep secrets out of source code, logs, command history, and artifacts.
- Authenticate administrative access and verify peer identity.
- Bind network services only to required interfaces and restrict ingress.
- Apply secure defaults; document and justify exceptions.

### A — Auditable operations

- Record security-relevant administrative and deployment events.
- Keep logs useful, timestamped, access-controlled, and proportionate.
- Track changes through version control and reviewed pull requests.
- Record software versions, configuration changes, and release provenance.
- Do not log passwords, private keys, access tokens, or unnecessary personal data.

### F — Fault containment

- Separate controller, service, and workload privileges.
- Isolate untrusted workloads with OS-supported boundaries.
- Apply resource limits and bounded retries where practical.
- Define health checks, failure behavior, recovery, and rollback procedures.
- Avoid treating a sandbox as a substitute for patching or authorization.

### E — Explicit authorization

- Require an authorized operator for privileged changes.
- Use allowlisted task interfaces rather than arbitrary remote shell execution.
- Present commands for review before execution.
- Make approvals attributable, scoped, and revocable.
- Provide a safe stop and recovery path.

## Reference architecture

The intended Whoyouare deployment separates:

1. **Controller:** developer workstation and repository tooling.
2. **Transport:** restricted LAN or authenticated remote connection.
3. **Edge node:** minimal Linux services and SSH administration.
4. **Task interface:** allowlisted operations with explicit approvals.
5. **Workload boundary:** isolated execution with limited filesystem and network access.
6. **Evidence:** versioned configuration, test results, and operational logs.

Components should be independently testable. Loss of the controller or network must not silently grant additional privileges to an edge node.

## Network and remote administration

- Prefer SSH with public-key authentication for administration.
- Disable password-based remote login when key-based access has been verified.
- Do not install hidden access mechanisms, undocumented accounts, or persistent backdoors.
- Restrict service listeners and firewall rules to necessary interfaces and peers.
- Do not expose development HTTP services to untrusted networks.
- Use authenticated HTTPS for sensitive file exchange; plain HTTP is suitable only for controlled, non-sensitive test transfers on a trusted isolated LAN.
- Keep Wi-Fi and Bluetooth disabled on deployments where the approved network path is wired Ethernet only.

## Package and software supply chain

- Use trusted package repositories and preserve signature verification.
- Review package names, versions, maintainers, and dependency changes.
- Verify checksums or signatures for downloaded release artifacts when published.
- Require operator approval before installing packages or changing system services.
- Keep an inventory of installed components and update status.
- Do not use unverified binaries or execute downloaded scripts automatically.

## Agent and automation requirements

Every automated task should have:

- A documented purpose and input schema.
- An authenticated caller or local operator.
- A limited permission scope.
- Input validation and safe failure behavior.
- An execution timeout and resource boundary where relevant.
- An attributable result and audit record.
- A cancellation or disable mechanism.

The default agent behavior is to report, inspect, and propose. Privileged actions require explicit approval. A message posted to a chat or command board is not, by itself, authorization to execute it.

## Data handling

- Collect only information required for the stated task.
- Protect configuration, credentials, private keys, and personal data.
- Define retention and deletion behavior for chat history, uploads, and logs.
- Restrict access to shared files and avoid unauthenticated write endpoints.
- Redact secrets from diagnostics before sharing them.

## Verification and release

Before a release:

1. Review source and configuration changes.
2. Run relevant automated tests and syntax checks.
3. Check dependency and license information.
4. Verify service binding, firewall scope, and authentication behavior.
5. Exercise failure, restart, and rollback paths.
6. Document known limitations and supported platforms.
7. Publish through a reviewed version-control change.

A passing test demonstrates only the behavior covered by that test in its test environment.

## Security limitations and compliance statements

These practices reduce risk but do not guarantee that a system is secure.
Actual security depends on implementation, configuration, maintenance,
physical controls, operator behavior, and the threat environment.

Do not describe Whoyouare or SAFE as certified or compliant with a
standard unless an appropriate independent assessment has established
that status and the scope is documented.

## Ownership and licensing

© 2026 Emmanuel Díaz Ortega. All Rights Reserved.

This statement is an attribution and rights notice. It does not cancel
the Apache License, Version 2.0 already present in this repository.
The existing `LICENSE` governs files and contributions to which it applies.
Third-party materials remain subject to their own license terms.
