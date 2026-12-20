# AGENTS — SigmaOS-audit-log

- `#![forbid(unsafe_code)]`.
- AuditLog must remain append-only — never expose mutation of existing events.
- 6+ AAA tests minimum.
- hash_event must be deterministic and pure.

## Repository Skill

- Read `.agents/skills/sigmaos-audit-log-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
