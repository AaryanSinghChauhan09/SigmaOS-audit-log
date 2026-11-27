# SigmaOS-audit-log

**Structured security audit logging with tamper-evident event chaining.**

Each `AuditEvent` is chained to the previous via its SHA-256 hash. Any
retroactive modification breaks the chain and is detected by `verify_chain()`.

## Event Kinds

`PackageChange`, `GenerationSwitch`, `CapabilityPledge`, `FirewallChange`,
`Auth`, `ConfigChange`, `ProcessLifecycle`.

## See Also

- [SigmaOS-pledge-caps](https://github.com/AaryanSinghChauhan09/SigmaOS-pledge-caps)
- [SigmaOS-pf-firewall](https://github.com/AaryanSinghChauhan09/SigmaOS-pf-firewall)
- [SigmaOS-generations](https://github.com/AaryanSinghChauhan09/SigmaOS-generations)
