//! SigmaOS Audit Log
//!
//! Structured security audit logging with tamper-evident event chaining.
//! Each `AuditEvent` is chained to the previous via its hash, making
//! any retroactive modification detectable.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Categories of auditable events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    /// Package installed, upgraded, or removed.
    PackageChange,
    /// Generation activated or rolled back.
    GenerationSwitch,
    /// Capability pledge applied.
    CapabilityPledge,
    /// Firewall rule added or removed.
    FirewallChange,
    /// User authentication (login/logout).
    Auth,
    /// System configuration changed.
    ConfigChange,
    /// Process started or exited.
    ProcessLifecycle,
}

/// A single tamper-evident audit event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub sequence: u64,
    pub kind: EventKind,
    pub actor: String,
    pub description: String,
    pub prev_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Error, PartialEq)]
pub enum AuditError {
    #[error("actor must not be empty")]
    EmptyActor,
    #[error("description must not be empty")]
    EmptyDescription,
    #[error("audit log is empty")]
    Empty,
    #[error("chain verification failed at sequence {0}")]
    ChainBroken(u64),
}

/// Append-only audit log with event chaining.
#[derive(Debug, Default)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
    next_seq: u64,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_event(seq: u64, kind: &EventKind, actor: &str, desc: &str, prev: &str) -> String {
        let mut h = Sha256::new();
        h.update(seq.to_le_bytes());
        h.update(format!("{:?}", kind).as_bytes());
        h.update(actor.as_bytes());
        h.update(desc.as_bytes());
        h.update(prev.as_bytes());
        hex::encode(h.finalize())
    }

    /// Append a new audit event.
    pub fn append(
        &mut self,
        kind: EventKind,
        actor: &str,
        description: &str,
    ) -> Result<u64, AuditError> {
        if actor.is_empty() {
            return Err(AuditError::EmptyActor);
        }
        if description.is_empty() {
            return Err(AuditError::EmptyDescription);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let prev_hash = self
            .events
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_default();
        let event_hash = Self::hash_event(seq, &kind, actor, description, &prev_hash);
        self.events.push(AuditEvent {
            sequence: seq,
            kind,
            actor: actor.to_string(),
            description: description.to_string(),
            prev_hash,
            event_hash,
        });
        Ok(seq)
    }

    /// Verify the entire chain is intact.
    pub fn verify_chain(&self) -> Result<(), AuditError> {
        let mut prev_hash = String::new();
        for event in &self.events {
            if event.prev_hash != prev_hash {
                return Err(AuditError::ChainBroken(event.sequence));
            }
            let expected = Self::hash_event(
                event.sequence,
                &event.kind,
                &event.actor,
                &event.description,
                &prev_hash,
            );
            if expected != event.event_hash {
                return Err(AuditError::ChainBroken(event.sequence));
            }
            prev_hash = event.event_hash.clone();
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    /// Restore a previously persisted event list. Events are inserted
    /// verbatim (never recomputed), preserving the append-only invariant.
    /// `next_seq` resumes after the highest recorded sequence.
    pub fn restore(events: Vec<AuditEvent>) -> Self {
        let next_seq = events.iter().map(|e| e.sequence).max().map_or(0, |m| m + 1);
        Self { events, next_seq }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Arrange: empty log, append one event
    // Act: verify_chain
    // Assert: chain is valid
    #[test]
    fn test_single_event_chain_valid_aaa() {
        let mut log = AuditLog::new();
        log.append(EventKind::Auth, "root", "login succeeded")
            .unwrap();
        assert!(log.verify_chain().is_ok());
    }

    // Arrange: multiple events
    // Act: verify_chain
    // Assert: chain is valid
    #[test]
    fn test_multi_event_chain_valid_aaa() {
        let mut log = AuditLog::new();
        log.append(
            EventKind::PackageChange,
            "sigma-pkg",
            "installed sigma-net-1.0",
        )
        .unwrap();
        log.append(
            EventKind::GenerationSwitch,
            "sigma-gen",
            "activated generation 2",
        )
        .unwrap();
        log.append(
            EventKind::FirewallChange,
            "sigma-pf",
            "added rule deny inbound 22",
        )
        .unwrap();
        assert!(log.verify_chain().is_ok());
        assert_eq!(log.len(), 3);
    }

    // Arrange: log with one event, tamper event_hash
    // Act: verify_chain
    // Assert: ChainBroken error
    #[test]
    fn test_tampered_hash_fails_verification_aaa() {
        let mut log = AuditLog::new();
        log.append(EventKind::Auth, "root", "login").unwrap();
        // Tamper
        log.events[0].event_hash = "tampered".to_string();
        assert!(matches!(
            log.verify_chain(),
            Err(AuditError::ChainBroken(0))
        ));
    }

    // Arrange: empty actor
    // Act: append
    // Assert: EmptyActor error
    #[test]
    fn test_empty_actor_rejected_aaa() {
        let mut log = AuditLog::new();
        assert_eq!(
            log.append(EventKind::Auth, "", "desc"),
            Err(AuditError::EmptyActor)
        );
    }

    // Arrange: empty description
    // Act: append
    // Assert: EmptyDescription error
    #[test]
    fn test_empty_description_rejected_aaa() {
        let mut log = AuditLog::new();
        assert_eq!(
            log.append(EventKind::Auth, "user", ""),
            Err(AuditError::EmptyDescription)
        );
    }

    // Arrange: sequence numbers
    // Act: append 3 events
    // Assert: sequences are 0, 1, 2
    #[test]
    fn test_sequence_numbers_monotone_aaa() {
        let mut log = AuditLog::new();
        let s0 = log.append(EventKind::Auth, "u", "a").unwrap();
        let s1 = log.append(EventKind::Auth, "u", "b").unwrap();
        let s2 = log.append(EventKind::Auth, "u", "c").unwrap();
        assert_eq!((s0, s1, s2), (0, 1, 2));
    }

    // Arrange: audit log with 5 events of mixed EventKind
    // Act: events().iter().filter(|e| e.kind == EventKind::PackageChange).count()
    // Assert: returns exactly 2 PackageChange events
    #[test]
    fn test_event_kind_filter_counts_correctly_aaa() {
        let mut log = AuditLog::new();
        log.append(EventKind::Auth, "user", "login").unwrap();
        log.append(EventKind::PackageChange, "sigma-pkg", "installed net-1.0")
            .unwrap();
        log.append(EventKind::FirewallChange, "sigma-pf", "added rule")
            .unwrap();
        log.append(EventKind::PackageChange, "sigma-pkg", "upgraded curl-8.0")
            .unwrap();
        log.append(EventKind::ConfigChange, "admin", "updated sysctl")
            .unwrap();
        let pkg_count = log
            .events()
            .iter()
            .filter(|e| e.kind == EventKind::PackageChange)
            .count();
        assert_eq!(pkg_count, 2);
    }

    // Arrange: log with 3 events, verify chain ok
    // Act: append one more event, verify chain again
    // Assert: chain still valid after extension
    #[test]
    fn test_chain_valid_after_extension_aaa() {
        let mut log = AuditLog::new();
        log.append(EventKind::Auth, "root", "boot").unwrap();
        log.append(EventKind::ProcessLifecycle, "root", "init sigma")
            .unwrap();
        log.append(EventKind::ConfigChange, "root", "read config")
            .unwrap();
        assert!(log.verify_chain().is_ok());
        log.append(EventKind::ConfigChange, "admin", "applied sysctl")
            .unwrap();
        assert!(log.verify_chain().is_ok());
        assert_eq!(log.len(), 4);
    }
}
