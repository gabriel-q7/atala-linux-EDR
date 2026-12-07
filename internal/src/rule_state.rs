//! Rules disabled with `atala rules disable` (schema v5, ADR 0010).
//!
//! These overrides live in Atala's own database, next to the alerts they
//! affect. `detection.disabled_rules` in the configuration file still works
//! and is merged with them; the configuration file is never edited.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::storage::{StorageError, Store};

/// Longest reason accepted.
pub const MAX_REASON_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleOverride {
    pub rule_id: String,
    pub reason: String,
    pub changed_at: String,
    pub changed_at_unix: u64,
}

impl Store {
    fn has_rule_overrides(&self) -> bool {
        self.schema_version() >= 5
    }

    /// Rules disabled with `atala rules disable`, by id.
    pub fn rule_overrides(&self) -> Result<Vec<RuleOverride>, StorageError> {
        if !self.has_rule_overrides() {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT rule_id, reason, changed_at FROM rule_overrides ORDER BY rule_id")?;
        let rows = stmt.query_map([], |r| {
            let at = r.get::<_, i64>(2)?.max(0) as u64;
            Ok(RuleOverride {
                rule_id: r.get(0)?,
                reason: r.get(1)?,
                changed_at: crate::time::rfc3339_utc(at),
                changed_at_unix: at,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Ids of rules disabled with `atala rules disable`.
    pub fn disabled_rule_ids(&self) -> Result<Vec<String>, StorageError> {
        Ok(self
            .rule_overrides()?
            .into_iter()
            .map(|o| o.rule_id)
            .collect())
    }

    /// Disable `rule_id`. Returns false if it was already disabled (the
    /// reason is then replaced).
    pub fn disable_rule(
        &mut self,
        rule_id: &str,
        reason: &str,
        now: u64,
    ) -> Result<bool, StorageError> {
        if reason.len() > MAX_REASON_BYTES {
            return Err(StorageError::Schema(format!(
                "reason is longer than {MAX_REASON_BYTES} bytes"
            )));
        }
        let existed = self
            .conn
            .query_row(
                "SELECT 1 FROM rule_overrides WHERE rule_id = ?1",
                params![rule_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        self.conn.execute(
            "INSERT INTO rule_overrides (rule_id, reason, changed_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT(rule_id) DO UPDATE SET reason = excluded.reason, \
             changed_at = excluded.changed_at",
            params![rule_id, reason, i64::try_from(now).unwrap_or(i64::MAX)],
        )?;
        Ok(!existed)
    }

    /// Remove the override of `rule_id`. Returns false if there was none.
    pub fn enable_rule(&mut self, rule_id: &str) -> Result<bool, StorageError> {
        if !self.has_rule_overrides() {
            return Ok(false);
        }
        let n = self.conn.execute(
            "DELETE FROM rule_overrides WHERE rule_id = ?1",
            params![rule_id],
        )?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod tests {
    use crate::storage::Store;
    use crate::testutil::TempDir;

    #[test]
    fn disable_enable_round_trip() {
        let tmp = TempDir::new("rule-state");
        let mut s = Store::open(&tmp.path().join("s")).unwrap();
        assert!(s.rule_overrides().unwrap().is_empty());
        assert!(s.disable_rule("a.b", "noisy", 10).unwrap());
        assert!(!s.disable_rule("a.b", "still noisy", 20).unwrap());
        let o = s.rule_overrides().unwrap();
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].reason, "still noisy");
        assert_eq!(o[0].changed_at_unix, 20);
        assert_eq!(s.disabled_rule_ids().unwrap(), vec!["a.b".to_owned()]);
        assert!(s.disable_rule("c.d", &"x".repeat(600), 1).is_err());
        assert!(s.enable_rule("a.b").unwrap());
        assert!(!s.enable_rule("a.b").unwrap());
        assert!(s.rule_overrides().unwrap().is_empty());
    }
}
