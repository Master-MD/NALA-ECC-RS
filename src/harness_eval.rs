//! Bounded Deterministic Harness Evaluation Registry & Promotion Gate.
//!
//! Full clean-room Pure Safe Rust parity with Upstream `ecc2/src/harness_eval.rs` + PR #4617:
//! - Canonical JSON SHA-256 content addressing for candidate configs & immutable trace/evidence refs
//! - Strict blank-spec & non-finite score rejection (`PR #4617`)
//! - Paired unique-seed comparison with deterministic arithmetic mean-delta & per-seed win-rate gates
//! - Atomic active-pointer promotion with automatic rollback on candidate health failure
//! - Append-only SHA-256 chained audit log

use crate::json::{JsonValue, bool_val, num_val, obj, str_val};
use crate::security::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq)]
pub struct CandidateSpec {
    pub id: String,
    pub canonical_config: String,
    pub trace_refs: Vec<String>,
    pub evidence_refs: Vec<String>,
}

impl CandidateSpec {
    pub fn new(
        config: JsonValue,
        trace_refs: Vec<String>,
        evidence_refs: Vec<String>,
    ) -> Result<Self, String> {
        let canonical_config = config.to_canonical_json();
        if canonical_config == "{}" || canonical_config == "null" || canonical_config.trim().is_empty()
        {
            return Err("PR #4617: blank or empty harness evaluation config rejected".to_string());
        }
        let norm_traces = normalize_refs(trace_refs, "trace_refs")?;
        let norm_evidence = normalize_refs(evidence_refs, "evidence_refs")?;

        let id = compute_candidate_id(&canonical_config, &norm_traces, &norm_evidence);
        Ok(Self {
            id,
            canonical_config,
            trace_refs: norm_traces,
            evidence_refs: norm_evidence,
        })
    }

    pub fn verify_integrity(&self) -> Result<(), String> {
        let expected =
            compute_candidate_id(&self.canonical_config, &self.trace_refs, &self.evidence_refs);
        if self.id != expected {
            return Err(format!(
                "candidate content address mismatch: expected {}, got {}",
                expected, self.id
            ));
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("id", str_val(&self.id)),
            ("canonical_config", str_val(&self.canonical_config)),
            (
                "trace_refs",
                JsonValue::Array(self.trace_refs.iter().map(str_val).collect()),
            ),
            (
                "evidence_refs",
                JsonValue::Array(self.evidence_refs.iter().map(str_val).collect()),
            ),
        ])
    }
}

fn normalize_refs(refs: Vec<String>, label: &str) -> Result<Vec<String>, String> {
    let mut set = BTreeSet::new();
    for r in refs {
        let trimmed = r.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!("PR #4617: blank reference inside {} rejected", label));
        }
        set.insert(trimmed);
    }
    if set.is_empty() {
        return Err(format!("{} must contain at least one immutable reference", label));
    }
    Ok(set.into_iter().collect())
}

fn compute_candidate_id(
    canonical_config: &str,
    trace_refs: &[String],
    evidence_refs: &[String],
) -> String {
    let payload = format!(
        "ecc-harness-eval-v2\nconfig={}\ntraces={}\nevidence={}",
        canonical_config,
        trace_refs.join("|"),
        evidence_refs.join("|")
    );
    sha256_hex(payload.as_bytes())
}

#[derive(Debug, Clone, PartialEq)]
pub struct PairedSample {
    pub seed: u64,
    pub candidate_score: f64,
    pub baseline_score: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PromotionPolicy {
    pub min_samples: usize,
    pub min_mean_delta: f64,
    pub min_win_rate: f64,
}

impl Default for PromotionPolicy {
    fn default() -> Self {
        Self {
            min_samples: 3,
            min_mean_delta: 0.05,
            min_win_rate: 0.66,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PromotionDecision {
    pub passed: bool,
    pub samples: usize,
    pub mean_delta: f64,
    pub win_rate: f64,
    pub failures: Vec<String>,
}

impl PromotionDecision {
    pub fn to_json(&self) -> JsonValue {
        obj(vec![
            ("passed", bool_val(self.passed)),
            ("samples", num_val(self.samples as f64)),
            ("mean_delta", num_val((self.mean_delta * 10_000.0).round() / 10_000.0)),
            ("win_rate", num_val((self.win_rate * 10_000.0).round() / 10_000.0)),
            (
                "failures",
                JsonValue::Array(self.failures.iter().map(str_val).collect()),
            ),
        ])
    }
}

impl PromotionPolicy {
    pub fn compare(&self, samples: &[PairedSample]) -> Result<PromotionDecision, String> {
        let mut seen = BTreeSet::new();
        let mut delta_sum = 0.0;
        let mut wins = 0usize;

        for s in samples {
            if !seen.insert(s.seed) {
                return Err(format!("duplicate evaluation seed {}", s.seed));
            }
            if !s.candidate_score.is_finite() || !s.baseline_score.is_finite() {
                return Err(format!("non-finite score on seed {}", s.seed));
            }
            let delta = s.candidate_score - s.baseline_score;
            delta_sum += delta;
            if s.candidate_score > s.baseline_score {
                wins += 1;
            }
        }

        let count = samples.len();
        let mean_delta = if count == 0 {
            0.0
        } else {
            delta_sum / (count as f64)
        };
        let win_rate = if count == 0 {
            0.0
        } else {
            (wins as f64) / (count as f64)
        };

        let mut failures = Vec::new();
        if count < self.min_samples {
            failures.push(format!(
                "below minimum sample count ({} < {})",
                count, self.min_samples
            ));
        }
        if mean_delta < self.min_mean_delta {
            failures.push(format!(
                "mean delta {:.4} below threshold {:.4}",
                mean_delta, self.min_mean_delta
            ));
        }
        if win_rate < self.min_win_rate {
            failures.push(format!(
                "win rate {:.4} below threshold {:.4}",
                win_rate, self.min_win_rate
            ));
        }

        Ok(PromotionDecision {
            passed: failures.is_empty(),
            samples: count,
            mean_delta,
            win_rate,
            failures,
        })
    }
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub seq: usize,
    pub action: String,
    pub active_id: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Default)]
pub struct HarnessEvalRegistry {
    pub candidates: BTreeMap<String, CandidateSpec>,
    pub active_id: Option<String>,
    pub audit_log: Vec<AuditEntry>,
}

impl HarnessEvalRegistry {
    pub fn record(&mut self, spec: CandidateSpec) -> Result<String, String> {
        spec.verify_integrity()?;
        let id = spec.id.clone();
        self.candidates.insert(id.clone(), spec);
        self.append_audit("RECORD_CANDIDATE", &id);
        Ok(id)
    }

    pub fn activate_initial(&mut self, id: &str) -> Result<(), String> {
        if !self.candidates.contains_key(id) {
            return Err(format!("unknown candidate {}", id));
        }
        self.active_id = Some(id.to_string());
        self.append_audit("ACTIVATE_INITIAL", id);
        Ok(())
    }

    /// Evaluate candidate vs active baseline; promote atomically or auto-rollback if health fails.
    pub fn evaluate_and_promote(
        &mut self,
        candidate_id: &str,
        samples: &[PairedSample],
        policy: &PromotionPolicy,
        candidate_healthy: bool,
    ) -> Result<(PromotionDecision, bool, bool), String> {
        let Some(prev_active) = self.active_id.clone() else {
            return Err("no active baseline registered".to_string());
        };
        if !self.candidates.contains_key(candidate_id) {
            return Err(format!("unknown candidate {}", candidate_id));
        }

        let decision = policy.compare(samples)?;
        if !decision.passed {
            self.append_audit("EVAL_REJECTED", &prev_active);
            return Ok((decision, false, false));
        }

        // Tentatively promote, then verify health assertion (automatic rollback on failure).
        self.active_id = Some(candidate_id.to_string());
        if !candidate_healthy {
            self.active_id = Some(prev_active.clone());
            self.append_audit("PROMOTION_HEALTH_ROLLBACK", &prev_active);
            return Ok((decision, false, true));
        }

        self.append_audit("PROMOTED_ACTIVE", candidate_id);
        Ok((decision, true, false))
    }

    pub fn verify_audit_chain(&self) -> bool {
        let mut expected_prev = "0".repeat(64);
        for entry in &self.audit_log {
            if entry.prev_hash != expected_prev {
                return false;
            }
            let raw = format!(
                "{}|{}|{}|{}",
                entry.seq, entry.action, entry.active_id, entry.prev_hash
            );
            if sha256_hex(raw.as_bytes()) != entry.entry_hash {
                return false;
            }
            expected_prev = entry.entry_hash.clone();
        }
        true
    }

    fn append_audit(&mut self, action: &str, active_id: &str) {
        let seq = self.audit_log.len() + 1;
        let prev_hash = self
            .audit_log
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let raw = format!("{}|{}|{}|{}", seq, action, active_id, prev_hash);
        let entry_hash = sha256_hex(raw.as_bytes());
        self.audit_log.push(AuditEntry {
            seq,
            action: action.to_string(),
            active_id: active_id.to_string(),
            prev_hash,
            entry_hash,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;

    #[test]
    fn canonical_candidate_ids_match_across_key_order() {
        let a = CandidateSpec::new(
            parse_json(r#"{"model":"qwen3.8","limits":{"steps":4,"tools":["read"]}}"#).unwrap(),
            vec!["trace://2".into(), "trace://1".into()],
            vec!["evidence://1".into()],
        )
        .unwrap();
        let b = CandidateSpec::new(
            parse_json(r#"{"limits":{"tools":["read"],"steps":4},"model":"qwen3.8"}"#).unwrap(),
            vec!["trace://1".into(), "trace://2".into()],
            vec!["evidence://1".into()],
        )
        .unwrap();
        assert_eq!(a.id, b.id);
    }

    #[test]
    fn pr4617_rejects_blank_config_or_blank_refs() {
        assert!(CandidateSpec::new(parse_json("{}").unwrap(), vec!["t://1".into()], vec!["e://1".into()]).is_err());
        assert!(CandidateSpec::new(parse_json(r#"{"a":1}"#).unwrap(), vec!["   ".into()], vec!["e://1".into()]).is_err());
    }

    #[test]
    fn promotion_rolls_back_atomically_on_health_failure() {
        let mut reg = HarnessEvalRegistry::default();
        let base = CandidateSpec::new(parse_json(r#"{"v":1}"#).unwrap(), vec!["t://1".into()], vec!["e://1".into()]).unwrap();
        let cand = CandidateSpec::new(parse_json(r#"{"v":2}"#).unwrap(), vec!["t://2".into()], vec!["e://2".into()]).unwrap();
        let base_id = reg.record(base).unwrap();
        let cand_id = reg.record(cand).unwrap();
        reg.activate_initial(&base_id).unwrap();

        let samples = vec![
            PairedSample { seed: 1, candidate_score: 0.92, baseline_score: 0.70 },
            PairedSample { seed: 2, candidate_score: 0.88, baseline_score: 0.71 },
            PairedSample { seed: 3, candidate_score: 0.90, baseline_score: 0.72 },
        ];
        let (dec, promoted, rolled_back) = reg
            .evaluate_and_promote(&cand_id, &samples, &PromotionPolicy::default(), false)
            .unwrap();
        assert!(dec.passed);
        assert!(!promoted);
        assert!(rolled_back);
        assert_eq!(reg.active_id.as_deref(), Some(base_id.as_str()));
        assert!(reg.verify_audit_chain());
    }
}
