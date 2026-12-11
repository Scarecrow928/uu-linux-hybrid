use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tracing::{Level, event};

const MAX_OPERATIONS: usize = 80;
const MAX_STEPS: usize = 64;

#[derive(Clone, Default)]
pub struct Journal(Arc<Mutex<History>>);

#[derive(Default)]
struct History {
    next_id: u64,
    operations: VecDeque<Record>,
    checks: BTreeMap<&'static str, Check>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Running,
    Passed,
    Failed,
    Skipped,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub name: &'static str,
    pub outcome: Outcome,
    pub detail: String,
}

impl Step {
    pub fn new(name: &'static str, outcome: Outcome, detail: impl Into<String>) -> Self {
        Self {
            name,
            outcome,
            detail: detail.into().chars().take(384).collect(),
        }
    }
}

#[derive(Clone, Serialize)]
pub struct Check {
    key: &'static str,
    checked_at: u64,
    elapsed_ms: u128,
    #[serde(flatten)]
    result: Step,
    steps: Vec<Step>,
}

#[derive(Clone, Serialize)]
pub struct Record {
    id: u64,
    timestamp: u64,
    source: &'static str,
    category: &'static str,
    name: &'static str,
    outcome: Outcome,
    elapsed_ms: Option<u128>,
    summary: String,
    steps: Vec<RecordedStep>,
}

#[derive(Clone, Serialize)]
struct RecordedStep {
    #[serde(flatten)]
    step: Step,
    elapsed_ms: u128,
    count: u64,
    last_elapsed_ms: u128,
}

impl Record {
    fn push_step(&mut self, step: Step, elapsed_ms: u128) -> bool {
        if let Some(previous) = self.steps.last_mut()
            && previous.step == step
        {
            previous.count += 1;
            previous.last_elapsed_ms = elapsed_ms;
            return false;
        }
        if self.steps.len() >= MAX_STEPS {
            self.steps.remove(0);
        }
        self.steps.push(RecordedStep {
            step,
            elapsed_ms,
            count: 1,
            last_elapsed_ms: elapsed_ms,
        });
        true
    }
}

pub struct Operation {
    journal: Journal,
    id: u64,
    name: &'static str,
    source: &'static str,
    category: &'static str,
    started: Instant,
    finished: bool,
}

#[derive(Serialize)]
pub struct Snapshot {
    checks: Vec<Check>,
    operations: Vec<Record>,
}

impl Journal {
    pub fn snapshot(&self) -> Snapshot {
        let history = self.0.lock().unwrap();
        Snapshot {
            checks: history.checks.values().cloned().collect(),
            operations: history.operations.iter().rev().cloned().collect(),
        }
    }

    pub fn begin(
        &self,
        source: &'static str,
        category: &'static str,
        name: &'static str,
    ) -> Operation {
        let mut history = self.0.lock().unwrap();
        history.next_id += 1;
        let id = history.next_id;
        if history.operations.len() == MAX_OPERATIONS {
            history.operations.pop_front();
        }
        history.operations.push_back(Record {
            id,
            timestamp: now(),
            source,
            category,
            name,
            outcome: Outcome::Running,
            elapsed_ms: None,
            summary: String::new(),
            steps: Vec::new(),
        });
        drop(history);
        event!(target: "uu_linux_hybrid::operations", Level::INFO, operation_id = id, source, category, operation = name, "开始");
        Operation {
            journal: self.clone(),
            id,
            name,
            source,
            category,
            started: Instant::now(),
            finished: false,
        }
    }
}

impl Operation {
    pub fn step(&self, step: Step) {
        let elapsed = self.started.elapsed().as_millis();
        let mut history = self.journal.0.lock().unwrap();
        let first = history
            .operations
            .iter_mut()
            .find(|record| record.id == self.id)
            .is_none_or(|record| record.push_step(step.clone(), elapsed));
        drop(history);
        if first {
            self.emit(&step);
        }
    }

    pub fn check(&self, key: &'static str, started: Instant, result: Step, steps: Vec<Step>) {
        let mut history = self.journal.0.lock().unwrap();
        history.checks.insert(
            key,
            Check {
                key,
                checked_at: now(),
                elapsed_ms: started.elapsed().as_millis(),
                result: result.clone(),
                steps: steps.clone(),
            },
        );
        let stages = std::iter::once(result).chain(steps);
        let elapsed = self.started.elapsed().as_millis();
        let events: Vec<_> = if let Some(record) = history
            .operations
            .iter_mut()
            .find(|record| record.id == self.id)
        {
            stages
                .filter(|step| record.push_step(step.clone(), elapsed))
                .collect()
        } else {
            stages.collect()
        };
        drop(history);
        for step in &events {
            self.emit(step);
        }
    }

    fn emit(&self, step: &Step) {
        let id = self.id;
        let stage = step.name;
        let outcome = step.outcome;
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        match step.outcome {
            Outcome::Failed => {
                event!(target: "uu_linux_hybrid::operations", Level::ERROR, operation_id = id, stage, ?outcome, elapsed_ms, detail = %step.detail)
            }
            _ => {
                event!(target: "uu_linux_hybrid::operations", Level::INFO, operation_id = id, stage, ?outcome, elapsed_ms, detail = %step.detail)
            }
        }
    }

    pub fn finish_http<T, E>(
        self,
        result: &Result<T, (axum::http::StatusCode, E)>,
        describe: impl FnOnce(&T) -> (Outcome, String),
    ) {
        match result {
            Ok(value) => {
                let (outcome, summary) = describe(value);
                self.finish(outcome, summary);
            }
            Err((code, _)) => {
                let reason = match *code {
                    axum::http::StatusCode::UNAUTHORIZED => "需要登录",
                    axum::http::StatusCode::CONFLICT => "操作冲突或状态已变更",
                    axum::http::StatusCode::TOO_MANY_REQUESTS => "请求间隔过短或已达上限",
                    axum::http::StatusCode::BAD_REQUEST => "输入不符合要求",
                    axum::http::StatusCode::GONE => "本次尝试已过期",
                    axum::http::StatusCode::BAD_GATEWAY => "上游请求或引擎调用未通过",
                    _ => "操作未完成",
                };
                self.finish(
                    Outcome::Failed,
                    format!("{reason}（HTTP {}）。", code.as_u16()),
                );
            }
        }
    }

    pub fn finish(mut self, outcome: Outcome, summary: impl Into<String>) {
        self.record_result(outcome, summary);
    }

    fn record_result(&mut self, outcome: Outcome, summary: impl Into<String>) {
        self.finished = true;
        let summary: String = summary.into().chars().take(384).collect();
        let mut history = self.journal.0.lock().unwrap();
        let elapsed = self.started.elapsed().as_millis();
        if let Some(record) = history
            .operations
            .iter_mut()
            .find(|record| record.id == self.id)
        {
            record.outcome = outcome;
            record.elapsed_ms = Some(elapsed);
            record.summary = summary.clone();
        }
        drop(history);
        let id = self.id;
        let operation = self.name;
        let source = self.source;
        let category = self.category;
        let elapsed_ms = elapsed as u64;
        match outcome {
            Outcome::Failed => {
                event!(target: "uu_linux_hybrid::operations", Level::ERROR, operation_id = id, source, category, operation, ?outcome, elapsed_ms, %summary)
            }
            _ => {
                event!(target: "uu_linux_hybrid::operations", Level::INFO, operation_id = id, source, category, operation, ?outcome, elapsed_ms, %summary)
            }
        }
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        if !self.finished {
            self.record_result(Outcome::Failed, "操作中断，未返回结果。");
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passing_recheck_preserves_the_previous_failure() {
        let journal = Journal::default();
        for (outcome, detail) in [
            (Outcome::Failed, "Windows 错误码 126"),
            (Outcome::Passed, "DLL 加载成功"),
        ] {
            let op = journal.begin("网页", "自检", "离线自检");
            op.check(
                "process",
                Instant::now(),
                Step::new("LocalProxy", outcome, detail),
                vec![],
            );
            op.finish(outcome, detail);
        }
        let snapshot = journal.snapshot();
        assert_eq!(snapshot.checks[0].result.detail, "DLL 加载成功");
        assert_eq!(
            snapshot.operations[1].steps[0].step.detail,
            "Windows 错误码 126"
        );
    }
    #[test]
    fn repeated_stages_are_compacted_within_one_operation() {
        let journal = Journal::default();
        let op = journal.begin("网页", "账号", "扫码登录");
        for _ in 0..4 {
            op.step(Step::new("查询扫码状态", Outcome::Failed, "请求超时"));
        }
        op.finish(Outcome::Skipped, "二维码已过期。");
        let snapshot = journal.snapshot();
        assert_eq!(snapshot.operations[0].steps.len(), 1);
        assert_eq!(snapshot.operations[0].steps[0].count, 4);
    }
}
