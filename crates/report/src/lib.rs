mod records;
mod render;
mod summary;
mod timeline;

pub use records::{Entry, Log, ReportError, load};
pub use render::{prometheus, text};
pub use summary::{
    Boundary, Cleanup, Denials, Health, LimitCounts, Report, StageTiming, Suspicion, summarize,
};
pub use timeline::timeline;

fn label(value: impl serde::Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "unknown".to_owned(),
    }
}
