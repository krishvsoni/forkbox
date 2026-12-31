use forkbox_core::isolation::IsolationTier;
use forkbox_sandbox::IsolationDriver;
use thiserror::Error;

#[derive(Debug, Error)]
#[error("this machine has no usable {required} isolation or stronger: {}", .rejected.join("; "))]
pub struct NoPlacement {
    pub required: IsolationTier,
    pub rejected: Vec<String>,
}

pub async fn place<'a>(
    drivers: &[&'a dyn IsolationDriver],
    required: IsolationTier,
) -> Result<&'a dyn IsolationDriver, NoPlacement> {
    let mut candidates = drivers.to_vec();
    candidates.sort_by_key(|driver| driver.tier());
    let mut rejected = Vec::new();
    for driver in candidates {
        let tier = driver.tier();
        if tier < required {
            rejected.push(format!("{tier} is too weak"));
            continue;
        }
        match driver.probe().await {
            Ok(()) => return Ok(driver),
            Err(error) => rejected.push(format!("{tier}: {error}")),
        }
    }
    Err(NoPlacement { required, rejected })
}
