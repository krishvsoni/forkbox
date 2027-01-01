use rustix::thread::{
    CapabilitySet, capability_is_in_bounding_set, remove_capability_from_bounding_set,
};

use crate::ConfineError;

pub fn clear_bounding_set() -> Result<(), ConfineError> {
    for index in 0..u64::BITS {
        let capability = CapabilitySet::from_bits_retain(1 << index);
        if capability_is_in_bounding_set(capability).unwrap_or(false) {
            remove_capability_from_bounding_set(capability)?;
        }
    }
    Ok(())
}
