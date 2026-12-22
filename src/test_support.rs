//! Fixtures shared by every module's tests.

use crate::diff::Held;

pub fn held<D>(id: &str, value: D) -> Held<D> {
    Held {
        id: id.to_owned(),
        value,
    }
}
