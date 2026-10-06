//! Messages pertaining to supervisors.

use core::time::Duration;

/// Message sent by a supervisor to indicate that the receiving process should terminate.
///
/// If there is a duration set, the
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Terminate(pub Option<Duration>);
