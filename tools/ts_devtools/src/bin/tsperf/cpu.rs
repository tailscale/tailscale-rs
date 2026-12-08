//! Process CPU accounting.

use std::time::Instant;

use serde::{Deserialize, Serialize};

/// CPU time used by the whole process over some wall-clock interval.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct CpuUsage {
    pub wall_secs: f64,
    pub user_secs: f64,
    pub system_secs: f64,
}

impl CpuUsage {
    /// CPU seconds per wall second (1.0 = one core fully busy).
    pub fn cores(&self) -> f64 {
        if self.wall_secs > 0.0 {
            (self.user_secs + self.system_secs) / self.wall_secs
        } else {
            0.0
        }
    }

    /// iperf3-style percentages (of one core): total, user, system.
    pub fn percent(&self) -> (f64, f64, f64) {
        if self.wall_secs <= 0.0 {
            return (0.0, 0.0, 0.0);
        }
        let pct = |s: f64| s / self.wall_secs * 100.0;
        (
            pct(self.user_secs + self.system_secs),
            pct(self.user_secs),
            pct(self.system_secs),
        )
    }
}

/// A starting point for measuring [`CpuUsage`].
pub struct CpuMark {
    wall: Instant,
    times: Option<(f64, f64)>,
}

impl CpuMark {
    pub fn now() -> Self {
        Self {
            wall: Instant::now(),
            times: process_times(),
        }
    }

    /// CPU used since this mark. `None` where process CPU times aren't available.
    pub fn usage(&self) -> Option<CpuUsage> {
        let (user0, sys0) = self.times?;
        let (user1, sys1) = process_times()?;

        Some(CpuUsage {
            wall_secs: self.wall.elapsed().as_secs_f64(),
            user_secs: user1 - user0,
            system_secs: sys1 - sys0,
        })
    }
}

/// User and system CPU seconds used by this process so far.
#[cfg(target_os = "linux")]
fn process_times() -> Option<(f64, f64)> {
    // SAFETY: an all-zero rusage is a valid value.
    let mut ru: libc::rusage = unsafe { core::mem::zeroed() };
    // SAFETY: `ru` is a valid out-pointer for getrusage.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    if rc != 0 {
        return None;
    }

    let secs = |tv: libc::timeval| tv.tv_sec as f64 + tv.tv_usec as f64 / 1e6;
    Some((secs(ru.ru_utime), secs(ru.ru_stime)))
}

#[cfg(not(target_os = "linux"))]
fn process_times() -> Option<(f64, f64)> {
    None
}
