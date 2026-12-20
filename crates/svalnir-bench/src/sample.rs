//! The resource cost of one running process over time: `svalnir-bench
//! sample`.
//!
//! The command reads `proc_pid_rusage` (`RUSAGE_INFO_V4`) of a process of the
//! same user at a fixed interval and reports, for each interval, the CPU
//! time, the wakes, the bytes written, and the physical footprint and the
//! resident size at the end of the interval. It changes nothing: it only
//! reads the usage record of the process. `docs/VALIDATION.md` section 10
//! and `docs/validation/val-15-budget-proposal.md` use it for the idle cost
//! of the agent and of the GPUI client.

use std::time::{Duration, Instant};

use serde::Serialize;

/// The usage of a process at one time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub process_start_ticks: u64,
    pub billed_energy: u64,
    pub serviced_energy: u64,
    pub bytes_read: u64,
    /// User and system CPU time, in nanoseconds.
    pub cpu_nanoseconds: u64,
    /// Package idle wakes plus interrupt wakes.
    pub wakes: u64,
    /// Bytes that the process wrote to storage.
    pub bytes_written: u64,
    /// The physical footprint, in bytes.
    pub phys_footprint: u64,
    /// The resident size, in bytes.
    pub resident_size: u64,
}

/// One interval of a sample run.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Interval {
    /// The end of the interval, in seconds since the first read.
    pub end_seconds: f64,
    pub billed_energy_delta: Option<u64>,
    pub serviced_energy_delta: Option<u64>,
    /// The CPU time of the interval, in milliseconds.
    pub cpu_milliseconds: f64,
    /// The wakes of the interval.
    pub wakes: u64,
    pub bytes_read: u64,
    /// The bytes written in the interval.
    pub bytes_written: u64,
    /// The physical footprint at the end of the interval, in bytes.
    pub phys_footprint: u64,
    /// The resident size at the end of the interval, in bytes.
    pub resident_size: u64,
}

/// The statistics of one measure over the intervals.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Statistic {
    /// The mean.
    pub mean: f64,
    /// The 99th percentile (nearest rank).
    pub p99: f64,
    /// The largest value.
    pub max: f64,
}

/// The report of `svalnir-bench sample`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SampleReport {
    /// The process.
    pub pid: i32,
    /// The length of one interval, in seconds.
    pub interval_seconds: u64,
    /// Each interval, in order.
    pub intervals: Vec<Interval>,
    /// CPU time for each interval, in milliseconds.
    pub cpu_milliseconds: Statistic,
    /// CPU time as a share of one core: the CPU time of the run divided by
    /// its duration, in percent.
    pub cpu_percent_of_one_core: f64,
    /// Wakes for each interval.
    pub wakes: Statistic,
    pub bytes_read: Statistic,
    /// Bytes written for each interval.
    pub bytes_written: Statistic,
    /// The physical footprint at the ends of the intervals, in bytes.
    pub phys_footprint: Statistic,
    /// The resident size at the ends of the intervals, in bytes.
    pub resident_size: Statistic,
    /// Whether the process exited before the last interval.
    pub exited_early: bool,
}

/// The reason a sample run failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleError {
    /// The first read of the usage failed: no such process, or a process of
    /// another user.
    Unreadable(i32),
    ProcessChanged,
    CounterReset,
    /// The time base of the CPU times is not known.
    Timebase,
}

impl std::fmt::Display for SampleError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(pid) => {
                write!(formatter, "the usage of the process {pid} cannot be read")
            }
            Self::ProcessChanged => formatter.write_str("the process generation changed"),
            Self::CounterReset => formatter.write_str("a process usage counter decreased"),
            Self::Timebase => formatter.write_str("the time base of the CPU times cannot be read"),
        }
    }
}

impl std::error::Error for SampleError {}

/// The ratio that converts a CPU time of `rusage_info` to nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timebase {
    numerator: u32,
    denominator: u32,
}

impl Timebase {
    /// The time base of this host.
    ///
    /// # Errors
    ///
    /// [`SampleError::Timebase`] when the call fails or gives a zero.
    #[cfg(target_os = "macos")]
    pub fn host() -> Result<Self, SampleError> {
        /// The C layout of `struct mach_timebase_info`.
        #[repr(C)]
        struct MachTimebaseInfo {
            numerator: u32,
            denominator: u32,
        }
        unsafe extern "C" {
            /// `kern_return_t mach_timebase_info(mach_timebase_info_t info)`.
            fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
        }
        let mut info = MachTimebaseInfo {
            numerator: 0,
            denominator: 0,
        };
        // SAFETY: `info` is a valid, writable `mach_timebase_info` for the
        // call, which writes its two fields and keeps no pointer.
        let status: libc::c_int = unsafe { mach_timebase_info(&raw mut info) };
        if status != 0 || info.numerator == 0 || info.denominator == 0 {
            return Err(SampleError::Timebase);
        }
        Ok(Self {
            numerator: info.numerator,
            denominator: info.denominator,
        })
    }

    /// The time base of a host with no Mach time: none.
    ///
    /// # Errors
    ///
    /// Always [`SampleError::Timebase`].
    #[cfg(not(target_os = "macos"))]
    pub fn host() -> Result<Self, SampleError> {
        Err(SampleError::Timebase)
    }

    /// Converts a time in Mach units to nanoseconds, saturating.
    #[must_use]
    pub fn nanoseconds(self, mach: u64) -> u64 {
        let value: u128 =
            u128::from(mach) * u128::from(self.numerator) / u128::from(self.denominator);
        u64::try_from(value).unwrap_or(u64::MAX)
    }
}

/// Reads the usage of `pid`. `None` when the process does not exist or the
/// caller may not read it.
#[cfg(target_os = "macos")]
#[must_use]
pub fn read_usage(pid: i32, timebase: Timebase) -> Option<Usage> {
    let mut info: std::mem::MaybeUninit<libc::rusage_info_v4> = std::mem::MaybeUninit::zeroed();
    // SAFETY: `info` is valid for a write of one `rusage_info_v4`, which is
    // the layout of `RUSAGE_INFO_V4`; the call keeps no pointer.
    let status: libc::c_int =
        unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, info.as_mut_ptr().cast()) };
    if status != 0 {
        return None;
    }
    // SAFETY: the call succeeded, so it wrote the record; the record was
    // zeroed before, so each field has a defined value.
    let info: libc::rusage_info_v4 = unsafe { info.assume_init() };
    Some(Usage {
        process_start_ticks: info.ri_proc_start_abstime,
        billed_energy: info.ri_billed_energy,
        serviced_energy: info.ri_serviced_energy,
        bytes_read: info.ri_diskio_bytesread,
        cpu_nanoseconds: timebase
            .nanoseconds(info.ri_user_time.saturating_add(info.ri_system_time)),
        wakes: info
            .ri_pkg_idle_wkups
            .saturating_add(info.ri_interrupt_wkups),
        bytes_written: info.ri_diskio_byteswritten,
        phys_footprint: info.ri_phys_footprint,
        resident_size: info.ri_resident_size,
    })
}

/// A host with no `proc_pid_rusage`: no usage.
#[cfg(not(target_os = "macos"))]
#[must_use]
pub fn read_usage(_pid: i32, _timebase: Timebase) -> Option<Usage> {
    None
}

/// The interval between two reads.
pub fn interval(
    previous: Usage,
    current: Usage,
    end_seconds: f64,
) -> Result<Interval, SampleError> {
    if previous.process_start_ticks == 0
        || previous.process_start_ticks != current.process_start_ticks
    {
        return Err(SampleError::ProcessChanged);
    }
    let delta = |new: u64, old: u64| new.checked_sub(old).ok_or(SampleError::CounterReset);
    let cpu_time = Duration::from_nanos(delta(current.cpu_nanoseconds, previous.cpu_nanoseconds)?);
    let energy = |new, old| delta(new, old).map(|value| (new != 0).then_some(value));
    Ok(Interval {
        end_seconds,
        billed_energy_delta: energy(current.billed_energy, previous.billed_energy)?,
        serviced_energy_delta: energy(current.serviced_energy, previous.serviced_energy)?,
        cpu_milliseconds: cpu_time.as_secs_f64() * 1_000.0,
        wakes: delta(current.wakes, previous.wakes)?,
        bytes_read: delta(current.bytes_read, previous.bytes_read)?,
        bytes_written: delta(current.bytes_written, previous.bytes_written)?,
        phys_footprint: current.phys_footprint,
        resident_size: current.resident_size,
    })
}

/// The mean, the 99th percentile (nearest rank), and the largest value.
/// All zero with no value.
#[must_use]
pub fn statistic(values: &[f64]) -> Statistic {
    if values.is_empty() {
        return Statistic {
            mean: 0.0,
            p99: 0.0,
            max: 0.0,
        };
    }
    let mut sorted: Vec<f64> = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    #[expect(
        clippy::cast_precision_loss,
        reason = "the number of intervals is small"
    )]
    let count: f64 = sorted.len() as f64;
    let mean: f64 = sorted.iter().sum::<f64>() / count;
    // The nearest rank: the smallest value with at least 99 % of the
    // values at or below it.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the rank is between 1 and the number of values"
    )]
    let rank: usize = ((0.99 * count).ceil() as usize).clamp(1, sorted.len());
    Statistic {
        mean,
        p99: sorted[rank - 1],
        max: sorted[sorted.len() - 1],
    }
}

/// Builds the report from the intervals.
#[must_use]
pub fn report(
    pid: i32,
    interval_seconds: u64,
    intervals: Vec<Interval>,
    exited_early: bool,
) -> SampleReport {
    let pick = |value: fn(&Interval) -> f64| -> Vec<f64> { intervals.iter().map(value).collect() };
    #[expect(
        clippy::cast_precision_loss,
        reason = "the byte counts of one run are far below 2^52"
    )]
    let (read, written, footprint, resident) = (
        pick(|interval| interval.bytes_read as f64),
        pick(|interval| interval.bytes_written as f64),
        pick(|interval| interval.phys_footprint as f64),
        pick(|interval| interval.resident_size as f64),
    );
    #[expect(
        clippy::cast_precision_loss,
        reason = "the wake counts of one interval are small"
    )]
    let wakes: Vec<f64> = pick(|interval| interval.wakes as f64);
    let cpu: Vec<f64> = pick(|interval| interval.cpu_milliseconds);
    let duration_seconds: f64 = intervals.last().map_or(0.0, |last| last.end_seconds);
    let cpu_percent_of_one_core: f64 = if duration_seconds > 0.0 {
        cpu.iter().sum::<f64>() / 1000.0 / duration_seconds * 100.0
    } else {
        0.0
    };
    SampleReport {
        pid,
        interval_seconds,
        cpu_milliseconds: statistic(&cpu),
        cpu_percent_of_one_core,
        wakes: statistic(&wakes),
        bytes_read: statistic(&read),
        bytes_written: statistic(&written),
        phys_footprint: statistic(&footprint),
        resident_size: statistic(&resident),
        intervals,
        exited_early,
    }
}

/// Reads the usage of `pid` every `every` for `count` intervals. Stops
/// early, with `exited_early`, when the process goes away.
///
/// # Errors
///
/// [`SampleError`] when the time base or the first read fails.
pub fn run(pid: i32, every: Duration, count: u32) -> Result<SampleReport, SampleError> {
    let timebase: Timebase = Timebase::host()?;
    let start: Instant = Instant::now();
    let mut previous: Usage = read_usage(pid, timebase).ok_or(SampleError::Unreadable(pid))?;
    let mut intervals: Vec<Interval> = Vec::new();
    let mut exited_early: bool = false;
    for index in 1..=count {
        let due: Instant = start + every * index;
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
        let Some(current) = read_usage(pid, timebase) else {
            exited_early = true;
            break;
        };
        intervals.push(interval(previous, current, start.elapsed().as_secs_f64())?);
        previous = current;
    }
    Ok(report(pid, every.as_secs(), intervals, exited_early))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(cpu_nanoseconds: u64, wakes: u64, bytes_written: u64) -> Usage {
        Usage {
            process_start_ticks: 1,
            billed_energy: 0,
            serviced_energy: 0,
            bytes_read: 2,
            cpu_nanoseconds,
            wakes,
            bytes_written,
            phys_footprint: 10,
            resident_size: 20,
        }
    }

    #[test]
    fn energy_counters_stay_separate_and_an_absent_signal_is_unknown() {
        let zero = usage(0, 0, 0);
        let unknown = interval(zero, zero, 1.0).unwrap();
        assert_eq!(unknown.billed_energy_delta, None);
        assert_eq!(unknown.serviced_energy_delta, None);
        let first = Usage {
            billed_energy: 50,
            serviced_energy: 12,
            ..zero
        };
        let last = Usage {
            billed_energy: 90,
            serviced_energy: 14,
            ..first
        };
        let measured = interval(first, last, 1.0).unwrap();
        assert_eq!(measured.billed_energy_delta, Some(40));
        assert_eq!(measured.serviced_energy_delta, Some(2));
        assert_eq!(interval(last, first, 1.0), Err(SampleError::CounterReset));
    }

    #[test]
    fn a_counter_reset_or_pid_reuse_invalidates_the_interval() {
        let prior = usage(5, 5, 5);
        for now in [
            usage(1, 5, 5),
            usage(5, 2, 5),
            usage(5, 5, 3),
            Usage {
                bytes_read: 0,
                ..prior
            },
        ] {
            assert_eq!(interval(prior, now, 1.0), Err(SampleError::CounterReset));
        }
        let other = Usage {
            process_start_ticks: 20,
            ..usage(60, 60, 60)
        };
        assert_eq!(
            interval(prior, other, 1.0),
            Err(SampleError::ProcessChanged)
        );
    }

    #[test]
    fn an_interval_is_the_difference_of_two_reads() {
        let first = interval(
            usage(1_000_000, 5, 100),
            Usage {
                bytes_read: 42,
                ..usage(4_000_000, 9, 400)
            },
            60.0,
        )
        .unwrap();
        assert!((first.cpu_milliseconds - 3.0).abs() < f64::EPSILON);
        assert_eq!((first.wakes, first.bytes_written), (4, 300));
        assert_eq!(first.bytes_read, 40);
    }

    #[test]
    fn the_statistic_has_the_mean_the_nearest_rank_and_the_maximum() {
        let values: Vec<f64> = (1..=100).map(f64::from).collect();
        let result: Statistic = statistic(&values);
        assert!((result.mean - 50.5).abs() < 1e-9);
        assert!((result.p99 - 99.0).abs() < f64::EPSILON);
        assert!((result.max - 100.0).abs() < f64::EPSILON);
        assert_eq!(statistic(&[]).max, 0.0);
        let one: Statistic = statistic(&[7.0]);
        assert!((one.p99 - 7.0).abs() < f64::EPSILON);
    }

    #[test]
    fn the_report_gives_the_share_of_one_core() {
        let intervals: Vec<Interval> = vec![
            interval(usage(0, 0, 0), usage(600_000_000, 10, 0), 60.0).unwrap(),
            interval(
                usage(600_000_000, 10, 0),
                usage(1_200_000_000, 30, 0),
                120.0,
            )
            .unwrap(),
        ];
        let result: SampleReport = report(1, 60, intervals, false);
        // 1.2 s of CPU time in 120 s is 1 % of one core.
        assert!((result.cpu_percent_of_one_core - 1.0).abs() < 1e-9);
        assert!((result.wakes.max - 20.0).abs() < f64::EPSILON);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_own_process_has_a_usage() {
        let timebase: Timebase = Timebase::host().unwrap();
        let usage: Usage = read_usage(std::process::id().try_into().unwrap(), timebase).unwrap();
        assert!(usage.phys_footprint > 0);
        assert!(usage.cpu_nanoseconds > 0);
    }
}
