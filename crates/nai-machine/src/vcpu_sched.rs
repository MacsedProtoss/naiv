//! Host-side scheduling telemetry. Never infer CPU time from the number of exits.
use anyhow::{ensure, Context, Result};
use nai_protocol::{VcpuQos, VcpuScheduling};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

extern "C" {
    fn pthread_set_qos_class_self_np(class: u32, relative: i32) -> i32;
    fn qos_class_self() -> u32;
    fn pthread_threadid_np(thread: usize, tid: *mut u64) -> i32;
    fn mach_absolute_time() -> u64;
    fn mach_timebase_info(info: *mut [u32; 2]) -> i32;
}

// Darwin resource_private.h, THSC_TIME_CPI_PER_PERF_LEVEL. Optional private
// interface: resolve only on explicit trace requests, not at VMM load time.
type SelfCounts = unsafe extern "C" fn(u32, *mut u64, usize) -> i32;
type CpuNumber = unsafe extern "C" fn(*mut usize) -> i32;

pub(crate) struct Trace {
    out: BufWriter<File>,
    markers: BufWriter<File>,
    counts: SelfCounts,
    cpu_number: CpuNumber,
    levels: usize,
    last: usize,
    exits: u64,
    next: u64,
    interval: u64,
    flush_at: u64,
}

fn qos_class(qos: VcpuQos) -> Option<u32> {
    // SDK sys/qos.h
    match qos {
        VcpuQos::Inherit => None,
        VcpuQos::UserInteractive => Some(0x21),
        VcpuQos::UserInitiated => Some(0x19),
        VcpuQos::Default => Some(0x15),
        VcpuQos::Utility => Some(0x11),
        VcpuQos::Background => Some(0x09),
    }
}

pub(crate) fn start(
    cfg: VcpuScheduling,
    dir: Option<&Path>,
    index: usize,
) -> Result<Option<Trace>> {
    if let Some(class) = qos_class(cfg.qos) {
        let rc = unsafe { pthread_set_qos_class_self_np(class, 0) };
        ensure!(
            rc == 0,
            "vCPU {index} QoS: {}",
            std::io::Error::from_raw_os_error(rc)
        );
        tracing::info!(cpu=index, requested=?cfg.qos, actual=unsafe { qos_class_self() }, "vCPU QoS");
    }
    if !cfg.trace {
        return Ok(None);
    }
    let dir = dir.context("vCPU tracing requires a host run directory")?;
    let mut levels = 0u32;
    let mut size = std::mem::size_of_val(&levels);
    let mut tid = 0;
    let mut tb = [0u32; 2];
    let (counts, cpu_number) = unsafe {
        let a = libc::dlsym(libc::RTLD_DEFAULT, c"thread_selfcounts".as_ptr());
        let b = libc::dlsym(libc::RTLD_DEFAULT, c"pthread_cpu_number_np".as_ptr());
        ensure!(
            !a.is_null() && !b.is_null(),
            "host does not support vCPU counters"
        );
        ensure!(
            libc::sysctlbyname(
                c"hw.nperflevels".as_ptr(),
                (&mut levels as *mut u32).cast(),
                &mut size,
                std::ptr::null_mut(),
                0
            ) == 0
                && (1..=8).contains(&levels),
            "unsupported host perf levels"
        );
        ensure!(
            pthread_threadid_np(0, &mut tid) == 0 && mach_timebase_info(&mut tb) == 0 && tb[0] != 0,
            "host thread metadata"
        );
        (
            std::mem::transmute::<*mut libc::c_void, SelfCounts>(a),
            std::mem::transmute::<*mut libc::c_void, CpuNumber>(b),
        )
    };
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(dir.join(format!("vcpu-{index}.csv")))?;
    let mut out = BufWriter::new(file);
    writeln!(
        out,
        "# tid={tid} requested={:?} numer={} denom={}",
        cfg.qos, tb[0], tb[1]
    )?;
    write!(out, "mach_ticks,cpu,qos,exits")?;
    for level in 0..levels {
        write!(out, ",level{level}_ticks")?;
    }
    writeln!(out)?;
    let markers = BufWriter::with_capacity(
        65536,
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(dir.join(format!("markers-{index}.csv")))?,
    );
    let mut trace = Trace {
        markers,
        out,
        counts,
        cpu_number,
        levels: levels as usize,
        last: usize::MAX,
        exits: 0,
        next: 0,
        interval: 5_000_000 * tb[1] as u64 / tb[0] as u64,
        flush_at: 0,
    };
    trace.snapshot()?;
    Ok(Some(trace))
}

impl Trace {
    pub(crate) fn marker(&mut self, id: u64, end: u64) -> Result<()> {
        ensure!(
            self.levels == 2 && end <= 1,
            "expected two performance levels"
        );
        let mut data = [0u64; 8];
        let mut cpu = 0;
        let t = unsafe { mach_absolute_time() };
        ensure!(unsafe { (self.cpu_number)(&mut cpu) } == 0, "cpu");
        ensure!(
            unsafe { (self.counts)(4, data.as_mut_ptr(), 64) } == 0,
            "counters"
        );
        write!(self.markers, "{id},{end},{t},{cpu}")?;
        for v in data {
            write!(self.markers, ",{v}")?;
        }
        writeln!(self.markers)?;
        if end == 1 && id.is_multiple_of(100) {
            self.markers.flush()?;
        }
        Ok(())
    }

    pub(crate) fn observe(&mut self) -> Result<()> {
        self.exits += 1;
        self.snapshot()
    }

    // Sample logical CPU after each handled HVF exit. A switch and return
    // entirely inside hv_vcpu_run cannot be counted as an observed migration.
    fn snapshot(&mut self) -> Result<()> {
        let mut cpu = 0;
        ensure!(
            unsafe { (self.cpu_number)(&mut cpu) } == 0,
            "host CPU number unavailable"
        );
        let t = unsafe { mach_absolute_time() };
        if cpu == self.last && t < self.next {
            return Ok(());
        }
        self.last = cpu;
        self.next = t + self.interval;
        let mut data = [0u64; 32];
        ensure!(
            unsafe { (self.counts)(4, data.as_mut_ptr(), self.levels * 32) } == 0,
            "thread_selfcounts: {}",
            std::io::Error::last_os_error()
        );
        write!(
            self.out,
            "{t},{cpu},{},{}",
            unsafe { qos_class_self() },
            self.exits
        )?;
        for row in data.as_chunks::<4>().0.iter().take(self.levels) {
            write!(self.out, ",{}", row[2] + row[3])?;
        }
        writeln!(self.out)?;
        if t >= self.flush_at {
            self.out.flush()?;
            self.flush_at = t + 4 * self.interval;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_needs_no_directory() {
        assert!(start(VcpuScheduling::default(), None, 0).unwrap().is_none());
        let cfg = VcpuScheduling {
            trace: true,
            ..Default::default()
        };
        assert!(start(cfg, None, 0).is_err());
    }

    #[test]
    #[ignore = "requires a Darwin host with thread_selfcounts per performance level"]
    fn vcpu_trace_on_host() {
        std::thread::spawn(|| {
            let dir = tempfile::tempdir().unwrap();
            let cfg = VcpuScheduling {
                qos: VcpuQos::UserInitiated,
                trace: true,
            };
            let mut trace = start(cfg, Some(dir.path()), 3).unwrap().unwrap();
            trace.next = 0;
            trace.observe().unwrap();
            drop(trace);
            let data = std::fs::read_to_string(dir.path().join("vcpu-3.csv")).unwrap();
            let lines: Vec<_> = data.lines().collect();
            assert_eq!(lines.len(), 4);
            assert!(lines[0].contains("requested=UserInitiated"));
            let rows: Vec<Vec<u64>> = lines[2..]
                .iter()
                .map(|line| line.split(',').map(|v| v.parse().unwrap()).collect())
                .collect();
            assert_eq!(rows[0].len(), lines[1].split(',').count());
            assert_eq!(rows[1][2], 0x19);
            assert_eq!(rows[1][3], 1);
            assert!(rows[1][0] >= rows[0][0]);
            assert!(rows[0][4..].iter().zip(&rows[1][4..]).all(|(a, b)| b >= a));
        })
        .join()
        .unwrap();
    }
}
