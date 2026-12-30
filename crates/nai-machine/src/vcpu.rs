//! Multi-vCPU HVF execution loop, PSCI/WFI/sysreg trap handling, and ISV=1/ISV=0 MMIO emulation.

use crate::boot::BootHandover;
use crate::memory::SecondaryStart;
use crate::VmMachine;
use anyhow::{bail, Context, Result};
use nai_hvf::ffi::{
    hv_exit_reason_t, HV_REG_CPSR, HV_SYS_REG_SCTLR_EL1, HV_SYS_REG_TCR_EL1, HV_SYS_REG_TTBR0_EL1,
    HV_SYS_REG_TTBR1_EL1,
};
use nai_hvf::{
    decode_arm64_mmio, handle_psci, El1TranslationRegs, GuestPhysReader, HvfVcpu, MmioRegKind,
    PsciAction, SyndromeDataAbort, VcpuState,
};
use nai_snapshot::VmStateBlob;
use parking_lot::{Condvar, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

impl<M: crate::Machine> VmMachine<M> {
    /// Execute ALL vCPUs (`0..config.cpus`) concurrently until shutdown or error,
    /// honoring `PSCI CPU_ON` (with 5-key PAC inheritance) and live pause/snapshot/resume.
    pub fn run_live(
        self: &Arc<Self>,
        handover: BootHandover,
        restored_blob: Option<VmStateBlob>,
    ) -> Result<()> {
        self.run_live_in(handover, restored_blob, None, || Ok(()))
    }

    /// The host run directory is supplied by the VMM, not by the guest.
    pub fn run_live_in(
        self: &Arc<Self>,
        handover: BootHandover,
        restored_blob: Option<VmStateBlob>,
        run_dir: Option<&std::path::Path>,
        ready: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let nr_cpus = self.config.vm.cpus.max(1) as usize;
        let scheduling = self.config.runtime.vcpu_scheduling;
        if let Some(blob) = &restored_blob {
            anyhow::ensure!(!blob.gic_state.is_empty(), "missing GIC state");
            crate::snapshot::validate_cpus(&blob.vcpus, nr_cpus)?;
        }

        // Ordered creation gate so vCPU 0..nr_cpus call `hv_vcpu_create` in strict ascending index order
        let create_turn = Arc::new((Mutex::new(0usize), Condvar::new()));
        let created_barrier = Arc::new((Mutex::new(0usize), Condvar::new()));
        let gic_barrier = Arc::new(GicRestoreBarrier::new());
        let vtimer_shift = Arc::new(AtomicU64::new(0));

        // Each initialized CPU sends a release handle. An early error drops
        // its sender and aborts startup without executing guest instructions.
        let (initialized, registrations) = std::sync::mpsc::channel();
        let mut threads = Vec::with_capacity(nr_cpus);
        for cpu_idx in 0..nr_cpus {
            let machine = Arc::clone(self);
            let saved_vcpu = restored_blob
                .as_ref()
                .map(|blob| blob.vcpus[cpu_idx].clone());
            let create_t = Arc::clone(&create_turn);
            let created_b = Arc::clone(&created_barrier);
            let gic_b = Arc::clone(&gic_barrier);
            let vt_shift = Arc::clone(&vtimer_shift);
            let blob_for_cpu0 = if cpu_idx == 0 {
                restored_blob.clone()
            } else {
                None
            };

            let initialized = initialized.clone();
            let trace_dir = run_dir.map(std::path::Path::to_owned);
            let handle = std::thread::Builder::new()
                .name(format!("nai-vcpu-{cpu_idx}"))
                .spawn(move || -> Result<()> {
                    {
                        let (mu, cv) = &*create_t;
                        let mut turn = mu.lock();
                        while *turn != cpu_idx && !machine.shutdown_flag.load(Ordering::Acquire) {
                            cv.wait(&mut turn);
                        }
                    }
                    if machine.shutdown_flag.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    let (vcpu, mut trace) = match crate::vcpu_sched::start(
                        scheduling, trace_dir.as_deref(), cpu_idx,
                    )
                    .and_then(|trace| {
                        HvfVcpu::create(cpu_idx as u32, machine.vm.has_gic())
                            .map(|vcpu| (vcpu, trace))
                            .with_context(|| format!("create vCPU {cpu_idx}"))
                    })
                    {
                        Ok(v) => v,
                        Err(err) => {
                            machine.shutdown_flag.store(true, Ordering::Release);
                            {
                                let (mu, cv) = &*create_t;
                                *mu.lock() = nr_cpus;
                                cv.notify_all();
                            }
                            {
                                let (mu, cv) = &*created_b;
                                *mu.lock() = nr_cpus;
                                cv.notify_all();
                            }
                            gic_b.mark_failed(format!("{err:#}"));
                            return Err(err);
                        }
                    };
                    // Ensure MPIDR_EL1 Aff0 matches cpu_idx (AppleARMGICv3 matches GICR_TYPER affinity)
                    let mpidr = 0x8000_0000u64 | (cpu_idx as u64);
                    let _ = vcpu.set_sys_reg(nai_hvf::ffi::HV_SYS_REG_MPIDR_EL1, mpidr);
                    let actual_mpidr = vcpu
                        .get_sys_reg(nai_hvf::ffi::HV_SYS_REG_MPIDR_EL1)
                        .unwrap_or(0);
                    let mut redist_base: u64 = 0;
                    let rrc = unsafe {
                        nai_hvf::ffi::hv_gic_get_redistributor_base(
                            vcpu.raw_handle(),
                            &mut redist_base,
                        )
                    };
                    tracing::info!(
                        cpu = cpu_idx,
                        handle = vcpu.raw_handle(),
                        mpidr = format_args!("{actual_mpidr:#x}"),
                        redist_base = format_args!("{redist_base:#x}"),
                        redist_rc = rrc,
                        "vCPU created"
                    );
                    machine.control.register_handle(cpu_idx, vcpu.raw_handle());
                    {
                        let (mu, cv) = &*create_t;
                        let mut turn = mu.lock();
                        *turn += 1;
                        cv.notify_all();
                    }

                    // Wait for all vCPUs to exist before restoring GIC state
                    {
                        let (mu, cv) = &*created_b;
                        let mut c = mu.lock();
                        *c += 1;
                        cv.notify_all();
                        if cpu_idx == 0 {
                            while *c < nr_cpus && !machine.shutdown_flag.load(Ordering::Acquire) {
                                cv.wait(&mut c);
                            }
                        }
                    }

                    if cpu_idx == 0 {
                        if machine.shutdown_flag.load(Ordering::Acquire) {
                            gic_b.mark_failed("vCPU creation aborted before GIC restore");
                            return Ok(());
                        }
                        if let Some(ref blob) = blob_for_cpu0 {
                            if !blob.gic_state.is_empty() {
                                if let Err(e) = machine.vm.restore_gic_state(&blob.gic_state) {
                                    let msg = format!(
                                        "restore_gic_state failed (fail-closed; snapshot GICv3 blob of {} bytes incompatible with host HVF): {e}",
                                        blob.gic_state.len()
                                    );
                                    tracing::error!(
                                        error = %e,
                                        len = blob.gic_state.len(),
                                        "restore_gic_state failed; aborting restore (fail-closed)"
                                    );
                                    machine.shutdown_flag.store(true, Ordering::Release);
                                    gic_b.mark_failed(msg.clone());
                                    return Err(anyhow::anyhow!(msg));
                                }
                                tracing::info!(len = blob.gic_state.len(), "GICv3 state restored");
                            }
                            if blob.saved_host_cntpct != 0 {
                                let shift = compute_vtimer_shift(
                                    blob.saved_host_cntpct,
                                    host_vtimer_reference(),
                                );
                                vt_shift.store(shift, Ordering::Release);
                                tracing::info!(
                                    shift_ticks = shift as i64,
                                    shift_secs =
                                        (shift as i64) as f64 / crate::adt::TIMEBASE_HZ as f64,
                                    "shifted vtimer_offset for seamless CNTVCT_EL0 continuity"
                                );
                            }
                        }
                        gic_b.mark_ready();
                    } else if gic_b.wait_ready().is_err() {
                        // CPU 0 failed closed during GICv3 restore; exit cleanly without entering guest.
                        return Ok(());
                    }

                    let mut powered_on = if let Some(ref st) = saved_vcpu {
                        if let Err(err) = vcpu.restore_state(st) {
                            machine.shutdown_flag.store(true, Ordering::Release);
                            return Err(err.into());
                        }
                        let shift = vt_shift.load(Ordering::Acquire);
                        if shift != 0 {
                            if let Err(err) =
                                vcpu.set_vtimer_offset(st.vtimer_offset.wrapping_add(shift))
                            {
                                machine.shutdown_flag.store(true, Ordering::Release);
                                return Err(err.into());
                            }
                        }
                        st.powered_on
                    } else if cpu_idx == 0 {
                        vcpu.set_pc(handover.entry_pc)?;
                        vcpu.set_x(0, handover.x0)?;
                        vcpu.set_reg(HV_REG_CPSR, 0x3c5)?; // EL1h, DAIF masked
                        true
                    } else {
                        false
                    };

                    let (release, gate) = std::sync::mpsc::channel::<()>();
                    initialized.send(release).map_err(|_|anyhow::anyhow!("startup cancelled"))?;
                    drop(initialized);
                    gate.recv().context("startup cancelled")?;
                    while !machine.shutdown_flag.load(Ordering::Relaxed) {
                        machine.control.check_pause_point(&vcpu, &machine.vcpu_states, powered_on);
                        if machine.shutdown_flag.load(Ordering::Relaxed) {
                            break;
                        }

                        if !powered_on {
                            // Secondary vCPU waits for PSCI CPU_ON or pause/shutdown
                            let (mu, cv) = &*machine.secondary_starts;
                            let mut starts = mu.lock();
                            if let Some(start) = starts[cpu_idx].take() {
                                drop(starts);
                                vcpu.set_reg(HV_REG_CPSR, 0x3c5)?;
                                vcpu.set_pc(start.entry_point)?;
                                vcpu.set_x(0, start.context_id)?;
                                let _ = vcpu.set_pac_keys(&start.pac_keys);
                                powered_on = true;
                                tracing::info!(
                                    cpu = cpu_idx,
                                    entry = format_args!("{:#x}", start.entry_point),
                                    "secondary vCPU powered on via PSCI CPU_ON (PAC keys inherited)"
                                );
                            } else {
                                cv.wait_for(&mut starts, Duration::from_millis(20));
                                continue;
                            }
                        }

                        let keep_going = machine.step_vcpu(&vcpu, cpu_idx, &mut powered_on, trace.as_mut())?;
                        if let Some(recorder) = &mut trace {
                            if let Err(err) = recorder.observe() {
                                tracing::error!(cpu = cpu_idx, %err, "vCPU trace stopped");
                                trace = None;
                            }
                        }
                        if !keep_going {
                            break;
                        }
                    }

                    machine.vcpu_states.lock()[cpu_idx] = vcpu.save_state(powered_on).ok();
                    Ok(())
                })?;
            threads.push(handle);
        }

        drop(initialized);
        let gates: Vec<_> = registrations.into_iter().collect();
        let startup = if gates.len() == nr_cpus {
            ready()
        } else {
            Err(anyhow::anyhow!("vCPU initialization failed"))
        };
        if startup.is_ok() {
            for gate in gates {
                let _ = gate.send(());
            }
        } else {
            drop(gates);
        }
        let mut first_err = None;
        for t in threads {
            match t.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "vCPU thread error");
                    machine_err_capture(&mut first_err, e);
                }
                Err(_) => {
                    machine_err_capture(&mut first_err, anyhow::anyhow!("vCPU thread panicked"));
                }
            }
        }

        if let Some(e) = first_err {
            return Err(e);
        }
        startup
    }

    /// Execute one `hv_vcpu_run` iteration and handle the exit reason.
    /// Returns `Ok(false)` when this vCPU should terminate.
    fn step_vcpu(
        &self,
        vcpu: &HvfVcpu,
        cpu_idx: usize,
        powered_on: &mut bool,
        trace: Option<&mut crate::vcpu_sched::Trace>,
    ) -> Result<bool> {
        let exit = vcpu.run()?;
        match exit.reason {
            hv_exit_reason_t::Canceled => Ok(true),
            hv_exit_reason_t::VtimerActivated => {
                // With native HVF GICv3, vtimer PPI is handled automatically; if triggered
                // directly, unmasking prevents a stuck timer loop.
                let _ = vcpu.set_vtimer_mask(false);
                Ok(true)
            }
            hv_exit_reason_t::Exception => {
                let syn = exit.exception.syndrome;
                let ec = ((syn >> 26) & 0x3f) as u8;
                match ec {
                    0x24 => {
                        // Data Abort from lower EL -> MMIO
                        let da = SyndromeDataAbort::parse(syn);
                        let gpa = exit.exception.physical_address;
                        if da.isv {
                            self.handle_isv1_mmio(vcpu, gpa, da)?;
                        } else {
                            self.handle_isv0_mmio(vcpu, gpa)?;
                        }
                    }
                    0x16 | 0x17 => {
                        // Deterministic self-test checkpoint (`hvc #0x4e41` = "NA")
                        if ec == 0x16 && (syn & 0xffff) == 0x4e41 {
                            return Ok(false);
                        }
                        // naiOS zero-driver hypercall (`hvc #0x4e42` = "NB"):
                        //   X0=0 (PING)       -> X0 = 0x4e42_0001
                        //   X0=1 (FREE_RANGE) -> X1=gpa, X2=len -> X0=bytes_reclaimed
                        //   X0=2 (FREE_BATCH) -> X1=desc_gpa, X2=count (<=512) -> X0=bytes_reclaimed
                        if ec == 0x16 && (syn & 0xffff) == 0x4e42 {
                            let op = vcpu.get_x(0)?;
                            let x1 = vcpu.get_x(1)?;
                            let x2 = vcpu.get_x(2)?;
                            if op == 0x4e43 {
                                let ok = trace.is_some_and(|t| t.marker(x1, x2).is_ok());
                                vcpu.set_x(0, if ok { op } else { u64::MAX })?;
                                return Ok(true);
                            }
                            let ret = self.handle_naios_hvc(op, x1, x2);
                            vcpu.set_x(0, ret)?;
                            return Ok(true);
                        }
                        #[cfg(feature = "apfs-ring")]
                        if ec == 0x16 && std::env::var_os("NAI_APFS_SESSION").is_some() {
                            match syn & 0xffff {
                                0x4e44 => {
                                    let result = crate::apfs_ring::hvc(
                                        &self.memory,
                                        &self.root_disk,
                                        vcpu.get_x(0)?,
                                        vcpu.get_x(1)?,
                                    );
                                    vcpu.set_x(0, result)?;
                                    return Ok(true);
                                }
                                0x4e43 => {
                                    tracing::info!(
                                        "COPY_HVC {} {} {} {}",
                                        vcpu.get_x(0)?,
                                        vcpu.get_x(1)?,
                                        vcpu.get_x(2)?,
                                        vcpu.get_x(3)?
                                    );
                                    vcpu.set_x(0, 0)?;
                                    return Ok(true);
                                }
                                _ => {}
                            }
                        }
                        // HVC64 / SMC64 -> PSCI / SMCCC
                        let x0 = vcpu.get_x(0)?;
                        let x1 = vcpu.get_x(1)?;
                        let x2 = vcpu.get_x(2)?;
                        let x3 = vcpu.get_x(3)?;
                        let pac = vcpu.get_pac_keys().unwrap_or_default();
                        match handle_psci(x0, x1, x2, x3, pac) {
                            PsciAction::Reply(ret) => {
                                vcpu.set_x(0, ret)?;
                                if ec == 0x17 {
                                    vcpu.advance_pc(4)?;
                                }
                            }
                            PsciAction::AffinityInfo { target_mpidr } => {
                                let target_idx = (target_mpidr & 0xff) as usize;
                                let nr_cpus = self.config.vm.cpus.max(1) as usize;
                                let ret = if target_idx < nr_cpus {
                                    0u64
                                } else {
                                    (-2i64) as u64
                                };
                                vcpu.set_x(0, ret)?;
                                if ec == 0x17 {
                                    vcpu.advance_pc(4)?;
                                }
                            }
                            PsciAction::CpuOn {
                                target_mpidr,
                                entry_point,
                                context_id,
                                caller_pac_keys,
                            } => {
                                let target_idx = (target_mpidr & 0xff) as usize;
                                let nr_cpus = self.config.vm.cpus.max(1) as usize;
                                if target_idx == 0 || target_idx >= nr_cpus {
                                    vcpu.set_x(0, (-2i64) as u64)?; // PSCI_INVALID_PARAMETERS
                                } else {
                                    let (mu, cv) = &*self.secondary_starts;
                                    let mut starts = mu.lock();
                                    starts[target_idx] = Some(SecondaryStart {
                                        entry_point,
                                        context_id,
                                        pac_keys: caller_pac_keys,
                                    });
                                    cv.notify_all();
                                    vcpu.set_x(0, 0)?; // PSCI_SUCCESS
                                }
                                if ec == 0x17 {
                                    vcpu.advance_pc(4)?;
                                }
                            }
                            PsciAction::CpuOff => {
                                tracing::info!(vcpu = cpu_idx, "PSCI CPU_OFF");
                                *powered_on = false;
                                vcpu.set_x(0, 0)?;
                            }
                            PsciAction::SystemOff => {
                                let pc = vcpu.get_pc().unwrap_or(0);
                                tracing::info!(
                                    vcpu = cpu_idx,
                                    pc = format_args!("{:#x}", pc),
                                    x0 = format_args!("{:#x}", x0),
                                    "PSCI SYSTEM_OFF"
                                );
                                self.shutdown_flag.store(true, Ordering::SeqCst);
                                self.control.request_shutdown();
                                return Ok(false);
                            }
                            PsciAction::SystemReset => {
                                let pc = vcpu.get_pc().unwrap_or(0);
                                tracing::error!(
                                    vcpu = cpu_idx,
                                    pc = format_args!("{:#x}", pc),
                                    x0 = format_args!("{:#x}", x0),
                                    "PSCI SYSTEM_RESET (unexpected guest reboot or kernel panic)"
                                );
                                self.shutdown_flag.store(true, Ordering::SeqCst);
                                self.control.request_shutdown();
                                return Err(anyhow::anyhow!(
                                    "guest triggered PSCI SYSTEM_RESET (vcpu={cpu_idx}, pc={pc:#x}, x0={x0:#x})"
                                ));
                            }
                        }
                    }
                    0x18 => {
                        // Trapped MSR/MRS (Apple IMPDEF / PMU / debug sysregs):
                        // ISS bit 0: direction (1 = MRS read, 0 = MSR write), bits [9:5] = Rt
                        let iss = (syn & 0x01ff_ffff) as u32;
                        let is_read = (iss & 1) != 0;
                        let rt = ((iss >> 5) & 0x1f) as u8;
                        if is_read && rt != 31 {
                            vcpu.set_x(rt, 0)?;
                        }
                        vcpu.advance_pc(4)?;
                    }
                    0x3c => {
                        // BRK #imm -> debug halt / clean snapshot point
                        tracing::info!(
                            cpu = cpu_idx,
                            pc = format_args!("{:#x}", vcpu.get_pc()?),
                            "guest hit BRK"
                        );
                        vcpu.advance_pc(4)?;
                        return Ok(false);
                    }
                    0x01 => {
                        // WFI/WFE trapped: advance PC and yield briefly so we don't busy-burn CPU
                        vcpu.advance_pc(4)?;
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    other => {
                        let pc = vcpu.get_pc()?;
                        bail!(
                            "unhandled vCPU {cpu_idx} exception EC={other:#x} syndrome={syn:#x} pc={pc:#x} ipa={:#x}",
                            exit.exception.physical_address
                        );
                    }
                }
                Ok(true)
            }
            hv_exit_reason_t::Unknown => {
                bail!("HVF returned HV_EXIT_REASON_UNKNOWN on vCPU {cpu_idx}");
            }
        }
    }

    /// Execute vCPU 0 synchronously until it halts (`SYSTEM_OFF`, `BRK`, or `max_exits`).
    /// Used by `--self-test-hvf` deterministic single-vCPU verification.
    pub fn run_vcpu0_until_stop(
        &self,
        entry_pc: u64,
        restore_state: Option<&VcpuState>,
        max_exits: u64,
    ) -> Result<VcpuState> {
        let vcpu = HvfVcpu::create(0, self.vm.has_gic()).context("create vCPU 0")?;
        if let Some(st) = restore_state {
            vcpu.restore_state(st)?;
        } else {
            vcpu.set_pc(entry_pc)?;
            vcpu.set_reg(HV_REG_CPSR, 0x3c5)?;
        }

        let mut powered_on = true;
        for _ in 0..max_exits {
            if self.shutdown_flag.load(Ordering::Relaxed) {
                break;
            }
            if !self.step_vcpu(&vcpu, 0, &mut powered_on, None)? {
                break;
            }
        }

        let saved = vcpu.save_state(true)?;
        self.vcpu_states.lock()[0] = Some(saved.clone());
        Ok(saved)
    }

    fn handle_isv1_mmio(&self, vcpu: &HvfVcpu, gpa: u64, da: SyndromeDataAbort) -> Result<()> {
        if da.is_write {
            let val = if da.srt == 31 { 0 } else { vcpu.get_x(da.srt)? };
            self.bus.write(gpa, da.access_size, val);
        } else {
            let mut val = self.bus.read(gpa, da.access_size);
            if da.sign_extend {
                val = sign_extend(val, da.access_size, da.sf);
            }
            if da.srt != 31 {
                vcpu.set_x(da.srt, val)?;
            }
        }
        vcpu.advance_pc(4)?;
        Ok(())
    }

    fn handle_isv0_mmio(&self, vcpu: &HvfVcpu, gpa: u64) -> Result<()> {
        let pc = vcpu.get_pc()?;
        let regs = El1TranslationRegs {
            sctlr_el1: vcpu.get_sys_reg(HV_SYS_REG_SCTLR_EL1)?,
            ttbr0_el1: vcpu.get_sys_reg(HV_SYS_REG_TTBR0_EL1)?,
            ttbr1_el1: vcpu.get_sys_reg(HV_SYS_REG_TTBR1_EL1)?,
            tcr_el1: vcpu.get_sys_reg(HV_SYS_REG_TCR_EL1)?,
        };
        let pc_gpa = regs
            .translate_va(pc, self.memory.as_ref())
            .with_context(|| format!("translate EL1 PC VA {pc:#x} for ISV=0 MMIO"))?;
        let insn = GuestPhysReader::read_u32(self.memory.as_ref(), pc_gpa)
            .with_context(|| format!("fetch guest instruction at GPA {pc_gpa:#x}"))?;
        let decoded = decode_arm64_mmio(insn, gpa)
            .with_context(|| format!("decode ISV=0 insn {insn:#010x} at PC {pc:#x}"))?;

        for op in &decoded.ops {
            let addr = gpa.wrapping_add_signed(op.addr_delta);
            match op.reg {
                MmioRegKind::Gpr(rt) => {
                    if op.is_write {
                        let val = if rt == 31 { 0 } else { vcpu.get_x(rt)? };
                        self.bus.write(addr, op.size, val);
                    } else {
                        let mut val = self.bus.read(addr, op.size);
                        if op.sign_extend {
                            val = sign_extend(val, op.size, op.sign_extend_64);
                        }
                        if rt != 31 {
                            vcpu.set_x(rt, val)?;
                        }
                    }
                }
                MmioRegKind::Simd(rt) => {
                    if op.is_write {
                        let bytes = vcpu.get_simd_q(rt)?;
                        if op.size == 16 {
                            let lo = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
                            let hi = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
                            self.bus.write(addr, 8, lo);
                            self.bus.write(addr + 8, 8, hi);
                        } else {
                            let mut le = [0u8; 8];
                            let n = (op.size as usize).min(8);
                            le[..n].copy_from_slice(&bytes[..n]);
                            self.bus.write(addr, op.size, u64::from_le_bytes(le));
                        }
                    } else if op.size == 16 {
                        let lo = self.bus.read(addr, 8).to_le_bytes();
                        let hi = self.bus.read(addr + 8, 8).to_le_bytes();
                        let mut bytes = [0u8; 16];
                        bytes[0..8].copy_from_slice(&lo);
                        bytes[8..16].copy_from_slice(&hi);
                        vcpu.set_simd_q(rt, bytes)?;
                    } else {
                        let v = self.bus.read(addr, op.size).to_le_bytes();
                        let mut bytes = [0u8; 16];
                        let n = (op.size as usize).min(8);
                        bytes[..n].copy_from_slice(&v[..n]);
                        vcpu.set_simd_q(rt, bytes)?;
                    }
                }
            }
        }

        if let Some(wb) = decoded.writeback {
            if wb.rn != 31 {
                let base = vcpu.get_x(wb.rn)?;
                vcpu.set_x(wb.rn, base.wrapping_add_signed(wb.signed_offset))?;
            }
        }

        vcpu.advance_pc(4)?;
        Ok(())
    }

    /// Handle `hvc #0x4e42` ("NB") zero-driver naiOS hypercalls.
    fn handle_naios_hvc(&self, op: u64, x1: u64, x2: u64) -> u64 {
        const NAIOS_HVC_PING: u64 = 0;
        const NAIOS_HVC_FREE_RANGE: u64 = 1;
        const NAIOS_HVC_FREE_BATCH: u64 = 2;
        const NAIOS_HVC_DAX_GPA: u64 = 3;
        const NAIOS_HVC_DAX_SIZE: u64 = 4;
        const NAIOS_HVC_REGISTER_FREE_MASKS: u64 = 5;
        const NAIOS_HVC_VERSION: u64 = 0x4e42_0001;
        const MAX_BATCH: u64 = 512;

        match op {
            NAIOS_HVC_PING => {
                if self.reclaim.allow_hvc() {
                    self.reclaim.record_hvc_ping();
                }
                return NAIOS_HVC_VERSION;
            }
            NAIOS_HVC_DAX_GPA => {
                return self.memory.dax.as_ref().map(|d| d.gpa()).unwrap_or(0);
            }
            NAIOS_HVC_DAX_SIZE => {
                return self.memory.dax.as_ref().map(|d| d.size()).unwrap_or(0);
            }
            NAIOS_HVC_REGISTER_FREE_MASKS => {
                let bitmap_bytes = x2 >> 32;
                let first_pnum = x2 & 0xffff_ffff;
                if x1 != 0 && bitmap_bytes > 0 {
                    self.memory
                        .set_guest_free_bitmap(nai_snapshot::GuestFreeBitmap {
                            bitmap_gpa: x1,
                            bitmap_bytes,
                            first_pnum,
                        });
                    return 0;
                }
                return u64::MAX;
            }
            _ => {}
        }

        if !self.reclaim.allow_hvc() {
            return 0;
        }

        match op {
            NAIOS_HVC_FREE_RANGE => {
                let reclaimed = self
                    .memory
                    .discard_guest_range(&self.vm, x1, x2)
                    .unwrap_or(0);
                self.reclaim.record_hvc_reclaim(reclaimed);
                reclaimed
            }
            NAIOS_HVC_FREE_BATCH => {
                let count = x2.min(MAX_BATCH);
                if count == 0 || (x1 & 7) != 0 {
                    return 0;
                }
                let mut batch = Vec::with_capacity(count as usize);
                for i in 0..count {
                    let Some(entry_gpa) = x1.checked_add(i * 16) else {
                        break;
                    };
                    let Some((gpa, len)) = self.memory.ram.read_u64_pair(entry_gpa) else {
                        break;
                    };
                    batch.push((gpa, len));
                }
                let reclaimed = self.memory.discard_guest_batch(&self.vm, &mut batch);
                self.reclaim.record_hvc_reclaim(reclaimed);
                reclaimed
            }
            _ => u64::MAX,
        }
    }
}

/// Multi-vCPU GICv3 restore coordination barrier.
///
/// Guarantees fail-closed semantics without deadlocking secondary vCPU threads:
/// if CPU 0 fails `hv_gic_set_state` (e.g. opaque GICv3 blob mismatch across host macOS versions),
/// `mark_failed` immediately wakes all waiting secondary vCPUs so they exit cleanly instead of
/// hanging in `Condvar::wait` or entering guest execution with broken interrupts.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GicRestoreOutcome {
    Pending,
    Ready,
    Failed(String),
}

struct GicRestoreBarrier {
    state: Mutex<GicRestoreOutcome>,
    cv: Condvar,
}

impl GicRestoreBarrier {
    fn new() -> Self {
        Self {
            state: Mutex::new(GicRestoreOutcome::Pending),
            cv: Condvar::new(),
        }
    }

    fn mark_ready(&self) {
        let mut guard = self.state.lock();
        if matches!(*guard, GicRestoreOutcome::Pending) {
            *guard = GicRestoreOutcome::Ready;
            self.cv.notify_all();
        }
    }

    fn mark_failed(&self, reason: impl Into<String>) {
        let mut guard = self.state.lock();
        if matches!(*guard, GicRestoreOutcome::Pending) {
            *guard = GicRestoreOutcome::Failed(reason.into());
            self.cv.notify_all();
        }
    }

    fn wait_ready(&self) -> Result<(), String> {
        let mut guard = self.state.lock();
        while matches!(*guard, GicRestoreOutcome::Pending) {
            self.cv.wait(&mut guard);
        }
        match &*guard {
            GicRestoreOutcome::Ready => Ok(()),
            GicRestoreOutcome::Failed(msg) => Err(msg.clone()),
            GicRestoreOutcome::Pending => unreachable!(),
        }
    }
}

fn machine_err_capture(slot: &mut Option<anyhow::Error>, err: anyhow::Error) {
    if slot.is_none() {
        *slot = Some(err);
    }
}

fn sign_extend(val: u64, size_bytes: u8, to_64bit: bool) -> u64 {
    let bits = (size_bytes as u32) * 8;
    let shifted = ((val << (64 - bits)) as i64) >> (64 - bits);
    if to_64bit {
        shifted as u64
    } else {
        (shifted as u32) as u64
    }
}

/// Read the host clock domain used by Apple Hypervisor.framework as the base of
/// `hv_vcpu_set_vtimer_offset`:
///
///   guest CNTVCT_EL0 = mach_absolute_time() - vtimer_offset
///
/// On macOS / Apple Silicon, reading `CNTVCT_EL0` (`mrs _, cntvct_el0`) returns
/// `mach_continuous_time()`, which continues ticking while the host is asleep,
/// whereas `mach_absolute_time()` pauses across host sleep. Computing the
/// snapshot restore shift from `CNTVCT_EL0` over-shifts `vtimer_offset` by the
/// intervening host sleep duration (`mct - mat`), causing guest `CNTVCT_EL0` to
/// jump backwards on resume and triggering XNU `Non-monotonic time @sched_prim.c`.
#[inline]
pub(crate) fn host_vtimer_reference() -> u64 {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn mach_absolute_time() -> u64;
        }
        unsafe { mach_absolute_time() }
    }
    #[cfg(not(target_os = "macos"))]
    {
        0
    }
}

/// Compute the wrapping `vtimer_offset` shift so guest `CNTVCT_EL0` resumes seamlessly:
/// `now_ref - (saved_offset + shift) == saved_ref - saved_offset` (mod 2^64).
///
/// Works across both host sleep/wake (same clock domain as HVF) and host reboots
/// (`now_ref < saved_ref`, handled by 64-bit modular subtraction in HVF).
/// For legacy snapshots whose `saved_host_cntpct` was captured with `CNTVCT_EL0`
/// (`mach_continuous_time() = M_1 + S_1`, `S_1 >= 0`), this resumes guest
/// `CNTVCT_EL0` at `G_1 + S_1 >= G_1` — strictly monotonic, never backward.
#[inline]
pub(crate) fn compute_vtimer_shift(saved_ref: u64, now_ref: u64) -> u64 {
    now_ref.wrapping_sub(saved_ref)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn gic_restore_barrier_unblocks_secondaries_on_ready() {
        let barrier = Arc::new(GicRestoreBarrier::new());
        let ok_count = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..3 {
            let b = Arc::clone(&barrier);
            let c = Arc::clone(&ok_count);
            handles.push(std::thread::spawn(move || {
                b.wait_ready().expect("expected Ready");
                c.fetch_add(1, Ordering::SeqCst);
            }));
        }
        barrier.mark_ready();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(ok_count.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn gic_restore_barrier_fails_closed_without_deadlock() {
        let barrier = Arc::new(GicRestoreBarrier::new());
        let failed_count = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..3 {
            let b = Arc::clone(&barrier);
            let f = Arc::clone(&failed_count);
            handles.push(std::thread::spawn(move || {
                let err = b.wait_ready().expect_err("expected fail-closed error");
                assert!(err.contains("incompatible GICv3"));
                f.fetch_add(1, Ordering::SeqCst);
            }));
        }
        barrier.mark_failed("incompatible GICv3 blob");
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(failed_count.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn vtimer_shift_preserves_guest_cntvct_across_host_sleep() {
        // Snapshot taken at M_1 with vtimer_offset O_1 = 0 -> guest CNTVCT_EL0 == G_1.
        let m1: u64 = 195_722_544_230;
        let o1: u64 = 0;
        let g1 = m1.wrapping_sub(o1);

        // Host sleeps for ~1043s (25_036_928_219 ticks at 24 MHz) and runs ~100s active.
        let sleep_ticks: u64 = 25_036_928_219;
        let active_ticks: u64 = 2_400_000_000;
        let m2 = m1 + active_ticks;

        // Using mach_absolute_time() (HVF clock domain) restores G_1 with zero backward jump.
        let shift = compute_vtimer_shift(m1, m2);
        let o2 = o1.wrapping_add(shift);
        let g2 = m2.wrapping_sub(o2);
        assert_eq!(g2, g1);

        // Contrast: old CNTVCT_EL0 (mach_continuous_time) shift over-shifted by sleep_ticks,
        // driving guest CNTVCT_EL0 backwards by exactly sleep_ticks.
        let buggy_mct_shift = (m2 + sleep_ticks).wrapping_sub(m1);
        let buggy_g2 = m2.wrapping_sub(o1.wrapping_add(buggy_mct_shift));
        assert_eq!(g1.wrapping_sub(buggy_g2), sleep_ticks);
    }

    #[test]
    fn vtimer_shift_preserves_guest_cntvct_across_host_reboot() {
        // Snapshot saved when host uptime was ~3 hours; restored after host reboot (~10s uptime).
        let m1: u64 = 259_200_000_000;
        let o1: u64 = 12_000_000_000;
        let g1 = m1.wrapping_sub(o1);

        let m2: u64 = 240_000_000;
        assert!(m2 < m1);

        let shift = compute_vtimer_shift(m1, m2);
        let o2 = o1.wrapping_add(shift);
        let g2 = m2.wrapping_sub(o2);
        assert_eq!(g2, g1);
    }

    #[test]
    fn vtimer_shift_preserves_guest_cntvct_across_chained_snapshots() {
        // Snap 1 -> Fork 1 (with sleep) -> guest runs delta_run -> Snap 2 -> Fork 2 (after reboot).
        let m1: u64 = 100_000_000_000;
        let o1: u64 = 0;

        let m2: u64 = 150_000_000_000;
        let o2 = o1.wrapping_add(compute_vtimer_shift(m1, m2));

        let delta_run: u64 = 720_000_000; // 30s of guest execution
        let m3 = m2 + delta_run;
        let g3 = m3.wrapping_sub(o2);
        assert_eq!(g3, m1 + delta_run);

        // Host reboots before Fork 2.
        let m4: u64 = 500_000_000;
        let o4 = o2.wrapping_add(compute_vtimer_shift(m3, m4));
        let g4 = m4.wrapping_sub(o4);
        assert_eq!(g4, g3);
    }

    #[test]
    fn vtimer_shift_is_monotonic_for_legacy_cntvct_snapshots() {
        // Legacy snapshot stored CNTVCT_EL0 (mach_continuous_time = M_1 + S_1, S_1 >= 0).
        let m1: u64 = 200_000_000_000;
        let s1: u64 = 10_000_000_000;
        let o1: u64 = 0;
        let g1 = m1.wrapping_sub(o1);
        let legacy_saved_cntpct = m1 + s1;

        // Restored after additional host sleep (M_2 > M_1) or after host reboot (M_2 < M_1).
        for m2 in [m1 + 5_000_000_000, 120_000_000] {
            let shift = compute_vtimer_shift(legacy_saved_cntpct, m2);
            let o2 = o1.wrapping_add(shift);
            let g2 = m2.wrapping_sub(o2);
            assert_eq!(g2, g1 + s1);
            assert!(g2 >= g1);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_vtimer_reference_is_nonzero_and_monotonic() {
        let t1 = host_vtimer_reference();
        let t2 = host_vtimer_reference();
        assert!(t1 > 0);
        assert!(t2 >= t1);
    }
}
