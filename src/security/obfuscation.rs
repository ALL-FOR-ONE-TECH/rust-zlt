#![allow(dead_code, unused_imports, unused_variables)]
//! Anti-RE: PE header erasure, HWBP detection, RDTSC timing gates.
//! All sensitive calls route through direct syscalls — zero hooked APIs.

use std::sync::{Arc, Mutex};
use log::{warn, debug};

// ---------------------------------------------------------------------------
// PE header erasure — DISABLED.
//
// Incompatible with long-running servers (actix/hyper) that spawn threads
// on-demand. Windows re-validates MZ/PE signatures + TLS directory during
// ntdll!LdrpInitializeThread on EVERY new thread. Zeroing ANY part of
// the PE header (even just signatures) causes error 193 on subsequent
// std::thread::spawn calls. Hyper's GaiResolver spawns DNS threads
// dynamically — guaranteed crash.
//
// The previous working commit (747c2f9) never had PE header erasure.
// This feature requires a single-thread-only execution model (shellcode
// runners, reflective loaders) — not a multi-threaded HTTP server.
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
pub fn erase_pe_headers() -> bool {
    // No-op: see comment above. PE header erasure kills thread creation.
    false
}

#[cfg(not(target_os = "windows"))]
pub fn erase_pe_headers() -> bool { false }

// ---------------------------------------------------------------------------
// Hardware breakpoint detection — reads Dr0-Dr3 via direct NtGetContextThread
// syscall. Never touches GetThreadContext in kernel32 (heavily monitored).
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
pub fn detect_hardware_breakpoints() -> bool {
    unsafe {
        // Get SSN for NtGetContextThread from our pre-resolved syscall table.
        let ssn = match crate::native::direct_syscall::get_syscall_number("NtGetContextThread") {
            Some(n) => n,
            None => return false, // Syscall engine not ready — can't check, assume clean.
        };

        // CONTEXT must be 16-byte aligned on x64.
        #[repr(C, align(16))]
        struct AlignedContext {
            // CONTEXT is 1232 bytes on x64. We zero-init a buffer.
            data: [u8; 1232],
        }

        let mut ctx = AlignedContext { data: [0u8; 1232] };

        // ContextFlags is at offset 0x30 in x64 CONTEXT.
        // CONTEXT_DEBUG_REGISTERS = 0x00100010
        let ctx_flags_ptr = ctx.data.as_mut_ptr().add(0x30) as *mut u32;
        *ctx_flags_ptr = 0x00100010;

        // NtGetContextThread(ThreadHandle, PCONTEXT)
        // NtCurrentThread() = -2 as HANDLE
        let thread_handle = -2isize as u64;
        let ctx_ptr = ctx.data.as_mut_ptr() as u64;

        let status: i32;
        core::arch::asm!(
            "mov r10, rcx",  // NtGetContextThread expects r10 = first arg
            "syscall",
            in("rcx") thread_handle,
            in("rdx") ctx_ptr,
            in("eax") ssn,
            out("r10") _,
            out("r11") _,
            lateout("rax") status,
            options(nostack),
        );

        if status < 0 {
            return true; // Can't read context → assume hostile.
        }

        // Dr0 is at offset 0x350, Dr1 at 0x358, Dr2 at 0x360, Dr3 at 0x368
        // on x64 CONTEXT struct.
        let dr0 = *(ctx.data.as_ptr().add(0x350) as *const u64);
        let dr1 = *(ctx.data.as_ptr().add(0x358) as *const u64);
        let dr2 = *(ctx.data.as_ptr().add(0x360) as *const u64);
        let dr3 = *(ctx.data.as_ptr().add(0x368) as *const u64);

        dr0 != 0 || dr1 != 0 || dr2 != 0 || dr3 != 0
    }
}

#[cfg(not(target_os = "windows"))]
pub fn detect_hardware_breakpoints() -> bool { false }

// ---------------------------------------------------------------------------
// RDTSC timing gate — single-stepping burns millions of cycles.
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
pub fn rdtsc_timing_check<F: FnOnce()>(op: F, threshold: u64) -> bool {
    unsafe {
        let t0: u64;
        core::arch::asm!("rdtsc", "shl rdx, 32", "or rax, rdx",
            out("rax") t0, out("rdx") _,
            options(nostack, nomem, preserves_flags));

        op();

        let t1: u64;
        core::arch::asm!("rdtsc", "shl rdx, 32", "or rax, rdx",
            out("rax") t1, out("rdx") _,
            options(nostack, nomem, preserves_flags));

        t1.wrapping_sub(t0) > threshold
    }
}

#[cfg(not(target_os = "windows"))]
pub fn rdtsc_timing_check<F: FnOnce()>(_op: F, _threshold: u64) -> bool { false }

// ---------------------------------------------------------------------------
// Composite debugger check — PEB flags + NtGlobalFlag + HWBP.
// Zero API calls. Pure PEB reads + direct syscall for thread context.
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
pub fn is_debugger_present() -> bool {
    unsafe {
        let peb: *const u8;
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb,
            options(nostack, nomem, preserves_flags));
        if peb.is_null() { return false; }

        // PEB.BeingDebugged
        if *peb.add(0x02) != 0 { return true; }

        // NtGlobalFlag heap debug flags (FLG_HEAP_*: 0x10|0x20|0x40)
        if *(peb.add(0xBC) as *const u32) & 0x70 != 0 { return true; }

        detect_hardware_breakpoints()
    }
}

#[cfg(not(target_os = "windows"))]
pub fn is_debugger_present() -> bool { false }

// ---------------------------------------------------------------------------
// Coordinator — kept for evasion_controller.rs API compat, nothing more.
// ---------------------------------------------------------------------------

pub struct ObfuscationCoordinator {
    pub headers_erased: bool,
    pub debugger_detected: bool,
}

impl ObfuscationCoordinator {
    pub fn new() -> Self {
        Self { headers_erased: false, debugger_detected: false }
    }

    pub async fn initialize(&mut self) {
        // NOTE: Do NOT call erase_pe_headers() here.
        // PE header erasure destroys the TLS directory. If called before
        // actix/tokio spawn worker threads, thread creation fails with
        // OS error 193 ("%1 is not a valid Win32 application").
        // PE erasure is deferred to staged_stealth_init() which runs
        // ~50s after boot, long after all workers are alive.
        self.debugger_detected = is_debugger_present();

        if rdtsc_timing_check(|| {
            let mut x = 0u64;
            for i in 0u64..100 { x = x.wrapping_add(i.wrapping_mul(i)); }
            core::hint::black_box(x);
        }, 500_000) {
            self.debugger_detected = true;
        }

        if self.debugger_detected {
            warn!("[anti-re] debugger detected — degraded mode");
        }
    }

    /// Erase PE headers — call ONLY after all worker threads are spawned.
    /// Destroys MZ/PE signatures + TLS directory, so no new threads can
    /// be created after this point.
    pub fn erase_headers_deferred(&mut self) {
        if !self.headers_erased {
            self.headers_erased = erase_pe_headers();
            if self.headers_erased {
                debug!("[anti-re] PE headers erased (deferred)");
            }
        }
    }

    pub fn periodic_check(&mut self) {
        // Re-erase if headers somehow reappeared (e.g., debugger restored them)
        #[cfg(target_os = "windows")]
        if self.headers_erased {
            unsafe {
                let peb: *const u8;
                core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb,
                    options(nostack, nomem, preserves_flags));
                if !peb.is_null() {
                    let base = *(peb.add(0x10) as *const *const u8);
                    if !base.is_null() && *(base as *const u16) == 0x5A4D {
                        erase_pe_headers();
                    }
                }
            }
        }

        if !self.debugger_detected && is_debugger_present() {
            self.debugger_detected = true;
            warn!("[anti-re] debugger attached post-init");
        }
    }

    pub fn cleanup(&mut self) {}

    pub async fn fully_obfuscated_execute<F, T>(&self, func: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        func()
    }
}

pub async fn initialize_global_obfuscation() -> Arc<Mutex<ObfuscationCoordinator>> {
    let mut c = ObfuscationCoordinator::new();
    c.initialize().await;
    Arc::new(Mutex::new(c))
}
