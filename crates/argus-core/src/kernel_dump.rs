//! Live kernel memory dump support (Windows 11 Task Manager's "Create live
//! kernel memory dump file" feature).
//!
//! Uses `ntdll.dll!NtSystemDebugControl` with `SysDbgGetLiveKernelDump` (37).
//! Capturing a live kernel dump requires an elevated administrator token with
//! `SeDebugPrivilege` enabled.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Options controlling what Windows includes in a live kernel memory dump.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct KernelDumpOptions {
    /// Route writes through the dump storage stack (`0x1`).
    pub use_dump_storage_stack: bool,
    /// Compress memory pages to reduce disk space and I/O overhead (`0x2`).
    pub compress_memory_pages: bool,
    /// Capture user-mode pages in addition to kernel-mode memory (`0x4`).
    pub capture_user_pages: bool,
    /// Abort automatically under low-memory pressure (`0x8`).
    pub abort_if_memory_pressure: bool,
    /// Capture hypervisor pages when available (`AddPages: 0x1`).
    pub capture_hypervisor_pages: bool,
}

impl KernelDumpOptions {
    /// Encodes the options into the `SYSDBG_LIVEDUMP_CONTROL_FLAGS` bitmask.
    pub const fn control_flags(self) -> u32 {
        let mut flags = 0u32;
        if self.use_dump_storage_stack {
            flags |= 0x1; // UseDumpStorageStack
        }
        if self.compress_memory_pages {
            flags |= 0x2; // CompressMemoryPagesData
        }
        if self.capture_user_pages {
            flags |= 0x4; // IncludeUserSpaceMemoryPages
        }
        if self.abort_if_memory_pressure {
            flags |= 0x8; // AbortIfMemoryPressure
        }
        flags
    }

    /// Encodes the options into the `SYSDBG_LIVEDUMP_CONTROL_ADDPAGES` bitmask.
    pub const fn add_pages(self) -> u32 {
        if self.capture_hypervisor_pages {
            0x1 // HypervisorPages
        } else {
            0
        }
    }
}

/// Errors produced when creating a live kernel memory dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum KernelDumpError {
    PrivilegeRequired,
    InvalidPath { reason: String },
    Io { message: String },
    NtFailure { status: i32 },
    Unsupported,
}

impl std::fmt::Display for KernelDumpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PrivilegeRequired => {
                write!(
                    f,
                    "administrator privileges with SeDebugPrivilege are required"
                )
            }
            Self::InvalidPath { reason } => write!(f, "invalid dump path: {reason}"),
            Self::Io { message } => write!(f, "failed to create dump file: {message}"),
            Self::NtFailure { status } => {
                write!(f, "NtSystemDebugControl failed (NTSTATUS 0x{status:08X})")
            }
            Self::Unsupported => {
                write!(f, "live kernel memory dumps are only available on Windows")
            }
        }
    }
}

impl std::error::Error for KernelDumpError {}

/// Returns the default filename Windows Task Manager uses for live kernel dumps.
pub fn default_file_name(unix_seconds: u64) -> String {
    format!("LiveKernel-{unix_seconds}.dmp")
}

/// Returns the default output path inside `dir`.
pub fn default_path_in(dir: &Path, unix_seconds: u64) -> PathBuf {
    dir.join(default_file_name(unix_seconds))
}

/// Validates that `path` has a non-empty file name ending in `.dmp` (case-insensitive).
pub fn validate_target_path(path: &Path) -> Result<(), KernelDumpError> {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KernelDumpError::InvalidPath {
            reason: "path must specify a file name".to_string(),
        })?;
    let is_dmp = Path::new(file_name)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("dmp"));
    if !is_dmp {
        return Err(KernelDumpError::InvalidPath {
            reason: "dump file extension must be .dmp".to_string(),
        });
    }
    Ok(())
}

/// Creates a live kernel memory dump at `path`.
///
/// Requires Windows and elevated `SeDebugPrivilege`.
#[cfg(not(windows))]
pub fn create_live_dump(
    path: &Path,
    _options: KernelDumpOptions,
) -> Result<PathBuf, KernelDumpError> {
    validate_target_path(path)?;
    Err(KernelDumpError::Unsupported)
}

#[cfg(windows)]
pub use native::create_live_dump;

#[cfg(windows)]
mod native {
    use std::ffi::c_void;
    use std::fs::OpenOptions;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use windows::Win32::Foundation::{HANDLE, NTSTATUS};

    use super::{KernelDumpError, KernelDumpOptions, validate_target_path};
    use crate::privilege;

    /// `SYSDBG_COMMAND::SysDbgGetLiveKernelDump` (phnt).
    const SYS_DBG_GET_LIVE_KERNEL_DUMP: u32 = 37;
    /// Bug check code used by Windows Task Manager for manual live kernel dumps.
    const BUG_CHECK_LIVE_DUMP: u32 = 0x161;

    #[repr(C)]
    struct SysDbgLiveDumpControl {
        version: u32,
        bug_check_code: u32,
        bug_check_param1: usize,
        bug_check_param2: usize,
        bug_check_param3: usize,
        bug_check_param4: usize,
        dump_file_handle: HANDLE,
        cancel_event_handle: HANDLE,
        flags: u32,
        add_pages: u32,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSystemDebugControl(
            command: u32,
            input_buffer: *mut c_void,
            input_buffer_length: u32,
            output_buffer: *mut c_void,
            output_buffer_length: u32,
            return_length: *mut u32,
        ) -> NTSTATUS;
    }

    pub fn create_live_dump(
        path: &Path,
        options: KernelDumpOptions,
    ) -> Result<PathBuf, KernelDumpError> {
        validate_target_path(path)?;
        if !privilege::is_elevated() || !privilege::enable_debug_privilege() {
            return Err(KernelDumpError::PrivilegeRequired);
        }

        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| KernelDumpError::Io {
                message: err.to_string(),
            })?;

        let mut control = SysDbgLiveDumpControl {
            version: 1,
            bug_check_code: BUG_CHECK_LIVE_DUMP,
            bug_check_param1: 0,
            bug_check_param2: 0,
            bug_check_param3: 0,
            bug_check_param4: 0,
            dump_file_handle: HANDLE(file.as_raw_handle()),
            cancel_event_handle: HANDLE::default(),
            flags: options.control_flags(),
            add_pages: options.add_pages(),
        };

        let mut returned = 0u32;
        let status = unsafe {
            NtSystemDebugControl(
                SYS_DBG_GET_LIVE_KERNEL_DUMP,
                (&mut control as *mut SysDbgLiveDumpControl).cast(),
                std::mem::size_of::<SysDbgLiveDumpControl>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
            )
        };

        if status.0 < 0 {
            // Close the file handle before deletion so Windows allows removing it.
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(KernelDumpError::NtFailure { status: status.0 });
        }

        Ok(path.to_path_buf())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_control_flags_and_add_pages() {
        let default = KernelDumpOptions::default();
        assert_eq!(default.control_flags(), 0);
        assert_eq!(default.add_pages(), 0);

        let full = KernelDumpOptions {
            use_dump_storage_stack: true,
            compress_memory_pages: true,
            capture_user_pages: true,
            abort_if_memory_pressure: true,
            capture_hypervisor_pages: true,
        };
        assert_eq!(full.control_flags(), 0x1 | 0x2 | 0x4 | 0x8);
        assert_eq!(full.add_pages(), 0x1);
    }

    #[test]
    fn validates_dmp_extension_and_file_name() {
        assert!(validate_target_path(Path::new("LiveKernel-1.dmp")).is_ok());
        assert!(validate_target_path(Path::new("C:\\Temp\\kernel.DMP")).is_ok());
        assert!(validate_target_path(Path::new("C:\\Temp\\kernel.txt")).is_err());
        assert!(validate_target_path(Path::new("")).is_err());
    }

    #[test]
    fn builds_default_path() {
        let path = default_path_in(Path::new("/tmp"), 1700000000);
        assert_eq!(path, PathBuf::from("/tmp/LiveKernel-1700000000.dmp"));
    }
}
