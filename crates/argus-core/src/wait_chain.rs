//! Wait chain analysis for processes and threads (Windows Task Manager's
//! "Analyze wait chain" feature).
//!
//! On Windows, this queries the Wait Chain Traversal (WCT) API in
//! `advapi32.dll` (`OpenThreadWaitChainSession`, `GetThreadWaitChain`,
//! `CloseThreadWaitChainSession`) for each thread in the target process,
//! reporting synchronization objects, cross-process waits, and deadlock cycles.
//! The data model and formatting helpers are platform-independent.

use serde::{Deserialize, Serialize};

/// Type of object represented by a node in a thread wait chain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WaitObjectType {
    CriticalSection,
    SendMessage,
    Mutex,
    Alpc,
    Com,
    ThreadWait,
    ProcessWait,
    Thread,
    ComActivation,
    SocketIo,
    SmbIo,
    #[default]
    Unknown,
}

impl WaitObjectType {
    /// Converts a Windows `WCT_OBJECT_TYPE` value into [`WaitObjectType`].
    pub const fn from_wct(raw: u32) -> Self {
        match raw {
            1 => Self::CriticalSection,
            2 => Self::SendMessage,
            3 => Self::Mutex,
            4 => Self::Alpc,
            5 => Self::Com,
            6 => Self::ThreadWait,
            7 => Self::ProcessWait,
            8 => Self::Thread,
            9 => Self::ComActivation,
            10 => Self::Unknown,
            11 => Self::SocketIo,
            12 => Self::SmbIo,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CriticalSection => "criticalSection",
            Self::SendMessage => "sendMessage",
            Self::Mutex => "mutex",
            Self::Alpc => "alpc",
            Self::Com => "com",
            Self::ThreadWait => "threadWait",
            Self::ProcessWait => "processWait",
            Self::Thread => "thread",
            Self::ComActivation => "comActivation",
            Self::SocketIo => "socketIo",
            Self::SmbIo => "smbIo",
            Self::Unknown => "unknown",
        }
    }
}

/// Status of an object represented by a node in a thread wait chain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WaitObjectStatus {
    AccessDenied,
    NoAccess,
    Running,
    Blocked,
    PidOnly,
    PidOnlyRpcss,
    Owned,
    NotOwned,
    Abandoned,
    Error,
    #[default]
    Unknown,
}

impl WaitObjectStatus {
    /// Converts a Windows `WCT_OBJECT_STATUS` value into [`WaitObjectStatus`].
    pub const fn from_wct(raw: u32) -> Self {
        match raw {
            1 => Self::NoAccess,
            2 => Self::Running,
            3 => Self::Blocked,
            4 => Self::PidOnly,
            5 => Self::PidOnlyRpcss,
            6 => Self::Owned,
            7 => Self::NotOwned,
            8 => Self::Abandoned,
            10 => Self::Error,
            _ => Self::Unknown,
        }
    }
}

/// A single thread or synchronization object in a wait chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitNode {
    pub object_type: WaitObjectType,
    pub object_status: WaitObjectStatus,
    /// Present for thread nodes (`WCT_OBJECT_TYPE::WctThreadType`).
    pub process_id: Option<u32>,
    /// Present for thread nodes (`WCT_OBJECT_TYPE::WctThreadType`).
    pub thread_id: Option<u32>,
    /// Time spent waiting, in ticks, when reported by Windows.
    pub wait_time: Option<u32>,
    /// Number of context switches during the wait, when reported by Windows.
    pub context_switches: Option<u32>,
    /// Optional synchronization object name (for named mutexes, ALPC, etc.).
    pub object_name: Option<String>,
}

/// Wait chain captured for a single thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadWaitChain {
    pub thread_id: u32,
    pub is_cycle: bool,
    pub nodes: Vec<WaitNode>,
}

impl ThreadWaitChain {
    /// Returns true when the thread is waiting on another process's thread.
    pub fn waits_on_other_process(&self, target_pid: u32) -> bool {
        self.nodes
            .iter()
            .skip(1)
            .any(|node| node.process_id.is_some_and(|pid| pid != target_pid))
    }

    /// Returns true when the chain indicates a wait worth displaying to the user
    /// (either a deadlock cycle or waiting on another thread/object).
    pub fn is_interesting(&self) -> bool {
        self.is_cycle || self.nodes.len() > 1
    }
}

/// Full wait chain analysis report for a process.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitChainReport {
    pub pid: u32,
    pub chains: Vec<ThreadWaitChain>,
    pub has_deadlock: bool,
}

impl WaitChainReport {
    /// Builds a report from individual thread chains, keeping only interesting
    /// chains (deadlocks or waits with more than one node).
    pub fn from_chains(pid: u32, raw_chains: Vec<ThreadWaitChain>) -> Self {
        let chains: Vec<ThreadWaitChain> = raw_chains
            .into_iter()
            .filter(ThreadWaitChain::is_interesting)
            .collect();
        let has_deadlock = chains.iter().any(|c| c.is_cycle);
        Self {
            pid,
            chains,
            has_deadlock,
        }
    }

    /// Returns a sorted, deduplicated list of external process IDs that the
    /// target process is currently waiting on.
    pub fn blocking_pids(&self) -> Vec<u32> {
        let mut pids = Vec::new();
        for chain in &self.chains {
            for node in chain.nodes.iter().skip(1) {
                if let Some(pid) = node.process_id
                    && pid != self.pid
                {
                    pids.push(pid);
                }
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }
}

/// Errors produced when querying wait chains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum WaitChainError {
    SessionFailed { code: u32 },
    SnapshotFailed { code: u32 },
    Unsupported,
}

impl std::fmt::Display for WaitChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SessionFailed { code } => {
                write!(f, "failed to open wait chain session (error {code})")
            }
            Self::SnapshotFailed { code } => {
                write!(f, "failed to enumerate process threads (error {code})")
            }
            Self::Unsupported => {
                write!(f, "wait chain analysis is only available on Windows")
            }
        }
    }
}

impl std::error::Error for WaitChainError {}

/// Analyzes thread wait chains for the process with `pid`.
///
/// Requires Windows; returns [`WaitChainError::Unsupported`] on other platforms.
#[cfg(not(windows))]
pub fn analyze(_pid: u32) -> Result<WaitChainReport, WaitChainError> {
    Err(WaitChainError::Unsupported)
}

#[cfg(windows)]
pub use native::analyze;

#[cfg(windows)]
mod native {
    use std::ffi::c_void;
    use std::mem::size_of;

    use windows::Win32::Foundation::{GetLastError, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };

    use super::{
        ThreadWaitChain, WaitChainError, WaitChainReport, WaitNode, WaitObjectStatus,
        WaitObjectType,
    };
    use crate::util::OwnedHandle;

    const WCT_MAX_NODE_COUNT: usize = 16;
    const WCT_OBJNAME_LENGTH: usize = 128;
    const WCT_OUT_OF_PROC_FLAG: u32 = 0x1;
    const WCT_OUT_OF_PROC_COM_FLAG: u32 = 0x2;
    const WCT_OUT_OF_PROC_CS_FLAG: u32 = 0x4;
    const WCT_FLAGS: u32 =
        WCT_OUT_OF_PROC_FLAG | WCT_OUT_OF_PROC_COM_FLAG | WCT_OUT_OF_PROC_CS_FLAG;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct LockObject {
        object_name: [u16; WCT_OBJNAME_LENGTH],
        timeout: i64,
        alertable: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ThreadObject {
        process_id: u32,
        thread_id: u32,
        wait_time: u32,
        context_switches: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union WaitChainUnion {
        lock_object: LockObject,
        thread_object: ThreadObject,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WaitChainNodeInfo {
        object_type: u32,
        object_status: u32,
        info: WaitChainUnion,
    }

    impl Default for WaitChainNodeInfo {
        fn default() -> Self {
            // SAFETY: All-zero representation is valid for WaitChainNodeInfo.
            unsafe { std::mem::zeroed() }
        }
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenThreadWaitChainSession(flags: u32, callback: *const c_void) -> *mut c_void;
        fn CloseThreadWaitChainSession(handle: *mut c_void);
        fn GetThreadWaitChain(
            session: *mut c_void,
            context: usize,
            flags: u32,
            thread_id: u32,
            node_count: *mut u32,
            node_info_array: *mut WaitChainNodeInfo,
            is_cycle: *mut i32,
        ) -> i32;
    }

    struct WctSession(*mut c_void);

    impl WctSession {
        fn open() -> Result<Self, WaitChainError> {
            let handle = unsafe { OpenThreadWaitChainSession(0, std::ptr::null()) };
            if handle.is_null() {
                let code = unsafe { GetLastError().0 };
                Err(WaitChainError::SessionFailed { code })
            } else {
                Ok(Self(handle))
            }
        }

        fn query_thread(&self, tid: u32) -> Option<ThreadWaitChain> {
            let mut count = WCT_MAX_NODE_COUNT as u32;
            let mut nodes = [WaitChainNodeInfo::default(); WCT_MAX_NODE_COUNT];
            let mut is_cycle = 0i32;
            let ok = unsafe {
                GetThreadWaitChain(
                    self.0,
                    0,
                    WCT_FLAGS,
                    tid,
                    &mut count,
                    nodes.as_mut_ptr(),
                    &mut is_cycle,
                )
            };
            if ok == 0 || count == 0 {
                return None;
            }
            let len = (count as usize).min(WCT_MAX_NODE_COUNT);
            let parsed = nodes[..len].iter().map(convert_node).collect();
            Some(ThreadWaitChain {
                thread_id: tid,
                is_cycle: is_cycle != 0,
                nodes: parsed,
            })
        }
    }

    impl Drop for WctSession {
        fn drop(&mut self) {
            unsafe { CloseThreadWaitChainSession(self.0) };
        }
    }

    fn convert_node(raw: &WaitChainNodeInfo) -> WaitNode {
        let object_type = WaitObjectType::from_wct(raw.object_type);
        let object_status = WaitObjectStatus::from_wct(raw.object_status);
        if object_type == WaitObjectType::Thread {
            let thread = unsafe { raw.info.thread_object };
            WaitNode {
                object_type,
                object_status,
                process_id: Some(thread.process_id),
                thread_id: Some(thread.thread_id),
                wait_time: Some(thread.wait_time),
                context_switches: Some(thread.context_switches),
                object_name: None,
            }
        } else {
            let lock = unsafe { raw.info.lock_object };
            let nul = lock
                .object_name
                .iter()
                .position(|&ch| ch == 0)
                .unwrap_or(lock.object_name.len());
            let name = if nul == 0 {
                None
            } else {
                Some(String::from_utf16_lossy(&lock.object_name[..nul]))
            };
            WaitNode {
                object_type,
                object_status,
                process_id: None,
                thread_id: None,
                wait_time: None,
                context_switches: None,
                object_name: name,
            }
        }
    }

    fn process_threads(pid: u32) -> Result<Vec<u32>, WaitChainError> {
        let raw_handle: HANDLE = unsafe {
            CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).map_err(|err| {
                WaitChainError::SnapshotFailed {
                    code: err.code().0 as u32,
                }
            })?
        };
        let snapshot = OwnedHandle(raw_handle);
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        let mut tids = Vec::new();
        if unsafe { Thread32First(snapshot.0, &mut entry) }.is_ok() {
            loop {
                if entry.th32OwnerProcessID == pid {
                    tids.push(entry.th32ThreadID);
                }
                if unsafe { Thread32Next(snapshot.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        Ok(tids)
    }

    pub fn analyze(pid: u32) -> Result<WaitChainReport, WaitChainError> {
        if pid == 0 {
            return Ok(WaitChainReport {
                pid,
                chains: Vec::new(),
                has_deadlock: false,
            });
        }
        let session = WctSession::open()?;
        let tids = process_threads(pid)?;
        let raw_chains = tids
            .into_iter()
            .filter_map(|tid| session.query_thread(tid))
            .collect();
        Ok(WaitChainReport::from_chains(pid, raw_chains))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thread_node(pid: u32, tid: u32) -> WaitNode {
        WaitNode {
            object_type: WaitObjectType::Thread,
            object_status: WaitObjectStatus::Blocked,
            process_id: Some(pid),
            thread_id: Some(tid),
            wait_time: Some(120),
            context_switches: Some(4),
            object_name: None,
        }
    }

    #[test]
    fn filters_uninteresting_single_node_chains() {
        let report = WaitChainReport::from_chains(
            100,
            vec![
                ThreadWaitChain {
                    thread_id: 1,
                    is_cycle: false,
                    nodes: vec![thread_node(100, 1)],
                },
                ThreadWaitChain {
                    thread_id: 2,
                    is_cycle: false,
                    nodes: vec![
                        thread_node(100, 2),
                        WaitNode {
                            object_type: WaitObjectType::Mutex,
                            object_status: WaitObjectStatus::Owned,
                            process_id: None,
                            thread_id: None,
                            wait_time: None,
                            context_switches: None,
                            object_name: Some("Global\\Example".to_string()),
                        },
                        thread_node(200, 9),
                    ],
                },
            ],
        );
        assert_eq!(report.chains.len(), 1);
        assert_eq!(report.chains[0].thread_id, 2);
        assert!(!report.has_deadlock);
        assert_eq!(report.blocking_pids(), vec![200]);
    }

    #[test]
    fn detects_deadlock_cycles() {
        let report = WaitChainReport::from_chains(
            42,
            vec![ThreadWaitChain {
                thread_id: 7,
                is_cycle: true,
                nodes: vec![thread_node(42, 7)],
            }],
        );
        assert!(report.has_deadlock);
        assert_eq!(report.chains.len(), 1);
        assert!(report.blocking_pids().is_empty());
    }

    #[test]
    fn maps_wct_enums_consistently() {
        assert_eq!(WaitObjectType::from_wct(1), WaitObjectType::CriticalSection);
        assert_eq!(WaitObjectType::from_wct(8), WaitObjectType::Thread);
        assert_eq!(WaitObjectType::from_wct(10), WaitObjectType::Unknown);
        assert_eq!(WaitObjectType::from_wct(11), WaitObjectType::SocketIo);
        assert_eq!(WaitObjectType::from_wct(12), WaitObjectType::SmbIo);
        assert_eq!(WaitObjectType::from_wct(99), WaitObjectType::Unknown);
        assert_eq!(WaitObjectStatus::from_wct(3), WaitObjectStatus::Blocked);
        assert_eq!(WaitObjectStatus::from_wct(8), WaitObjectStatus::Abandoned);
        assert_eq!(WaitObjectStatus::from_wct(999), WaitObjectStatus::Unknown);
    }

    #[test]
    fn round_trips_json_report() {
        let report = WaitChainReport::from_chains(
            10,
            vec![ThreadWaitChain {
                thread_id: 11,
                is_cycle: true,
                nodes: vec![thread_node(10, 11), thread_node(20, 22)],
            }],
        );
        let json = serde_json::to_string(&report).expect("serialize");
        let parsed: WaitChainReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, report);
    }
}
