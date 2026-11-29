#![no_std]

//! afw 用户态与 afw-ebpf 内核态共享的 ABI 定义（零依赖、no_std）。

/// RingBuf 大小：256 KiB，同时是 4K / 16K / 64K 页大小的 2 的幂倍数（兼容 aarch64 64K 页内核）。
pub const RINGBUF_BYTE_SIZE: u32 = 256 * 1024;

/// WATCHED_PIDS HashMap 最大容量。
pub const MAX_WATCHED_PIDS: u32 = 16_384;

/// CONFIG Array 索引定义。
pub const CFG_WITH_FORK: u32 = 0;
pub const CFG_WATCH_EXEC: u32 = 1;
pub const CFG_MAX: u32 = 4;

/// AfwEvent::kind 事件类型。
pub const EVENT_TCP_STATE: u32 = 1;
pub const EVENT_BIND: u32 = 2;
pub const EVENT_SOCK_RELEASE: u32 = 3;
pub const EVENT_PROC_FORK: u32 = 4;
pub const EVENT_PROC_EXEC: u32 = 5;
pub const EVENT_PROC_EXIT: u32 = 6;

/// Linux 内核协议/状态常量。
pub const TCP_LISTEN_STATE: i32 = 10;
pub const IPPROTO_UDP: u32 = 17;

/// 64 位 Linux（x86_64 / aarch64）标准 tracepoint 字段偏移常量。
/// 用户态挂载前会读取 tracefs `events/<cat>/<name>/format` 做运行时校验，不匹配则自动回退 `/proc` 模式。
pub const TP_INET_SOCK_SET_STATE_OLDSTATE_OFF: usize = 16;
pub const TP_INET_SOCK_SET_STATE_NEWSTATE_OFF: usize = 20;
pub const TP_INET_SOCK_SET_STATE_SPORT_OFF: usize = 24;
pub const TP_INET_SOCK_SET_STATE_FAMILY_OFF: usize = 28;
pub const TP_SYS_EXIT_BIND_RET_OFF: usize = 16;
pub const TP_SCHED_FORK_CHILD_PID_OFF: usize = 48;

/// 内核态通过 RingBuf 上报给用户态的轻量事件（固定 16 字节，8 字节对齐友好）。
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AfwEvent {
    pub kind: u32,
    pub pid: u32,
    pub aux: u32,
    pub flags: u32,
}

impl AfwEvent {
    pub const fn new(kind: u32, pid: u32, aux: u32, flags: u32) -> Self {
        Self {
            kind,
            pid,
            aux,
            flags,
        }
    }
}
