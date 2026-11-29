#![no_std]
#![no_main]

use afw_common::{
    AfwEvent, CFG_MAX, CFG_WATCH_EXEC, CFG_WITH_FORK, EVENT_BIND, EVENT_PROC_EXEC,
    EVENT_PROC_EXIT, EVENT_PROC_FORK, EVENT_SOCK_RELEASE, EVENT_TCP_STATE, IPPROTO_UDP,
    MAX_WATCHED_PIDS, RINGBUF_BYTE_SIZE, TCP_LISTEN_STATE, TP_INET_SOCK_SET_STATE_FAMILY_OFF,
    TP_INET_SOCK_SET_STATE_NEWSTATE_OFF, TP_INET_SOCK_SET_STATE_OLDSTATE_OFF,
    TP_INET_SOCK_SET_STATE_SPORT_OFF, TP_SCHED_FORK_CHILD_PID_OFF, TP_SYS_EXIT_BIND_RET_OFF,
};
use aya_ebpf::{
    macros::{cgroup_sock, map, tracepoint},
    maps::{Array, HashMap, RingBuf},
    programs::{SockContext, TracePointContext},
    EbpfContext,
};

#[map]
static CONFIG: Array<u32> = Array::with_max_entries(CFG_MAX, 0);

#[map]
static WATCHED_PIDS: HashMap<u32, u8> = HashMap::with_max_entries(MAX_WATCHED_PIDS, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(RINGBUF_BYTE_SIZE, 0);

#[inline(always)]
fn cfg_enabled(idx: u32) -> bool {
    CONFIG.get(idx).copied().unwrap_or(0) != 0
}

#[inline(always)]
fn is_watched(tgid: u32) -> bool {
    unsafe { WATCHED_PIDS.get(&tgid).is_some() }
}

#[inline(always)]
fn emit(ev: AfwEvent) {
    if let Some(mut entry) = EVENTS.reserve::<AfwEvent>(0) {
        entry.write(ev);
        entry.submit(0);
    }
}

/// 监听 TCP socket 进入或离开 TCP_LISTEN 状态（覆盖 bind+listen 与 close/exit 撤回）。
/// 忽略非 LISTEN 状态的普通数据连接，避免高并发场景下的无效唤醒。
#[tracepoint]
pub fn tp_inet_sock_set_state(ctx: TracePointContext) -> u32 {
    let oldstate: i32 = match unsafe { ctx.read_at(TP_INET_SOCK_SET_STATE_OLDSTATE_OFF) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    let newstate: i32 = match unsafe { ctx.read_at(TP_INET_SOCK_SET_STATE_NEWSTATE_OFF) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if oldstate != TCP_LISTEN_STATE && newstate != TCP_LISTEN_STATE {
        return 0;
    }

    let tgid = ctx.tgid();
    // 当 LISTEN socket 被软中断/内核异步清理时 tgid 可能为 0，放行该类极低频事件供用户态对账
    if !is_watched(tgid) && !(oldstate == TCP_LISTEN_STATE && tgid == 0) {
        return 0;
    }

    let sport: u16 = unsafe { ctx.read_at(TP_INET_SOCK_SET_STATE_SPORT_OFF) }.unwrap_or(0);
    let family: u16 = unsafe { ctx.read_at(TP_INET_SOCK_SET_STATE_FAMILY_OFF) }.unwrap_or(0);
    let flags = ((family as u32) << 16) | ((newstate as u32) & 0xffff);
    emit(AfwEvent::new(EVENT_TCP_STATE, tgid, sport as u32, flags));
    0
}

/// 监听受监视进程成功执行 bind()（覆盖 UDP 显式绑定与 TCP 绑定）。
/// 在 sys_exit_bind 且 ret == 0 时触发，确保 socket 已提交到 /proc/net/*。
#[tracepoint]
pub fn tp_sys_exit_bind(ctx: TracePointContext) -> u32 {
    let tgid = ctx.tgid();
    if !is_watched(tgid) {
        return 0;
    }
    let ret: i64 = match unsafe { ctx.read_at(TP_SYS_EXIT_BIND_RET_OFF) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if ret != 0 {
        return 0;
    }
    emit(AfwEvent::new(EVENT_BIND, tgid, 0, 0));
    0
}

/// 监听 --with-fork 模式下的子进程创建：在内核态立即将 child_pid 加入 WATCHED_PIDS，
/// 消除“子进程刚 fork 就立刻 bind”的时间窗口竞争。
#[tracepoint]
pub fn tp_sched_process_fork(ctx: TracePointContext) -> u32 {
    if !cfg_enabled(CFG_WITH_FORK) {
        return 0;
    }
    let parent_tgid = ctx.tgid();
    if !is_watched(parent_tgid) {
        return 0;
    }
    let child_pid: i32 = match unsafe { ctx.read_at(TP_SCHED_FORK_CHILD_PID_OFF) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if child_pid > 0 {
        let child = child_pid as u32;
        let one: u8 = 1;
        let _ = WATCHED_PIDS.insert(&child, &one, 0);
        emit(AfwEvent::new(EVENT_PROC_FORK, parent_tgid, child, 0));
    }
    0
}

/// 监听进程 exec（用于 -n 进程名模式或 -s 等待服务启动时，新进程拉起后毫秒级感知）。
#[tracepoint]
pub fn tp_sched_process_exec(ctx: TracePointContext) -> u32 {
    if !cfg_enabled(CFG_WATCH_EXEC) {
        return 0;
    }
    emit(AfwEvent::new(EVENT_PROC_EXEC, ctx.tgid(), 0, 0));
    0
}

/// 监听受监视进程主线程退出：立即从 WATCHED_PIDS 摘除并通知用户态回收防火墙规则。
#[tracepoint]
pub fn tp_sched_process_exit(ctx: TracePointContext) -> u32 {
    let tgid = ctx.tgid();
    let tid = ctx.pid();
    if tgid != tid {
        return 0;
    }
    if !is_watched(tgid) {
        return 0;
    }
    let _ = WATCHED_PIDS.remove(&tgid);
    emit(AfwEvent::new(EVENT_PROC_EXIT, tgid, 0, 0));
    0
}

/// 可选 cgroup v2 hook（Linux >= 5.9）：实时感知受监视进程释放 UDP socket。
/// 仅在 protocol == IPPROTO_UDP 时上报，避免被 TCP 客户端连接关闭刷屏。
#[cgroup_sock(sock_release)]
pub fn cg_sock_release(ctx: SockContext) -> i32 {
    let tgid = ctx.tgid();
    if is_watched(tgid) {
        let proto = unsafe { (*ctx.sock).protocol };
        if proto == IPPROTO_UDP {
            emit(AfwEvent::new(EVENT_SOCK_RELEASE, tgid, 0, proto));
        }
    }
    1
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
