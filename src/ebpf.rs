// eBPF 加速模块（基于 Aya 纯 Rust 框架，将 afw-ebpf 字节码编译嵌入单二进制）
//
// 仅在显式启用 --ebpf（auto/require）时加载；
// 当内核版本 < 5.8、缺少 CAP_BPF/CAP_PERFMON/CAP_SYS_ADMIN、tracefs 不可读、
// tracepoint 字段布局不匹配或被 lockdown/seccomp 拒绝时，返回明确错误原因，
// 由上层在 auto 模式下平滑降级为 /proc 轮询模式。

#[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EbpfWaitOutcome {
    /// 收到一个或多个内核事件（已批量聚合）
    Events { count: usize, has_exit: bool },
    /// 等待超时（用于低频 /proc 保底对账）
    Timeout,
    /// 收到退出信号
    Stopped,
}

/// 解析 tracefs `events/<cat>/<name>/format` 中的字段偏移与字节大小。
/// 例如行: `\tfield:int oldstate;\toffset:16;\tsize:4;\tsigned:1;`
#[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
pub fn parse_tracepoint_field(format_text: &str, field_name: &str) -> Option<(usize, usize)> {
    for line in format_text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("field:") else {
            continue;
        };
        let mut decl_part = None;
        let mut offset = None;
        let mut size = None;
        for part in rest.split(';') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if decl_part.is_none() {
                decl_part = Some(p);
            } else if let Some(v) = p.strip_prefix("offset:") {
                offset = v.trim().parse::<usize>().ok();
            } else if let Some(v) = p.strip_prefix("size:") {
                size = v.trim().parse::<usize>().ok();
            }
        }
        let decl = decl_part?;
        // 声明形如 "int oldstate" / "char child_comm[16]" / "const void * skaddr"
        let raw_ident = decl.split_whitespace().last()?;
        let ident = raw_ident
            .trim_start_matches('*')
            .split('[')
            .next()
            .unwrap_or("");
        if ident == field_name {
            return Some((offset?, size?));
        }
    }
    None
}

#[cfg(feature = "ebpf")]
mod imp {
    use super::{parse_tracepoint_field, EbpfWaitOutcome};
    use afw_common::{
        AfwEvent, CFG_WATCH_EXEC, CFG_WITH_FORK, EVENT_PROC_EXIT,
        TP_INET_SOCK_SET_STATE_FAMILY_OFF, TP_INET_SOCK_SET_STATE_NEWSTATE_OFF,
        TP_INET_SOCK_SET_STATE_OLDSTATE_OFF, TP_INET_SOCK_SET_STATE_SPORT_OFF,
        TP_SCHED_FORK_CHILD_PID_OFF, TP_SYS_EXIT_BIND_RET_OFF,
    };
    use aya::{
        include_bytes_aligned,
        maps::{Array, HashMap as BpfHashMap, MapData, RingBuf},
        programs::{CgroupAttachMode, CgroupSock, TracePoint},
        util::KernelVersion,
        Ebpf,
    };
    use std::collections::HashSet;
    use std::fs::{self, File};
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// 编译期嵌入的 eBPF ELF 字节码（单二进制分发，零外部文件依赖）
    pub(super) static EBPF_BYTES: &[u8] =
        include_bytes_aligned!(concat!(env!("OUT_DIR"), "/afw-ebpf"));

    fn find_tracefs_events() -> Result<PathBuf, String> {
        for base in ["/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events"] {
            let p = Path::new(base);
            if p.is_dir() && fs::read_dir(p).is_ok() {
                return Ok(p.to_path_buf());
            }
        }
        Err("未找到可读的 tracefs（/sys/kernel/tracing 或 /sys/kernel/debug/tracing）".to_string())
    }

    fn verify_tp_field(
        events_dir: &Path,
        cat: &str,
        name: &str,
        field: &str,
        expected_off: usize,
        expected_size: usize,
    ) -> Result<(), String> {
        let fmt_path = events_dir.join(cat).join(name).join("format");
        let text = fs::read_to_string(&fmt_path)
            .map_err(|e| format!("无法读取 tracepoint {}/{} format: {}", cat, name, e))?;
        let Some((off, sz)) = parse_tracepoint_field(&text, field) else {
            return Err(format!(
                "tracepoint {}/{} 缺少字段 {}",
                cat, name, field
            ));
        };
        if off != expected_off || sz != expected_size {
            return Err(format!(
                "tracepoint {}/{} 字段 {} 布局不匹配（期望 offset={} size={}，实际 offset={} size={}）",
                cat, name, field, expected_off, expected_size, off, sz
            ));
        }
        Ok(())
    }

    fn verify_tp_exists(events_dir: &Path, cat: &str, name: &str) -> Result<(), String> {
        let id_path = events_dir.join(cat).join(name).join("id");
        fs::read_to_string(&id_path)
            .map(|_| ())
            .map_err(|e| format!("tracepoint {}/{} 不可用: {}", cat, name, e))
    }

    fn bump_memlock_rlimit() {
        // Linux 5.8~5.10 仍受 RLIMIT_MEMLOCK 限制（5.11+ 改为 memcg 记账），尝试抬高失败则忽略
        let rlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        unsafe {
            let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
        }
    }

    fn attach_tracepoint(ebpf: &mut Ebpf, prog_name: &str, cat: &str, name: &str) -> Result<(), String> {
        let prog = ebpf
            .program_mut(prog_name)
            .ok_or_else(|| format!("eBPF 字节码中缺少程序 {}", prog_name))?;
        let tp: &mut TracePoint = prog
            .try_into()
            .map_err(|e| format!("程序 {} 类型转换失败: {}", prog_name, e))?;
        tp.load()
            .map_err(|e| format!("加载 {} 失败: {}", prog_name, e))?;
        tp.attach(cat, name)
            .map_err(|e| format!("挂载 tracepoint {}/{} 失败: {}", cat, name, e))?;
        Ok(())
    }

    fn try_attach_cgroup_sock_release(ebpf: &mut Ebpf, kver: KernelVersion) -> bool {
        if kver < KernelVersion::new(5, 9, 0) {
            return false;
        }
        // 仅在 cgroup v2 统一层级存在时挂载（cgroup.controllers 文件是 cgroup v2 特征）
        let cg_root = Path::new("/sys/fs/cgroup");
        if !cg_root.join("cgroup.controllers").exists() {
            return false;
        }
        let Ok(file) = File::open(cg_root) else {
            return false;
        };
        let Some(prog) = ebpf.program_mut("cg_sock_release") else {
            return false;
        };
        let Ok(cg): Result<&mut CgroupSock, _> = prog.try_into() else {
            return false;
        };
        if cg.load().is_err() {
            return false;
        }
        cg.attach(file, CgroupAttachMode::AllowMultiple).is_ok()
    }

    pub struct EbpfMonitor {
        /// 保持 Ebpf 与已挂载链接存活（Drop 时自动卸载全部 eBPF 程序与 map）
        _ebpf: Ebpf,
        ring_buf: RingBuf<MapData>,
        watched_pids: BpfHashMap<MapData, u32, u8>,
        config: Array<MapData, u32>,
        tracked: HashSet<u32>,
        watch_exec: bool,
        summary: String,
    }

    impl EbpfMonitor {
        pub fn try_start(
            with_fork: bool,
            watch_exec: bool,
            initial_pids: &[i32],
        ) -> Result<Self, String> {
            // 1. 检查内核版本（RingBuf 与 bpf_probe_read_kernel 需要 >= 5.8）
            let kver = KernelVersion::current()
                .map_err(|e| format!("无法获取内核版本: {}", e))?;
            if kver < KernelVersion::new(5, 8, 0) {
                return Err(format!("内核版本 {:?} 低于 5.8（RingBuf 需要 >= 5.8）", kver));
            }

            // 2. 校验 tracefs 与各 tracepoint 字段偏移
            let events_dir = find_tracefs_events()?;
            verify_tp_field(
                &events_dir,
                "sock",
                "inet_sock_set_state",
                "oldstate",
                TP_INET_SOCK_SET_STATE_OLDSTATE_OFF,
                4,
            )?;
            verify_tp_field(
                &events_dir,
                "sock",
                "inet_sock_set_state",
                "newstate",
                TP_INET_SOCK_SET_STATE_NEWSTATE_OFF,
                4,
            )?;
            verify_tp_field(
                &events_dir,
                "sock",
                "inet_sock_set_state",
                "sport",
                TP_INET_SOCK_SET_STATE_SPORT_OFF,
                2,
            )?;
            verify_tp_field(
                &events_dir,
                "sock",
                "inet_sock_set_state",
                "family",
                TP_INET_SOCK_SET_STATE_FAMILY_OFF,
                2,
            )?;
            verify_tp_field(
                &events_dir,
                "syscalls",
                "sys_exit_bind",
                "ret",
                TP_SYS_EXIT_BIND_RET_OFF,
                8,
            )?;
            verify_tp_field(
                &events_dir,
                "sched",
                "sched_process_fork",
                "child_pid",
                TP_SCHED_FORK_CHILD_PID_OFF,
                4,
            )?;
            verify_tp_exists(&events_dir, "sched", "sched_process_exit")?;
            verify_tp_exists(&events_dir, "sched", "sched_process_exec")?;

            // 3. 加载内嵌 eBPF ELF
            bump_memlock_rlimit();
            let mut ebpf = Ebpf::load(EBPF_BYTES).map_err(|e| {
                format!(
                    "加载 eBPF 程序失败（需 CAP_BPF+CAP_PERFMON 或 root，且内核未启用 lockdown 禁 bpf）: {}",
                    e
                )
            })?;

            // 4. 先配置 maps 再挂载程序，避免初始窗口漏事件
            let config_map = ebpf
                .take_map("CONFIG")
                .ok_or_else(|| "eBPF 字节码缺少 CONFIG map".to_string())?;
            let mut config: Array<MapData, u32> = Array::try_from(config_map)
                .map_err(|e| format!("初始化 CONFIG map 失败: {}", e))?;
            config
                .set(CFG_WITH_FORK, &u32::from(with_fork), 0)
                .map_err(|e| format!("写入 CFG_WITH_FORK 失败: {}", e))?;
            config
                .set(CFG_WATCH_EXEC, &u32::from(watch_exec), 0)
                .map_err(|e| format!("写入 CFG_WATCH_EXEC 失败: {}", e))?;

            let pids_map = ebpf
                .take_map("WATCHED_PIDS")
                .ok_or_else(|| "eBPF 字节码缺少 WATCHED_PIDS map".to_string())?;
            let mut watched_pids: BpfHashMap<MapData, u32, u8> =
                BpfHashMap::try_from(pids_map)
                    .map_err(|e| format!("初始化 WATCHED_PIDS map 失败: {}", e))?;
            let mut tracked = HashSet::new();
            for &p in initial_pids {
                if p > 0 {
                    let pid = p as u32;
                    let _ = watched_pids.insert(&pid, &1u8, 0);
                    tracked.insert(pid);
                }
            }

            let ring_map = ebpf
                .take_map("EVENTS")
                .ok_or_else(|| "eBPF 字节码缺少 EVENTS RingBuf".to_string())?;
            let ring_buf = RingBuf::try_from(ring_map)
                .map_err(|e| format!("初始化 EVENTS RingBuf 失败: {}", e))?;

            // 5. 挂载核心 tracepoints
            attach_tracepoint(&mut ebpf, "tp_inet_sock_set_state", "sock", "inet_sock_set_state")?;
            attach_tracepoint(&mut ebpf, "tp_sys_exit_bind", "syscalls", "sys_exit_bind")?;
            attach_tracepoint(&mut ebpf, "tp_sched_process_fork", "sched", "sched_process_fork")?;
            attach_tracepoint(&mut ebpf, "tp_sched_process_exit", "sched", "sched_process_exit")?;
            attach_tracepoint(&mut ebpf, "tp_sched_process_exec", "sched", "sched_process_exec")?;

            // 6. 可选挂载 cgroup/sock_release（Linux >= 5.9 且 cgroup v2 时启用，实时感知 UDP 解绑）
            let has_cg_release = try_attach_cgroup_sock_release(&mut ebpf, kver);
            let summary = if has_cg_release {
                "tracepoint(tcp/bind/fork/exec/exit) + cgroup(udp_release)".to_string()
            } else {
                "tracepoint(tcp/bind/fork/exec/exit)".to_string()
            };

            Ok(EbpfMonitor {
                _ebpf: ebpf,
                ring_buf,
                watched_pids,
                config,
                tracked,
                watch_exec,
                summary,
            })
        }

        pub fn summary(&self) -> &str {
            &self.summary
        }

        pub fn sync_watched_pids(&mut self, pids: &[i32]) {
            let desired: HashSet<u32> = pids
                .iter()
                .filter(|&&p| p > 0)
                .map(|&p| p as u32)
                .collect();
            for &pid in desired.difference(&self.tracked) {
                let _ = self.watched_pids.insert(&pid, &1u8, 0);
            }
            for &pid in self.tracked.difference(&desired) {
                let _ = self.watched_pids.remove(&pid);
            }
            self.tracked = desired;
        }

        pub fn set_watch_exec(&mut self, enabled: bool) {
            if self.watch_exec != enabled
                && self.config.set(CFG_WATCH_EXEC, &u32::from(enabled), 0).is_ok()
            {
                self.watch_exec = enabled;
            }
        }

        fn drain_events(&mut self) -> (usize, bool) {
            let mut count = 0usize;
            let mut has_exit = false;
            while let Some(item) = self.ring_buf.next() {
                if item.len() >= core::mem::size_of::<AfwEvent>() {
                    let ev = unsafe {
                        core::ptr::read_unaligned(item.as_ptr().cast::<AfwEvent>())
                    };
                    if ev.kind == EVENT_PROC_EXIT {
                        has_exit = true;
                    }
                    count += 1;
                }
            }
            (count, has_exit)
        }

        /// 阻塞等待内核 eBPF RingBuf 事件（通过 POSIX poll，分片 100ms 响应信号，无 tokio 依赖）。
        /// 收到首批事件后做 15ms 短暂聚合，将连续绑定多个端口合并为单次防火墙原子更新。
        pub fn wait_event(&mut self, max_wait_ms: u64, stop: &AtomicBool) -> EbpfWaitOutcome {
            let fd = self.ring_buf.as_raw_fd();
            let mut waited = 0u64;

            // 先检查缓冲区中是否已有积压事件
            let (mut total_count, mut has_exit) = self.drain_events();
            if total_count == 0 {
                while waited < max_wait_ms {
                    if stop.load(Ordering::SeqCst) {
                        return EbpfWaitOutcome::Stopped;
                    }
                    let chunk = (max_wait_ms - waited).min(100) as libc::c_int;
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&mut pfd, 1, chunk) };
                    if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                        let (c, ex) = self.drain_events();
                        total_count += c;
                        has_exit |= ex;
                        if total_count > 0 {
                            break;
                        }
                    } else if rc < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            if stop.load(Ordering::SeqCst) {
                                return EbpfWaitOutcome::Stopped;
                            }
                            continue;
                        }
                        break;
                    }
                    waited += chunk as u64;
                }
            }

            if total_count == 0 {
                if stop.load(Ordering::SeqCst) {
                    return EbpfWaitOutcome::Stopped;
                }
                return EbpfWaitOutcome::Timeout;
            }

            // 15ms 突发事件聚合窗口（如服务启动时瞬间连续 bind/listen 多个端口）
            if !has_exit && !stop.load(Ordering::SeqCst) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let _ = unsafe { libc::poll(&mut pfd, 1, 15) };
                let (c, ex) = self.drain_events();
                total_count += c;
                has_exit |= ex;
            }

            EbpfWaitOutcome::Events {
                count: total_count,
                has_exit,
            }
        }
    }
}

#[cfg(not(feature = "ebpf"))]
mod imp {
    use super::EbpfWaitOutcome;
    use std::sync::atomic::AtomicBool;

    pub struct EbpfMonitor;

    impl EbpfMonitor {
        pub fn try_start(
            _with_fork: bool,
            _watch_exec: bool,
            _initial_pids: &[i32],
        ) -> Result<Self, String> {
            Err("当前二进制未编译 ebpf 特性（请使用默认 features 重新构建）".to_string())
        }

        pub fn summary(&self) -> &str {
            ""
        }

        pub fn sync_watched_pids(&mut self, _pids: &[i32]) {}

        pub fn set_watch_exec(&mut self, _enabled: bool) {}

        pub fn wait_event(&mut self, _max_wait_ms: u64, _stop: &AtomicBool) -> EbpfWaitOutcome {
            EbpfWaitOutcome::Timeout
        }
    }
}

pub use imp::EbpfMonitor;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_tracepoint_format() {
        let inet_fmt = "\
name: inet_sock_set_state
ID: 1234
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;
\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;
\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;

\tfield:const void * skaddr;\toffset:8;\tsize:8;\tsigned:0;
\tfield:int oldstate;\toffset:16;\tsize:4;\tsigned:1;
\tfield:int newstate;\toffset:20;\tsize:4;\tsigned:1;
\tfield:__u16 sport;\toffset:24;\tsize:2;\tsigned:0;
\tfield:__u16 dport;\toffset:26;\tsize:2;\tsigned:0;
\tfield:__u16 family;\toffset:28;\tsize:2;\tsigned:0;
";
        assert_eq!(parse_tracepoint_field(inet_fmt, "oldstate"), Some((16, 4)));
        assert_eq!(parse_tracepoint_field(inet_fmt, "newstate"), Some((20, 4)));
        assert_eq!(parse_tracepoint_field(inet_fmt, "sport"), Some((24, 2)));
        assert_eq!(parse_tracepoint_field(inet_fmt, "family"), Some((28, 2)));
        assert_eq!(parse_tracepoint_field(inet_fmt, "skaddr"), Some((8, 8)));

        let bind_fmt = "\tfield:long ret;\toffset:16;\tsize:8;\tsigned:1;\n";
        assert_eq!(parse_tracepoint_field(bind_fmt, "ret"), Some((16, 8)));

        let fork_fmt = "\
\tfield:char parent_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:int parent_prio;\toffset:28;\tsize:4;\tsigned:1;
\tfield:char child_comm[16];\toffset:32;\tsize:16;\tsigned:0;
\tfield:pid_t child_pid;\toffset:48;\tsize:4;\tsigned:1;
";
        assert_eq!(parse_tracepoint_field(fork_fmt, "child_pid"), Some((48, 4)));
        assert_eq!(parse_tracepoint_field(fork_fmt, "child_comm"), Some((32, 16)));
    }

    #[cfg(feature = "ebpf")]
    #[test]
    fn test_embedded_ebpf_elf_header_valid() {
        let bytes = imp::EBPF_BYTES;
        assert!(bytes.len() > 64, "embedded eBPF ELF too small");
        // ELF magic: 0x7f 'E' 'L' 'F'
        assert_eq!(&bytes[0..4], b"\x7fELF");
        // 64-bit (EI_CLASS = 2), little-endian (EI_DATA = 1)
        assert_eq!(bytes[4], 2);
        assert_eq!(bytes[5], 1);
        // e_machine at offset 18..20 == EM_BPF (247 = 0x00f7)
        let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        assert_eq!(e_machine, 247, "expected EM_BPF (247), got {}", e_machine);
        // 校验 license 与所有预期程序/map 符号均已完整打包进单二进制
        for needle in [
            b"Dual MIT/GPL\0".as_slice(),
            b"tp_inet_sock_set_state",
            b"tp_sys_exit_bind",
            b"tp_sched_process_fork",
            b"tp_sched_process_exec",
            b"tp_sched_process_exit",
            b"cg_sock_release",
            b"WATCHED_PIDS",
            b"EVENTS",
            b"CONFIG",
        ] {
            assert!(
                bytes.windows(needle.len()).any(|w| w == needle),
                "embedded eBPF ELF missing {:?}",
                String::from_utf8_lossy(needle)
            );
        }
    }
}
