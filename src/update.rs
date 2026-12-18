// 自包含在线自更新模块（ureq + rustls + ring + 内置 Mozilla WebPKI 根证书 + SHA-256 校验）
//
// 特点：
// - 不依赖宿主机 curl/wget/OpenSSL/系统 CA，musl 静态二进制在 Alpine/busybox/scratch 均可运行
// - 通过 GitHub Releases `/releases/latest` 302 跳转获取最新 tag，避免 GitHub API 匿名限流
// - 强制校验 sha256sums.txt、ELF 魔数与目标 CPU 架构（e_machine），同目录临时文件 + 原子 rename 替换
// - 若更新了 /usr/local/bin/afw，自动重启运行中的 afw@*.service 实例

#[cfg_attr(not(feature = "self-update"), allow(dead_code))]
pub const DEFAULT_BASE_URL: &str = "https://github.com/Yifei0727/afw";

#[cfg_attr(not(feature = "self-update"), allow(dead_code))]
#[derive(Clone, Debug)]
pub struct UpdateOpts {
    /// 指定目标版本（如 "v0.6.0" 或 "0.6.0"），None 表示拉取 latest
    pub target_version: Option<String>,
    /// 仅检查不写入文件（--check 或 --dry-run）
    pub check_only: bool,
    /// 即使已是同版本或更新版本也强制重装
    pub force: bool,
    /// 自定义仓库/镜像地址（默认 https://github.com/Yifei0727/afw，也可通过 AFW_UPDATE_URL 指定）
    pub base_url: Option<String>,
}

/// 规范化版本标签（补齐前缀 v）并校验字符安全性（防止路径穿越）
#[cfg_attr(not(feature = "self-update"), allow(dead_code))]
pub fn normalize_tag(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("版本号不能为空".to_string());
    }
    let tag = if trimmed.starts_with('v') || trimmed.starts_with('V') {
        format!("v{}", &trimmed[1..])
    } else {
        format!("v{}", trimmed)
    };
    let valid = tag.len() <= 64
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        && !tag.contains("..");
    if !valid {
        return Err(format!("非法版本标签: {}", raw));
    }
    Ok(tag)
}

/// 解析 semver 版本号为 (major, minor, patch, is_stable)；用于比较新旧版本
#[cfg_attr(not(feature = "self-update"), allow(dead_code))]
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let s = raw.trim().trim_start_matches(['v', 'V']);
    let (core, is_stable) = match s.split_once('-') {
        Some((c, _pre)) => (c, false),
        None => (s, true),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, is_stable))
}

/// 判断 remote 是否严格高于 current；若任一侧非标准 semver，则以字符串不等视为需要更新
#[cfg_attr(not(feature = "self-update"), allow(dead_code))]
pub fn is_newer_version(remote: &str, current: &str) -> bool {
    match (parse_semver(remote), parse_semver(current)) {
        (Some(r), Some(c)) => r > c,
        _ => remote.trim_start_matches(['v', 'V']) != current.trim_start_matches(['v', 'V']),
    }
}

/// 从 GitHub `/releases/tag/<tag>`（含镜像前缀或 query 参数）中提取版本 tag
#[cfg_attr(not(feature = "self-update"), allow(dead_code))]
pub fn extract_tag_from_url(url: &str) -> Option<String> {
    let no_query = url.split(['?', '#']).next()?;
    let (_, after) = no_query.rsplit_once("/releases/tag/")?;
    let seg = after.trim_matches('/');
    if seg.is_empty() || seg.contains('/') {
        return None;
    }
    normalize_tag(seg).ok()
}

/// 从 `sha256sums.txt` 中解析指定资产的 64 位小写 SHA-256 十六进制摘要
#[cfg_attr(not(feature = "self-update"), allow(dead_code))]
pub fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let fname = parts.next()?;
        let fname = fname
            .trim_start_matches('*')
            .trim_start_matches("./");
        if fname == asset_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// 校验 ELF 魔数、64 位小端头及 CPU 架构 e_machine（x86_64=62, aarch64=183）
#[cfg_attr(not(feature = "self-update"), allow(dead_code))]
pub fn verify_elf_header(header: &[u8], expected_machine: u16) -> Result<(), String> {
    if header.len() < 20 {
        return Err("下载文件过小，不是有效的 ELF 可执行文件".to_string());
    }
    if &header[0..4] != b"\x7fELF" {
        return Err("下载文件不是 ELF 可执行文件（可能命中了镜像错误页）".to_string());
    }
    if header[4] != 2 || header[5] != 1 {
        return Err(format!(
            "ELF 格式不匹配（期望 64 位小端，实际 class={} data={}）",
            header[4], header[5]
        ));
    }
    let e_machine = u16::from_le_bytes([header[18], header[19]]);
    if e_machine != expected_machine {
        return Err(format!(
            "ELF 目标架构不匹配（期望 e_machine={}，实际 {}）",
            expected_machine, e_machine
        ));
    }
    Ok(())
}

#[cfg(feature = "self-update")]
mod imp {
    use super::{
        extract_tag_from_url, is_newer_version, normalize_tag, parse_sha256sums,
        verify_elf_header, UpdateOpts, DEFAULT_BASE_URL,
    };
    use crate::config::{BIN_PATH, CONF_DIR};
    use crate::log;
    use ring::digest::{Context as Sha256Ctx, SHA256};
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::Duration;
    use ureq::config::Config;
    use ureq::tls::{PemItem, RootCerts, TlsConfig};
    use ureq::{Agent, ResponseExt};

    /// 允许下载的单文件最大体积（64 MiB 安全上限）
    const MAX_BINARY_BYTES: u64 = 64 * 1024 * 1024;

    fn target_asset() -> Result<(&'static str, u16), String> {
        #[cfg(target_arch = "x86_64")]
        {
            Ok(("afw-x86_64-linux-musl", 62)) // EM_X86_64
        }
        #[cfg(target_arch = "aarch64")]
        {
            Ok(("afw-aarch64-linux-musl", 183)) // EM_AARCH64
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            Err("当前 CPU 架构暂不支持预编译二进制自更新，请从源码编译".to_string())
        }
    }

    fn resolve_root_certs() -> RootCerts {
        // 若用户或宿主机显式配置了 SSL_CERT_FILE（例如企业代理 CA 证书包），优先加载；
        // 否则默认使用内置 Mozilla WebPKI 根证书（零宿主机文件依赖，Alpine/busybox/scratch 均可运行）。
        if let Ok(path) = std::env::var("SSL_CERT_FILE") {
            if !path.is_empty() {
                if let Ok(pem_bytes) = fs::read(&path) {
                    let certs: Vec<_> = ureq::tls::parse_pem(&pem_bytes)
                        .filter_map(|item| match item {
                            Ok(PemItem::Certificate(c)) => Some(c),
                            _ => None,
                        })
                        .collect();
                    if !certs.is_empty() {
                        return RootCerts::new_with_certs(&certs);
                    }
                }
            }
        }
        RootCerts::WebPki
    }

    fn build_agent(follow_redirects: bool) -> Agent {
        // 使用 ring 作为跨架构 musl 静态构建且兼容全部老旧 x86_64/aarch64 CPU（无需 AVX2/ADX）的 TLS provider
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder()
            .unversioned_rustls_crypto_provider(provider)
            .root_certs(resolve_root_certs())
            .build();
        let mut builder = Config::builder()
            .tls_config(tls)
            .user_agent(format!("afw/{}", env!("CARGO_PKG_VERSION")))
            .timeout_global(Some(Duration::from_secs(60)))
            .timeout_connect(Some(Duration::from_secs(15)));
        if !follow_redirects {
            builder = builder.max_redirects(0).http_status_as_error(false);
        }
        builder.build().new_agent()
    }

    fn resolve_latest_tag(base_url: &str) -> Result<String, String> {
        let agent = build_agent(false);
        let mut cur_url = format!("{}/releases/latest", base_url);
        for _ in 0..6 {
            let resp = agent
                .get(&cur_url)
                .call()
                .map_err(|e| format!("请求最新版本失败 ({}): {}", cur_url, e))?;
            let status = resp.status().as_u16();
            if let Some(tag) = extract_tag_from_url(&resp.get_uri().to_string()) {
                return Ok(tag);
            }
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = resp
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| format!("重定向响应缺少 Location 头 ({})", cur_url))?;
                if let Some(tag) = extract_tag_from_url(loc) {
                    return Ok(tag);
                }
                cur_url = if loc.starts_with("http://") || loc.starts_with("https://") {
                    loc.to_string()
                } else if loc.starts_with('/') {
                    // 相对路径补全 scheme + host
                    let origin = cur_url
                        .find("://")
                        .map(|p| {
                            let rest = &cur_url[p + 3..];
                            match rest.find('/') {
                                Some(slash) => &cur_url[..p + 3 + slash],
                                None => cur_url.as_str(),
                            }
                        })
                        .unwrap_or(base_url);
                    format!("{}{}", origin, loc)
                } else {
                    return Err(format!("无法解析重定向目标: {}", loc));
                };
                continue;
            }
            return Err(format!(
                "获取最新版本失败: HTTP {} ({})",
                status, cur_url
            ));
        }
        Err("获取最新版本重定向次数过多".to_string())
    }

    fn hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    struct TempFileGuard {
        path: PathBuf,
        armed: bool,
    }

    impl TempFileGuard {
        fn new(path: PathBuf) -> Self {
            Self { path, armed: true }
        }
        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    fn restart_active_systemd_units() {
        let dir = Path::new(CONF_DIR);
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut units = Vec::new();
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("conf") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    units.push(format!("afw@{}.service", stem));
                }
            }
        }
        units.sort();
        for inst in units {
            let active = Command::new("systemctl")
                .args(["is-active", "--quiet", &inst])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if active {
                match Command::new("systemctl").args(["restart", &inst]).status() {
                    Ok(st) if st.success() => log(&format!("已重启运行中的服务单元: {}", inst)),
                    Ok(st) => log(&format!("重启 {} 失败（退出码 {:?}），请手动重启", inst, st.code())),
                    Err(e) => log(&format!("执行 systemctl restart {} 失败: {}", inst, e)),
                }
            }
        }
    }

    pub fn run(opts: &UpdateOpts) -> Result<(), String> {
        let (asset, expected_machine) = target_asset()?;
        let base_url = opts
            .base_url
            .clone()
            .or_else(|| std::env::var("AFW_UPDATE_URL").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
        let base_url = base_url.trim_end_matches('/').to_string();

        let current = format!("v{}", env!("CARGO_PKG_VERSION"));
        let target_tag = match &opts.target_version {
            Some(v) => normalize_tag(v)?,
            None => {
                log(&format!("正在检查最新版本（来源: {}）…", base_url));
                resolve_latest_tag(&base_url)?
            }
        };

        let is_explicit = opts.target_version.is_some();
        let newer = is_newer_version(&target_tag, &current);
        if !is_explicit && !newer && !opts.force {
            log(&format!(
                "当前已是最新版本 {}（远端最新: {}；如需强制重装请加 --force）",
                current, target_tag
            ));
            return Ok(());
        }

        let current_exe = std::env::current_exe()
            .map_err(|e| format!("定位当前可执行文件路径失败: {}", e))?;
        let target_path = fs::canonicalize(&current_exe).unwrap_or(current_exe);
        let sums_url = format!("{}/releases/download/{}/sha256sums.txt", base_url, target_tag);
        let bin_url = format!("{}/releases/download/{}/{}", base_url, target_tag, asset);

        if opts.check_only {
            let status = if newer {
                "发现新版本"
            } else if target_tag == current {
                "版本相同"
            } else {
                "指定目标版本"
            };
            log(&format!(
                "[check/dry-run] {}: {} -> {} | 资产: {} | 目标路径: {}",
                status,
                current,
                target_tag,
                asset,
                target_path.display()
            ));
            log(&format!("[check/dry-run] 校验文件: {}", sums_url));
            log(&format!("[check/dry-run] 下载地址: {}", bin_url));
            return Ok(());
        }

        let agent = build_agent(true);

        // 1. 下载 sha256sums.txt
        log(&format!("正在下载校验文件: {}", sums_url));
        let mut sums_resp = agent
            .get(&sums_url)
            .call()
            .map_err(|e| format!("下载 sha256sums.txt 失败: {}", e))?;
        let sums_text = sums_resp
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()
            .map_err(|e| format!("读取 sha256sums.txt 失败: {}", e))?;
        let expected_sha = parse_sha256sums(&sums_text, asset).ok_or_else(|| {
            format!("sha256sums.txt 中未找到 {} 对应的有效 SHA-256 摘要", asset)
        })?;

        // 2. 在目标同目录下创建临时文件，流式下载并实时计算 SHA-256（同文件系统保障 rename 原子性）
        let parent_dir = target_path
            .parent()
            .ok_or_else(|| format!("无法确定 {} 的父目录", target_path.display()))?;
        let tmp_path = parent_dir.join(format!(".afw.update.{}.tmp", std::process::id()));
        let mut guard = TempFileGuard::new(tmp_path.clone());
        let mut tmp_file = File::create(&tmp_path).map_err(|e| {
            format!(
                "创建临时文件 {} 失败: {}（更新系统路径需要 root 权限）",
                tmp_path.display(),
                e
            )
        })?;

        log(&format!("正在下载 {} ({})…", target_tag, asset));
        let bin_resp = agent
            .get(&bin_url)
            .call()
            .map_err(|e| format!("下载二进制失败 ({}): {}", bin_url, e))?;
        let mut reader = bin_resp.into_body().into_reader();
        let mut hasher = Sha256Ctx::new(&SHA256);
        let mut buf = [0u8; 32 * 1024];
        let mut header = Vec::with_capacity(64);
        let mut total: u64 = 0;

        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("读取下载流失败: {}", e))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_BINARY_BYTES {
                return Err(format!(
                    "下载文件超过安全上限 ({} MiB)，已中止",
                    MAX_BINARY_BYTES / (1024 * 1024)
                ));
            }
            if header.len() < 64 {
                let take = (64 - header.len()).min(n);
                header.extend_from_slice(&buf[..take]);
            }
            hasher.update(&buf[..n]);
            tmp_file
                .write_all(&buf[..n])
                .map_err(|e| format!("写入临时文件失败: {}", e))?;
        }
        tmp_file
            .sync_all()
            .map_err(|e| format!("刷新临时文件落盘失败: {}", e))?;
        drop(tmp_file);

        // 3. 校验 ELF 头、目标架构与 SHA-256 摘要
        verify_elf_header(&header, expected_machine)?;
        let actual_sha = hex_lower(hasher.finish().as_ref());
        if actual_sha != expected_sha {
            return Err(format!(
                "SHA-256 校验失败！期望 {}，实际 {}",
                expected_sha, actual_sha
            ));
        }

        // 4. 赋权并原子替换目标二进制（避免 Linux ETXTBSY）
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target_path)
                .map(|m| m.permissions().mode() & 0o7777)
                .unwrap_or(0o755);
            let mode = if mode & 0o111 == 0 { 0o755 } else { mode };
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))
                .map_err(|e| format!("设置执行权限失败: {}", e))?;
        }

        fs::rename(&tmp_path, &target_path).map_err(|e| {
            format!(
                "原子替换 {} 失败: {}（需要对应目录写权限/root）",
                target_path.display(),
                e
            )
        })?;
        guard.disarm();

        log(&format!(
            "更新成功: {} -> {}（{:.2} MiB，SHA-256 校验通过，已替换 {}）",
            current,
            target_tag,
            (total as f64) / (1024.0 * 1024.0),
            target_path.display()
        ));

        // 5. 若更新的是 systemd 安装路径 /usr/local/bin/afw，自动重启正在运行的 afw@*.service
        if target_path == Path::new(BIN_PATH) {
            restart_active_systemd_units();
        } else if Path::new(BIN_PATH).exists() {
            log(&format!(
                "提示: 检测到已安装 {}，如需同步更新系统服务二进制请执行 sudo {} --self-update",
                BIN_PATH, BIN_PATH
            ));
        }

        Ok(())
    }
}

#[cfg(not(feature = "self-update"))]
mod imp {
    use super::UpdateOpts;

    pub fn run(_opts: &UpdateOpts) -> Result<(), String> {
        Err("当前二进制未编译 self-update 特性（请使用默认 features 重新构建或手动下载 Release）".to_string())
    }
}

pub use imp::run;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_tag() {
        assert_eq!(normalize_tag("0.6.0").unwrap(), "v0.6.0");
        assert_eq!(normalize_tag("v0.6.0").unwrap(), "v0.6.0");
        assert_eq!(normalize_tag("V0.6.0-rc1").unwrap(), "v0.6.0-rc1");
        assert!(normalize_tag("").is_err());
        assert!(normalize_tag("../etc/passwd").is_err());
        assert!(normalize_tag("v0.6.0/evil").is_err());
    }

    #[test]
    fn test_semver_comparison() {
        assert!(is_newer_version("v0.6.0", "v0.5.0"));
        assert!(is_newer_version("v0.5.1", "v0.5.0"));
        assert!(is_newer_version("v1.0.0", "v0.9.9"));
        assert!(is_newer_version("v0.6.0", "v0.6.0-rc1"));
        assert!(!is_newer_version("v0.5.0", "v0.5.0"));
        assert!(!is_newer_version("v0.4.0", "v0.5.0"));
    }

    #[test]
    fn test_extract_tag_from_url() {
        assert_eq!(
            extract_tag_from_url("https://github.com/Yifei0727/afw/releases/tag/v0.5.0"),
            Some("v0.5.0".to_string())
        );
        assert_eq!(
            extract_tag_from_url(
                "https://mirror.example.com/https://github.com/Yifei0727/afw/releases/tag/v0.6.1?foo=bar"
            ),
            Some("v0.6.1".to_string())
        );
        assert_eq!(
            extract_tag_from_url("https://github.com/Yifei0727/afw/releases/latest"),
            None
        );
    }

    #[test]
    fn test_parse_sha256sums() {
        let txt = "\
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  afw-x86_64-linux-musl
fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *./afw-aarch64-linux-musl
";
        assert_eq!(
            parse_sha256sums(txt, "afw-x86_64-linux-musl").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            parse_sha256sums(txt, "afw-aarch64-linux-musl").as_deref(),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );
        assert_eq!(parse_sha256sums(txt, "other"), None);
    }

    #[test]
    fn test_verify_elf_header() {
        let mut hdr = [0u8; 20];
        hdr[0..4].copy_from_slice(b"\x7fELF");
        hdr[4] = 2; // 64-bit
        hdr[5] = 1; // little-endian
        hdr[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        assert!(verify_elf_header(&hdr, 62).is_ok());
        assert!(verify_elf_header(&hdr, 183).is_err());
        assert!(verify_elf_header(b"<html>404</html>12345", 62).is_err());
    }
}
