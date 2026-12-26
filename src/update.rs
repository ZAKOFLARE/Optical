//! 自助更新：从 release zip 里取出当前平台的可执行文件，校验后原子替换。
//!
//! 设计要点：
//! - 不引 zip crate：只需要"读一个 ZIP 的中央目录 + 解压一个 stored/deflate 条目"，
//!   手写百来行可控、可测（带 CRC32 与大小校验），交叉编译也不多一棵依赖树。
//! - 新二进制先落在目标同目录的临时名（Windows 必须保持 `.exe` 后缀才能执行），
//!   跑一次 `--version` 确认它确实能在本机运行，再 rename 换上去——旧文件留作
//!   `.old` 备份；rename 走同目录，天然同文件系统、原子。
//! - 正在运行的二进制不能直接覆盖，但可以改名（Unix 与 Windows 都成立），
//!   所以流程是 `target → .old`、`.new → target`，失败自动回滚。
//! - 下载支持 http/https 并跟随最多 5 次跳转（GitHub release 资产会 302 到
//!   objects.githubusercontent.com），边下边写盘，超过上限立即中断。

use anyhow::{anyhow, bail, Context};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// 下载的 zip 上限
pub const MAX_ZIP_BYTES: u64 = 256 * 1024 * 1024;
/// 解压出来的可执行文件上限（也防 zip 炸弹）
pub const MAX_BIN_BYTES: u64 = 256 * 1024 * 1024;

const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_LOCAL: u32 = 0x0403_4b50;

// ---------- 路径小工具 ----------

/// 目标旁边的兄弟路径：带扩展名时插在 stem 后面（`optical.exe` → `optical.new.exe`），
/// 不带则直接追加（`optical` → `optical.new`）。Windows 上临时二进制必须以 `.exe`
/// 结尾才能被 `Command` 执行，所以不能简单写成 `optical.exe.new`。
pub fn sibling_path(target: &Path, tag: &str) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "optical".to_string());
    match target.extension().and_then(|e| e.to_str()) {
        Some(ext) if !ext.is_empty() => parent.join(format!("{stem}.{tag}.{ext}")),
        _ => parent.join(format!("{stem}.{tag}")),
    }
}

/// 下载用的临时 zip 路径（系统临时目录，带 pid + 时间戳避免并发撞名）。
pub fn temp_zip_path(tag: &str) -> PathBuf {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("optical-{tag}-{}-{ms}.zip", std::process::id()))
}

/// 文件 SHA-256（小写十六进制）。读不到返回 None。
pub fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push_str(&format!("{b:02x}"));
    }
    Some(out)
}

// ---------- 版本探测 ----------

/// 从 `optical --version` 的第一行解析版本号：`optical 0.3.86` → `0.3.86`。
fn parse_version_line(line: &str) -> Option<String> {
    let tok = line.split_whitespace().last()?;
    let v = tok.trim_start_matches('v');
    let mut chars = v.chars();
    let first = chars.next()?;
    if !first.is_ascii_digit() {
        return None;
    }
    if !v
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+')
    {
        return None;
    }
    Some(v.to_string())
}

/// 跑一下新二进制的 `--version` 验证它在本机能执行，并拿到版本号。
/// 加 15 秒超时：坏包里的二进制卡死不能把更新流程一起拖死。
///
/// Windows 上刚写盘的大 exe 偶尔会先碰上一次访问拒绝（安全软件实时扫描 / 文件
/// 属性还没落定），表现为子进程以退出码 5 秒退且无输出；短暂重试几次即可，不能
/// 把这种瞬时状态当成"包有问题"直接拒绝替换。
pub fn probe_version(path: &Path) -> anyhow::Result<String> {
    let mut last = String::new();
    for attempt in 0..4 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(300));
        }
        match run_version_once(path) {
            Ok(out) if out.status.success() => {
                let text = String::from_utf8_lossy(&out.stdout);
                let line = text.lines().next().unwrap_or("").trim().to_string();
                return parse_version_line(&line)
                    .ok_or_else(|| anyhow!("新二进制 --version 输出无法识别：{line:?}"));
            }
            Ok(out) => {
                let so = String::from_utf8_lossy(&out.stdout);
                let se = String::from_utf8_lossy(&out.stderr);
                last = format!(
                    "退出码 {:?}，stdout={:?}，stderr={:?}",
                    out.status.code(),
                    so.chars().take(200).collect::<String>(),
                    se.chars().take(300).collect::<String>()
                );
            }
            Err(e) => last = format!("无法执行: {e}"),
        }
    }
    anyhow::bail!(
        "新二进制无法在本机运行（{}）：{}。可能不是当前平台（{} {}）的产物，或缺少执行权限",
        path.display(),
        last,
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

fn run_version_once(path: &Path) -> std::io::Result<std::process::Output> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(path);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // 网关由 `optical start` 以 DETACHED_PROCESS 拉起时自己没有控制台；
        // 它再 spawn 控制台子系统子进程时不需要也不该新开控制台窗口。
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait()? {
            Some(_) => break,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "--version 超过 15 秒没有退出",
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    child.wait_with_output()
}

// ---------- ZIP 解析（仅 stored / deflate） ----------

#[derive(Debug, Clone)]
struct ZipEntry {
    name: String,
    method: u16,
    flags: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    local_offset: u64,
}

#[inline]
fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_zip(data: &[u8]) -> anyhow::Result<Vec<ZipEntry>> {
    if data.len() < 22 {
        bail!("不是有效的 zip 文件（体积过小）");
    }
    // 从尾部找 EOCD（注释最长 65535 字节）
    let scan_from = data.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    for i in (scan_from..=data.len() - 22).rev() {
        if rd_u32(data, i) == Some(SIG_EOCD) {
            let comment_len = rd_u16(data, i + 20).unwrap_or(0) as usize;
            if i + 22 + comment_len == data.len() {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or_else(|| anyhow!("不是有效的 zip 文件（找不到中央目录结尾）"))?;
    let disk = rd_u16(data, eocd + 4).unwrap_or(0);
    let cd_disk = rd_u16(data, eocd + 6).unwrap_or(0);
    let total = rd_u16(data, eocd + 10).unwrap_or(0) as usize;
    let cd_size = rd_u32(data, eocd + 12).unwrap_or(0) as u64;
    let cd_off = rd_u32(data, eocd + 16).unwrap_or(0) as u64;
    if disk != 0 || cd_disk != 0 {
        bail!("不支持分卷 zip");
    }
    if total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        bail!("不支持 zip64 格式的压缩包");
    }
    let mut out = Vec::with_capacity(total.min(1024));
    let mut pos = cd_off as usize;
    for _ in 0..total {
        if pos + 46 > data.len() || rd_u32(data, pos) != Some(SIG_CENTRAL) {
            bail!("zip 中央目录损坏");
        }
        let flags = rd_u16(data, pos + 8).unwrap_or(0);
        let method = rd_u16(data, pos + 10).unwrap_or(0);
        let crc32 = rd_u32(data, pos + 16).unwrap_or(0);
        let comp_size = rd_u32(data, pos + 20).unwrap_or(0) as u64;
        let uncomp_size = rd_u32(data, pos + 24).unwrap_or(0) as u64;
        let name_len = rd_u16(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = rd_u16(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = rd_u16(data, pos + 32).unwrap_or(0) as usize;
        let local_offset = rd_u32(data, pos + 42).unwrap_or(0) as u64;
        let name_start = pos + 46;
        let name_end = name_start
            .checked_add(name_len)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| anyhow!("zip 中央目录损坏（文件名越界）"))?;
        let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
        out.push(ZipEntry {
            name,
            method,
            flags,
            crc32,
            comp_size,
            uncomp_size,
            local_offset,
        });
        pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&e| e <= data.len())
            .ok_or_else(|| anyhow!("zip 中央目录损坏（条目越界）"))?;
    }
    Ok(out)
}

fn arch_group(s: &str) -> Option<u8> {
    // 先查更具体的，避免 "x86_64" 被 "x86" 误判成 32 位
    if s.contains("x86_64") || s.contains("amd64") || s.contains("x64") {
        return Some(0);
    }
    if s.contains("aarch64") || s.contains("arm64") {
        return Some(1);
    }
    if s.contains("armv7") || s.contains("armhf") || s.contains("armv7l") {
        return Some(2);
    }
    if s.contains("i686") || s.contains("i386") || s.contains("x86") {
        return Some(3);
    }
    None
}

fn current_arch_group() -> Option<u8> {
    match std::env::consts::ARCH {
        "x86_64" => Some(0),
        "aarch64" => Some(1),
        "arm" => Some(2),
        "x86" => Some(3),
        _ => None,
    }
}

/// 给 zip 里的条目打分；`None` = 不可能是本平台的可执行文件。
/// 支持：
/// - `optical` / `optical.exe`（根目录或任意子目录）
/// - 带目标三元组的命名，如 `optical-x86_64-unknown-linux-musl`、
///   `optical-aarch64-apple-darwin`、`optical-x86_64-pc-windows-gnu.exe`
/// - 一个 zip 里塞多个平台的产物时按 OS / 架构挑对的那一个
fn score_entry(name: &str, size: u64) -> Option<i32> {
    if size == 0 || size > MAX_BIN_BYTES {
        return None;
    }
    let norm = name.replace('\\', "/");
    if norm.ends_with('/') {
        return None;
    }
    let base_raw = norm.rsplit('/').next().unwrap_or(&norm);
    if base_raw.is_empty() || base_raw.starts_with("._") {
        return None;
    }
    let base = base_raw.to_ascii_lowercase();
    if !base.starts_with("optical") {
        return None;
    }
    const BAD_EXT: &[&str] = &[
        ".conf", ".toml", ".txt", ".md", ".zip", ".sha256", ".sha512", ".sig", ".asc", ".json",
        ".old", ".new", ".bak", ".log", ".js", ".html", ".css", ".pem", ".pdb", ".dwp", ".service",
    ];
    if BAD_EXT.iter().any(|e| base.ends_with(e)) {
        return None;
    }
    // 调试/符号产物不是可执行文件
    for bad in ["debug", "symbol", "dwarf", "dsym"] {
        if base.contains(bad) {
            return None;
        }
    }
    let is_exe = base.ends_with(".exe");
    if cfg!(windows) {
        if !is_exe {
            return None;
        }
    } else if is_exe {
        // Unix 上 .exe 基本是 Windows 产物；唯一例外是名字里同时标了 linux（基本不存在）
        return None;
    }

    let mut score = 0i32;
    // OS 判定：出现别家 OS 字样直接排除
    let has = |tokens: &[&str]| tokens.iter().any(|t| base.contains(t));
    if cfg!(windows) {
        if has(&["linux", "macos", "darwin", "apple", "musl"]) {
            return None;
        }
        if has(&["windows", "win64", "mingw", "msvc"]) {
            score += 30;
        }
    } else if cfg!(target_os = "macos") {
        if has(&["linux", "windows", "win64", "mingw", "msvc", "musl"]) {
            return None;
        }
        if has(&["macos", "darwin", "apple"]) {
            score += 30;
        }
    } else {
        if has(&["windows", "win64", "mingw", "msvc", "macos", "darwin", "apple"]) {
            return None;
        }
        if has(&["linux", "musl"]) {
            score += 30;
        }
    }
    // 架构判定：名字里带架构就要求匹配当前架构；没带视为通用
    if let Some(g) = arch_group(&base) {
        match current_arch_group() {
            Some(cur) if cur == g => score += 30,
            Some(_) => return None,
            None => return None,
        }
    }

    let exact = if cfg!(windows) { "optical.exe" } else { "optical" };
    if base == exact {
        score += 100;
    }
    // `optical.exe.old` 这类已经被 BAD_EXT 拦了；再兜一下以 ".exe" 结尾但前面还有别的扩展名的
    // （比如 `optical.zip.exe` 不会出现，忽略）
    Some(score)
}

fn pick_entry(entries: &[ZipEntry]) -> Option<&ZipEntry> {
    let mut best: Option<(i32, &ZipEntry)> = None;
    for e in entries {
        if let Some(score) = score_entry(&e.name, e.uncomp_size) {
            if best.map(|(s, _)| score > s).unwrap_or(true) {
                best = Some((score, e));
            }
        }
    }
    best.map(|(_, e)| e)
}

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = CRC_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

fn extract_entry(data: &[u8], e: &ZipEntry, out: &Path) -> anyhow::Result<u64> {
    if e.flags & 1 != 0 {
        bail!("zip 条目已加密，无法解压");
    }
    let lo = e.local_offset as usize;
    if lo + 30 > data.len() || rd_u32(data, lo) != Some(SIG_LOCAL) {
        bail!("zip 损坏：条目本地头无效");
    }
    let name_len = rd_u16(data, lo + 26).unwrap_or(0) as usize;
    let extra_len = rd_u16(data, lo + 28).unwrap_or(0) as usize;
    let start = lo
        .checked_add(30)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or_else(|| anyhow!("zip 损坏：条目偏移溢出"))?;
    let end = start
        .checked_add(e.comp_size as usize)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| anyhow!("zip 损坏：条目数据越界"))?;
    let comp = &data[start..end];
    let raw: Vec<u8> = match e.method {
        0 => {
            if e.comp_size != e.uncomp_size {
                bail!("zip 损坏：stored 条目大小不一致");
            }
            if e.uncomp_size > MAX_BIN_BYTES {
                bail!("解压后体积过大（上限 {} MB）", MAX_BIN_BYTES / 1024 / 1024);
            }
            comp.to_vec()
        }
        8 => {
            if e.uncomp_size > MAX_BIN_BYTES {
                bail!("解压后体积过大（上限 {} MB）", MAX_BIN_BYTES / 1024 / 1024);
            }
            // take(uncomp+1)：即使声明大小被篡改，也不会让恶意压缩流无限解压
            let mut dec = flate2::read::DeflateDecoder::new(comp).take(e.uncomp_size.saturating_add(1));
            let mut buf = Vec::with_capacity((e.uncomp_size.min(64 * 1024 * 1024)) as usize);
            dec.read_to_end(&mut buf)
                .map_err(|_| anyhow!("解压失败：zip 条目数据损坏或不是 deflate 流"))?;
            if buf.len() as u64 != e.uncomp_size {
                bail!(
                    "zip 条目解压后大小与声明不符（声明 {}，实际 {}）",
                    e.uncomp_size,
                    buf.len()
                );
            }
            buf
        }
        m => bail!("不支持的 zip 压缩方式 {m}（只支持 stored / deflate）"),
    };
    if raw.len() as u64 > MAX_BIN_BYTES {
        bail!("解压后体积过大（上限 {} MB）", MAX_BIN_BYTES / 1024 / 1024);
    }
    if crc32(&raw) != e.crc32 {
        bail!("CRC32 校验失败：压缩包已损坏");
    }
    let mut f = std::fs::File::create(out)
        .with_context(|| format!("无法写入 {}（目录只读或权限不足？）", out.display()))?;
    std::io::Write::write_all(&mut f, &raw)
        .with_context(|| format!("写入 {} 失败", out.display()))?;
    std::io::Write::flush(&mut f).ok();
    Ok(raw.len() as u64)
}

fn apply_bin_perms(target: &Path, new_bin: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(target)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0o755);
        // 原文件至少得是可执行；万一原文件权限奇怪也保证新文件能跑
        let mode = if mode & 0o111 == 0 { mode | 0o755 } else { mode };
        std::fs::set_permissions(new_bin, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("设置执行权限失败: {}", new_bin.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (target, new_bin);
    }
    Ok(())
}

/// 已经解压并校验通过、准备换上去的新二进制。
pub struct Staged {
    /// zip 里的条目名（回显用）
    pub zip_entry: String,
    /// 新二进制 `--version` 报出的版本
    pub version: String,
    /// 暂存在目标同目录的临时可执行文件
    pub new_bin: PathBuf,
    /// 字节数
    pub bytes: u64,
}

/// 把 zip 里的目标平台二进制解到 `target` 同目录的临时名，设好权限并跑 `--version` 验证。
pub fn stage_from_zip(zip: &Path, target: &Path) -> anyhow::Result<Staged> {
    let data = std::fs::read(zip).with_context(|| format!("读取压缩包失败: {}", zip.display()))?;
    if data.len() as u64 > MAX_ZIP_BYTES {
        bail!(
            "压缩包体积 {} MB 超过上限 {} MB",
            data.len() / 1024 / 1024,
            MAX_ZIP_BYTES / 1024 / 1024
        );
    }
    let entries = parse_zip(&data)?;
    let entry = pick_entry(&entries).ok_or_else(|| {
        anyhow!(
            "压缩包里没有适配当前平台（{} {}）的 optical 可执行文件",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })?;
    let new_bin = sibling_path(target, "new");
    let _ = std::fs::remove_file(&new_bin);
    let bytes = match extract_entry(&data, entry, &new_bin) {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&new_bin);
            return Err(e);
        }
    };
    if let Err(e) = apply_bin_perms(target, &new_bin) {
        let _ = std::fs::remove_file(&new_bin);
        return Err(e);
    }
    let version = match probe_version(&new_bin) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&new_bin);
            return Err(e);
        }
    };
    Ok(Staged {
        zip_entry: entry.name.clone(),
        version,
        new_bin,
        bytes,
    })
}

/// 原子换掉 `target`：旧文件先改名成 `.old` 备份（运行中的可执行文件不能覆盖但能改名），
/// 再把新文件 rename 到位；第二步失败自动把旧文件滚回来。返回备份路径。
pub fn swap_binary(target: &Path, new_bin: &Path) -> anyhow::Result<PathBuf> {
    if !target.exists() {
        bail!("目标可执行文件不存在: {}", target.display());
    }
    let backup = sibling_path(target, "old");
    let _ = std::fs::remove_file(&backup); // 上一次更新留下的旧备份，删不掉（还在被运行）就忽略
    std::fs::rename(target, &backup)
        .with_context(|| format!("无法备份旧二进制 {}（目录只读或权限不足？）", target.display()))?;
    if let Err(e) = std::fs::rename(new_bin, target) {
        let _ = std::fs::rename(&backup, target);
        return Err(e).with_context(|| format!("替换 {} 失败，已回滚", target.display()));
    }
    Ok(backup)
}

// ---------- 下载 ----------

fn join_redirect(base: &http::Uri, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    let scheme = base.scheme_str().unwrap_or("https");
    let auth = base.authority().map(|a| a.as_str()).unwrap_or("");
    if let Some(rest) = loc.strip_prefix("//") {
        return format!("{scheme}://{rest}");
    }
    if loc.starts_with('/') {
        return format!("{scheme}://{auth}{loc}");
    }
    let path = base.path();
    let dir = match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    };
    format!("{scheme}://{auth}{dir}{loc}")
}

/// 下载 zip 到 `dest`（http/https，最多 5 次跳转，边下边写盘，超限立即中断）。
pub async fn download_zip(url: &str, dest: &Path) -> anyhow::Result<u64> {
    use http_body_util::{BodyExt, Empty};
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;
    use tokio::io::AsyncWriteExt;

    let mut target = url.trim().to_string();
    let first: http::Uri = target
        .parse()
        .map_err(|e| anyhow!("下载链接不合法：{target}（{e}）"))?;
    if !matches!(first.scheme_str(), Some("http") | Some("https")) {
        bail!("只支持 http:// 或 https:// 链接");
    }
    // rustls 同时开了 aws-lc-rs 与 ring 两个 provider，进程级默认值必须显式装：
    // 没装的话 HttpsConnectorBuilder::new() 会直接 panic（只下 http 也会炸在构造里）。
    crate::tls::install_crypto_provider();
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .build();
    let client: Client<_, Empty<bytes::Bytes>> = Client::builder(TokioExecutor::new()).build(https);
    let ua = format!("Optical/{}", env!("CARGO_PKG_VERSION"));

    for _ in 0..6 {
        let uri: http::Uri = target
            .parse()
            .map_err(|e| anyhow!("跳转后的链接不合法：{target}（{e}）"))?;
        if !matches!(uri.scheme_str(), Some("http") | Some("https")) {
            bail!("跳转到了不支持的协议：{target}");
        }
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(uri.clone())
            .header("user-agent", ua.as_str())
            .header("accept", "application/zip, application/octet-stream, */*")
            .body(Empty::new())
            .map_err(|e| anyhow!("构造下载请求失败：{e}"))?;
        let resp = client
            .request(req)
            .await
            .map_err(|e| anyhow!("下载失败：{e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("HTTP {status} 跳转缺少 Location 头"))?;
            target = join_redirect(&uri, loc);
            continue;
        }
        if !status.is_success() {
            bail!("下载失败：HTTP {status}");
        }
        if let Some(cl) = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            if cl > MAX_ZIP_BYTES {
                bail!(
                    "压缩包体积 {} MB 超过上限 {} MB",
                    cl / 1024 / 1024,
                    MAX_ZIP_BYTES / 1024 / 1024
                );
            }
        }
        let mut file = tokio::fs::File::create(dest)
            .await
            .with_context(|| format!("无法创建临时文件 {}", dest.display()))?;
        let mut body = resp.into_body();
        let mut total = 0u64;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| anyhow!("下载中断：{e}"))?;
            if let Ok(d) = frame.into_data() {
                if d.is_empty() {
                    continue;
                }
                total += d.len() as u64;
                if total > MAX_ZIP_BYTES {
                    drop(file);
                    let _ = std::fs::remove_file(dest);
                    bail!(
                        "压缩包超过大小上限（{} MB）",
                        MAX_ZIP_BYTES / 1024 / 1024
                    );
                }
                file.write_all(&d)
                    .await
                    .with_context(|| format!("写入临时文件失败 {}", dest.display()))?;
            }
        }
        file.flush().await.ok();
        if total == 0 {
            let _ = std::fs::remove_file(dest);
            bail!("下载内容为空");
        }
        return Ok(total);
    }
    bail!("跳转次数过多（超过 5 次）")
}

// ---------- 更新后拉起重启助手 ----------

/// 拉起一个脱离当前会话的 `<exe> restart --config <cfg>`：管理面收到更新请求后，
/// 由它按既有逻辑重启实例（systemd 走 systemctl restart，否则写停止文件等旧进程
/// 退出后再拉起新进程），这样 WebUI 进程不用自己处理"替换自己再复活自己"。
pub fn spawn_restart_helper(exe: &Path, cfg: &Path) -> anyhow::Result<()> {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(exe);
    cmd.arg("restart").arg("--config").arg(cfg);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    cmd.spawn()
        .with_context(|| format!("拉起重启助手失败：{}", exe.display()))?;
    Ok(())
}

// ---------- 测试 ----------

#[cfg(test)]
mod tests {
    use super::*;

    /// 在内存里拼一个最小 zip（只含 stored / deflate 条目），用来测解析与挑选。
    fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        use flate2::write::DeflateEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, raw, deflate) in entries {
            let crc = crc32(raw);
            let comp: Vec<u8> = if *deflate {
                let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
                e.write_all(raw).unwrap();
                e.finish().unwrap()
            } else {
                raw.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let local_off = out.len() as u32;
            let name_b = name.as_bytes();
            out.extend_from_slice(&SIG_LOCAL.to_le_bytes());
            out.extend_from_slice(&[20, 0]); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_b);
            out.extend_from_slice(&comp);

            central.extend_from_slice(&SIG_CENTRAL.to_le_bytes());
            central.extend_from_slice(&[20, 0]); // version made
            central.extend_from_slice(&[20, 0]); // version needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            central.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // int attr
            central.extend_from_slice(&0u32.to_le_bytes()); // ext attr
            central.extend_from_slice(&local_off.to_le_bytes());
            central.extend_from_slice(name_b);
        }
        let cd_off = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn crc32_matches_known_vector() {
        // "123456789" 的标准 CRC32
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn zip_roundtrip_stored_and_deflate() {
        let payload: Vec<u8> = (0..20000u32).map(|i| (i % 251) as u8).collect();
        let mut entries = vec![
            ("README.md", &b"# hi"[..], false),
            ("dist/optical", &payload[..], true),
            ("zzz-ignored.bin", &b"nope"[..], false),
        ];
        // 本平台对应的可执行文件名
        let exe_name = if cfg!(windows) { "dist/optical.exe" } else { "dist/optical" };
        entries.push((exe_name, &payload[..], true));
        let zip = build_zip(&entries);
        let parsed = parse_zip(&zip).unwrap();
        let picked = pick_entry(&parsed).unwrap();
        assert_eq!(picked.name, exe_name, "应挑中本平台的可执行文件");
        let tmp = std::env::temp_dir().join(format!("optical-zip-test-{}.bin", std::process::id()));
        let n = extract_entry(&zip, picked, &tmp).unwrap();
        assert_eq!(n as usize, payload.len());
        assert_eq!(std::fs::read(&tmp).unwrap(), payload);
        let _ = std::fs::remove_file(&tmp);

        // stored 条目同样能解
        let stored_name = if cfg!(windows) { "optical.exe" } else { "optical" };
        let z2 = build_zip(&[(stored_name, &b"hello-binary"[..], false)]);
        let p2 = parse_zip(&z2).unwrap();
        let e2 = pick_entry(&p2).unwrap();
        let tmp2 = std::env::temp_dir().join(format!("optical-zip-test2-{}.bin", std::process::id()));
        extract_entry(&z2, e2, &tmp2).unwrap();
        assert_eq!(std::fs::read(&tmp2).unwrap(), b"hello-binary");
        let _ = std::fs::remove_file(&tmp2);
    }

    #[test]
    fn zip_rejects_other_platform_and_corruption() {
        let mut other = Vec::new();
        if cfg!(windows) {
            other.push(("optical-linux-x86_64", &b"x"[..], false));
        } else {
            other.push(("optical.exe", &b"x"[..], false));
        }
        let z = build_zip(&other);
        let p = parse_zip(&z).unwrap();
        assert!(pick_entry(&p).is_none(), "别平台的二进制不能被选中");

        // 篡改 CRC：解压必须报错
        let good = if cfg!(windows) { "optical.exe" } else { "optical" };
        let mut z = build_zip(&[(good, &b"abcdef"[..], false)]);
        let parsed = parse_zip(&z).unwrap();
        // 改掉 local header 之后的数据区首字节，CRC 对不上
        let e = &parsed[0];
        let data_pos = e.local_offset as usize + 30 + good.len();
        z[data_pos] ^= 0xFF;
        let parsed = parse_zip(&z).unwrap();
        let tmp = std::env::temp_dir().join(format!("optical-zip-bad-{}.bin", std::process::id()));
        let err = extract_entry(&z, &parsed[0], &tmp).unwrap_err().to_string();
        assert!(err.contains("CRC32"), "应报 CRC 校验失败: {err}");
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn pick_prefers_exact_name_and_matches_arch_triple() {
        let cur_os = if cfg!(windows) {
            "windows"
        } else if cfg!(target_os = "macos") {
            "apple-darwin"
        } else {
            "linux-musl"
        };
        let exe = if cfg!(windows) { ".exe" } else { "" };
        let ok_name = format!("optical-x86_64-unknown-{cur_os}{exe}");
        // 只有在当前架构是 x86_64 时才做这条断言
        if std::env::consts::ARCH == "x86_64" {
            let z = build_zip(&[(&ok_name, &b"bin"[..], false)]);
            let p = parse_zip(&z).unwrap();
            assert_eq!(pick_entry(&p).unwrap().name, ok_name);
        }
        // 带版本号但不带平台信息的通用名也能兜底选中
        let generic = format!("optical-0.3.86{exe}");
        let z = build_zip(&[(&generic, &b"bin"[..], false)]);
        let p = parse_zip(&z).unwrap();
        assert_eq!(pick_entry(&p).unwrap().name, generic);
    }

    #[test]
    fn version_line_parsing() {
        assert_eq!(parse_version_line("optical 0.3.86").as_deref(), Some("0.3.86"));
        assert_eq!(parse_version_line("optical v0.3.86").as_deref(), Some("0.3.86"));
        assert_eq!(parse_version_line("garbage"), None);
        assert_eq!(parse_version_line(""), None);
    }

    #[test]
    fn redirect_resolution() {
        let base: http::Uri = "https://github.com/a/b/releases/download/v1/x.zip".parse().unwrap();
        assert_eq!(
            join_redirect(&base, "https://objects.example.com/x.zip"),
            "https://objects.example.com/x.zip"
        );
        assert_eq!(
            join_redirect(&base, "/real/x.zip"),
            "https://github.com/real/x.zip"
        );
        let base2: http::Uri = "https://host/dir/file.zip".parse().unwrap();
        assert_eq!(join_redirect(&base2, "other.zip"), "https://host/dir/other.zip");
    }

    #[test]
    fn sibling_path_keeps_exe_suffix() {
        assert_eq!(sibling_path(Path::new("/opt/Optical/optical"), "new"), PathBuf::from("/opt/Optical/optical.new"));
        assert_eq!(sibling_path(Path::new("C:\\Optical\\optical.exe"), "new"), PathBuf::from("C:\\Optical\\optical.new.exe"));
        assert_eq!(sibling_path(Path::new("/opt/Optical/optical"), "old"), PathBuf::from("/opt/Optical/optical.old"));
    }

    #[test]
    fn sha256_of_known_content() {
        let p = std::env::temp_dir().join(format!("optical-sha-test-{}.txt", std::process::id()));
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file(&p).as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        let _ = std::fs::remove_file(&p);
        assert_eq!(sha256_file(Path::new("/definitely/not/here")), None);
    }
}
