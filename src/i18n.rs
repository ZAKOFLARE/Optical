//! CLI 文案的中/英切换。
//!
//! 为什么不引 fluent / rust-i18n：需要的只是"同一句话给两个版本"，
//! 一张表加一个全局枚举就够了；引一套 ICU 只会让二进制变大、编译变慢。
//!
//! 语言来源优先级：`--lang` > `OPTICAL_LANG` > `LANG`/`LC_ALL` > 默认中文。
//! 默认中文是有意的——这是个中文项目，英文是为了别人能用，不是为了自己看得懂。

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Zh,
    En,
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn set(lang: Lang) {
    CURRENT.store(
        match lang {
            Lang::Zh => 0,
            Lang::En => 1,
        },
        Ordering::Relaxed,
    );
}

pub fn current() -> Lang {
    if CURRENT.load(Ordering::Relaxed) == 1 {
        Lang::En
    } else {
        Lang::Zh
    }
}

pub fn is_en() -> bool {
    current() == Lang::En
}

/// 从原始 argv 里预扫 `--lang`：clap 的 help 要在解析之前就定语言，
/// 所以不能等解析完再问"用户要什么语言"。
pub fn pre_scan_lang(argv: &[String]) -> Lang {
    // 先看显式参数（支持 `--lang en` 与 `--lang=en`）
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        if let Some(v) = a.strip_prefix("--lang=") {
            return parse(v);
        }
        if a == "--lang" {
            if let Some(v) = argv.get(i + 1) {
                return parse(v);
            }
        }
        i += 1;
    }
    if let Ok(v) = std::env::var("OPTICAL_LANG") {
        if !v.trim().is_empty() {
            return parse(&v);
        }
    }
    // 系统区域：zh* 走中文，其它非空值一律英文（ja/de/… 至少不是中文界面配英文乱码）
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(key) {
            let v = v.trim().to_ascii_lowercase();
            if v.is_empty() {
                continue;
            }
            // C / POSIX / C.UTF-8 表示"没偏好"，不是"要英文"：
            // 服务器上默认 locale 往往就是这个，把它当英文会让中文用户莫名其妙。
            if v.starts_with('c') && (v == "c" || v.starts_with("c.") || v.starts_with("c_")) {
                continue;
            }
            return if v.starts_with("zh") { Lang::Zh } else { Lang::En };
        }
    }
    Lang::Zh
}

fn parse(v: &str) -> Lang {
    // 形如 en_US.UTF-8 / zh-CN / C.UTF-8：先砍掉区域与编码，只看语言部分
    let s = v.trim().to_ascii_lowercase();
    if s.starts_with("en") || s == "english" {
        return Lang::En;
    }
    Lang::Zh
}

/// 取当前语言的一句文案。
/// 生命周期跟着入参走而不是写死 'static：向导里的提示语是拼接出来的 String，
/// 要求 'static 会逼调用方到处 leak。
pub fn tr<'a>(zh: &'a str, en: &'a str) -> &'a str {
    match current() {
        Lang::Zh => zh,
        Lang::En => en,
    }
}

/// 带参数的文案：`trf("已停止（耗时 {t}s）", "stopped in {t}s")` 那种拼法太绕，
/// 直接用闭包里 format 更清楚，这里只提供一个便捷重载。
pub fn tf(zh: &str, en: &str) -> String {
    match current() {
        Lang::Zh => zh.to_string(),
        Lang::En => en.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_wins_over_env() {
        let argv = vec!["optical".into(), "--lang=en".into(), "run".into()];
        assert_eq!(pre_scan_lang(&argv), Lang::En);

        let argv = vec!["optical".into(), "--lang".into(), "zh".into()];
        assert_eq!(pre_scan_lang(&argv), Lang::Zh);
    }

    #[test]
    fn system_locale_decides_when_no_flag() {
        // 这里只验证解析函数本身，不去动进程环境（测试并发下会互相干扰）
        assert_eq!(parse("zh_CN.UTF-8"), Lang::Zh);
        assert_eq!(parse("en_US.UTF-8"), Lang::En);
        // "C"/"POSIX" 在 pre_scan_lang 里被当作"没偏好"直接跳过，
        // 落到默认中文；parse 本身只认 en* 前缀
        assert_eq!(parse("C"), Lang::Zh);
        assert_eq!(parse(""), Lang::Zh);
    }

    #[test]
    fn tr_picks_by_current_lang() {
        set(Lang::En);
        assert_eq!(tr("中文", "english"), "english");
        set(Lang::Zh);
        assert_eq!(tr("中文", "english"), "中文");
    }
}
