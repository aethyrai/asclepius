//! asclepius native scan accelerator.
//!
//! Replaces the hot path of `engine.scan_crypto` — the directory walk + per-file regex match —
//! with a parallel walker (`ignore`) and the linear-time `regex` engine. It is a *strict accelerator*:
//! the pure-Python path stays the default and the fallback, and the records returned here are post-
//! processed by the same Python code (`_resolve_hybrid_overlaps`, `_stamp`) so behaviour is identical.
//!
//! Parity with `engine.py` is deliberate and exact for the common case:
//!   - skip dirs in `skip_dirs`, depth bound `max_depth`
//!   - cap reads at 16 MiB, skip lines > 8192 chars
//!   - skip rule-definition files (`_is_rule_definition`)
//!   - per (rule,line) first match, <=5 hits/rule/file, file-level fallback when only long lines hit
//!   - inline suppression (`pq-allow`/`nopq`/…) and low-confidence comment detection
//!
//! Rules whose pattern the `regex` crate cannot compile (PCRE-only features) are returned in
//! `unsupported` so Python can run just those in the pure-Python engine — never a silent gap.

use ignore::{WalkBuilder, WalkState};
use pyo3::prelude::*;
use regex::{Regex, RegexBuilder};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

struct Rule {
    id: String,
    category: String,
    detail: String,
    rx: Regex,
    globs: Vec<String>,
    /// pattern depends on line boundaries (anchors / lookaround): no whole-file prefilter
    per_line: bool,
}

/// Mirror of engine.py `_CRYPTO_SKIP_MARKERS`: a directory containing one of these is skipped.
const SKIP_MARKERS: [&str; 2] = ["pyvenv.cfg", "CMakeCache.txt"];

/// Mirror of engine.py `_needs_line_context`: a pattern whose meaning depends on LINE boundaries
/// (anchors, lookaround) can't be prefiltered against the whole file without false negatives.
fn needs_line_context(pattern: &str) -> bool {
    ["^", "$", "\\A", "\\Z", "\\z", "(?=", "(?!", "(?<=", "(?<!"]
        .iter()
        .any(|t| pattern.contains(t))
}

/// (rule_id, category, detail, location, span_start, span_end, confidence)
type Record = (String, String, String, String, i64, i64, String);

// --- match confidence: mirror of engine.py `_comment_syntax` / `_line_context` / `_match_confidence`.
// A hit is "high" (actionable) unless its context says it's a mention; "low" hits are still reported.
const HASH_COMMENT_EXTS: &[&str] = &[
    ".py", ".pyi", ".sh", ".bash", ".zsh", ".rb", ".pl", ".pm", ".r", ".yaml", ".yml", ".toml",
    ".conf", ".cfg", ".ex", ".exs", ".jl", ".tf", ".nix", ".ps1", ".php",
];
const SLASH_COMMENT_EXTS: &[&str] = &[
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".h", ".cc", ".cpp",
    ".hpp", ".cxx", ".cs", ".kt", ".kts", ".scala", ".swift", ".dart", ".php", ".sol", ".groovy",
    ".gradle", ".vue", ".svelte", ".m", ".mm", ".proto", ".zig",
];
const HASH_IS_CODE_EXTS: &[&str] = &[
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".m", ".mm", ".rs", ".cs",
];
const DASH_COMMENT_EXTS: &[&str] = &[".sql", ".lua", ".hs", ".adb", ".ads", ".elm"];
const SEMI_COMMENT_EXTS: &[&str] = &[
    ".clj", ".cljs", ".el", ".lisp", ".scm", ".asm", ".s", ".ini",
];
const PCT_COMMENT_EXTS: &[&str] = &[".tex", ".erl", ".hrl", ".m"];
const TRIPLE_QUOTES: [&str; 2] = ["\"\"\"", "'''"];
const RUST_TEST_ATTRS: [&str; 2] = ["#[cfg(test)]", "#[cfg(kani)]"];

fn file_ext(fname: &str) -> String {
    let low = fname.to_lowercase();
    match low.rfind('.') {
        Some(i) if i > 0 => low[i..].to_string(),
        _ => String::new(),
    }
}

/// (line-start comment prefixes, inline comment markers) for a file extension.
fn comment_syntax(ext: &str) -> (Vec<&'static str>, Vec<&'static str>) {
    let mut prefixes = vec!["//", "/*", "*", "<!--"];
    if !HASH_IS_CODE_EXTS.contains(&ext) {
        prefixes.push("#");
    }
    if DASH_COMMENT_EXTS.contains(&ext) {
        prefixes.push("--");
    }
    if SEMI_COMMENT_EXTS.contains(&ext) {
        prefixes.push(";");
    }
    if PCT_COMMENT_EXTS.contains(&ext) {
        prefixes.push("%");
    }
    let mut inline = Vec::new();
    if HASH_COMMENT_EXTS.contains(&ext) {
        inline.push("#");
    }
    if SLASH_COMMENT_EXTS.contains(&ext) {
        inline.push("//");
    }
    (prefixes, inline)
}

/// Per-line "not live code" flags needing file state: Python triple-quoted text, Rust test modules.
fn line_context(ext: &str, lines: &[&str]) -> Vec<bool> {
    let mut flags = vec![false; lines.len()];
    if ext == ".py" || ext == ".pyi" {
        let mut state: Option<&str> = None;
        for (i, line) in lines.iter().enumerate() {
            flags[i] = state.is_some()
                || TRIPLE_QUOTES
                    .iter()
                    .any(|q| line.trim_start().starts_with(q));
            let mut pos = 0usize;
            loop {
                match state {
                    None => {
                        let found = TRIPLE_QUOTES
                            .iter()
                            .filter_map(|q| line[pos..].find(q).map(|x| (x + pos, *q)))
                            .min_by_key(|(x, _)| *x);
                        match found {
                            Some((at, q)) => {
                                state = Some(q);
                                pos = at + 3;
                            }
                            None => break,
                        }
                    }
                    Some(q) => match line[pos..].find(q) {
                        Some(x) => {
                            state = None;
                            pos = x + pos + 3;
                        }
                        None => break,
                    },
                }
            }
        }
    } else if ext == ".rs" {
        if let Some(i) = lines.iter().position(|l| {
            RUST_TEST_ATTRS
                .iter()
                .any(|a| l.trim_start().starts_with(a))
        }) {
            for f in flags.iter_mut().skip(i) {
                *f = true;
            }
        }
    }
    flags
}

/// "low" when the match (byte span start..end of `line`) is a mention rather than live crypto.
const UI_OPTION_MARKERS: [&str; 4] = ["<selectitem", "<option", "<menuitem", "label:"];

fn match_confidence(
    ext: &str,
    line: &str,
    start: usize,
    end: usize,
    in_context: bool,
    symmetric_literal: &Regex,
) -> &'static str {
    if in_context {
        return "low";
    }
    let (prefixes, inline) = comment_syntax(ext);
    let trimmed = line.trim_start();
    if prefixes.iter().any(|p| trimmed.starts_with(p)) {
        return "low";
    }
    let (pre, post) = (&line[..start], &line[end..]);
    for marker in inline {
        // a trailing comment that opens before the match
        for (i, _) in pre.match_indices(marker) {
            if i == 0 || matches!(pre.as_bytes()[i - 1], b' ' | b'\t') {
                return "low";
            }
        }
    }
    // a filename deny-list (`id_ed25519`) or a regex alternation (`(rsa|ecdsa|ed25519)`)
    let id_prefix = pre.len() >= 3
        && pre.is_char_boundary(pre.len() - 3)
        && pre[pre.len() - 3..].eq_ignore_ascii_case("id_");
    if id_prefix
        || ((pre.ends_with('|') || pre.ends_with('('))
            && (post.starts_with('|') || post.starts_with(')')))
    {
        return "low";
    }
    let mut in_string = false;
    for q in ['"', '\'', '`'] {
        // prose inside a string literal (an error/log/help message, UI copy) — but not a quoted command
        if pre.matches(q).count() % 2 == 1 {
            if let Some(close) = post.find(q) {
                in_string = true;
                let open = pre.rfind(q).unwrap_or(0);
                let words: Vec<&str> = line[open + 1..end + close].split_whitespace().collect();
                if words.len() >= 3
                    && !words
                        .iter()
                        .any(|w| w.starts_with('-') || w.contains("$(") || w.contains('`'))
                {
                    return "low";
                }
            }
        }
    }
    let low = line.to_lowercase();
    // UI option markup (a menu of algorithms)
    if UI_OPTION_MARKERS.iter().any(|m| low.contains(m)) {
        return "low";
    }
    // an algorithm catalog: the name is a string literal on a line that also lists a symmetric cipher
    if in_string && symmetric_literal.is_match(line) {
        return "low";
    }
    "high"
}

fn is_rule_definition(fname_lower: &str, text: &str, packkey: &Regex) -> bool {
    if fname_lower.ends_with(".pack.sh") || fname_lower.ends_with("pack.schema.json") {
        return true;
    }
    (fname_lower.ends_with(".yaml") || fname_lower.ends_with(".yml")) && packkey.is_match(text)
}

/// Minimal fnmatch: supports `*suffix` (the only form asclepius rule globs use) and exact names.
fn glob_match(fname: &str, glob: &str) -> bool {
    match glob.strip_prefix('*') {
        Some(suffix) => fname.ends_with(suffix),
        None => fname == glob,
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_file(
    path: &Path,
    fname: &str,
    text: &str,
    rules: &[Rule],
    suppress: &Regex,
    packkey: &Regex,
    symmetric_literal: &Regex,
    max_line: usize,
    max_hits: usize,
    out: &mut Vec<Record>,
) {
    let fname_lower = fname.to_ascii_lowercase();
    if is_rule_definition(&fname_lower, text, packkey) {
        return;
    }
    // prefilter: does any rule appear at all? (one pass; skip the file whole if not)
    if !rules.iter().any(|r| r.per_line || r.rx.is_match(text)) {
        return;
    }
    let full = path.to_string_lossy();
    // split on '\n' only, dropping a trailing '\r' (engine.py `_split_lines`)
    let lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let ext = file_ext(fname);
    let context = line_context(&ext, &lines);
    for r in rules {
        if !r.globs.is_empty() && !r.globs.iter().any(|g| glob_match(fname, g)) {
            continue;
        }
        if !r.per_line && !r.rx.is_match(text) {
            continue;
        }
        let mut matched = false;
        // (is_low, line_no, char_start, char_end, confidence) — like engine.py's `cands`
        let mut cands: Vec<(bool, usize, usize, usize, &'static str)> = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            // Python compares len() in CHARS; only count chars when the byte length is over the cap.
            if line.len() > max_line && line.chars().count() > max_line {
                continue;
            }
            if let Some(m) = r.rx.find(line) {
                matched = true;
                if suppress.is_match(line) {
                    continue;
                }
                let conf = match_confidence(
                    &ext,
                    line,
                    m.start(),
                    m.end(),
                    context[i],
                    symmetric_literal,
                );
                // spans are CHAR offsets, like Python's, so hybrid-overlap containment compares
                // like with like when native and pure-Python spans are resolved together
                let cs = line[..m.start()].chars().count();
                let ce = cs + line[m.start()..m.end()].chars().count();
                cands.push((conf != "high", i + 1, cs, ce, conf));
            }
        }
        // the cap keeps live code FIRST (then file order), as engine.py does
        cands.sort();
        cands.truncate(max_hits);
        cands.sort_by_key(|c| c.1);
        for (_low, lineno, cs, ce, conf) in cands {
            out.push((
                r.id.clone(),
                r.category.clone(),
                r.detail.clone(),
                format!("{}:{}", full, lineno),
                cs as i64,
                ce as i64,
                conf.to_string(),
            ));
        }
        if r.per_line && !matched {
            // no prefilter ran, so "matched only on over-long lines" must be established
            matched = !lines
                .iter()
                .any(|line| line.chars().count() > max_line && r.rx.is_match(line));
        }
        if !matched {
            // whole-file matched but only on over-long lines -> file-level finding
            out.push((
                r.id.clone(),
                r.category.clone(),
                r.detail.clone(),
                full.to_string(),
                -1,
                -1,
                "low".to_string(), // over-long lines are minified/generated code: a mention
            ));
        }
    }
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
fn scan(
    py: Python<'_>,
    roots: Vec<String>,
    rules: Vec<(String, String, String, String, Vec<String>)>, // (id, category, detail, pattern, globs)
    skip_dirs: Vec<String>,
    max_depth: usize,
    max_line: usize,
    max_hits: usize,
    max_read_bytes: u64,
) -> PyResult<(Vec<Record>, Vec<String>)> {
    // Release the GIL for the whole walk: the heavy work is pure Rust and touches no Python objects,
    // so the calling Python thread (the TUI's loading animation) keeps running instead of starving.
    let result = py.allow_threads(move || {
        scan_inner(
            roots,
            rules,
            skip_dirs,
            max_depth,
            max_line,
            max_hits,
            max_read_bytes,
        )
    });
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn scan_inner(
    roots: Vec<String>,
    rules: Vec<(String, String, String, String, Vec<String>)>,
    skip_dirs: Vec<String>,
    max_depth: usize,
    max_line: usize,
    max_hits: usize,
    max_read_bytes: u64,
) -> (Vec<Record>, Vec<String>) {
    let packkey = Regex::new(r"(?m)^\s*crypto_indicators\s*:").unwrap();
    // Rust `regex` has no lookaround; emulate "token not flanked by word chars".
    let suppress = RegexBuilder::new(
        r"(?:^|[^A-Za-z0-9_])(?:pq-allow|pq-ignore|nopq|noqa:\s*pq)(?:[^A-Za-z0-9_]|$)",
    )
    .case_insensitive(true)
    .build()
    .unwrap();
    // engine.py `_SYMMETRIC_LITERAL`: a quoted symmetric-cipher name marks an algorithm catalog line
    let symmetric_literal =
        RegexBuilder::new(r#"["'`](?:aes|chacha20|3des|des-|blowfish|camellia)[^"'`]{0,40}["'`]"#)
            .case_insensitive(true)
            .build()
            .unwrap();

    let mut compiled: Vec<Rule> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    for (id, category, detail, pat, globs) in rules {
        match RegexBuilder::new(&pat)
            .case_insensitive(true)
            .size_limit(32 * 1024 * 1024)
            .build()
        {
            Ok(rx) => {
                let per_line = needs_line_context(&pat);
                compiled.push(Rule {
                    id,
                    category,
                    detail,
                    rx,
                    globs,
                    per_line,
                })
            }
            Err(_) => unsupported.push(id),
        }
    }

    let skip: HashSet<String> = skip_dirs.into_iter().collect();
    let out: Mutex<Vec<Record>> = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);

    for root in &roots {
        let rootp = Path::new(root);
        if !rootp.is_dir() {
            continue;
        }
        let mut wb = WalkBuilder::new(rootp);
        wb.standard_filters(false)
            .follow_links(false)
            .hidden(false)
            // engine.py stops DESCENDING at a dir `max_depth` below the root but still scans the files
            // in it; `ignore` bounds the depth of yielded ENTRIES, and a file in that dir is one deeper.
            .max_depth(if max_depth > 0 {
                Some(max_depth + 1)
            } else {
                None
            })
            .threads(threads);
        let skip_for_filter = skip.clone();
        wb.filter_entry(move |e| {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                if let Some(name) = e.file_name().to_str() {
                    if skip_for_filter.contains(name) {
                        return false;
                    }
                }
                // engine.py `_CRYPTO_SKIP_MARKERS`: a virtualenv / CMake build tree, whatever its name
                if SKIP_MARKERS.iter().any(|m| e.path().join(m).exists()) {
                    return false;
                }
            }
            true
        });

        let rules_ref = &compiled;
        let suppress_ref = &suppress;
        let packkey_ref = &packkey;
        let sym_ref = &symmetric_literal;
        let out_ref = &out;
        wb.build_parallel().run(|| {
            Box::new(move |result| {
                let entry = match result {
                    Ok(e) => e,
                    Err(_) => return WalkState::Continue,
                };
                if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    return WalkState::Continue;
                }
                if let Ok(meta) = entry.metadata() {
                    if meta.len() > max_read_bytes {
                        return WalkState::Continue;
                    }
                } else {
                    return WalkState::Continue;
                }
                let path = entry.path();
                let bytes = match fs::read(path) {
                    Ok(b) => b,
                    Err(_) => return WalkState::Continue,
                };
                // Skip binary files (NUL byte in the first 64 KiB) — same rule as the Python reader.
                // Binary blobs only yield false-positive matches and waste I/O.
                if bytes.iter().take(65536).any(|&b| b == 0) {
                    return WalkState::Continue;
                }
                let text = String::from_utf8_lossy(&bytes);
                let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let mut local: Vec<Record> = Vec::new();
                scan_file(
                    path,
                    fname,
                    &text,
                    rules_ref,
                    suppress_ref,
                    packkey_ref,
                    sym_ref,
                    max_line,
                    max_hits,
                    &mut local,
                );
                if !local.is_empty() {
                    out_ref.lock().unwrap().extend(local);
                }
                WalkState::Continue
            })
        });
    }

    (out.into_inner().unwrap(), unsupported)
}

#[pymodule]
fn asclepius_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan, m)?)?;
    Ok(())
}
