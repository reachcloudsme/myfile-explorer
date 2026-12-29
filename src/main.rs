use sha2::{Digest, Sha256};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::{
    collections::BTreeMap,
    env, fs,
    ffi::{CString, OsStr},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
use tiny_http::{Header, Method, Request, Response, Server};
use url::form_urlencoded;

const PREFIX: &str = "DUPLICATE_";
const TRASH: &str = "/usr/bin/trash";
const IGNORE_FILE: &str = ".mac_explorer_ignore";
const PINS_FILE: &str = ".mac_explorer_pins";
const MAX_PINS: usize = 64;
const MAX_PIN_BYTES: usize = 65536;
const MAX_RULES_BYTES: usize = 8192;
const DEFAULT_IGNORE: &str = "# Duplicate Finder and Cleanup Duplicates ignore rules\n# Matching is relative to your home directory.\n/Documents/mac_explorer/\ntarget/\nnode_modules/\n.git/\n__pycache__/\n.venv/\nbuild/\n.cache/\n";

struct IgnoreRules {
    home: PathBuf,
    text: String,
    matcher: Gitignore,
}

impl IgnoreRules {
    fn parse(home: &Path, text: String) -> io::Result<Self> {
        if text.len() > MAX_RULES_BYTES {
            return Err(io::Error::other("Ignore list is too large (8 KB maximum)."));
        }
        let mut builder = GitignoreBuilder::new(home);
        for (i, line) in text.lines().enumerate() {
            builder.add_line(None, line)
                .map_err(|e| io::Error::other(format!("Ignore rule line {}: {e}", i + 1)))?;
        }
        let matcher = builder.build().map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self { home: home.to_path_buf(), text, matcher })
    }

    fn load(home: &Path) -> io::Result<Self> {
        Self::parse(home, read_ignore_text(home)?)
    }

    fn ignored(&self, path: &Path, is_dir: bool) -> bool {
        if !path.starts_with(&self.home) || path == self.home { return false; }
        if self.matcher.matched(path, is_dir).is_ignore() { return true; }
        // An excluded parent is never entered, even if a child is re-included.
        for parent in path.ancestors().skip(1) {
            if parent == self.home || !parent.starts_with(&self.home) { break; }
            if self.matcher.matched(parent, true).is_ignore() { return true; }
        }
        false
    }
}

fn read_ignore_text(home: &Path) -> io::Result<String> {
    match File::open(home.join(IGNORE_FILE)) {
        Ok(file) => {
            let mut text = String::new();
            file.take((MAX_RULES_BYTES + 1) as u64).read_to_string(&mut text)?;
            if text.len() > MAX_RULES_BYTES {
                return Err(io::Error::other("Ignore list exceeds 8 KB; edit it in Terminal."));
            }
            Ok(text)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(DEFAULT_IGNORE.to_owned()),
        Err(e) => Err(e),
    }
}

fn save_ignore(home: &Path, text: String) -> io::Result<()> {
    let rules = IgnoreRules::parse(home, text.replace("\r\n", "\n"))?;
    let temp = home.join(format!(".mac_explorer_ignore.{}.tmp", token()?));
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
        file.write_all(rules.text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, home.join(IGNORE_FILE))
    })();
    if result.is_err() { let _ = fs::remove_file(&temp); }
    result
}

// Pinned paths are independent of duplicate ignore rules.
fn load_pins(home: &Path) -> io::Result<Vec<PathBuf>> {
    let file = match File::open(home.join(PINS_FILE)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let documents = home.join("Documents");
            return Ok(if documents.is_dir() {
                vec![fs::canonicalize(&documents).unwrap_or(documents)]
            } else { Vec::new() });
        }
        Err(e) => return Err(e),
    };
    let mut text = String::new();
    file.take((MAX_PIN_BYTES + 1) as u64).read_to_string(&mut text)?;
    if text.len() > MAX_PIN_BYTES {
        return Err(io::Error::other("Pinned folder file is too large."));
    }
    let mut pins = Vec::new();
    for line in text.lines() {
        if line.is_empty() { continue; }
        let path = PathBuf::from(line);
        if !path.is_absolute() {
            return Err(io::Error::other("Pinned folder paths must be absolute."));
        }
        if !pins.contains(&path) { pins.push(path); }
    }
    if pins.len() > MAX_PINS {
        return Err(io::Error::other("Too many pinned folders."));
    }
    Ok(pins)
}

fn save_pins(home: &Path, pins: &[PathBuf]) -> io::Result<()> {
    if pins.len() > MAX_PINS {
        return Err(io::Error::other("You can pin up to 64 folders."));
    }
    let mut text = String::new();
    for path in pins {
        let name = path.to_str().ok_or_else(|| io::Error::other("Unsupported folder name"))?;
        if !path.is_absolute() || name.contains('\n') || name.contains('\r') {
            return Err(io::Error::other("Unsupported pinned folder path"));
        }
        text.push_str(name);
        text.push('\n');
    }
    if text.len() > MAX_PIN_BYTES {
        return Err(io::Error::other("Pinned folder list is too large."));
    }
    let temp = home.join(format!(".mac_explorer_pins.{}.tmp", token()?));
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, home.join(PINS_FILE))
    })();
    if result.is_err() { let _ = fs::remove_file(&temp); }
    result
}

fn change_pin(home: &Path, selected: &Path, pin: bool) -> io::Result<()> {
    let mut pins = load_pins(home)?;
    if pin {
        let root = fs::canonicalize(selected)?;
        if !root.is_dir() { return Err(io::Error::other("Only folders can be pinned.")); }
        if !pins.contains(&root) { pins.push(root); }
    } else {
        // Exact stored path allows removal even if the folder has moved or disappeared.
        pins.retain(|path| path.as_path() != selected);
    }
    save_pins(home, &pins)
}

fn literal_folder_rule(root: &Path, home: &Path) -> io::Result<String> {
    let relative = root.strip_prefix(home).map_err(|_| io::Error::other("Folder is outside Home"))?;
    let name = relative.to_str().ok_or_else(|| io::Error::other("Unsupported folder name"))?;
    if name.is_empty() || name.contains('\n') || name.contains('\r') {
        return Err(io::Error::other("Cannot ignore this folder using a single pattern."));
    }
    // Anchor to Home; escape wildcard metacharacters in actual folder names.
    let mut rule = String::from("/");
    for c in name.chars() {
        if matches!(c, '\\' | '*' | '?' | '[' | ']' | '{' | '}') { rule.push('\\'); }
        rule.push(c);
    }
    rule.push('/');
    Ok(rule)
}


fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;")
        .replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn link(route: &str, path: &Path) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("path", &path.to_string_lossy()).finish();
    format!("{route}?{query}")
}

fn token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(""))
}

fn field(query: &str, name: &str) -> Option<String> {
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn size(bytes: u64) -> String {
    if bytes < 1024 { format!("{bytes} B") }
    else if bytes < 1024 * 1024 { format!("{:.1} KB", bytes as f64 / 1024.0) }
    else if bytes < 1024 * 1024 * 1024 { format!("{:.1} MB", bytes as f64 / 1048576.0) }
    else { format!("{:.1} GB", bytes as f64 / 1073741824.0) }
}

fn is_marked(path: &Path) -> bool {
    path.file_name().and_then(OsStr::to_str)
        .is_some_and(|name| name.starts_with(PREFIX))
}

// Skip hidden folders, system/application data, and macOS document/app bundles.
fn is_background_name(name: &str) -> bool {
    // macOS/Unix dotfiles and Microsoft Office owner/lock files.
    if name.starts_with('.') || name.starts_with("~$") { return true; }
    // Also protect temporary files that were marked by an earlier scanner.
    if let Some(rest) = name.strip_prefix(PREFIX) {
        if rest.starts_with("~$") || rest.starts_with('.') { return true; }
        if let Some((number, suffix)) = rest.split_once('_') {
            if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
                return suffix.starts_with("~$") || suffix.starts_with('.');
            }
        }
    }
    false
}

fn excluded_dir(path: &Path) -> bool {
    let name = path.file_name().and_then(OsStr::to_str).unwrap_or("");
    let ext = path.extension().and_then(OsStr::to_str).unwrap_or("").to_ascii_lowercase();
    is_background_name(name) || name == "Library" ||
        matches!(ext.as_str(), "app" | "bundle" | "framework" | "pkg" |
            "photoslibrary" | "photolibrary" | "musiclibrary" |
            "imovielibrary" | "logicx" | "pages" | "numbers" | "key")
}

fn safe_scope(path: &Path, home: &Path) -> io::Result<PathBuf> {
    let root = fs::canonicalize(path)?;
    let relative = root.strip_prefix(home).map_err(|_| io::Error::other(
        "Duplicate operations are restricted to your home directory."))?;
    if !root.is_dir() || relative.components().any(|c| excluded_dir(Path::new(c.as_os_str()))) {
        return Err(io::Error::other("Choose a normal folder inside your home directory."));
    }
    Ok(root)
}

// Keep metadata snapshots to detect files changed or replaced since scanning.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    dev: u64, ino: u64, len: u64,
    mtime: i64, mtime_nsec: i64, ctime: i64, ctime_nsec: i64,
}

fn stamp(meta: &fs::Metadata) -> io::Result<Stamp> {
    if !meta.is_file() || meta.nlink() != 1 || meta.len() == 0 {
        return Err(io::Error::other("Not an eligible nonempty regular file"));
    }
    Ok(Stamp {
        dev: meta.dev(), ino: meta.ino(), len: meta.len(),
        mtime: meta.mtime(), mtime_nsec: meta.mtime_nsec(),
        ctime: meta.ctime(), ctime_nsec: meta.ctime_nsec(),
    })
}

fn path_stamp(path: &Path, root: &Path) -> io::Result<Stamp> {
    let resolved = fs::canonicalize(path)?;
    if resolved != path || !resolved.starts_with(root) {
        return Err(io::Error::other("File path changed or is outside scan scope"));
    }
    stamp(&fs::symlink_metadata(path)?)
}

fn hash_file(path: &Path, root: &Path, expected: &Stamp) -> io::Result<[u8; 32]> {
    if &path_stamp(path, root)? != expected {
        return Err(io::Error::other("File changed before hashing"));
    }
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)?;
    if &stamp(&file.metadata()?)? != expected {
        return Err(io::Error::other("File was replaced"));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    if &stamp(&file.metadata()?)? != expected || &path_stamp(path, root)? != expected {
        return Err(io::Error::other("File changed during hashing"));
    }
    Ok(hasher.finalize().into())
}

#[derive(Clone)]
struct Item { path: PathBuf, stamp: Stamp }
#[derive(Clone)]
struct Pair { keep: Item, duplicate: Item, hash: [u8; 32] }
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action { Mark, Trash }

struct Plan {
    id: String, root: PathBuf, action: Action, pairs: Vec<Pair>,
    scanned: usize, skipped: usize, ignored: usize, ignore_text: String, started: Instant,
}

fn scan(root: PathBuf, action: Action, rules: &IgnoreRules) -> io::Result<Plan> {
    if rules.ignored(&root, true) {
        return Err(io::Error::other("This folder is excluded by your ignore list."));
    }
    let mut dirs = vec![root.clone()];
    let mut sizes: BTreeMap<u64, Vec<Item>> = BTreeMap::new();
    let (mut scanned, mut skipped, mut ignored) = (0usize, 0usize, 0usize);
    while let Some(dir) = dirs.pop() {
        // Do not descend into a path that has become a symlink.
        if fs::canonicalize(&dir).ok().as_ref() != Some(&dir) {
            skipped += 1;
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => { skipped += 1; continue; }
        };
        for entry in entries {
            let entry = match entry { Ok(e) => e, Err(_) => { skipped += 1; continue; } };
            let path = entry.path();
            let name = entry.file_name();
            if name.to_str().is_none_or(is_background_name) {
                skipped += 1; continue;
            }
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m, Err(_) => { skipped += 1; continue; }
            };
            if rules.ignored(&path, meta.is_dir()) {
                ignored += 1;
                continue;
            }
            if meta.is_dir() {
                if !excluded_dir(&path) { dirs.push(path); }
                else { skipped += 1; }
            } else if meta.is_file() {
                match stamp(&meta) {
                    Ok(st) => {
                        scanned += 1;
                        sizes.entry(st.len).or_default().push(Item { path, stamp: st });
                    }
                    Err(_) => skipped += 1,
                }
            } else { skipped += 1; }
        }
    }
    let mut pairs = Vec::new();
    for (_, same_size) in sizes.into_iter().filter(|(_, v)| v.len() > 1) {
        let mut groups: BTreeMap<[u8; 32], Vec<Item>> = BTreeMap::new();
        for item in same_size {
            match hash_file(&item.path, &root, &item.stamp) {
                Ok(hash) => groups.entry(hash).or_default().push(item),
                Err(_) => skipped += 1,
            }
        }
        for (hash, mut group) in groups {
            if group.len() < 2 { continue; }
            // Oldest modification time wins; prefer an unmarked name on a tie.
            group.sort_by(|a, b| {
                (a.stamp.mtime, a.stamp.mtime_nsec, is_marked(&a.path), &a.path)
                    .cmp(&(b.stamp.mtime, b.stamp.mtime_nsec, is_marked(&b.path), &b.path))
            });
            let keep = group.remove(0);
            for duplicate in group {
                let marked = is_marked(&duplicate.path);
                if (action == Action::Mark && !marked) || (action == Action::Trash && marked) {
                    pairs.push(Pair { keep: keep.clone(), duplicate, hash });
                }
            }
        }
    }
    Ok(Plan { id: token()?, root, action, pairs, scanned, skipped, ignored, ignore_text: rules.text.clone(), started: Instant::now() })
}

// macOS exclusive rename: never replace an existing destination.
#[cfg(target_os = "macos")]
fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    unsafe extern "C" {
        fn renamex_np(from: *const libc::c_char, to: *const libc::c_char,
            flags: libc::c_uint) -> libc::c_int;
    }
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    const RENAME_EXCL: libc::c_uint = 0x00000004;
    if unsafe { renamex_np(from.as_ptr(), to.as_ptr(), RENAME_EXCL) } == 0 { Ok(()) }
    else { Err(io::Error::last_os_error()) }
}

#[cfg(not(target_os = "macos"))]
fn rename_exclusive(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::other("This rename implementation requires macOS."))
}

fn mark_file(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().and_then(OsStr::to_str)
        .ok_or_else(|| io::Error::other("Unsupported filename"))?;
    if is_marked(path) { return Err(io::Error::other("Already marked")); }
    for n in 1..=1000 {
        let new_name = if n == 1 { format!("{PREFIX}{name}") }
            else { format!("{PREFIX}{n}_{name}") };
        let dest = path.with_file_name(new_name);
        match rename_exclusive(path, &dest) {
            Ok(()) => return Ok(dest),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("Too many filename collisions"))
}

fn move_to_trash(path: &Path) -> io::Result<()> {
    if !Path::new(TRASH).is_file() {
        return Err(io::Error::other("macOS trash tool is unavailable; file was not deleted"));
    }
    // Pass paths as arguments, never interpolate them into a shell command.
    let result = Command::new(TRASH).arg(path).output()?;
    if result.status.success() { Ok(()) }
    else { Err(io::Error::other(format!("Trash failed: {}", String::from_utf8_lossy(&result.stderr)))) }
}

fn apply(plan: &Plan) -> (usize, u64, Vec<String>) {
    let (mut count, mut bytes) = (0usize, 0u64);
    let mut messages = Vec::new();
    for pair in &plan.pairs {
        let result = (|| -> io::Result<String> {
            // Both files must still exist, be unchanged, and match the scanned hash.
            if hash_file(&pair.keep.path, &plan.root, &pair.keep.stamp)? != pair.hash ||
                hash_file(&pair.duplicate.path, &plan.root, &pair.duplicate.stamp)? != pair.hash {
                return Err(io::Error::other("Contents changed; skipped"));
            }
            if path_stamp(&pair.keep.path, &plan.root)? != pair.keep.stamp ||
                path_stamp(&pair.duplicate.path, &plan.root)? != pair.duplicate.stamp {
                return Err(io::Error::other("File changed; skipped"));
            }
            match plan.action {
                Action::Mark => Ok(format!("Renamed to {}", mark_file(&pair.duplicate.path)?.display())),
                Action::Trash => {
                    if !is_marked(&pair.duplicate.path) { return Err(io::Error::other("Not marked")); }
                    move_to_trash(&pair.duplicate.path)?;
                    Ok(format!("Moved to Trash: {}", pair.duplicate.path.display()))
                }
            }
        })();
        match result {
            Ok(message) => { count += 1; bytes = bytes.saturating_add(pair.duplicate.stamp.len); messages.push(message); },
            Err(err) => messages.push(format!("Skipped {}: {err}", pair.duplicate.path.display())),
        }
    }
    (count, bytes, messages)
}

const CSS: &str = r#"
*{box-sizing:border-box} body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#f5f5f7;color:#212126;max-width:1150px;margin:auto;padding:28px}
h1{margin:0 0 14px;font-size:28px} h2{font-size:21px} a{color:inherit} .path{background:#e7e7eb;padding:14px;border-radius:9px;overflow-wrap:anywhere}
.toolbar{display:flex;flex-wrap:wrap;gap:9px;margin:18px 0;align-items:center} form{margin:0} .btn{display:inline-block;border:0;border-radius:8px;font:inherit;font-size:14px;padding:10px 15px;background:#1769d1;color:white;text-decoration:none;cursor:pointer}
.btn:hover{filter:brightness(.93)} .secondary{background:#575761} .mark{background:#23664c} .danger{background:#b52b38}
.listing,.panel{background:white;border-radius:12px;overflow:hidden;box-shadow:0 2px 12px #0000000c} .panel{padding:19px;margin:16px 0}
.item{display:flex;gap:12px;align-items:center;text-decoration:none;padding:13px 17px;border-bottom:1px solid #eee} .item:last-child{border-bottom:0} .item:hover{background:#e8f2ff}
.name{flex:1;overflow-wrap:anywhere} .muted{color:#757580;font-size:13px} .duplicate{background:#fff1f1;color:#9e2331} .duplicate:hover{background:#ffe1e1}
.tag{background:#b52b38;color:white;font-size:11px;padding:4px 7px;border-radius:5px} .preview{margin:12px 0;padding:13px;border:1px solid #ddd;border-radius:8px;overflow-wrap:anywhere}
.pins{margin:0 0 17px;padding:14px 16px;border-radius:12px;background:#fff;box-shadow:0 2px 12px #0000000c}
.pins-title{font-size:14px;font-weight:650;margin:0 0 11px;color:#575761}.pin-grid{display:flex;flex-wrap:wrap;gap:10px}
.pin-card{display:flex;align-items:center;min-width:180px;max-width:100%;flex:0 1 260px;border:1px solid #d9e0e7;border-radius:9px;overflow:hidden;background:#f6f8fb}
.pin-card.current{border-color:#1769d1;background:#e8f2ff}.pin-link{display:flex;align-items:center;gap:11px;padding:11px 10px;min-width:0;flex:1;text-decoration:none}.pin-link:hover{background:#e8f2ff}
.pin-icon{font-size:24px;line-height:1}.pin-meta{min-width:0;flex:1}.pin-name{display:block;font-weight:650;font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pin-path{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11px;color:#757580;margin-top:3px}
.pin-remove{border:0;color:#757580;background:transparent;font-size:18px;padding:9px 11px;cursor:pointer}.pin-remove:hover{color:#b52b38;background:#ffe1e1}
.pin-toggle{background:#806119}
@media(prefers-color-scheme:dark){.pins{background:#222225}.pins-title,.pin-path{color:#aaa}.pin-card{border-color:#45454e;background:#2b2b30}.pin-card.current,.pin-link:hover{background:#303844}.pin-remove:hover{background:#502a32}}
.ignore-tag{background:#e4e8ee;color:#465365;font-size:12px;padding:5px 8px;border-radius:6px}
textarea.rules{width:100%;min-height:300px;padding:14px;border:1px solid #bfc4cb;border-radius:8px;background:transparent;color:inherit;font:14px/1.6 ui-monospace,monospace;resize:vertical}
.notice{color:#926300} .error{color:#ad2535} .stats{display:flex;gap:16px;flex-wrap:wrap} .stats>div{min-width:120px} .stats strong{font-size:23px;display:block}
@media(prefers-color-scheme:dark){body{background:#18181b;color:#eee}.path{background:#29292e}.listing,.panel{background:#222225}.item{border-color:#333}.item:hover{background:#303844}.muted{color:#aaa}.duplicate{background:#40242b;color:#ffb8bf}.duplicate:hover{background:#512b33}.preview{border-color:#444}.notice{color:#e7bf66}.error{color:#ff9ca8}}
"#;

fn page(title: &str, content: &str) -> String {
    format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>{CSS}</style></head><body>{content}</body></html>"#, escape(title))
}

fn button_form(route: &str, root: &Path, csrf: &str, label: &str, class: &str) -> String {
    format!(r#"<form action="{route}" method="post"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="path" value="{}"><button class="btn {class}" type="submit">{}</button></form>"#,
        escape(csrf), escape(&root.to_string_lossy()), escape(label))
}

fn pin_form(route: &str, target: &Path, return_to: &Path, csrf: &str, label: &str, class: &str, tooltip: &str) -> String {
    format!(r#"<form action="{route}" method="post"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="path" value="{}"><input type="hidden" name="return" value="{}"><button class="{class}" type="submit" title="{}" aria-label="{}">{}</button></form>"#,
        escape(csrf), escape(&target.to_string_lossy()), escape(&return_to.to_string_lossy()), escape(tooltip), escape(tooltip), escape(label))
}

fn folder_link(path: &Path, show_hidden: bool) -> String {
    let mut url = link("/", path);
    if show_hidden { url.push_str("&hidden=1"); }
    url
}

fn pinned_section(path: &Path, home: &Path, pins: &[PathBuf], csrf: &str, show_hidden: bool) -> String {
    let selected = fs::canonicalize(path).ok();
    let mut html = String::from(r#"<section class="pins" aria-label="Pinned folders"><h2 class="pins-title">📌 Pinned Folders</h2><div class="pin-grid">"#);
    if pins.is_empty() {
        html.push_str(r#"<span class="muted">No pinned folders. Open a folder and select Pin This Folder.</span>"#);
    }
    for pin in pins {
        let name = pin.file_name().map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Macintosh HD".to_owned());
        let name = if pin.as_path() == home { "Home".to_owned() } else { name };
        let short = match pin.strip_prefix(home) {
            Ok(relative) if relative.as_os_str().is_empty() => "~".to_owned(),
            Ok(relative) => format!("~/{}", relative.display()),
            Err(_) => pin.display().to_string(),
        };
        let current = if selected.as_ref() == Some(pin) {"current"} else {""};
        let available = pin.is_dir();
        let path_label = if available { short } else { format!("{short} · unavailable") };
        html.push_str(&format!(r#"<div class="pin-card {current}"><a class="pin-link" href="{}" title="{}"><span class="pin-icon">📁</span><span class="pin-meta"><span class="pin-name">{}</span><span class="pin-path">{}</span></span></a>"#,
            escape(&folder_link(pin, show_hidden)), escape(&pin.to_string_lossy()), escape(&name), escape(&path_label)));
        html.push_str(&pin_form("/unpin", pin, path, csrf, "×", "pin-remove", &format!("Unpin {name}")));
        html.push_str("</div>");
    }
    html.push_str("</div></section>");
    html
}

fn folder_page(path: &Path, home: &Path, csrf: &str) -> String {
    folder_page_with_hidden(path, home, csrf, false)
}

fn folder_page_with_hidden(path: &Path, home: &Path, csrf: &str, show_hidden: bool) -> String {
    let rules = IgnoreRules::load(home);
    let scoped = safe_scope(path, home);
    let pins = load_pins(home);
    let mut html = String::from("<h1>💻 My Mac</h1>");
    match &pins {
        Ok(items) => html.push_str(&pinned_section(path, home, items, csrf, show_hidden)),
        Err(e) => html.push_str(&format!(r#"<div class="panel error">Cannot read pinned folders: {}</div>"#, escape(&e.to_string()))),
    }
    html.push_str(&format!(r#"<div class="path">{}</div><div class="toolbar"><a class="btn" href="{}">🏠 Home</a><a class="btn secondary" href="{}">💽 Macintosh HD</a>"#, escape(&path.to_string_lossy()), escape(&folder_link(home, show_hidden)), escape(&folder_link(Path::new("/"), show_hidden))));
    let toggle_label = if show_hidden { "Hide Hidden & Temporary Files" } else { "Show Hidden & Temporary Files" };
    html.push_str(&format!(r#"<a class="btn secondary" href="{}">{} {}</a>"#,
        escape(&folder_link(path, !show_hidden)), if show_hidden { "◉" } else { "○" }, escape(toggle_label)));
    if let (Ok(items), Ok(current)) = (&pins, fs::canonicalize(path)) {
        if current.is_dir() {
            let pinned = items.contains(&current);
            let (route, label) = if pinned { ("/unpin", "📌 Unpin This Folder") }
                else { ("/pin", "📌 Pin This Folder") };
            html.push_str(&pin_form(route, &current, path, csrf, label, "btn pin-toggle", label));
        }
    }
    if let Some(parent) = path.parent() {
        html.push_str(&format!(r#"<a class="btn secondary" href="{}">↑ Parent Folder</a>"#, escape(&folder_link(parent, show_hidden))));
    }
    html.push_str(&format!(r#"<a class="btn secondary" href="{}">⚙ Ignore Settings</a>"#, escape(&link("/ignore", path))));
    match (&scoped, &rules) {
        (Ok(root), Ok(rules)) if !rules.ignored(root, true) => {
            html.push_str(&button_form("/scan", path, csrf, "🔎 Duplicate Finder", "mark"));
            html.push_str(&button_form("/cleanup-preview", path, csrf, "🗑 Cleanup Duplicates", "danger"));
            if root != home {
                html.push_str(&button_form("/ignore-folder", root, csrf, "🚫 Ignore This Folder", "secondary"));
            }
        }
        (Ok(_), Ok(_)) => html.push_str(r#"<span class="ignore-tag">Ignored: duplicate actions disabled</span>"#),
        (_, Err(e)) => html.push_str(&format!(r#"<span class="error">Ignore list error: {}. Duplicate actions disabled.</span>"#, escape(&e.to_string()))),
        _ => html.push_str(r#"<span class="muted">Duplicate actions are available in normal folders inside Home.</span>"#),
    }
    html.push_str("</div><div class=\"listing\">");
    match fs::read_dir(path) {
        Ok(entries) => {
            let mut entries: Vec<_> = entries.flatten().collect();
            if !show_hidden {
                entries.retain(|e| !e.file_name().to_str().is_some_and(is_background_name));
            }
            entries.sort_by_key(|e| (!e.path().is_dir(), e.file_name()));
            if entries.is_empty() { html.push_str(r#"<div class="panel">No visible files or folders.</div>"#); }
            for entry in entries {
                let p = entry.path();
                let name = escape(&entry.file_name().to_string_lossy());
                if p.is_dir() {
                    let inherited = fs::canonicalize(&p).ok()
                        .and_then(|resolved| rules.as_ref().ok().map(|r| r.ignored(&resolved, true)))
                        .unwrap_or(false);
                    let tag = if inherited { r#"<span class="ignore-tag">Ignored</span>"# } else { "" };
                    html.push_str(&format!(r#"<a class="item" href="{}"><span>📁</span><span class="name">{name}</span>{tag}<span>›</span></a>"#, escape(&folder_link(&p, show_hidden))));
                } else if p.is_file() {
                    let ext = p.extension().and_then(OsStr::to_str).unwrap_or("").to_ascii_lowercase();
                    let icon = match ext.as_str() {
                        "pdf"=>"📕", "jpg"|"jpeg"|"png"|"gif"|"webp"=>"🖼️", "mp4"|"mov"|"webm"=>"🎬",
                        "mp3"|"wav"|"m4a"=>"🎵", "zip"|"gz"|"tar"=>"📦", "rs"|"py"|"js"|"html"|"css"=>"💻",
                        "xls"|"xlsx"|"csv"=>"📊", _=>"📄"
                    };
                    let marked = is_marked(&p);
                    let ignored = fs::canonicalize(&p).ok()
                        .and_then(|resolved| rules.as_ref().ok().map(|r| r.ignored(&resolved, false)))
                        .unwrap_or(false);
                    let tag = if ignored { r#"<span class="ignore-tag">Ignored</span>"# }
                        else if marked { r#"<span class="tag">DUPLICATE</span>"# } else { "" };
                    let class = if marked && !ignored { "duplicate" } else { "" };
                    let len = entry.metadata().map(|m| size(m.len())).unwrap_or_default();
                    html.push_str(&format!(r#"<a class="item {class}" href="{}" target="_blank" rel="noopener noreferrer"><span>{icon}</span><span class="name">{name}</span>{tag}<span class="muted">{len}</span><span>↗</span></a>"#, escape(&link("/file", &p))));
                }
            }
        }
        Err(e) => html.push_str(&format!(r#"<div class="panel error">Cannot access folder: {}</div>"#, escape(&e.to_string()))),
    }
    html.push_str("</div>");
    page("My Mac", &html)
}

fn ignore_page(path: &Path, home: &Path, csrf: &str, notice: &str, submitted: Option<&str>) -> String {
    let loaded = read_ignore_text(home);
    let (text, read_error) = match loaded {
        Ok(text) => (text, None),
        Err(e) => (String::new(), Some(e.to_string())),
    };
    let shown = submitted.unwrap_or(&text);
    let mut html = format!(r#"<h1>⚙ Duplicate Ignore Settings</h1><div class="toolbar"><a class="btn secondary" href="{}">← Back to folder</a></div>
        <div class="panel"><h2>Skip folders and files</h2><p>These rules apply to Duplicate Finder and Cleanup Duplicates. Ignored items remain visible in the explorer.</p><p class="muted">Saved in <code>~/.mac_explorer_ignore</code>. One Git-style pattern per line, relative to Home. An excluded folder is not traversed.</p>"#, escape(&link("/", path)));
    if !notice.is_empty() { html.push_str(&format!(r#"<p class="notice">{}</p>"#, escape(notice))); }
    if let Some(e) = read_error {
        html.push_str(&format!(r#"<p class="error">Cannot read ignore file: {}. Edit the file in Terminal. Duplicate actions are disabled.</p>"#, escape(&e)));
        if submitted.is_none() { html.push_str("</div>"); return page("Ignore Settings", &html); }
    }
    html.push_str(&format!(r#"<form method="post" action="/ignore-save"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="path" value="{}"><label for="rules"><b>Ignore patterns</b></label><textarea class="rules" id="rules" name="rules" maxlength="8192" spellcheck="false">{}</textarea><div class="toolbar"><button class="btn mark" type="submit">Save Ignore Rules</button></div></form></div>
        <div class="panel"><h2>Pattern examples</h2><p><code>target/</code> — ignore any folder called target</p><p><code>/Documents/mac_explorer/</code> — ignore this specific project under Home</p><p><code>/Documents/Archive/**</code> — ignore everything beneath Archive</p><p><code>*.tmp</code> — ignore temporary files</p><p><code># comment</code> — a note, not a rule</p><p>Remove a rule and save to include that folder again. Built-in exclusions remain active.</p></div>"#, escape(csrf), escape(&path.to_string_lossy()), escape(shown)));
    page("Ignore Settings", &html)
}

fn preview_page(plan: &Plan, csrf: &str) -> String {
    let (title, action_label) = match plan.action {
        Action::Mark => ("Duplicate Finder", "Rename verified duplicates"),
        Action::Trash => ("Cleanup Duplicates", "Move verified duplicates to Trash"),
    };
    let bytes = plan.pairs.iter().fold(0u64, |total, p| total.saturating_add(p.duplicate.stamp.len));
    let mut html = format!(r#"<h1>{title}</h1><div class="path">{}</div><div class="toolbar"><a class="btn secondary" href="{}">← Back / Cancel</a></div><div class="panel"><div class="stats"><div><strong>{}</strong><span>Eligible files scanned</span></div><div><strong>{}</strong><span>Files to {}</span></div><div><strong>{}</strong><span>Logical duplicate size</span></div><div><strong>{}</strong><span>Skipped entries/errors</span></div><div><strong>{}</strong><span>Ignored by your rules</span></div></div><p class="muted">Oldest modified file is kept. Files are grouped by SHA-256 content, not by their names. Hidden items, Office temporary lock files, Library directories, macOS bundles, empty files, symlinks and hard-linked files are skipped. Ignore-rule counts include pruned folders once, not their descendants.</p>"#,
        escape(&plan.root.to_string_lossy()), escape(&link("/", &plan.root)), plan.scanned, plan.pairs.len(),
        if plan.action == Action::Mark {"rename"} else {"trash"}, size(bytes), plan.skipped, plan.ignored);
    if plan.pairs.is_empty() { html.push_str("<p>No eligible duplicates for this action.</p></div>"); }
    else {
        html.push_str(&format!(r#"<p class="notice">{}</p><form method="post" action="/confirm"><input type="hidden" name="csrf" value="{}"><input type="hidden" name="plan" value="{}"><button type="submit" class="btn {}">{action_label} ({})</button></form></div>"#,
            if plan.action == Action::Mark {"Confirmation renames files on disk; contents are unchanged."} else {"Confirmation moves only the listed, marked and re-verified duplicates to macOS Trash. It does not empty Trash."},
            escape(csrf), escape(&plan.id), if plan.action == Action::Mark {"mark"} else {"danger"}, plan.pairs.len()));
        html.push_str("<div class=\"panel\"><h2>Files to change</h2>");
        for pair in &plan.pairs {
            html.push_str(&format!(r#"<div class="preview"><div><b>Keep:</b> {}</div><div><b>{}:</b> {}</div><div class="muted">{}</div></div>"#,
                escape(&pair.keep.path.to_string_lossy()), if plan.action == Action::Mark {"Rename"} else {"Trash"},
                escape(&pair.duplicate.path.to_string_lossy()), size(pair.duplicate.stamp.len)));
        }
        html.push_str("</div>");
    }
    page(title, &html)
}

fn result_page(plan: &Plan, count: usize, bytes: u64, messages: &[String], csrf: &str) -> String {
    let title = if plan.action == Action::Mark {"Duplicate Finder — results"} else {"Cleanup — results"};
    let mut html = format!(r#"<h1>{title}</h1><div class="path">{}</div><div class="toolbar"><a class="btn" href="{}">← Back to folder</a>"#, escape(&plan.root.to_string_lossy()), escape(&link("/", &plan.root)));
    if plan.action == Action::Mark { html.push_str(&button_form("/cleanup-preview", &plan.root, csrf, "🗑 Cleanup Duplicates", "danger")); }
    html.push_str(&format!(r#"</div><div class="panel"><h2>{count} successful, {} skipped/failed</h2><p>{} logical file size affected. {}</p>"#,
        plan.pairs.len().saturating_sub(count), size(bytes), if plan.action == Action::Trash {"Trash has not been emptied; disk space may not yet be reclaimed."} else {"Renaming does not free disk space."}));
    for message in messages { html.push_str(&format!("<p>{}</p>", escape(message))); }
    html.push_str("</div>");
    page(title, &html)
}

fn header(name: &str, value: &str) -> Header { Header::from_bytes(name, value).unwrap() }

fn respond(request: Request, status: u16, html: String) {
    let response = Response::from_string(html).with_status_code(status)
        .with_header(header("Content-Type", "text/html; charset=utf-8"))
        .with_header(header("Cache-Control", "no-store"))
        .with_header(header("X-Content-Type-Options", "nosniff"))
        .with_header(header("Referrer-Policy", "no-referrer"))
        .with_header(header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"));
    let _ = request.respond(response);
}

fn error_page(message: &str) -> String {
    page("My Mac", &format!(r#"<h1>My Mac</h1><div class="panel error">{}</div><a class="btn" href="/">← Home</a>"#, escape(message)))
}

fn serve_file(request: Request, path: &Path) {
    if path.is_file() {
        if let Ok(file) = File::open(path) {
            let guessed = mime_guess::from_path(path).first_or_octet_stream();
            let mime = match guessed.essence_str() {
                "application/pdf"|"image/jpeg"|"image/png"|"image/gif"|"image/webp"|"image/avif"|
                "video/mp4"|"video/webm"|"audio/mpeg"|"audio/wav"|"audio/ogg"|"audio/mp4" => guessed.essence_str(),
                t if t.starts_with("text/") => "text/plain; charset=utf-8",
                "application/json"|"application/xml"|"image/svg+xml" => "text/plain; charset=utf-8",
                _ => "application/octet-stream",
            };
            let disposition = if mime == "application/octet-stream" {"attachment"} else {"inline"};
            let _ = request.respond(Response::from_file(file)
                .with_header(header("Content-Type", mime))
                .with_header(header("Content-Disposition", disposition))
                .with_header(header("X-Content-Type-Options", "nosniff"))
                .with_header(header("Cache-Control", "no-store"))
                .with_header(header("Referrer-Policy", "no-referrer")));
            return;
        }
    }
    respond(request, 404, error_page("Cannot open file"));
}

fn main() {
    let home = fs::canonicalize(env::var("HOME").expect("HOME must be set"))
        .expect("Home directory must exist");
    let csrf = token().expect("Could not generate form security token");
    let server = Server::http("127.0.0.1:8080").expect("Could not listen on port 8080");
    let mut pending: Option<Plan> = None;
    println!("Mac Explorer running at http://mymac.com and http://localhost:8080");

    for mut request in server.incoming_requests() {
        let allowed = request.headers().iter().any(|h| h.field.equiv("Host") &&
            matches!(h.value.as_str().to_ascii_lowercase().as_str(), "mymac.com"|"mymac.com:80"|
                "mymac.com:8080"|"localhost"|"localhost:8080"|"127.0.0.1"|"127.0.0.1:8080"));
        if !allowed { respond(request, 403, error_page("Forbidden hostname")); continue; }

        let url = request.url().to_owned();
        let (route, query) = url.split_once('?').unwrap_or((&url, ""));
        if request.method() == &Method::Post {
            // State-changing actions are POST-only, protected by an unpredictable token.
            let mut body = String::new();
            if request.as_reader().take(32769).read_to_string(&mut body).is_err() ||
                body.len() > 32768 {
                respond(request, 400, error_page("Invalid form")); continue;
            }
            if field(&body, "csrf").as_deref() != Some(csrf.as_str()) {
                respond(request, 403, error_page("Expired or invalid form. Reload the folder."));
                continue;
            }
            match route {
                "/pin" | "/unpin" => {
                    let selected = field(&body, "path").map(PathBuf::from);
                    let return_to = field(&body, "return").map(PathBuf::from).unwrap_or_else(|| home.clone());
                    let result = selected.ok_or_else(|| io::Error::other("No folder selected"))
                        .and_then(|selected| change_pin(&home, &selected, route == "/pin"));
                    match result {
                        Ok(()) => respond(request, 200, folder_page(&return_to, &home, &csrf)),
                        Err(e) => respond(request, 400, error_page(&e.to_string())),
                    }
                }
                "/ignore-save" => {
                    let selected = field(&body, "path").map(PathBuf::from).unwrap_or_else(|| home.clone());
                    let Some(text) = field(&body, "rules") else {
                        respond(request, 400, error_page("No ignore text supplied")); continue;
                    };
                    match save_ignore(&home, text.clone()) {
                        Ok(()) => {
                            pending = None;
                            respond(request, 200, ignore_page(&selected, &home, &csrf, "Ignore rules saved. Run a new duplicate scan.", None));
                        }
                        Err(e) => respond(request, 400, ignore_page(&selected, &home, &csrf, &format!("Not saved: {e}"), Some(&text))),
                    }
                }
                "/ignore-folder" => {
                    let selected = field(&body, "path").map(PathBuf::from).unwrap_or_else(|| home.clone());
                    let result = (|| -> io::Result<()> {
                        let root = safe_scope(&selected, &home)?;
                        let rules = IgnoreRules::load(&home)?;
                        let pattern = literal_folder_rule(&root, &home)?;
                        if rules.ignored(&root, true) { return Ok(()); }
                        let mut text = rules.text;
                        if !text.is_empty() && !text.ends_with('\n') { text.push('\n'); }
                        text.push_str(&pattern);
                        text.push('\n');
                        save_ignore(&home, text)
                    })();
                    match result {
                        Ok(()) => {
                            pending = None;
                            respond(request, 200, folder_page(&selected, &home, &csrf));
                        }
                        Err(e) => respond(request, 400, error_page(&e.to_string())),
                    }
                }
                "/scan" | "/cleanup-preview" => {
                    let selected = field(&body, "path").map(PathBuf::from).unwrap_or_else(|| home.clone());
                    let action = if route == "/scan" {Action::Mark} else {Action::Trash};
                    if action == Action::Trash && !Path::new(TRASH).is_file() {
                        respond(request, 503, error_page("The macOS Trash command is unavailable. No files were changed."));
                        continue;
                    }
                    pending = None;
                    match IgnoreRules::load(&home)
                        .and_then(|rules| safe_scope(&selected, &home).and_then(|root| scan(root, action, &rules))) {
                        Ok(plan) => {
                            let html = preview_page(&plan, &csrf);
                            pending = Some(plan);
                            respond(request, 200, html);
                        }
                        Err(e) => respond(request, 400, error_page(&e.to_string())),
                    }
                }
                "/confirm" => {
                    let submitted = field(&body, "plan");
                    let valid = pending.as_ref().is_some_and(|p| {
                        submitted.as_deref() == Some(p.id.as_str()) && p.started.elapsed() < Duration::from_secs(600)
                    });
                    if !valid { respond(request, 409, error_page("Preview expired or superseded. Scan again.")); continue; }
                    let plan = pending.take().unwrap();
                    if safe_scope(&plan.root, &home).ok().as_ref() != Some(&plan.root) {
                        respond(request, 409, error_page("Scan folder changed. Scan again.")); continue;
                    }
                    // Do not run a preview created under an older ignore list.
                    let rules = match IgnoreRules::load(&home) {
                        Ok(r) if r.text == plan.ignore_text && !r.ignored(&plan.root, true) => r,
                        _ => {
                            respond(request, 409, error_page("Ignore rules changed or are invalid. Scan again."));
                            continue;
                        }
                    };
                    if plan.pairs.iter().any(|p| rules.ignored(&p.keep.path, false) || rules.ignored(&p.duplicate.path, false)) {
                        respond(request, 409, error_page("Preview now contains ignored files. Scan again."));
                        continue;
                    }
                    let (count, bytes, messages) = apply(&plan);
                    respond(request, 200, result_page(&plan, count, bytes, &messages, &csrf));
                }
                _ => respond(request, 404, error_page("Unknown action")),
            }
        } else if request.method() == &Method::Get || request.method() == &Method::Head {
            let path = field(query, "path").map(PathBuf::from).unwrap_or_else(|| home.clone());
            match route {
                "/file" => serve_file(request, &path),
                "/" => respond(request, 200, folder_page_with_hidden(&path, &home, &csrf, field(query, "hidden").as_deref() == Some("1"))),
                "/ignore" => respond(request, 200, ignore_page(&path, &home, &csrf, "", None)),
                _ => respond(request, 404, error_page("Not found")),
            }
        } else {
            respond(request, 405, error_page("Method not allowed"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, Duration};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let root = env::temp_dir().join(format!("mac-explorer-test-{}", token().unwrap()));
            fs::create_dir(&root).unwrap();
            Self(fs::canonicalize(root).unwrap())
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn scan_keeps_oldest_and_ignores_unique_prefixed_file() {
        let temp = Scratch::new();
        let root = &temp.0;
        fs::create_dir(root.join("sub")).unwrap();
        let original = root.join("old.txt");
        let duplicate = root.join("sub/new.txt");
        fs::write(&original, b"identical content").unwrap();
        fs::write(&duplicate, b"identical content").unwrap();
        fs::write(root.join("DUPLICATE_unique.txt"), b"different content").unwrap();
        let now = SystemTime::now();
        File::open(&original).unwrap().set_modified(now - Duration::from_secs(120)).unwrap();
        File::open(&duplicate).unwrap().set_modified(now).unwrap();
        let rules = IgnoreRules::parse(root, String::new()).unwrap();
        let plan = scan(root.clone(), Action::Mark, &rules).unwrap();
        assert_eq!(plan.pairs.len(), 1);
        assert_eq!(plan.pairs[0].keep.path, original);
        assert_eq!(plan.pairs[0].duplicate.path, duplicate);
        // Only marked, verified duplicates are eligible for cleanup.
        assert!(scan(root.clone(), Action::Trash, &rules).unwrap().pairs.is_empty());
        let marked = root.join("sub/DUPLICATE_new.txt");
        fs::rename(&duplicate, &marked).unwrap();
        let plan = scan(root.clone(), Action::Trash, &rules).unwrap();
        assert_eq!(plan.pairs.len(), 1);
        assert_eq!(plan.pairs[0].duplicate.path, marked);
        // A post-scan content change must invalidate the candidate.
        fs::write(&marked, b"changed").unwrap();
        assert!(hash_file(&marked, root, &plan.pairs[0].duplicate.stamp).is_err());
    }

    #[test]
    fn ignores_specific_folders_and_prunes_descendants() {
        let temp = Scratch::new();
        let root = &temp.0;
        fs::create_dir_all(root.join("Documents/mac_explorer/target")).unwrap();
        fs::create_dir_all(root.join("Pictures/target")).unwrap();
        fs::create_dir_all(root.join("Pictures/holiday")).unwrap();
        fs::write(root.join("Documents/mac_explorer/target/copy.txt"), b"same").unwrap();
        fs::write(root.join("Pictures/target/copy.txt"), b"same").unwrap();
        fs::write(root.join("Pictures/holiday/one.txt"), b"same").unwrap();
        fs::write(root.join("Pictures/holiday/two.txt"), b"same").unwrap();
        let rules = IgnoreRules::parse(root, "/Documents/mac_explorer/\ntarget/\n".to_owned()).unwrap();
        assert!(rules.ignored(&root.join("Documents/mac_explorer/target/copy.txt"), false));
        assert!(rules.ignored(&root.join("Pictures/target"), true));
        assert!(!rules.ignored(&root.join("Pictures/holiday/one.txt"), false));
        let plan = scan(root.clone(), Action::Mark, &rules).unwrap();
        assert_eq!(plan.scanned, 2);
        assert_eq!(plan.ignored, 2);
        assert_eq!(plan.pairs.len(), 1);
        assert!(scan(root.join("Pictures/target"), Action::Mark, &rules).is_err());
        assert_eq!(literal_folder_rule(&root.join("Pictures/holiday"), root).unwrap(), "/Pictures/holiday/");
    }

    #[test]
    fn saved_ignore_rules_survive_reload() {
        let temp = Scratch::new();
        let root = &temp.0;
        assert!(IgnoreRules::load(root).unwrap().ignored(&root.join("Documents/mac_explorer"), true));
        save_ignore(root, "Private/\n".to_owned()).unwrap();
        let rules = IgnoreRules::load(root).unwrap();
        assert!(rules.ignored(&root.join("Private/sub/file.txt"), false));
        assert!(!rules.ignored(&root.join("Documents/mac_explorer"), true));
        assert_eq!(rules.text, "Private/\n");
    }

    #[test]
    fn pins_default_to_documents_then_persist_independently() {
        let temp = Scratch::new();
        let home = &temp.0;
        let docs = home.join("Documents");
        let project = home.join("Project");
        fs::create_dir(&docs).unwrap();
        fs::create_dir(&project).unwrap();
        assert_eq!(load_pins(home).unwrap(), vec![docs.clone()]);
        change_pin(home, &project, true).unwrap();
        change_pin(home, &project, true).unwrap();
        assert_eq!(load_pins(home).unwrap(), vec![docs.clone(), project.clone()]);
        change_pin(home, &docs, false).unwrap();
        assert_eq!(load_pins(home).unwrap(), vec![project.clone()]);
        fs::remove_dir(&project).unwrap();
        change_pin(home, &project, false).unwrap();
        assert!(load_pins(home).unwrap().is_empty());
        assert!(docs.is_dir());
    }

    #[test]
    fn background_files_are_not_duplicate_candidates() {
        let temp = Scratch::new();
        let root = &temp.0;
        for name in [".localized", ".DS_Store", "~$draft.docx", "DUPLICATE_~$draft.docx", "DUPLICATE_2_~$draft.docx", "report.docx"] {
            fs::write(root.join(name), b"same contents").unwrap();
        }
        let rules = IgnoreRules::parse(root, String::new()).unwrap();
        let plan = scan(root.clone(), Action::Mark, &rules).unwrap();
        assert_eq!(plan.scanned, 1);
        assert_eq!(plan.skipped, 5);
        assert!(plan.pairs.is_empty());
        assert!(scan(root.clone(), Action::Trash, &rules).unwrap().pairs.is_empty());
        let hidden = folder_page_with_hidden(root, root, "test", false);
        assert!(!hidden.contains(".localized"));
        assert!(!hidden.contains("~$draft.docx"));
        assert!(hidden.contains("report.docx"));
        let revealed = folder_page_with_hidden(root, root, "test", true);
        assert!(revealed.contains(".localized"));
        assert!(revealed.contains("~$draft.docx"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mark_never_overwrites_existing_name() {
        let temp = Scratch::new();
        let source = temp.0.join("file.txt");
        let existing = temp.0.join("DUPLICATE_file.txt");
        fs::write(&source, b"copy").unwrap();
        fs::write(&existing, b"keep this").unwrap();
        let renamed = mark_file(&source).unwrap();
        assert_eq!(renamed, temp.0.join("DUPLICATE_2_file.txt"));
        assert_eq!(fs::read(existing).unwrap(), b"keep this");
        assert_eq!(fs::read(renamed).unwrap(), b"copy");
        assert!(!source.exists());
    }
}
