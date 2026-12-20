#[cfg(unix)]
use std::ffi::{CStr, CString};
use std::ffi::OsStr;
use std::fs::File;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use crate::platform::OpenOptionsExt;
use std::path::Path;

const MAX_STYLE_BYTES: u64 = 1024 * 1024;

#[cfg(unix)]
fn open_directory(path: &Path) -> Option<File> {
    OpenOptions::new().read(true)
        .custom_flags(crate::platform::O_DIRECTORY | crate::platform::O_NOFOLLOW | crate::platform::O_NONBLOCK | crate::platform::O_CLOEXEC)
        .open(path).ok()
}

#[cfg(unix)]
fn open_child(dir: &File, name: &OsStr) -> Option<File> {
    let name = CString::new(name.as_bytes()).ok()?;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
struct DirectoryStream(*mut libc::DIR);

#[cfg(unix)]
impl Drop for DirectoryStream {
    fn drop(&mut self) {
        unsafe { libc::closedir(self.0); }
    }
}

#[cfg(unix)]
fn directory_names(dir: &File) -> Vec<std::ffi::OsString> {
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c".".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 { return Vec::new(); }
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        unsafe { libc::close(fd); }
        return Vec::new();
    }
    let stream = DirectoryStream(stream);
    let mut names = Vec::new();
    loop {
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() { break; }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(OsStr::from_bytes(name).to_owned());
        }
    }
    names
}

#[cfg(windows)]
fn open_directory(path: &Path) -> Option<File> {
    crate::platform::at::open_nofollow(path).ok()
}

#[cfg(windows)]
fn open_child(dir: &File, name: &OsStr) -> Option<File> {
    crate::platform::at::open_child(dir, name).ok()
}

#[cfg(windows)]
fn directory_names(dir: &File) -> Vec<std::ffi::OsString> {
    crate::platform::at::names(dir).unwrap_or_default()
}

fn regular_text(file: File) -> Option<String> {
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_STYLE_BYTES { return None; }
    let mut bytes = Vec::new();
    file.take(MAX_STYLE_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_STYLE_BYTES { return None; }
    String::from_utf8(bytes).ok()
}

fn child_directory(dir: &File, name: &str) -> Option<File> {
    let child = open_child(dir, OsStr::new(name))?;
    child.metadata().ok()?.is_dir().then_some(child)
}

#[derive(Clone, Copy)]
enum Origin<'a> {
    Settings,
    Plugin(&'a str),
}

fn first_line_label(body: &str, fallback: String) -> String {
    let Some(line) = body.lines().map(str::trim).find(|line| !line.is_empty()) else { return fallback };
    let hashes = line.len() - line.trim_start_matches('#').len();
    let heading = (hashes > 0)
        .then(|| &line[hashes..])
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map(str::trim_start)
        .filter(|rest| !rest.is_empty());
    let label = heading.unwrap_or(line);
    if label.encode_utf16().count() > 100 {
        let cut: String = label.chars().scan(0, |units, c| {
            *units += c.len_utf16();
            (*units <= 97).then_some(c)
        }).collect();
        format!("{cut}...")
    } else {
        label.to_string()
    }
}

fn parse_style(stem: &str, text: &str, origin: Origin) -> Style {
    let (meta, body) = crate::skills::split_frontmatter(text);
    let named = meta.get("name").filter(|s| !s.trim().is_empty()).map(String::as_str);
    let name = match origin {
        Origin::Settings => named.unwrap_or(stem).to_string(),
        Origin::Plugin(plugin) => format!("{plugin}:{}", named.unwrap_or(stem)),
    };
    let fallback = match origin {
        Origin::Settings => format!("Custom {stem} output style"),
        Origin::Plugin(plugin) => format!("Output style from {plugin} plugin"),
    };
    let description = meta.get("description").map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| first_line_label(&body, fallback));
    let body = body.trim().to_string();
    let keep_coding_instructions = meta.get("keep-coding-instructions").is_some_and(|value| crate::skills::frontmatter_flag(value));
    let forced = meta.get("force-for-plugin");
    let force_for_plugin = match origin {
        Origin::Plugin(_) => forced.is_some_and(|value| crate::skills::frontmatter_flag(value)),
        Origin::Settings => {
            if forced.is_some() {
                crate::skills::debug_log_at("WARN", &format!("Output style \"{name}\" has force-for-plugin set, but this option only applies to plugin output styles. Ignoring."));
            }
            false
        }
    };
    Style { name, description, body, keep_coding_instructions, force_for_plugin }
}

fn add_style(styles: &mut Vec<Style>, style: Style) {
    if let Some(existing) = styles.iter_mut().find(|s| s.name == style.name) {
        *existing = style;
    } else {
        styles.push(style);
    }
}

fn scan(dir: &File, styles: &mut Vec<Style>, depth: usize, max_depth: usize, origin: Origin) {
    if depth >= max_depth { return; }
    let mut directories = Vec::new();
    for name in directory_names(dir) {
        let Some(child) = open_child(dir, &name) else { continue };
        let Ok(metadata) = child.metadata() else { continue };
        if metadata.is_dir() {
            directories.push(child);
            continue;
        }
        let path = Path::new(&name);
        if !metadata.is_file() || path.extension().and_then(|s| s.to_str()) != Some("md") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else { continue };
        let Some(text) = regular_text(child) else { continue };
        add_style(styles, parse_style(stem, &text, origin));
    }
    for dir in directories { scan(&dir, styles, depth + 1, max_depth, origin); }
}

const PLUGIN_DEPTH: usize = 32;

fn plugin_styles(cwd: &Path, styles: &mut Vec<Style>) {
    for (plugin, root) in crate::skills::installed_plugins(cwd) {
        let origin = Origin::Plugin(&plugin);
        if let Some(dir) = open_directory(&root).and_then(|dir| child_directory(&dir, "output-styles")) {
            scan(&dir, styles, 0, PLUGIN_DEPTH, origin);
        }
        let manifest = std::fs::read_to_string(root.join(".claude-plugin").join("plugin.json"))
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
        let paths: Vec<&str> = match manifest.as_ref().and_then(|manifest| manifest.get("outputStyles")) {
            Some(serde_json::Value::String(path)) => vec![path.as_str()],
            Some(serde_json::Value::Array(paths)) => paths.iter().filter_map(serde_json::Value::as_str).collect(),
            _ => Vec::new(),
        };
        for path in paths {
            let path = root.join(path);
            let Ok(metadata) = std::fs::metadata(&path) else { continue };
            if metadata.is_dir() {
                if let Some(dir) = open_directory(&path) {
                    scan(&dir, styles, 0, PLUGIN_DEPTH, origin);
                }
            } else if metadata.is_file() && path.extension().is_some_and(|ext| ext == "md") {
                let stem = path.file_stem().and_then(|stem| stem.to_str()).unwrap_or_default();
                if let Some(text) = File::open(&path).ok().and_then(regular_text) {
                    add_style(styles, parse_style(stem, &text, origin));
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Style {
    pub name: String,
    pub description: String,
    pub body: String,
    pub keep_coding_instructions: bool,
    pub force_for_plugin: bool,
}

pub const BUILT_IN: [&str; 5] = ["default", "Proactive", "Concise", "Explanatory", "Learning"];

pub fn config_label(name: &str) -> String {
    if crate::config::safe_mode() && !BUILT_IN.contains(&name) {
        format!("{name} (disabled in safe mode)")
    } else {
        name.to_string()
    }
}
pub fn discover(cwd: &Path) -> Vec<Style> {
    let mut styles = Vec::new();
    if crate::config::safe_mode() {
        return styles;
    }
    plugin_styles(cwd, &mut styles);
    if let Some(dir) = open_directory(&crate::config::config_dir())
        .and_then(|dir| child_directory(&dir, "output-styles")) {
        scan(&dir, &mut styles, 0, 64, Origin::Settings);
    }
    let mut ancestors: Vec<_> = cwd.ancestors().collect();
    ancestors.reverse();
    for dir in ancestors {
        // Trust is asked only of a folder that has styles: it asks git
        // about the folder, which takes tens of milliseconds a folder.
        let Some(styles_dir) = open_directory(dir)
            .and_then(|dir| child_directory(&dir, ".claude"))
            .and_then(|dir| child_directory(&dir, "output-styles")) else { continue };
        if crate::config::project_trusted(dir) {
            scan(&styles_dir, &mut styles, 0, 64, Origin::Settings);
        }
    }
    styles
}

fn forced(styles: &[Style]) -> Option<&Style> {
    let forced: Vec<&Style> = styles.iter().filter(|style| style.force_for_plugin).collect();
    let first = *forced.first()?;
    if forced.len() > 1 {
        let names: Vec<&str> = forced.iter().map(|style| style.name.as_str()).collect();
        crate::skills::debug_log_at("WARN", &format!("Multiple plugins have forced output styles: {}. Using: {}", names.join(", "), first.name));
    }
    crate::skills::debug_log_line(&format!("Using forced plugin output style: {}", first.name));
    Some(first)
}

fn in_use(styles: &[Style], name: Option<&str>) -> Option<Style> {
    forced(styles).or_else(|| styles.iter().find(|style| Some(style.name.as_str()) == name)).cloned()
}

pub fn prompt(cwd: &Path, name: Option<&str>) -> Option<String> {
    if let Some(style) = in_use(&discover(cwd), name) {
        return Some(format!("# Output Style: {}\n{}", style.name, style.body));
    }
    match name? {
        "Proactive" => Some(include_str!("../assets/prompt/style_proactive.txt").to_string()),
        "Concise" => Some(include_str!("../assets/prompt/style_concise.txt").to_string()),
        "Explanatory" => Some(include_str!("../assets/prompt/style_explanatory.txt").to_string()),
        "Learning" => Some(include_str!("../assets/prompt/style_learning.txt").to_string()),
        _ => None,
    }
}

pub fn in_use_name(cwd: &Path, selected: &str) -> Option<String> {
    if let Some(style) = in_use(&discover(cwd), Some(selected)) {
        return Some(style.name);
    }
    BUILT_IN.contains(&selected).then(|| selected.to_string())
}

pub fn keeps_coding_instructions(cwd: &Path, name: Option<&str>) -> bool {
    in_use(&discover(cwd), name).is_none_or(|style| style.keep_coding_instructions)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn scans_nested_styles_and_replaces_duplicate_names() {
        let root = std::env::temp_dir().join(format!("claude-style-test-{}", uuid::Uuid::new_v4()));
        let user = root.join("user");
        let project = root.join("project");
        std::fs::create_dir_all(user.join("nested")).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(user.join("nested/one.md"), "---\nname: Shared\ndescription: User\n---\n\nUser body\n").unwrap();
        std::fs::write(project.join("two.md"), "---\nname: Shared\ndescription: Project\n---\n\n Project body \n").unwrap();
        std::fs::write(project.join("plain.md"), "First line\nSecond line\n").unwrap();
        let mut styles = Vec::new();
        scan(&open_directory(&user).unwrap(), &mut styles, 0, 64, Origin::Settings);
        scan(&open_directory(&project).unwrap(), &mut styles, 0, 64, Origin::Settings);
        let shared = styles.iter().find(|style| style.name == "Shared").unwrap();
        assert_eq!(shared.description, "Project");
        assert_eq!(shared.body, "Project body");
        let plain = styles.iter().find(|style| style.name == "plain").unwrap();
        assert_eq!(plain.description, "First line");
        crate::platform::symlink(project.join("plain.md"), project.join("link.md")).unwrap();
        crate::platform::symlink(&user, project.join("linked-dir")).unwrap();
        std::fs::write(project.join("large.md"), vec![b'x'; MAX_STYLE_BYTES as usize + 1]).unwrap();
        let fifo = CString::new(project.join("pipe.md").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let mut guarded = Vec::new();
        scan(&open_directory(&project).unwrap(), &mut guarded, 0, 64, Origin::Settings);
        assert_eq!(guarded.len(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_style_keeps_the_coding_instructions_only_when_its_frontmatter_says_so() {
        let root = std::env::temp_dir().join(format!("claude-style-keep-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        for (file, value) in [("a.md", Some("true")), ("b.md", Some("Yes")), ("c.md", Some("false")), ("d.md", Some("maybe")), ("e.md", None)] {
            let head = value.map_or(String::new(), |value| format!("keep-coding-instructions: {value}\n"));
            std::fs::write(root.join(file), format!("---\ndescription: x\n{head}---\n\nBody\n")).unwrap();
        }
        let mut styles = Vec::new();
        scan(&open_directory(&root).unwrap(), &mut styles, 0, 64, Origin::Settings);
        let keeps = |name: &str| styles.iter().find(|style| style.name == name).unwrap().keep_coding_instructions;
        assert!(keeps("a") && keeps("b"));
        assert!(!keeps("c") && !keeps("d") && !keeps("e"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_plugins_style_is_named_under_it_and_its_forced_style_wins() {
        let forced = parse_style("terse", "---\nforce-for-plugin: true\n---\n\n# Be terse\nbody\n", Origin::Plugin("acme"));
        assert_eq!((forced.name.as_str(), forced.description.as_str(), forced.force_for_plugin), ("acme:terse", "Be terse", true));
        let named = parse_style("x", "---\nname: Kind\n---\n", Origin::Plugin("acme"));
        assert_eq!((named.name.as_str(), named.description.as_str()), ("acme:Kind", "Output style from acme plugin"));
        let user = parse_style("mine", "---\nforce-for-plugin: true\n---\nBody\n", Origin::Settings);
        assert!(!user.force_for_plugin);
        assert_eq!(first_line_label(&format!("## {}", "a".repeat(120)), String::new()), format!("{}...", "a".repeat(97)));
        assert_eq!(first_line_label("#notheading", String::new()), "#notheading");
        let styles = vec![user, named, forced];
        assert_eq!(in_use(&styles, Some("mine")).unwrap().name, "acme:terse");
        assert_eq!(in_use(&styles, None).unwrap().name, "acme:terse");
        assert_eq!(in_use(&styles[..2], Some("mine")).unwrap().name, "mine");
        assert!(in_use(&styles[..2], Some("Concise")).is_none());
    }
}
