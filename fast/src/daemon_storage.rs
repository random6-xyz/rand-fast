//! Incident storage operations. The effective user is the trust boundary.
use anyhow::{Context, Result, bail};
use std::{
    collections::HashSet,
    ffi::{CString, OsStr},
    fs::{self, File},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
};

use serde_json::Value;

use crate::incident_contract::{
    COMPLETE, CompleteV2, DIAGNOSIS, INTERVALS, MANIFEST, MARKER, MARKER_CONTENT, ManifestV2,
    SLOW_SAMPLES, SUMMARY, bundle_name, is_bundle_file, valid_bundle_name,
};

fn cstr(name: &OsStr) -> Result<CString> {
    Ok(CString::new(name.as_bytes())?)
}
fn openat(dir: &File, name: &OsStr, flags: i32) -> Result<File> {
    let name = cstr(name)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn mkdirat(dir: &File, name: &OsStr) -> std::io::Result<()> {
    let name = CString::new(name.as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
fn unlinkat(dir: &File, name: &OsStr, flags: i32) -> Result<()> {
    let name = cstr(name)?;
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
fn open_dir(dir: &File, name: &OsStr) -> Result<File> {
    openat(dir, name, libc::O_RDONLY | libc::O_DIRECTORY)
}
fn trusted(dir: &File) -> Result<()> {
    trusted_for(dir, unsafe { libc::geteuid() })
}
fn trusted_for(dir: &File, uid: u32) -> Result<()> {
    let m = dir.metadata()?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o022 != 0 {
        bail!(
            "incident directory must be owned by the effective user and not writable by group or others"
        );
    }
    Ok(())
}
fn trusted_parent(dir: &File) -> Result<()> {
    trusted_parent_for(dir, unsafe { libc::geteuid() })
}
fn trusted_parent_for(dir: &File, uid: u32) -> Result<()> {
    let m = dir.metadata()?;
    // A sticky directory owned by root or this user protects entries owned by
    // this user from other users, as in /tmp. The parent owner is trusted.
    if !m.is_dir()
        || (m.uid() != uid && m.uid() != 0)
        || (m.mode() & 0o022 != 0 && m.mode() & libc::S_ISVTX == 0)
    {
        bail!("untrusted ancestor in incident output path");
    }
    Ok(())
}
fn entries(dir: &File) -> Result<Vec<std::ffi::OsString>> {
    // This procfs link refers only to our already-open directory, not to a user path.
    let path = format!("/proc/self/fd/{}", dir.as_raw_fd());
    fs::read_dir(path)?.map(|e| Ok(e?.file_name())).collect()
}

/// The wall clock a bundle recorded, when its manifest carries one.
///
/// Bundles written before wall clocks existed, damaged manifests, and
/// manifests written by a newer schema all yield `None`; callers then fall
/// back to the name order.
fn recorded_at_unix_s(dir: &File) -> Option<f64> {
    let file = openat(dir, OsStr::new(MANIFEST), libc::O_RDONLY | libc::O_NONBLOCK).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(64 * 1024).read_to_string(&mut text).ok()?;
    let manifest: Value = serde_json::from_str(&text).ok()?;
    manifest
        .get("recorded_at_unix_s")
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite())
}

/// Orders bundles oldest first: recorded wall clock, then name.
///
/// A bundle without a recorded wall clock sorts before one with it, as it
/// does for the reader, and ties within one second fall back to the name,
/// which is a millisecond stamp.
fn oldest_first(left: (Option<f64>, &OsStr), right: (Option<f64>, &OsStr)) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (left.0, right.0) {
        (Some(left_at), Some(right_at)) => left_at
            .partial_cmp(&right_at)
            .unwrap_or(Ordering::Equal)
            .then_with(|| left.1.cmp(right.1)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => left.1.cmp(right.1),
    }
}

/// A lower bound when an entry cannot be safely inspected.
#[derive(Default)]
struct MeasuredSize {
    bytes: u64,
    unknown: bool,
}

fn measure_entry(
    dir: &File,
    name: &OsStr,
    visited: &mut HashSet<(u64, u64)>,
    depth: usize,
) -> MeasuredSize {
    let mut result = MeasuredSize::default();
    let Ok(handle) = openat(dir, name, libc::O_PATH) else {
        result.unknown = true;
        return result;
    };
    let Ok(metadata) = handle.metadata() else {
        result.unknown = true;
        return result;
    };
    if metadata.is_file() {
        result.bytes = metadata.len();
    } else if metadata.is_dir() {
        if depth >= 128 || !visited.insert((metadata.dev(), metadata.ino())) {
            result.unknown = true;
            return result;
        }
        let Ok(child) = open_dir(dir, name) else {
            result.unknown = true;
            return result;
        };
        // Reject a directory replaced between the no-follow metadata and open.
        if !child
            .metadata()
            .is_ok_and(|m| m.dev() == metadata.dev() && m.ino() == metadata.ino())
        {
            result.unknown = true;
            return result;
        }
        match entries(&child) {
            Ok(names) => {
                for name in names {
                    let part = measure_entry(&child, &name, visited, depth + 1);
                    match result.bytes.checked_add(part.bytes) {
                        Some(bytes) => result.bytes = bytes,
                        None => {
                            result.bytes = u64::MAX;
                            result.unknown = true;
                        }
                    }
                    result.unknown |= part.unknown;
                }
            }
            Err(_) => result.unknown = true,
        }
    } else {
        // Do not follow links or estimate the size of special files.
        result.unknown = true;
    }
    result
}

pub(super) struct Output {
    dir: File,
}
impl Output {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let mut dir = File::open(if path.is_absolute() { "/" } else { "." })?;
        trusted_parent(&dir)?;
        for component in path.components() {
            let name = match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                _ => bail!("parent components are not allowed in incident output"),
            };
            match open_dir(&dir, name) {
                Ok(next) => dir = next,
                Err(e)
                    if e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
                {
                    match mkdirat(&dir, name) {
                        Ok(()) => (),
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                        Err(e) => return Err(e.into()),
                    }
                    dir = open_dir(&dir, name)?;
                }
                Err(e) => return Err(e).context("open incident output without following links"),
            }
            trusted_parent(&dir)?;
        }
        trusted(&dir)?;
        Ok(Self { dir })
    }
    pub(super) fn create(&self, stamp: &str) -> Result<Bundle> {
        for suffix in 1..=1000 {
            let name = bundle_name(stamp, suffix);
            match mkdirat(&self.dir, OsStr::new(&name)) {
                Ok(()) => {
                    let dir = open_dir(&self.dir, OsStr::new(&name))?;
                    trusted(&dir)?;
                    let bundle = Bundle { dir, name };
                    bundle.write(MARKER, MARKER_CONTENT)?;
                    return Ok(bundle);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        bail!("too many incidents within one second")
    }
    // Size accounting is independent of deletion eligibility. Inaccessible
    // entries and links leave the total as a lower bound, never as zero.
    pub(super) fn rotate(
        &self,
        max: u64,
        max_count: Option<usize>,
        current: &str,
    ) -> Result<Rotation> {
        self.rotate_with(max, max_count, current, |_| {}, |name| self.remove(name))
    }
    fn rotate_with(
        &self,
        max: u64,
        max_count: Option<usize>,
        current: &str,
        mut before_remove: impl FnMut(&OsStr),
        mut remove: impl FnMut(&OsStr) -> Result<()>,
    ) -> Result<Rotation> {
        let mut names = entries(&self.dir)?;
        names.sort();
        let mut bundles = Vec::new();
        let mut unknown = false;
        let mut total = 0u64;
        let mut visited = HashSet::new();
        for name in names {
            let measured = measure_entry(&self.dir, &name, &mut visited, 0);
            total = total
                .checked_add(measured.bytes)
                .context("incident size overflow")?;
            unknown |= measured.unknown;
            if let Ok(Some(size)) = self.inspect(&name) {
                let recorded = self.recorded_at_unix_s(&name);
                bundles.push((name, size, recorded));
            }
        }
        // Oldest first by recorded wall clock, then by name. The wall clock
        // places bundles from different runs in time even when a
        // `--restore false` run restarts the elapsed timeline in the name;
        // the name breaks ties inside one second and orders legacy bundles.
        // Both caps remove from the same end, so the newest incident and the
        // window leading to it are the last to go.
        bundles.sort_by(|left, right| oldest_first((left.2, &left.0), (right.2, &right.0)));
        let mut alive = vec![true; bundles.len()];
        let mut removed_by_count = 0usize;
        if let Some(max_count) = max_count {
            let mut excess = bundles.len().saturating_sub(max_count);
            for (index, (name, size, _)) in bundles.iter().enumerate() {
                if excess == 0 {
                    break;
                }
                if name == OsStr::new(current) {
                    continue;
                }
                before_remove(name);
                if let Err(error) = remove(name) {
                    eprintln!("warning: failed to remove incident {:?}: {error:#}", name);
                    unknown = true;
                    continue;
                }
                total = total.saturating_sub(*size);
                alive[index] = false;
                removed_by_count += 1;
                excess -= 1;
            }
        }
        let mut removed_by_bytes = 0usize;
        for (index, (name, size, _)) in bundles.iter().enumerate() {
            if !alive[index] {
                continue;
            }
            if total <= max {
                break;
            }
            if name == OsStr::new(current) {
                continue;
            }
            before_remove(name);
            if let Err(error) = remove(name) {
                eprintln!("warning: failed to remove incident {:?}: {error:#}", name);
                unknown = true;
                continue;
            }
            total = total.saturating_sub(*size);
            alive[index] = false;
            removed_by_bytes += 1;
        }
        Ok(Rotation {
            total,
            unknown,
            removed_by_count,
            removed_by_bytes,
            kept: alive.iter().filter(|alive| **alive).count(),
        })
    }
    fn recorded_at_unix_s(&self, name: &OsStr) -> Option<f64> {
        let dir = open_dir(&self.dir, name).ok()?;
        recorded_at_unix_s(&dir)
    }
    fn inspect(&self, name: &OsStr) -> Result<Option<u64>> {
        let Some(name_str) = name.to_str() else {
            return Ok(None);
        };
        if !valid_bundle_name(name_str) {
            return Ok(None);
        }
        let dir = open_dir(&self.dir, name)?;
        trusted(&dir)?;
        let mut marker = false;
        let mut total = 0u64;
        for name in entries(&dir)? {
            let Some(s) = name.to_str() else {
                return Ok(None);
            };
            if !is_bundle_file(s) {
                return Ok(None);
            }
            let file = openat(&dir, &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
            let m = file.metadata()?;
            if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
                return Ok(None);
            }
            total = total
                .checked_add(m.len())
                .context("incident size overflow")?;
            if s == MARKER {
                let mut contents = String::new();
                file.take(128).read_to_string(&mut contents)?;
                marker = contents == MARKER_CONTENT;
            }
        }
        Ok(marker.then_some(total))
    }
    fn remove(&self, name: &OsStr) -> Result<()> {
        if self.inspect(name)?.is_none() {
            bail!("bundle changed before deletion");
        }
        let dir = open_dir(&self.dir, name)?;
        trusted(&dir)?;
        // Never recurse. If an unexpected entry is added, rmdir fails closed.
        for name in entries(&dir)? {
            let Some(s) = name.to_str() else {
                bail!("unknown bundle entry")
            };
            if !is_bundle_file(s) {
                bail!("unknown bundle entry");
            }
            let file = openat(&dir, &name, libc::O_RDONLY | libc::O_NONBLOCK)?;
            let m = file.metadata()?;
            if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
                bail!("untrusted bundle entry");
            }
            unlinkat(&dir, &name, 0)?;
        }
        unlinkat(&self.dir, name, libc::AT_REMOVEDIR)
    }
    pub(super) fn read_latest(&self, max_bytes: u64) -> Result<Option<String>> {
        let mut candidates = Vec::new();
        for name in entries(&self.dir)? {
            let Ok(dir) = open_dir(&self.dir, &name) else {
                continue;
            };
            if trusted(&dir).is_err() {
                continue;
            }
            if openat(
                &dir,
                OsStr::new(COMPLETE),
                libc::O_RDONLY | libc::O_NONBLOCK,
            )
            .and_then(|f| {
                if f.metadata()?.is_file() {
                    Ok(f)
                } else {
                    bail!("not a regular file")
                }
            })
            .is_err()
            {
                continue;
            }
            let recorded = recorded_at_unix_s(&dir);
            candidates.push((name, recorded));
        }
        // Newest first by recorded wall clock, then name, so a bundle from a
        // `--restore false` run is not hidden behind an older elapsed stamp.
        candidates.sort_by(|left, right| oldest_first((left.1, &left.0), (right.1, &right.0)));
        for (name, _) in candidates.into_iter().rev() {
            let Ok(dir) = open_dir(&self.dir, &name) else {
                continue;
            };
            if trusted(&dir).is_err() {
                continue;
            }
            let Ok(file) = openat(
                &dir,
                OsStr::new(INTERVALS),
                libc::O_RDONLY | libc::O_NONBLOCK,
            ) else {
                continue;
            };
            if !file.metadata()?.is_file() {
                continue;
            }
            let mut text = String::new();
            file.take(max_bytes.saturating_add(1))
                .read_to_string(&mut text)?;
            if text.len() as u64 > max_bytes {
                anyhow::bail!("restored interval history exceeds {max_bytes} bytes");
            }
            return Ok(Some(text));
        }
        Ok(None)
    }
}
pub(super) struct Rotation {
    pub total: u64,
    pub unknown: bool,
    // The counts are what the rotation tests assert on; the daemon acts on
    // the result and logs only the warnings, so they are not read in a
    // non-test build.
    /// Bundles removed because the directory held more than the count cap.
    #[cfg_attr(not(test), allow(dead_code))]
    pub removed_by_count: usize,
    /// Bundles removed because the directory was over the byte cap.
    #[cfg_attr(not(test), allow(dead_code))]
    pub removed_by_bytes: usize,
    /// Bundles the directory still holds after rotation.
    #[cfg_attr(not(test), allow(dead_code))]
    pub kept: usize,
}
pub(super) struct Bundle {
    dir: File,
    name: String,
}
impl Bundle {
    pub(super) fn name(&self) -> &str {
        &self.name
    }
    pub(super) fn write_documents(
        &self,
        manifest: &ManifestV2<'_>,
        intervals: Vec<Value>,
        slow_samples: &Value,
        diagnosis: &Value,
        summary: &str,
    ) -> Result<()> {
        self.json(MANIFEST, &manifest.to_value()?)?;
        self.json(INTERVALS, &Value::Array(intervals))?;
        self.json(SLOW_SAMPLES, slow_samples)?;
        self.json(DIAGNOSIS, diagnosis)?;
        self.write(SUMMARY, summary)?;
        // Readers use the presence of this file as the completion signal.
        self.json(COMPLETE, &serde_json::to_value(CompleteV2::DOCUMENT)?)
    }

    fn write(&self, name: &str, text: &str) -> Result<()> {
        let mut file = openat(
            &self.dir,
            OsStr::new(name),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        file.write_all(text.as_bytes())?;
        Ok(())
    }
    fn json(&self, name: &str, value: &Value) -> Result<()> {
        self.write(name, &serde_json::to_string_pretty(value)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "fast-storage-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn output_rejects_shared_directories_and_symlink_components() {
        let t = Temp::new();
        let shared = t.0.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Output::open(&shared).is_err());
        assert!(Output::open(&shared.join("new")).is_err());
        assert!(!shared.join("new").exists());
        symlink(&shared, t.0.join("link")).unwrap();
        assert!(Output::open(&t.0.join("link/new")).is_err());
        assert!(!shared.join("new").exists());
    }

    #[test]
    fn ownership_must_match_effective_user() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        let owner = output.dir.metadata().unwrap().uid();
        assert!(trusted_for(&output.dir, owner).is_ok());
        assert!(trusted_for(&output.dir, owner.wrapping_add(1)).is_err());
    }

    #[test]
    fn sudo_style_user_owned_cwd_is_not_a_trusted_root_ancestor() {
        let t = Temp::new();
        let cwd = File::open(&t.0).unwrap();
        let owner = cwd.metadata().unwrap().uid();
        if owner != 0 {
            assert!(trusted_parent_for(&cwd, 0).is_err());
            assert!(trusted_parent_for(&cwd, owner).is_ok());
        }
    }

    #[test]
    fn creation_never_overwrites_existing_bundle_files() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        let bundle = output.create("000000001000s").unwrap();
        bundle.write("summary.txt", "first").unwrap();
        assert!(bundle.write("summary.txt", "second").is_err());
        assert_eq!(
            fs::read_to_string(t.0.join(bundle.name()).join("summary.txt")).unwrap(),
            "first"
        );
    }

    #[test]
    fn pinned_bundle_does_not_follow_replacement_symlink() {
        let t = Temp::new();
        let outside = Temp::new();
        let output = Output::open(&t.0).unwrap();
        let bundle = output.create("000000001000s").unwrap();
        fs::write(outside.0.join("summary.txt"), "keep").unwrap();
        fs::rename(t.0.join(bundle.name()), t.0.join("moved")).unwrap();
        symlink(&outside.0, t.0.join(bundle.name())).unwrap();
        bundle.write("summary.txt", "incident").unwrap();
        assert_eq!(
            fs::read_to_string(outside.0.join("summary.txt")).unwrap(),
            "keep"
        );
        assert_eq!(
            fs::read_to_string(t.0.join("moved/summary.txt")).unwrap(),
            "incident"
        );
    }

    #[test]
    fn rotation_preserves_unrecognized_nested_legacy_and_symlink_data() {
        let t = Temp::new();
        let outside = Temp::new();
        fs::write(outside.0.join("data"), "keep").unwrap();
        let output = Output::open(&t.0).unwrap();
        let partial = output.create("000000001000s").unwrap();
        partial.write("manifest.json", "partial").unwrap();
        let legacy = t.0.join("incident-000000002000s");
        fs::create_dir(&legacy).unwrap();
        fs::write(legacy.join("complete.json"), "{}").unwrap();
        let nested = output.create("000000003000s").unwrap();
        fs::create_dir(t.0.join(nested.name()).join("user-data")).unwrap();
        fs::write(t.0.join(nested.name()).join("user-data/file"), "keep").unwrap();
        symlink(&outside.0, t.0.join("incident-000000004000s")).unwrap();
        let link = output.create("000000005000s").unwrap();
        symlink(
            outside.0.join("data"),
            t.0.join(link.name()).join("summary.txt"),
        )
        .unwrap();
        let result = output.rotate(0, None, "current").unwrap();
        assert!(result.unknown);
        assert!(!t.0.join(partial.name()).exists());
        assert!(legacy.exists() && t.0.join(nested.name()).join("user-data/file").exists());
        assert!(t.0.join(link.name()).exists() && outside.0.join("data").exists());
    }

    #[test]
    fn rotation_counts_legacy_and_user_files_without_deleting_them() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        let legacy = t.0.join("incident-000000000500s");
        fs::create_dir(&legacy).unwrap();
        fs::set_permissions(&legacy, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(legacy.join("complete.json"), "{}").unwrap();
        fs::write(legacy.join("intervals.json"), "[]").unwrap();
        fs::write(legacy.join("old-data"), vec![7; 100]).unwrap();
        let unrelated = t.0.join("notes");
        fs::create_dir(&unrelated).unwrap();
        fs::write(unrelated.join("data"), vec![1; 80]).unwrap();
        let old = output.create("000000001000s").unwrap();
        old.write("summary.txt", &"x".repeat(50)).unwrap();
        let current = output.create("000000002000s").unwrap();
        current.write("summary.txt", &"y".repeat(20)).unwrap();
        assert_eq!(output.read_latest(1024).unwrap(), Some("[]".to_string()));
        let old_size = output.inspect(OsStr::new(old.name())).unwrap().unwrap();
        let current_size = output.inspect(OsStr::new(current.name())).unwrap().unwrap();
        let retained = 104 + 80 + current_size;
        let result = output.rotate(retained, None, current.name()).unwrap();
        assert!(!result.unknown);
        assert_eq!(result.total, retained);
        assert!(old_size > 0 && !t.0.join(old.name()).exists());
        assert!(legacy.join("old-data").exists());
        assert!(unrelated.join("data").exists());
        assert!(t.0.join(current.name()).exists());
    }

    #[test]
    fn rotation_counts_unreadable_regular_files_without_opening_contents() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        let file = t.0.join("private-user-data");
        fs::write(&file, vec![0; 512]).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        let old = output.create("000000001000s").unwrap();
        let current = output.create("000000002000s").unwrap();
        let state = output
            .rotate(512 + MARKER_CONTENT.len() as u64, None, current.name())
            .unwrap();
        assert!(!state.unknown);
        assert_eq!(state.total, 512 + MARKER_CONTENT.len() as u64);
        assert!(!t.0.join(old.name()).exists());
        assert!(file.exists());
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn rotation_reports_known_overage_when_only_preserved_data_remains() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        fs::write(t.0.join("user-file"), vec![1; 1024]).unwrap();
        let current = output.create("000000002000s").unwrap();
        let state = output.rotate(10, None, current.name()).unwrap();
        assert!(!state.unknown);
        assert!(state.total >= 1024);
        assert!(t.0.join("user-file").exists());
        assert!(t.0.join(current.name()).exists());
    }

    #[test]
    fn rotation_rechecks_after_concurrent_insertion() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        let bundle = output.create("000000001000s").unwrap();
        bundle.write("summary.txt", "keep").unwrap();
        let result = output
            .rotate_with(
                0,
                None,
                "current",
                |name| {
                    fs::write(t.0.join(name).join("user-file"), "keep").unwrap();
                },
                |name| output.remove(name),
            )
            .unwrap();
        assert!(result.unknown && result.total > 0);
        assert_eq!(
            fs::read_to_string(t.0.join(bundle.name()).join("user-file")).unwrap(),
            "keep"
        );
        assert!(t.0.join(bundle.name()).join("summary.txt").exists());
    }

    #[test]
    fn count_cap_removes_the_oldest_bundles_and_keeps_the_newest() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        for stamp in [
            "000000001000",
            "000000002000",
            "000000003000",
            "000000004000",
        ] {
            output.create(&format!("{stamp}s")).unwrap();
        }
        let state = output
            .rotate(u64::MAX, Some(2), "incident-000000004000s")
            .unwrap();
        assert_eq!(state.removed_by_count, 2);
        assert_eq!(state.removed_by_bytes, 0);
        assert_eq!(state.kept, 2);
        assert!(!t.0.join("incident-000000001000s").exists());
        assert!(!t.0.join("incident-000000002000s").exists());
        assert!(t.0.join("incident-000000003000s").exists());
        assert!(t.0.join("incident-000000004000s").exists());
    }

    #[test]
    fn count_cap_never_removes_the_current_bundle() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        for stamp in ["000000001000", "000000002000", "000000003000"] {
            output.create(&format!("{stamp}s")).unwrap();
        }
        // The current bundle is the oldest here, which is what a long
        // collection with many later triggers would look like.
        let state = output
            .rotate(u64::MAX, Some(1), "incident-000000001000s")
            .unwrap();
        assert_eq!(state.removed_by_count, 2);
        assert!(t.0.join("incident-000000001000s").exists());
        assert!(!t.0.join("incident-000000002000s").exists());
    }

    #[test]
    fn byte_and_count_caps_apply_together() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        for stamp in ["000000001000", "000000002000", "000000003000"] {
            output.create(&format!("{stamp}s")).unwrap();
        }
        let state = output.rotate(0, Some(3), "incident-000000003000s").unwrap();
        assert_eq!(state.removed_by_count, 0);
        assert_eq!(state.removed_by_bytes, 2);
        assert_eq!(state.kept, 1);
        assert!(t.0.join("incident-000000003000s").exists());
    }

    fn complete_bundle(
        output: &Output,
        stamp: &str,
        recorded_at_unix_s: Option<f64>,
        intervals: &str,
    ) -> String {
        let bundle = output.create(stamp).unwrap();
        bundle.write(COMPLETE, "{}").unwrap();
        bundle.write(INTERVALS, intervals).unwrap();
        if let Some(recorded) = recorded_at_unix_s {
            bundle
                .write(
                    MANIFEST,
                    &serde_json::json!({ "recorded_at_unix_s": recorded }).to_string(),
                )
                .unwrap();
        }
        bundle.name().to_string()
    }

    #[test]
    fn restore_and_rotation_order_by_recorded_wall_clock_over_elapsed_names() {
        // Two v0.4-era bundles named by elapsed timelines: the later run
        // restarted at 10s, so its name sorts before the 1000s bundle even
        // though its manifest says it was recorded later.
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        let old = complete_bundle(&output, "000000001000s", Some(1_000.0), r#"["old"]"#);
        let new = complete_bundle(&output, "000000000010s", Some(2_000.0), r#"["new"]"#);

        assert_eq!(
            output.read_latest(1024).unwrap(),
            Some(r#"["new"]"#.to_string()),
            "restore must pick the bundle with the latest wall clock"
        );
        let state = output.rotate(u64::MAX, Some(1), &new).unwrap();
        assert_eq!(state.removed_by_count, 1);
        assert!(
            !t.0.join(&old).exists(),
            "the older wall clock is removed first"
        );
        assert!(t.0.join(&new).exists());
    }

    #[test]
    fn restore_breaks_a_wall_clock_tie_by_name_and_falls_back_without_one() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        complete_bundle(&output, "000000000010s", Some(2_000.0), r#"["older"]"#);
        complete_bundle(&output, "1766000000001s", Some(2_000.0), r#"["newer"]"#);
        assert_eq!(
            output.read_latest(1024).unwrap(),
            Some(r#"["newer"]"#.to_string()),
            "the wall-clock name breaks a same-second tie"
        );

        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        complete_bundle(&output, "000000001000s", None, r#"["old"]"#);
        complete_bundle(&output, "000000002000s", None, r#"["new"]"#);
        assert_eq!(
            output.read_latest(1024).unwrap(),
            Some(r#"["new"]"#.to_string()),
            "bundles without a wall clock keep the name order"
        );
    }

    #[test]
    fn rotation_failure_and_unreadable_unrelated_data_leave_cap_unknown() {
        let t = Temp::new();
        let output = Output::open(&t.0).unwrap();
        let bundle = output.create("000000001000s").unwrap();
        let unrelated = t.0.join("unrelated");
        fs::create_dir(&unrelated).unwrap();
        fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o000)).unwrap();
        let result = output
            .rotate_with(
                0,
                None,
                "current",
                |_| {},
                |_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()),
            )
            .unwrap();
        assert!(result.unknown && result.total > 0);
        assert!(t.0.join(bundle.name()).exists());
        fs::set_permissions(unrelated, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
