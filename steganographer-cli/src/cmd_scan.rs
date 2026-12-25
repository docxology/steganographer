//! `steganographer scan` — bounded forensic scan of files and directories.
//!
//! Runs the structural detectors in [`steganographer_core::forensics`] plus the
//! statistical detectors in [`steganographer_core::steganalysis`] over one file
//! or a directory tree, and emits deterministic machine-readable findings.

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use std::io::Read;
use std::path::Path;

use serde::Serialize;
use steganographer_core::config::ProfileConfig;
use steganographer_core::forensics;

/// One scanned file's forensic verdict.
#[derive(Debug, Serialize)]
struct ScanFinding {
    file: String,
    size: usize,
    /// `true` when only the first `max_bytes` bytes were examined.
    truncated: bool,
    detected: bool,
    container_detected: bool,
    incomplete: bool,
    incomplete_reasons: Vec<String>,
    entropy: f64,
    file_family: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    embedded_magic: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    magic_offsets: Vec<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    text_findings: Vec<TextFindingReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    container_findings: Vec<ContainerFindingReport>,
    statistical_detected: bool,
}

/// Aggregate totals for the run.
#[derive(Debug, Serialize)]
struct ScanSummary {
    files_scanned: usize,
    findings: usize,
    errors: usize,
}

impl ScanFinding {
    fn from_scan(
        path: &Path,
        size: usize,
        truncated: bool,
        scan: forensics::ForensicScan,
        detectors: &ScanDetectors,
    ) -> Self {
        let magic_offsets = if detectors.magic {
            scan.magic_matches.iter().map(|m| m.offset).collect()
        } else {
            Vec::new()
        };
        let embedded_magic = if detectors.magic {
            scan.embedded_magic.map(|m| m.as_str().to_string())
        } else {
            None
        };
        let text_findings: Vec<TextFindingReport> = scan
            .text_findings
            .iter()
            .filter(|finding| detectors.allows_text(finding.detector_id))
            .map(TextFindingReport::from_finding)
            .collect();
        let container_findings: Vec<ContainerFindingReport> = scan
            .container_findings
            .iter()
            .map(|finding| ContainerFindingReport {
                path: finding.path.to_string(),
                family: finding.family.to_string(),
                detail: finding.detail.to_string(),
            })
            .collect();
        let statistical_detected = scan.statistical.detected && detectors.statistical;
        // The profile's detector set filters which findings are reported;
        // detection and the exit-4 policy follow the filtered report.
        // Container observations alone never imply concealment.
        // Verdict follows the core content-derived verdict (magic, text,
        // container concealment); statistical results are observations and
        // never trigger the exit-4 threshold by themselves.
        let detected =
            embedded_magic.is_some() || !text_findings.is_empty() || scan.container_detected;
        ScanFinding {
            file: path.display().to_string(),
            size,
            truncated,
            detected,
            container_detected: scan.container_detected,
            incomplete: truncated || scan.incomplete,
            incomplete_reasons: {
                let mut reasons = scan.incomplete_reasons;
                if truncated {
                    reasons.push("max_bytes".to_string());
                }
                reasons
            },
            entropy: scan.entropy,
            file_family: scan.file_family.as_str().to_string(),
            embedded_magic,
            magic_offsets,
            text_findings,
            container_findings,
            statistical_detected,
        }
    }
}

/// One FOR-005 unicode/text detector's evidence, serialized into scan
/// findings. Offsets are character offsets into the scanned text, matching
/// the core detector contract.
#[derive(Debug, Serialize)]
struct TextFindingReport {
    detector_id: &'static str,
    offsets: Vec<usize>,
    detail: String,
}

impl TextFindingReport {
    fn from_finding(finding: &steganographer_core::unicode_text::TextFinding) -> Self {
        TextFindingReport {
            detector_id: finding.detector_id,
            offsets: finding.offsets.clone(),
            detail: finding.detail.clone(),
        }
    }
}

/// One container-level forensic finding, mapped from the core
/// `forensics::ContainerFinding` contract (`path`, `family`, `detail`).
#[derive(Debug, Serialize)]
struct ContainerFindingReport {
    path: String,
    family: String,
    detail: String,
}

/// Active scan detector selection: which findings a scan reports. Derived
/// from an optional config profile's `scan.detectors` set; the default
/// reports every detector.
#[derive(Debug, Clone)]
struct ScanDetectors {
    /// Report statistical detector results (`statistical`).
    statistical: bool,
    /// Report embedded-magic probes (`magic`).
    magic: bool,
    /// Text detector IDs to report; `None` reports every FOR-005 detector.
    text: Option<Vec<String>>,
}

impl ScanDetectors {
    /// Every detector enabled.
    fn all() -> Self {
        ScanDetectors {
            statistical: true,
            magic: true,
            text: None,
        }
    }

    /// Build the selection from a profile's `scan.detectors` set. The config
    /// layer validates IDs against `SCAN_DETECTORS`; IDs outside the two
    /// scanner groups select text detectors.
    fn from_profile(profile: &ProfileConfig) -> Self {
        let mut detectors = ScanDetectors::all();
        if let Some(scan) = &profile.scan {
            if let Some(selected) = &scan.detectors {
                detectors.statistical = selected.iter().any(|id| id == "statistical");
                detectors.magic = selected.iter().any(|id| id == "magic");
                detectors.text = Some(
                    selected
                        .iter()
                        .filter(|id| id.as_str() != "statistical" && id.as_str() != "magic")
                        .cloned()
                        .collect(),
                );
            }
        }
        detectors
    }

    /// Whether a text finding with this detector ID is reported.
    fn allows_text(&self, detector_id: &str) -> bool {
        self.text
            .as_ref()
            .is_none_or(|ids| ids.iter().any(|id| id == detector_id))
    }
}

/// Read at most `max_bytes` from a file, reporting the true size and whether
/// the buffer was truncated.
pub(crate) fn read_bounded(
    file: std::fs::File,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, usize, bool)> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "scan input is not a regular file",
        ));
    }
    let total = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    let mut reader = file.take(max_bytes as u64);
    let mut data = Vec::with_capacity(max_bytes.min(total));
    reader.read_to_end(&mut data)?;
    let truncated = total > data.len();
    Ok((data, total, truncated))
}

// Open relative to a pinned directory. Nonblocking open prevents a raced FIFO
// from hanging before the descriptor's regular-file check.
fn open_scan_file(dir: &Dir, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(Path::new(name), &options)?.into_std();
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "scan input is not a regular file",
        ));
    }
    Ok(file)
}

fn scan_one(
    path: &Path,
    file: std::fs::File,
    max_bytes: usize,
    detectors: &ScanDetectors,
) -> anyhow::Result<ScanFinding> {
    let (data, size, truncated) = read_bounded(file, max_bytes)?;
    let scan = forensics::scan_bytes(&data);
    Ok(ScanFinding::from_scan(
        path, size, truncated, scan, detectors,
    ))
}

#[allow(clippy::too_many_arguments)] // internal CLI orchestration entry
/// Bounded, non-following directory walk.
fn walk(
    dir: &Path,
    directory: &Dir,
    depth: u32,
    max_depth: u32,
    max_files: usize,
    max_bytes: usize,
    detectors: &ScanDetectors,
    files_scanned: &mut usize,
    findings: &mut Vec<ScanFinding>,
    errors: &mut Vec<String>,
    incomplete_reasons: &mut Vec<String>,
) {
    if depth > max_depth {
        if !incomplete_reasons
            .iter()
            .any(|reason| reason == "max_depth")
        {
            incomplete_reasons.push("max_depth".to_string());
        }
        return;
    }
    let entries = match directory.entries() {
        Ok(entries) => entries,
        Err(error) => {
            errors.push(format!("{}: {error}", dir.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                errors.push(format!("{}: {error}", dir.display()));
                continue;
            }
        };
        let name = entry.file_name();
        let path = dir.join(&name);
        // Discovery metadata is only a hint; every subsequent open is
        // descriptor-relative and refuses a replaced final symlink.
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        if file_type.is_dir() {
            if depth >= max_depth {
                if !incomplete_reasons
                    .iter()
                    .any(|reason| reason == "max_depth")
                {
                    incomplete_reasons.push("max_depth".to_string());
                }
                continue;
            }
            let child = match directory.open_dir_nofollow(&name) {
                Ok(child) => child,
                Err(error) => {
                    errors.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            walk(
                &path,
                &child,
                depth + 1,
                max_depth,
                max_files,
                max_bytes,
                detectors,
                files_scanned,
                findings,
                errors,
                incomplete_reasons,
            );
        } else if file_type.is_file() {
            if *files_scanned >= max_files {
                if !incomplete_reasons
                    .iter()
                    .any(|reason| reason == "max_files")
                {
                    incomplete_reasons.push("max_files".to_string());
                }
                return;
            }
            *files_scanned += 1;
            match open_scan_file(directory, &name)
                .map_err(anyhow::Error::from)
                .and_then(|file| scan_one(&path, file, max_bytes, detectors))
            {
                Ok(finding) => findings.push(finding),
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        }
    }
}

/// Whether `path` is a symlink (`symlink_metadata` does not follow links).
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
}

/// Enforce the scan symlink policy: the top-level input is rejected when it
/// is a symlink, keeping the top level consistent with the documented
/// "symlinks are never followed" directory recursion, unless
/// `follow_input_symlink` is set.
pub fn check_input_symlink(path: &Path, follow_input_symlink: bool) -> Result<(), String> {
    if !follow_input_symlink && is_symlink(path) {
        return Err(format!(
            "'{}' is a symlink; symlinks are never followed by scan \
             (pass --follow-input-symlink to scan the link target anyway)",
            path.display()
        ));
    }
    Ok(())
}

/// Run the scan and return the process exit code per the finalized table:
/// `0` clean, `4` findings meet the caller-selected failure threshold,
/// `5` incomplete due to resource limits, `6` traversal or read errors.
/// Actual findings retain exit `4`, including incomplete/error runs.
///
/// Errors during the scan are collected into the report and do not abort
/// the run; only argument/usage errors return `Err`. A symlinked input is
/// rejected unless `follow_input_symlink` is set. `profile` (resolved from
/// the config's `[profiles]` table by the caller) selects the reported
/// detector set.
pub fn run(
    input: &str,
    max_depth: u32,
    max_files: usize,
    max_bytes: usize,
    format: &str,
    follow_input_symlink: bool,
    profile: Option<&ProfileConfig>,
) -> anyhow::Result<i32> {
    if format == "json" || format == "jsonl" {
        crate::envelope::activate_json_mode("scan");
    }
    anyhow::ensure!(max_files > 0, "max-files must be greater than zero");
    anyhow::ensure!(max_bytes > 0, "max-bytes must be greater than zero");
    anyhow::ensure!(
        matches!(format, "plain" | "json" | "jsonl"),
        "unsupported scan format '{format}'"
    );
    let path = Path::new(input);
    check_input_symlink(path, follow_input_symlink).map_err(anyhow::Error::msg)?;
    let input_error = |error: std::io::Error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            anyhow::Error::new(error).context(crate::envelope::UsageError(format!(
                "cannot access '{input}': input path not found"
            )))
        } else {
            anyhow::Error::new(error).context(format!("cannot access '{input}'"))
        }
    };
    let resolved = if follow_input_symlink {
        std::fs::canonicalize(path).map_err(input_error)?
    } else {
        path.to_path_buf()
    };
    let (parent, name) = match resolved.file_name() {
        Some(name) => (
            resolved
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new(".")),
            name,
        ),
        None => (resolved.as_path(), std::ffi::OsStr::new(".")),
    };
    let directory =
        Dir::open_ambient_dir(parent, cap_std::ambient_authority()).map_err(input_error)?;
    let metadata = directory
        .symlink_metadata(Path::new(name))
        .map_err(input_error)?;

    let detectors = profile
        .map(ScanDetectors::from_profile)
        .unwrap_or_else(ScanDetectors::all);

    // Every scanned file is recorded (not only detections): the JSONL
    // contract is one record per file, and truncation of a clean file makes
    // the whole run inconclusive (exit 5).
    let mut findings: Vec<ScanFinding> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut files_scanned = 0usize;
    let mut incomplete_reasons = Vec::new();

    if metadata.is_file() {
        files_scanned = 1;
        match open_scan_file(&directory, name)
            .map_err(anyhow::Error::from)
            .and_then(|file| scan_one(path, file, max_bytes, &detectors))
        {
            Ok(finding) => findings.push(finding),
            Err(error) => errors.push(format!("{input}: {error}")),
        }
    } else if metadata.is_dir() {
        let root = directory.open_dir_nofollow(Path::new(name))?;
        walk(
            path,
            &root,
            0,
            max_depth,
            max_files,
            max_bytes,
            &detectors,
            &mut files_scanned,
            &mut findings,
            &mut errors,
            &mut incomplete_reasons,
        );
    } else {
        anyhow::bail!("'{input}' is not a regular file or directory");
    }

    for finding in &findings {
        for reason in &finding.incomplete_reasons {
            if !incomplete_reasons.contains(reason) {
                incomplete_reasons.push(reason.clone());
            }
        }
    }
    let any_incomplete =
        !incomplete_reasons.is_empty() || findings.iter().any(|finding| finding.incomplete);
    emit(
        format,
        &findings,
        &errors,
        files_scanned,
        &incomplete_reasons,
    )?;
    let any_detected = findings.iter().any(|finding| finding.detected);
    Ok(if any_detected {
        4
    } else if !errors.is_empty() {
        6
    } else if any_incomplete {
        5
    } else {
        0
    })
}

/// Minimal per-file JSONL record: the scan result wrapped with the schema
/// identifier and the record's status. `success` = fully scanned,
/// `partial` = truncated by the byte budget (inconclusive), `error` = the
/// file could not be scanned.
#[derive(serde::Serialize)]
struct JsonlRecord<'a> {
    schema: &'static str,
    status: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<crate::envelope::EnvelopeError>,
}

fn emit(
    format: &str,
    findings: &[ScanFinding],
    errors: &[String],
    files_scanned: usize,
    incomplete_reasons: &[String],
) -> anyhow::Result<()> {
    let detected: Vec<&ScanFinding> = findings.iter().filter(|f| f.detected).collect();
    let incomplete =
        !incomplete_reasons.is_empty() || findings.iter().any(|finding| finding.incomplete);
    let summary = ScanSummary {
        files_scanned,
        findings: detected.len(),
        errors: errors.len(),
    };
    let scan_error = |message: &String| crate::envelope::EnvelopeError {
        code: crate::envelope::SCAN_ERROR.to_string(),
        message: message.clone(),
    };
    match format {
        "jsonl" => {
            // One record per scanned file (including clean and truncated
            // ones), then the final summary envelope on the last line.
            for finding in findings {
                let record = JsonlRecord {
                    schema: crate::envelope::SCHEMA,
                    status: if finding.incomplete {
                        "partial"
                    } else {
                        "success"
                    },
                    result: Some(serde_json::to_value(finding)?),
                    errors: Vec::new(),
                };
                println!("{}", serde_json::to_string(&record)?);
            }
            for error in errors {
                let record = JsonlRecord {
                    schema: crate::envelope::SCHEMA,
                    status: "error",
                    result: None,
                    errors: vec![scan_error(error)],
                };
                println!("{}", serde_json::to_string(&record)?);
            }
            let mut envelope = if incomplete || !errors.is_empty() {
                crate::envelope::partial(
                    "scan",
                    serde_json::json!({"summary": summary, "incomplete": incomplete, "incomplete_reasons": incomplete_reasons}),
                    Vec::new(),
                )
            } else {
                crate::envelope::success(
                    "scan",
                    serde_json::json!({"summary": summary, "incomplete": false, "incomplete_reasons": incomplete_reasons}),
                )
            };
            envelope.errors = errors.iter().map(scan_error).collect();
            if !errors.is_empty() {
                envelope.status = "error";
            }
            println!("{}", serde_json::to_string(&envelope)?);
        }
        "json" => {
            let output = serde_json::json!({
                "findings": detected,
                "summary": summary,
                "errors": errors.iter().map(scan_error).collect::<Vec<_>>(),
                "files": findings,
                "incomplete": incomplete,
                "incomplete_reasons": incomplete_reasons,
            });
            let warnings: Vec<String> = findings
                .iter()
                .filter(|finding| finding.incomplete)
                .map(|finding| {
                    format!(
                        "file '{}' was not completely examined ({})",
                        finding.file,
                        finding.incomplete_reasons.join(", ")
                    )
                })
                .collect();
            let mut envelope = if incomplete || !errors.is_empty() {
                crate::envelope::partial("scan", output, warnings)
            } else {
                crate::envelope::success("scan", output)
            };
            if !errors.is_empty() {
                envelope.status = "error";
                envelope.errors = errors.iter().map(scan_error).collect();
            }
            crate::envelope::print(&envelope);
        }
        _ => {
            for finding in &detected {
                print!(
                    "{} (family={}, entropy={:.2}, statistical_detected={}",
                    finding.file,
                    finding.file_family,
                    finding.entropy,
                    finding.statistical_detected
                );
                if !finding.text_findings.is_empty() {
                    let ids: Vec<&str> = finding
                        .text_findings
                        .iter()
                        .map(|tf| tf.detector_id)
                        .collect();
                    print!(", text_detectors={})", ids.join(", "));
                } else {
                    print!(")");
                }
                println!();
                for container in &finding.container_findings {
                    println!(
                        "  container: {} ({}): {}",
                        container.path, container.family, container.detail
                    );
                }
            }
            for error in errors {
                eprintln!("error: {error}");
            }
            for reason in incomplete_reasons {
                eprintln!("incomplete: {reason}");
            }
            println!(
                "Scanned {} file(s), {} finding(s), {} error(s)",
                summary.files_scanned, summary.findings, summary.errors
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use steganographer_core::config::ScanProfileConfig;
    use steganographer_core::unicode_text::HOMOGLYPH_SUSPECT;

    #[cfg(unix)]
    #[test]
    fn descriptor_pinning_survives_directory_and_file_replacement() {
        use std::ffi::OsStr;
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let tree = root.path().join("tree");
        let moved = root.path().join("moved");
        let outside = root.path().join("outside");
        std::fs::create_dir(&tree).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(tree.join("file"), b"original").unwrap();
        std::fs::write(outside.join("file"), b"outside secret").unwrap();
        let pinned = Dir::open_ambient_dir(&tree, cap_std::ambient_authority()).unwrap();
        let file = open_scan_file(&pinned, OsStr::new("file")).unwrap();
        // Replace the discovered directory path with an off-tree symlink.
        std::fs::rename(&tree, &moved).unwrap();
        symlink(&outside, &tree).unwrap();
        let reopened = open_scan_file(&pinned, OsStr::new("file")).unwrap();
        assert_eq!(read_bounded(reopened, 100).unwrap().0, b"original");
        // Replace the discovered regular entry after opening its descriptor.
        std::fs::remove_file(moved.join("file")).unwrap();
        symlink(outside.join("file"), moved.join("file")).unwrap();
        assert_eq!(read_bounded(file, 100).unwrap().0, b"original");
        assert!(open_scan_file(&pinned, OsStr::new("file")).is_err());
        assert!(pinned.open_dir_nofollow("file").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn raced_fifo_is_rejected_without_waiting_for_a_writer() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("input");
        std::fs::write(&path, b"discovered regular file").unwrap();
        let dir = Dir::open_ambient_dir(root.path(), cap_std::ambient_authority()).unwrap();
        assert!(dir.symlink_metadata("input").unwrap().is_file());
        std::fs::remove_file(&path).unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success());
        assert!(open_scan_file(&dir, std::ffi::OsStr::new("input")).is_err());
    }

    fn profile_with_detectors(ids: &[&str]) -> ProfileConfig {
        ProfileConfig {
            limits: None,
            scan: Some(ScanProfileConfig {
                detectors: Some(ids.iter().map(|id| id.to_string()).collect()),
            }),
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn symlink_input_rejected_unless_follow_flag() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, b"hello").unwrap();
        let link = dir.path().join("link.txt");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &link).unwrap();

        assert!(check_input_symlink(&link, false).is_err());

        // With the override flag the link is accepted, and run() follows the
        // link target (clean file, exit 0).
        assert!(check_input_symlink(&link, true).is_ok());
        let code = run(link.to_str().unwrap(), 8, 100, 1024, "json", true, None).unwrap();
        assert_eq!(code, 0);

        // run() enforces the same policy for direct callers.
        assert!(run(link.to_str().unwrap(), 8, 100, 1024, "plain", false, None).is_err());
    }

    #[test]
    fn regular_input_accepted_without_flag() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain.txt");
        std::fs::write(&file, b"hello").unwrap();
        assert!(check_input_symlink(&file, false).is_ok());
        let code = run(file.to_str().unwrap(), 8, 100, 1024, "json", false, None).unwrap();
        assert_eq!(code, 0);
    }

    #[test]
    fn profile_without_scan_block_reports_everything() {
        let profile = ProfileConfig {
            limits: None,
            scan: None,
        };
        let detectors = ScanDetectors::from_profile(&profile);
        assert!(detectors.statistical);
        assert!(detectors.magic);
        assert!(detectors.text.is_none());
    }

    #[test]
    fn profile_detector_set_filters_reported_findings() {
        // Cyrillic 'а' inside an ASCII word is a homoglyph suspect.
        let scan = forensics::scan_bytes("p\u{0430}ypal".as_bytes());
        assert!(!scan.text_findings.is_empty());

        // No profile: everything reported.
        let full = ScanFinding::from_scan(
            Path::new("f.txt"),
            8,
            false,
            scan.clone(),
            &ScanDetectors::all(),
        );
        assert!(full.detected);
        assert!(!full.text_findings.is_empty());

        // Profile limited to the statistical group: text findings suppressed
        // and detection follows the filtered report.
        let filtered = ScanFinding::from_scan(
            Path::new("f.txt"),
            8,
            false,
            scan.clone(),
            &ScanDetectors::from_profile(&profile_with_detectors(&["statistical"])),
        );
        assert!(filtered.text_findings.is_empty());
        assert!(!filtered.detected);

        // Profile keeping only the homoglyph detector: the finding survives.
        let kept = ScanFinding::from_scan(
            Path::new("f.txt"),
            8,
            false,
            scan,
            &ScanDetectors::from_profile(&profile_with_detectors(&[HOMOGLYPH_SUSPECT])),
        );
        assert!(kept.detected);
        assert_eq!(kept.text_findings.len(), 1);
        assert_eq!(kept.text_findings[0].detector_id, HOMOGLYPH_SUSPECT);
    }
}
