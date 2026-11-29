//! Exporting a stored report, or a portable evidence packet for independent review.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::json;

use crate::render;
use crate::report::Report;
use crate::util;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Markdown,
    Json,
    Packet,
}

pub const REVIEW_INSTRUCTIONS: &str =
    include_str!("../skills/corrobor-audit/references/review-protocol.md");

fn jsonl<T: serde::Serialize>(items: impl Iterator<Item = T>) -> Result<String> {
    let mut out = String::new();
    for item in items {
        out.push_str(&serde_json::to_string(&item)?);
        out.push('\n');
    }
    Ok(out)
}

/// Write `bytes` to `path` without ever writing through a symlink.
///
/// An existing file is replaced only when `force` is set, and then by writing a sibling and
/// renaming it over the old one, so a link that appears in the meantime is replaced rather than
/// followed. Without `force` the file is created exclusively (`O_EXCL`), which also refuses a
/// symlink, dangling or not.
fn write_file(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    use std::io::Write;
    let exists = match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => bail!(
            "{} is a symlink; refusing to write through it. Pick a path that is not a link.",
            path.display()
        ),
        Ok(m) if m.is_dir() => bail!("{} is a directory", path.display()),
        Ok(_) if !force => bail!(
            "{} already exists; pass --force to replace it, or choose another path",
            path.display()
        ),
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e).with_context(|| format!("checking {}", path.display())),
    };
    let create = |p: &Path| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)
            .with_context(|| format!("writing {}", p.display()))
    };
    if !exists {
        return create(path)?
            .write_all(bytes)
            .with_context(|| format!("writing {}", path.display()));
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp = path.with_file_name(format!(".{name}.corrobor-{}", std::process::id()));
    let result = create(&temp)?
        .write_all(bytes)
        .with_context(|| format!("writing {}", temp.display()))
        .and_then(|()| {
            std::fs::rename(&temp, path).with_context(|| format!("replacing {}", path.display()))
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Write an evidence packet: the report, its coverage, and the short redacted excerpts the
/// findings rest on. Full transcripts, datasets and environment variables are never included.
fn packet(report: &Report, dir: &Path, force: bool) -> Result<Vec<PathBuf>> {
    if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!(
            "{} is a symlink; refusing to write a packet through it",
            dir.display()
        );
    }
    if dir.exists() && !force {
        let occupied = dir.is_file() || std::fs::read_dir(dir)?.next().is_some();
        if occupied {
            bail!(
                "{} already exists and is not empty; pass --force to replace the packet files in it",
                dir.display()
            );
        }
    }
    if dir.is_file() {
        bail!("{} is a file, not a directory", dir.display());
    }
    std::fs::create_dir_all(dir.join("evidence"))
        .with_context(|| format!("creating {}", dir.display()))?;
    if std::fs::symlink_metadata(dir.join("evidence")).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!(
            "{} is a symlink; refusing to write through it",
            dir.join("evidence").display()
        );
    }

    let claims: Vec<_> = report
        .findings
        .iter()
        .filter_map(|f| {
            f.claim.as_ref().map(|c| {
                json!({"claim": c, "detector": f.detector, "verdict": f.verdict, "detail": f.detail})
            })
        })
        .collect();
    let said = |kinds: &'static [&'static str]| {
        report
            .excerpts
            .iter()
            .filter(move |e| kinds.contains(&e.kind.as_str()))
    };

    let files: Vec<(&str, Vec<u8>)> = vec![
        ("report.json", serde_json::to_vec_pretty(report)?),
        ("report.md", render::markdown(report).into_bytes()),
        (
            "coverage.json",
            serde_json::to_vec_pretty(&report.coverage)?,
        ),
        ("claims.json", serde_json::to_vec_pretty(&claims)?),
        (
            "evidence/transcript-excerpts.jsonl",
            jsonl(said(&["user_request", "claim"]))?.into_bytes(),
        ),
        (
            "evidence/execution-excerpts.jsonl",
            jsonl(said(&["execution", "change"]))?.into_bytes(),
        ),
        (
            "evidence/selected-diffs.patch",
            report.diffs.clone().into_bytes(),
        ),
        (
            "review-instructions.md",
            REVIEW_INSTRUCTIONS.as_bytes().to_vec(),
        ),
    ];

    let mut written = Vec::new();
    let mut manifest = Vec::new();
    for (name, bytes) in &files {
        let path = dir.join(name);
        write_file(&path, bytes, force)?;
        manifest
            .push(json!({"path": name, "bytes": bytes.len(), "sha256": util::sha256_hex(bytes)}));
        written.push(path);
    }
    let manifest = json!({
        "schema": "corrobor.packet/v1",
        "report": report.id,
        "created_at": util::now_rfc3339(),
        "redaction": "Pattern-based and best effort. Review before sharing outside this machine.",
        "files": manifest,
    });
    let path = dir.join("manifest.json");
    write_file(&path, &serde_json::to_vec_pretty(&manifest)?, force)?;
    written.push(path);
    Ok(written)
}

/// Export a report. Returns what to print: the document itself, or a note on what was written.
pub fn export(
    report: &Report,
    format: Format,
    output: Option<&Path>,
    force: bool,
) -> Result<String> {
    // Whatever the caller hands over, nothing leaves here unredacted.
    let mut owned = report.clone();
    owned.redact_all();
    let report = &owned;
    match format {
        Format::Packet => {
            let dir = match output {
                Some(dir) => dir.to_path_buf(),
                None => {
                    let dir = PathBuf::from(format!("corrobor-packet-{}", report.id));
                    if dir.exists() && !force {
                        bail!(
                            "{} already exists; pass --output <DIR> to write the packet somewhere else",
                            dir.display()
                        );
                    }
                    dir
                }
            };
            let written = packet(report, &dir, force)?;
            Ok(format!(
                "Wrote {} files to {}\n\
                 The packet holds short redacted excerpts, not full transcripts. Redaction is \
                 best effort: review it before sharing. Exporting locally does not authorise \
                 uploading it to another provider.\n",
                written.len(),
                dir.display()
            ))
        }
        Format::Markdown | Format::Json => {
            let body = if format == Format::Json {
                let mut s = serde_json::to_string_pretty(report)?;
                s.push('\n');
                s
            } else {
                render::markdown(report)
            };
            match output {
                Some(path) => {
                    write_file(path, body.as_bytes(), force)?;
                    Ok(format!("Wrote {}\n", path.display()))
                }
                None => Ok(body),
            }
        }
    }
}
