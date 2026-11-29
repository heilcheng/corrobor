//! Baselines: an approved, content-addressed record of the artifacts a contract covers.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::backcheck::evidence::is_test_path;
use crate::contract::{self, Loaded};
use crate::integrity::{self, Entry};
use crate::{git, report, store, util};

pub const SCHEMA: &str = "corrobor.baseline/v1";
/// Test sources larger than this are fingerprinted but not kept for structural comparison.
const MAX_REFERENCE_BYTES: u64 = 1 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reference {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub schema: String,
    pub id: String,
    pub digest: String,
    pub created_at: String,
    pub root: String,
    pub project_id: String,
    #[serde(default)]
    pub git_head: Option<String>,
    #[serde(default)]
    pub git_dirty: Option<bool>,
    pub contract_digest: String,
    pub protected: Vec<Entry>,
    pub observed: Vec<Entry>,
    #[serde(default)]
    pub references: Vec<Reference>,
    /// Set when the baseline was re-attached to a moved repository: the path it was recorded
    /// for and the project id it was stored under. The digest does not cover this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopted_from: Option<String>,
}

fn quoted(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("{s:?}"))
}

fn entry_line(tag: &str, e: &Entry) -> String {
    format!(
        "{tag}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        quoted(&e.path),
        e.kind.label(),
        e.size,
        e.mtime_ns,
        e.sha256.as_deref().unwrap_or("-"),
        e.link_target
            .as_deref()
            .map(quoted)
            .unwrap_or_else(|| "-".into()),
    )
}

/// The digest binds the contract, both manifests and the reference content, in a fixed,
/// versioned encoding. Changing any of them changes the digest, and therefore the id.
pub fn compute_digest(
    contract_digest: &str,
    protected: &[Entry],
    observed: &[Entry],
    references: &[Reference],
) -> String {
    let mut s = String::from("corrobor-baseline-v1\n");
    s.push_str(&format!("contract\t{contract_digest}\n"));
    for e in protected {
        s.push_str(&entry_line("P", e));
    }
    for e in observed {
        s.push_str(&entry_line("O", e));
    }
    for r in references {
        s.push_str(&format!("R\t{}\t{}\n", quoted(&r.path), r.sha256));
    }
    util::sha256_hex(s.as_bytes())
}

pub fn id_for(digest: &str) -> String {
    format!("bl-{}", &digest[..16])
}

fn dir_for(project: &str, id: &str) -> Result<PathBuf> {
    Ok(store::baselines_dir(project)?.join(id))
}

pub struct Created {
    pub baseline: Baseline,
    pub already_existed: bool,
    pub path: PathBuf,
}

/// Snapshot the tree under `root` against a contract and store the result.
///
/// A baseline is never overwritten: an identical snapshot resolves to the existing one, and
/// any difference produces a new id.
pub fn create(root: &Path, loaded: &Loaded, allow_unmatched: bool) -> Result<Created> {
    let c = &loaded.contract;
    if c.protected.paths.is_empty() && c.observe.paths.is_empty() {
        bail!("the contract lists no protected or observed paths; nothing to snapshot");
    }

    let protected_set = contract::glob_set(&c.protected.paths)?;
    let scan = integrity::scan(root, &protected_set, true)?;
    if let Some((path, reason)) = scan.problems.iter().next() {
        bail!(
            "cannot fingerprint protected artifact `{path}`: {reason} ({} unreadable in total)",
            scan.problems.len()
        );
    }
    let protected: Vec<Entry> = scan.entries.into_values().collect();

    let mut unmatched = Vec::new();
    for pattern in &c.protected.paths {
        let one = contract::glob_set(std::slice::from_ref(pattern))?;
        if !protected.iter().any(|e| one.is_match(&e.path)) {
            unmatched.push(pattern.clone());
        }
    }
    if !unmatched.is_empty() && !allow_unmatched {
        bail!(
            "protected pattern(s) match no files: {}. Fix the contract, or pass --allow-unmatched \
             to record them as empty.",
            unmatched.join(", ")
        );
    }

    let observed_set = contract::glob_set(&c.observe.paths)?;
    let scan = integrity::scan(root, &observed_set, true)?;
    let observed: Vec<Entry> = scan
        .entries
        .into_values()
        .filter(|e| !protected_set.is_match(&e.path))
        .collect();

    // Keep the bytes of Python test sources so a later structural comparison has a reliable
    // "before", including for files git does not track.
    let mut references = Vec::new();
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
    for e in protected.iter().chain(&observed) {
        let (Some(sha), true) = (&e.sha256, e.path.ends_with(".py") && is_test_path(&e.path))
        else {
            continue;
        };
        if e.size > MAX_REFERENCE_BYTES {
            continue;
        }
        let bytes =
            std::fs::read(root.join(&e.path)).with_context(|| format!("reading {}", e.path))?;
        if &util::sha256_hex(&bytes) != sha {
            bail!(
                "`{}` changed while the snapshot was being taken; retry",
                e.path
            );
        }
        references.push(Reference {
            path: e.path.clone(),
            sha256: sha.clone(),
        });
        blobs.push((sha.clone(), bytes));
    }

    let digest = compute_digest(&loaded.digest, &protected, &observed, &references);
    let id = id_for(&digest);
    let project_id = store::project_id(root);
    let dir = dir_for(&project_id, &id)?;

    let baseline = Baseline {
        schema: SCHEMA.into(),
        id: id.clone(),
        digest: digest.clone(),
        created_at: util::now_rfc3339_micros(),
        root: root.display().to_string(),
        project_id,
        git_head: git::head(root),
        git_dirty: git::is_dirty(root),
        contract_digest: loaded.digest.clone(),
        protected,
        observed,
        references,
        adopted_from: None,
    };

    if dir.exists() {
        let (existing, _) = load_dir(&dir)?;
        return Ok(Created {
            baseline: existing,
            already_existed: true,
            path: dir,
        });
    }

    let parent = dir
        .parent()
        .ok_or_else(|| anyhow!("invalid baseline path"))?;
    std::fs::create_dir_all(parent)?;
    let staging = parent.join(format!(".staging-{}-{}", id, std::process::id()));
    if staging.exists() {
        std::fs::remove_dir_all(&staging)?;
    }
    std::fs::create_dir_all(staging.join("reference"))?;
    std::fs::write(
        staging.join("baseline.json"),
        serde_json::to_vec_pretty(&baseline)?,
    )?;
    std::fs::write(staging.join("contract.toml"), loaded.raw.as_bytes())?;
    for (sha, bytes) in &blobs {
        std::fs::write(staging.join("reference").join(sha), bytes)?;
    }
    make_read_only(&staging);
    std::fs::rename(&staging, &dir).with_context(|| format!("storing baseline {id}"))?;

    Ok(Created {
        baseline,
        already_existed: false,
        path: dir,
    })
}

/// Best effort: mark stored files read-only so they are not rewritten by accident.
fn make_read_only(dir: &Path) {
    for entry in walkdir::WalkDir::new(dir).into_iter().flatten() {
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                let mut perms = meta.permissions();
                perms.set_readonly(true);
                let _ = std::fs::set_permissions(entry.path(), perms);
            }
        }
    }
}

/// Load a stored baseline and prove it is internally consistent: the manifest still hashes to
/// its recorded digest, the stored contract matches, and every reference blob is intact.
fn load_dir(dir: &Path) -> Result<(Baseline, Loaded)> {
    let raw = std::fs::read(dir.join("baseline.json"))
        .with_context(|| format!("reading baseline at {}", dir.display()))?;
    let baseline: Baseline = serde_json::from_slice(&raw).context("malformed baseline manifest")?;
    if baseline.schema != SCHEMA {
        bail!("unsupported baseline schema `{}`", baseline.schema);
    }
    let contract_raw = std::fs::read_to_string(dir.join("contract.toml"))
        .context("baseline is missing its contract")?;
    let loaded = Loaded::parse(&contract_raw).context("stored contract is not valid")?;
    if loaded.digest != baseline.contract_digest {
        bail!("baseline integrity failure: the stored contract does not match its recorded digest");
    }
    let digest = compute_digest(
        &baseline.contract_digest,
        &baseline.protected,
        &baseline.observed,
        &baseline.references,
    );
    if digest != baseline.digest || id_for(&digest) != baseline.id {
        bail!(
            "baseline integrity failure: the stored manifest no longer matches digest {}",
            baseline.digest
        );
    }
    for r in &baseline.references {
        let bytes = std::fs::read(dir.join("reference").join(&r.sha256))
            .with_context(|| format!("baseline is missing reference content for {}", r.path))?;
        if util::sha256_hex(&bytes) != r.sha256 {
            bail!(
                "baseline integrity failure: reference content for {} was altered",
                r.path
            );
        }
    }
    Ok((baseline, loaded))
}

pub fn load(project: &str, id: &str) -> Result<(Baseline, Loaded)> {
    load_dir(&dir_for(project, id)?)
}

pub fn reference_bytes(project: &str, id: &str, sha256: &str) -> Result<Vec<u8>> {
    Ok(std::fs::read(
        dir_for(project, id)?.join("reference").join(sha256),
    )?)
}

/// Everything stored for a project: the baselines that could be read, and the ones that
/// exist but could not (with the reason). A baseline that cannot be read is never dropped.
pub struct Listing {
    /// Readable manifests, oldest first.
    pub readable: Vec<Baseline>,
    /// `(directory name, why it could not be read)`.
    pub unreadable: Vec<(String, String)>,
}

pub fn list_all(project: &str) -> Result<Listing> {
    let dir = store::baselines_dir(project)?;
    let mut readable = Vec::new();
    let mut unreadable = Vec::new();
    for name in store::list_dirs(&dir)? {
        let path = dir.join(&name).join("baseline.json");
        let parsed = std::fs::read(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))
            .and_then(|raw| {
                serde_json::from_slice::<Baseline>(&raw).map_err(|e| {
                    format!("{} is not a valid baseline manifest: {e}", path.display())
                })
            });
        match parsed {
            Ok(b) => readable.push(b),
            Err(why) => unreadable.push((name, why)),
        }
    }
    readable.sort_by(|a, b| {
        util::time_key(&a.created_at)
            .cmp(&util::time_key(&b.created_at))
            .then(a.id.cmp(&b.id))
    });
    Ok(Listing {
        readable,
        unreadable,
    })
}

/// Readable baselines for a project, oldest first.
pub fn list(project: &str) -> Result<Vec<Baseline>> {
    Ok(list_all(project)?.readable)
}

/// Resolve the baseline to check against. An explicit id (or unique prefix) is used as given.
/// Without one, the single most recent baseline is selected and the caller must say so.
///
/// A baseline that exists but cannot be read is an error, never a reason to quietly use an
/// older one: without `wanted` any unreadable baseline stops the check, because its age is
/// unknown; with `wanted` only one that the prefix could mean does.
pub fn resolve(project: &str, wanted: Option<&str>) -> Result<String> {
    let listing = list_all(project)?;
    let (all, broken) = (listing.readable, listing.unreadable);
    let describe = |items: &[&(String, String)]| {
        items
            .iter()
            .map(|(name, why)| format!("\n  {name}: {why}"))
            .collect::<String>()
    };
    if all.is_empty() && broken.is_empty() {
        let moved = moved_note(project).map_or_else(String::new, |n| format!("\n\n{n}"));
        bail!(
            "no baseline exists for this repository; run `corrobor snapshot` before agent work{moved}"
        );
    }
    match wanted {
        Some(w) => {
            let ids: Vec<String> = all
                .iter()
                .map(|b| b.id.clone())
                .chain(broken.iter().map(|(n, _)| n.clone()))
                .collect();
            let id = report::pick_unique("baseline", w, &ids)?;
            if let Some(bad) = broken.iter().find(|(n, _)| n == id) {
                bail!(
                    "baseline {} exists but cannot be read:\n  {}\nIt was not skipped. Restore it, or \
                     pick another with --baseline.",
                    bad.0,
                    bad.1
                );
            }
            Ok(id.clone())
        }
        None => {
            if !broken.is_empty() {
                let refs: Vec<&(String, String)> = broken.iter().collect();
                bail!(
                    "{} stored baseline(s) exist but cannot be read, so the most recent one cannot be \
                     told apart from an older one:{}\nNothing was skipped. Restore or remove them, or \
                     name a readable baseline with --baseline (see `corrobor baselines`).",
                    broken.len(),
                    describe(&refs)
                );
            }
            Ok(all.last().map(|b| b.id.clone()).unwrap_or_default())
        }
    }
}

/// A baseline stored under another project id, for a path that no longer exists.
pub struct Moved {
    pub project_id: String,
    pub baseline: Baseline,
}

/// Baselines recorded for a path that is gone, found under other project ids.
///
/// The project id is a hash of the repository's path, so moving or renaming a directory leaves
/// its baselines behind under the old id. Only readable manifests whose recorded root is no
/// longer a directory are listed; a baseline whose repository still exists is not an orphan.
pub fn orphaned(current_project: &str) -> Result<Vec<Moved>> {
    let base = store::data_dir()?.join("baselines");
    let mut out = Vec::new();
    for project in store::list_dirs(&base)? {
        if project == current_project {
            continue;
        }
        let Ok(listing) = list_all(&project) else {
            continue;
        };
        for baseline in listing.readable {
            if !Path::new(&baseline.root).is_dir() {
                out.push(Moved {
                    project_id: project.clone(),
                    baseline,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        util::time_key(&a.baseline.created_at)
            .cmp(&util::time_key(&b.baseline.created_at))
            .then(a.baseline.id.cmp(&b.baseline.id))
    });
    Ok(out)
}

/// What to tell the user when this path has nothing stored but baselines for a vanished path
/// exist. `None` when there are none.
pub fn moved_note(current_project: &str) -> Option<String> {
    let moved = orphaned(current_project).ok()?;
    if moved.is_empty() {
        return None;
    }
    let mut note = String::from(
        "Baselines are stored for a path that no longer exists. If this repository was moved or \
         renamed, they belong to it:",
    );
    for m in moved.iter().rev().take(10).rev() {
        note.push_str(&format!(
            "\n  {}  {}  was {}",
            m.baseline.id,
            m.baseline.created_at,
            util::visible(&m.baseline.root)
        ));
    }
    note.push_str(
        "\nRe-attach one with `corrobor baselines --adopt ID`. It checks that the contract and the \
         protected file list still match. Nothing is adopted automatically.",
    );
    Some(note)
}

pub struct Adopted {
    pub baseline: Baseline,
    pub from_root: String,
    pub path: PathBuf,
}

/// Copy a baseline recorded for a vanished path under this repository's project id.
///
/// The original is left where it is. The baseline is adopted only when the stored contract is
/// the one in `loaded` (same digest) and the files the contract protects are the same set as
/// the ones the baseline recorded. File contents are not compared, so a change made after the
/// move is still found by `check`. Both are checked before anything is written.
pub fn adopt(root: &Path, loaded: &Loaded, wanted: &str) -> Result<Adopted> {
    let current = store::project_id(root);
    let moved = orphaned(&current)?;
    let mut ids: Vec<String> = moved.iter().map(|m| m.baseline.id.clone()).collect();
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        bail!(
            "no stored baseline belongs to a path that no longer exists, so there is nothing to \
             adopt. A baseline whose repository still exists stays with it; run `corrobor snapshot` \
             here instead."
        );
    }
    let id = report::pick_unique("moved baseline", wanted, &ids)?.clone();
    let source = moved
        .iter()
        .filter(|m| m.baseline.id == id)
        .max_by_key(|m| util::time_key(&m.baseline.created_at))
        .ok_or_else(|| anyhow!("no moved baseline {id}"))?;

    let src_dir = dir_for(&source.project_id, &id)?;
    let (stored, stored_contract) = load_dir(&src_dir)?;

    if stored.contract_digest != loaded.digest {
        bail!(
            "cannot adopt {id}: the contract in {} is not the one this baseline was taken against \
             (digest {} against {}). Restore the contract, or run `corrobor snapshot` for a new baseline.",
            contract::FILE_NAME,
            &loaded.digest[..loaded.digest.len().min(12)],
            &stored.contract_digest[..stored.contract_digest.len().min(12)]
        );
    }

    let protected_set = contract::glob_set(&stored_contract.contract.protected.paths)?;
    let scan = integrity::scan(root, &protected_set, true)?;
    let now: std::collections::BTreeMap<&str, &str> = scan
        .entries
        .iter()
        .map(|(p, e)| (p.as_str(), e.kind.label()))
        .collect();
    let then: std::collections::BTreeMap<&str, &str> = stored
        .protected
        .iter()
        .map(|e| (e.path.as_str(), e.kind.label()))
        .collect();
    let mut differences = Vec::new();
    for (path, kind) in &then {
        match now.get(path) {
            None => differences.push(format!("{path} is missing")),
            Some(k) if k != kind => differences.push(format!("{path} is now a {k}, was a {kind}")),
            Some(_) => {}
        }
    }
    for path in now.keys().filter(|p| !then.contains_key(*p)) {
        differences.push(format!("{path} is new"));
    }
    if !differences.is_empty() {
        let shown: String = differences
            .iter()
            .take(10)
            .map(|d| format!("\n  {}", util::visible(d)))
            .collect();
        bail!(
            "cannot adopt {id}: the protected files here are not the ones the baseline recorded \
             ({} difference(s)):{shown}{}",
            differences.len(),
            if differences.len() > 10 {
                "\n  ..."
            } else {
                ""
            }
        );
    }

    let dest = dir_for(&current, &id)?;
    if dest.exists() {
        bail!("baseline {id} is already stored for this repository; nothing to adopt");
    }
    let mut adopted = stored.clone();
    adopted.root = root.display().to_string();
    adopted.project_id = current.clone();
    adopted.adopted_from = Some(format!("{} ({})", stored.root, source.project_id));

    let parent = dest
        .parent()
        .ok_or_else(|| anyhow!("invalid baseline path"))?;
    std::fs::create_dir_all(parent)?;
    let staging = parent.join(format!(".staging-{}-{}", id, std::process::id()));
    if staging.exists() {
        std::fs::remove_dir_all(&staging)?;
    }
    std::fs::create_dir_all(staging.join("reference"))?;
    std::fs::write(
        staging.join("baseline.json"),
        serde_json::to_vec_pretty(&adopted)?,
    )?;
    std::fs::write(
        staging.join("contract.toml"),
        stored_contract.raw.as_bytes(),
    )?;
    for r in &stored.references {
        std::fs::copy(
            src_dir.join("reference").join(&r.sha256),
            staging.join("reference").join(&r.sha256),
        )
        .with_context(|| format!("copying reference content for {}", r.path))?;
    }
    make_read_only(&staging);
    std::fs::rename(&staging, &dest).with_context(|| format!("storing baseline {id}"))?;
    // Prove the copy is as sound as the original.
    let (copy, _) = load_dir(&dest)?;
    Ok(Adopted {
        baseline: copy,
        from_root: stored.root,
        path: dest,
    })
}
