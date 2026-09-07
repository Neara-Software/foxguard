use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeSelection {
    Legacy,
    Staged,
    Unstaged,
    All,
}

fn run_git(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .map_err(|e| format!("Failed to run git: {}", e))?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub fn changed_files(scan_root: &Path, selection: ChangeSelection) -> Result<Vec<PathBuf>, String> {
    let git_dir = if scan_root.is_dir() {
        scan_root
    } else {
        scan_root.parent().unwrap_or_else(|| Path::new("."))
    };

    let repo_root = run_git(git_dir, &["rev-parse", "--show-toplevel"])?;
    let repo_root = PathBuf::from(repo_root.trim());
    let repo_root = repo_root.canonicalize().unwrap_or(repo_root);
    let scan_root = scan_root
        .canonicalize()
        .map_err(|e| format!("Failed to resolve scan root {}: {}", scan_root.display(), e))?;

    let pathspec = if scan_root != repo_root {
        scan_root
            .strip_prefix(&repo_root)
            .ok()
            .and_then(|p| {
                let s = p.to_string_lossy();
                if s.is_empty() {
                    None
                } else {
                    Some(s.to_string())
                }
            })
    } else {
        None
    };

    let run_collect = |subcmd: &[&str]| -> Result<Vec<PathBuf>, String> {
        let mut args: Vec<&str> = subcmd.to_vec();
        if let Some(ref ps) = pathspec {
            args.push("--");
            args.push(ps.as_str());
        }
        collect_changed_paths(&repo_root, &scan_root, &args)
    };

    let staged = || run_collect(&["diff", "--cached", "--name-only", "--diff-filter=ACMR"]);
    let unstaged = || -> Result<Vec<PathBuf>, String> {
        let mut paths = run_collect(&["diff", "--name-only", "--diff-filter=ACMR"])?;
        paths.extend(run_collect(&["ls-files", "--others", "--exclude-standard"])?);
        Ok(paths)
    };

    let paths = match selection {
        ChangeSelection::Legacy => {
            let staged = staged()?;
            if staged.is_empty() {
                unstaged()?
            } else {
                staged
            }
        }
        ChangeSelection::Staged => staged()?,
        ChangeSelection::Unstaged => unstaged()?,
        ChangeSelection::All => {
            let mut paths = staged()?;
            paths.extend(unstaged()?);
            paths
        }
    };

    Ok(dedupe_paths(paths))
}

fn dedupe_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    paths.into_iter().filter(|p| seen.insert(p.clone())).collect()
}

fn collect_changed_paths(
    repo_root: &Path,
    scan_root: &Path,
    git_args: &[&str],
) -> Result<Vec<PathBuf>, String> {
    let stdout = run_git(repo_root, git_args)?;
    let mut files = Vec::new();

    for line in stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if crate::engine::is_noise_path(Path::new(line)) {
            continue;
        }

        let path = repo_root.join(line);
        if !path.starts_with(scan_root) {
            continue;
        }

        if !path.is_file() {
            continue;
        }

        files.push(path);
    }

    Ok(files)
}
