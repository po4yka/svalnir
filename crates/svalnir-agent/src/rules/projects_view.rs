use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::projects::{ProjectInspection, ProjectUnitOutcome, RecencyState};
use super::worktrees::{Evidence, Landed, WorktreeHead, WorktreeInspection, WorktreeVerdict};

pub const MAX_PROJECT_ROWS: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckoutRow {
    pub path: Option<PathBuf>,
    pub branch: Option<String>,
    pub verdict: WorktreeVerdict,
    pub landed: Option<Landed>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectRow {
    pub project: PathBuf,
    pub repository: Option<PathBuf>,
    pub checkouts: Vec<CheckoutRow>,
    pub activity: Option<RecencyState>,
    pub units: u64,
    pub unit_bytes: u64,
    pub units_not_measured: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectsView {
    pub projects: Vec<ProjectRow>,
    pub truncated: bool,
}

fn repository_of(project: &Path, search_root: &Path) -> Option<PathBuf> {
    let mut directory: &Path = project;
    loop {
        if std::fs::symlink_metadata(directory.join(".git")).is_ok() {
            return Some(directory.to_path_buf());
        }
        if directory == search_root {
            return None;
        }
        directory = directory.parent()?;
        if !directory.starts_with(search_root) {
            return None;
        }
    }
}

fn busier(current: Option<RecencyState>, next: RecencyState) -> RecencyState {
    let rank = |state: RecencyState| match state {
        RecencyState::Quiet => 0,
        RecencyState::Active => 1,
        RecencyState::Busy => 2,
    };
    match current {
        Some(current) if rank(current) >= rank(next) => current,
        _ => next,
    }
}

fn empty_row(project: PathBuf, repository: Option<PathBuf>) -> ProjectRow {
    ProjectRow {
        project,
        repository,
        checkouts: Vec::new(),
        activity: None,
        units: 0,
        unit_bytes: 0,
        units_not_measured: 0,
    }
}

#[must_use]
pub fn projects_view(projects: &ProjectInspection, worktrees: &WorktreeInspection) -> ProjectsView {
    let mut rows: BTreeMap<PathBuf, ProjectRow> = BTreeMap::new();
    for unit in &projects.units {
        let row: &mut ProjectRow = rows.entry(unit.project.clone()).or_insert_with(|| {
            empty_row(
                unit.project.clone(),
                repository_of(&unit.project, &unit.search_root),
            )
        });
        row.units += 1;
        match &unit.outcome {
            ProjectUnitOutcome::Measured(measurement) => {
                row.unit_bytes = row
                    .unit_bytes
                    .saturating_add(measurement.allocated_bytes.get());
            }
            _ => row.units_not_measured += 1,
        }
        if let Some(recency) = &unit.recency {
            row.activity = Some(busier(row.activity, recency.state));
        }
    }
    for repository in &worktrees.repositories {
        let checkouts: Vec<CheckoutRow> = repository
            .worktrees
            .iter()
            .map(|worktree| CheckoutRow {
                path: worktree.path.clone(),
                branch: match &worktree.head {
                    WorktreeHead::Branch { name } => Some(name.clone()),
                    _ => None,
                },
                verdict: worktree.verdict,
                landed: match &worktree.landed {
                    Evidence::Known(landed) => Some(*landed),
                    Evidence::Unknown(_) => None,
                },
            })
            .collect();
        let mut attached: bool = false;
        for row in rows.values_mut() {
            if row.repository.as_deref() == Some(repository.work_tree.as_path()) {
                row.checkouts.clone_from(&checkouts);
                attached = true;
            }
        }
        if !attached {
            let mut row: ProjectRow = empty_row(
                repository.work_tree.clone(),
                Some(repository.work_tree.clone()),
            );
            row.checkouts = checkouts;
            rows.insert(repository.work_tree.clone(), row);
        }
    }
    let truncated: bool = rows.len() > MAX_PROJECT_ROWS;
    ProjectsView {
        projects: rows.into_values().take(MAX_PROJECT_ROWS).collect(),
        truncated,
    }
}
