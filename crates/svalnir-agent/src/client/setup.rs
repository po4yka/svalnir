//! The shared steps of the first run: the candidate project folders, the
//! configuration document with new search roots, and the activation of a
//! configuration revision.
//!
//! `svalnir setup`, `config apply`, and the first-run view of the GPUI
//! client use these functions, so that each client proposes the same
//! folders and activates a revision through the same compare-and-set on the
//! authority record. No function here enables a guard, makes a grant, or
//! registers a service.

use std::path::Path;

use svalnir_core::config::ValidatedConfig;
use svalnir_core::digest::ContentDigest;
use svalnir_core::grant::{
    Acknowledged, ActivationRefusal, ActivationReport, ActivationRequest, Change, activate,
};
use svalnir_core::id::PolicyRevisionId;
use svalnir_core::process::Uid;
use svalnir_core::rule::RuleRegistry;
use svalnir_core::time::WallTime;

use crate::journal::{OperationJournal, OperationJournalError};
use crate::observe::StoredAuthority;

/// The usual names of the folders of projects in the home directory. The
/// first run proposes each one that exists as a search root of
/// `[cleanup.projects]`. The comparison ignores case, and the proposal has
/// the name of the folder as the file system gives it.
pub const PROJECT_FOLDER_NAMES: [&str; 12] = [
    "Developer",
    "Projects",
    "Code",
    "Source",
    "src",
    "dev",
    "repos",
    "GitHub",
    "git",
    "work",
    "workspace",
    "Sites",
];

/// The folders of [`PROJECT_FOLDER_NAMES`] that are directories in `home`,
/// not symbolic links, in the order of the list. Each name is the name of
/// the directory entry.
///
/// The function reads the entries of `home` only; it opens no folder.
#[must_use]
pub fn candidate_project_folders(home: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(home) else {
        return Vec::new();
    };
    let mut found: Vec<(usize, String)> = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some(position) = PROJECT_FOLDER_NAMES
            .iter()
            .position(|known| known.eq_ignore_ascii_case(&name))
        else {
            continue;
        };
        // The type of the entry itself: a symbolic link is not proposed.
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            found.push((position, name));
        }
    }
    found.sort();
    // On a volume that respects case, two entries can differ only in
    // case; the validation of the configuration refuses two such roots,
    // so only the first is proposed.
    let mut names: Vec<String> = Vec::new();
    for (_, name) in found {
        if !contains_root(&names, &name) {
            names.push(name);
        }
    }
    names
}

/// Whether `roots` has `root`, with no regard to ASCII case, as the
/// validation of `[cleanup.projects].search_roots` compares them.
#[must_use]
pub fn contains_root(roots: &[String], root: &str) -> bool {
    roots.iter().any(|other| other.eq_ignore_ascii_case(root))
}

/// Why [`with_search_roots`] gives no document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DocumentError {
    /// The base text is not a TOML document.
    #[error("the base configuration is not a TOML document")]
    NotToml,
    /// `cleanup`, `cleanup.projects`, or `search_roots` of the base text
    /// has a different type.
    #[error("`[cleanup.projects]` of the base configuration has an unexpected shape")]
    UnexpectedShape,
}

/// A configuration document with new search roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRootDocument {
    /// The text of the new document.
    pub text: String,
    /// The roots that the new document adds, in order.
    pub added: Vec<String>,
}

/// The document `base` with each root of `roots` that it does not have in
/// `[cleanup.projects].search_roots`. The other values stay; the text is
/// written again, so the comments of `base` are not kept.
///
/// # Errors
///
/// Returns a [`DocumentError`] when `base` is not a document with the
/// expected shape.
pub fn with_search_roots(
    base: &str,
    roots: &[String],
) -> Result<SearchRootDocument, DocumentError> {
    let mut document: toml::Table = base.parse().map_err(|_| DocumentError::NotToml)?;
    let cleanup = document
        .entry("cleanup")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or(DocumentError::UnexpectedShape)?;
    let projects = cleanup
        .entry("projects")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or(DocumentError::UnexpectedShape)?;
    let existing = projects
        .entry("search_roots")
        .or_insert_with(|| toml::Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or(DocumentError::UnexpectedShape)?;
    let mut added: Vec<String> = Vec::new();
    for root in roots {
        let present: bool = existing.iter().any(|value| {
            value
                .as_str()
                .is_some_and(|text| text.eq_ignore_ascii_case(root))
        });
        if !present && !contains_root(&added, root) {
            existing.push(toml::Value::String(root.clone()));
            added.push(root.clone());
        }
    }
    let text: String = toml::to_string(&document).map_err(|_| DocumentError::NotToml)?;
    Ok(SearchRootDocument { text, added })
}

/// A configuration document to activate.
#[derive(Debug)]
pub struct RevisionProposal<'a> {
    /// The text of the document, which the journal records.
    pub text: &'a str,
    /// The validated configuration of `text`.
    pub config: &'a ValidatedConfig,
    /// The revision that must be in effect. `None` expects none.
    pub expected: Option<PolicyRevisionId>,
    /// The identity of the new revision.
    pub revision_id: PolicyRevisionId,
    /// The user of the request.
    pub principal: Uid,
    /// The wall-clock time of the request.
    pub now: WallTime,
}

/// Why [`activate_revision`] activated nothing.
#[derive(Debug, thiserror::Error)]
pub enum ActivationError {
    /// The grant logic refused the activation.
    #[error("{0}")]
    Refused(ActivationRefusal),
    /// The journal did not record the text of the revision. The authority
    /// record did not change.
    #[error("the text of the revision was not recorded: {0}")]
    Record(OperationJournalError),
    /// The journal did not write the authority record, for example because
    /// a different process changed it after the read.
    #[error("the authority record was not written: {error}")]
    Write {
        /// The error of the journal.
        error: OperationJournalError,
        /// Whether the change only restricted the standing authority.
        restriction: bool,
    },
}

/// Activates `proposal` as a new policy revision, the change of
/// `config apply`. The text of the revision is recorded before the
/// authority record names it, and the authority record is written with a
/// compare-and-set on the revision of `stored`. An activation makes no
/// grant.
///
/// The second value is `true` when the journal has a new authority record.
///
/// # Errors
///
/// Returns an [`ActivationError`]; the revision in effect does not change.
pub fn activate_revision(
    journal: &mut OperationJournal,
    stored: &StoredAuthority,
    proposal: &RevisionProposal<'_>,
    registry: &dyn RuleRegistry,
) -> Result<(Acknowledged<ActivationReport>, bool), ActivationError> {
    let request = ActivationRequest {
        principal: proposal.principal,
        config: proposal.config,
        content: ContentDigest::of_bytes(proposal.text.as_bytes()),
        expected_revision: proposal.expected.clone(),
        revision_id: proposal.revision_id.clone(),
        now: proposal.now,
    };
    let change: Change<ActivationReport> =
        activate(&stored.state, &request, registry).map_err(ActivationError::Refused)?;
    // The text of the revision is recorded before the authority record
    // names it, so an agent never reads a revision with no text.
    if change.needs_persistence() && !change.report.unchanged {
        journal
            .record_policy_revision(&change.report.revision, Some(proposal.text))
            .map_err(ActivationError::Record)?;
    }
    let restriction: bool = change.is_restriction();
    super::write_authority(journal, stored, change, proposal.now)
        .map_err(|error| ActivationError::Write { error, restriction })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use svalnir_core::config::MonitoringSchedule;

    #[test]
    fn monitoring_schedule_preserves_other_configuration_and_untouched_intervals() {
        let base = "schema_version=1 # active settings\n[cleanup.projects]\nsearch_roots=['Code']\n[scan]\nguarded_folders=['desktop']\ninspection_interval='91m'\n";
        let mut next = MonitoringSchedule {
            scan: Some(("~/Documents/Work".into(), Duration::from_hours(168))),
            inspection: Some(Duration::from_mins(91)),
        };
        let text = next.apply_to(base).unwrap();
        assert!(text.contains("# active settings"));
        let parsed: toml::Table = text.parse().unwrap();
        assert_eq!(parsed["scan"]["inspection_interval"].as_str(), Some("91m"));
        assert_eq!(parsed["scan"]["scheduled_interval"].as_str(), Some("7d"));
        assert_eq!(
            parsed["scan"]["guarded_folders"][0].as_str(),
            Some("desktop")
        );
        assert_eq!(
            parsed["cleanup"]["projects"]["search_roots"][0].as_str(),
            Some("Code")
        );
        next.scan = None;
        next.inspection = Some(Duration::from_hours(1));
        let only_inspection = next.apply_to(&text).unwrap();
        assert!(!only_inspection.contains("scheduled_"));
        let off = MonitoringSchedule::default()
            .apply_to(&only_inspection)
            .unwrap();
        assert!(!off.contains("inspection_interval"));
        assert!(off.contains("desktop"));
        assert_eq!(MonitoringSchedule::default().apply_to(&off).unwrap(), off);
    }

    #[test]
    fn monitoring_schedule_rejects_invalid_roots_intervals_and_bases() {
        for (root, hours) in [("/tmp", 24), ("~/../outside", 24), ("~/Code", 1)] {
            let schedule = MonitoringSchedule {
                scan: Some((root.to_owned(), Duration::from_hours(hours))),
                inspection: None,
            };
            assert!(schedule.apply_to("schema_version=1").is_err());
        }
        let short = MonitoringSchedule {
            scan: None,
            inspection: Some(Duration::from_mins(59)),
        };
        assert!(short.apply_to("schema_version=1").is_err());
        assert!(MonitoringSchedule::default().apply_to("invalid").is_err());
    }

    #[test]
    fn only_existing_plain_folders_of_the_list_are_candidates() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join("Developer")).unwrap();
        std::fs::create_dir(home.path().join("projects")).unwrap();
        std::fs::create_dir(home.path().join("Music")).unwrap();
        // A file and a symbolic link with a name of the list are not
        // folders of projects.
        std::fs::write(home.path().join("Code"), b"").unwrap();
        std::os::unix::fs::symlink(home.path().join("Developer"), home.path().join("src")).unwrap();
        assert_eq!(
            candidate_project_folders(home.path()),
            ["Developer".to_owned(), "projects".to_owned()]
        );
        assert_eq!(
            candidate_project_folders(&home.path().join("absent")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn new_roots_are_added_once_and_other_values_stay() {
        let document = with_search_roots(
            "schema_version = 1\n",
            &["Developer".to_owned(), "Projects".to_owned()],
        )
        .unwrap();
        assert_eq!(document.added, ["Developer", "Projects"]);
        let parsed: toml::Table = document.text.parse().unwrap();
        assert_eq!(parsed["schema_version"].as_integer(), Some(1));
        assert_eq!(
            parsed["cleanup"]["projects"]["search_roots"],
            toml::Value::Array(vec!["Developer".into(), "Projects".into()])
        );

        let base = "schema_version = 1\n[cleanup.projects]\nsearch_roots = [\"Developer\"]\nquiet_period = \"7d\"\n";
        // A root that differs only in case is the same root.
        let merged = with_search_roots(
            base,
            &["developer".to_owned(), "work".to_owned(), "WORK".to_owned()],
        )
        .unwrap();
        assert_eq!(merged.added, ["work"]);
        let parsed: toml::Table = merged.text.parse().unwrap();
        assert_eq!(
            parsed["cleanup"]["projects"]["quiet_period"].as_str(),
            Some("7d")
        );
        assert_eq!(
            parsed["cleanup"]["projects"]["search_roots"],
            toml::Value::Array(vec!["Developer".into(), "work".into()])
        );
    }

    #[test]
    fn a_base_with_an_unexpected_shape_gives_no_document() {
        assert_eq!(
            with_search_roots("not = [toml", &[]),
            Err(DocumentError::NotToml)
        );
        assert_eq!(
            with_search_roots("cleanup = 3\n", &["Developer".to_owned()]),
            Err(DocumentError::UnexpectedShape)
        );
        assert_eq!(
            with_search_roots(
                "[cleanup.projects]\nsearch_roots = \"Developer\"\n",
                &["Developer".to_owned()]
            ),
            Err(DocumentError::UnexpectedShape)
        );
    }
}
