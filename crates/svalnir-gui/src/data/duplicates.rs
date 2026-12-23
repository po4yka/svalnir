use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use svalnir_agent::duplicates::{
    DetectionObserver, DetectionRequest, DetectionSource, DetectionStage, find_duplicates, store,
};
use svalnir_agent::protection::ProtectedLocations;
use svalnir_agent::scan::{CancellationToken, WallScanClock};
use svalnir_core::config::ValidatedConfig;
use svalnir_core::duplicate::{
    ByteFigure, DEFAULT_MAX_CANDIDATES, DEFAULT_MAX_GROUPS, DEFAULT_MAX_MEMBERS, DEFAULT_MIN_SIZE,
    DuplicateCompletion, DuplicateLimits, DuplicateResult,
};
use svalnir_core::file::LosslessPath;
use svalnir_core::id::DuplicateResultId;
use svalnir_core::plan::ExcludedPaths;
use svalnir_core::quantity::EntryCount;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateProgress {
    pub stage: DetectionStage,
    pub files: Option<u64>,
    pub done: u64,
}

impl DuplicateProgress {
    #[must_use]
    pub const fn start(stage: DetectionStage, files: Option<u64>) -> Self {
        Self {
            stage,
            files,
            done: 0,
        }
    }

    #[must_use]
    pub const fn stage_name(&self) -> &'static str {
        match self.stage {
            DetectionStage::Candidates => "Files of the same size",
            DetectionStage::Samples => "Samples of the content",
            DetectionStage::Content => "Full content",
            DetectionStage::Confirmation => "Measuring the copies again",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyView {
    pub path: PathBuf,
    pub excluded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupView {
    pub digest: String,
    pub logical_bytes: u64,
    pub reclaim: Result<u64, String>,
    pub clones: bool,
    pub copies: Vec<CopyView>,
    pub copies_omitted: u64,
    pub keep: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkRefusal {
    LastCopy,
    Excluded,
    NotACopy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateReview {
    pub root: PathBuf,
    pub result_id: Option<String>,
    pub save_problem: Option<String>,
    pub completion: DuplicateCompletion,
    pub files_examined: u64,
    pub groups: Vec<GroupView>,
    pub groups_omitted: u64,
    pub reclaim_total: u64,
    pub reclaim_unavailable: u64,
    pub regions: u64,
    marks: BTreeSet<PathBuf>,
}

#[must_use]
pub fn has_copy_suffix(path: &Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
        return false;
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if stem.ends_with(" copy") {
        return true;
    }
    if let Some((head, tail)) = stem.rsplit_once(' ')
        && digits(tail)
        && head.ends_with(" copy")
    {
        return true;
    }
    stem.strip_suffix(')')
        .and_then(|rest| rest.rsplit_once(" ("))
        .is_some_and(|(_, number)| digits(number))
}

fn in_transient_folder(path: &Path, home: Option<&Path>) -> bool {
    home.is_some_and(|home| path.starts_with(home.join("Downloads")))
        || path.strip_prefix("/").is_ok_and(|relative| {
            let root = relative.strip_prefix("private").unwrap_or(relative);
            root.starts_with("tmp")
                || root
                    .strip_prefix("var")
                    .is_ok_and(|var| var.starts_with("tmp") || var.starts_with("folders"))
        })
}

#[must_use]
pub fn suggested_keep(paths: &[&Path], home: Option<&Path>) -> Option<usize> {
    paths
        .iter()
        .enumerate()
        .min_by_key(|(index, path)| {
            (
                in_transient_folder(path, home),
                has_copy_suffix(path),
                path.as_os_str().len(),
                *index,
            )
        })
        .map(|(index, _)| index)
}

impl GroupView {
    #[must_use]
    pub fn new(
        digest: String,
        logical_bytes: u64,
        reclaim: Result<u64, String>,
        clones: bool,
        copies: Vec<CopyView>,
        home: Option<&Path>,
    ) -> Self {
        let paths: Vec<&Path> = copies.iter().map(|copy| copy.path.as_path()).collect();
        let keep: usize = suggested_keep(&paths, home).unwrap_or(0);
        Self {
            digest,
            logical_bytes,
            reclaim,
            clones,
            copies,
            copies_omitted: 0,
            keep,
        }
    }
}

impl DuplicateReview {
    #[must_use]
    pub fn new(root: PathBuf, completion: DuplicateCompletion, mut groups: Vec<GroupView>) -> Self {
        groups.sort_by_key(|group| std::cmp::Reverse(*group.reclaim.as_ref().unwrap_or(&0)));
        let reclaim_total: u64 = groups
            .iter()
            .filter_map(|group| group.reclaim.as_ref().ok())
            .sum();
        let reclaim_unavailable: u64 = groups
            .iter()
            .filter(|group| group.reclaim.is_err())
            .count()
            .try_into()
            .unwrap_or(u64::MAX);
        Self {
            root,
            result_id: None,
            save_problem: None,
            completion,
            files_examined: 0,
            groups,
            groups_omitted: 0,
            reclaim_total,
            reclaim_unavailable,
            regions: 0,
            marks: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn of_result(result: &DuplicateResult, home: Option<&Path>) -> Self {
        let groups: Vec<GroupView> = result
            .groups
            .iter()
            .map(|group| {
                let mut view = GroupView::new(
                    group.digest.as_str().to_owned(),
                    group.logical_bytes.get(),
                    match &group.reclaim {
                        ByteFigure::Available { bytes } => Ok(bytes.get()),
                        ByteFigure::Unavailable { cause } => Err(cause.clone()),
                    },
                    group.clones,
                    group
                        .members
                        .iter()
                        .map(|member| CopyView {
                            path: member.path.to_path_buf(),
                            excluded: member.excluded_path,
                        })
                        .collect(),
                    home,
                );
                view.copies_omitted = group.members_omitted;
                view
            })
            .collect();
        let mut review = Self::new(result.root.to_path_buf(), result.completion, groups);
        review.files_examined = result.counts.files_examined;
        review.groups_omitted = result.groups_omitted.saturating_add(result.groups_dropped);
        review.regions = u64::try_from(result.regions.len())
            .unwrap_or(u64::MAX)
            .saturating_add(result.regions_omitted);
        review
    }

    fn find(&self, path: &Path) -> Option<(&GroupView, &CopyView)> {
        self.groups.iter().find_map(|group| {
            group
                .copies
                .iter()
                .find(|copy| copy.path == path)
                .map(|copy| (group, copy))
        })
    }

    #[must_use]
    pub fn is_marked(&self, path: &Path) -> bool {
        self.marks.contains(path)
    }

    #[must_use]
    pub fn mark_refusal(&self, path: &Path) -> Option<MarkRefusal> {
        let Some((group, copy)) = self.find(path) else {
            return Some(MarkRefusal::NotACopy);
        };
        if self.marks.contains(path) {
            return None;
        }
        if copy.excluded {
            return Some(MarkRefusal::Excluded);
        }
        let unmarked: usize = group
            .copies
            .iter()
            .filter(|copy| !self.marks.contains(&copy.path))
            .count();
        (unmarked <= 1).then_some(MarkRefusal::LastCopy)
    }

    pub fn toggle(&mut self, path: &Path) -> Result<(), MarkRefusal> {
        if self.marks.remove(path) {
            return Ok(());
        }
        if let Some(refusal) = self.mark_refusal(path) {
            return Err(refusal);
        }
        self.marks.insert(path.to_path_buf());
        Ok(())
    }

    pub fn mark_all_but_suggested(&mut self) {
        self.marks.clear();
        for group in &self.groups {
            for (index, copy) in group.copies.iter().enumerate() {
                if index != group.keep && !copy.excluded {
                    self.marks.insert(copy.path.clone());
                }
            }
        }
    }

    pub fn clear_marks(&mut self) {
        self.marks.clear();
    }

    #[must_use]
    pub fn marked(&self) -> Vec<PathBuf> {
        self.groups
            .iter()
            .flat_map(|group| group.copies.iter())
            .filter(|copy| self.marks.contains(&copy.path))
            .map(|copy| copy.path.clone())
            .collect()
    }
}

struct Forward<'a> {
    progress: &'a dyn Fn(DuplicateProgress),
    current: Option<DuplicateProgress>,
}

impl DetectionObserver for Forward<'_> {
    fn stage(&mut self, stage: DetectionStage, files: Option<u64>) {
        let progress: DuplicateProgress = DuplicateProgress::start(stage, files);
        self.current = Some(progress);
        (self.progress)(progress);
    }

    fn file_done(&mut self, stage: DetectionStage) {
        if let Some(current) = self
            .current
            .as_mut()
            .filter(|current| current.stage == stage)
        {
            current.done = current.done.saturating_add(1);
            (self.progress)(*current);
        }
    }
}

pub fn detect_live(
    state_directory: Option<&Path>,
    config: Option<ValidatedConfig>,
    root: &Path,
    cancel: &CancellationToken,
    progress: &dyn Fn(DuplicateProgress),
) -> Result<DuplicateReview, String> {
    let config: ValidatedConfig = match config {
        Some(config) => config,
        None => svalnir_core::config::parse_and_validate("schema_version = 1\n")
            .result
            .map_err(|_| "the configuration template of this build is not valid".to_owned())?,
    };
    let root: PathBuf = std::fs::canonicalize(root)
        .map_err(|error| format!("the folder cannot be read: {error}"))?;
    let lossless: LosslessPath = LosslessPath::from_path(&root)
        .map_err(|_| "the folder has no exact path form".to_owned())?;
    let home: Option<PathBuf> = svalnir_agent::platform::account::process_account_source()
        .home_directory()
        .ok()
        .flatten()
        .and_then(|home| std::fs::canonicalize(home).ok());
    let home_text: Option<LosslessPath> = home
        .as_ref()
        .and_then(|home| LosslessPath::from_path(home).ok());
    let locations: ProtectedLocations =
        ProtectedLocations::resolve(home.as_deref(), state_directory);
    let excluded: ExcludedPaths = ExcludedPaths::resolve(config.protections(), home_text.as_ref());
    let consent = super::live::consent_gate(state_directory)
        .ok_or_else(|| "the home directory is not known".to_owned())?;
    let result_id: DuplicateResultId = DuplicateResultId::new(svalnir_agent::client::new_id("dup"))
        .map_err(|_| "no result identity can be made".to_owned())?;
    let request = DetectionRequest {
        result_id: &result_id,
        source: DetectionSource::Root { root: &lossless },
        consent: &consent,
        limits: DuplicateLimits {
            min_size: DEFAULT_MIN_SIZE,
            max_entries: EntryCount::new(20_000_000),
            max_candidates: DEFAULT_MAX_CANDIDATES,
            max_duration: None,
            max_groups: DEFAULT_MAX_GROUPS,
            max_members: DEFAULT_MAX_MEMBERS,
        },
        locations: &locations,
        excluded: &excluded,
    };
    let mut observer = Forward {
        progress,
        current: None,
    };
    let result: DuplicateResult = find_duplicates(&request, cancel, &WallScanClock, &mut observer)
        .map_err(|error| format!("the detection did not start: {error}"))?;
    let mut review: DuplicateReview = DuplicateReview::of_result(&result, home.as_deref());
    let saved: Result<(), String> = if result.completion == DuplicateCompletion::Cancelled {
        Err("the detection was cancelled, so its result is not saved".to_owned())
    } else {
        save(state_directory, &result)
    };
    match saved {
        Ok(()) => review.result_id = Some(result.result_id.to_string()),
        Err(problem) => review.save_problem = Some(problem),
    }
    Ok(review)
}

fn save(state_directory: Option<&Path>, result: &DuplicateResult) -> Result<(), String> {
    let directory: &Path =
        state_directory.ok_or_else(|| "the state directory is not known".to_owned())?;
    svalnir_agent::platform::account::verify_process_home().map_err(|error| error.to_string())?;
    svalnir_agent::client::create_state_directory(directory).map_err(|error| error.to_string())?;
    store::save(directory, result)
        .map(|_| ())
        .map_err(|error| format!("the result is not saved: {error}"))
}

#[must_use]
pub fn fixture_review(root: &Path, home: &Path) -> DuplicateReview {
    const MIB: u64 = 1024 * 1024;
    let copy = |path: &str| CopyView {
        path: root.join(path),
        excluded: false,
    };
    let digest = |seed: u8| format!("sha256:{}", format!("{seed:02x}").repeat(32));
    let groups: Vec<GroupView> = vec![
        GroupView::new(
            digest(1),
            6_420 * MIB,
            Ok(6_420 * MIB),
            false,
            vec![
                copy("Downloads/macOS-installer.dmg"),
                copy("Documents/Installers/macOS-installer.dmg"),
            ],
            Some(home),
        ),
        GroupView::new(
            digest(2),
            48 * MIB,
            Ok(96 * MIB),
            false,
            vec![
                copy("Pictures/Trip/IMG_2041 copy.heic"),
                copy("Pictures/Trip/IMG_2041.heic"),
                copy("Desktop/IMG_2041 (1).heic"),
            ],
            Some(home),
        ),
        GroupView::new(
            digest(3),
            820 * MIB,
            Ok(820 * MIB),
            false,
            vec![
                copy("Developer/archive/2024/assets/model.bin"),
                copy("Developer/assets/model.bin"),
            ],
            Some(home),
        ),
        GroupView::new(
            digest(4),
            1_310 * MIB,
            Ok(0),
            true,
            vec![copy("Movies/clip.mov"), copy("Movies/clip copy.mov")],
            Some(home),
        ),
        GroupView::new(
            digest(5),
            12 * MIB,
            Ok(12 * MIB),
            false,
            vec![
                CopyView {
                    path: root.join("Documents/Tax/2025/return.pdf"),
                    excluded: true,
                },
                copy("Downloads/return.pdf"),
            ],
            Some(home),
        ),
        GroupView::new(
            digest(6),
            3 * MIB,
            Err("private_size_not_reported".to_owned()),
            false,
            vec![copy("Music/loop.wav"), copy("Music/Samples/loop.wav")],
            Some(home),
        ),
    ];
    let mut review =
        DuplicateReview::new(root.to_path_buf(), DuplicateCompletion::Complete, groups);
    review.files_examined = 48_212;
    review.result_id = Some("dup_fixture_1".to_owned());
    review
}

#[cfg(test)]
mod tests {
    use super::{
        CopyView, DuplicateReview, GroupView, MarkRefusal, fixture_review, has_copy_suffix,
        suggested_keep,
    };
    use std::path::{Path, PathBuf};
    use svalnir_core::duplicate::DuplicateCompletion;

    fn keep(paths: &[&str]) -> Option<usize> {
        let paths: Vec<&Path> = paths.iter().map(Path::new).collect();
        suggested_keep(&paths, Some(Path::new("/Users/u")))
    }

    #[test]
    fn the_copy_suffixes_are_the_defined_set() {
        for name in [
            "a copy.txt",
            "a copy 2.txt",
            "a copy 12",
            "a (1).pdf",
            "a (23)",
        ] {
            assert!(has_copy_suffix(Path::new(name)), "{name}");
        }
        for name in [
            "a.txt",
            "copy.txt",
            "a copy2.txt",
            "a (x).pdf",
            "a ().pdf",
            "a-1.txt",
            "a 2.txt",
            "a copy .txt",
            "photo copy.tar.gz",
        ] {
            assert!(!has_copy_suffix(Path::new(name)), "{name}");
        }
    }

    #[test]
    fn temporary_locations_match_absolute_components_with_either_root() {
        for prefix in ["", "/private"] {
            for folder in ["tmp", "var/tmp", "var/folders"] {
                let path = PathBuf::from(format!("{prefix}/{folder}"));
                assert!(super::in_transient_folder(&path.join("x"), None));
                assert!(!super::in_transient_folder(
                    &path.with_extension("old"),
                    None
                ));
                assert!(!super::in_transient_folder(Path::new(folder), None));
            }
        }
    }

    #[test]
    fn the_suggested_copy_follows_the_fixed_order() {
        assert_eq!(
            keep(&[
                "/Users/u/Downloads/a.iso",
                "/Users/u/Documents/long/folder/a copy.iso"
            ]),
            Some(1)
        );
        assert_eq!(
            keep(&["/private/var/folders/x/a.iso", "/Users/u/b/a copy.iso"]),
            Some(1)
        );
        assert_eq!(keep(&["/tmp/a.iso", "/Users/u/Documents/a.iso"]), Some(1));
        assert_eq!(
            keep(&["/Users/u/a copy.txt", "/Users/u/long/folder/a.txt"]),
            Some(1)
        );
        assert_eq!(
            keep(&["/Users/u/a (1).txt", "/Users/u/folder/a.txt"]),
            Some(1)
        );
        assert_eq!(
            keep(&["/Users/u/folder/a.txt", "/Users/u/f/a.txt"]),
            Some(1)
        );
        assert_eq!(keep(&["/Users/u/a/x.txt", "/Users/u/b/x.txt"]), Some(0));
        assert_eq!(keep(&["/Users/u/Downloads/a.txt", "/tmp/a.txt"]), Some(1));
        assert_eq!(keep(&[]), None);
    }

    #[test]
    fn a_name_like_downloads_outside_the_home_folder_is_not_downloads() {
        assert_eq!(
            keep(&[
                "/Volumes/D/Downloads/a.txt",
                "/Users/u/xxxxxxxxxxxxxx/a.txt"
            ]),
            Some(0)
        );
        assert_eq!(
            keep(&["/Users/u/Downloads2/a.txt", "/Users/u/xxxxxxxxxx/a.txt"]),
            Some(0)
        );
    }

    fn group(paths: &[&str]) -> GroupView {
        GroupView::new(
            "sha256:00".to_owned(),
            10,
            Ok(10),
            false,
            paths
                .iter()
                .map(|path| CopyView {
                    path: PathBuf::from(path),
                    excluded: false,
                })
                .collect(),
            None,
        )
    }

    #[test]
    fn the_last_unmarked_copy_of_a_group_cannot_be_marked() {
        let mut review = DuplicateReview::new(
            PathBuf::from("/r"),
            DuplicateCompletion::Complete,
            vec![group(&["/r/a", "/r/b", "/r/c"]), group(&["/r/x", "/r/y"])],
        );
        assert_eq!(review.toggle(Path::new("/r/a")), Ok(()));
        assert_eq!(review.toggle(Path::new("/r/b")), Ok(()));
        assert_eq!(
            review.mark_refusal(Path::new("/r/c")),
            Some(MarkRefusal::LastCopy)
        );
        assert_eq!(review.toggle(Path::new("/r/c")), Err(MarkRefusal::LastCopy));
        assert!(!review.is_marked(Path::new("/r/c")));
        assert_eq!(review.toggle(Path::new("/r/y")), Ok(()));
        assert_eq!(review.toggle(Path::new("/r/x")), Err(MarkRefusal::LastCopy));
        assert_eq!(
            review.marked(),
            vec![
                PathBuf::from("/r/a"),
                PathBuf::from("/r/b"),
                PathBuf::from("/r/y")
            ]
        );
        assert_eq!(review.toggle(Path::new("/r/a")), Ok(()));
        assert_eq!(review.toggle(Path::new("/r/c")), Ok(()));
        assert_eq!(review.toggle(Path::new("/r/a")), Err(MarkRefusal::LastCopy));
        assert_eq!(review.toggle(Path::new("/r/z")), Err(MarkRefusal::NotACopy));
    }

    #[test]
    fn marking_all_but_the_suggested_copies_keeps_each_suggested_and_excluded_copy() {
        let mut review = fixture_review(Path::new("/Users/fixture"), Path::new("/Users/fixture"));
        review.mark_all_but_suggested();
        for group in &review.groups {
            assert!(
                group
                    .copies
                    .iter()
                    .any(|copy| !review.is_marked(&copy.path))
            );
            assert!(!review.is_marked(&group.copies[group.keep].path));
        }
        let tax = Path::new("/Users/fixture/Documents/Tax/2025/return.pdf");
        assert!(!review.is_marked(tax));
        assert_eq!(review.mark_refusal(tax), Some(MarkRefusal::Excluded));
        review.clear_marks();
        assert_eq!(review.marked(), Vec::<PathBuf>::new());
    }

    #[test]
    fn the_fixture_groups_suggest_the_copy_of_each_rule_of_the_order() {
        let review = fixture_review(Path::new("/Users/fixture"), Path::new("/Users/fixture"));
        let kept: Vec<String> = review
            .groups
            .iter()
            .map(|group| group.copies[group.keep].path.display().to_string())
            .collect();
        assert!(
            kept.contains(&"/Users/fixture/Documents/Installers/macOS-installer.dmg".to_owned())
        );
        assert!(kept.contains(&"/Users/fixture/Pictures/Trip/IMG_2041.heic".to_owned()));
        assert!(kept.contains(&"/Users/fixture/Developer/assets/model.bin".to_owned()));
        assert_eq!(review.groups[0].reclaim, Ok(6_420 * 1024 * 1024));
        assert_eq!(review.reclaim_unavailable, 1);
    }
}
