//! Fixture tests of `git.linked-worktree`. Each test makes a home
//! directory and disposable Git repositories in a temporary directory; no
//! test reads or changes a repository of the host.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use svalnir_core::process::Uid;
use svalnir_core::rule::{LifecycleState, RootBase, RuleMode, RuleRefusal, RuleRegistry};
use tempfile::TempDir;

use super::index::{compare, parse};
use super::{
    Evidence, Landed, UntrackedFiles, WorktreeHead, WorktreeHost, WorktreeInspection,
    WorktreeLimits, WorktreePresence, WorktreeReport, WorktreeVerdict,
};
use crate::protection::ProtectedLocations;
use crate::rules::ReviewedRules;
use crate::rules::fixture::{automatic_eviction_validated, manual_action_validated};
use crate::rules::git::{GitTool, GitToolProblem};
use crate::rules::projects::{RootSource, SearchRoots};
use crate::scan::CancellationToken;

struct Home {
    _directory: TempDir,
    path: PathBuf,
    locations: ProtectedLocations,
    principal: Uid,
    git: GitTool,
}

impl Home {
    fn new() -> Self {
        let directory: TempDir = TempDir::new().unwrap();
        let path: PathBuf = fs::canonicalize(directory.path()).unwrap();
        let state: PathBuf = path.join("Library/Application Support/Svalnir");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(path.join("Code")).unwrap();
        let principal: Uid = Uid::new(fs::metadata(&path).unwrap().uid());
        Self {
            locations: ProtectedLocations::from_resolved(Some(path.clone()), Some(state)),
            _directory: directory,
            path,
            principal,
            git: GitTool::locate().expect("the developer tools of the host have Git"),
        }
    }

    fn write(&self, relative: &str, content: &[u8]) {
        let path: PathBuf = self.path.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Runs the Git of the test in `directory`, with no configuration of
    /// the host.
    fn git(&self, directory: &str, arguments: &[&str]) {
        let status = Command::new(self.git.executable())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.path)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .current_dir(self.path.join(directory))
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(arguments)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git {arguments:?} in {directory}");
    }

    /// A repository `Code/repo` with one commit.
    fn repository(&self) {
        self.write("Code/repo/README", b"start\n");
        self.write("Code/repo/.gitignore", b"*.log\n");
        self.git("Code/repo", &["init", "-q"]);
        self.git("Code/repo", &["add", "-A"]);
        self.git("Code/repo", &["commit", "-q", "-m", "start"]);
    }

    /// A linked worktree `Code/NAME` on a new branch `NAME`.
    fn worktree(&self, name: &str) {
        self.git(
            "Code/repo",
            &["worktree", "add", "-q", "-b", name, &format!("../{name}")],
        );
    }

    /// Waits until the second of the last index write has passed, then
    /// lets Git refresh the index of each worktree, so that no entry is
    /// racy.
    fn settle(&self, worktrees: &[&str]) {
        std::thread::sleep(Duration::from_millis(1_100));
        for worktree in worktrees {
            self.git(&format!("Code/{worktree}"), &["status", "--porcelain"]);
        }
    }

    fn inspect_with(&self, git: Result<&GitTool, GitToolProblem>) -> WorktreeInspection {
        self.inspect_with_branches(git, &[])
    }

    /// The inspection with the fallback names `branches` of the default
    /// branch.
    fn inspect_with_branches(
        &self,
        git: Result<&GitTool, GitToolProblem>,
        branches: &[String],
    ) -> WorktreeInspection {
        let registry: ReviewedRules = ReviewedRules::new().unwrap();
        registry.worktrees().inspect(
            WorktreeHost {
                principal: self.principal,
                locations: &self.locations,
                user_exclusions: &[],
                git,
                default_branches: branches,
            },
            &SearchRoots::new(vec![PathBuf::from("Code")]).unwrap(),
            WorktreeLimits::default(),
            &CancellationToken::new(),
        )
    }

    fn inspect(&self) -> WorktreeInspection {
        self.inspect_with(Ok(&self.git))
    }
}

fn worktree<'a>(inspection: &'a WorktreeInspection, name: &str) -> &'a WorktreeReport {
    inspection
        .repositories
        .iter()
        .flat_map(|repository| &repository.worktrees)
        .find(|worktree| worktree.name == name)
        .unwrap_or_else(|| panic!("no worktree {name}: {:#?}", inspection.repositories))
}

#[test]
fn the_rule_is_proposed_with_the_inspection_and_the_manual_trash_modes() {
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let rule = registry.worktrees().rule();
    assert_eq!(rule.reference.id.as_str(), "git.linked-worktree");
    assert_eq!(rule.reference.revision.as_str(), "r2");
    assert_eq!(rule.modes, [RuleMode::Inspection, RuleMode::ManualTrash]);
    assert_eq!(rule.roots[0].base, RootBase::UserSelected);
    // A released build permits no mode of the rule.
    for mode in RuleMode::ALL {
        assert_eq!(
            registry
                .resolve(&rule.reference, "git-linked-worktree", &mode)
                .err(),
            Some(RuleRefusal::ModeNotValidated)
        );
    }
    // A test build gets at most the manual state: the rule has no
    // automatic mode.
    for state in [manual_action_validated(), automatic_eviction_validated()] {
        let registry: ReviewedRules = ReviewedRules::with_fixture_lifecycle(&state).unwrap();
        let rule = registry.worktrees().rule();
        assert!(matches!(
            rule.layouts[0].lifecycle,
            LifecycleState::ManualActionValidated { .. }
        ));
        assert!(
            registry
                .resolve(
                    &rule.reference,
                    "git-linked-worktree",
                    &RuleMode::ManualTrash
                )
                .is_ok()
        );
        assert_eq!(
            registry
                .resolve(
                    &rule.reference,
                    "git-linked-worktree",
                    &RuleMode::AutomaticEviction
                )
                .err(),
            Some(RuleRefusal::ModeNotValidated)
        );
    }
}

#[test]
fn each_linked_worktree_reports_the_work_that_a_removal_would_lose() {
    let home = Home::new();
    home.repository();
    for name in ["clean", "staged", "dirty", "untracked"] {
        home.worktree(name);
    }
    home.git(
        "Code/repo",
        &["worktree", "add", "-q", "--detach", "../detached"],
    );
    home.settle(&["clean", "staged", "dirty", "untracked", "detached"]);
    home.write("Code/staged/README", b"staged change\n");
    home.git("Code/staged", &["add", "README"]);
    home.write("Code/dirty/README", b"a change that no commit has\n");
    home.write("Code/untracked/notes.txt", b"notes\n");
    home.write("Code/detached/new.txt", b"new\n");
    home.git("Code/detached", &["add", "new.txt"]);
    home.git("Code/detached", &["commit", "-q", "-m", "only here"]);
    home.git("Code/repo", &["worktree", "lock", "../clean"]);
    let records: PathBuf = home.path.join("Code/repo/.git/worktrees");
    let indexes = || {
        ["clean", "staged", "dirty", "untracked", "detached"]
            .map(|name| fs::read(records.join(name).join("index")).unwrap())
    };
    let before = indexes();

    let inspection: WorktreeInspection = home.inspect();
    // No query wrote an index.
    assert_eq!(indexes(), before);
    assert_eq!(inspection.repositories.len(), 1);
    assert_eq!(
        inspection.repositories[0].work_tree,
        home.path.join("Code/repo")
    );
    assert_eq!(inspection.repositories[0].worktrees.len(), 5);

    let clean = worktree(&inspection, "clean");
    assert_eq!(clean.path, Some(home.path.join("Code/clean")));
    assert_eq!(
        clean.head,
        WorktreeHead::Branch {
            name: "clean".to_owned()
        }
    );
    assert!(clean.locked);
    assert_eq!(clean.presence, WorktreePresence::Present);
    assert_eq!(clean.staged_changes, Evidence::Known(false));
    assert_eq!(clean.changed_files, Evidence::Known(0));
    assert_eq!(
        clean.untracked_files,
        Evidence::Known(UntrackedFiles {
            count: 0,
            more: false
        })
    );
    assert_eq!(clean.unique_commits, Evidence::Known(0));
    assert_eq!(clean.verdict, WorktreeVerdict::NoWorkSeen);

    let staged = worktree(&inspection, "staged");
    assert_eq!(staged.staged_changes, Evidence::Known(true));
    assert_eq!(staged.verdict, WorktreeVerdict::HasWork);

    let dirty = worktree(&inspection, "dirty");
    assert_eq!(dirty.staged_changes, Evidence::Known(false));
    assert_eq!(dirty.changed_files, Evidence::Known(1));
    assert_eq!(dirty.verdict, WorktreeVerdict::HasWork);
    assert!(dirty.owner_workflow.contains("git worktree remove"));

    let untracked = worktree(&inspection, "untracked");
    assert_eq!(
        untracked.untracked_files,
        Evidence::Known(UntrackedFiles {
            count: 1,
            more: false
        })
    );
    assert_eq!(untracked.verdict, WorktreeVerdict::HasWork);

    let detached = worktree(&inspection, "detached");
    assert!(matches!(detached.head, WorktreeHead::Detached { .. }));
    assert_eq!(detached.unique_commits, Evidence::Known(1));
    assert_eq!(detached.verdict, WorktreeVerdict::HasWork);

    // The inspection changed nothing.
    assert_eq!(
        fs::read(home.path.join("Code/dirty/README")).unwrap(),
        b"a change that no commit has\n"
    );
    assert!(home.path.join("Code/untracked/notes.txt").exists());
}

#[test]
fn a_worktree_whose_directory_is_absent_keeps_its_commits_in_the_report() {
    let home = Home::new();
    home.repository();
    home.git(
        "Code/repo",
        &["worktree", "add", "-q", "--detach", "../gone"],
    );
    home.write("Code/gone/new.txt", b"new\n");
    home.git("Code/gone", &["add", "new.txt"]);
    home.git("Code/gone", &["commit", "-q", "-m", "only here"]);
    fs::remove_dir_all(home.path.join("Code/gone")).unwrap();
    let inspection: WorktreeInspection = home.inspect();
    let gone = worktree(&inspection, "gone");
    assert_eq!(gone.presence, WorktreePresence::Missing);
    assert_eq!(gone.unique_commits, Evidence::Known(1));
    assert!(matches!(gone.changed_files, Evidence::Unknown(_)));
    assert_eq!(gone.verdict, WorktreeVerdict::HasWork);
    assert!(gone.owner_workflow.contains("git worktree prune"));
}

#[test]
fn with_no_trusted_git_no_worktree_shows_the_absence_of_work() {
    let home = Home::new();
    home.repository();
    home.worktree("clean");
    let inspection: WorktreeInspection = home.inspect_with(Err(GitToolProblem::NotInstalled));
    let clean = worktree(&inspection, "clean");
    assert_eq!(clean.staged_changes, Evidence::Unknown("git_not_available"));
    assert_eq!(clean.unique_commits, Evidence::Unknown("git_not_available"));
    assert_eq!(clean.verdict, WorktreeVerdict::NotKnown);
}

#[test]
fn a_repository_with_no_linked_worktree_and_a_symbolic_link_are_not_reported() {
    let home = Home::new();
    home.repository();
    // A repository outside the search root with a worktree, behind a
    // symbolic link of the search root.
    home.write("Other/repo/README", b"x\n");
    home.git("Other/repo", &["init", "-q"]);
    home.git("Other/repo", &["add", "-A"]);
    home.git("Other/repo", &["commit", "-q", "-m", "x"]);
    home.git(
        "Other/repo",
        &["worktree", "add", "-q", "-b", "feature", "../feature"],
    );
    symlink(home.path.join("Other"), home.path.join("Code/other")).unwrap();
    let inspection: WorktreeInspection = home.inspect();
    assert_eq!(inspection.repositories, []);
}

#[test]
fn the_index_reader_reads_each_version_and_refuses_another_form() {
    let home = Home::new();
    home.repository();
    home.write("Code/repo/a/b/c.txt", b"c\n");
    home.write("Code/repo/a/d.txt", b"d\n");
    home.git("Code/repo", &["add", "-A"]);
    home.git("Code/repo", &["commit", "-q", "-m", "more"]);
    for version in ["2", "3", "4"] {
        home.git("Code/repo", &["update-index", "--index-version", version]);
        let bytes: Vec<u8> = fs::read(home.path.join("Code/repo/.git/index")).unwrap();
        let entries = parse(&bytes).unwrap();
        let paths: Vec<&[u8]> = entries.iter().map(|entry| entry.path.as_slice()).collect();
        assert_eq!(
            paths,
            [
                b".gitignore".as_slice(),
                b"README",
                b"a/b/c.txt",
                b"a/d.txt"
            ],
            "version {version}"
        );
    }
    let bytes: Vec<u8> = fs::read(home.path.join("Code/repo/.git/index")).unwrap();
    assert!(parse(&bytes[..bytes.len() - 1]).is_err());
    assert!(parse(b"DIRC\0\0\0\x05\0\0\0\0").is_err());
    assert!(parse(b"not an index").is_err());
    // An entry whose file is absent is a change; an entry whose path
    // leaves the work tree is refused.
    let mut entries = parse(&bytes).unwrap();
    fs::remove_file(home.path.join("Code/repo/a/d.txt")).unwrap();
    let changed = compare(
        &entries,
        &home.path.join("Code/repo"),
        i64::MAX,
        std::time::Instant::now() + Duration::from_secs(10),
    )
    .unwrap();
    assert!(changed.changed >= 1);
    entries[0].path = b"../outside".to_vec();
    assert_eq!(
        compare(
            &entries,
            &home.path.join("Code/repo"),
            i64::MAX,
            std::time::Instant::now() + Duration::from_secs(10),
        ),
        Err("index_path_not_plain")
    );
}

#[test]
fn a_local_edit_that_skip_worktree_hides_is_a_change() {
    let home = Home::new();
    home.repository();
    home.worktree("hidden");
    home.git(
        "Code/hidden",
        &["update-index", "--skip-worktree", "README"],
    );
    home.settle(&["hidden"]);
    home.write(
        "Code/hidden/README",
        b"a local edit that Git does not show\n",
    );
    let inspection: WorktreeInspection = home.inspect();
    let hidden = worktree(&inspection, "hidden");
    assert_eq!(hidden.staged_changes, Evidence::Known(false));
    assert_eq!(hidden.changed_files, Evidence::Known(1));
    assert_eq!(hidden.verdict, WorktreeVerdict::HasWork);
}

#[test]
fn a_worktree_in_a_user_exclusion_is_not_read() {
    let home = Home::new();
    home.repository();
    home.git(
        "Code/repo",
        &["worktree", "add", "-q", "-b", "private", "../../Private/wt"],
    );
    let exclusions: Vec<PathBuf> = vec![home.path.join("Private")];
    let registry: ReviewedRules = ReviewedRules::new().unwrap();
    let inspection: WorktreeInspection = registry.worktrees().inspect(
        WorktreeHost {
            principal: home.principal,
            locations: &home.locations,
            user_exclusions: &exclusions,
            git: Ok(&home.git),
            default_branches: &[],
        },
        &SearchRoots::new(vec![PathBuf::from("Code")]).unwrap(),
        WorktreeLimits::default(),
        &CancellationToken::new(),
    );
    let private = worktree(&inspection, "wt");
    assert_eq!(private.presence, WorktreePresence::Excluded);
    assert!(matches!(private.changed_files, Evidence::Unknown(_)));
    assert!(matches!(private.untracked_files, Evidence::Unknown(_)));
    assert_eq!(private.verdict, WorktreeVerdict::NotKnown);
}

#[test]
fn an_index_with_paths_longer_than_the_bound_is_refused() {
    // A version 2 index with one entry whose path is 5000 bytes.
    let path: Vec<u8> = vec![b'a'; 5000];
    let mut bytes: Vec<u8> = b"DIRC".to_vec();
    bytes.extend_from_slice(&2_u32.to_be_bytes());
    bytes.extend_from_slice(&1_u32.to_be_bytes());
    bytes.extend_from_slice(&[0; 40]);
    bytes.extend_from_slice(&[0; 20]);
    bytes.extend_from_slice(&0x0fff_u16.to_be_bytes());
    bytes.extend_from_slice(&path);
    let size: usize = 62 + path.len();
    bytes.extend(std::iter::repeat_n(0, ((size + 8) & !7) - size));
    bytes.extend_from_slice(&[0; 20]);
    assert_eq!(parse(&bytes), Err("index_paths_too_large"));
}

#[test]
fn the_entries_that_git_ignores_are_reported_apart_from_the_verdict() {
    let home = Home::new();
    home.repository();
    home.worktree("ignored");
    home.settle(&["ignored"]);
    home.write("Code/ignored/debug.log", b"log\n");
    let inspection: WorktreeInspection = home.inspect();
    // A file that Git ignores is reported apart and is not in the
    // verdict; the workflow says that a removal deletes it.
    let ignored = worktree(&inspection, "ignored");
    assert_eq!(ignored.verdict, WorktreeVerdict::NoWorkSeen);
    assert_eq!(
        ignored.ignored_entries,
        Evidence::Known(UntrackedFiles {
            count: 1,
            more: false
        })
    );
    assert!(ignored.owner_workflow.contains("status --ignored"));
}

#[test]
fn a_record_whose_commondir_names_another_directory_has_no_query() {
    let home = Home::new();
    home.repository();
    home.worktree("moved");
    let commondir: PathBuf = home.path.join("Code/repo/.git/worktrees/moved/commondir");
    assert_eq!(fs::read(&commondir).unwrap(), b"../..\n");
    fs::write(&commondir, b"/tmp/elsewhere\n").unwrap();
    let inspection: WorktreeInspection = home.inspect();
    let moved = worktree(&inspection, "moved");
    assert_eq!(
        moved.unique_commits,
        Evidence::Unknown("commondir_not_matching")
    );
    assert_eq!(
        moved.staged_changes,
        Evidence::Unknown("commondir_not_matching")
    );
    assert_eq!(moved.verdict, WorktreeVerdict::NotKnown);
}

#[test]
fn the_fact_landed_compares_head_with_the_default_branch_of_the_repository() {
    let home = Home::new();
    home.repository();
    home.worktree("merged");
    home.worktree("ahead");
    home.write("Code/ahead/new.txt", b"new\n");
    home.git("Code/ahead", &["add", "new.txt"]);
    home.git("Code/ahead", &["commit", "-q", "-m", "not in main"]);

    // A repository with no remote has no default branch.
    let inspection: WorktreeInspection = home.inspect();
    assert_eq!(
        worktree(&inspection, "merged").landed,
        Evidence::Unknown("default_branch_not_known")
    );

    // The default branch as a clone records it, with no fetch.
    home.git(
        "Code/repo",
        &["update-ref", "refs/remotes/origin/main", "refs/heads/main"],
    );
    home.git(
        "Code/repo",
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    let inspection: WorktreeInspection = home.inspect();
    let merged = worktree(&inspection, "merged");
    assert_eq!(merged.landed, Evidence::Known(Landed::Yes));
    assert_eq!(merged.verdict, WorktreeVerdict::NoWorkSeen);
    let ahead = worktree(&inspection, "ahead");
    assert_eq!(ahead.landed, Evidence::Known(Landed::No));
    // The fact is not in the verdict: the local branch `ahead` has the
    // commit, so no work is seen although the commit is not landed.
    assert_eq!(ahead.verdict, WorktreeVerdict::NoWorkSeen);

    // A commit of a branch that the default branch then gets is landed.
    home.git(
        "Code/repo",
        &["update-ref", "refs/remotes/origin/main", "refs/heads/ahead"],
    );
    let inspection: WorktreeInspection = home.inspect();
    assert_eq!(
        worktree(&inspection, "ahead").landed,
        Evidence::Known(Landed::Yes)
    );

    // A default branch that names an absent reference is not known.
    home.git(
        "Code/repo",
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/gone",
        ],
    );
    let inspection: WorktreeInspection = home.inspect();
    assert_eq!(
        worktree(&inspection, "merged").landed,
        Evidence::Unknown("git_query_failed")
    );

    // With no trusted Git, the fact is not known.
    let inspection: WorktreeInspection = home.inspect_with(Err(GitToolProblem::NotInstalled));
    assert_eq!(
        worktree(&inspection, "merged").landed,
        Evidence::Unknown("git_not_available")
    );
}

#[test]
fn a_repository_with_no_remote_head_compares_with_the_first_local_branch_of_the_list() {
    let home = Home::new();
    home.repository();
    home.worktree("merged");
    home.worktree("ahead");
    home.write("Code/ahead/new.txt", b"new\n");
    home.git("Code/ahead", &["add", "new.txt"]);
    home.git("Code/ahead", &["commit", "-q", "-m", "not in main"]);
    let list =
        |names: &[&str]| -> Vec<String> { names.iter().map(|name| (*name).to_owned()).collect() };

    // The default list: `main` exists, so it is the comparison.
    let inspection = home.inspect_with_branches(Ok(&home.git), &list(&["main", "master"]));
    assert_eq!(
        worktree(&inspection, "merged").landed,
        Evidence::Known(Landed::Yes)
    );
    assert_eq!(
        worktree(&inspection, "ahead").landed,
        Evidence::Known(Landed::No)
    );

    // The first name of the list that exists: `trunk` does not, `ahead`
    // does, and the commit of `ahead` is then landed.
    let inspection = home.inspect_with_branches(Ok(&home.git), &list(&["trunk", "ahead", "main"]));
    assert_eq!(
        worktree(&inspection, "ahead").landed,
        Evidence::Known(Landed::Yes)
    );

    // No name of the list exists, and an empty list turns the fallback off.
    for names in [list(&["trunk", "master"]), Vec::new()] {
        let inspection = home.inspect_with_branches(Ok(&home.git), &names);
        assert_eq!(
            worktree(&inspection, "merged").landed,
            Evidence::Unknown("default_branch_not_known")
        );
    }

    // A name that is not a branch name is skipped, never passed to Git.
    let inspection = home.inspect_with_branches(Ok(&home.git), &list(&["--all", "main"]));
    assert_eq!(
        worktree(&inspection, "merged").landed,
        Evidence::Known(Landed::Yes)
    );

    // `refs/remotes/origin/HEAD` comes first: with it, the list is not read.
    home.git(
        "Code/repo",
        &["update-ref", "refs/remotes/origin/main", "refs/heads/ahead"],
    );
    home.git(
        "Code/repo",
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    let inspection = home.inspect_with_branches(Ok(&home.git), &list(&["main"]));
    assert_eq!(
        worktree(&inspection, "ahead").landed,
        Evidence::Known(Landed::Yes)
    );
}

#[test]
fn the_default_branch_is_one_remote_tracking_reference() {
    use super::inspect::default_branch;
    assert_eq!(
        default_branch(b"refs/remotes/origin/main\n").as_deref(),
        Some("refs/remotes/origin/main")
    );
    for refused in [
        &b"refs/heads/main\n"[..],
        b"refs/remotes/\n",
        b"refs/remotes/origin/main\nmore\n",
        b"refs/remotes/origin/a..b\n",
        b"refs/remotes/origin/main^\n",
        b"refs/remotes/origin/m ain\n",
        b"--output=x\n",
        b"\xff\n",
    ] {
        assert_eq!(default_branch(refused), None, "{refused:?}");
    }
}

impl Home {
    fn inspect_roots(&self, roots: &SearchRoots) -> WorktreeInspection {
        let registry: ReviewedRules = ReviewedRules::new().unwrap();
        registry.worktrees().inspect(
            WorktreeHost {
                principal: self.principal,
                locations: &self.locations,
                user_exclusions: &[],
                git: Ok(&self.git),
                default_branches: &[],
            },
            roots,
            WorktreeLimits::default(),
            &CancellationToken::new(),
        )
    }

    /// A directory `relative` with a `.git` file that names `record`.
    fn linked_directory(&self, relative: &str, record: &std::path::Path) {
        self.write(
            &format!("{relative}/.git"),
            format!("gitdir: {}\n", record.display()).as_bytes(),
        );
    }
}

/// The roots of the request with the catalog of the configuration `text`.
fn catalog_roots(home: &Home, text: &str) -> SearchRoots {
    let validation = svalnir_core::config::parse_and_validate(text);
    let config = validation.config().unwrap().clone();
    let host = crate::rules::DiscoveryHost::manual(home.principal, home.locations.clone(), &config);
    crate::client::cleanup::worktree_roots(&config, &host, &SearchRoots::new(Vec::new()).unwrap())
}

#[test]
fn the_worktree_folders_of_coding_tools_are_search_roots_with_the_tool_and_the_orphans() {
    let home = Home::new();
    home.repository();
    // A worktree of Codex, whose repository is outside each search root.
    fs::create_dir_all(home.path.join(".codex/worktrees/a1b2")).unwrap();
    let codex: PathBuf = home.path.join(".codex/worktrees/a1b2/repo");
    home.git(
        "Code/repo",
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "codex-task",
            codex.to_str().unwrap(),
        ],
    );
    // Two worktrees of Cursor that lost their record or their repository.
    let records: PathBuf = home.path.join("Code/repo/.git/worktrees");
    home.linked_directory(".cursor/worktrees/repo/gone", &records.join("gone"));
    home.linked_directory(
        ".cursor/worktrees/old/lost",
        &home.path.join("Code/old/.git/worktrees/lost"),
    );
    // A submodule is not a worktree.
    home.linked_directory(
        ".cursor/worktrees/repo/module",
        &home.path.join("Code/repo/.git/modules/module"),
    );

    let roots: SearchRoots = catalog_roots(&home, "schema_version = 1\n");
    // The folders of Conductor and of Grok Build do not exist: no root, no
    // error.
    let sources: Vec<&RootSource> = roots.entries().iter().map(|entry| &entry.source).collect();
    assert_eq!(
        sources,
        [
            &RootSource::ToolCatalog { tool: "codex" },
            &RootSource::ToolCatalog { tool: "cursor" },
        ]
    );
    let inspection: WorktreeInspection = home.inspect_roots(&roots);
    assert_eq!(inspection.roots.len(), 2);
    let task = worktree(&inspection, "repo");
    assert_eq!(task.tool, Some("codex"));
    assert_eq!(task.presence, WorktreePresence::Present);
    assert_eq!(task.verdict, WorktreeVerdict::NoWorkSeen);
    assert_eq!(inspection.repositories.len(), 1);
    assert_eq!(
        inspection.repositories[0].git_dir,
        home.path.join("Code/repo/.git")
    );
    let orphans: Vec<(&str, &str)> = inspection
        .orphans
        .iter()
        .map(|orphan| (orphan.reason, orphan.tool))
        .collect();
    assert_eq!(
        orphans,
        [("repository_gone", "cursor"), ("record_gone", "cursor")]
    );

    // The key turns the catalog off.
    let off: SearchRoots = catalog_roots(
        &home,
        "schema_version = 1\n[cleanup.projects]\nworktree_tool_folders = false\n",
    );
    assert!(off.is_empty());
    let inspection: WorktreeInspection = home.inspect_roots(&off);
    assert_eq!(inspection.repositories, []);
    assert_eq!(inspection.orphans, []);

    // A search root of the request that holds a catalog folder walks it as
    // its own; the catalog folder is left out.
    let covering: SearchRoots = super::with_tool_folders(
        &SearchRoots::new(vec![PathBuf::from(".codex")]).unwrap(),
        &home.path,
    );
    assert_eq!(covering.entries().len(), 2);
    assert_eq!(covering.dropped().len(), 1);
}

#[test]
fn with_no_folder_of_the_catalog_there_is_no_root_and_no_error() {
    let home = Home::new();
    let roots: SearchRoots = catalog_roots(&home, "schema_version = 1\n");
    assert!(roots.is_empty());
    assert_eq!(roots.dropped(), []);
}

/// The plan of the worktree at `relative` with the rules `registry`, as the
/// client makes it, with the use state `state`.
fn plan_with(
    home: &Home,
    registry: &ReviewedRules,
    relative: &str,
    with_work: bool,
    state: crate::rules::fixture::FixtureUse,
) -> Result<crate::client::cleanup::WorktreePlan, crate::client::cleanup::WorktreePlanError> {
    use svalnir_core::action::{ClientRole, Principal};
    use svalnir_core::id::{BootId, ClockDomainId, PolicyRevisionId};
    use svalnir_core::policy::{ContinuityGeneration, EvaluationClock};
    use svalnir_core::time::{MonotonicNanos, WallTime};

    let config = svalnir_core::config::parse_and_validate("schema_version = 1\n")
        .config()
        .unwrap()
        .clone();
    let host = crate::rules::DiscoveryHost::manual(home.principal, home.locations.clone(), &config);
    let environment = crate::rules::fixture::FixtureEnvironment::days_later(0);
    environment.set_use(state);
    let principal = Principal {
        uid: home.principal,
        session: None,
        role: ClientRole::Cli,
        client_name: None,
    };
    let clock = EvaluationClock {
        now: MonotonicNanos::new(1_000_000_000_000),
        clock_domain: ClockDomainId::new("clock_main").unwrap(),
        boot_id: BootId::new("boot_1").unwrap(),
        continuity: ContinuityGeneration::new(0),
        last_discontinuity: None,
    };
    let revision = PolicyRevisionId::new("policy_1").unwrap();
    crate::client::cleanup::plan_worktree(
        registry,
        &host,
        &environment,
        &home.path.join(relative),
        with_work,
        &crate::client::cleanup::ManualPlanInputs {
            plan_text: "plan_worktree",
            principal: &principal,
            policy_revision: &revision,
            config: &config,
            clock: &clock,
            created_wall: WallTime::from_unix(1_800_000_000, 0).unwrap(),
            home_directory: None,
        },
    )
}

fn fixture_rules() -> ReviewedRules {
    ReviewedRules::with_fixture_lifecycle(&manual_action_validated()).unwrap()
}

fn refusal(
    result: Result<crate::client::cleanup::WorktreePlan, crate::client::cleanup::WorktreePlanError>,
) -> &'static str {
    match result {
        Err(crate::client::cleanup::WorktreePlanError::Refused(code)) => code,
        other => panic!("not a refusal: {other:?}"),
    }
}

#[test]
fn a_released_build_makes_no_plan_of_a_worktree() {
    use crate::client::cleanup::{ManualPlanError, WorktreePlanError};
    use svalnir_core::plan::PlanBuildError;
    let home = Home::new();
    home.repository();
    home.worktree("clean");
    home.settle(&["clean"]);
    let released: ReviewedRules = ReviewedRules::new().unwrap();
    assert_eq!(
        plan_with(
            &home,
            &released,
            "Code/clean",
            false,
            crate::rules::fixture::FixtureUse::NotInUse
        )
        .err(),
        Some(WorktreePlanError::Plan(ManualPlanError::Build(
            PlanBuildError::Rule(RuleRefusal::ModeNotValidated)
        )))
    );
    assert!(home.path.join("Code/clean").exists());
}

#[test]
fn a_worktree_with_no_work_gets_a_plan_of_the_directory_then_the_record() {
    use crate::rules::fixture::FixtureUse;
    let home = Home::new();
    home.repository();
    home.worktree("clean");
    home.settle(&["clean"]);
    home.write("Code/clean/build.log", b"ignored\n");
    let planned = plan_with(
        &home,
        &fixture_rules(),
        "Code/clean",
        false,
        FixtureUse::NotInUse,
    )
    .unwrap();
    let plan = planned.outcome.plan.as_ref().unwrap();
    let worktree = plan.worktree.as_ref().unwrap();
    assert_eq!(
        worktree.verdict,
        svalnir_core::action::WorktreeVerdict::NoWorkSeen
    );
    assert_eq!(worktree.branch.as_deref(), Some("clean"));
    // The plan names the entries that Git ignores.
    assert_eq!(worktree.work.ignored.len(), 1);
    assert_eq!(worktree.work.ignored[0].as_bytes(), b"build.log");
    assert_eq!(plan.targets.len(), 2);
    assert_eq!(planned.roots.len(), 2);
    // The plan changed nothing.
    assert!(home.path.join("Code/clean/build.log").exists());

    // More entries that Git ignores than a list holds: they are not in the
    // verdict, so the plan is made, and the list has its first entries.
    for index in 0..=svalnir_core::action::MAX_WORKTREE_ITEMS {
        home.write(&format!("Code/clean/{index:05}.log"), b"");
    }
    let planned = plan_with(
        &home,
        &fixture_rules(),
        "Code/clean",
        false,
        FixtureUse::NotInUse,
    )
    .unwrap();
    let worktree = planned.outcome.plan.unwrap().worktree.clone().unwrap();
    assert_eq!(
        worktree.work.ignored.len(),
        svalnir_core::action::MAX_WORKTREE_ITEMS
    );
    assert_eq!(
        worktree.facts.ignored_entries,
        svalnir_core::action::WorktreeFact::Known(svalnir_core::action::WorktreeCount {
            count: u64::try_from(svalnir_core::action::MAX_WORKTREE_ITEMS).unwrap() + 2,
            more: false,
        })
    );
    assert!(home.path.join("Code/repo/.git/worktrees/clean").exists());
}

#[test]
fn each_worktree_that_a_plan_cannot_have_is_refused() {
    use crate::rules::fixture::FixtureUse;
    let home = Home::new();
    home.repository();
    for name in ["locked", "modules", "used", "work", "unknown"] {
        home.worktree(name);
    }
    home.git(
        "Code/repo",
        &["worktree", "add", "-q", "--detach", "../detached"],
    );
    home.settle(&["locked", "modules", "used", "work", "unknown", "detached"]);
    let rules = fixture_rules();
    let plan = |name: &str, with_work: bool, state: FixtureUse| {
        plan_with(&home, &rules, &format!("Code/{name}"), with_work, state)
    };
    // A commit that no branch has.
    home.write("Code/detached/new.txt", b"new\n");
    home.git("Code/detached", &["add", "new.txt"]);
    home.git("Code/detached", &["commit", "-q", "-m", "only here"]);
    assert_eq!(
        refusal(plan("detached", true, FixtureUse::NotInUse)),
        "worktree_commits_on_no_branch"
    );
    // A locked worktree.
    home.git("Code/repo", &["worktree", "lock", "../locked"]);
    assert_eq!(
        refusal(plan("locked", false, FixtureUse::NotInUse)),
        "worktree_locked"
    );
    // A record with a `modules` directory.
    fs::create_dir(home.path.join("Code/repo/.git/worktrees/modules/modules")).unwrap();
    assert_eq!(
        refusal(plan("modules", false, FixtureUse::NotInUse)),
        "worktree_has_modules"
    );
    // A directory that a process uses, and a use that is not known.
    assert_eq!(
        refusal(plan("used", false, FixtureUse::InUse)),
        "unit_in_use"
    );
    assert_eq!(
        refusal(plan("used", false, FixtureUse::Unknown)),
        "unit_use_unknown"
    );
    // A worktree with work and no explicit option; with it, the plan
    // lists the item.
    home.write("Code/work/notes.txt", b"notes\n");
    assert_eq!(
        refusal(plan("work", false, FixtureUse::NotInUse)),
        "worktree_has_work"
    );
    let planned = plan("work", true, FixtureUse::NotInUse).unwrap();
    let worktree = planned.outcome.plan.unwrap().worktree.clone().unwrap();
    assert!(worktree.with_work);
    assert_eq!(worktree.work.untracked.len(), 1);
    assert_eq!(worktree.work.untracked[0].as_bytes(), b"notes.txt");
    // A list that passed its bound cannot be confirmed item by item.
    for index in 0..=svalnir_core::action::MAX_WORKTREE_ITEMS {
        home.write(&format!("Code/work/many/{index:05}"), b"");
    }
    assert_eq!(
        refusal(plan("work", true, FixtureUse::NotInUse)),
        "worktree_work_list_incomplete"
    );
    // A verdict that is not known: this build reads no index of another
    // object format, so a configuration that names one gives no known
    // fact of the changed files.
    let config: PathBuf = home.path.join("Code/repo/.git/config");
    let mut text: Vec<u8> = fs::read(&config).unwrap();
    text.extend_from_slice(b"# objectformat\n");
    fs::write(&config, text).unwrap();
    assert_eq!(
        refusal(plan("unknown", false, FixtureUse::NotInUse)),
        "worktree_work_not_known"
    );
    // The main work tree is never a target.
    assert_eq!(
        refusal(plan("repo", false, FixtureUse::NotInUse)),
        "main_work_tree"
    );
    // Nothing moved.
    for name in [
        "locked", "modules", "used", "work", "unknown", "detached", "repo",
    ] {
        assert!(home.path.join("Code").join(name).exists(), "{name}");
    }
}

#[test]
fn a_worktree_with_no_directory_is_planned_by_its_record() {
    use crate::rules::fixture::FixtureUse;
    let home = Home::new();
    home.repository();
    home.worktree("gone");
    fs::remove_dir_all(home.path.join("Code/gone")).unwrap();
    let planned = plan_with(
        &home,
        &fixture_rules(),
        "Code/repo/.git/worktrees/gone",
        false,
        FixtureUse::NotInUse,
    )
    .unwrap();
    let plan = planned.outcome.plan.unwrap();
    assert_eq!(plan.targets.len(), 1);
    assert!(plan.worktree.as_ref().unwrap().directory.is_none());
}
