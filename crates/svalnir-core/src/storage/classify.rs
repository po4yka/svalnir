//! The classifier: one category for each path.
//!
//! The path rules (home paths, absolute paths, the Trash of a volume, and
//! the search roots) are in a tree of path names from `/`. A [`Placement`]
//! of a directory keeps the nodes of the tree that its path reaches, so the
//! placement of a child compares only the children of those nodes. Below
//! the deepest path rule, the set is empty and the placement of a child
//! costs one look-up of the layouts by name.
//!
//! The deepest location that contains an object gives its category. Two
//! rules of one path compare their categories in the order of the table of
//! `docs/RESOURCE_MODEL.md` section 8, then their positions in the rule
//! list. An object that no location contains has the category `other` in
//! the home directory and `system` outside it; with no known home
//! directory, the category is `other`.

use std::borrow::Cow;
use std::collections::HashMap;

use crate::config::{SKIPPED_DIRECTORY_NAMES, glob_matches};
use crate::file::LosslessPath;
use crate::process::Uid;

use super::rules::{
    BUILTIN_RULES, DirectoryLayout, MarkerKind, MarkerProbe, MatchKind, Matcher, StorageRule,
};
use super::{Confidence, StorageCategory};

/// The position of a rule in [`Classifier::rules`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(u32);

impl RuleId {
    /// The position in [`Classifier::rules`].
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// The inputs of a classifier that come from the host and the
/// configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassifierContext {
    /// The home directory of the user, as an absolute path. `None` when it
    /// is not known.
    pub home: Option<LosslessPath>,
    /// The user, for the Trash folder of a volume.
    pub user: Option<Uid>,
    /// The configured project search roots, as absolute paths.
    pub search_roots: Vec<LosslessPath>,
    /// The layouts of generated directories, in their order of precedence.
    pub layouts: Vec<DirectoryLayout>,
}

/// One name of a path rule.
#[derive(Debug, Clone)]
enum Segment {
    /// A name, compared with the case of ASCII letters ignored.
    Literal(Vec<u8>),
    /// Each one name.
    Any,
}

impl Segment {
    fn matches(&self, name: &[u8]) -> bool {
        match self {
            Self::Literal(literal) => literal.eq_ignore_ascii_case(name),
            Self::Any => true,
        }
    }
}

/// One node of the tree of path rules.
#[derive(Debug, Clone, Default)]
struct Node {
    children: Vec<(Segment, u32)>,
    /// The rules whose path ends at this node.
    rules: Vec<RuleId>,
    /// Whether the node is the home directory.
    home: bool,
}

/// A layout with its names split.
#[derive(Debug, Clone)]
struct LayoutEntry {
    rule: RuleId,
    names: Vec<Vec<u8>>,
    first_is_pattern: bool,
}

/// The classification of a directory, which its children inherit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The nodes of the tree of path rules that the path reaches.
    active: Vec<u32>,
    /// The rule of the deepest location that contains the directory.
    location: Option<RuleId>,
    /// The category of that location.
    located: Option<StorageCategory>,
    /// The rule whose location is this directory.
    matched: Option<RuleId>,
    /// Whether the directory is the home directory or below it.
    in_home: bool,
    /// Whether the home directory is known.
    home_known: bool,
}

impl Placement {
    /// The category of the directory.
    pub fn category(&self) -> StorageCategory {
        fallback(self.located, self.in_home, self.home_known)
    }

    /// The rule whose location is exactly this directory.
    pub fn matched(&self) -> Option<RuleId> {
        self.matched
    }

    /// The rule of the deepest location that contains the directory.
    pub fn location(&self) -> Option<RuleId> {
        self.location
    }
}

/// The classification of an object that is not a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    /// The category of the object.
    pub category: StorageCategory,
    /// The rule whose location is exactly this object.
    pub matched: Option<RuleId>,
}

/// The kind of an object that is not a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafKind {
    /// A regular file.
    File,
    /// A symbolic link.
    Symlink,
    /// A FIFO, a socket, or a device node.
    Other,
}

fn fallback(located: Option<StorageCategory>, in_home: bool, home_known: bool) -> StorageCategory {
    match located {
        Some(category) => category,
        None if in_home || !home_known => StorageCategory::Other,
        None => StorageCategory::System,
    }
}

/// The names of a path: each name between `/`, with no empty name and no
/// `.`. A `..` removes the name before it, as a lexical step.
fn names(path: &[u8]) -> Vec<&[u8]> {
    let mut result: Vec<&[u8]> = Vec::new();
    for name in path.split(|byte| *byte == b'/') {
        match name {
            b"" | b"." => {}
            b".." => {
                result.pop();
            }
            other => result.push(other),
        }
    }
    result
}

fn is_pattern(name: &[u8]) -> bool {
    name.iter().any(|byte| matches!(byte, b'*' | b'?'))
}

/// The longest extension that an extension rule can have. A longer
/// extension matches no rule, and the classifier does not copy it.
const MAX_EXTENSION_BYTES: usize = 16;

/// The name extension of a file name, with the case kept: the bytes after
/// the last `.`, when the name has a `.` after its first byte.
fn extension_of(name: &[u8]) -> Option<&[u8]> {
    let position: usize = name.iter().rposition(|byte| *byte == b'.')?;
    (position > 0 && position + 1 < name.len()).then(|| &name[position + 1..])
}

/// The classifier of one scan.
#[derive(Debug, Clone)]
pub struct Classifier {
    rules: Vec<StorageRule>,
    nodes: Vec<Node>,
    /// The layouts by their last name, for a last name that is a literal.
    layouts_by_name: HashMap<Vec<u8>, Vec<usize>>,
    /// The layouts of one name that is a pattern.
    pattern_layouts: Vec<usize>,
    layouts: Vec<LayoutEntry>,
    /// The extension rules, by the extension in lowercase letters.
    extensions: HashMap<Vec<u8>, RuleId>,
    home_known: bool,
}

impl Classifier {
    /// Makes the classifier of the built-in rules and of `context`.
    pub fn new(context: &ClassifierContext) -> Self {
        let mut classifier = Self {
            rules: Vec::with_capacity(BUILTIN_RULES.len() + context.layouts.len()),
            nodes: vec![Node::default()],
            layouts_by_name: HashMap::new(),
            pattern_layouts: Vec::new(),
            layouts: Vec::new(),
            extensions: HashMap::new(),
            home_known: context.home.is_some(),
        };
        let home: Option<Vec<Vec<u8>>> = context.home.as_ref().map(|home| {
            names(home.as_bytes())
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect()
        });
        if let Some(home) = &home {
            let node: u32 = classifier.insert(home);
            if let Some(entry) = classifier.nodes.get_mut(node as usize) {
                entry.home = true;
            }
        }
        for rule in BUILTIN_RULES {
            classifier.add_rule(rule, home.as_deref(), context);
        }
        let mut configured: usize = 0;
        for layout in &context.layouts {
            let id: String = if layout.layout == crate::rule::USER_CONFIGURED_LAYOUT {
                configured += 1;
                format!("build_output.{}.{configured}", layout.layout)
            } else {
                format!("build_output.{}", layout.layout)
            };
            classifier.add_rule(
                StorageRule {
                    label: Cow::Owned(format!("Build output ({})", layout.directory)),
                    explanation: Cow::Borrowed(
                        "A generated directory of a project, recognized by its name and a project marker beside it. It is not always a unit of a cleanup rule.",
                    ),
                    confidence: layout.confidence,
                    id: Cow::Owned(id),
                    matcher: Matcher::Layout(layout.clone()),
                    kind: MatchKind::Directory,
                    category: StorageCategory::BuildOutput,
                },
                home.as_deref(),
                context,
            );
        }
        classifier
    }

    /// The rules, in their positions: the built-in rules, then the rules of
    /// the layouts of the context.
    pub fn rules(&self) -> &[StorageRule] {
        &self.rules
    }

    /// The rule at `id`.
    pub fn rule(&self, id: RuleId) -> Option<&StorageRule> {
        self.rules.get(id.index())
    }

    /// Adds the path of names to the tree, and returns its node.
    fn insert(&mut self, path: &[Vec<u8>]) -> u32 {
        let mut node: u32 = 0;
        for name in path {
            let segment: Segment = if name.as_slice() == b"*" {
                Segment::Any
            } else {
                Segment::Literal(name.clone())
            };
            let existing: Option<u32> = self.nodes.get(node as usize).and_then(|entry| {
                entry
                    .children
                    .iter()
                    .find(|(known, _)| match (known, &segment) {
                        (Segment::Any, Segment::Any) => true,
                        (Segment::Literal(left), Segment::Literal(right)) => {
                            left.eq_ignore_ascii_case(right)
                        }
                        _ => false,
                    })
                    .map(|(_, child)| *child)
            });
            node = if let Some(child) = existing {
                child
            } else {
                let child: u32 = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
                self.nodes.push(Node::default());
                if let Some(entry) = self.nodes.get_mut(node as usize) {
                    entry.children.push((segment, child));
                }
                child
            };
        }
        node
    }

    fn add_path(&mut self, path: &[Vec<u8>], rule: RuleId) {
        let node: u32 = self.insert(path);
        if let Some(entry) = self.nodes.get_mut(node as usize) {
            entry.rules.push(rule);
        }
    }

    fn add_rule(
        &mut self,
        rule: StorageRule,
        home: Option<&[Vec<u8>]>,
        context: &ClassifierContext,
    ) {
        let id = RuleId(u32::try_from(self.rules.len()).unwrap_or(u32::MAX));
        let owned = |text: &str| -> Vec<Vec<u8>> {
            names(text.as_bytes())
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect()
        };
        match &rule.matcher {
            Matcher::HomePath(path) => {
                if let Some(home) = home {
                    let mut full: Vec<Vec<u8>> = home.to_vec();
                    full.extend(owned(path));
                    self.add_path(&full, id);
                }
            }
            Matcher::AbsolutePath(path) => self.add_path(&owned(path), id),
            Matcher::VolumeTrash => {
                if let Some(user) = context.user {
                    let path: Vec<Vec<u8>> = vec![
                        b"Volumes".to_vec(),
                        b"*".to_vec(),
                        b".Trashes".to_vec(),
                        user.get().to_string().into_bytes(),
                    ];
                    self.add_path(&path, id);
                }
            }
            Matcher::SearchRoot => {
                for root in &context.search_roots {
                    self.add_path(&owned(&String::from_utf8_lossy(root.as_bytes())), id);
                }
            }
            Matcher::Layout(layout) => {
                let split: Vec<Vec<u8>> = layout
                    .directory
                    .split('/')
                    .filter(|name| !name.is_empty())
                    .map(|name| name.as_bytes().to_vec())
                    .collect();
                if let (Some(first), Some(last)) = (split.first(), split.last()) {
                    let first_is_pattern: bool = is_pattern(first);
                    let index: usize = self.layouts.len();
                    if split.len() == 1 && first_is_pattern {
                        self.pattern_layouts.push(index);
                    } else {
                        self.layouts_by_name
                            .entry(last.clone())
                            .or_default()
                            .push(index);
                    }
                    self.layouts.push(LayoutEntry {
                        rule: id,
                        names: split,
                        first_is_pattern,
                    });
                }
            }
            Matcher::Extension(name) => {
                if name.len() <= MAX_EXTENSION_BYTES {
                    self.extensions
                        .entry(name.as_bytes().to_ascii_lowercase())
                        .or_insert(id);
                }
            }
        }
        self.rules.push(rule);
    }

    /// The better of two rules for one path: the earlier category, then the
    /// earlier rule.
    fn better(&self, current: Option<RuleId>, candidate: RuleId) -> RuleId {
        let key = |id: RuleId| {
            self.rule(id)
                .map(|rule| (rule.category.index(), id.index()))
        };
        match current {
            Some(current) if key(current) <= key(candidate) => current,
            _ => candidate,
        }
    }

    /// The nodes that a child named `name` of `active` reaches, the best rule
    /// of a path rule that ends there and that applies to `kind`, and whether
    /// one of them is the home directory.
    fn step(
        &self,
        active: &[u32],
        name: &[u8],
        directory: bool,
    ) -> (Vec<u32>, Option<RuleId>, bool) {
        let mut reached: Vec<u32> = Vec::new();
        let mut best: Option<RuleId> = None;
        let mut home: bool = false;
        for node in active {
            let Some(entry) = self.nodes.get(*node as usize) else {
                continue;
            };
            for (segment, child) in &entry.children {
                if !segment.matches(name) {
                    continue;
                }
                reached.push(*child);
                if let Some(child_entry) = self.nodes.get(*child as usize) {
                    home |= child_entry.home;
                    for rule in &child_entry.rules {
                        let applies: bool = match self.rule(*rule).map(|rule| rule.kind) {
                            Some(MatchKind::Any) => true,
                            Some(MatchKind::Directory) => directory,
                            Some(MatchKind::File) | None => false,
                        };
                        if applies {
                            best = Some(self.better(best, *rule));
                        }
                    }
                }
            }
        }
        (reached, best, home)
    }

    /// The best layout rule for the directory at `path`, whose last name is
    /// the name of the directory.
    fn layout_rule(&self, path: &[&[u8]], probe: &mut dyn MarkerProbe) -> Option<RuleId> {
        let name: &[u8] = path.last()?;
        let mut best: Option<RuleId> = None;
        let by_name = self.layouts_by_name.get(name).into_iter().flatten();
        for index in by_name.chain(self.pattern_layouts.iter()) {
            let Some(layout) = self.layouts.get(*index) else {
                continue;
            };
            if best.is_some_and(|best| best <= layout.rule) {
                continue;
            }
            if self.layout_matches(layout, path, probe) {
                best = Some(self.better(best, layout.rule));
            }
        }
        best
    }

    fn layout_matches(
        &self,
        layout: &LayoutEntry,
        path: &[&[u8]],
        probe: &mut dyn MarkerProbe,
    ) -> bool {
        let count: usize = layout.names.len();
        if path.len() < count {
            return false;
        }
        let tail: &[&[u8]] = &path[path.len() - count..];
        let names_match: bool =
            layout
                .names
                .iter()
                .zip(tail)
                .enumerate()
                .all(|(position, (expected, actual))| {
                    if position == 0 && layout.first_is_pattern {
                        !SKIPPED_DIRECTORY_NAMES
                            .iter()
                            .any(|skipped| skipped.as_bytes() == *actual)
                            && glob_matches(expected, actual, false)
                    } else {
                        expected.as_slice() == *actual
                    }
                });
        if !names_match {
            return false;
        }
        let Some(Matcher::Layout(spec)) = self.rule(layout.rule).map(|rule| &rule.matcher) else {
            return false;
        };
        if let Some(inner) = &spec.inner_marker {
            let marker = super::rules::Marker {
                name: inner.clone(),
                kind: MarkerKind::File,
            };
            if !probe.has_marker(0, &marker) {
                return false;
            }
        }
        spec.project_markers
            .iter()
            .any(|marker| probe.has_marker(count, marker))
    }

    /// The placement of the scan root at `path`, an absolute path. The path
    /// rules apply to each name of the path. A layout applies only to the
    /// last name: `probe` answers for the root directory (level 0) and the
    /// directories above it.
    pub fn place_root(&self, path: &[u8], probe: &mut dyn MarkerProbe) -> Placement {
        let all: Vec<&[u8]> = names(path);
        let mut placement = Placement {
            active: vec![0],
            location: None,
            located: None,
            matched: None,
            in_home: self.nodes.first().is_some_and(|root| root.home),
            home_known: self.home_known,
        };
        for (position, name) in all.iter().enumerate() {
            let (active, mut best, home) = self.step(&placement.active, name, true);
            if position + 1 == all.len()
                && let Some(layout) = self.layout_rule(&all, probe)
            {
                best = Some(self.better(best, layout));
            }
            placement.active = active;
            placement.in_home |= home;
            placement.matched = best;
            if let Some(rule) = best {
                placement.location = Some(rule);
                placement.located = self.rule(rule).map(|rule| rule.category);
            }
        }
        placement
    }

    /// The placement of the directory at `path`, a child of the directory
    /// of `parent`. `probe` answers for the child (level 0) and the
    /// directories above it.
    pub fn place_directory(
        &self,
        parent: &Placement,
        path: &[u8],
        probe: &mut dyn MarkerProbe,
    ) -> Placement {
        let all: Vec<&[u8]> = names(path);
        let Some(name) = all.last() else {
            return parent.clone();
        };
        let (active, mut best, home) = if parent.active.is_empty() {
            (Vec::new(), None, false)
        } else {
            self.step(&parent.active, name, true)
        };
        if let Some(layout) = self.layout_rule(&all, probe) {
            best = Some(self.better(best, layout));
        }
        let (location, located) = match best {
            Some(rule) => (Some(rule), self.rule(rule).map(|rule| rule.category)),
            None => (parent.location, parent.located),
        };
        Placement {
            active,
            location,
            located,
            matched: best,
            in_home: parent.in_home || home,
            home_known: parent.home_known,
        }
    }

    /// The classification of the object `name`, which is not a directory, in
    /// the directory of `parent`.
    pub fn place_leaf(&self, parent: &Placement, name: &[u8], kind: LeafKind) -> Classification {
        let (_, mut best, _) = if parent.active.is_empty() {
            (Vec::new(), None, false)
        } else {
            self.step(&parent.active, name, false)
        };
        // A path rule of kind `Any` can name a file; an extension rule
        // applies to a regular file only.
        if kind == LeafKind::File
            && let Some(extension) = extension_of(name)
            && extension.len() <= MAX_EXTENSION_BYTES
        {
            let mut lower: [u8; MAX_EXTENSION_BYTES] = [0; MAX_EXTENSION_BYTES];
            let lower: &mut [u8] = &mut lower[..extension.len()];
            lower.copy_from_slice(extension);
            lower.make_ascii_lowercase();
            if let Some(rule) = self.extensions.get(&*lower) {
                best = Some(self.better(best, *rule));
            }
        }
        Classification {
            category: match best.and_then(|rule| self.rule(rule)) {
                Some(rule) => rule.category,
                None => parent.category(),
            },
            matched: best,
        }
    }

    /// The confidence of the rule `id`, for a report.
    pub fn confidence(&self, id: RuleId) -> Option<Confidence> {
        self.rule(id).map(|rule| rule.confidence)
    }
}
