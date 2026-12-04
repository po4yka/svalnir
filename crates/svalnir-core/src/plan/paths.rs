use crate::config::{ConfigPath, PathBase};
use crate::file::LosslessPath;

pub(super) type Components = Vec<Vec<u8>>;

#[derive(Debug, Default)]
pub(super) struct PathSet {
    entries: Vec<Components>,
    pub(super) unresolved: bool,
}

fn fold(bytes: &[u8]) -> Vec<u8> {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_lowercase().into_bytes(),
        Err(_) => bytes.to_ascii_lowercase(),
    }
}

pub(super) fn components(bytes: &[u8]) -> Components {
    bytes
        .split(|byte| *byte == b'/')
        .filter(|component| !component.is_empty())
        .map(fold)
        .collect()
}

fn component_matches(left: &[u8], right: &[u8]) -> bool {
    left == right || !left.is_ascii() || !right.is_ascii()
}

pub(super) fn has_prefix(path: &[Vec<u8>], prefix: &[Vec<u8>]) -> bool {
    path.len() >= prefix.len()
        && path
            .iter()
            .zip(prefix)
            .all(|(left, right)| component_matches(left, right))
}

pub(super) fn is_canonical(path: &LosslessPath) -> bool {
    let bytes: &[u8] = path.as_bytes();
    bytes.first() == Some(&b'/')
        && bytes
            .split(|byte| *byte == b'/')
            .all(|component| component != b"." && component != b"..")
}

pub(super) fn is_canonical_relative(path: &LosslessPath) -> bool {
    path.as_bytes()
        .split(|byte| *byte == b'/')
        .all(|component| !component.is_empty() && component != b"." && component != b"..")
}

pub(super) fn joins_to(path: &LosslessPath, root: &LosslessPath, relative: &LosslessPath) -> bool {
    let split = |bytes: &[u8]| -> Vec<Vec<u8>> {
        bytes
            .split(|byte| *byte == b'/')
            .filter(|component| !component.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    };
    let mut joined: Vec<Vec<u8>> = split(root.as_bytes());
    let relative: Vec<Vec<u8>> = split(relative.as_bytes());
    if relative.is_empty() {
        return false;
    }
    joined.extend(relative);
    split(path.as_bytes()) == joined
}

fn is_usable_home(bytes: &[u8]) -> bool {
    let Some(rest) = bytes.strip_prefix(b"/") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split(|byte| *byte == b'/')
            .all(|component| !component.is_empty() && component != b"." && component != b"..")
}

fn system_alias(entry: &[Vec<u8>]) -> Option<Components> {
    const LINKED: [&[u8]; 3] = [b"tmp", b"var", b"etc"];
    let first: &Vec<u8> = entry.first()?;
    if LINKED.contains(&first.as_slice()) {
        let mut alias: Components = vec![b"private".to_vec()];
        alias.extend(entry.iter().cloned());
        return Some(alias);
    }
    let second: &Vec<u8> = entry.get(1)?;
    if first.as_slice() == b"private" && LINKED.contains(&second.as_slice()) {
        return Some(entry[1..].to_vec());
    }
    None
}

impl PathSet {
    pub(super) fn resolve<'a>(
        paths: impl Iterator<Item = &'a ConfigPath>,
        home: Option<&LosslessPath>,
    ) -> Self {
        let home_components: Option<Components> = home
            .map(LosslessPath::as_bytes)
            .filter(|bytes| is_usable_home(bytes))
            .map(components);
        let mut set: Self = Self::default();
        for path in paths {
            let mut entry: Components = match (path.base(), &home_components) {
                (PathBase::Root, _) => Vec::new(),
                (PathBase::Home, Some(home)) => home.clone(),
                (PathBase::Home, None) => {
                    set.unresolved = true;
                    continue;
                }
            };
            entry.extend(
                path.components()
                    .map(|component| fold(component.as_bytes())),
            );
            let alias: Option<Components> = if matches!(path.base(), PathBase::Root) {
                system_alias(&entry)
            } else {
                None
            };
            set.entries.push(entry);
            set.entries.extend(alias);
        }
        set
    }

    pub(super) fn of_relative(paths: &[LosslessPath]) -> Self {
        Self {
            entries: paths
                .iter()
                .map(|path| components(path.as_bytes()))
                .collect(),
            unresolved: false,
        }
    }

    pub(super) fn covers(&self, path: &LosslessPath) -> bool {
        let path: Components = components(path.as_bytes());
        self.entries.iter().any(|entry| has_prefix(&path, entry))
    }

    pub(super) fn overlaps(&self, path: &LosslessPath) -> bool {
        let path: Components = components(path.as_bytes());
        self.entries
            .iter()
            .any(|entry| has_prefix(&path, entry) || has_prefix(entry, &path))
    }
}
