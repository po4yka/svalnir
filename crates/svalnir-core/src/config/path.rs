use std::path::{Path, PathBuf};

use thiserror::Error;

pub const MAX_PATH_BYTES: usize = 1024;

const EVALUATION_CHARACTERS: [char; 8] = ['*', '?', '[', ']', '{', '}', '$', '`'];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ConfigPathError {
    #[error("the path is empty")]
    Empty,
    #[error("the path is longer than 1024 bytes")]
    TooLong,
    #[error("the path has a control character")]
    ControlCharacter,
    #[error("the path must start with `/` or `~/`; `~user` and relative paths are not supported")]
    NotAnchored,
    #[error(
        "the path has one of the characters `*`, `?`, `[`, `]`, `{{`, `}}`, `$`, or a backquote; \
         the configuration has no shell evaluation, command substitution, or globs"
    )]
    EvaluationSyntax,
    #[error("the path has a `.` or `..` component")]
    RelativeComponent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ExpandPathError {
    #[error("the home directory is not an absolute path")]
    HomeNotAbsolute,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathBase {
    Home,
    Root,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigPath {
    base: PathBase,
    components: Vec<String>,
}

impl ConfigPath {
    pub fn parse(text: &str) -> Result<Self, ConfigPathError> {
        if text.is_empty() {
            return Err(ConfigPathError::Empty);
        }
        if text.len() > MAX_PATH_BYTES {
            return Err(ConfigPathError::TooLong);
        }
        if text.chars().any(char::is_control) {
            return Err(ConfigPathError::ControlCharacter);
        }
        let (base, rest): (PathBase, &str) = if let Some(rest) = text.strip_prefix("~/") {
            (PathBase::Home, rest)
        } else if let Some(rest) = text.strip_prefix('/') {
            (PathBase::Root, rest)
        } else {
            return Err(ConfigPathError::NotAnchored);
        };
        if rest.contains(EVALUATION_CHARACTERS) {
            return Err(ConfigPathError::EvaluationSyntax);
        }
        let mut components: Vec<String> = Vec::new();
        for component in rest.split('/').filter(|component| !component.is_empty()) {
            if component == "." || component == ".." {
                return Err(ConfigPathError::RelativeComponent);
            }
            components.push(component.to_owned());
        }
        Ok(Self { base, components })
    }

    pub const fn base(&self) -> PathBase {
        self.base
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.components.iter().map(String::as_str)
    }

    pub fn expand(&self, home: &Path) -> Result<PathBuf, ExpandPathError> {
        let mut expanded: PathBuf = match self.base {
            PathBase::Home => {
                if !home.is_absolute() {
                    return Err(ExpandPathError::HomeNotAbsolute);
                }
                home.to_path_buf()
            }
            PathBase::Root => PathBuf::from("/"),
        };
        for component in &self.components {
            expanded.push(component);
        }
        Ok(expanded)
    }
}

impl std::fmt::Display for ConfigPath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.base {
            PathBase::Home if self.components.is_empty() => formatter.write_str("~/")?,
            PathBase::Home => formatter.write_str("~")?,
            PathBase::Root if self.components.is_empty() => formatter.write_str("/")?,
            PathBase::Root => {}
        }
        for component in &self.components {
            write!(formatter, "/{component}")?;
        }
        Ok(())
    }
}
