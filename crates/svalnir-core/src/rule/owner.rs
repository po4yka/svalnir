use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::RuleRef;
use crate::action::Checked;
use crate::action::{
    Check, EnvironmentEntry, MAX_OWNER_ARGUMENTS, MAX_OWNER_DEADLINE, MAX_OWNER_ENVIRONMENT,
    MAX_OWNER_TEXT_BYTES, OwnerOperationBinding, OwnerOperationBound, OwnerOperationKind,
    is_denied_environment, is_environment_name,
};
use crate::file::LosslessPath;
use crate::quantity::Nanoseconds;

pub const MAX_OWNER_EXECUTABLES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableBase {
    Absolute,
    UserHome,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableLocation {
    pub base: ExecutableBase,
    pub path: LosslessPath,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterpreterLocation {
    pub location: ExecutableLocation,
    pub argument: Option<String>,
}

impl InterpreterLocation {
    pub fn arguments(&self) -> Vec<String> {
        self.argument.iter().cloned().collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "part", content = "text", rename_all = "snake_case")]
pub enum ParameterPart {
    Literal(String),
    ScopeRoot,
    HomeDirectory,
    ScopeRootName,
    Selection,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerCommand {
    pub kind: OwnerOperationKind,
    pub arguments: Vec<ParameterPart>,
    pub bound: OwnerOperationBound,
    pub expected_effect: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentDeclaration {
    pub name: String,
    pub value: ParameterPart,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerOperationDeclaration {
    pub rule: RuleRef,
    pub executables: Vec<ExecutableLocation>,
    pub interpreters: Vec<InterpreterLocation>,
    pub commands: Vec<OwnerCommand>,
    pub environment: Vec<EnvironmentDeclaration>,
    pub command_deadline: Nanoseconds,
}

pub type OwnerOperation = Checked<OwnerOperationDeclaration>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OwnerDeclarationError {
    #[error("the executable paths of the declaration are not valid")]
    Executable,
    #[error("the commands of the declaration are not valid")]
    Command,
    #[error("a text of the declaration is not valid")]
    Text,
    #[error("the environment of the declaration is not valid")]
    Environment,
    #[error("the deadline of the declaration is not valid")]
    Deadline,
}

fn is_confined_path(path: &LosslessPath, absolute: bool) -> bool {
    let bytes: &[u8] = path.as_bytes();
    let relative: &[u8] = match (absolute, bytes.strip_prefix(b"/")) {
        (true, Some(relative)) => relative,
        (false, None) => bytes,
        _ => return false,
    };
    !relative.is_empty()
        && relative
            .split(|byte| *byte == b'/')
            .all(|component| !matches!(component, b"" | b"." | b".."))
}

fn is_valid_part(part: &ParameterPart) -> bool {
    match part {
        ParameterPart::Literal(text) => text.len() <= MAX_OWNER_TEXT_BYTES && !text.contains('\0'),
        ParameterPart::ScopeRoot
        | ParameterPart::HomeDirectory
        | ParameterPart::ScopeRootName
        | ParameterPart::Selection => true,
    }
}

impl Check for OwnerOperationDeclaration {
    type Error = OwnerDeclarationError;

    fn check(&self) -> Result<(), OwnerDeclarationError> {
        let confined = |location: &ExecutableLocation| {
            is_confined_path(
                &location.path,
                matches!(location.base, ExecutableBase::Absolute),
            )
        };
        let executables_agree: bool = !self.executables.is_empty()
            && self.executables.len() <= MAX_OWNER_EXECUTABLES
            && self.interpreters.len() <= MAX_OWNER_EXECUTABLES
            && self.executables.iter().all(confined)
            && self.interpreters.iter().all(|interpreter| {
                confined(&interpreter.location)
                    && interpreter.argument.as_ref().is_none_or(|argument| {
                        !argument.is_empty()
                            && argument.len() <= MAX_OWNER_TEXT_BYTES
                            && !argument.contains(['\0', ' ', '\t', '\n'])
                    })
            });
        if !executables_agree {
            return Err(OwnerDeclarationError::Executable);
        }
        let mut kinds: Vec<OwnerOperationKind> =
            self.commands.iter().map(|command| command.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        let commands_agree: bool = !self.commands.is_empty()
            && kinds.len() == self.commands.len()
            && self
                .commands
                .iter()
                .all(|command| command.arguments.len() <= MAX_OWNER_ARGUMENTS);
        if !commands_agree {
            return Err(OwnerDeclarationError::Command);
        }
        let texts_agree: bool = self.commands.iter().all(|command| {
            command.arguments.iter().all(is_valid_part)
                && !command.expected_effect.is_empty()
                && command.expected_effect.len() <= MAX_OWNER_TEXT_BYTES
                && !command.expected_effect.chars().any(char::is_control)
        }) && self
            .environment
            .iter()
            .all(|entry| is_valid_part(&entry.value));
        if !texts_agree {
            return Err(OwnerDeclarationError::Text);
        }
        let mut names: Vec<&str> = self
            .environment
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        let environment_agrees: bool = self.environment.len() <= MAX_OWNER_ENVIRONMENT
            && names.len() == self.environment.len()
            && self.environment.iter().all(|entry| {
                is_environment_name(&entry.name) && !is_denied_environment(&entry.name)
            });
        if !environment_agrees {
            return Err(OwnerDeclarationError::Environment);
        }
        if self.command_deadline == Nanoseconds::ZERO || self.command_deadline > MAX_OWNER_DEADLINE
        {
            return Err(OwnerDeclarationError::Deadline);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParameterValues<'a> {
    pub scope_root: &'a str,
    pub home_directory: &'a str,
    pub selection: &'a str,
}

impl ParameterPart {
    pub fn resolve(&self, values: &ParameterValues<'_>) -> String {
        match self {
            Self::Literal(text) => text.clone(),
            Self::ScopeRoot => values.scope_root.to_owned(),
            Self::HomeDirectory => values.home_directory.to_owned(),
            Self::Selection => values.selection.to_owned(),
            Self::ScopeRootName => values
                .scope_root
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_owned(),
        }
    }
}

impl OwnerOperationDeclaration {
    pub fn command(&self, kind: OwnerOperationKind) -> Option<&OwnerCommand> {
        self.commands.iter().find(|command| command.kind == kind)
    }

    pub fn agrees_with(&self, binding: &OwnerOperationBinding, home_directory: &str) -> bool {
        let Some(command) = self.command(binding.operation) else {
            return false;
        };
        let Some(scope_root) = binding.root_path.as_utf8() else {
            return false;
        };
        let values = ParameterValues {
            scope_root,
            home_directory,
            selection: binding.selection.as_deref().unwrap_or_default(),
        };
        let selection_agrees: bool =
            command.arguments.contains(&ParameterPart::Selection) == binding.selection.is_some();
        let interpreter_agrees: bool = binding.interpreter.as_ref().is_none_or(|interpreter| {
            self.interpreters
                .iter()
                .any(|declared| declared.arguments() == interpreter.arguments)
        });
        binding.rule == self.rule
            && selection_agrees
            && interpreter_agrees
            && binding.arguments == command.resolved_arguments(&values)
            && binding.environment == self.resolved_environment(&values)
            && binding.bound == command.bound
            && binding.expected_effect == command.expected_effect
            && binding.command_deadline == self.command_deadline
            && binding.working_directory.as_bytes() == home_directory.as_bytes()
    }

    pub fn resolved_environment(&self, values: &ParameterValues<'_>) -> Vec<EnvironmentEntry> {
        let mut entries: Vec<EnvironmentEntry> = self
            .environment
            .iter()
            .map(|entry| EnvironmentEntry {
                name: entry.name.clone(),
                value: entry.value.resolve(values),
            })
            .collect();
        entries.sort();
        entries
    }
}

impl OwnerCommand {
    pub fn resolved_arguments(&self, values: &ParameterValues<'_>) -> Vec<String> {
        self.arguments
            .iter()
            .map(|part| part.resolve(values))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EnvironmentDeclaration, ExecutableBase, ExecutableLocation, OwnerCommand,
        OwnerDeclarationError, OwnerOperationDeclaration, ParameterPart, ParameterValues,
    };
    use crate::action::{Check, OwnerOperationBound, OwnerOperationKind};
    use crate::file::LosslessPath;
    use crate::id::{RuleId, RuleRevisionId};
    use crate::quantity::Nanoseconds;
    use crate::rule::RuleRef;

    fn declaration() -> OwnerOperationDeclaration {
        OwnerOperationDeclaration {
            rule: RuleRef {
                id: RuleId::new("fixture.owner-operation").unwrap(),
                revision: RuleRevisionId::new("1").unwrap(),
            },
            executables: vec![ExecutableLocation {
                base: ExecutableBase::UserHome,
                path: LosslessPath::from_bytes(b".local/bin/tool".to_vec()).unwrap(),
            }],
            commands: vec![OwnerCommand {
                kind: OwnerOperationKind::Prune,
                arguments: vec![
                    ParameterPart::Literal("cache".to_owned()),
                    ParameterPart::Literal("prune".to_owned()),
                    ParameterPart::ScopeRoot,
                ],
                bound: OwnerOperationBound::WithinScope,
                expected_effect: "The tool removes the entries that no project uses.".to_owned(),
            }],
            environment: vec![EnvironmentDeclaration {
                name: "HOME".to_owned(),
                value: ParameterPart::HomeDirectory,
            }],
            command_deadline: Nanoseconds::new(60_000_000_000),
            interpreters: Vec::new(),
        }
    }

    #[test]
    fn the_denied_environment_names_are_refused_in_each_declaration() {
        for name in [
            "DYLD_LIBRARY_PATH",
            "LD_PRELOAD",
            "NODE_OPTIONS",
            "BASH_ENV",
            "ENV",
            "PYTHONSTARTUP",
            "RUBYOPT",
            "PERL5OPT",
        ] {
            assert!(crate::action::is_denied_environment(name), "{name}");
        }
        assert!(!crate::action::is_denied_environment("HOME"));
        assert!(!crate::action::is_denied_environment("PATH"));
    }

    #[test]
    fn a_complete_declaration_resolves_its_parameters() {
        let declaration = declaration();
        assert_eq!(declaration.check(), Ok(()));
        let values = ParameterValues {
            scope_root: "/Users/user/Library/Caches/tool",
            selection: "",
            home_directory: "/Users/user",
        };
        let command = declaration.command(OwnerOperationKind::Prune).unwrap();
        assert_eq!(
            command.resolved_arguments(&values),
            ["cache", "prune", "/Users/user/Library/Caches/tool"]
        );
        let environment = declaration.resolved_environment(&values);
        assert_eq!(environment[0].name, "HOME");
        assert_eq!(environment[0].value, "/Users/user");
        assert!(declaration.command(OwnerOperationKind::Clear).is_none());
        assert_eq!(
            ParameterPart::ScopeRootName.resolve(&values),
            "tool",
            "the last component of the scope root"
        );
    }

    type Change = Box<dyn Fn(&mut OwnerOperationDeclaration)>;

    #[test]
    #[expect(clippy::too_many_lines, reason = "the test is one table of cases")]
    fn an_incomplete_declaration_is_refused() {
        let cases: Vec<(Change, OwnerDeclarationError)> = vec![
            (
                Box::new(|d| d.executables.clear()),
                OwnerDeclarationError::Executable,
            ),
            (
                Box::new(|d| {
                    d.executables[0].path =
                        LosslessPath::from_bytes(b"/bin/tool".to_vec()).unwrap();
                }),
                OwnerDeclarationError::Executable,
            ),
            (
                Box::new(|d| {
                    d.executables[0] = ExecutableLocation {
                        base: ExecutableBase::Absolute,
                        path: LosslessPath::from_bytes(b"/opt/../bin/tool".to_vec()).unwrap(),
                    };
                }),
                OwnerDeclarationError::Executable,
            ),
            (
                Box::new(|d| d.commands.clear()),
                OwnerDeclarationError::Command,
            ),
            (
                Box::new(|d| {
                    let again = d.commands[0].clone();
                    d.commands.push(again);
                }),
                OwnerDeclarationError::Command,
            ),
            (
                Box::new(|d| {
                    d.commands[0].arguments = vec![ParameterPart::ScopeRoot; 33];
                }),
                OwnerDeclarationError::Command,
            ),
            (
                Box::new(|d| {
                    d.commands[0].arguments = vec![ParameterPart::Literal("a\0b".to_owned())];
                }),
                OwnerDeclarationError::Text,
            ),
            (
                Box::new(|d| d.commands[0].expected_effect.clear()),
                OwnerDeclarationError::Text,
            ),
            (
                Box::new(|d| d.environment[0].name = "home".to_owned()),
                OwnerDeclarationError::Environment,
            ),
            (
                Box::new(|d| {
                    let again = d.environment[0].clone();
                    d.environment.push(again);
                }),
                OwnerDeclarationError::Environment,
            ),
            (
                Box::new(|d| d.environment[0].name = "DYLD_INSERT_LIBRARIES".to_owned()),
                OwnerDeclarationError::Environment,
            ),
            (
                Box::new(|d| d.environment[0].name = "PYTHONPATH".to_owned()),
                OwnerDeclarationError::Environment,
            ),
            (
                Box::new(|d| {
                    d.interpreters = vec![super::InterpreterLocation {
                        location: ExecutableLocation {
                            base: ExecutableBase::Absolute,
                            path: LosslessPath::from_bytes(b"bin/sh".to_vec()).unwrap(),
                        },
                        argument: None,
                    }];
                }),
                OwnerDeclarationError::Executable,
            ),
            (
                Box::new(|d| {
                    d.interpreters = vec![super::InterpreterLocation {
                        location: ExecutableLocation {
                            base: ExecutableBase::Absolute,
                            path: LosslessPath::from_bytes(b"/bin/sh".to_vec()).unwrap(),
                        },
                        argument: Some("-e -x".to_owned()),
                    }];
                }),
                OwnerDeclarationError::Executable,
            ),
            (
                Box::new(|d| d.command_deadline = Nanoseconds::ZERO),
                OwnerDeclarationError::Deadline,
            ),
            (
                Box::new(|d| d.command_deadline = Nanoseconds::new(3_600_000_000_001)),
                OwnerDeclarationError::Deadline,
            ),
        ];
        for (change, expected) in cases {
            let mut declaration = declaration();
            change(&mut declaration);
            assert_eq!(declaration.check(), Err(expected));
        }
    }
}
