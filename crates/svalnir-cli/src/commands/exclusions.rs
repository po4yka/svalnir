//! `config exclusions list|add|remove`: the path exclusions of the
//! configuration in effect (`docs/POLICY_SPEC.md` section 12, "Path
//! exclusions editor").
//!
//! `list` is read-only. `add` and `remove` make a new configuration document
//! from the text of the revision in effect (or from the built-in template
//! when no revision is in effect), validate it, and activate it as
//! `config apply` does, with the revision that they read as the expected
//! revision. A change only adds a protection or removes a path that the
//! user added: a personal folder of the template default cannot be removed.

use serde::Serialize;
use svalnir_agent::client::cleanup::exclusions::{ExclusionRow, ExclusionSize, exclusion_rows};
use svalnir_agent::journal::OperationJournal;
use svalnir_agent::scan::{CancellationToken, WallScanClock};
use svalnir_core::config::{
    ExclusionEditError, ExclusionScope, ValidatedConfig, add_exclusion, remove_exclusion,
};
use svalnir_core::id::PolicyRevisionId;

use super::authority::{activate_proposal, emit_control};
use super::config::{Proposal, SourceView};
use super::session::{self, StoredAuthority, open_existing_journal, open_journal, read_authority};
use super::{CommandFailure, Invocation};
use crate::cli::{ExclusionChangeArgs, ExclusionListArgs, ExclusionScopeArg, ExclusionsCommand};
use crate::output::{ErrorBody, ErrorFamily, ErrorStage, ExitStatus, Kind};
use crate::text::{human_bytes, put_line};

/// The text of the built-in template.
const TEMPLATE_DOCUMENT: &str = "schema_version = 1\n";

const LIST_NOTE: &str = "An exclusion only adds protection. `config exclusions add PATH` and `config exclusions remove PATH` make a new configuration document and activate it as `config apply` does; a default protection of a personal folder has no remove.";

const fn scope_of(argument: ExclusionScopeArg) -> ExclusionScope {
    match argument {
        ExclusionScopeArg::All => ExclusionScope::ManualAndAutomatic,
        ExclusionScopeArg::Automatic => ExclusionScope::Automatic,
    }
}

const fn scope_text(scope: ExclusionScope) -> &'static str {
    match scope {
        ExclusionScope::ManualAndAutomatic => "manual and automatic ([protections])",
        ExclusionScope::Automatic => "automatic disk-guard work ([disk_guard.exclusions])",
    }
}

#[derive(Debug, Clone, Serialize)]
struct ListView {
    /// `active_revision` or `built_in_template`.
    source: &'static str,
    /// The revision in effect, when there is one.
    revision: Option<String>,
    exclusions: Vec<ExclusionRow>,
    note: &'static str,
}

impl ListView {
    fn render(&self) -> String {
        let mut out: String = String::new();
        put_line!(
            out,
            "Path exclusions of {}",
            self.revision.as_deref().map_or_else(
                || "the built-in template (no revision is in effect)".to_owned(),
                |revision| format!("revision {revision}")
            )
        );
        for row in &self.exclusions {
            let size: String = match &row.size {
                ExclusionSize::Measured {
                    allocated_bytes,
                    complete,
                } => format!(
                    "{} allocated{}",
                    human_bytes(*allocated_bytes),
                    if *complete {
                        ""
                    } else {
                        ", at least (bound reached)"
                    }
                ),
                ExclusionSize::Unavailable { reason } => format!("no size: {reason}"),
            };
            put_line!(
                out,
                "  {}   {}   {size}{}",
                row.path,
                scope_text(row.scope),
                if row.default_protection {
                    "   default protection (no remove)"
                } else {
                    ""
                }
            );
        }
        put_line!(out, "{}", self.note);
        out
    }
}

/// The document and the revision that a change starts from: the text of the
/// revision in effect, or the template when no revision is in effect.
struct Base {
    text: String,
    config: Option<ValidatedConfig>,
    revision: Option<PolicyRevisionId>,
}

fn base(journal: Option<&OperationJournal>) -> Result<Base, ErrorBody> {
    let Some(journal) = journal else {
        return Ok(template_base());
    };
    let stored: StoredAuthority = read_authority(journal)?;
    if stored.state.active.is_none() {
        return Ok(template_base());
    }
    let active = session::active_config(journal, &stored.state)?;
    Ok(Base {
        revision: Some(active.active.revision.revision_id.clone()),
        config: Some(active.config),
        text: active.text,
    })
}

fn template_base() -> Base {
    Base {
        text: TEMPLATE_DOCUMENT.to_owned(),
        config: svalnir_core::config::parse_and_validate(TEMPLATE_DOCUMENT)
            .result
            .ok(),
        revision: None,
    }
}

/// `config exclusions list`.
fn list(
    arguments: &ExclusionListArgs,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    let environment = invocation.environment;
    let journal: Option<OperationJournal> = open_existing_journal(environment)?;
    let base: Base = base(journal.as_ref())?;
    let config: ValidatedConfig = base.config.ok_or_else(|| {
        ErrorBody::new(
            "invalid_configuration",
            ErrorFamily::Request,
            ErrorStage::Input,
            "the configuration has no valid document; the command made no change",
        )
    })?;
    let view: ListView = ListView {
        source: if base.revision.is_some() {
            "active_revision"
        } else {
            "built_in_template"
        },
        revision: base.revision.map(|revision| revision.to_string()),
        exclusions: exclusion_rows(
            &config,
            environment.home.as_deref(),
            super::scan::consent_gate(environment).as_ref(),
            !arguments.no_size,
            &WallScanClock,
            &CancellationToken::new(),
        ),
        note: LIST_NOTE,
    };
    invocation.emit(Kind::Report, &view, ListView::render)?;
    Ok(ExitStatus::Success)
}

fn edit_error(error: &ExclusionEditError) -> ErrorBody {
    ErrorBody::new(
        error.code(),
        ErrorFamily::Request,
        ErrorStage::Arguments,
        format!("{error}; the command made no change"),
    )
    .with_fields(&["path"])
}

/// `config exclusions add` and `config exclusions remove`.
fn change(
    arguments: &ExclusionChangeArgs,
    add: bool,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    // The base is read first; the activation opens the journal again.
    let base: Base = {
        let journal: OperationJournal = open_journal(invocation.environment)?;
        base(Some(&journal))?
    };
    let scope: ExclusionScope = scope_of(arguments.scope);
    let text: String = if add {
        add_exclusion(&base.text, scope, &arguments.path)
    } else {
        remove_exclusion(
            &base.text,
            scope,
            &arguments.path,
            invocation.environment.home.as_deref(),
        )
    }
    .map_err(|error| edit_error(&error))?;
    let proposal: Proposal = Proposal {
        source: SourceView {
            kind: if base.revision.is_some() {
                "active_revision"
            } else {
                "built_in_template"
            },
            path: None,
            selected_by: if add {
                "exclusions add"
            } else {
                "exclusions remove"
            },
        },
        text,
    };
    let (acknowledged, record_changed) = activate_proposal(proposal, base.revision, invocation)?;
    emit_control(
        if add {
            "config exclusions add"
        } else {
            "config exclusions remove"
        },
        acknowledged,
        record_changed,
        invocation,
    )
}

/// `config exclusions list|add|remove`.
pub(crate) fn run(
    command: &ExclusionsCommand,
    invocation: &mut Invocation<'_>,
) -> Result<ExitStatus, CommandFailure> {
    match command {
        ExclusionsCommand::List(arguments) => list(arguments, invocation),
        ExclusionsCommand::Add(arguments) => change(arguments, true, invocation),
        ExclusionsCommand::Remove(arguments) => change(arguments, false, invocation),
    }
}
