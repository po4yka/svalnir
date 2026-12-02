//! The About dialog (`DESIGN.md` §4, "About"): the name, the version of
//! this window and the version of the agent from its status record, the
//! license with the no-warranty statement, and the notices file of the
//! artifact. The application menu and the menu of the status item open it.

use crate::{
    data::{
        model::{AgentSnapshot, Loadable},
        store::AppModel,
    },
    screens::common::{body_line, caption, fact, problem_lines},
    screens::controls::footer,
    theme::tokens::{self, Tokens},
    ui::action_button::{ActionButton, ButtonVariant},
};
use gpui_kit::{
    App, Entity, IntoElement as _, ParentElement as _, SharedString, Styled as _, Window,
    component::{ActiveTheme as _, WindowExt as _, dialog::Dialog, v_flex},
};
use std::path::{Path, PathBuf};

/// The license of Svalnir.
pub const LICENSE: &str = "GPL-3.0-only";

/// The no-warranty statement of the license.
pub const NO_WARRANTY: &str = "Svalnir is free software: you can give it to others and change it under the terms of the GNU General Public License, version 3 only. Svalnir comes with no warranty, to the extent that the law permits.";

/// The file name of the notices file in an artifact.
pub const NOTICES_FILE_NAME: &str = "THIRD_PARTY_LICENSES.txt";

/// The facts that the dialog shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AboutFacts {
    /// The version of this client.
    pub client_version: String,
    /// The version of the agent from its status record, or the reason that
    /// it is not known.
    pub agent_version: Result<String, String>,
    /// The sentence about a version mismatch of the window and the agent.
    pub mismatch: Option<String>,
    /// The notices file beside the executable, when it exists.
    pub notices: Option<PathBuf>,
}

/// The facts of the dialog from the agent reading of the model.
#[must_use]
pub fn about_facts(
    agent: &Loadable<AgentSnapshot>,
    client_version: &str,
    notices: Option<PathBuf>,
) -> AboutFacts {
    let agent_version: Result<String, String> = match agent {
        Loadable::Loading => Err("The agent state is not read yet.".to_owned()),
        Loadable::Unavailable(reason) => Err(format!("The agent state cannot be read: {reason}")),
        Loadable::Ready(snapshot) | Loadable::Stale(snapshot) => {
            snapshot.agent_version.clone().ok_or_else(|| {
                "No status record of the agent can be read: the agent did not run on this state directory, or its record cannot be read.".to_owned()
            })
        }
    };
    let mismatch: Option<String> = agent_version
        .as_ref()
        .ok()
        .filter(|agent| agent.as_str() != client_version)
        .map(|agent| {
            format!(
                "The window is version {client_version} and the agent is version {agent}. Install the window and the agent from the same release."
            )
        });
    AboutFacts {
        client_version: client_version.to_owned(),
        agent_version,
        mismatch,
        notices,
    }
}

/// The notices file of the artifact of the executable `executable`:
/// `Contents/Resources/THIRD_PARTY_LICENSES.txt` of an application bundle,
/// or `THIRD_PARTY_LICENSES.txt` beside the `bin` directory of the binaries
/// archive. `None` when the file does not exist, for example in a build of
/// the checkout.
#[must_use]
pub fn notices_path(executable: &Path) -> Option<PathBuf> {
    let directory: &Path = executable.parent()?;
    let root: &Path = directory.parent()?;
    let candidate: PathBuf = match directory.file_name()?.to_str()? {
        "MacOS" => root.join("Resources").join(NOTICES_FILE_NAME),
        "bin" => root.join(NOTICES_FILE_NAME),
        _ => return None,
    };
    candidate.is_file().then_some(candidate)
}

/// Opens the About dialog in the front window of the client, when one is
/// open. The application menu and the menu of the status item call it after
/// they bring the main window to the front.
pub fn open_about_in_front(model: &Entity<AppModel>, cx: &mut App) {
    let Some(handle) = cx.windows().first().copied() else {
        return;
    };
    let model: Entity<AppModel> = model.clone();
    if handle
        .update(cx, |_, window, cx| open_about(&model, window, cx))
        .is_err()
    {
        tracing::debug!("the window closed before the About dialog opened");
    }
}

/// Opens the About dialog in `window`.
pub fn open_about(model: &Entity<AppModel>, window: &mut Window, cx: &mut App) {
    let notices: Option<PathBuf> = std::env::current_exe()
        .ok()
        .and_then(|executable| notices_path(&executable));
    let model: Entity<AppModel> = model.clone();
    window.open_dialog(cx, move |dialog: Dialog, _window, cx| {
        // The dialog reads the model at each render, so the agent version
        // follows the first read and each later read.
        let facts: AboutFacts =
            about_facts(&model.read(cx).agent, env!("CARGO_PKG_VERSION"), notices.clone());
        let tokens: &Tokens = Tokens::for_dark(cx.theme().is_dark());
        let mono: SharedString = cx.theme().mono_font_family.clone();
        let mut body = v_flex()
            .gap(tokens::SPACE_2)
            .child(body_line(
                "about-name",
                "Svalnir: a local resource manager for macOS.",
                false,
                tokens,
            ))
            .child(fact(
                "about-client-version",
                "Version of this window",
                facts.client_version.clone(),
                &mono,
                false,
                tokens,
            ));
        body = match &facts.agent_version {
            Ok(version) => body.child(fact(
                "about-agent-version",
                "Agent version",
                version.clone(),
                &mono,
                false,
                tokens,
            )),
            Err(reason) => body
                .child(fact(
                    "about-agent-version",
                    "Agent version",
                    "Unavailable",
                    &mono,
                    true,
                    tokens,
                ))
                .child(caption("about-agent-version-reason", reason.clone(), tokens)),
        };
        if let Some(mismatch) = &facts.mismatch {
            body = body.children(problem_lines(
                "about-mismatch",
                std::slice::from_ref(mismatch),
                tokens,
            ));
        }
        body = body
            .child(fact("about-license", "License", LICENSE, &mono, false, tokens))
            .child(caption("about-no-warranty", NO_WARRANTY, tokens));
        let mut buttons = Vec::new();
        match &facts.notices {
            Some(path) => {
                let path: PathBuf = path.clone();
                buttons.push(
                    ActionButton::new("about-notices", "Open the notices file")
                        .variant(ButtonVariant::Secondary)
                        .fit()
                        .on_click(move |_, _window, cx| cx.open_with_system(&path))
                        .into_any_element(),
                );
            }
            None => {
                body = body.child(caption(
                    "about-notices-absent",
                    "The application bundle and the binaries archive have the notices file THIRD_PARTY_LICENSES.txt. This build has no notices file beside its executable.",
                    tokens,
                ));
            }
        }
        buttons.push(
            ActionButton::new("about-close", "Close")
                .variant(ButtonVariant::Primary)
                .fit()
                .on_click(|_, window, cx| window.close_dialog(cx))
                .into_any_element(),
        );
        dialog
            .title("About Svalnir")
            // The footer has the Close button and Escape closes the dialog,
            // so a second close control with the same label is left out.
            .close_button(false)
            .child(body)
            .footer(footer(buttons))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::model::AgentState;
    use std::{sync::Arc, time::SystemTime};

    fn reading(version: Option<&str>) -> Loadable<AgentSnapshot> {
        Loadable::Ready(Arc::new(AgentSnapshot {
            state: AgentState::Reporting {
                since: SystemTime::UNIX_EPOCH,
            },
            agent_version: version.map(str::to_owned),
            captured_at: SystemTime::UNIX_EPOCH,
        }))
    }

    #[test]
    fn the_same_version_has_no_mismatch() {
        let facts = about_facts(&reading(Some("1.2.0")), "1.2.0", None);
        assert_eq!(facts.agent_version, Ok("1.2.0".to_owned()));
        assert_eq!(facts.mismatch, None);
    }

    #[test]
    fn a_different_agent_version_is_a_mismatch() {
        let facts = about_facts(&reading(Some("1.1.0")), "1.2.0", None);
        let mismatch = facts.mismatch.unwrap();
        assert!(mismatch.contains("version 1.2.0"), "{mismatch}");
        assert!(mismatch.contains("version 1.1.0"), "{mismatch}");
    }

    #[test]
    fn no_status_record_is_unavailable_and_no_mismatch() {
        let facts = about_facts(&reading(None), "1.2.0", None);
        assert!(facts.agent_version.is_err());
        assert_eq!(facts.mismatch, None);
        let loading = about_facts(&Loadable::Loading, "1.2.0", None);
        assert!(loading.agent_version.is_err());
        let failed = about_facts(&Loadable::Unavailable("busy".to_owned()), "1.2.0", None);
        assert!(failed.agent_version.unwrap_err().contains("busy"));
    }

    #[test]
    fn the_notices_file_is_found_in_a_bundle_and_in_the_archive() {
        let root = tempfile::tempdir().unwrap();
        let contents = root.path().join("Svalnir.app/Contents");
        std::fs::create_dir_all(contents.join("MacOS")).unwrap();
        std::fs::create_dir_all(contents.join("Resources")).unwrap();
        let executable = contents.join("MacOS/svalnir-gui");
        assert_eq!(notices_path(&executable), None);
        std::fs::write(contents.join("Resources").join(NOTICES_FILE_NAME), b"n").unwrap();
        assert_eq!(
            notices_path(&executable),
            Some(contents.join("Resources").join(NOTICES_FILE_NAME))
        );

        let archive = root.path().join("svalnir");
        std::fs::create_dir_all(archive.join("bin")).unwrap();
        std::fs::write(archive.join(NOTICES_FILE_NAME), b"n").unwrap();
        assert_eq!(
            notices_path(&archive.join("bin/svalnir-gui")),
            Some(archive.join(NOTICES_FILE_NAME))
        );
        assert_eq!(notices_path(&root.path().join("debug/svalnir-gui")), None);
    }
}
