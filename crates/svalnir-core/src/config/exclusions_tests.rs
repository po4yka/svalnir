use super::*;

const TEMPLATE: &str = "schema_version = 1\n";

fn config(text: &str) -> ValidatedConfig {
    parse_and_validate(text)
        .result
        .unwrap_or_else(|findings| panic!("not valid: {findings:?}\n{text}"))
}

#[test]
fn an_add_keeps_the_default_protections_and_gives_a_valid_document() {
    let added: String = add_exclusion(
        TEMPLATE,
        ExclusionScope::ManualAndAutomatic,
        "~/Projects/keep",
    )
    .unwrap();
    let list: Vec<Exclusion> = exclusions(&config(&added));
    let manual: Vec<String> = list
        .iter()
        .filter(|exclusion| exclusion.scope == ExclusionScope::ManualAndAutomatic)
        .map(|exclusion| exclusion.path.to_string())
        .collect();
    assert_eq!(manual.len(), PERSONAL_FOLDERS.len() + 1, "{added}");
    for folder in PERSONAL_FOLDERS {
        assert!(manual.contains(&folder.to_owned()), "{folder}: {added}");
    }
    assert!(manual.contains(&"~/Projects/keep".to_owned()));
    let defaults: usize = list
        .iter()
        .filter(|exclusion| exclusion.default_protection)
        .count();
    assert_eq!(defaults, PERSONAL_FOLDERS.len());
    // The same path a second time is refused.
    assert_eq!(
        add_exclusion(
            &added,
            ExclusionScope::ManualAndAutomatic,
            "~/Projects/keep"
        ),
        Err(ExclusionEditError::AlreadyPresent)
    );
}

#[test]
fn a_remove_takes_only_a_path_that_the_user_added() {
    let added: String = add_exclusion(
        TEMPLATE,
        ExclusionScope::ManualAndAutomatic,
        "~/Projects/keep",
    )
    .unwrap();
    let removed: String = remove_exclusion(
        &added,
        ExclusionScope::ManualAndAutomatic,
        "~/Projects/keep",
        None,
    )
    .unwrap();
    let list: Vec<Exclusion> = exclusions(&config(&removed));
    assert_eq!(list.len(), PERSONAL_FOLDERS.len());
    assert!(list.iter().all(|exclusion| exclusion.default_protection));
    assert_eq!(
        remove_exclusion(
            &added,
            ExclusionScope::ManualAndAutomatic,
            "~/Documents",
            None
        ),
        Err(ExclusionEditError::DefaultProtection)
    );
    assert_eq!(
        remove_exclusion(
            TEMPLATE,
            ExclusionScope::ManualAndAutomatic,
            "~/Other",
            None
        ),
        Err(ExclusionEditError::NotPresent)
    );
}

#[test]
fn the_automatic_list_and_the_comments_of_the_document_are_kept() {
    let document: &str =
        "# my settings\nschema_version = 1\n\n[disk_guard]\n# a comment\nwarn_below = \"15GiB\"\n";
    let added: String =
        add_exclusion(document, ExclusionScope::Automatic, "~/Library/Caches/keep").unwrap();
    assert!(added.contains("# my settings"), "{added}");
    assert!(added.contains("# a comment"), "{added}");
    assert!(added.contains("warn_below"), "{added}");
    let list: Vec<Exclusion> = exclusions(&config(&added));
    assert!(list.iter().any(|exclusion| {
        exclusion.scope == ExclusionScope::Automatic
            && exclusion.path.to_string() == "~/Library/Caches/keep"
            && !exclusion.default_protection
    }));
    let removed: String = remove_exclusion(
        &added,
        ExclusionScope::Automatic,
        "~/Library/Caches/keep",
        None,
    )
    .unwrap();
    assert!(
        exclusions(&config(&removed))
            .iter()
            .all(|exclusion| exclusion.scope == ExclusionScope::ManualAndAutomatic)
    );
}

#[test]
fn an_invalid_path_is_refused_with_a_reason() {
    for path in ["", "relative/path"] {
        let refused = add_exclusion(TEMPLATE, ExclusionScope::ManualAndAutomatic, path);
        assert!(
            matches!(refused, Err(ExclusionEditError::InvalidPath(_))),
            "{path}: {refused:?}"
        );
        assert_eq!(refused.unwrap_err().code(), "invalid_exclusion_path");
    }
    assert!(matches!(
        add_exclusion("schema_version = [", ExclusionScope::Automatic, "~/x"),
        Err(ExclusionEditError::Document(_))
    ));
}

#[test]
fn an_add_keeps_the_comments_and_the_layout_of_the_list() {
    let document: &str = "schema_version = 1\n\n[protections]\nexcluded_paths = [\n  \"~/Documents\", # taxes\n  \"~/Work\",\n] # keep these\n";
    let added: String = add_exclusion(
        document,
        ExclusionScope::ManualAndAutomatic,
        "~/Projects/keep",
    )
    .unwrap();
    for kept in [
        "# taxes",
        "# keep these",
        "\"~/Work\"",
        "\"~/Projects/keep\"",
    ] {
        assert!(added.contains(kept), "{kept}: {added}");
    }
}

#[test]
fn a_personal_folder_in_another_spelling_is_not_removed() {
    let document: &str =
        "schema_version = 1\n\n[protections]\nexcluded_paths = [\"~/documents\", \"~/Work\"]\n";
    assert_eq!(
        remove_exclusion(
            document,
            ExclusionScope::ManualAndAutomatic,
            "~/documents",
            None
        ),
        Err(ExclusionEditError::DefaultProtection)
    );
    assert!(remove_exclusion(document, ExclusionScope::ManualAndAutomatic, "~/Work", None).is_ok());
}

/// `[scan].guarded_folders` (`docs/POLICY_SPEC.md` section 3, "Guarded
/// folders of a scan"): absent is no choice and leaves out each folder; the
/// editor writes a valid choice and keeps the rest of the document.
#[test]
fn the_choice_of_the_guarded_folders_is_validated_and_written() {
    use crate::config::{FindingCode, GuardedFolder, parse_and_validate, set_guarded_folders};
    let template = parse_and_validate("schema_version = 1\n")
        .result
        .expect("template");
    assert_eq!(template.scan().guarded_folders.len(), 0);
    assert!(!template.guarded_folders_chosen());

    let document: &str = "schema_version = 1\n# keep this comment\n";
    let written: String = set_guarded_folders(
        document,
        &[GuardedFolder::Downloads, GuardedFolder::Desktop],
    )
    .expect("written");
    assert!(written.contains("# keep this comment"), "{written}");
    let config = parse_and_validate(&written).result.expect("valid");
    assert!(config.guarded_folders_chosen());
    assert_eq!(
        config.scan().guarded_folders,
        [GuardedFolder::Desktop, GuardedFolder::Downloads]
    );
    // An empty choice is a choice: each folder is left out.
    let none: String = set_guarded_folders(&written, &[]).expect("written");
    let config = parse_and_validate(&none).result.expect("valid");
    assert!(config.guarded_folders_chosen());
    assert_eq!(config.scan().guarded_folders.len(), 0);

    for (text, code) in [
        (
            "schema_version = 1\n[scan]\nguarded_folders = [\"music\"]\n",
            FindingCode::UnknownValue,
        ),
        (
            "schema_version = 1\n[scan]\nguarded_folders = [\"desktop\", \"desktop\"]\n",
            FindingCode::DuplicateIdentifier,
        ),
        (
            "schema_version = 1\n[scan]\nfolders = []\n",
            FindingCode::UnknownKey,
        ),
    ] {
        let findings = parse_and_validate(text).result.expect_err("refused");
        assert!(
            findings.iter().any(|finding| finding.code == code),
            "{text}: {findings:?}"
        );
    }
}

/// `GUI-01`: an add and a remove of a protected executable change that one
/// entry, keep the rest of the document, and give a valid revision.
#[test]
fn a_protected_executable_is_added_and_removed_as_one_entry() {
    let document: &str = "schema_version = 1\n\n# My protections.\n[protections]\nprotected_bundle_ids = [\"com.example.keep\"]\n";
    let added: String =
        add_protected_executable(document, "/Users/u/.local/bin/devserver").unwrap();
    assert!(added.contains("# My protections."), "{added}");
    let config_added: ValidatedConfig = config(&added);
    let paths: Vec<String> = config_added
        .protections()
        .protected_executable_paths
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(paths, ["/Users/u/.local/bin/devserver"]);
    assert_eq!(config_added.protections().protected_bundle_ids.len(), 1);
    // The same entry again, in another spelling, is refused.
    assert_eq!(
        add_protected_executable(&added, "/Users/u//.local/bin/devserver/"),
        Err(ExclusionEditError::AlreadyPresent)
    );
    let second: String = add_protected_executable(&added, "~/bin/tool").unwrap();
    let removed: String =
        remove_protected_executable(&second, "/Users/u/.local/bin/devserver").unwrap();
    let paths: Vec<String> = config(&removed)
        .protections()
        .protected_executable_paths
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(paths, ["~/bin/tool"]);
    assert_eq!(
        remove_protected_executable(&removed, "/Users/u/.local/bin/devserver"),
        Err(ExclusionEditError::NotPresent)
    );
    assert_eq!(
        remove_protected_executable(TEMPLATE, "/bin/x"),
        Err(ExclusionEditError::NotPresent)
    );
    assert!(matches!(
        add_protected_executable(TEMPLATE, "relative/path"),
        Err(ExclusionEditError::InvalidPath(_))
    ));
}

#[test]
fn the_entries_that_cover_an_executable_are_the_entry_and_its_folders() {
    let text: String = add_protected_executable(TEMPLATE, "/opt/tools").unwrap();
    let text: String = add_protected_executable(&text, "~/bin/server").unwrap();
    let text: String = add_protected_executable(&text, "/opt/other").unwrap();
    let config: ValidatedConfig = config(&text);
    let home = crate::file::LosslessPath::from_bytes(b"/Users/u".to_vec()).unwrap();
    let path =
        |text: &str| crate::file::LosslessPath::from_bytes(text.as_bytes().to_vec()).unwrap();
    assert_eq!(
        crate::plan::executable_protections(
            config.protections(),
            Some(&home),
            &path("/opt/tools/bin/run")
        ),
        ["/opt/tools"]
    );
    assert_eq!(
        crate::plan::executable_protections(
            config.protections(),
            Some(&home),
            &path("/Users/u/bin/server")
        ),
        ["~/bin/server"]
    );
    assert_eq!(
        crate::plan::executable_protections(
            config.protections(),
            None,
            &path("/Users/u/bin/server")
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        crate::plan::executable_protections(
            config.protections(),
            Some(&home),
            &path("/opt/toolsx/run")
        ),
        Vec::<String>::new()
    );
}
