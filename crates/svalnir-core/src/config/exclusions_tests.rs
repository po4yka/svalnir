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
