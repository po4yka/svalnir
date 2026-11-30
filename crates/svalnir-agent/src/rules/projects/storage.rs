//! The layouts of `project.dependency-directory` as layouts of the storage
//! classifier (`docs/RESOURCE_MODEL.md` section 8, "Classifier rules").
//!
//! The category `build_output` uses the names and the markers of each
//! layout only, not the other checks of the rule, so a `build_output`
//! directory is not always a unit of the rule. The classifier gives no
//! authority: a category never permits a removal.

use std::borrow::Cow;

use svalnir_core::config::UserLayout;
use svalnir_core::rule::USER_CONFIGURED_LAYOUT;
use svalnir_core::storage::{self, Confidence, DirectoryLayout, Marker};

use super::layouts::{DirectoryName, MarkerKind, PROJECT_LAYOUTS};

fn kind_of(kind: MarkerKind) -> storage::MarkerKind {
    match kind {
        MarkerKind::File => storage::MarkerKind::File,
        MarkerKind::Directory => storage::MarkerKind::Directory,
    }
}

/// The classifier layouts: each built-in layout, in the order of the table,
/// then each layout of the configuration. A layout with a distinctive name
/// has the confidence `high`; a generic name and a configured layout have
/// `medium`.
pub fn storage_layouts(configured: &[UserLayout]) -> Vec<DirectoryLayout> {
    let mut result: Vec<DirectoryLayout> =
        Vec::with_capacity(PROJECT_LAYOUTS.len() + configured.len());
    for layout in &PROJECT_LAYOUTS {
        result.push(DirectoryLayout {
            layout: Cow::Borrowed(layout.layout),
            directory: Cow::Borrowed(layout.directory),
            project_markers: layout
                .project_markers
                .iter()
                .map(|marker| Marker {
                    name: Cow::Borrowed(marker.name),
                    kind: kind_of(marker.kind),
                })
                .collect(),
            inner_marker: layout.inner_marker.map(Cow::Borrowed),
            confidence: match layout.name {
                DirectoryName::Distinctive => Confidence::High,
                DirectoryName::Generic => Confidence::Medium,
            },
        });
    }
    for layout in configured {
        result.push(DirectoryLayout {
            layout: Cow::Borrowed(USER_CONFIGURED_LAYOUT),
            directory: Cow::Owned(layout.directory.clone()),
            // As in the inspection: a marker that ends with `/` is a
            // directory, and each other marker is a regular file.
            project_markers: layout
                .markers
                .iter()
                .map(|marker| match marker.strip_suffix('/') {
                    Some(directory) => Marker {
                        name: Cow::Owned(directory.to_owned()),
                        kind: storage::MarkerKind::Directory,
                    },
                    None => Marker {
                        name: Cow::Owned(marker.clone()),
                        kind: storage::MarkerKind::File,
                    },
                })
                .collect(),
            inner_marker: layout.inner_marker.clone().map(Cow::Owned),
            confidence: Confidence::Medium,
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use svalnir_core::config::UserLayout;
    use svalnir_core::storage::{Classifier, ClassifierContext, Confidence, MarkerKind};

    use super::storage_layouts;
    use crate::rules::projects::PROJECT_LAYOUTS;

    #[test]
    fn each_layout_of_the_table_and_of_the_configuration_is_a_classifier_layout() {
        let validation = svalnir_core::config::parse_and_validate(
            "schema_version = 1\n[[cleanup.projects.layouts]]\ndirectory = \"builddir\"\nmarkers = [\"meson.build\", \"subprojects/\"]\n",
        );
        let configured: Vec<UserLayout> = validation
            .config()
            .expect("the configuration is valid")
            .cleanup()
            .projects
            .layouts
            .clone();
        assert_eq!(configured.len(), 1);
        let layouts = storage_layouts(&configured);
        assert_eq!(layouts.len(), PROJECT_LAYOUTS.len() + 1);
        let node = &layouts[0];
        assert_eq!(node.directory, "node_modules");
        assert_eq!(node.confidence, Confidence::High);
        let last = layouts.last().unwrap();
        assert_eq!(last.project_markers[1].name, "subprojects");
        assert_eq!(last.project_markers[1].kind, MarkerKind::Directory);
        assert_eq!(last.confidence, Confidence::Medium);
        // The rule identifiers of the classifier stay unique with each layout.
        let classifier = Classifier::new(&ClassifierContext {
            layouts,
            ..ClassifierContext::default()
        });
        let mut ids: Vec<&str> = classifier
            .rules()
            .iter()
            .map(|rule| rule.id.as_ref())
            .collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count);
    }
}
