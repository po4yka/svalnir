use serde::Serialize;

pub const CACHE_VARIABLES: [(&str, &[&str]); 28] = [
    ("pnpm.content-store", &["npm_config_store_dir", "PNPM_HOME"]),
    ("yarn.cache", &["YARN_CACHE_FOLDER"]),
    (
        "yarn.berry-cache",
        &["YARN_GLOBAL_FOLDER", "YARN_CACHE_FOLDER"],
    ),
    ("npm.content-cache", &["npm_config_cache"]),
    ("bun.cache", &["BUN_INSTALL_CACHE_DIR", "BUN_INSTALL"]),
    ("go.build-cache", &["GOCACHE"]),
    ("go.module-cache", &["GOMODCACHE", "GOPATH"]),
    ("uv.cache", &["UV_CACHE_DIR", "XDG_CACHE_HOME"]),
    ("pip.cache", &["PIP_CACHE_DIR", "XDG_CACHE_HOME"]),
    ("homebrew.download-cache", &["HOMEBREW_CACHE"]),
    ("homebrew.cleanup", &["HOMEBREW_CACHE"]),
    ("cocoapods.cache", &["CP_HOME_DIR"]),
    ("mise.cache", &["MISE_CACHE_DIR"]),
    ("mise.installs", &["MISE_DATA_DIR"]),
    ("cargo.registry-cache", &["CARGO_HOME"]),
    ("gradle.caches", &["GRADLE_USER_HOME"]),
    ("deno.remote", &["DENO_DIR"]),
    ("deno.npm", &["DENO_DIR"]),
    ("deno.gen", &["DENO_DIR"]),
    ("nuget.packages", &["NUGET_PACKAGES"]),
    ("nuget.http-cache", &["NUGET_HTTP_CACHE_PATH"]),
    ("zig.global-cache", &["ZIG_GLOBAL_CACHE_DIR"]),
    ("hex.packages", &["HEX_HOME", "MIX_HOME"]),
    ("rebar3.hex", &["REBAR_CACHE_DIR"]),
    ("rubygems.cache", &["GEM_HOME", "GEM_SPEC_CACHE"]),
    ("maven.repository", &["MAVEN_REPO_LOCAL"]),
    ("swiftpm.cache", &["SWIFTPM_CACHE_PATH"]),
    ("xcode.inactive-derived-data", &["DERIVED_DATA_PATH"]),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VariableNote {
    pub variables: Vec<&'static str>,
    pub text: &'static str,
}

pub const VARIABLE_NOTE_TEXT: &str = "the environment of this process sets a variable that can move the cache of the producer; Svalnir takes no root from the environment, so the inspection can miss that cache";

#[must_use]
pub fn set_cache_variables(is_set: impl Fn(&str) -> bool) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = CACHE_VARIABLES
        .iter()
        .flat_map(|(_, variables)| variables.iter().copied())
        .filter(|name| is_set(name))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

#[must_use]
pub fn variable_note(rule: &str, set: &[&'static str]) -> Option<VariableNote> {
    let (_, variables) = CACHE_VARIABLES.iter().find(|(id, _)| *id == rule)?;
    let present: Vec<&'static str> = variables
        .iter()
        .copied()
        .filter(|name| set.contains(name))
        .collect();
    (!present.is_empty()).then_some(VariableNote {
        variables: present,
        text: VARIABLE_NOTE_TEXT,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_variable_of_the_rule_gives_a_note_with_its_name_only() {
        let set: Vec<&'static str> =
            set_cache_variables(|name| name == "GOCACHE" || name == "OTHER");
        assert_eq!(set, ["GOCACHE"]);
        let note: VariableNote = variable_note("go.build-cache", &set).expect("note");
        assert_eq!(note.variables, ["GOCACHE"]);
        assert!(variable_note("go.module-cache", &set).is_none());
        assert!(variable_note("unknown.rule", &set).is_none());
    }

    #[test]
    fn each_rule_of_the_table_is_registered_once() {
        let registry = crate::rules::ReviewedRules::new().expect("registry");
        let ids: Vec<String> = registry
            .statuses()
            .into_iter()
            .map(|status| status.reference.id.to_string())
            .collect();
        let mut seen: Vec<&str> = Vec::new();
        for (rule, variables) in CACHE_VARIABLES {
            assert!(!seen.contains(&rule), "{rule}");
            seen.push(rule);
            assert!(!variables.is_empty(), "{rule}");
            assert!(ids.iter().any(|id| id == rule), "{rule}");
        }
    }
}
