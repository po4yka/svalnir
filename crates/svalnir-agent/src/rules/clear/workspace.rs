use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde::Serialize;

pub const MAX_WORKSPACE_RECORD_BYTES: u64 = 64 * 1024;

const MAX_FOLDER_TEXT: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderState {
    Present,
    Absent,
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspaceFolder {
    pub uri: Option<String>,
    pub state: FolderState,
}

#[must_use]
pub fn workspace_folder(entry: &Path) -> WorkspaceFolder {
    let not_checked = |uri: Option<String>| WorkspaceFolder {
        uri,
        state: FolderState::NotChecked,
    };
    let Some(uri) = read_record_uri(&entry.join("workspace.json")) else {
        return not_checked(None);
    };
    let kept: String = uri.chars().take(MAX_FOLDER_TEXT).collect();
    let Some(path) = local_path(&uri) else {
        return not_checked(Some(kept));
    };
    let state: FolderState = match std::fs::metadata(&path) {
        Ok(_) => FolderState::Present,
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            FolderState::Absent
        }
        Err(_) => FolderState::NotChecked,
    };
    WorkspaceFolder {
        uri: Some(kept),
        state,
    }
}

fn read_record_uri(record: &Path) -> Option<String> {
    let file = std::fs::File::open(record).ok()?;
    if !file
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= MAX_WORKSPACE_RECORD_BYTES)
    {
        return None;
    }
    let mut text: String = String::new();
    file.take(MAX_WORKSPACE_RECORD_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    ["folder", "workspace"]
        .iter()
        .find_map(|key| value.get(key).and_then(serde_json::Value::as_str))
        .map(str::to_owned)
}

fn local_path(uri: &str) -> Option<PathBuf> {
    let rest: &str = uri.strip_prefix("file://")?;
    let path: &str = rest.strip_prefix("localhost").unwrap_or(rest);
    if !path.starts_with('/') || path.contains(['?', '#']) {
        return None;
    }
    let bytes: Vec<u8> = percent_decode(path.as_bytes())?;
    if bytes.contains(&0) {
        return None;
    }
    let text: String = String::from_utf8(bytes).ok()?;
    Some(PathBuf::from(text))
}

fn percent_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut index: usize = 0;
    while let Some(&byte) = input.get(index) {
        if byte == b'%' {
            let high: u8 = hex_value(*input.get(index + 1)?)?;
            let low: u8 = hex_value(*input.get(index + 2)?)?;
            out.push(high * 16 + low);
            index += 3;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    Some(out)
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{FolderState, workspace_folder};

    fn entry_with(record: &str) -> tempfile::TempDir {
        let entry = tempfile::tempdir().unwrap();
        std::fs::write(entry.path().join("workspace.json"), record).unwrap();
        entry
    }

    fn file_uri(path: &std::path::Path) -> String {
        format!("file://{}", path.display()).replace(' ', "%20")
    }

    #[test]
    fn a_present_local_folder_is_present() {
        let project = tempfile::tempdir().unwrap();
        let folder = project.path().join("my project");
        std::fs::create_dir(&folder).unwrap();
        let uri: String = file_uri(&folder);
        let entry = entry_with(&format!(r#"{{"folder": "{uri}"}}"#));
        let found = workspace_folder(entry.path());
        assert_eq!(found.state, FolderState::Present);
        assert_eq!(found.uri.as_deref(), Some(uri.as_str()));
    }

    #[test]
    fn an_absent_local_folder_or_workspace_file_is_absent() {
        let project = tempfile::tempdir().unwrap();
        let gone = project.path().join("gone");
        let entry = entry_with(&format!(r#"{{"folder": "{}"}}"#, file_uri(&gone)));
        assert_eq!(workspace_folder(entry.path()).state, FolderState::Absent);
        let file = project.path().join("team.code-workspace");
        let entry = entry_with(&format!(r#"{{"workspace": "{}"}}"#, file_uri(&file)));
        assert_eq!(workspace_folder(entry.path()).state, FolderState::Absent);
        std::fs::write(&file, b"{}").unwrap();
        assert_eq!(workspace_folder(entry.path()).state, FolderState::Present);
    }

    #[test]
    fn a_remote_or_virtual_folder_is_not_checked() {
        for uri in [
            "vscode-remote://ssh-remote%2Bhost/home/user/gone",
            "vscode-vfs://github/owner/repo",
            "file://server/share/gone",
            "file:///gone%2",
        ] {
            let entry = entry_with(&format!(r#"{{"folder": "{uri}"}}"#));
            let found = workspace_folder(entry.path());
            assert_eq!(found.state, FolderState::NotChecked, "{uri}");
            assert_eq!(found.uri.as_deref(), Some(uri));
        }
    }

    #[test]
    fn a_record_that_cannot_be_read_names_no_folder() {
        for record in ["not json", "{}", r#"{"folder": 3}"#] {
            let entry = entry_with(record);
            let found = workspace_folder(entry.path());
            assert_eq!(found.state, FolderState::NotChecked, "{record}");
            assert_eq!(found.uri, None);
        }
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(workspace_folder(empty.path()).uri, None);
    }
}
