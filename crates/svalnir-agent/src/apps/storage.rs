use std::path::PathBuf;

use serde::Serialize;
use svalnir_core::app::AppFolder;

use super::{Application, Inventory, SizeReading};

pub const STORAGE_NOTE: &str = "The bundle size and the data size are separate measures of allocated bytes; the data size counts only the entries that evidence connects to the application. The time of the last use is not read in this build.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SizeView {
    pub bytes: u64,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationStorage {
    pub name: String,
    pub identifier: Option<String>,
    pub path: PathBuf,
    pub folder: AppFolder,
    pub apple: bool,
    pub bundle_size: Option<SizeView>,
    pub data_size: Option<SizeView>,
    pub data_entries: usize,
    pub last_used: Option<String>,
}

impl ApplicationStorage {
    #[must_use]
    pub fn total(&self) -> u64 {
        self.bundle_size
            .map_or(0, |size| size.bytes)
            .saturating_add(self.data_size.map_or(0, |size| size.bytes))
    }
}

fn size_of(reading: &SizeReading) -> Option<SizeView> {
    reading.allocated().map(|(bytes, complete)| SizeView {
        bytes: bytes.get(),
        complete,
    })
}

fn data_size(application: &Application) -> Option<SizeView> {
    let mut total: Option<SizeView> = None;
    for entry in &application.data {
        let size: SizeView = size_of(&entry.size).unwrap_or(SizeView {
            bytes: 0,
            complete: false,
        });
        let sum: &mut SizeView = total.get_or_insert(SizeView {
            bytes: 0,
            complete: true,
        });
        sum.bytes = sum.bytes.saturating_add(size.bytes);
        sum.complete &= size.complete;
    }
    total
}

fn row(application: &Application) -> ApplicationStorage {
    ApplicationStorage {
        name: application.info.name().to_owned(),
        identifier: application.identifier().map(str::to_owned),
        path: application.path.clone(),
        folder: application.folder,
        apple: application.apple,
        bundle_size: size_of(&application.size),
        data_size: data_size(application),
        data_entries: application.data.len(),
        last_used: None,
    }
}

#[must_use]
pub fn storage_rows(inventory: &Inventory) -> Vec<ApplicationStorage> {
    let mut rows: Vec<ApplicationStorage> = inventory.applications.iter().map(row).collect();
    rows.sort_by(|a, b| b.total().cmp(&a.total()).then(a.path.cmp(&b.path)));
    rows
}
