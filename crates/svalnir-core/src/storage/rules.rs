use std::borrow::Cow;

use super::{Confidence, StorageCategory};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MarkerKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Marker {
    pub name: Cow<'static, str>,
    pub kind: MarkerKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DirectoryLayout {
    pub layout: Cow<'static, str>,
    pub directory: Cow<'static, str>,
    pub project_markers: Vec<Marker>,
    pub inner_marker: Option<Cow<'static, str>>,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Matcher {
    HomePath(Cow<'static, str>),
    AbsolutePath(Cow<'static, str>),
    VolumeTrash,
    SearchRoot,
    Layout(DirectoryLayout),
    Extension(Cow<'static, str>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatchKind {
    Any,
    Directory,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StorageRule {
    pub id: Cow<'static, str>,
    pub matcher: Matcher,
    pub kind: MatchKind,
    pub category: StorageCategory,
    pub label: Cow<'static, str>,
    pub explanation: Cow<'static, str>,
    pub confidence: Confidence,
}

pub trait MarkerProbe {
    fn has_marker(&mut self, levels_up: usize, marker: &Marker) -> bool;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoMarkers;

impl MarkerProbe for NoMarkers {
    fn has_marker(&mut self, _levels_up: usize, _marker: &Marker) -> bool {
        false
    }
}

const fn home(
    id: &'static str,
    path: &'static str,
    category: StorageCategory,
    label: &'static str,
    explanation: &'static str,
    confidence: Confidence,
) -> StorageRule {
    StorageRule {
        id: Cow::Borrowed(id),
        matcher: Matcher::HomePath(Cow::Borrowed(path)),
        kind: MatchKind::Any,
        category,
        label: Cow::Borrowed(label),
        explanation: Cow::Borrowed(explanation),
        confidence,
    }
}

const fn absolute(
    id: &'static str,
    path: &'static str,
    category: StorageCategory,
    label: &'static str,
    explanation: &'static str,
) -> StorageRule {
    StorageRule {
        id: Cow::Borrowed(id),
        matcher: Matcher::AbsolutePath(Cow::Borrowed(path)),
        kind: MatchKind::Any,
        category,
        label: Cow::Borrowed(label),
        explanation: Cow::Borrowed(explanation),
        confidence: High,
    }
}

const fn extension(id: &'static str, name: &'static str, label: &'static str) -> StorageRule {
    StorageRule {
        id: Cow::Borrowed(id),
        matcher: Matcher::Extension(Cow::Borrowed(name)),
        kind: MatchKind::File,
        category: ContainerStorage,
        label: Cow::Borrowed(label),
        explanation: Cow::Borrowed(
            "A disk image of a virtual machine, recognized by its name extension only.",
        ),
        confidence: Medium,
    }
}

use Confidence::{High, Medium};
use StorageCategory::{
    Applications, BuildOutput, Caches, CloudFolders, ContainerStorage, DeveloperData, Documents,
    Media, Pictures, Trash,
};

pub const BUILTIN_RULE_COUNT: usize = 67;

pub const BUILTIN_RULES: [StorageRule; BUILTIN_RULE_COUNT] = [
    absolute(
        "applications.system_folder",
        "/Applications",
        Applications,
        "Applications folder",
        "The application bundles of the computer.",
    ),
    absolute(
        "applications.system_applications",
        "/System/Applications",
        Applications,
        "System applications",
        "The application bundles that macOS installs.",
    ),
    home(
        "applications.user_folder",
        "Applications",
        Applications,
        "Applications of the user",
        "The application bundles that only this user installed.",
        High,
    ),
    home(
        "applications.application_support",
        "Library/Application Support",
        Applications,
        "Application Support",
        "The data that applications keep for this user.",
        Medium,
    ),
    home(
        "applications.containers",
        "Library/Containers",
        Applications,
        "Application containers",
        "The data of sandboxed applications.",
        High,
    ),
    home(
        "applications.group_containers",
        "Library/Group Containers",
        Applications,
        "Group containers",
        "The data that a group of applications of one developer shares.",
        High,
    ),
    home(
        "developer_data.xcode",
        "Library/Developer",
        DeveloperData,
        "Xcode and simulators",
        "The data of Xcode: platforms, simulators, device support, and archives.",
        High,
    ),
    home(
        "developer_data.android_sdk",
        "Library/Android",
        DeveloperData,
        "Android SDK",
        "The Android SDK and its system images.",
        High,
    ),
    home(
        "developer_data.android_home",
        ".android",
        DeveloperData,
        "Android tools",
        "The virtual devices and the settings of the Android tools.",
        High,
    ),
    home(
        "developer_data.rustup",
        ".rustup",
        DeveloperData,
        "Rust toolchains",
        "The Rust toolchains that rustup installs.",
        High,
    ),
    home(
        "developer_data.cargo_home",
        ".cargo",
        DeveloperData,
        "Cargo home",
        "The programs that Cargo installs, and the Cargo settings.",
        High,
    ),
    home(
        "developer_data.mise",
        ".local/share/mise",
        DeveloperData,
        "mise installs",
        "The tool versions that mise installs.",
        High,
    ),
    home(
        "developer_data.asdf",
        ".asdf",
        DeveloperData,
        "asdf installs",
        "The tool versions that asdf installs.",
        High,
    ),
    home(
        "developer_data.pyenv",
        ".pyenv",
        DeveloperData,
        "pyenv installs",
        "The Python versions that pyenv installs.",
        High,
    ),
    home(
        "developer_data.nvm",
        ".nvm",
        DeveloperData,
        "nvm installs",
        "The Node.js versions that nvm installs.",
        High,
    ),
    home(
        "developer_data.rbenv",
        ".rbenv",
        DeveloperData,
        "rbenv installs",
        "The Ruby versions that rbenv installs.",
        High,
    ),
    home(
        "developer_data.sdkman",
        ".sdkman",
        DeveloperData,
        "SDKMAN installs",
        "The JDKs and the build tools that SDKMAN installs.",
        High,
    ),
    home(
        "developer_data.volta",
        ".volta",
        DeveloperData,
        "Volta installs",
        "The Node.js tools that Volta installs.",
        High,
    ),
    home(
        "developer_data.gradle_home",
        ".gradle",
        DeveloperData,
        "Gradle home",
        "The Gradle distributions, daemons, and settings.",
        Medium,
    ),
    home(
        "developer_data.go_path",
        "go",
        DeveloperData,
        "Go workspace",
        "The default Go workspace: installed programs and module sources.",
        Medium,
    ),
    home(
        "developer_data.ollama",
        ".ollama",
        DeveloperData,
        "Ollama models",
        "The local model store of Ollama.",
        High,
    ),
    home(
        "developer_data.lm_studio",
        ".lmstudio",
        DeveloperData,
        "LM Studio models",
        "The local model store of LM Studio.",
        High,
    ),
    home(
        "developer_data.huggingface",
        ".cache/huggingface",
        DeveloperData,
        "Hugging Face models",
        "The local model and data set store of the Hugging Face tools.",
        Medium,
    ),
    home(
        "build_output.xcode_derived_data",
        "Library/Developer/Xcode/DerivedData/*",
        BuildOutput,
        "Xcode DerivedData project",
        "The build products and the indexes of one Xcode project.",
        High,
    ),
    home(
        "caches.user_library",
        "Library/Caches",
        Caches,
        "Library Caches",
        "The caches of applications and tools for this user.",
        High,
    ),
    home(
        "caches.container_library",
        "Library/Containers/*/Data/Library/Caches",
        Caches,
        "Container caches",
        "The caches of a sandboxed application.",
        High,
    ),
    home(
        "caches.xdg",
        ".cache",
        Caches,
        "Cache folder",
        "The caches of command-line tools.",
        High,
    ),
    home(
        "caches.npm",
        ".npm",
        Caches,
        "npm cache",
        "The package cache of npm.",
        High,
    ),
    home(
        "caches.cargo_registry",
        ".cargo/registry",
        Caches,
        "Cargo registry cache",
        "The downloaded crate archives and sources of Cargo.",
        High,
    ),
    home(
        "caches.cargo_git",
        ".cargo/git",
        Caches,
        "Cargo Git cache",
        "The Git dependencies that Cargo fetched.",
        High,
    ),
    home(
        "caches.gradle",
        ".gradle/caches",
        Caches,
        "Gradle caches",
        "The dependency and build caches of Gradle.",
        High,
    ),
    home(
        "caches.maven",
        ".m2/repository",
        Caches,
        "Maven repository",
        "The local repository of Maven artifacts.",
        High,
    ),
    home(
        "caches.go_modules",
        "go/pkg/mod",
        Caches,
        "Go module cache",
        "The downloaded Go modules.",
        High,
    ),
    home(
        "caches.pnpm",
        "Library/pnpm/store",
        Caches,
        "pnpm store",
        "The content store of pnpm.",
        High,
    ),
    home(
        "caches.bun",
        ".bun/install/cache",
        Caches,
        "Bun cache",
        "The package cache of Bun.",
        High,
    ),
    home(
        "caches.yarn_berry",
        ".yarn/berry/cache",
        Caches,
        "Yarn cache",
        "The global package cache of Yarn 2 and later.",
        High,
    ),
    home(
        "caches.nuget",
        ".nuget/packages",
        Caches,
        "NuGet packages",
        "The global package folder of NuGet.",
        High,
    ),
    home(
        "caches.hex",
        ".hex/packages",
        Caches,
        "Hex packages",
        "The package cache of Hex.",
        Medium,
    ),
    home(
        "container_storage.docker_desktop",
        "Library/Containers/com.docker.docker/Data/vms",
        ContainerStorage,
        "Docker Desktop disk",
        "The disk image of the virtual machine of Docker Desktop.",
        High,
    ),
    home(
        "container_storage.orbstack",
        ".orbstack",
        ContainerStorage,
        "OrbStack data",
        "The data of OrbStack.",
        High,
    ),
    home(
        "container_storage.colima",
        ".colima",
        ContainerStorage,
        "Colima data",
        "The virtual machines and disks of Colima.",
        High,
    ),
    home(
        "container_storage.lima",
        ".lima",
        ContainerStorage,
        "Lima data",
        "The virtual machines and disks of Lima.",
        High,
    ),
    home(
        "container_storage.podman",
        ".local/share/containers",
        ContainerStorage,
        "Podman storage",
        "The images and the containers of Podman.",
        High,
    ),
    home(
        "container_storage.utm",
        "Library/Containers/com.utmapp.UTM/Data/Documents",
        ContainerStorage,
        "UTM virtual machines",
        "The virtual machines of UTM.",
        High,
    ),
    home(
        "container_storage.tart",
        ".tart",
        ContainerStorage,
        "Tart virtual machines",
        "The virtual machines and images of Tart.",
        High,
    ),
    home(
        "container_storage.virtualbox",
        "VirtualBox VMs",
        ContainerStorage,
        "VirtualBox machines",
        "The virtual machines of VirtualBox.",
        High,
    ),
    home(
        "container_storage.parallels",
        "Parallels",
        ContainerStorage,
        "Parallels machines",
        "The default folder of the virtual machines of Parallels Desktop.",
        Medium,
    ),
    home(
        "container_storage.vmware",
        "Virtual Machines.localized",
        ContainerStorage,
        "VMware machines",
        "The default folder of the virtual machines of VMware Fusion.",
        Medium,
    ),
    extension("container_storage.vmdk", "vmdk", "VMDK disk image"),
    extension("container_storage.vdi", "vdi", "VDI disk image"),
    extension("container_storage.qcow2", "qcow2", "QCOW2 disk image"),
    extension("container_storage.vhdx", "vhdx", "VHDX disk image"),
    home(
        "documents.desktop",
        "Desktop",
        Documents,
        "Desktop",
        "The Desktop folder of the user.",
        High,
    ),
    home(
        "documents.documents",
        "Documents",
        Documents,
        "Documents",
        "The Documents folder of the user.",
        High,
    ),
    home(
        "documents.downloads",
        "Downloads",
        Documents,
        "Downloads",
        "The Downloads folder of the user.",
        High,
    ),
    home(
        "pictures.pictures",
        "Pictures",
        Pictures,
        "Pictures",
        "The Pictures folder of the user, with each photo library in it.",
        High,
    ),
    home(
        "media.movies",
        "Movies",
        Media,
        "Movies",
        "The Movies folder of the user.",
        High,
    ),
    home(
        "media.music",
        "Music",
        Media,
        "Music",
        "The Music folder of the user.",
        High,
    ),
    home(
        "cloud_folders.icloud_drive",
        "Library/Mobile Documents",
        CloudFolders,
        "iCloud Drive",
        "The local content of iCloud Drive.",
        High,
    ),
    home(
        "cloud_folders.cloud_storage",
        "Library/CloudStorage",
        CloudFolders,
        "Cloud storage providers",
        "The local content of the file provider folders of cloud services.",
        High,
    ),
    home(
        "trash.home",
        ".Trash",
        Trash,
        "Trash",
        "The Trash of the user on the startup volume.",
        High,
    ),
    StorageRule {
        id: Cow::Borrowed("trash.volume"),
        matcher: Matcher::VolumeTrash,
        kind: MatchKind::Any,
        category: Trash,
        label: Cow::Borrowed("Trash on a volume"),
        explanation: Cow::Borrowed("The Trash folder of the user on another volume."),
        confidence: High,
    },
    StorageRule {
        id: Cow::Borrowed("developer_data.search_root"),
        matcher: Matcher::SearchRoot,
        kind: MatchKind::Any,
        category: DeveloperData,
        label: Cow::Borrowed("Project search root"),
        explanation: Cow::Borrowed(
            "A project search root of the configuration (`[cleanup.projects].search_roots`).",
        ),
        confidence: High,
    },
    home(
        "caches.cocoapods_specs",
        ".cocoapods/repos",
        Caches,
        "CocoaPods spec repositories",
        "The spec repositories that CocoaPods cloned.",
        Medium,
    ),
    home(
        "caches.gem",
        ".gem/specs",
        Caches,
        "RubyGems specification cache",
        "The cached gem specifications of RubyGems.",
        Medium,
    ),
    home(
        "developer_data.swiftpm",
        ".swiftpm",
        DeveloperData,
        "Swift Package Manager data",
        "The configuration, the security data, and the collections of Swift Package Manager.",
        Medium,
    ),
    home(
        "developer_data.docker_cli",
        ".docker",
        DeveloperData,
        "Docker settings",
        "The settings, the contexts, and the plugins of the Docker client.",
        Medium,
    ),
];
