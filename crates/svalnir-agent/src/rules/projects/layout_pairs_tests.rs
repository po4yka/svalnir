use std::path::PathBuf;

use super::tests::Home;
use super::{PROJECT_LAYOUTS, ProjectInspection, ProjectUnitOutcome};

struct LayoutPair {
    layout: &'static str,
    marker: &'static str,
    directory: &'static str,
    files: &'static [&'static str],
}

const fn pair(
    layout: &'static str,
    marker: &'static str,
    directory: &'static str,
    files: &'static [&'static str],
) -> LayoutPair {
    LayoutPair {
        layout,
        marker,
        directory,
        files,
    }
}

const LAYOUT_PAIRS: &[LayoutPair] = &[
    pair(
        "node-modules",
        "package.json",
        "node_modules",
        &["node_modules/data/file.bin"],
    ),
    pair(
        "python-venv",
        "pyproject.toml",
        ".venv",
        &[".venv/data/file.bin", ".venv/pyvenv.cfg"],
    ),
    pair(
        "python-venv-plain",
        "pyproject.toml",
        "venv",
        &["venv/data/file.bin", "venv/pyvenv.cfg"],
    ),
    pair(
        "cocoapods-pods",
        "Podfile",
        "Pods",
        &["Pods/data/file.bin", "Pods/Manifest.lock"],
    ),
    pair(
        "cargo-target",
        "Cargo.toml",
        "target",
        &["target/data/file.bin", "target/CACHEDIR.TAG"],
    ),
    pair(
        "maven-target",
        "pom.xml",
        "target",
        &["target/data/file.bin"],
    ),
    pair(
        "sbt-target",
        "build.sbt",
        "target",
        &["target/data/file.bin"],
    ),
    pair(
        "sbt-meta-target",
        "build.sbt",
        "project/target",
        &["project/target/data/file.bin"],
    ),
    pair(
        "next-build",
        "package.json",
        ".next",
        &[".next/data/file.bin"],
    ),
    pair(
        "turbo-cache",
        "turbo.json",
        ".turbo",
        &[".turbo/data/file.bin"],
    ),
    pair(
        "svelte-kit",
        "package.json",
        ".svelte-kit",
        &[".svelte-kit/data/file.bin"],
    ),
    pair("astro", "package.json", ".astro", &[".astro/data/file.bin"]),
    pair(
        "parcel-cache",
        "package.json",
        ".parcel-cache",
        &[".parcel-cache/data/file.bin"],
    ),
    pair(
        "nuxt-build",
        "nuxt.config.App",
        ".nuxt",
        &[".nuxt/data/file.bin", ".nuxt/nuxt.d.ts"],
    ),
    pair(
        "nuxt-output",
        "nuxt.config.App",
        ".output",
        &[".output/data/file.bin", ".output/nitro.json"],
    ),
    pair(
        "nitro-output",
        "nitro.config.App",
        ".output",
        &[".output/data/file.bin", ".output/nitro.json"],
    ),
    pair(
        "wxt-output",
        "wxt.config.ts",
        ".output",
        &[".output/data/file.bin"],
    ),
    pair(
        "angular-cache",
        "angular.json",
        ".angular/cache",
        &[".angular/cache/data/file.bin"],
    ),
    pair(
        "nx-cache",
        "nx.json",
        ".nx/cache",
        &[".nx/cache/data/file.bin"],
    ),
    pair(
        "nx-workspace-data",
        "nx.json",
        ".nx/workspace-data",
        &[".nx/workspace-data/data/file.bin"],
    ),
    pair(
        "docusaurus",
        "docusaurus.config.App",
        ".docusaurus",
        &[".docusaurus/data/file.bin", ".docusaurus/globalData.json"],
    ),
    pair(
        "storybook-static",
        ".storybook/contents.xcworkspacedata",
        "storybook-static",
        &[
            "storybook-static/data/file.bin",
            "storybook-static/index.json",
        ],
    ),
    pair(
        "gatsby-cache",
        "gatsby-config.App",
        ".cache",
        &[".cache/data/file.bin", ".cache/default-html.js"],
    ),
    pair(
        "gatsby-public",
        "gatsby-config.App",
        "public",
        &["public/data/file.bin", "public/page-data/app-data.json"],
    ),
    pair(
        "yarn-cache",
        ".yarnrc.yml",
        ".yarn/cache",
        &[".yarn/cache/data/file.bin"],
    ),
    pair(
        "yarn-unplugged",
        ".yarnrc.yml",
        ".yarn/unplugged",
        &[".yarn/unplugged/data/file.bin"],
    ),
    pair(
        "vercel-output",
        "package.json",
        ".vercel/output",
        &[".vercel/output/data/file.bin", ".vercel/output/config.json"],
    ),
    pair(
        "wrangler-tmp",
        "wrangler.toml",
        ".wrangler/tmp",
        &[".wrangler/tmp/data/file.bin"],
    ),
    pair(
        "vitepress-cache",
        ".vitepress/config.js",
        ".vitepress/cache",
        &[".vitepress/cache/data/file.bin"],
    ),
    pair(
        "vitepress-dist",
        ".vitepress/config.js",
        ".vitepress/dist",
        &[".vitepress/dist/data/file.bin"],
    ),
    pair(
        "vuepress-temp",
        ".vuepress/config.ts",
        ".vuepress/.temp",
        &[".vuepress/.temp/data/file.bin"],
    ),
    pair(
        "vuepress-dist",
        ".vuepress/config.ts",
        ".vuepress/dist",
        &[".vuepress/dist/data/file.bin"],
    ),
    pair(
        "expo",
        "app.json",
        ".expo",
        &[".expo/data/file.bin", ".expo/README.md"],
    ),
    pair("wxt", "wxt.config.ts", ".wxt", &[".wxt/data/file.bin"]),
    pair(
        "bower-components",
        "bower.json",
        "bower_components",
        &["bower_components/data/file.bin"],
    ),
    pair(
        "rollup-typescript-cache",
        "rollup.config.App",
        ".rollup.cache",
        &[".rollup.cache/data/file.bin"],
    ),
    pair(
        "react-router-types",
        "react-router.config.ts",
        ".react-router",
        &[".react-router/data/file.bin"],
    ),
    pair(
        "nyc-output",
        "package.json",
        ".nyc_output",
        &[".nyc_output/data/file.bin"],
    ),
    pair("node-dist", "package.json", "dist", &["dist/data/file.bin"]),
    pair(
        "python-dist",
        "pyproject.toml",
        "dist",
        &["dist/data/file.bin"],
    ),
    pair(
        "python-egg-info",
        "setup.py",
        "*.egg-info",
        &["*.egg-info/data/file.bin", "*.egg-info/PKG-INFO"],
    ),
    pair(
        "node-coverage",
        "package.json",
        "coverage",
        &["coverage/data/file.bin", "coverage/coverage-final.json"],
    ),
    pair(
        "pycache",
        "App.py",
        "__pycache__",
        &["__pycache__/data/file.bin"],
    ),
    pair(
        "pytest-cache",
        "pyproject.toml",
        ".pytest_cache",
        &[".pytest_cache/data/file.bin", ".pytest_cache/CACHEDIR.TAG"],
    ),
    pair(
        "mypy-cache",
        "pyproject.toml",
        ".mypy_cache",
        &[".mypy_cache/data/file.bin", ".mypy_cache/CACHEDIR.TAG"],
    ),
    pair(
        "ruff-cache",
        "pyproject.toml",
        ".ruff_cache",
        &[".ruff_cache/data/file.bin", ".ruff_cache/CACHEDIR.TAG"],
    ),
    pair("tox", "tox.ini", ".tox", &[".tox/data/file.bin"]),
    pair("nox", "noxfile.py", ".nox", &[".nox/data/file.bin"]),
    pair(
        "pixi",
        "pixi.toml",
        ".pixi",
        &[".pixi/data/file.bin", ".pixi/.gitignore"],
    ),
    pair(
        "coverage-html",
        ".coveragerc",
        "htmlcov",
        &["htmlcov/index.html", "htmlcov/status.json"],
    ),
    pair(
        "pdm-build",
        "pyproject.toml",
        ".pdm-build",
        &[".pdm-build/data/file.bin"],
    ),
    pair(
        "pyre",
        ".pyre_configuration",
        ".pyre",
        &[".pyre/data/file.bin"],
    ),
    pair(
        "scala-cli-build",
        "project.scala",
        ".scala-build",
        &[".scala-build/data/file.bin"],
    ),
    pair(
        "clojure-cpcache",
        "deps.edn",
        ".cpcache",
        &[".cpcache/data/file.bin"],
    ),
    pair(
        "shadow-cljs-cache",
        "shadow-cljs.edn",
        ".shadow-cljs",
        &[".shadow-cljs/data/file.bin"],
    ),
    pair(
        "jekyll-site",
        "_config.yml",
        "_site",
        &["_site/data/file.bin", "_site/index.html"],
    ),
    pair("mdbook-output", "book.toml", "book", &["book/index.html"]),
    pair(
        "quarto-scratch",
        "_quarto.yml",
        ".quarto",
        &[".quarto/data/file.bin"],
    ),
    pair(
        "mix-cover",
        "mix.exs",
        "cover",
        &["cover/Elixir.App.coverdata"],
    ),
    pair(
        "clangd-index",
        "compile_commands.json",
        ".cache/clangd/index",
        &[".cache/clangd/index/main.cpp.0123456789ABCDEF.idx"],
    ),
    pair(
        "ccls-cache",
        ".ccls",
        ".ccls-cache",
        &[".ccls-cache/data/file.bin"],
    ),
    pair(
        "gradle-project-cache",
        "build.gradle",
        ".gradle",
        &[".gradle/data/file.bin"],
    ),
    pair(
        "kotlin-project-data",
        "settings.gradle",
        ".kotlin",
        &[".kotlin/data/file.bin"],
    ),
    pair(
        "android-cxx",
        "build.gradle",
        ".cxx",
        &[".cxx/data/file.bin"],
    ),
    pair(
        "android-external-native-build",
        "build.gradle",
        ".externalNativeBuild",
        &[".externalNativeBuild/data/file.bin"],
    ),
    pair(
        "gradle-build",
        "build.gradle",
        "build",
        &["build/data/file.bin"],
    ),
    pair(
        "setuptools-build",
        "pyproject.toml",
        "build",
        &["build/data/file.bin"],
    ),
    pair(
        "flutter-build",
        "pubspec.yaml",
        "build",
        &["build/data/file.bin", ".flutter-plugins-dependencies"],
    ),
    pair(
        "cmake-build",
        "CMakeLists.txt",
        "build",
        &["build/data/file.bin", "build/CMakeCache.txt"],
    ),
    pair(
        "clion-cmake-build",
        "CMakeLists.txt",
        "cmake-build-*",
        &[
            "cmake-build-*/data/file.bin",
            "cmake-build-*/CMakeCache.txt",
        ],
    ),
    pair(
        "sphinx-build-separate",
        "Makefile",
        "build",
        &[
            "build/data/file.bin",
            "build/doctrees/environment.pickle",
            "source/conf.py",
        ],
    ),
    pair("mix-build", "mix.exs", "_build", &["_build/data/file.bin"]),
    pair(
        "dune-build",
        "dune-project",
        "_build",
        &["_build/data/file.bin", "_build/log"],
    ),
    pair(
        "sphinx-build",
        "conf.py",
        "_build",
        &["_build/data/file.bin", "_build/doctrees/environment.pickle"],
    ),
    pair(
        "elixir-ls",
        "mix.exs",
        ".elixir_ls",
        &[".elixir_ls/data/file.bin", ".elixir_ls/.gitignore"],
    ),
    pair(
        "lexical",
        "mix.exs",
        ".lexical",
        &[".lexical/data/file.bin", ".lexical/.gitignore"],
    ),
    pair(
        "expert",
        "mix.exs",
        ".expert",
        &[".expert/data/file.bin", ".expert/.gitignore"],
    ),
    pair(
        "dotnet-obj",
        "App.csproj",
        "obj",
        &["obj/data/file.bin", "obj/project.assets.json"],
    ),
    pair(
        "dotnet-bin",
        "App.csproj",
        "bin",
        &["bin/data/file.bin", "obj/project.assets.json"],
    ),
    pair(
        "dotnet-artifacts-bin",
        "Directory.Build.props",
        "artifacts/bin",
        &["artifacts/bin/data/file.bin"],
    ),
    pair(
        "dotnet-artifacts-obj",
        "Directory.Build.props",
        "artifacts/obj",
        &["artifacts/obj/data/file.bin"],
    ),
    pair(
        "swiftpm-build",
        "Package.swift",
        ".build",
        &[".build/data/file.bin", ".build/workspace-state.json"],
    ),
    pair(
        "xcode-project-derived-data",
        "App.xcworkspace/contents.xcworkspacedata",
        "DerivedData",
        &["DerivedData/data/file.bin"],
    ),
    pair(
        "carthage-build",
        "Cartfile",
        "Carthage/Build",
        &["Carthage/Build/data/file.bin", "Cartfile.resolved"],
    ),
    pair(
        "zig-cache",
        "build.zig",
        ".zig-cache",
        &[".zig-cache/data/file.bin"],
    ),
    pair(
        "zig-cache-legacy",
        "build.zig",
        "zig-cache",
        &["zig-cache/data/file.bin"],
    ),
    pair(
        "bundler-vendor",
        "Gemfile",
        "vendor/bundle",
        &["vendor/bundle/data/file.bin"],
    ),
    pair(
        "composer-vendor",
        "composer.json",
        "vendor",
        &[
            "vendor/data/file.bin",
            "vendor/composer/installed.json",
            "composer.lock",
        ],
    ),
    pair(
        "rails-tmp-cache",
        "config.ru",
        "tmp/cache",
        &["tmp/cache/data/file.bin"],
    ),
    pair(
        "symfony-var-cache",
        "symfony.lock",
        "var/cache",
        &["var/cache/data/file.bin", "bin/console"],
    ),
    pair(
        "dart-tool",
        "pubspec.yaml",
        ".dart_tool",
        &[".dart_tool/data/file.bin", ".dart_tool/package_config.json"],
    ),
    pair("bloop", "build.sbt", ".bloop", &[".bloop/data/file.bin"]),
    pair("metals", "build.sbt", ".metals", &[".metals/data/file.bin"]),
    pair(
        "mill-out",
        "build.mill",
        "out",
        &["out/data/file.bin", "out/mill-out-lock"],
    ),
    pair(
        "godot",
        "project.godot",
        ".godot",
        &[".godot/data/file.bin", ".godot/.gdignore"],
    ),
    pair(
        "godot3-import",
        "project.godot",
        ".import",
        &[".import/data/file.bin"],
    ),
    pair(
        "unity-library",
        "ProjectSettings/ProjectVersion.txt",
        "Library",
        &["Library/data/file.bin", "Packages/manifest.json"],
    ),
    pair(
        "unity-temp",
        "ProjectSettings/ProjectVersion.txt",
        "Temp",
        &["Temp/data/file.bin", "Packages/manifest.json"],
    ),
    pair(
        "unity-logs",
        "ProjectSettings/ProjectVersion.txt",
        "Logs",
        &["Logs/data/file.bin", "Packages/manifest.json"],
    ),
    pair(
        "unreal-intermediate",
        "App.uproject",
        "Intermediate",
        &["Intermediate/data/file.bin"],
    ),
    pair(
        "unreal-derived-data-cache",
        "App.uproject",
        "DerivedDataCache",
        &["DerivedDataCache/data/file.bin"],
    ),
    pair(
        "stack-work",
        "stack.yaml",
        ".stack-work",
        &[".stack-work/data/file.bin", ".stack-work/stack.sqlite3"],
    ),
    pair(
        "stack-work-package",
        "package.yaml",
        ".stack-work",
        &[".stack-work/data/file.bin"],
    ),
    pair(
        "cabal-dist-newstyle",
        "cabal.project",
        "dist-newstyle",
        &[
            "dist-newstyle/data/file.bin",
            "dist-newstyle/cache/plan.json",
        ],
    ),
    pair(
        "elm-stuff",
        "elm.json",
        "elm-stuff",
        &["elm-stuff/data/file.bin", "elm-stuff/0.19.1/lock"],
    ),
    pair(
        "terraform-providers",
        "App.tf",
        ".terraform/providers",
        &[".terraform/providers/data/file.bin"],
    ),
    pair(
        "terraform-modules",
        "App.tf",
        ".terraform/modules",
        &[
            ".terraform/modules/data/file.bin",
            ".terraform/modules/modules.json",
        ],
    ),
    pair(
        "cdk-out",
        "cdk.json",
        "cdk.out",
        &["cdk.out/data/file.bin", "cdk.out/manifest.json"],
    ),
    pair(
        "aws-sam",
        "samconfig.toml",
        ".aws-sam",
        &[".aws-sam/data/file.bin", ".aws-sam/build.toml"],
    ),
    pair(
        "serverless",
        "serverless.yml",
        ".serverless",
        &[
            ".serverless/data/file.bin",
            ".serverless/serverless-state.json",
        ],
    ),
    pair(
        "renv-library",
        "renv.lock",
        "renv/library",
        &["renv/library/data/file.bin"],
    ),
    pair(
        "renv-staging",
        "renv.lock",
        "renv/staging",
        &["renv/staging/data/file.bin"],
    ),
    pair(
        "renv-sandbox",
        "renv.lock",
        "renv/sandbox",
        &["renv/sandbox/data/file.bin"],
    ),
    pair(
        "direnv",
        ".envrc",
        ".direnv",
        &[".direnv/data/file.bin", ".direnv/CACHEDIR.TAG"],
    ),
    pair(
        "devenv",
        "devenv.nix",
        ".devenv",
        &[".devenv/data/file.bin"],
    ),
    pair(
        "jekyll-cache",
        "_config.yml",
        ".jekyll-cache",
        &[".jekyll-cache/data/file.bin"],
    ),
    pair(
        "hugo-resources",
        "hugo.toml",
        "resources/_gen",
        &["resources/_gen/data/file.bin"],
    ),
    pair(
        "mkdocs-site",
        "mkdocs.yml",
        "site",
        &["site/data/file.bin", "site/search/search_index.json"],
    ),
];

#[test]
fn each_layout_of_the_catalog_has_one_fixture_pair() {
    for layout in &PROJECT_LAYOUTS {
        let count: usize = LAYOUT_PAIRS
            .iter()
            .filter(|pair| pair.layout == layout.layout)
            .count();
        assert_eq!(count, 1, "{}", layout.layout);
    }
    for pair in LAYOUT_PAIRS {
        let layout = PROJECT_LAYOUTS
            .iter()
            .find(|layout| layout.layout == pair.layout)
            .unwrap_or_else(|| panic!("{} is not in the catalog", pair.layout));
        assert_eq!(layout.directory, pair.directory, "{}", pair.layout);
    }
}

#[test]
fn each_fixture_pair_matches_with_the_marker_and_not_without_it() {
    let home = Home::new();
    let mut expected: Vec<(&LayoutPair, PathBuf, PathBuf)> = Vec::new();
    for pair in LAYOUT_PAIRS {
        let ignore: String = format!("/{}/\n", pair.directory);
        let marked: PathBuf = home.project_files(
            &format!("m-{}", pair.layout),
            &[pair.marker],
            &ignore,
            pair.files,
        );
        let unmarked: PathBuf =
            home.project_files(&format!("u-{}", pair.layout), &[], &ignore, pair.files);
        expected.push((pair, marked, unmarked));
    }
    let inspection: ProjectInspection = home.inspect(&super::tests::quiet());
    for (pair, marked, unmarked) in expected {
        let path: PathBuf = marked.join(pair.directory);
        let report = inspection
            .units
            .iter()
            .find(|unit| unit.path == path)
            .unwrap_or_else(|| panic!("{}: no unit", pair.layout));
        assert_eq!(report.layout, pair.layout);
        assert!(
            matches!(report.outcome, ProjectUnitOutcome::Measured(_)),
            "{}: {:?}",
            pair.layout,
            report.outcome
        );
        let path: PathBuf = unmarked.join(pair.directory);
        assert!(
            !inspection
                .units
                .iter()
                .any(|unit| unit.path == path
                    && matches!(unit.outcome, ProjectUnitOutcome::Measured(_))),
            "{}: a unit with no marker",
            pair.layout
        );
    }
}
