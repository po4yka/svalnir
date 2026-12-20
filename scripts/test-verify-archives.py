import hashlib
import io
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile


SCRIPT = Path(__file__).with_name("verify-archives.py")
verify = runpy.run_path(str(SCRIPT))["verify"]
_, NAME, BINARIES, APP, STAPLED = sys.argv
DATA = b"fixture data"


def members(entries):
    for name in entries.splitlines():
        directory = name + "/" in entries
        mode = 0o755 if directory or "/bin/" in name or "/MacOS/" in name else 0o644
        yield name, directory, mode, b"" if directory else DATA


class Archives(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.tar = self.source / (NAME + ".tar.gz")
        self.zip = self.source / (NAME + "-app.zip")
        self.manifest = self.source / "SHA256SUMS"
        self.destination = self.root / "output"
        self.make_tar()
        self.make_zip()
        self.digest()

    def make_tar(self, edit=None):
        with tarfile.open(self.tar, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
            for name, directory, mode, data in members(BINARIES):
                member = tarfile.TarInfo(name)
                member.mode = mode
                member.type = tarfile.DIRTYPE if directory else tarfile.REGTYPE
                member.size = len(data)
                if edit and name.endswith("/bin/svalnir"):
                    edit(member)
                archive.addfile(member, io.BytesIO(data))

    def make_zip(self, entries=APP, edit=None):
        with zipfile.ZipFile(self.zip, "w") as archive:
            for name, directory, mode, data in members(entries):
                member = zipfile.ZipInfo(name + ("/" if directory else ""))
                member.external_attr = ((stat.S_IFDIR if directory else stat.S_IFREG) | mode) << 16
                member.compress_type = zipfile.ZIP_DEFLATED
                if edit and name.endswith("/MacOS/svalnir"):
                    edit(member)
                archive.writestr(member, data)

    def digest(self):
        self.manifest.write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in (self.tar, self.zip)
        ))

    def reject(self):
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            with self.assertRaises((ValueError, OSError, zipfile.BadZipFile)):
                verify(self.source, Path(directory) / "output", NAME, BINARIES, APP)
            self.assertFalse((Path(directory) / "outside").exists())

    def test_standard_and_stapled_archives_preserve_modes_and_bytes(self):
        for entries in (APP, STAPLED):
            self.make_zip(entries)
            self.digest()
            with tempfile.TemporaryDirectory(dir=self.root) as directory:
                output = Path(directory) / "unpacked"
                subprocess.run([sys.executable, "-I", SCRIPT, self.source, output,
                                NAME, BINARIES, entries], check=True)
                for name, is_dir, mode, data in members(BINARIES + "\n" + entries):
                    path = output / name
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
                    if not is_dir:
                        self.assertEqual(path.read_bytes(), data)
        self.reject()

    def test_name_and_contents_of_both_inputs_are_mandatory(self):
        first, second = self.manifest.read_bytes().splitlines(keepends=True)
        for contents in (first, second, first * 2, first + second * 2,
                         first + second.replace(b"  ", b"  ../"), b"x" * 4097):
            self.manifest.write_bytes(contents)
            self.reject()
        self.digest()
        self.tar.write_bytes(b"changed")
        self.reject()

    def test_files_are_regular_and_not_linked(self):
        for file in (self.tar, self.zip, self.manifest):
            other = self.root / file.name
            file.rename(other)
            file.symlink_to(other)
            self.reject()
            file.unlink()
            os.link(other, file)
            self.reject()
            other.unlink()

    def test_tar_rejects_links_wrong_modes_owners_and_unsafe_paths(self):
        for key, value in (
            ("type", tarfile.SYMTYPE), ("type", tarfile.LNKTYPE), ("type", tarfile.FIFOTYPE),
            ("mode", 0o4755), ("uid", 1), ("gid", 1), ("name", "../outside"),
            ("name", NAME + "/bin/svalnir-agent"), ("name", "/outside"),
        ):
            with self.subTest(key=key, value=value):
                self.make_tar(lambda member: setattr(member, key, value))
                self.digest()
                self.reject()

    def test_zip_rejects_links_bad_modes_duplicates_and_unsafe_paths(self):
        for key, value in (
            ("external_attr", (stat.S_IFLNK | 0o755) << 16),
            ("external_attr", (stat.S_IFREG | 0o777) << 16),
            ("filename", "Svalnir.app/Contents/MacOS/svalnir-agent"),
            ("filename", "../outside"), ("filename", "/outside"),
        ):
            with self.subTest(key=key, value=value), warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name:")
                self.make_zip(edit=lambda member: setattr(member, key, value))
                self.digest()
                self.reject()

    def test_limits_and_existing_destinations(self):
        for key in ("MAX_ARCHIVE", "MAX_CONTENTS"):
            with patch.dict(verify.__globals__, {key: 16}):
                self.reject()
        self.destination.symlink_to(self.root)
        with self.assertRaises(FileExistsError):
            verify(self.source, self.destination, NAME, BINARIES, APP)


unittest.main(argv=[sys.argv[0]])
