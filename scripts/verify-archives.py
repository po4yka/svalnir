import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import stat
import struct
import sys
import tarfile
import tempfile
import zipfile
import zlib


MAX_ARCHIVE = 512 * 1024 * 1024
MAX_CONTENTS = 1024 * 1024 * 1024
CHUNK = 128 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def open_input(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        os.close(fd)
        raise ValueError("expected one regular file for each release artifact")
    return os.fdopen(fd, "rb")


def snapshot(path, target):
    checksum = hashlib.sha256()
    with open_input(path) as source:
        while chunk := source.read(CHUNK):
            require(target.tell() + len(chunk) <= MAX_ARCHIVE, "archive is too large")
            checksum.update(chunk)
            target.write(chunk)
    target.seek(0)
    return f"{checksum.hexdigest()}  {path.name}\n".encode("ascii")


class Layout:
    def __init__(self, root, entries):
        self.remaining = MAX_CONTENTS
        self.expected = {}
        paths = entries.splitlines()
        require(paths and len(set(paths)) == len(paths), "invalid layout")
        for name in paths:
            path = PurePosixPath(name)
            require(
                path.parts and not path.is_absolute() and ".." not in path.parts
                and str(path) == name, "invalid layout path"
            )
            directory = any(other.startswith(name + "/") for other in paths)
            mode = 0o755 if directory or path.parent.name in ("bin", "MacOS") else 0o644
            self.expected[name] = (root / path, directory, mode)
        for path, directory, mode in sorted(self.expected.values()):
            if directory:
                path.mkdir()
                path.chmod(mode)

    def write(self, name, directory, mode, size, source):
        require(name in self.expected, "unexpected or repeated archive entry")
        path, is_dir, expected_mode = self.expected.pop(name)
        require(directory == is_dir and mode == expected_mode, "incorrect entry type or mode")
        require(0 <= size <= self.remaining, "invalid or excessive expanded size")
        self.remaining -= size
        if directory:
            require(size == 0, "directory has data")
            return
        with path.open("xb") as output:
            while size:
                chunk = source.read(min(CHUNK, size))
                require(chunk, "truncated archive entry")
                output.write(chunk)
                size -= len(chunk)
            os.fchmod(output.fileno(), mode)


def unpack_tar(source, layout):
    with gzip.GzipFile(fileobj=source, mode="rb") as stream:
        while layout.expected:
            header = stream.read(512)
            require(header[257:263] == b"ustar\0", "expected a USTAR entry")
            member = tarfile.TarInfo.frombuf(header, "ascii", "strict")
            require(member.type in (tarfile.DIRTYPE, tarfile.REGTYPE), "invalid tar type")
            require(member.uid == member.gid == 0, "expected tar owner and group zero")
            require(not member.linkname, "unexpected tar link")
            name = member.name + ("/" if member.isdir() else "")
            require(header[:100] == name.encode("ascii").ljust(100, b"\0"), "invalid tar path")
            layout.write(member.name, member.isdir(), member.mode, member.size, stream)
            padding = -member.size % 512
            require(stream.read(padding) == bytes(padding), "invalid tar padding")
        trailer = stream.read(CHUNK + 1)
        require(1024 <= len(trailer) <= CHUNK and len(trailer) % 512 == 0
                and not any(trailer), "invalid tar trailer or extra entries")


def unpack_zip(source, layout):
    length = source.seek(0, os.SEEK_END)
    require(length >= 42, "truncated ZIP archive")
    source.seek(-42, os.SEEK_END)
    end = source.read(42)
    count = len(layout.expected)
    marker, disk, start, here, total, size, offset, comment = struct.unpack(
        "<4s4H2IH", end[-22:]
    )
    require(marker == b"PK\x05\x06" and end[:4] != b"PK\x06\x07"
            and disk == start == comment == 0 and here == total == count
            and size <= 65536 and offset + size + 22 == length, "invalid ZIP directory")
    with zipfile.ZipFile(source) as archive:
        for entry in archive.infolist():
            directory = entry.is_dir()
            name = entry.filename[:-1] if directory else entry.filename
            mode = entry.external_attr >> 16
            require(entry.create_system == 3 and entry.orig_filename == entry.filename
                    and stat.S_IFMT(mode) == (stat.S_IFDIR if directory else stat.S_IFREG)
                    and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and not entry.flag_bits & 1 and not entry.extra and not entry.comment,
                    "invalid ZIP type or metadata")
            with archive.open(entry) as stream:
                layout.write(name, directory, stat.S_IMODE(mode), entry.file_size, stream)
                require(not stream.read(1), "unexpected ZIP entry data")
        require(not layout.expected, "missing ZIP entries")


def verify(directory, output, name, binaries, app):
    tar_name, zip_name = name + ".tar.gz", name + "-app.zip"
    expected = {tar_name, zip_name, "SHA256SUMS"}
    with os.scandir(directory) as files:
        for entry in files:
            require(entry.name in expected, "unexpected release file")
            expected.remove(entry.name)
    require(not expected, "missing release files")
    with open_input(directory / "SHA256SUMS") as manifest:
        lines = manifest.read(4097)
        require(len(lines) <= 4096, "checksum file is too large")
    with tempfile.TemporaryFile(dir=output.parent) as tar, tempfile.TemporaryFile(dir=output.parent) as app_zip:
        checksums = [snapshot(directory / tar_name, tar), snapshot(directory / zip_name, app_zip)]
        require(sorted(lines.splitlines(keepends=True)) == sorted(checksums), "invalid SHA256SUMS")
        output.mkdir(mode=0o700)
        unpack_tar(tar, Layout(output, binaries))
        unpack_zip(app_zip, Layout(output, app))


if __name__ == "__main__":
    try:
        _, source_dir, destination, base, archive_list, app_list = sys.argv
        verify(Path(source_dir), Path(destination), base, archive_list, app_list)
    except (ValueError, OSError, EOFError, tarfile.TarError, zipfile.BadZipFile,
            zlib.error, NotImplementedError, struct.error) as error:
        sys.exit(f"error: cannot verify release archives: {error}")
