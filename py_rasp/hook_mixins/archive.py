from __future__ import annotations
import tarfile
import zipfile
from functools import wraps
from typing import Any, Callable

class ArchiveHookMixin:

    def _wrap_unpack_archive(self, original: Callable[..., Any]) -> Callable[..., Any]:

        @wraps(original)
        def wrapper(filename: Any, extract_dir: Any=None, *pargs: Any, **kwargs: Any):
            target = str(extract_dir or '.')
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block('block.archive_extract', {'api': 'shutil.unpack_archive', 'archive': str(filename), 'extract_dir': target})
                return None
            return original(filename, extract_dir, *pargs, **kwargs)
        return wrapper

    def _wrap_zip_extract(self, original: Callable[..., Any]) -> Callable[..., Any]:

        @wraps(original)
        def wrapper(zip_obj: zipfile.ZipFile, member: Any, path: Any=None, *pargs: Any, **kwargs: Any):
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block('block.archive_extract', {'api': 'zipfile.ZipFile.extract', 'member': str(member), 'path': str(path or '.')})
                return str(path or '.')
            return original(zip_obj, member, path, *pargs, **kwargs)
        return wrapper

    def _wrap_zip_extractall(self, original: Callable[..., Any]) -> Callable[..., Any]:

        @wraps(original)
        def wrapper(zip_obj: zipfile.ZipFile, path: Any=None, members: Any=None, *pargs: Any, **kwargs: Any):
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block('block.archive_extract', {'api': 'zipfile.ZipFile.extractall', 'path': str(path or '.'), 'members': str(members)[:200]})
                return None
            return original(zip_obj, path, members, *pargs, **kwargs)
        return wrapper

    def _wrap_tar_extract(self, original: Callable[..., Any]) -> Callable[..., Any]:

        @wraps(original)
        def wrapper(tar_obj: tarfile.TarFile, member: Any, path: Any='', *pargs: Any, **kwargs: Any):
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block('block.archive_extract', {'api': 'tarfile.TarFile.extract', 'member': str(member), 'path': str(path or '.')})
                return None
            return original(tar_obj, member, path, *pargs, **kwargs)
        return wrapper

    def _wrap_tar_extractall(self, original: Callable[..., Any]) -> Callable[..., Any]:

        @wraps(original)
        def wrapper(tar_obj: tarfile.TarFile, path: Any='.', members: Any=None, *pargs: Any, **kwargs: Any):
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block('block.archive_extract', {'api': 'tarfile.TarFile.extractall', 'path': str(path or '.'), 'members': str(members)[:200]})
                return None
            return original(tar_obj, path, members, *pargs, **kwargs)
        return wrapper
