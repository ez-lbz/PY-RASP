from __future__ import annotations

import tarfile
import zipfile
from functools import wraps
from typing import Any, Callable


class ArchiveHookMixin:
    def _wrap_unpack_archive(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(filename: Any, extract_dir: Any = None, *pargs: Any, **kwargs: Any):
            target = str(extract_dir or ".")
            payload = {
                "api": "shutil.unpack_archive",
                "archive": str(filename),
                "extract_dir": target,
                "target": target,
            }
            self.runtime.record_hook("hook.archive_extract", payload, severity="medium")
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block(
                    "block.archive_extract", payload, severity="high"
                )
                return None
            return original(filename, extract_dir, *pargs, **kwargs)

        return wrapper

    def _wrap_zip_extract(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(
            zip_obj: zipfile.ZipFile,
            member: Any,
            path: Any = None,
            *pargs: Any,
            **kwargs: Any,
        ):
            target = str(path or ".")
            payload = {
                "api": "zipfile.ZipFile.extract",
                "member": str(member),
                "path": target,
                "target": target,
            }
            self.runtime.record_hook("hook.archive_extract", payload, severity="medium")
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block(
                    "block.archive_extract", payload, severity="high"
                )
                return target
            return original(zip_obj, member, path, *pargs, **kwargs)

        return wrapper

    def _wrap_zip_extractall(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(
            zip_obj: zipfile.ZipFile,
            path: Any = None,
            members: Any = None,
            *pargs: Any,
            **kwargs: Any,
        ):
            target = str(path or ".")
            payload = {
                "api": "zipfile.ZipFile.extractall",
                "path": target,
                "members": str(members)[:200],
                "target": target,
            }
            self.runtime.record_hook("hook.archive_extract", payload, severity="medium")
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block(
                    "block.archive_extract", payload, severity="high"
                )
                return None
            return original(zip_obj, path, members, *pargs, **kwargs)

        return wrapper

    def _wrap_tar_extract(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(
            tar_obj: tarfile.TarFile,
            member: Any,
            path: Any = "",
            *pargs: Any,
            **kwargs: Any,
        ):
            target = str(path or ".")
            payload = {
                "api": "tarfile.TarFile.extract",
                "member": str(member),
                "path": target,
                "target": target,
            }
            self.runtime.record_hook("hook.archive_extract", payload, severity="medium")
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block(
                    "block.archive_extract", payload, severity="high"
                )
                return None
            return original(tar_obj, member, path, *pargs, **kwargs)

        return wrapper

    def _wrap_tar_extractall(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(
            tar_obj: tarfile.TarFile,
            path: Any = ".",
            members: Any = None,
            *pargs: Any,
            **kwargs: Any,
        ):
            target = str(path or ".")
            payload = {
                "api": "tarfile.TarFile.extractall",
                "path": target,
                "members": str(members)[:200],
                "target": target,
            }
            self.runtime.record_hook("hook.archive_extract", payload, severity="medium")
            if self.runtime.should_block_archive_extract():
                self.runtime.record_block(
                    "block.archive_extract", payload, severity="high"
                )
                return None
            return original(tar_obj, path, members, *pargs, **kwargs)

        return wrapper
