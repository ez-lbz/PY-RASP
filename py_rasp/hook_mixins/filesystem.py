from __future__ import annotations

import os
import pathlib
from functools import wraps
from typing import Any, Callable

from ..mock import mock_open


class FileSystemHookMixin:
    def _wrap_open(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(file: Any, mode: str = "r", *args: Any, **kwargs: Any):
            path = str(file)
            is_read_mode = (
                any((flag in mode for flag in ("r", "+")))
                and "w" not in mode
                and ("a" not in mode)
            )
            is_write_mode = any((flag in mode for flag in ("w", "a", "+", "x")))

            if is_read_mode:
                self.runtime.record_hook(
                    "hook.file_read",
                    {"api": "builtins.open", "path": path, "mode": mode},
                    severity="medium",
                )
            if is_write_mode:
                self.runtime.record_hook(
                    "hook.file_write",
                    {"api": "builtins.open", "path": path, "mode": mode},
                    severity="medium",
                )

            if self.runtime.should_block_file_read(path, mode):
                self.runtime.record_block(
                    "block.file_read",
                    {"api": "builtins.open", "path": path, "mode": mode},
                )
                return mock_open(mode)
            if self.runtime.should_block_file_write(path, mode):
                self.runtime.record_block(
                    "block.file_write",
                    {"api": "builtins.open", "path": path, "mode": mode},
                )
                return mock_open(mode)
            return original(file, mode, *args, **kwargs)

        return wrapper

    def _wrap_io_open(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(file: Any, mode: str = "r", *args: Any, **kwargs: Any):
            path = str(file)
            is_read_mode = (
                any((flag in mode for flag in ("r", "+")))
                and "w" not in mode
                and ("a" not in mode)
            )
            is_write_mode = any((flag in mode for flag in ("w", "a", "+", "x")))

            if is_read_mode:
                self.runtime.record_hook(
                    "hook.file_read",
                    {"api": "io.open", "path": path, "mode": mode},
                    severity="medium",
                )
            if is_write_mode:
                self.runtime.record_hook(
                    "hook.file_write",
                    {"api": "io.open", "path": path, "mode": mode},
                    severity="medium",
                )

            if self.runtime.should_block_file_read(path, mode):
                self.runtime.record_block(
                    "block.file_read", {"api": "io.open", "path": path, "mode": mode}
                )
                return mock_open(mode)
            if self.runtime.should_block_file_write(path, mode):
                self.runtime.record_block(
                    "block.file_write", {"api": "io.open", "path": path, "mode": mode}
                )
                return mock_open(mode)
            return original(file, mode, *args, **kwargs)

        return wrapper

    def _wrap_os_open(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(path: Any, flags: int, *args: Any, **kwargs: Any):
            path_text = str(path)
            if self.runtime.is_read_only_os_open(flags):
                self.runtime.record_hook(
                    "hook.file_read",
                    {
                        "api": "os.open",
                        "path": path_text,
                        "flags": flags,
                        "mode": "os.open:read",
                    },
                    severity="medium",
                )
            else:
                self.runtime.record_hook(
                    "hook.file_write",
                    {
                        "api": "os.open",
                        "path": path_text,
                        "flags": flags,
                        "mode": "os.open:write",
                    },
                    severity="medium",
                )

            if self.runtime.should_block_file_read(
                path_text, "r"
            ) and self.runtime.is_read_only_os_open(flags):
                self.runtime.record_block(
                    "block.file_read",
                    {"api": "os.open", "path": path_text, "flags": flags},
                )
                return original(os.devnull, getattr(os, "O_RDONLY", 0))
            if self.runtime.should_block_file_write(
                path_text, "w"
            ) and self.runtime.is_write_os_open(flags):
                self.runtime.record_block(
                    "block.file_write",
                    {"api": "os.open", "path": path_text, "flags": flags},
                )
                devnull_write = getattr(os, "O_WRONLY", 1)
                return original(os.devnull, devnull_write)
            return original(path, flags, *args, **kwargs)

        return wrapper

    def _wrap_path_read_text(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(path_obj: pathlib.Path, *pargs: Any, **kwargs: Any):
            path = str(path_obj)
            self.runtime.record_hook(
                "hook.file_read",
                {"api": "pathlib.Path.read_text", "path": path, "mode": "r"},
                severity="medium",
            )
            if self.runtime.should_block_file_read(path, "r"):
                self.runtime.record_block(
                    "block.file_read", {"api": "pathlib.Path.read_text", "path": path}
                )
                return ""
            return original(path_obj, *pargs, **kwargs)

        return wrapper

    def _wrap_path_read_bytes(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(path_obj: pathlib.Path, *pargs: Any, **kwargs: Any):
            path = str(path_obj)
            self.runtime.record_hook(
                "hook.file_read",
                {"api": "pathlib.Path.read_bytes", "path": path, "mode": "rb"},
                severity="medium",
            )
            if self.runtime.should_block_file_read(path, "rb"):
                self.runtime.record_block(
                    "block.file_read", {"api": "pathlib.Path.read_bytes", "path": path}
                )
                return b""
            return original(path_obj, *pargs, **kwargs)

        return wrapper

    def _wrap_path_write_text(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(path_obj: pathlib.Path, data: str, *pargs: Any, **kwargs: Any):
            path = str(path_obj)
            self.runtime.record_hook(
                "hook.file_write",
                {
                    "api": "pathlib.Path.write_text",
                    "path": path,
                    "mode": "w",
                    "size": len(data),
                },
                severity="medium",
            )
            if self.runtime.should_block_file_write(path, "w"):
                self.runtime.record_block(
                    "block.file_write", {"api": "pathlib.Path.write_text", "path": path}
                )
                return len(data)
            return original(path_obj, data, *pargs, **kwargs)

        return wrapper

    def _wrap_path_write_bytes(
        self, original: Callable[..., Any]
    ) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(path_obj: pathlib.Path, data: bytes, *pargs: Any, **kwargs: Any):
            path = str(path_obj)
            self.runtime.record_hook(
                "hook.file_write",
                {
                    "api": "pathlib.Path.write_bytes",
                    "path": path,
                    "mode": "wb",
                    "size": len(data),
                },
                severity="medium",
            )
            if self.runtime.should_block_file_write(path, "wb"):
                self.runtime.record_block(
                    "block.file_write",
                    {"api": "pathlib.Path.write_bytes", "path": path},
                )
                return len(data)
            return original(path_obj, data, *pargs, **kwargs)

        return wrapper

    def _wrap_shutil_copyfile(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(src: Any, dst: Any, *pargs: Any, **kwargs: Any):
            dst_text = str(dst)
            self.runtime.record_hook(
                "hook.file_write",
                {
                    "api": "shutil.copyfile",
                    "src": str(src),
                    "dst": dst_text,
                    "path": dst_text,
                    "mode": "copy",
                },
                severity="medium",
            )
            if self.runtime.should_block_file_write(dst_text, "w"):
                self.runtime.record_block(
                    "block.file_write",
                    {"api": "shutil.copyfile", "src": str(src), "dst": dst_text},
                )
                return dst_text
            return original(src, dst, *pargs, **kwargs)

        return wrapper

    def _wrap_shutil_copy(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(src: Any, dst: Any, *pargs: Any, **kwargs: Any):
            dst_text = str(dst)
            self.runtime.record_hook(
                "hook.file_write",
                {
                    "api": "shutil.copy",
                    "src": str(src),
                    "dst": dst_text,
                    "path": dst_text,
                    "mode": "copy",
                },
                severity="medium",
            )
            if self.runtime.should_block_file_write(dst_text, "w"):
                self.runtime.record_block(
                    "block.file_write",
                    {"api": "shutil.copy", "src": str(src), "dst": dst_text},
                )
                return dst_text
            return original(src, dst, *pargs, **kwargs)

        return wrapper

    def _wrap_shutil_copy2(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(src: Any, dst: Any, *pargs: Any, **kwargs: Any):
            dst_text = str(dst)
            self.runtime.record_hook(
                "hook.file_write",
                {
                    "api": "shutil.copy2",
                    "src": str(src),
                    "dst": dst_text,
                    "path": dst_text,
                    "mode": "copy",
                },
                severity="medium",
            )
            if self.runtime.should_block_file_write(dst_text, "w"):
                self.runtime.record_block(
                    "block.file_write",
                    {"api": "shutil.copy2", "src": str(src), "dst": dst_text},
                )
                return dst_text
            return original(src, dst, *pargs, **kwargs)

        return wrapper

    def _wrap_shutil_move(self, original: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(original)
        def wrapper(src: Any, dst: Any, *pargs: Any, **kwargs: Any):
            dst_text = str(dst)
            self.runtime.record_hook(
                "hook.file_write",
                {
                    "api": "shutil.move",
                    "src": str(src),
                    "dst": dst_text,
                    "path": dst_text,
                    "mode": "move",
                },
                severity="medium",
            )
            if self.runtime.should_block_file_write(dst_text, "w"):
                self.runtime.record_block(
                    "block.file_write",
                    {"api": "shutil.move", "src": str(src), "dst": dst_text},
                )
                return dst_text
            return original(src, dst, *pargs, **kwargs)

        return wrapper
