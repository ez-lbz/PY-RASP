from __future__ import annotations
import os
from typing import Any
from .context import get_request_scope, is_request_thread
from .logger import BlockEventLogger
from .policy import RASPPolicy
from .tracer import RequestTracer
SPAWN_FUNCTIONS: tuple[str, ...] = ('spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'spawnv', 'spawnve', 'spawnvp', 'spawnvpe', 'posix_spawn', 'posix_spawnp')
EXEC_FUNCTIONS: tuple[str, ...] = ('execl', 'execle', 'execlp', 'execlpe', 'execv', 'execve', 'execvp', 'execvpe')

def stringify_command(command: Any) -> str:
    if isinstance(command, (list, tuple)):
        return ' '.join((str(part) for part in command))
    return str(command)

class HookRuntime:

    def __init__(self, policy: RASPPolicy, tracer: RequestTracer, logger: BlockEventLogger) -> None:
        self.policy = policy
        self.tracer = tracer
        self.logger = logger

    def record_block(self, action: str, payload: dict[str, Any]) -> None:
        scope = get_request_scope()
        if scope and self.policy.log_trace_events:
            payload = dict(payload)
            payload['caller'] = self.tracer.caller_summary()
            scope.add_event(action, payload)
            self.logger.log(scope, action, payload)

    def should_block_command(self, command: str) -> bool:
        return self.policy.block_command and is_request_thread() and (not self.policy.is_command_allowed(command))

    def should_block_network(self, target: str) -> bool:
        return self.policy.block_network and is_request_thread() and (not self.policy.is_network_allowed(target))

    def should_block_file_read(self, path: str, mode: str) -> bool:
        is_read_mode = any((flag in mode for flag in ('r', '+'))) and 'w' not in mode and ('a' not in mode)
        return self.policy.block_file_read and is_request_thread() and is_read_mode and (not self.policy.is_file_allowed(path))

    def should_block_file_write(self, path: str, mode: str) -> bool:
        is_write_mode = any((flag in mode for flag in ('w', 'a', '+', 'x')))
        return self.policy.block_file_write and is_request_thread() and is_write_mode and (not self.policy.is_file_write_allowed(path))

    def should_block_code_execution(self) -> bool:
        return self.policy.block_code_execution and is_request_thread()

    def should_block_native_load(self) -> bool:
        return self.policy.block_native_load and is_request_thread()

    def should_block_archive_extract(self) -> bool:
        return self.policy.block_archive_extract and is_request_thread()

    def should_block_sql(self, api: str, query: str, params: Any=None) -> bool:
        if not (self.policy.block_sql_injection and is_request_thread()):
            return False
        if api not in self.policy.protected_sql_apis:
            return False
        query_text = (query or '').strip()
        if not query_text:
            return False
        has_placeholders = '?' in query_text or '%s' in query_text or ':' in query_text
        has_params = params is not None and params != () and (params != {})
        if has_placeholders and has_params:
            return False
        scope = get_request_scope()
        if scope is None or not scope.request_inputs:
            return False
        lowered_query = query_text.lower()
        for value in scope.request_inputs:
            normalized = str(value).strip()
            if len(normalized) < 3:
                continue
            if normalized.lower() in lowered_query:
                return True
        return False

    @staticmethod
    def is_read_only_os_open(flags: int) -> bool:
        write_flags = 0
        for name in ('O_WRONLY', 'O_RDWR', 'O_APPEND', 'O_CREAT', 'O_TRUNC'):
            write_flags |= getattr(os, name, 0)
        return flags & write_flags == 0

    @staticmethod
    def is_write_os_open(flags: int) -> bool:
        return not HookRuntime.is_read_only_os_open(flags)
