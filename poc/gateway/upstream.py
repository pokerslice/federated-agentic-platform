"""Bounded stdio transport to a catalogued upstream server (R-MCP-ALLOWLIST).

The MCP SDK's ``stdio_client`` buffers whatever an upstream writes until the
next newline, without limit, so one upstream line can take all the gateway's
memory. ``BoundedStdioTransport`` is the same transport with one change: no
line (one JSON-RPC message) may exceed ``max_message_bytes``. The moment one
does, reading stops, the session sees the connection end (its pending request
fails at once instead of timing out), ``overflowed`` is set, and the gateway
refuses the result and records the refusal.

Everything else (spawn in its own process group, the spec's shutdown sequence,
draining, the bounded waits) is the SDK's own code: this module reuses the
helpers in ``mcp.client.stdio``. Several of them are private, so the SDK
version is pinned exactly by ``requirements-lock.txt``; an SDK that drops one
fails at import and the gateway does not start.
"""

from __future__ import annotations

import sys
from collections.abc import AsyncGenerator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from types import TracebackType
from typing import TextIO

import anyio
import anyio.abc
import anyio.lowlevel
from mcp.client._transport import TransportStreams
from mcp.client.stdio import (
    StdioServerParameters,
    _aclose_all,
    _create_platform_compatible_process,
    _drain_stdout,
    _get_executable_command,
    _parse_line,
    _stop_server_process,
    get_default_environment,
)
from mcp.shared.message import SessionMessage

# Time for the writer to flush accepted messages before stdin closes (as the SDK).
_WRITER_FLUSH_TIMEOUT = 0.5


class BoundedStdioTransport(AbstractAsyncContextManager[TransportStreams]):
    """``mcp.client.stdio.stdio_client`` with a per-message byte limit.

    Use once, as ``Client(BoundedStdioTransport(params, limit))``. After the
    session ends, ``overflowed`` says whether the upstream wrote a message over
    the limit.
    """

    def __init__(self, server: StdioServerParameters, max_message_bytes: int, errlog: TextIO = sys.stderr) -> None:
        if max_message_bytes < 1:
            raise ValueError("max_message_bytes must be >= 1")
        self.server = server
        self.max_message_bytes = max_message_bytes
        self.errlog = errlog
        self.overflowed = False
        self._cm: AbstractAsyncContextManager[TransportStreams] | None = None

    async def __aenter__(self) -> TransportStreams:
        if self._cm is not None:
            raise RuntimeError("a BoundedStdioTransport can be entered only once")
        self._cm = self._connect()
        return await self._cm.__aenter__()

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> bool | None:
        if self._cm is None:
            raise RuntimeError("BoundedStdioTransport exited without being entered")
        return await self._cm.__aexit__(exc_type, exc, tb)

    @asynccontextmanager
    async def _connect(self) -> AsyncGenerator[TransportStreams, None]:
        # Mirrors mcp.client.stdio.stdio_client (mcp 2.3.0); only stdout_reader differs.
        server = self.server
        command = await _get_executable_command(server.command)
        process = await _create_platform_compatible_process(
            command=command,
            args=server.args,
            env=get_default_environment() | (server.env or {}),
            errlog=self.errlog,
            cwd=server.cwd,
        )
        stdout, stdin = process.stdout, process.stdin
        if stdout is None or stdin is None:  # spawned with pipes, so never; checked, not asserted (-O)
            process.kill()
            raise RuntimeError("upstream process was spawned without stdio pipes")

        # No awaits until the task group is entered, or a cancellation delivered
        # in the gap would leak the live process.
        read_stream_writer, read_stream = anyio.create_memory_object_stream[SessionMessage | Exception](0)
        write_stream, write_stream_reader = anyio.create_memory_object_stream[SessionMessage](0)
        writer_done = anyio.Event()
        limit = self.max_message_bytes

        async def stdout_reader() -> None:
            buffer = bytearray()
            try:
                async with read_stream_writer:
                    try:
                        while True:
                            try:
                                chunk = await stdout.receive()
                            except anyio.EndOfStream:
                                return
                            buffer += chunk
                            while (newline := buffer.find(b"\n")) >= 0:
                                line = bytes(buffer[:newline])
                                del buffer[: newline + 1]
                                if len(line) > limit:
                                    await self._overflow(read_stream_writer)
                                    return
                                try:
                                    await read_stream_writer.send(_decode(line, server))
                                except (anyio.ClosedResourceError, anyio.BrokenResourceError):
                                    return  # the session is gone; only the drain below remains
                            if len(buffer) > limit:  # a line already over the limit, not yet ended
                                await self._overflow(read_stream_writer)
                                return
                    finally:
                        # Keep a server that is still writing from blocking on a full pipe.
                        await _drain_stdout(process)
            except (anyio.ClosedResourceError, anyio.BrokenResourceError, ConnectionError):
                pass  # shutdown closed the stream under the read; the session sees closure

        async def stdin_writer() -> None:
            try:
                async with write_stream_reader:
                    async for session_message in write_stream_reader:
                        json = session_message.message.model_dump_json(by_alias=True, exclude_unset=True)
                        data = (json + "\n").encode(encoding=server.encoding, errors=server.encoding_error_handler)
                        await stdin.send(data)
            except (anyio.ClosedResourceError, anyio.BrokenResourceError, OSError):
                await read_stream_writer.aclose()
            finally:
                writer_done.set()

        async def shutdown() -> None:
            read_stream.close()
            write_stream.close()
            with anyio.move_on_after(_WRITER_FLUSH_TIMEOUT):
                await writer_done.wait()
            await _stop_server_process(process)
            await _aclose_all(read_stream, write_stream, read_stream_writer, write_stream_reader)
            await anyio.lowlevel.checkpoint()

        async with anyio.create_task_group() as tg:
            tg.start_soon(stdout_reader)
            tg.start_soon(stdin_writer)
            try:
                yield read_stream, write_stream
            finally:
                # Shutdown must finish even under caller cancellation, or the
                # server process would leak; every wait inside is bounded.
                with anyio.CancelScope(shield=True):
                    await shutdown()
                tg.cancel_scope.cancel()
        await anyio.lowlevel.cancel_shielded_checkpoint()

    async def _overflow(self, read_stream_writer: anyio.abc.ObjectSendStream[SessionMessage | Exception]) -> None:
        # Close before the drain in the reader's finally: the drain only ends at
        # shutdown, and the session must see the connection end now.
        self.overflowed = True
        await read_stream_writer.aclose()


def _decode(line: bytes, server: StdioServerParameters) -> SessionMessage | Exception:
    """One stdout line as a message, or the error as a value (as the SDK reports parse errors)."""
    try:
        text = line.decode(server.encoding, errors=server.encoding_error_handler)
    except UnicodeDecodeError as exc:
        return exc
    return _parse_line(text)


__all__ = ["BoundedStdioTransport"]
