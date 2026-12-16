import asyncio
import json
import os
from pathlib import Path
from uuid import UUID
from typing import Any


class TrajectoryWriter:
    """One append-only JSONL file per diagnosis, no cross-request shared writes."""

    def __init__(self, directory: Path):
        self.directory = directory

    async def append(self, request_id: str, record: dict[str, Any]) -> None:
        # Only a generated UUID can become part of the path.
        name = str(UUID(request_id))
        line = (json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
        await asyncio.to_thread(self._append, name, line)

    def _append(self, name: str, line: bytes) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.directory / f"{name}.jsonl", flags, 0o600)
        with os.fdopen(fd, "ab") as handle:
            handle.write(line)
