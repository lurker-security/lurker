"""Native command context for an isolated build or a package runtime."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class NativeInputs:
    source: Path
    product: dict
    tools: dict
    environment: dict
    jobs: int
    tools_archive: Path | None = None
    tools_sha256: str | None = None
    native_providers: dict | None = None
