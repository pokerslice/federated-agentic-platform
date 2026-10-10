"""The approved image allowlist: the only images a sandbox may run (R-IMAGE-ALLOWLIST).

The allowlist is a versioned JSON file in git, ``catalogue/images.json`` (a
protected path, changed only in tracked work). It is a list of entries, each
exactly::

    {"name": str, "registry": str, "digest": "sha256:<64 hex>", "purpose": str}

Two kinds of entry:

* a **registry** image: ``registry`` is a registry host (``docker.io``,
  ``<acr>.azurecr.io``) and ``digest`` is the manifest (or index) digest it
  was pulled by. A task names it as ``<repository>@sha256:<digest>``.
* a **local** build (``registry == "local"``): an image built on the operator's
  host, which no registry has seen. ``digest`` is its image id (the
  ``sha256:`` that ``docker image inspect`` reports as ``Id``), and a task names
  it by that bare id. The id is content-addressed: on the classic image store
  it is the digest of the image config (which names every layer by digest), on
  the containerd image store the digest of the image's manifest or index.

A tag is never admitted: it is a name somebody can repoint. Whatever reference
a task gives, the substrate then *resolves* it on the engine and admits it only
if the resolved image carries the allowlisted digest (see ``resolved_matches``),
and it runs the resolved image id, so what was checked is what runs.

The file is read at every admission. A missing, unreadable or malformed file
refuses every image (fail closed). Its location is fixed relative to the repo,
like the MCP catalogue's; there is deliberately no override.

This module is substrate-neutral (the ACA adapter, WI#13, reads the same file).
It is not re-exported from ``poc.sandbox`` on purpose: the gateway image
carries only the ``poc.sandbox`` modules the gateway imports.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
IMAGE_ALLOWLIST_PATH = REPO_ROOT / "catalogue" / "images.json"

REGISTRY_LOCAL = "local"
DOCKER_HUB = "docker.io"

_KEYS = frozenset({"name", "registry", "digest", "purpose"})
# Every pattern is applied with fullmatch (``$`` would accept a trailing
# newline) and uses ASCII classes only.
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_PATH = re.compile(rf"{_COMPONENT}(?:/{_COMPONENT})*")
_REGISTRY = re.compile(r"(?:localhost|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::[0-9]{1,5})?")
# <repository>@sha256:<64 hex>, or a bare image id; never a leading '-'. A tag
# (``name:tag@digest``) leaves a ':' in the repository path, which
# normalize_repository refuses.
_PINNED_REF = re.compile(r"(?:(?P<repo>[a-z0-9][a-z0-9._/:-]*)@)?(?P<digest>sha256:[0-9a-f]{64})")


class ImageAllowlistError(ValueError):
    """The allowlist file is missing, unreadable or violates its format."""


@dataclass(frozen=True)
class ImageRef:
    """A digest-pinned image reference. ``repository`` is None for a bare image id."""

    repository: tuple[str, str] | None  # (registry, path), normalised
    digest: str


@dataclass(frozen=True)
class ImageEntry:
    name: str
    registry: str
    digest: str
    purpose: str

    @property
    def local(self) -> bool:
        return self.registry == REGISTRY_LOCAL


def normalize_repository(repository: str) -> tuple[str, str]:
    """``(registry, path)`` the way the Docker engine reads a repository name.

    The first component is a registry host if it holds a ``.`` or ``:`` or is
    ``localhost``; otherwise the registry is Docker Hub, where a one-component
    path lives under ``library/``. Raises ``ValueError`` for anything else.
    """
    first, sep, rest = repository.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = DOCKER_HUB, repository
    if registry == DOCKER_HUB and "/" not in path:
        path = f"library/{path}"
    if not _REGISTRY.fullmatch(registry) or not _PATH.fullmatch(path):
        raise ValueError(f"not a repository name: {repository!r}")
    return registry, path


def parse_image_ref(ref: str) -> ImageRef:
    """Parse a digest-pinned reference; ``ValueError`` for a tag or anything else."""
    match = _PINNED_REF.fullmatch(ref) if isinstance(ref, str) else None
    if match is None:
        raise ValueError(
            f"image {ref!r} is not pinned: name it as <repository>@sha256:<digest> "
            "or by its sha256 image id, never by a tag"
        )
    repo = match.group("repo")
    if repo is not None:
        return ImageRef(normalize_repository(repo), match.group("digest"))
    return ImageRef(None, match.group("digest"))


@dataclass(frozen=True)
class ImageAllowlist:
    entries: tuple[ImageEntry, ...]

    def match(self, ref: ImageRef) -> ImageEntry | None:
        """The entry this reference names, if any.

        A local entry is named only by its bare image id; a registry entry only
        by its own repository plus its digest.
        """
        for entry in self.entries:
            if entry.digest != ref.digest:
                continue
            if entry.local and ref.repository is None:
                return entry
            if not entry.local and ref.repository == (entry.registry, entry.name):
                return entry
        return None


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ImageAllowlistError(f"image allowlist: duplicate key {key!r}")
        out[key] = value
    return out


def _parse_entry(index: int, raw: Any) -> ImageEntry:
    where = f"image allowlist entry {index}"
    if not isinstance(raw, Mapping):
        raise ImageAllowlistError(f"{where}: must be an object")
    if set(raw) != _KEYS:
        raise ImageAllowlistError(f"{where}: keys must be exactly {sorted(_KEYS)}, got {sorted(raw)}")
    for key in sorted(_KEYS):
        if not isinstance(raw[key], str) or not raw[key].strip():
            raise ImageAllowlistError(f"{where}: {key} must be a non-empty string")
    entry = ImageEntry(**{k: raw[k] for k in _KEYS})
    if not _DIGEST.fullmatch(entry.digest):
        raise ImageAllowlistError(f"{where}: digest must be sha256:<64 lowercase hex>")
    if entry.local:
        if not _PATH.fullmatch(entry.name):
            raise ImageAllowlistError(f"{where}: name {entry.name!r} is not a repository path")
    else:
        if not _REGISTRY.fullmatch(entry.registry):
            raise ImageAllowlistError(f"{where}: registry {entry.registry!r} is not a registry host")
        try:
            normalised = normalize_repository(f"{entry.registry}/{entry.name}")
        except ValueError as exc:
            raise ImageAllowlistError(f"{where}: {exc}") from exc
        if normalised != (entry.registry, entry.name):
            raise ImageAllowlistError(
                f"{where}: name must be the registry's full path ({normalised[1]!r}), got {entry.name!r}"
            )
    return entry


def parse_image_allowlist(text: str) -> ImageAllowlist:
    """Validate the allowlist file's text; ``ImageAllowlistError`` on any violation."""
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ImageAllowlistError:
        raise
    except Exception as exc:  # not only ValueError: deep nesting raises RecursionError
        raise ImageAllowlistError(f"image allowlist is not valid JSON ({type(exc).__name__})") from exc
    if not isinstance(data, list):
        raise ImageAllowlistError("image allowlist must be a JSON list of entries")
    entries = tuple(_parse_entry(i, raw) for i, raw in enumerate(data))
    seen: set[tuple[str, str, str]] = set()
    for entry in entries:
        key = (entry.registry, entry.name, entry.digest)
        if key in seen:
            raise ImageAllowlistError(f"image allowlist: duplicate entry {entry.registry}/{entry.name}@{entry.digest}")
        seen.add(key)
    return ImageAllowlist(entries)


def load_image_allowlist() -> ImageAllowlist:
    """Read and validate ``catalogue/images.json``; fails closed on any problem."""
    try:
        text = IMAGE_ALLOWLIST_PATH.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ImageAllowlistError(f"image allowlist {IMAGE_ALLOWLIST_PATH} is unreadable: {exc}") from exc
    try:
        return parse_image_allowlist(text)
    except ImageAllowlistError:
        raise
    except Exception as exc:  # whatever went wrong, the allowlist is unusable: fail closed
        raise ImageAllowlistError(f"image allowlist could not be parsed ({type(exc).__name__})") from exc


def _repo_digests(values: Iterable[Any]) -> set[tuple[tuple[str, str], str]]:
    out = set()
    for value in values:
        if not isinstance(value, str) or "@" not in value:
            continue
        repo, _, digest = value.rpartition("@")
        try:
            out.add((normalize_repository(repo), digest))
        except ValueError:
            continue
    return out


def resolved_matches(entry: ImageEntry, image: Mapping[str, Any]) -> bool:
    """Whether the engine's view of an image (``docker image inspect``) is the entry.

    A local entry must be the image id itself. A registry entry must be among
    the image's repo digests -- the manifest digests the engine verified when
    it pulled the image -- for the entry's own repository. A tag, which only
    shows up in ``RepoTags``, never counts.
    """
    if entry.local:
        return image.get("Id") == entry.digest
    return ((entry.registry, entry.name), entry.digest) in _repo_digests(image.get("RepoDigests") or ())


__all__ = [
    "DOCKER_HUB",
    "IMAGE_ALLOWLIST_PATH",
    "REGISTRY_LOCAL",
    "ImageAllowlist",
    "ImageAllowlistError",
    "ImageEntry",
    "ImageRef",
    "load_image_allowlist",
    "normalize_repository",
    "parse_image_allowlist",
    "parse_image_ref",
    "resolved_matches",
]
