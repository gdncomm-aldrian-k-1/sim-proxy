"""The shared library and the per-simulator manifest (DESIGN.md section 4, layout).

    <data_root>/library/{rules,scripts,bodies}/...
    <data_root>/udid/<UDID>/manifest.json
    <data_root>/global.json                    the global tier: {"rules": [<library reference or inline rule>, ...]}
"""

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

from .errors import ConfigurationError, reject_unknown_keys
from .rules import FilterFactory, Rule, parse_rule
from .scripts import ScriptDefinition, parse_script

MODES = ("off", "observe", "mock")
DEFAULT_MODE = "observe"
LIBRARY_KINDS = ("rules", "scripts")  # the sub-directories of library/ that hold referencable JSON files
UDID_PATTERN = re.compile(r"[0-9A-Fa-f-]{36}")

FileStamp = Optional[Tuple[int, int]]  # (mtime_ns, size); None = the file does not exist

DEFAULT_SCRIPT_EXECUTION_TIMEOUT_MS = 300000
SCRIPT_EXECUTION_TIMEOUT_VARIABLE = "SIM_SCRIPT_EXECUTION_TIMEOUT_MS"
_RULE_REFERENCE_PATTERN = re.compile(r"rules/(?!(?:.*/)?\.)[^\\]+\.json")
_SCRIPT_REFERENCE_PATTERN = re.compile(r"scripts/(?!(?:.*/)?\.)[^\\]+\.json")
_LEGACY_MANIFEST_KEYS = ("disabled", "sequences")
_LEGACY_MANIFEST_MESSAGE = (
    "legacy manifest format: arrays and 'disabled'/'sequences' are no longer supported; "
    "use keyed objects: {\"rules\": {\"rules/x.json\": {\"enabled\": true}}, \"scripts\": {\"scripts/y.json\": {\"executionLock\": \"locks/y.lock\"}}}"
)


@dataclass(frozen=True)
class ScriptSettings:
    """What the manifest says about one armed script: the lock it holds while a run is in progress and how long that may last."""

    execution_lock: str  # relative to the data root, no '..', no leading '/'
    execution_timeout_ms: Optional[int] = None  # None: the environment default (SIM_SCRIPT_EXECUTION_TIMEOUT_MS, else 300000)


@dataclass(frozen=True)
class Manifest:
    """The per-simulator manifest. `scripts` and `rules` are ordered pairs (reference, settings), so the order of the JSON object is kept.
    `rules` values are the `enabled` flag; `scripts` values are ScriptSettings."""

    mode: str
    generation: int
    scripts: Tuple[Tuple[str, ScriptSettings], ...] = ()
    rules: Tuple[Tuple[str, bool], ...] = ()  # (reference, enabled)

    @property
    def script_references(self) -> Tuple[str, ...]:
        return tuple(reference for reference, _ in self.scripts)

    @property
    def rule_references(self) -> Tuple[str, ...]:
        return tuple(reference for reference, _ in self.rules)

    @property
    def disabled_references(self) -> Tuple[str, ...]:
        """The applied rules that are loaded but never matched or answered (derived from `enabled: false`)."""
        return tuple(reference for reference, enabled in self.rules if not enabled)

    def rule_enabled(self, reference: str) -> bool:
        for candidate, enabled in self.rules:
            if candidate == reference:
                return enabled
        return True

    def script_settings(self, reference: str) -> Optional[ScriptSettings]:
        for candidate, settings in self.scripts:
            if candidate == reference:
                return settings
        return None

    def script_execution_lock(self, reference: str) -> Optional[str]:
        settings = self.script_settings(reference)
        return settings.execution_lock if settings is not None else None

    def script_execution_timeout_ms(self, reference: str) -> int:
        settings = self.script_settings(reference)
        if settings is not None and settings.execution_timeout_ms is not None:
            return settings.execution_timeout_ms
        return default_script_execution_timeout_ms()


def default_script_execution_timeout_ms() -> int:
    """SIM_SCRIPT_EXECUTION_TIMEOUT_MS when it is a positive integer, else 300000 ms."""
    raw = os.environ.get(SCRIPT_EXECUTION_TIMEOUT_VARIABLE, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_SCRIPT_EXECUTION_TIMEOUT_MS
    return value if value >= 1 else DEFAULT_SCRIPT_EXECUTION_TIMEOUT_MS


def validate_lock_path(value: Any, location: str) -> str:
    """A lock path relative to the data root: non-empty, no leading '/', no '..' segment, no backslash or NUL."""
    if not isinstance(value, str) or not value:
        raise ConfigurationError(location, "must be a non-empty path relative to the data root")
    if value.startswith("/") or PurePosixPath(value).is_absolute():
        raise ConfigurationError(location, "must be relative to the data root (no leading '/')")
    if ".." in PurePosixPath(value).parts or ".." in value:
        raise ConfigurationError(location, "must not contain '..'")
    if "\\" in value or "\x00" in value:
        raise ConfigurationError(location, "must be a plain relative path with '/' separators")
    return value


@dataclass(frozen=True)
class ActiveScript:
    reference: str
    definition: ScriptDefinition
    settings: Optional[ScriptSettings] = None


@dataclass(frozen=True)
class ActiveRule:
    reference: str
    rule: Rule
    enabled: bool = True  # False: loaded (and reported) but never matched or answered; set by the manifest entry


@dataclass(frozen=True)
class Arming:
    """What one simulator is armed with right now. Anything that failed to load is in `errors` and is not active."""

    manifest: Manifest
    scripts: Tuple[ActiveScript, ...]
    rules: Tuple[ActiveRule, ...]
    errors: Tuple[Tuple[str, str], ...]  # (reference or file, message)
    watched_stamps: Dict[Path, FileStamp]

    @property
    def generation(self) -> int:
        """The manifest generation the engine loaded (the arming's own generation)."""
        return self.manifest.generation

    def enabled_rules(self) -> Tuple[ActiveRule, ...]:
        """The standalone rules that may answer: loaded and enabled in the manifest."""
        return tuple(active for active in self.rules if active.enabled)


@dataclass(frozen=True)
class GlobalTier:
    """The rules that answer for every simulator in `mock` mode (after its own scripts and rules). Rules only: no scripts, no state.
    Anything that failed to load is in `errors` and is not active."""

    rules: Tuple[ActiveRule, ...]
    errors: Tuple[Tuple[str, str], ...]  # (reference or location, message)
    watched_stamps: Dict[Path, FileStamp]

    def report(self) -> Dict[str, Any]:
        return {
            "rules": [active.rule.name for active in self.rules],
            "errors": [{"reference": reference, "message": message} for reference, message in self.errors],
        }


GLOBAL_FILE_NAME = "global.json"
GLOBAL_LOCATION = "global.json"


def _claim_signature(rule: Rule, reference: str, claimed_signatures: Dict[str, str]) -> None:
    """One tier lists no two rules with the same signature (same endpoint AND same filter): the engine's first match wins, so the
    later one could never answer. `claimed_signatures` maps a signature to the reference that claimed it first; the same reference
    listed twice is a duplicate too. Raises for the later one, otherwise records the claim."""
    if rule.signature in claimed_signatures:
        raise ConfigurationError(
            reference, f"duplicate rule: same endpoint and filter as {claimed_signatures[rule.signature]} ({rule.signature_description})"
        )
    claimed_signatures[rule.signature] = reference


def parse_manifest(raw: Any, location: str) -> Manifest:
    """Parse a keyed manifest. A legacy manifest (array-valued `rules`/`scripts`, or `disabled`/`sequences`) is invalid with a clear message."""
    if not isinstance(raw, dict):
        raise ConfigurationError(location, "the manifest must be an object")
    for legacy_key in _LEGACY_MANIFEST_KEYS:
        if legacy_key in raw:
            raise ConfigurationError(f"{location}.{legacy_key}", _LEGACY_MANIFEST_MESSAGE)
    for key in ("rules", "scripts"):
        if isinstance(raw.get(key), list):
            raise ConfigurationError(f"{location}.{key}", _LEGACY_MANIFEST_MESSAGE)
    reject_unknown_keys(raw, {"mode", "generation", "scripts", "rules"}, location)
    mode = raw.get("mode")
    if mode not in MODES:
        raise ConfigurationError(f"{location}.mode", f"must be one of {', '.join(MODES)}, got {mode!r}")
    generation = raw.get("generation", 0)
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
        raise ConfigurationError(f"{location}.generation", "must be a non-negative integer")
    rules = _parse_manifest_rules(raw.get("rules", {}), f"{location}.rules")
    scripts = _parse_manifest_scripts(raw.get("scripts", {}), f"{location}.scripts")
    return Manifest(mode=mode, generation=generation, scripts=scripts, rules=rules)


def _validate_manifest_reference(reference: Any, kind: str, location: str) -> str:
    pattern = _RULE_REFERENCE_PATTERN if kind == "rules" else _SCRIPT_REFERENCE_PATTERN
    if not isinstance(reference, str) or pattern.fullmatch(reference) is None:
        raise ConfigurationError(location, f"must be a library reference like '{kind}/<name>.json' (no '..', no hidden path parts)")
    return reference


def _parse_manifest_rules(raw_rules: Any, location: str) -> Tuple[Tuple[str, bool], ...]:
    if not isinstance(raw_rules, dict):
        raise ConfigurationError(location, f"must be an object keyed by rule reference")
    parsed: List[Tuple[str, bool]] = []
    for reference, settings in raw_rules.items():
        entry_location = f"{location}[{reference!r}]"
        _validate_manifest_reference(reference, "rules", entry_location)
        if not isinstance(settings, dict):
            raise ConfigurationError(entry_location, "must be an object like {\"enabled\": true}")
        reject_unknown_keys(settings, {"enabled"}, entry_location)
        enabled = settings.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigurationError(f"{entry_location}.enabled", "must be a boolean")
        parsed.append((reference, enabled))
    return tuple(parsed)


def _parse_manifest_scripts(raw_scripts: Any, location: str) -> Tuple[Tuple[str, ScriptSettings], ...]:
    if not isinstance(raw_scripts, dict):
        raise ConfigurationError(location, "must be an object keyed by script reference")
    parsed: List[Tuple[str, ScriptSettings]] = []
    for reference, settings in raw_scripts.items():
        entry_location = f"{location}[{reference!r}]"
        _validate_manifest_reference(reference, "scripts", entry_location)
        if not isinstance(settings, dict):
            raise ConfigurationError(entry_location, "must be an object like {\"executionLock\": \"locks/x.lock\"}")
        reject_unknown_keys(settings, {"executionLock", "executionTimeoutMs"}, entry_location)
        if "executionLock" not in settings:
            raise ConfigurationError(f"{entry_location}.executionLock", "is required")
        execution_lock = validate_lock_path(settings["executionLock"], f"{entry_location}.executionLock")
        timeout = settings.get("executionTimeoutMs")
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1:
                raise ConfigurationError(f"{entry_location}.executionTimeoutMs", "must be an integer of at least 1")
        parsed.append((reference, ScriptSettings(execution_lock, timeout)))
    return tuple(parsed)


def manifest_to_json(manifest: Manifest) -> Dict[str, Any]:
    """The manifest file content: keyed `rules` and `scripts` objects, in the manifest's order."""
    rules: Dict[str, Any] = {}
    for reference, enabled in manifest.rules:
        rules[reference] = {"enabled": enabled}
    scripts: Dict[str, Any] = {}
    for reference, settings in manifest.scripts:
        entry: Dict[str, Any] = {"executionLock": settings.execution_lock}
        if settings.execution_timeout_ms is not None:
            entry["executionTimeoutMs"] = settings.execution_timeout_ms
        scripts[reference] = entry
    return {"mode": manifest.mode, "generation": manifest.generation, "rules": rules, "scripts": scripts}


def validate_udid(simulator_udid: Any) -> str:
    """The UDID as a directory name: exactly 36 hex digits and dashes (never a path)."""
    if not isinstance(simulator_udid, str) or UDID_PATTERN.fullmatch(simulator_udid) is None:
        raise ConfigurationError("udid", f"must be 36 hexadecimal digits and dashes, got {simulator_udid!r}")
    return simulator_udid


def write_json_atomically(target: Path, content: Any) -> None:
    """Replace `target` with `content` as JSON: a temp file next to it, then a rename, so a reader never sees a partial file."""
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, target)


def _stamp_of(path: Path) -> FileStamp:
    try:
        file_status = path.stat()
    except OSError:
        return None
    return (file_status.st_mtime_ns, file_status.st_size)


class Library:
    def __init__(self, data_root: Path, filter_factory: Optional[FilterFactory] = None) -> None:
        self.data_root = Path(data_root)
        self.library_root = self.data_root / "library"
        self.bodies_root = self.library_root / "bodies"
        self.filter_factory = filter_factory
        self._armings: Dict[str, Arming] = {}
        self._global_tier: Optional[GlobalTier] = None

    def manifest_path(self, simulator_udid: str) -> Path:
        return self.data_root / "udid" / simulator_udid / "manifest.json"

    def load_arming(self, simulator_udid: str) -> Arming:
        """The current arming of a simulator; files are only re-read when one of them changed (mtime or size)."""
        cached = self._armings.get(simulator_udid)
        if cached is not None and all(_stamp_of(path) == stamp for path, stamp in cached.watched_stamps.items()):
            return cached
        arming = self._build_arming(simulator_udid)
        self._armings[simulator_udid] = arming
        return arming

    # ---- the global tier ------------------------------------------------------------------------------------------------

    @property
    def global_path(self) -> Path:
        return self.data_root / GLOBAL_FILE_NAME

    def load_global(self) -> GlobalTier:
        """The current global tier; re-read only when global.json or a rule file it references changed (mtime or size)."""
        cached = self._global_tier
        if cached is not None and all(_stamp_of(path) == stamp for path, stamp in cached.watched_stamps.items()):
            return cached
        self._global_tier = self._build_global_tier()
        return self._global_tier

    def read_global(self) -> Dict[str, Any]:
        """The raw content of global.json (`{"rules": []}` when the file does not exist), for `sim.global.read`."""
        raw, _ = self._read_json(self.global_path, {}, optional=True)
        return {"rules": []} if raw is None else raw

    def write_global(self, raw: Any) -> Tuple[Tuple[str, str], ...]:
        """Validate `raw` as a global definition (each rule and each filter string) and, only when it loads without error, replace
        global.json atomically (temp file + rename). Returns the load errors; an empty tuple means it was written."""
        errors = self._parse_global(raw, {})[1]
        if errors:
            return errors
        write_json_atomically(self.global_path, raw)
        self._global_tier = None
        return ()

    def _build_global_tier(self) -> GlobalTier:
        watched_stamps: Dict[Path, FileStamp] = {}
        try:
            raw, _ = self._read_json(self.global_path, watched_stamps, optional=True)
        except ConfigurationError as error:
            return GlobalTier((), ((GLOBAL_LOCATION, error.message),), watched_stamps)
        if raw is None:
            return GlobalTier((), (), watched_stamps)
        rules, errors = self._parse_global(raw, watched_stamps)
        return GlobalTier(rules, errors, watched_stamps)

    def _parse_global(self, raw: Any, watched_stamps: Dict[Path, FileStamp]) -> Tuple[Tuple[ActiveRule, ...], Tuple[Tuple[str, str], ...]]:
        try:
            if not isinstance(raw, dict):
                raise ConfigurationError(GLOBAL_LOCATION, "the global definition must be an object like {\"rules\": [...]}")
            reject_unknown_keys(raw, {"rules"}, GLOBAL_LOCATION)
            raw_rules = raw.get("rules", [])
            if not isinstance(raw_rules, list):
                raise ConfigurationError(f"{GLOBAL_LOCATION}.rules", "must be a list of library paths or inline rules")
        except ConfigurationError as error:
            return (), ((GLOBAL_LOCATION, str(error)),)
        rule_cache: Dict[Path, Rule] = {}
        rules: List[ActiveRule] = []
        errors: List[Tuple[str, str]] = []
        claimed_signatures: Dict[str, str] = {}
        for rule_index, raw_rule in enumerate(raw_rules):
            location = f"{GLOBAL_LOCATION}.rules[{rule_index}]"
            reference = raw_rule if isinstance(raw_rule, str) else location
            try:
                if isinstance(raw_rule, str):
                    rule = self._resolve_rule(raw_rule, location, watched_stamps, rule_cache)
                else:
                    rule = parse_rule(raw_rule, location, f"global#{rule_index + 1}", self.bodies_root, filter_factory=self.filter_factory)
                if rule.response.kind == "refuse":
                    raise ConfigurationError(location, "a 'refuse' rule acts at CONNECT time and is not supported in the global tier")
                _claim_signature(rule, reference, claimed_signatures)
                rules.append(ActiveRule(reference, rule))
            except ConfigurationError as error:
                errors.append((reference, str(error)))
        return tuple(rules), tuple(errors)

    def _resolve_rule(self, reference: str, location: str, watched_stamps: Dict[Path, FileStamp], rule_cache: Dict[Path, Rule]) -> Rule:
        path = self._library_path(reference, location)
        if path not in rule_cache:
            raw_rule, _ = self._read_json(path, watched_stamps)
            rule_cache[path] = parse_rule(raw_rule, reference, path.stem, self.bodies_root, filter_factory=self.filter_factory)
        return rule_cache[path]

    # ---- building -------------------------------------------------------------------------------------------------------

    def _build_arming(self, simulator_udid: str) -> Arming:
        watched_stamps: Dict[Path, FileStamp] = {}
        errors: List[Tuple[str, str]] = []
        manifest_path = self.manifest_path(simulator_udid)
        try:
            raw_manifest, _ = self._read_json(manifest_path, watched_stamps, optional=True)
            manifest = (
                Manifest(DEFAULT_MODE, 0, (), ()) if raw_manifest is None else parse_manifest(raw_manifest, "manifest.json")
            )
        except ConfigurationError as error:
            errors.append(("manifest.json", error.message if error.location == "manifest.json" else str(error)))
            return Arming(Manifest(DEFAULT_MODE, 0, (), ()), (), (), tuple(errors), watched_stamps)

        scripts, rules, item_errors = self._load_manifest_items(manifest, watched_stamps)
        errors.extend(item_errors)
        return Arming(manifest, scripts, rules, tuple(errors), watched_stamps)

    def _load_manifest_items(
        self, manifest: Manifest, watched_stamps: Dict[Path, FileStamp]
    ) -> Tuple[Tuple[ActiveScript, ...], Tuple[ActiveRule, ...], List[Tuple[str, str]]]:
        """Load every script and rule a manifest references; whatever fails to load is reported and left out."""
        errors: List[Tuple[str, str]] = []
        rule_cache: Dict[Path, Rule] = {}

        def resolve_rule(reference: str, location: str) -> Rule:
            return self._resolve_rule(reference, location, watched_stamps, rule_cache)

        scripts: List[ActiveScript] = []
        for reference, settings in manifest.scripts:
            try:
                path = self._library_path(reference, reference)
                raw_script, content_hash = self._read_json(path, watched_stamps)
                definition = parse_script(
                    raw_script, reference, path.stem, content_hash, resolve_rule, self.bodies_root, self.filter_factory
                )
                scripts.append(ActiveScript(reference, definition, settings))
            except ConfigurationError as error:
                errors.append((reference, str(error)))
        rules: List[ActiveRule] = []
        claimed_signatures: Dict[str, str] = {}  # a disabled rule claims its address too: enabling one later must not break the manifest
        for reference, enabled in manifest.rules:
            try:
                rule = resolve_rule(reference, reference)
                _claim_signature(rule, reference, claimed_signatures)
                rules.append(ActiveRule(reference, rule, enabled))
            except ConfigurationError as error:
                errors.append((reference, str(error)))
        return tuple(scripts), tuple(rules), errors

    # ---- the library commands: validated read / write / delete / list --------------------------------------------------------

    def reference_path(self, kind: str, reference: Any) -> Path:
        """The file a rule or script reference names, after the checks every command relies on: a relative `.json` path inside
        `library/<kind>/`, no `..`, no hidden parts, nothing that resolves (symlinks included) outside the library."""
        if kind not in LIBRARY_KINDS:
            raise ConfigurationError("reference", f"unknown library kind {kind!r}")
        if not isinstance(reference, str) or not reference:
            raise ConfigurationError("reference", f"must be a library path like '{kind}/name.json'")
        if "\x00" in reference or "\\" in reference:
            raise ConfigurationError(reference, "must be a plain relative path with '/' separators")
        pure_path = PurePosixPath(reference)
        if pure_path.is_absolute():
            raise ConfigurationError(reference, "must be relative to the library")
        if ".." in pure_path.parts:
            raise ConfigurationError(reference, "must stay inside the library")
        if len(pure_path.parts) < 2 or pure_path.parts[0] != kind:
            raise ConfigurationError(reference, f"must be a file under {kind}/")
        if any(part.startswith(".") for part in pure_path.parts):
            raise ConfigurationError(reference, "must not contain hidden path parts")
        if pure_path.suffix != ".json":
            raise ConfigurationError(reference, "must end with .json")
        return self._library_path(reference, reference)

    def list_references(self, kind: str) -> List[str]:
        """Every `<kind>/....json` reference in the library, sorted, relative to library/."""
        if kind not in LIBRARY_KINDS:
            raise ConfigurationError("reference", f"unknown library kind {kind!r}")
        kind_root = self.library_root / kind
        if not kind_root.is_dir():
            return []
        references = []
        for path in kind_root.rglob("*.json"):
            relative = path.relative_to(self.library_root)
            if path.is_file() and not any(part.startswith(".") for part in relative.parts):
                references.append(relative.as_posix())
        return sorted(references)

    def read_reference(self, kind: str, reference: Any) -> Any:
        path = self.reference_path(kind, reference)
        raw, _ = self._read_json(path, {})
        return raw

    def write_reference(self, kind: str, reference: Any, raw: Any) -> None:
        """Validate `raw` as a rule or script (a script's referenced rules must load too) and, only when it is valid, replace the file
        atomically. A validation error leaves the old file untouched."""
        path = self.reference_path(kind, reference)
        if kind == "rules":
            parse_rule(raw, reference, path.stem, self.bodies_root, filter_factory=self.filter_factory)
        else:
            rule_cache: Dict[Path, Rule] = {}
            canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"))
            parse_script(
                raw,
                reference,
                path.stem,
                hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                lambda rule_reference, location: self._resolve_rule(rule_reference, location, {}, rule_cache),
                self.bodies_root,
                self.filter_factory,
            )
        write_json_atomically(path, raw)
        self._forget_cached_loads()

    def delete_reference(self, kind: str, reference: Any) -> None:
        """Delete a rule or script; refused (naming the referrers) while a manifest, global.json or script still references it."""
        path = self.reference_path(kind, reference)
        if not path.is_file():
            raise ConfigurationError(reference, "file not found")
        referrers = self.referrers_of(kind, reference)
        if referrers:
            raise ConfigurationError(reference, f"still referenced by {', '.join(referrers)}")
        path.unlink()
        self._forget_cached_loads()

    def referrers_of(self, kind: str, reference: str) -> List[str]:
        """What still references this rule or script: `udid/<UDID>/manifest.json`, `global.json`, `scripts/<name>.json` (rules only)."""
        target = self.reference_path(kind, reference)
        referrers: List[str] = []

        def names_target(candidate: Any) -> bool:
            if not isinstance(candidate, str) or not candidate.endswith(".json"):
                return False
            try:
                return self._library_path(candidate, candidate) == target
            except (ConfigurationError, ValueError, OSError):
                return False

        def contains_target(value: Any) -> bool:
            if isinstance(value, str):
                return names_target(value)
            if isinstance(value, list):
                return any(contains_target(item) for item in value)
            if isinstance(value, dict):
                return any(contains_target(key) or contains_target(item) for key, item in value.items())
            return False

        udid_root = self.data_root / "udid"
        manifest_paths = sorted(udid_root.glob("*/manifest.json")) if udid_root.is_dir() else []
        for manifest_path in manifest_paths:
            raw = self._read_json_leniently(manifest_path)
            managed_key = "scripts" if kind == "scripts" else "rules"
            if isinstance(raw, dict) and contains_target(raw.get(managed_key, {})):
                referrers.append(f"udid/{manifest_path.parent.name}/manifest.json")
        if kind == "rules":
            raw_global = self._read_json_leniently(self.global_path)
            if isinstance(raw_global, dict) and contains_target(raw_global.get("rules", [])):
                referrers.append(GLOBAL_FILE_NAME)
            for script_reference in self.list_references("scripts"):
                if contains_target(self._read_json_leniently(self.library_root / script_reference)):
                    referrers.append(script_reference)
        return referrers

    @staticmethod
    def _read_json_leniently(path: Path) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def check_manifest(self, raw: Any) -> Tuple[Optional[Manifest], List[Tuple[str, str]]]:
        """Validate a manifest definition: it parses, and every script and rule it references loads. (manifest or None, errors)."""
        try:
            manifest = parse_manifest(raw, "manifest.json")
        except ConfigurationError as error:
            return None, [("manifest.json", str(error))]
        _, _, errors = self._load_manifest_items(manifest, {})
        return manifest, errors

    def write_manifest(self, simulator_udid: str, manifest: Manifest) -> None:
        """Replace `udid/<UDID>/manifest.json` atomically."""
        validate_udid(simulator_udid)
        write_json_atomically(self.manifest_path(simulator_udid), manifest_to_json(manifest))
        self._forget_cached_loads()

    def _forget_cached_loads(self) -> None:
        """After this process rewrote a library file: drop the cached loads, so a rewrite that keeps mtime and size is still seen."""
        self._armings.clear()
        self._global_tier = None

    def _library_path(self, reference: str, location: str) -> Path:
        if Path(reference).is_absolute():
            raise ConfigurationError(location, "must be relative to the library")
        resolved = (self.library_root / reference).resolve()
        if not resolved.is_relative_to(self.library_root.resolve()):
            raise ConfigurationError(location, "must stay inside the library")
        return resolved

    @staticmethod
    def _read_json(path: Path, watched_stamps: Dict[Path, FileStamp], optional: bool = False) -> Tuple[Any, str]:
        """Parsed JSON and the hash of its canonical form. The stamp is taken BEFORE reading, so a write that lands
        during the read is noticed on the next check."""
        watched_stamps[path] = _stamp_of(path)
        if watched_stamps[path] is None:
            if optional:
                return None, ""
            raise ConfigurationError(str(path.name), f"file not found: {path}")
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise ConfigurationError(str(path.name), f"cannot read {path}: {error}") from error
        canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"))
        return parsed, hashlib.sha256(canonical.encode("utf-8")).hexdigest()
