"""Typer + Rich command-line interface for confcloak."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from confcloak.ai_context import render_ai_context_markdown
from confcloak.audit import AuditReport, audit_files
from confcloak.config import CloakConfig
from confcloak.crypto import DEFAULT_KDF_PARAMS
from confcloak.parsers import get_parser, sanitize_files
from confcloak.restore import RestoreResult, render_restore_report_markdown, restore_text
from confcloak.vault import (
    DEFAULT_VAULT_FILENAME,
    Vault,
    VaultError,
    check_vault_permissions,
)

app = typer.Typer(
    name="confcloak",
    help=(
        "Sanitise and round-trip network configuration files safely for AI workflows. "
        "Typical flow: init -> clean -> restore."
    ),
)
vault_app = typer.Typer(help="Inspect and manage the encrypted mapping vault.")
config_app = typer.Typer(help="Create and manage confcloak configuration files.")
app.add_typer(vault_app, name="vault")
app.add_typer(config_app, name="config")

console = Console()

SUPPORTED_VENDORS: tuple[str, ...] = (
    "fortigate",
    "huawei",
    "f5",
    "cisco_ios",
    "cisco_nxos",
    "cisco_asa",
    "aruba",
    "juniper",
    "paloalto",
    "arista",
    "checkpoint",
    "mikrotik",
    "h3c_comware",
    "dell_os10",
    "extreme",
    "sonicwall",
    "sophos",
    "watchguard",
    "nokia_sros",
    "vyos_edgeos",
)

_HIDDEN_PREFIX = "."
_SKIP_FILENAMES = {
    DEFAULT_VAULT_FILENAME,
    ".confcloak.json",
    "AI_CONTEXT.md",
    "RESTORE_REPORT.md",
}
_SKIP_SUFFIXES = (".AI_CONTEXT.md", ".restore-report.md")


def _get_passphrase(confirm: bool = False) -> str:
    """Return the vault passphrase from the environment or an interactive prompt."""
    env_value = os.environ.get("CONFCLOAK_PASSPHRASE")
    if env_value is not None:
        value = env_value
    else:
        value = typer.prompt(
            "Vault passphrase", hide_input=True, confirmation_prompt=confirm
        )
    if not value:
        raise _fail("Vault passphrase must not be empty")
    return value


def _fail(message: str, code: int = 1, *, hint: str | None = None) -> typer.Exit:
    console.print(f"[red]Error:[/red] {message}")
    if hint:
        console.print(f"[dim]Hint:[/dim] {hint}")
    return typer.Exit(code=code)


def _reject_symlink_ancestors(path: Path, stop_at: Path | None = None) -> None:
    """Refuse to write through any symlink in the target path's ancestors."""
    absolute = Path(os.path.abspath(str(path)))
    stop = Path(os.path.abspath(str(stop_at))) if stop_at is not None else None
    current = absolute
    while True:
        if current.is_symlink():
            raise _fail(f"Refusing to write through symlink path: {current}")
        if stop is not None and current == stop:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent
    if stop is not None:
        try:
            resolved_parent = absolute.parent.resolve()
            resolved_stop = stop.resolve()
        except OSError as exc:
            raise _fail(f"Cannot resolve target path {path}: {exc}") from exc
        if not (
            resolved_parent == resolved_stop
            or resolved_stop in resolved_parent.parents
        ):
            raise _fail(f"Refusing to write outside target directory: {path}")


def _atomic_write_text(
    path: Path,
    content: str,
    mode: int = 0o600,
    *,
    base_dir: Path | None = None,
) -> None:
    """Atomically write text to path with restrictive permissions, rejecting symlinks."""
    _reject_symlink_ancestors(path)
    if base_dir is not None:
        _reject_symlink_ancestors(path, stop_at=base_dir)
    if path.is_symlink():
        raise _fail(f"Refusing to write to symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".confcloak_tmp_")
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _same_path(first: Path, second: Path) -> bool:
    try:
        return first.resolve() == second.resolve()
    except OSError:
        return False


def _reject_alias(
    candidate: Path,
    label: str,
    forbidden: list[tuple[str, Path | None]],
) -> None:
    for name, other in forbidden:
        if other is None:
            continue
        if _same_path(candidate, other):
            raise _fail(
                f"Refusing to use {label} path that aliases the {name}: {candidate}"
            )


def _safe_extension(rel_name: str) -> str:
    suffix = Path(rel_name).suffix
    if re.fullmatch(r"\.[A-Za-z0-9]{1,10}", suffix):
        return suffix
    return ""


def _neutral_filename(vault: Vault, rel_name: str) -> str:
    posix_name = Path(rel_name).as_posix()
    placeholder = vault.get_or_create("FILE", posix_name, prefix="FILE")
    return f"{placeholder}{_safe_extension(posix_name)}"


def _validate_relative_filename(name: str) -> str | None:
    if not name or name.startswith(("/", "\\")) or "\x00" in name:
        return None
    if re.match(r"^[A-Za-z]:", name):
        return None
    path = Path(name)
    if (
        path.is_absolute()
        or not path.parts
        or ".." in path.parts
        or path.as_posix() in {".", ""}
    ):
        return None
    return path.as_posix()


def _vault_neutral_filename_map(vault: Vault) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for entry in vault.entries.values():
        if entry.get("category") != "FILE" or not entry.get("reversible"):
            continue
        real = entry.get("real")
        placeholder = entry.get("placeholder")
        if not isinstance(real, str) or not isinstance(placeholder, str):
            continue
        safe_real = _validate_relative_filename(real)
        if safe_real is None:
            continue
        neutral = f"{placeholder}{_safe_extension(safe_real)}"
        mapping[neutral] = safe_real
    return mapping


def _discover_config(vault_path: Path) -> Path | None:
    base = vault_path.parent if str(vault_path.parent) else Path(".")
    for name in (".confcloak.json", "confcloak.json"):
        candidate = base / name
        if candidate.is_file():
            return candidate
    return None


def _load_config(
    config_path: Path | None,
    vault_path: Path,
    profile: str | None,
    overrides: dict | None = None,
    *,
    discover: bool = True,
) -> CloakConfig:
    resolved = (
        config_path
        if config_path is not None
        else (_discover_config(vault_path) if discover else None)
    )
    try:
        return CloakConfig.load(resolved, profile_override=profile, overrides=overrides or {})
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise _fail(f"Cannot load config: {exc}") from exc


def _open_vault(vault_path: Path) -> Vault:
    if not vault_path.exists():
        raise _fail(
            f"Vault not found: {vault_path}",
            hint="Run 'confcloak init --write-config' to create a vault, or pass --vault <path>.",
        )
    passphrase = _get_passphrase()
    try:
        vault = Vault.open(vault_path, passphrase)
    except VaultError as exc:
        raise _fail(str(exc)) from exc
    for warning in check_vault_permissions(vault_path):
        console.print(f"[yellow]Warning:[/yellow] {warning}")
    return vault


def _is_within(path: Path, parent: Path) -> bool:
    try:
        resolved = path.resolve()
        base = parent.resolve()
    except OSError:
        return False
    return resolved == base or base in resolved.parents


def _collect_input_files(
    input_path: Path,
    exclude_dirs: list[Path] | None = None,
) -> tuple[dict[str, str], dict[str, Path]]:
    """Read a single config file or a directory tree of text config files."""
    if input_path.is_symlink():
        raise _fail(f"Refusing to read symlink input: {input_path}")
    if input_path.is_file():
        try:
            text = input_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise _fail(f"Cannot read {input_path}: {exc}") from exc
        return {input_path.name: text}, {input_path.name: input_path}

    if not input_path.is_dir():
        raise _fail(f"Input path does not exist: {input_path}")

    files: dict[str, str] = {}
    paths: dict[str, Path] = {}
    excluded = [d for d in (exclude_dirs or []) if d is not None]
    base_resolved = input_path.resolve()
    for path in sorted(input_path.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if not resolved.is_relative_to(base_resolved):
            continue
        rel = path.relative_to(input_path)
        if any(part.startswith(_HIDDEN_PREFIX) for part in rel.parts):
            continue
        if path.name in _SKIP_FILENAMES or path.name.endswith(_SKIP_SUFFIXES):
            continue
        if any(_is_within(path, directory) for directory in excluded):
            continue
        try:
            data = path.read_bytes()
        except OSError:
            console.print(
                f"[yellow]Warning:[/yellow] skipping unreadable or non-UTF-8 file: {rel}"
            )
            continue
        if b"\x00" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            console.print(
                f"[yellow]Warning:[/yellow] skipping unreadable or non-UTF-8 file: {rel}"
            )
            continue
        files[str(rel)] = text
        paths[str(rel)] = path
    return files, paths


_read_input_files = _collect_input_files


def _write_report(report_path: Path, report: AuditReport) -> None:
    _atomic_write_text(
        report_path, json.dumps(report.to_dict(), indent=2) + "\n", mode=0o600
    )


def _print_findings(report: AuditReport) -> None:
    table = Table(title="Audit findings")
    table.add_column("Severity")
    table.add_column("File")
    table.add_column("Line", justify="right")
    table.add_column("Category")
    table.add_column("Message")
    for finding in report.findings:
        sev = finding.severity
        sev_display = (
            f"[red]{sev}[/red]"
            if sev.upper() == "ERROR"
            else f"[yellow]{sev}[/yellow]"
            if sev.upper() == "WARNING"
            else sev
        )
        table.add_row(
            sev_display,
            finding.file,
            str(finding.line),
            finding.category,
            finding.message,
        )
    console.print(table)


def _warn_missing_gitignore(directory: Path) -> None:
    start = directory.resolve()
    git_root: Path | None = None
    for candidate in (start, *start.parents):
        if (candidate / ".git").exists():
            git_root = candidate
            break
    if git_root is None:
        return
    ignore_files = [start / ".gitignore"]
    if git_root != start:
        ignore_files.append(git_root / ".gitignore")
    for ignore_file in ignore_files:
        if not ignore_file.is_file():
            continue
        try:
            lines = ignore_file.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and DEFAULT_VAULT_FILENAME in stripped:
                return
    console.print(
        "[yellow]Warning:[/yellow] this directory is inside a git repository, but "
        f"{DEFAULT_VAULT_FILENAME} is not listed in .gitignore"
    )


@app.command()
def init(
    directory: Path = typer.Option(Path("."), "--dir", help="Directory for the vault."),
    profile: str = typer.Option(
        "balanced", "--profile", help="Security profile: 'balanced' or 'max-sec'."
    ),
    write_config: bool = typer.Option(
        False, "--write-config", help="Also write .confcloak.json with profile defaults."
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing vault."),
) -> None:
    """Create a new encrypted mapping vault."""
    try:
        config = CloakConfig.from_profile(profile)
    except ValueError as exc:
        raise _fail(
            str(exc), hint="Valid profiles are 'balanced' and 'max-sec'."
        ) from exc

    directory.mkdir(parents=True, exist_ok=True)
    vault_path = directory / DEFAULT_VAULT_FILENAME
    if vault_path.exists() and not force:
        raise _fail(f"Vault already exists: {vault_path} (use --force to overwrite)")
    passphrase = _get_passphrase(confirm=True)
    try:
        Vault.create(
            vault_path,
            passphrase,
            kdf_params=DEFAULT_KDF_PARAMS,
            overwrite=force,
        )
    except VaultError as exc:
        raise _fail(str(exc)) from exc
    console.print(f"[green]Created vault:[/green] {vault_path} (profile: {profile})")

    if write_config:
        config_path = directory / ".confcloak.json"
        _atomic_write_text(
            config_path, json.dumps(config.to_dict(), indent=2) + "\n", mode=0o600
        )
        console.print(f"[green]Wrote config:[/green] {config_path}")

    _warn_missing_gitignore(directory)
    console.print(
        "[dim]Next:[/dim] run 'confcloak clean ./raw -o ./sanitised' to sanitise configs."
    )


@app.command()
def clean(
    input_path: Path = typer.Argument(..., help="Config file or directory to sanitise."),
    output: Path | None = typer.Option(None, "-o", "--output", help="Output file/directory."),
    vault_path: Path = typer.Option(
        Path(DEFAULT_VAULT_FILENAME), "--vault", help="Encrypted vault path."
    ),
    config_path: Path | None = typer.Option(None, "--config", help="JSON config path."),
    profile: str | None = typer.Option(
        None, "--profile", help="Security profile override: 'balanced' or 'max-sec'."
    ),
    vendor: str = typer.Option(
        "auto", "--vendor", help="Vendor parser name (see 'confcloak vendors') or 'auto'."
    ),
    ip_mode: str | None = typer.Option(
        None, "--ip-mode", help="IP mapping mode: topology or opaque."
    ),
    redact_custom_ports: bool = typer.Option(
        False, "--redact-custom-ports", help="Redact non-well-known ports."
    ),
    strict: bool | None = typer.Option(
        None, "--strict/--no-strict", help="Override strict audit fail-closed behaviour."
    ),
    ai_context: bool = typer.Option(
        True,
        "--ai-context/--no-ai-context",
        help="Write AI_CONTEXT.md alongside sanitised output.",
    ),
    preserve_filenames: bool = typer.Option(
        False,
        "--preserve-filenames",
        help="Keep original input filenames in sanitised output.",
    ),
    report_path: Path | None = typer.Option(None, "--report", help="Write JSON audit report."),
) -> None:
    """Sanitise config files, audit them, and write output only if safe."""
    if ip_mode is not None and ip_mode not in {"topology", "opaque"}:
        raise _fail("--ip-mode must be 'topology' or 'opaque'")
    if vendor.strip().lower() != "auto":
        try:
            get_parser(vendor)
        except ValueError as exc:
            raise _fail(
                str(exc),
                hint="Run 'confcloak vendors' to list supported vendors, or use '--vendor auto'.",
            ) from exc

    overrides: dict = {}
    if ip_mode is not None:
        overrides["ip_mode"] = ip_mode
    if redact_custom_ports:
        overrides["redact_custom_ports"] = True
    if strict is not None:
        overrides["strict_audit"] = strict

    used_config = (
        config_path if config_path is not None else _discover_config(vault_path)
    )
    config = _load_config(
        used_config, vault_path, profile, overrides, discover=False
    )
    if used_config is not None:
        console.print(f"Loaded config: {used_config}")
    if not config.strict_audit:
        console.print(
            "[yellow]Warning:[/yellow] strict_audit is disabled; output will be "
            "written even if audit findings exist."
        )
    if config.store_secrets_in_vault:
        console.print(
            "[yellow]Warning:[/yellow] store_secrets_in_vault is enabled; plaintext "
            "secrets will be saved in the vault."
        )
    forbidden: list[tuple[str, Path | None]] = [
        ("vault", vault_path),
        ("input", input_path),
        ("config", used_config),
    ]
    if output is not None:
        _reject_alias(output, "output", forbidden)
    if report_path is not None:
        _reject_alias(report_path, "report", forbidden)

    vault = _open_vault(vault_path)

    if input_path.is_file():
        effective_output_opt = output
    else:
        effective_output_opt = output if output is not None else input_path / "sanitized"
    exclude_dirs: list[Path] = []
    if input_path.is_dir():
        exclude_dirs = [effective_output_opt, input_path / "sanitized"]
    files, _paths = _collect_input_files(input_path, exclude_dirs=exclude_dirs)
    if not files:
        raise _fail(f"No readable config files found in {input_path}")

    neutral_files: dict[str, str] = {}
    detection_filenames: dict[str, str] = {}
    neutral_map: dict[str, str] = {}
    if preserve_filenames:
        neutral_files = dict(files)
        detection_filenames = {name: name for name in files}
        neutral_map = {name: name for name in files}
    else:
        for orig_name, text in files.items():
            neutral_name = _neutral_filename(vault, orig_name)
            neutral_files[neutral_name] = text
            detection_filenames[neutral_name] = Path(orig_name).as_posix()
            neutral_map[orig_name] = neutral_name

    if input_path.is_file():
        single_neutral = next(iter(neutral_files))
        if output is not None:
            effective_output = output
        elif preserve_filenames:
            effective_output = input_path.with_name(
                f"{input_path.stem}.sanitized{input_path.suffix}"
            )
        else:
            effective_output = input_path.with_name(single_neutral)
    else:
        effective_output = effective_output_opt
    _reject_alias(effective_output, "output", forbidden)
    if input_path.is_file():
        if effective_output.exists() and effective_output.is_dir():
            ai_context_path = effective_output / "AI_CONTEXT.md"
        else:
            ai_context_path = effective_output.parent / "AI_CONTEXT.md"
    else:
        ai_context_path = effective_output / "AI_CONTEXT.md"
    forbidden.append(("output", effective_output))
    if report_path is not None:
        _reject_alias(report_path, "report", forbidden)
        forbidden.append(("report", report_path))
    _reject_alias(ai_context_path, "AI context", forbidden)

    sanitized, detected_vendors = sanitize_files(
        neutral_files,
        vault,
        config,
        vendor=vendor,
        detection_filenames=detection_filenames,
    )
    ip_state = vault.ip_state
    report = audit_files(
        sanitized,
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )

    if report_path is not None:
        _write_report(report_path, report)
        console.print(f"Audit report written to {report_path}")

    table = Table(title="confcloak clean summary")
    table.add_column("File")
    table.add_column("Vendor")
    table.add_column("Status")
    table.add_column("Findings", justify="right")
    per_file_findings: dict[str, int] = {}
    for finding in report.findings:
        per_file_findings[finding.file] = per_file_findings.get(finding.file, 0) + 1
    for filename in neutral_files:
        status = "[green]PASS[/green]" if report.passed else "[red]FAIL[/red]"
        table.add_row(
            filename,
            detected_vendors.get(filename, vendor),
            status,
            str(per_file_findings.get(filename, 0)),
        )
    console.print(table)

    if not report.passed and not config.strict_audit:
        _print_findings(report)
    if config.strict_audit and not report.passed:
        _print_findings(report)
        console.print("[bold red]Audit failed; sanitised output was NOT written.[/bold red]")
        console.print(
            "[dim]Hint:[/dim] Review the findings above, add organisation-specific patterns to "
            "force_redact_patterns in .confcloak.json if needed, "
            "or save details with --report audit.json."
        )
        raise typer.Exit(code=1)

    # Persist vault entries before writing any sanitised output so files never
    # reference placeholders that are absent from the on-disk vault.
    vault.save()

    if input_path.is_file():
        dest = effective_output
        if dest.is_symlink():
            raise _fail(f"Refusing to write to symlink output: {dest}")
        if dest.exists() and dest.is_dir():
            dest = dest / next(iter(sanitized))
        key = next(iter(sanitized))
        _atomic_write_text(dest, sanitized[key], mode=0o600, base_dir=dest.parent)
        console.print(f"[green]Wrote sanitised config:[/green] {dest}")
    else:
        out_dir = effective_output
        if out_dir.is_symlink():
            raise _fail(f"Refusing to write to symlink output: {out_dir}")
        if out_dir.exists() and out_dir.is_file():
            raise _fail(f"Output path is a file, expected a directory: {out_dir}")
        _reject_symlink_ancestors(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for rel, text in sanitized.items():
            dest = out_dir / rel
            _atomic_write_text(dest, text, mode=0o600, base_dir=out_dir)
        console.print(f"[green]Wrote {len(sanitized)} sanitised config(s) to:[/green] {out_dir}")

    if ai_context:
        context_base = ai_context_path.parent if input_path.is_file() else effective_output
        _atomic_write_text(
            ai_context_path,
            render_ai_context_markdown(config, detected_vendors),
            mode=0o600,
            base_dir=context_base,
        )
        console.print(f"AI context written to {ai_context_path}")


@app.command()
def restore(
    input_path: Path = typer.Argument(..., help="Sanitised file or directory to restore."),
    output: Path | None = typer.Option(None, "-o", "--output", help="Output file/directory."),
    vault_path: Path = typer.Option(
        Path(DEFAULT_VAULT_FILENAME), "--vault", help="Encrypted vault path."
    ),
    report_path: Path | None = typer.Option(
        None, "--report", help="Write Markdown restore report to this path."
    ),
    no_report: bool = typer.Option(
        False, "--no-report", help="Do not write the Markdown restore report."
    ),
) -> None:
    """Restore reversible placeholders and synthetic IPs."""
    forbidden: list[tuple[str, Path | None]] = [
        ("vault", vault_path),
        ("input", input_path),
    ]
    if output is not None:
        _reject_alias(output, "output", forbidden)
    if report_path is not None:
        _reject_alias(report_path, "report", forbidden)

    vault = _open_vault(vault_path)

    if input_path.is_file():
        default_output = None
    else:
        default_output = input_path / "restored"
    effective_output_opt = output if output is not None else default_output
    exclude_dirs: list[Path] = []
    if input_path.is_dir():
        exclude_dirs = [effective_output_opt, input_path / "restored"]
    files, _paths = _collect_input_files(input_path, exclude_dirs=exclude_dirs)
    if not files:
        raise _fail(f"No readable config files found in {input_path}")

    neutral_map = _vault_neutral_filename_map(vault)
    remapped_files: dict[str, str] = {}
    for filename, text in files.items():
        target = neutral_map.get(Path(filename).as_posix(), filename)
        safe_target = _validate_relative_filename(target)
        if safe_target is None:
            raise _fail(f"Refusing unsafe restored filename from vault: {target!r}")
        remapped_files[safe_target] = text
    files = remapped_files

    restored: dict[str, str] = {}
    results: dict[str, RestoreResult] = {}
    total_replacements = 0
    redacted_secrets: set[str] = set()
    unknown_placeholders: set[str] = set()
    total_new_ips = 0
    for filename, text in files.items():
        result = restore_text(text, vault)
        results[filename] = result
        restored[filename] = result.text
        total_replacements += result.replacements_made
        redacted_secrets.update(result.redacted_secrets_untouched)
        unknown_placeholders.update(result.unknown_placeholders)
        total_new_ips += len(result.new_ips_to_assign)

    if input_path.is_file():
        original_name = next(iter(files))
        if output is not None:
            effective_output = output
        elif Path(input_path.name).as_posix() in neutral_map:
            effective_output = input_path.parent / original_name
        else:
            effective_output = input_path.with_name(
                f"{input_path.stem}.restored{input_path.suffix}"
            )
        _reject_alias(effective_output, "output", forbidden)
        dest = effective_output
        if dest.is_symlink():
            raise _fail(f"Refusing to write to symlink output: {dest}")
        if dest.exists() and dest.is_dir():
            dest = dest / original_name
        report_target = (
            report_path
            if report_path is not None
            else Path(f"{dest}.restore-report.md")
        )
    else:
        dest = output if output is not None else input_path / "restored"
        out_dir = dest
        _reject_alias(out_dir, "output", forbidden)
        if out_dir.is_symlink():
            raise _fail(f"Refusing to write to symlink output: {out_dir}")
        if out_dir.exists() and out_dir.is_file():
            raise _fail(f"Output path is a file, expected a directory: {out_dir}")
        report_target = (
            report_path if report_path is not None else out_dir / "RESTORE_REPORT.md"
        )

    if not no_report:
        _reject_alias(
            report_target,
            "report",
            [
                ("vault", vault_path),
                ("input", input_path),
                ("output", dest),
            ],
        )
        if report_target.is_symlink():
            raise _fail(f"Refusing to write to symlink report: {report_target}")

    if input_path.is_file():
        _atomic_write_text(
            dest, restored[next(iter(restored))], mode=0o600, base_dir=dest.parent
        )
        console.print(f"[green]Wrote restored config:[/green] {dest}")
    else:
        out_dir = dest
        _reject_symlink_ancestors(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for rel, text in restored.items():
            _atomic_write_text(out_dir / rel, text, mode=0o600, base_dir=out_dir)
        console.print(f"[green]Wrote {len(restored)} restored config(s) to:[/green] {out_dir}")

    if not no_report:
        report_base = None
        if input_path.is_dir() and report_path is None:
            report_base = dest
        _atomic_write_text(
            report_target,
            render_restore_report_markdown(results),
            mode=0o600,
            base_dir=report_base,
        )
        console.print(f"Restore report written to {report_target}")

    summary = Table(title="Restore summary")
    summary.add_column("Metric")
    summary.add_column("Value", justify="right")
    summary.add_row("Replacements made", str(total_replacements))
    summary.add_row("Untouched REDACTED_SECRET_* tokens", str(len(redacted_secrets)))
    summary.add_row("Unknown placeholders", str(len(unknown_placeholders)))
    summary.add_row("New/untranslated IPs requiring IPAM assignment", str(total_new_ips))
    console.print(summary)

    if unknown_placeholders:
        listed = ", ".join(sorted(unknown_placeholders))
        console.print(
            "[bold red]WARNING:[/bold red] unknown or hallucinated placeholders were found "
            f"and left untouched: {listed}"
        )


@app.command()
def audit(
    input_path: Path = typer.Argument(..., help="Config file or directory to audit."),
    config_path: Path | None = typer.Option(None, "--config", help="JSON config path."),
    profile: str | None = typer.Option(None, "--profile", help="Security profile."),
    vault_path: Path | None = typer.Option(
        None, "--vault", help="Encrypted vault whose synthetic IPs are allowed."
    ),
    report_path: Path | None = typer.Option(None, "--report", help="Write JSON audit report."),
) -> None:
    """Audit config files for unredacted secrets and sensitive data."""
    config = _load_config(
        config_path,
        Path(DEFAULT_VAULT_FILENAME),
        profile,
        discover=False,
    )
    if report_path is not None:
        _reject_alias(
            report_path,
            "report",
            [
                ("vault", vault_path),
                ("input", input_path),
                ("config", config_path),
            ],
        )
    allowed_ips: set[str] | None = None
    allowed_cidrs: set[str] | None = None
    if vault_path is not None:
        vault = _open_vault(vault_path)
        ip_state = vault.ip_state
        allowed_ips = set(ip_state.get("reverse_ips", {}).keys())
        allowed_cidrs = set(ip_state.get("reverse_cidrs", {}).keys())
    files, _paths = _collect_input_files(input_path)
    if not files:
        raise _fail(f"No readable config files found in {input_path}")
    report = audit_files(
        files,
        config,
        allowed_synthetic_ips=allowed_ips,
        allowed_synthetic_cidrs=allowed_cidrs,
    )
    if report_path is not None:
        _write_report(report_path, report)
        console.print(f"Audit report written to {report_path}")

    table = Table(title="confcloak audit summary")
    table.add_column("File")
    table.add_column("Status")
    table.add_column("Findings", justify="right")
    per_file_findings: dict[str, int] = {}
    for finding in report.findings:
        per_file_findings[finding.file] = per_file_findings.get(finding.file, 0) + 1
    for filename in files:
        table.add_row(
            filename,
            "PASS" if report.passed else "FAIL",
            str(per_file_findings.get(filename, 0)),
        )
    console.print(table)
    if report.findings:
        _print_findings(report)
    if not report.passed:
        raise typer.Exit(code=1)


@config_app.command("init")
def config_init(
    output: Path = typer.Option(Path(".confcloak.json"), "-o", "--output", help="Output path."),
    profile: str = typer.Option("balanced", "--profile", help="Security profile."),
) -> None:
    """Write a starter confcloak JSON configuration file."""
    try:
        config = CloakConfig.from_profile(profile)
    except ValueError as exc:
        raise _fail(str(exc)) from exc
    _atomic_write_text(
        output, json.dumps(config.to_dict(), indent=2) + "\n", mode=0o600
    )
    console.print(f"[green]Wrote config:[/green] {output} (profile: {profile})")


@vault_app.command("info")
def vault_info(
    vault_path: Path = typer.Option(
        Path(DEFAULT_VAULT_FILENAME), "--vault", help="Encrypted vault path."
    ),
) -> None:
    """Show vault metadata, entry categories, and IP mapping counts."""
    vault = _open_vault(vault_path)

    info = Table(title="Vault info")
    info.add_column("Field")
    info.add_column("Value")
    info.add_row("Path", str(vault.path))
    info.add_row("Created", vault.created_at or "")
    info.add_row("Updated", vault.updated_at or "")
    console.print(info)

    categories = Table(title="Entry categories")
    categories.add_column("Category")
    categories.add_column("Count", justify="right")
    for category, count in sorted(vault.stats().items()):
        categories.add_row(category, str(count))
    console.print(categories)

    ip_state = vault.ip_state
    ip_table = Table(title="IP mapping state")
    ip_table.add_column("Mapping")
    ip_table.add_column("Count", justify="right")
    ip_table.add_row("Reverse IP mappings", str(len(ip_state.get("reverse_ips", {}))))
    ip_table.add_row("Reverse CIDR mappings", str(len(ip_state.get("reverse_cidrs", {}))))
    ip_table.add_row("IPv4 topology networks", str(len(ip_state.get("ipv4_networks", []))))
    ip_table.add_row("IPv6 topology networks", str(len(ip_state.get("ipv6_networks", []))))
    console.print(ip_table)


@vault_app.command("lookup")
def vault_lookup(
    token: str = typer.Argument(..., help="Placeholder or synthetic IP to look up."),
    vault_path: Path = typer.Option(
        Path(DEFAULT_VAULT_FILENAME), "--vault", help="Encrypted vault path."
    ),
) -> None:
    """Look up a placeholder or synthetic IP in the vault."""
    vault = _open_vault(vault_path)

    entry = vault.lookup_placeholder(token)
    if entry is not None:
        real = entry.get("real")
        if real is None:
            console.print(
                f"{token} is a one-way redacted {entry.get('category', 'secret')} token; "
                "the original value is not stored in the vault."
            )
            return
        console.print(f"{token} -> {real}")
        return

    reverse_ips = vault.ip_state.get("reverse_ips", {})
    if token in reverse_ips:
        console.print(f"{token} -> {reverse_ips[token]}")
        return

    reverse_cidrs = vault.ip_state.get("reverse_cidrs", {})
    if token in reverse_cidrs:
        console.print(f"{token} -> {reverse_cidrs[token]}")
        return

    console.print(f"[red]Not found:[/red] {token} is not present in the vault.")
    raise typer.Exit(code=1)


@vault_app.command("rotate-passphrase")
def vault_rotate_passphrase(
    vault_path: Path = typer.Option(
        Path(DEFAULT_VAULT_FILENAME), "--vault", help="Encrypted vault path."
    ),
) -> None:
    """Re-encrypt the vault under a new passphrase."""
    old_passphrase = _get_passphrase()
    try:
        vault = Vault.open(vault_path, old_passphrase)
    except VaultError as exc:
        raise _fail(str(exc)) from exc

    new_passphrase = os.environ.get("CONFCLOAK_NEW_PASSPHRASE")
    if new_passphrase is None:
        new_passphrase = typer.prompt(
            "New vault passphrase", hide_input=True, confirmation_prompt=True
        )
    if not new_passphrase:
        raise _fail("Vault passphrase must not be empty")
    try:
        vault.rotate_passphrase(new_passphrase)
    except (VaultError, OSError) as exc:
        raise _fail(f"Failed to rotate passphrase: {exc}") from exc
    console.print(f"[green]Passphrase rotated for vault:[/green] {vault_path}")


@app.command()
def vendors() -> None:
    """List all supported vendor parsers."""
    table = Table(title=f"Supported vendors ({len(SUPPORTED_VENDORS)})")
    table.add_column("Vendor")
    table.add_column("Parser engine")
    for vendor in SUPPORTED_VENDORS:
        table.add_row(vendor, get_parser(vendor).name)
    console.print(table)


@app.callback()
def main() -> None:
    """Sanitise and round-trip network configuration files safely."""
