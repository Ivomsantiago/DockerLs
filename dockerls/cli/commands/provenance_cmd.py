"""Inspect the internal consistency of an archived build record."""

from __future__ import annotations

import json
import os
from pathlib import Path

import typer
from rich.console import Console

from dockerls.cli.options import OutputFormat, parse_output_format
from dockerls.cli.text import safe
from dockerls.domain.value_objects.image_reference import split_repository_and_tag
from dockerls.domain.value_objects.provenance import (
    BuildProvenance,
    ProvenanceStatus,
    is_sha256_digest,
)
from dockerls.exit_codes import EXIT_ERROR, EXIT_OK, EXIT_POLICY
from dockerls.utils.validation import sanitize_image_name

console = Console()

_COLORS = {
    ProvenanceStatus.VERIFIED: "green",
    ProvenanceStatus.INCOMPLETE: "yellow",
    ProvenanceStatus.INPUT_CHANGED: "red",
}


def provenance(
    document: str = typer.Argument(..., help="JSON file written by `build --provenance`"),
    output_format: str = typer.Option(
        OutputFormat.TABLE.value, "--format", "-f", help="Output format: table or json"
    ),
    github_output: bool = typer.Option(
        False,
        "--github-output",
        help=(
            "Write subject-name and subject-digest to $GITHUB_OUTPUT for "
            "actions/attest-build-provenance to consume"
        ),
    ),
    no_color: bool = typer.Option(False, "--no-color", help="Disable colored output"),
) -> None:
    """Check a provenance document and prepare the attestation."""
    if no_color:
        console.no_color = True
    fmt = parse_output_format(output_format)

    if github_output:
        console.print(
            "[red]Archived provenance cannot authorize attestation. "
            "Use dockerls build --github-output in the publishing step.[/red]"
        )
        raise typer.Exit(EXIT_POLICY)

    path = Path(document)
    try:
        with path.open("rb") as handle:
            payload_bytes = handle.read(1024 * 1024 + 1)
        if len(payload_bytes) > 1024 * 1024:
            raise ValueError("provenance document exceeds 1 MiB")
        raw = json.loads(payload_bytes)
    except OSError as e:
        console.print(f"[red]Error:[/red] could not read {safe(str(path))}: {safe(str(e))}")
        raise typer.Exit(EXIT_ERROR) from e
    except (ValueError, RecursionError) as e:
        console.print(f"[red]Error:[/red] {safe(str(path))} is not valid JSON: {safe(str(e))}")
        raise typer.Exit(EXIT_ERROR) from e

    record = BuildProvenance.from_dict(raw)
    subject_name, subject_digest = _subject(record)

    if fmt == OutputFormat.JSON:
        payload = record.to_dict()
        payload["subject_name"] = subject_name
        payload["subject_digest"] = subject_digest
        payload["attestable"] = False
        payload["authenticated"] = False
        console.print(json.dumps(payload, indent=2, ensure_ascii=False), soft_wrap=True)
    else:
        _render(record, subject_name, subject_digest)

    if not record.is_verified:
        raise typer.Exit(EXIT_POLICY)
    if not subject_digest:
        # Sem digest não há o que atestar: uma assinatura precisa apontar para
        # bytes específicos, e "a imagem com esta tag" não são bytes.
        console.print(
            "[yellow]The document carries no artifact digest: there is no subject to "
            "attest.[/yellow]\n[dim]Publish the image (`build --push`) so the registry "
            "returns the manifest digest.[/dim]"
        )
        raise typer.Exit(EXIT_POLICY)
    raise typer.Exit(EXIT_OK)


def _subject(record: BuildProvenance) -> tuple[str, str]:
    """Nome e digest do que será atestado.

    O digest do manifesto no registry vem primeiro: é o único identificador
    que outra máquina consegue usar para puxar exatamente estes bytes. O id
    local serve de segundo melhor, e é rotulado como tal na saída.
    """
    name = record.artifact.published_reference or record.tag
    digest = record.artifact.repo_digest or record.artifact.image_id
    return name, digest


def _render(record: BuildProvenance, subject_name: str, subject_digest: str) -> None:
    color = _COLORS.get(record.status, "white")
    console.print("[dim]Archived record. Authenticity has not been verified.[/dim]")
    console.print(f"\n[bold]{safe(record.tag or '(no tag)')}[/bold]")
    console.print(f"  [{color}]{record.status}[/{color}]  [dim]{safe(record.explain())}[/dim]\n")

    console.print("  [bold]input[/bold]")
    console.print(f"    Dockerfile  {safe(record.source.dockerfile or '(not measured)')}")
    console.print(
        f"    context     {safe(record.source.context or '(not measured)')}"
        f"  [dim]({record.source.context_files} file(s))[/dim]"
    )
    if record.source.git_revision:
        sujo = " [yellow](with uncommitted changes)[/yellow]" if record.source.git_dirty else ""
        console.print(f"    revision    {safe(record.source.git_revision)}{sujo}")
    for reference, digest in record.source.base_images.items():
        console.print(f"    base        {safe(reference)} -> {safe(digest or '(moving tag)')}")

    console.print("\n  [bold]output[/bold]")
    console.print(f"    subject     {safe(subject_name or '(no name)')}")
    origem = "registry manifest" if record.artifact.repo_digest else "local image id"
    console.print(f"    digest      {safe(subject_digest or '(no digest)')}  [dim]({origem})[/dim]")
    console.print(f"    scanner     {safe(record.artifact.scanner or '(not recorded)')}\n")


def write_build_github_output(record: BuildProvenance) -> None:
    """Emit an attestation subject from the live, successful publishing operation."""
    reference = record.artifact.published_reference
    digest = record.artifact.repo_digest
    if not record.is_verified or not record.artifact.scanner or not is_sha256_digest(digest):
        raise ValueError(
            "attestation requires measured input, a completed scan and a published digest"
        )
    if not reference or sanitize_image_name(reference) != reference or "@" in reference:
        raise ValueError("attestation requires a valid published image reference")
    name, _ = split_repository_and_tag(reference)
    if any(not part or part in (".", "..") for part in name.split("/")):
        raise ValueError("attestation requires a canonical image repository")
    destination = os.environ.get("GITHUB_OUTPUT")
    if not destination:
        raise ValueError("$GITHUB_OUTPUT is required to write the attestation subject")
    with Path(destination).open("a", encoding="utf-8") as handle:
        handle.write(f"subject-name={name}\nsubject-digest={digest}\nprovenance-status=VERIFIED\n")
