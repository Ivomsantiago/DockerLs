"""Regression coverage for the tightened security boundaries."""

from __future__ import annotations

import ipaddress
import sys

import httpcore
import httpx
import pytest

from dockerls.cli.commands.provenance_cmd import write_build_github_output
from dockerls.domain.value_objects.provenance import ArtifactDigests, BuildProvenance, SourceDigests
from dockerls.infrastructure.config.policy_file import (
    PolicyFileError,
    find_policy_file,
    load_policy,
)
from dockerls.infrastructure.network import guarded_client
from dockerls.infrastructure.network.guarded_client import (
    BlockedRequestError,
    BodyTooLargeError,
    bounded_request,
    guarded_async_client,
)
from dockerls.infrastructure.network.host_guard import HostGuard
from dockerls.integrations.registry.private import PrivateRegistryRepository
from dockerls.integrations.scan_report import InvalidScanReportError, grype_matches, trivy_results
from dockerls.utils.subprocess_runner import OutputTooLargeError, run_capture

DIGEST = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    "validator,member", [(trivy_results, "Results"), (grype_matches, "matches")]
)
def test_absent_scan_results_are_invalid(validator, member):
    for raw in ({}, None, {member: None}, {member: "empty"}, {member: [None]}):
        with pytest.raises(InvalidScanReportError):
            validator(raw)
    assert validator({member: []}) == []


def test_incomplete_context_does_not_authorize_attestation(tmp_path, monkeypatch):
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    source = SourceDigests(dockerfile=DIGEST)
    artifact = ArtifactDigests(
        image_id=DIGEST,
        repo_digest=DIGEST,
        published_reference="ghcr.io/team/app:1",
        scanner="trivy",
    )
    record = BuildProvenance(tag="app:1", source=source, source_after=source, artifact=artifact)
    with pytest.raises(ValueError):
        write_build_github_output(record)
    assert not output.exists()

    source = SourceDigests(dockerfile=DIGEST, context=DIGEST)
    record = BuildProvenance(tag="app:1", source=source, source_after=source, artifact=artifact)
    write_build_github_output(record)
    assert output.read_text().splitlines() == [
        "subject-name=ghcr.io/team/app",
        f"subject-digest={DIGEST}",
        "provenance-status=VERIFIED",
    ]


def test_discovery_rejects_a_symlink_policy(tmp_path):
    elsewhere = tmp_path / "other"
    elsewhere.write_text("require_scan: true")
    (tmp_path / ".dockerls-policy.yaml").symlink_to(elsewhere)
    policy = find_policy_file(tmp_path)
    assert policy is not None
    with pytest.raises(PolicyFileError, match="regular policy"):
        load_policy(policy)


@pytest.mark.parametrize("reference", ["team/../app", "team//app", "team/%2e/app", "team\\app"])
def test_private_registry_path_cannot_escape_namespace(reference):
    assert PrivateRegistryRepository("ghcr.io", "company").repositories_for(reference) == []


@pytest.mark.asyncio
async def test_real_transport_connects_to_the_numeric_address_it_checked(monkeypatch):
    addresses = [ipaddress.ip_address("8.8.8.8")]
    monkeypatch.setattr(guarded_client, "_resolve", lambda host: addresses)
    called = []

    async def dial(self, host, port, **kwargs):
        called.append((host, port))
        raise httpcore.ConnectError("fake connection")

    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", dial)
    async with guarded_async_client(HostGuard()) as client:
        with pytest.raises(httpx.ConnectError, match="vetted"):
            await client.get("https://registry.example/")
    assert called == [("8.8.8.8", 443)]


@pytest.mark.asyncio
async def test_ipv6_with_port_is_checked_before_transport():
    def fail(_request):
        pytest.fail("the transport should not be called")

    async with guarded_async_client(
        HostGuard(), https_only=True, transport=httpx.MockTransport(fail)
    ) as client:
        with pytest.raises(BlockedRequestError):
            await client.get("https://[::1]:9443/")


@pytest.mark.asyncio
async def test_response_is_stopped_during_streaming():
    class UnfinishedBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"123"
            yield b"456"
            pytest.fail("reader continued past the limit")

    def handler(_request):
        return httpx.Response(200, stream=UnfinishedBody())

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(BodyTooLargeError):
            await bounded_request(
                client, client.build_request("GET", "https://example.com"), limit=5
            )


@pytest.mark.asyncio
async def test_subprocess_stderr_limit_stops_capture():
    with pytest.raises(OutputTooLargeError, match="stderr"):
        await run_capture(
            [sys.executable, "-c", "import sys; sys.stderr.write('x' * 100000)"],
            timeout=5,
            max_stderr_bytes=1024,
        )
