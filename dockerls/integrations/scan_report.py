"""Shared structural validation for external image scanner reports."""

from __future__ import annotations

from typing import Any


class InvalidScanReportError(ValueError):
    """The scanner did not provide an interpretable measurement."""


def _objects(value: object, member: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise InvalidScanReportError(f"scanner report requires an array of objects in {member}")
    return value


def trivy_results(data: object, *, image_id: str = "") -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        raise InvalidScanReportError("Trivy report must be a JSON object")
    if "SchemaVersion" in data and (
        type(data["SchemaVersion"]) is not int or data["SchemaVersion"] != 2
    ):
        raise InvalidScanReportError("unsupported Trivy SchemaVersion")
    if "ArtifactType" in data and data["ArtifactType"] != "container_image":
        raise InvalidScanReportError("Trivy report does not describe a container image")
    metadata = data.get("Metadata")
    measured_id = metadata.get("ImageID") if isinstance(metadata, dict) else None
    if image_id and measured_id is not None and measured_id != image_id:
        raise InvalidScanReportError("Trivy report refers to a different local image")
    results = _objects(data.get("Results"), "Results")
    for result in results:
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is not None:
            for finding in _objects(vulnerabilities, "Vulnerabilities"):
                if (
                    not isinstance(finding.get("VulnerabilityID"), str)
                    or not finding["VulnerabilityID"].strip()
                ):
                    raise InvalidScanReportError("Trivy vulnerability identification is missing")
    return results


def grype_matches(data: object, *, image_id: str = "") -> list[dict[str, Any]]:
    if not isinstance(data, dict):
        raise InvalidScanReportError("Grype report must be a JSON object")
    descriptor = data.get("descriptor")
    if "descriptor" in data and (
        not isinstance(descriptor, dict) or descriptor.get("name") != "grype"
    ):
        raise InvalidScanReportError("Grype descriptor does not identify Grype")
    source = data.get("source")
    target = source.get("target") if isinstance(source, dict) else None
    measured_id = target.get("imageID") if isinstance(target, dict) else None
    if image_id and measured_id is not None and measured_id != image_id:
        raise InvalidScanReportError("Grype report refers to a different local image")
    matches = _objects(data.get("matches"), "matches")
    for match in matches:
        finding = match.get("vulnerability")
        if (
            not isinstance(finding, dict)
            or not isinstance(finding.get("id"), str)
            or not finding["id"].strip()
            or not isinstance(match.get("artifact"), dict)
        ):
            raise InvalidScanReportError("Grype match lacks vulnerability or artifact data")
    return matches
