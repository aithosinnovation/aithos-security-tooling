"""Explicit, offline adapters for reviewed scanner and control evidence."""

KINDS = {"manual", "trivy", "gitleaks", "windows_baseline", "windows_firewall"}


def extract_candidates(kind, data):
    """Return normalized candidates; reject unsupported or secret-bearing input."""
    if kind == "manual":
        return data["findings"]
    if kind == "windows_baseline":
        if not isinstance(data, dict):
            raise ValueError("Windows baseline must be an object")
        if not isinstance(data.get("controls"), list) or not data["controls"]:
            raise ValueError("Windows baseline needs a non-empty controls list")
        if set(data) - {
            "controls",
            "source_sha256",
            "source_modified_utc",
            "selection_note",
            "basis",
        }:
            raise ValueError("unsupported Windows baseline fields")
        basis = data.get("basis", "historical")
        if basis not in ("historical", "live"):
            raise ValueError("unsupported Windows evidence basis")
        candidates = []
        for control in data["controls"]:
            if (
                not isinstance(control, dict)
                or set(control) - {"id", "title", "passed", "observation"}
                or not all(
                    isinstance(control.get(key), str) and control[key]
                    for key in ("id", "title", "observation")
                )
            ):
                raise ValueError("invalid Windows control")
            if type(control["passed"]) is not bool:
                raise ValueError("Windows control passed must be boolean")
            passed = control["passed"]
            candidates.append(
                {
                    "root_cause": control["id"],
                    "title": control["title"],
                    "observation": control["observation"],
                    "status": (
                        "observed control" if basis == "live" else "historical control"
                    )
                    if passed
                    else "potential requiring validation",
                    "priority": "informational" if passed else "unrated",
                    "impact": (
                        "No weakness established by this selected live observation"
                        if basis == "live"
                        else "No current weakness established by this historical flag"
                    )
                    if passed
                    else "Potential control gap requires current validation",
                    "controls": "Selected live source field only"
                    if basis == "live"
                    else "Selected historical source field only",
                    "recommendation": "Reassess after relevant configuration changes"
                    if basis == "live" and passed
                    else "Recheck this setting on the live asset in an authorized window",
                    "owner": "Asset owner",
                    "verification": (
                        "Repeat the same read-only check in an authorized window"
                        if basis == "live"
                        else "Recheck live state before relying on this historical control"
                    )
                    if passed
                    else "Confirm on live asset before remediation",
                    "residual_risk": "Other controls and future state untested"
                    if basis == "live"
                    else "Current endpoint state unknown",
                    "reviewer_disposition": "Live selected-control import; see report review status"
                    if basis == "live"
                    else "Historical selected-control import; live-state review pending",
                    "original_ids": [control["id"]],
                }
            )
        return candidates
    if kind == "trivy":
        if (
            not isinstance(data, dict)
            or type(data.get("SchemaVersion")) is not int
            or data["SchemaVersion"] != 2
            or not isinstance(data.get("Results"), list)
        ):
            raise ValueError("unsupported Trivy JSON schema")
        if set(data) - {
            "SchemaVersion",
            "Trivy",
            "ArtifactName",
            "ArtifactType",
            "Metadata",
            "Results",
        }:
            raise ValueError("unsupported Trivy top-level fields")
        candidates = []
        for result in data["Results"]:
            if not isinstance(result, dict) or set(result) - {
                "Target",
                "Class",
                "Type",
                "Vulnerabilities",
            }:
                raise ValueError("unsupported Trivy result class")
            if (
                not isinstance(result.get("Target"), str)
                or not result["Target"]
                or not isinstance(result.get("Vulnerabilities", []), list)
            ):
                raise ValueError("invalid Trivy result")
            for vulnerability in result.get("Vulnerabilities", []):
                if not isinstance(vulnerability, dict) or not all(
                    isinstance(vulnerability.get(key), str) and vulnerability[key]
                    for key in ("VulnerabilityID", "PkgName")
                ):
                    raise ValueError("Trivy advisory lacks identity")
                candidates.append(
                    {
                        "root_cause": f"{result['Target']}:{vulnerability['PkgName']}:{vulnerability['VulnerabilityID']}",
                        "title": f"Dependency advisory {vulnerability['VulnerabilityID']}",
                        "observation": f"Installed {vulnerability.get('InstalledVersion', '')}; fixed {vulnerability.get('FixedVersion', 'unknown')}",
                        "status": "potential requiring validation",
                        "priority": "unrated",
                        "original_ids": [vulnerability["VulnerabilityID"]],
                        "impact": "Scanner severity requires contextual validation",
                    }
                )
        return candidates
    if kind == "gitleaks":
        if not isinstance(data, list):
            raise ValueError("Gitleaks input must be a minimized list")
        candidates = []
        for hit in data:
            if not isinstance(hit, dict) or set(hit) - {
                "Secret",
                "Match",
                "File",
                "RuleID",
                "StartLine",
                "Fingerprint",
            }:
                raise ValueError("unsupported Gitleaks fields")
            if hit.get("Secret") != "REDACTED" or hit.get("Match") != "REDACTED":
                raise ValueError("Gitleaks input must be redacted before import")
            if (
                not all(
                    isinstance(hit.get(key), str) and hit[key]
                    for key in ("File", "RuleID", "Fingerprint")
                )
                or type(hit.get("StartLine")) is not int
                or hit["StartLine"] < 1
            ):
                raise ValueError("Gitleaks hit lacks identity")
            candidates.append(
                {
                    "root_cause": f"{hit['File']}:{hit['RuleID']}:{hit['StartLine']}",
                    "title": "Potential secret indicator",
                    "observation": "Redacted scanner match; examine locally",
                    "status": "potential requiring validation",
                    "priority": "unrated",
                    "original_ids": [hit["Fingerprint"]],
                }
            )
        return candidates
    raise ValueError("unsupported evidence kind")
