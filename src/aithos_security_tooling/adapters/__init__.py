"""Explicit, offline adapters for reviewed scanner and control evidence."""

KINDS = {"manual", "trivy", "gitleaks", "windows_baseline"}


def extract_candidates(kind, data):
    """Return normalized candidates; reject unsupported or secret-bearing input."""
    if kind == "manual":
        return data["findings"]
    if kind == "windows_baseline":
        if not isinstance(data, dict) or not isinstance(data.get("controls"), list) or not data["controls"]:
            raise ValueError("Windows baseline needs a non-empty controls list")
        if set(data) - {"controls", "source_sha256", "source_modified_utc", "selection_note"}:
            raise ValueError("unsupported Windows baseline fields")
        candidates = []
        for control in data["controls"]:
            if not isinstance(control, dict) or set(control) - {"id", "title", "passed", "observation"} or not all(isinstance(control.get(key), str) and control[key] for key in ("id", "title", "observation")):
                raise ValueError("invalid Windows control")
            if type(control["passed"]) is not bool:
                raise ValueError("Windows control passed must be boolean")
            passed = control["passed"]
            candidates.append({
                "root_cause": control["id"],
                "title": control["title"],
                "observation": control["observation"],
                "status": "historical control" if passed else "potential requiring validation",
                "priority": "informational" if passed else "unrated",
                "impact": "No current weakness established by this historical flag" if passed else "Potential control gap requires current validation",
                "controls": "Selected historical source field only",
                "recommendation": "Recheck this setting on the live asset in an authorized window",
                "owner": "Asset owner",
                "verification": "Recheck live state before relying on this historical control" if passed else "Confirm on live asset before remediation",
                "residual_risk": "Current endpoint state unknown",
                "reviewer_disposition": "Historical selected-control import; live-state review pending",
                "original_ids": [control["id"]],
            })
        return candidates
    if kind == "trivy":
        if not isinstance(data, dict) or type(data.get("SchemaVersion")) is not int or data["SchemaVersion"] != 2 or not isinstance(data.get("Results"), list):
            raise ValueError("unsupported Trivy JSON schema")
        if set(data) - {"SchemaVersion", "Trivy", "ArtifactName", "ArtifactType", "Metadata", "Results"}:
            raise ValueError("unsupported Trivy top-level fields")
        candidates = []
        for result in data["Results"]:
            if not isinstance(result, dict) or set(result) - {"Target", "Class", "Type", "Vulnerabilities"}:
                raise ValueError("unsupported Trivy result class")
            if not isinstance(result.get("Target"), str) or not result["Target"] or not isinstance(result.get("Vulnerabilities", []), list):
                raise ValueError("invalid Trivy result")
            for vulnerability in result.get("Vulnerabilities", []):
                if not isinstance(vulnerability, dict) or not all(isinstance(vulnerability.get(key), str) and vulnerability[key] for key in ("VulnerabilityID", "PkgName")):
                    raise ValueError("Trivy advisory lacks identity")
                candidates.append({
                    "root_cause": f"{result['Target']}:{vulnerability['PkgName']}:{vulnerability['VulnerabilityID']}",
                    "title": f"Dependency advisory {vulnerability['VulnerabilityID']}",
                    "observation": f"Installed {vulnerability.get('InstalledVersion','')}; fixed {vulnerability.get('FixedVersion','unknown')}",
                    "status": "potential requiring validation",
                    "priority": "unrated",
                    "original_ids": [vulnerability["VulnerabilityID"]],
                    "impact": "Scanner severity requires contextual validation",
                })
        return candidates
    if kind == "gitleaks":
        if not isinstance(data, list):
            raise ValueError("Gitleaks input must be a minimized list")
        candidates = []
        for hit in data:
            if not isinstance(hit, dict) or set(hit) - {"Secret", "Match", "File", "RuleID", "StartLine", "Fingerprint"}:
                raise ValueError("unsupported Gitleaks fields")
            if hit.get("Secret") != "REDACTED" or hit.get("Match") != "REDACTED":
                raise ValueError("Gitleaks input must be redacted before import")
            if not all(isinstance(hit.get(key), str) and hit[key] for key in ("File", "RuleID", "Fingerprint")) or type(hit.get("StartLine")) is not int or hit["StartLine"] < 1:
                raise ValueError("Gitleaks hit lacks identity")
            candidates.append({
                "root_cause": f"{hit['File']}:{hit['RuleID']}:{hit['StartLine']}",
                "title": "Potential secret indicator",
                "observation": "Redacted scanner match; examine locally",
                "status": "potential requiring validation",
                "priority": "unrated",
                "original_ids": [hit["Fingerprint"]],
            })
        return candidates
    raise ValueError("unsupported evidence kind")
