#!/usr/bin/env python3
"""Offline, read-only importer and reporter for approved assessment evidence."""

import argparse
from datetime import datetime, timedelta
import hashlib
import html
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from .adapters import KINDS, extract_candidates
from .firewall import CollectionError, normalize as normalize_firewall

SCHEMA = "aithos.findings/1.0"
STATUSES = {
    "confirmed vulnerability",
    "confirmed configuration weakness",
    "potential requiring validation",
    "defense in depth",
    "false positive",
    "previously remediated",
    "not applicable",
    "accepted residual risk",
    "observed control",
    "historical control",
}
PRIORITIES = {"critical", "high", "medium", "low", "informational", "unrated"}
MAX_BYTES = 8 * 1024 * 1024


def read_json(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError(f"unsafe evidence path: {path.name}")
    with path.open("rb") as source:
        content = source.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValueError("evidence exceeds size cap")

    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError("non-finite JSON value")

    return json.loads(
        content.decode("utf-8"),
        object_pairs_hook=unique_pairs,
        parse_constant=reject_constant,
    ), hashlib.sha256(content).hexdigest()


def evidence_path(base, name):
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_./-]+", name):
        raise ValueError("invalid relative evidence path")
    p = base / name
    if p.resolve().is_relative_to(base.resolve()) and not any(
        q.is_symlink() for q in [p, *p.parents] if q != base.parent
    ):
        return p
    raise ValueError("evidence escaped case directory")


def stable_id(client, asset, cause):
    key = "\x1f".join((client, asset, cause)).encode()
    return "ATH-" + hashlib.sha256(key).hexdigest()[:12].upper()


def clean(value, field):
    if (
        not isinstance(value, str)
        or len(value) > 2000
        or any(ord(character) < 32 for character in value)
    ):
        raise ValueError(f"invalid {field}")
    return value


def only_keys(value, allowed, field):
    if not isinstance(value, dict) or set(value) - set(allowed):
        raise ValueError(f"unsupported {field} fields")
    return value


def valid_utc(value, allow_unknown=False):
    if allow_unknown and value == "unknown":
        return value
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value
    ):
        raise ValueError("timestamp must be UTC Z or unknown")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as ex:
        raise ValueError("invalid UTC timestamp") from ex
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("timestamp must be UTC")
    return value


def make_finding(
    client, asset, item, source, tool, sha, record=None, scope_id="unbound"
):
    cause = clean(item["root_cause"], "root_cause")
    status = item["status"]
    priority = item["priority"]
    if status not in STATUSES or priority not in PRIORITIES:
        raise ValueError("invalid status or priority")
    result = {
        k: clean(item.get(k, ""), k)
        for k in (
            "title",
            "observation",
            "impact",
            "controls",
            "recommendation",
            "owner",
            "verification",
            "residual_risk",
            "reviewer_disposition",
        )
    }
    original_ids = item.get("original_ids", [])
    if not isinstance(original_ids, list):
        raise ValueError("original_ids must be a list")
    original_ids = sorted(
        {clean(identifier, "original_id") for identifier in original_ids}
    )
    record = record or {}
    result.update(
        id=stable_id(client, asset, cause),
        asset_id=asset,
        root_cause=cause,
        status=status,
        priority=priority,
        evidence=[
            {
                "source": source,
                "tool": tool,
                "sha256": sha,
                "observed_utc": record.get("observed_utc", "unknown"),
                "collector_version": record.get("version", "unknown"),
            }
        ],
        original_ids=original_ids,
        scope_id=clean(scope_id, "scope_id"),
        collection_utc=record.get("observed_utc", "unknown"),
        collector=tool,
        collector_version=record.get("version", "unknown"),
        parser_version=clean(item.get("parser_version", "1.0.0"), "parser_version"),
        evaluation_criteria=clean(
            item.get("evaluation_criteria", "not supplied"), "evaluation_criteria"
        ),
        confidence=clean(item.get("confidence", "not assessed"), "confidence"),
        evidence_basis=clean(
            item.get("evidence_basis", "unspecified"), "evidence_basis"
        ),
    )
    return result


def run(case):
    if case.is_symlink():
        raise ValueError("case directory must not be a symlink")
    base = case.resolve()
    manifest_path = base / "manifest.json"
    manifest, manifest_sha = read_json(manifest_path)
    only_keys(
        manifest,
        {
            "schema",
            "authorized",
            "client_id",
            "assessment_id",
            "as_of_utc",
            "scope",
            "limitations",
            "assets",
            "permitted_methods",
            "evidence",
            "review_status",
            "scope_id",
            "scope_sha256",
        },
        "manifest",
    )
    if manifest.get("schema") != SCHEMA or manifest.get("authorized") is not True:
        raise ValueError("case must use versioned schema and explicit authorization")
    valid_utc(manifest["as_of_utc"])
    client = clean(manifest["client_id"], "client_id")
    if (
        not client
        or not isinstance(manifest["assets"], list)
        or not isinstance(manifest["evidence"], list)
        or not isinstance(manifest["permitted_methods"], list)
        or not all(
            isinstance(method, str) and method
            for method in manifest["permitted_methods"]
        )
    ):
        raise ValueError("invalid case identity, assets, evidence or methods")
    asset_list = []
    for asset in manifest["assets"]:
        only_keys(asset, {"id", "description"}, "asset")
        asset_id = clean(asset["id"], "asset id")
        if not asset_id:
            raise ValueError("empty asset id")
        asset_list.append(
            {
                "id": asset_id,
                "description": clean(asset["description"], "asset description"),
            }
        )
    assets = {a["id"]: a for a in asset_list}
    if not assets or len(assets) != len(asset_list):
        raise ValueError("missing or duplicate assets")
    findings = {}
    manual_seen = {}
    unresolved_conflicts = set()
    records = []
    control_results = []
    collection_errors = []
    for e in manifest["evidence"]:
        only_keys(
            e,
            {"path", "kind", "asset_id", "method", "tool", "version", "observed_utc"},
            "evidence",
        )
        if (
            e["kind"] not in KINDS
            or e["asset_id"] not in assets
            or e["method"] not in manifest["permitted_methods"]
        ):
            raise ValueError("evidence outside authorized assets or methods")
        valid_utc(e["observed_utc"], allow_unknown=True)
        p = evidence_path(base, e["path"])
        data, sha = read_json(p)
        record = {
            "asset_id": e["asset_id"],
            "path": e["path"],
            "kind": e["kind"],
            "method": e["method"],
            "tool": clean(e["tool"], "tool"),
            "version": clean(e["version"], "version"),
            "observed_utc": e["observed_utc"],
            "sha256": sha,
        }
        if e["kind"] == "windows_baseline":
            if not isinstance(data, dict):
                raise ValueError("Windows baseline must be an object")
            if data.get("basis") == "live":
                if e["observed_utc"] == "unknown":
                    raise ValueError(
                        "live Windows evidence needs an observation timestamp"
                    )
                if e["method"] not in {"read-only-authenticated", "read-only-local"}:
                    raise ValueError(
                        "live Windows evidence needs a read-only live method"
                    )
                if e["observed_utc"] > manifest["as_of_utc"]:
                    raise ValueError("live Windows evidence is newer than report time")
                if not isinstance(data.get("source_sha256"), str) or not re.fullmatch(
                    r"[0-9a-f]{64}", data["source_sha256"]
                ):
                    raise ValueError("live Windows evidence needs a source SHA256")
            for key in ("source_sha256", "source_modified_utc", "selection_note"):
                if key in data:
                    record[key] = clean(data[key], key)
            record["basis"] = data.get("basis", "historical")
        records.append(record)
        if e["kind"] == "windows_firewall":
            scope_id = manifest.get("scope_id")
            scope_hash = manifest.get("scope_sha256")
            if (
                not isinstance(scope_id, str)
                or not scope_id
                or not isinstance(scope_hash, str)
                or not re.fullmatch(r"[0-9a-f]{64}", scope_hash)
            ):
                raise ValueError("firewall evidence needs scope identity and hash")
            if e["method"] not in {"read-only-authenticated", "synthetic-import"}:
                raise ValueError(
                    "firewall evidence needs authenticated read-only or synthetic method"
                )
            try:
                normalized = normalize_firewall(data)
            except CollectionError as ex:
                raise ValueError(f"firewall collection invalid: {ex}") from ex
            if (
                normalized["observed_utc"] != e["observed_utc"]
                or normalized["completed_utc"] > manifest["as_of_utc"]
            ):
                raise ValueError("firewall evidence timestamps disagree")
            record["completed_utc"] = normalized["completed_utc"]
            record["parser_version"] = normalized["parser_version"]
            collection_errors.extend(
                {"asset_id": e["asset_id"], "source": e["path"], "code": code}
                for code in normalized["collection_errors"]
            )
            candidates = []
            for control in normalized["results"]:
                row = dict(
                    control,
                    asset_id=e["asset_id"],
                    scope_id=scope_id,
                    scope_sha256=scope_hash,
                    observed_utc=normalized["observed_utc"],
                    completed_utc=normalized["completed_utc"],
                    collector=normalized["collector"],
                    collector_version=normalized["collector_version"],
                    parser_version=normalized["parser_version"],
                    source=e["path"],
                    source_sha256=sha,
                    reviewer_disposition="pending",
                )
                control_results.append(row)
                # Fictional collector records demonstrate parsing, never a real finding.
                if e["method"] != "synthetic-import" and control["state"] in {
                    "PASS",
                    "FAIL",
                }:
                    passed = control["state"] == "PASS"
                    candidates.append(
                        {
                            "root_cause": control["control_id"],
                            "title": control["title"],
                            "observation": control["observation"],
                            "status": "observed control"
                            if passed
                            else "potential requiring validation",
                            "priority": "informational" if passed else "unrated",
                            "impact": "Selected effective policy only"
                            if passed
                            else "Potential inbound policy weakness requires contextual review",
                            "recommendation": "Review with asset owner"
                            if not passed
                            else "Recheck after policy changes",
                            "owner": "Asset owner",
                            "verification": "Repeat the scoped effective-policy collection",
                            "residual_risk": "Other rules, paths and future state untested",
                            "reviewer_disposition": "Independent review pending",
                            "original_ids": [control["control_id"]],
                            "evaluation_criteria": control["criterion"],
                            "confidence": control["confidence"],
                            "parser_version": normalized["parser_version"],
                            "evidence_basis": "operator-supplied-raw",
                        }
                    )
        else:
            candidates = extract_candidates(e["kind"], data)
            for item in candidates:
                if e["kind"] == "windows_baseline":
                    basis = (
                        "direct-live" if data.get("basis") == "live" else "historical"
                    )
                elif e["kind"] == "manual":
                    basis = "reviewer-interpretation"
                else:
                    basis = "scanner-candidate"
                # Provenance comes from the adapter and declared collection method,
                # never from a finding field supplied inside the evidence itself.
                item["evidence_basis"] = basis
                if e["kind"] == "windows_baseline":
                    item.setdefault(
                        "evaluation_criteria",
                        "Selected control passed flag is literal true",
                    )
        for item in candidates:
            f = make_finding(
                client,
                e["asset_id"],
                item,
                e["path"],
                e["tool"],
                sha,
                record=record,
                scope_id=manifest.get("scope_id", "unbound"),
            )
            if e["kind"] == "manual":
                if f["status"] in {"observed control", "historical control"}:
                    raise ValueError("manual evidence cannot assert control status")
                disposition = (f["status"], f["priority"])
                if f["id"] in manual_seen and manual_seen[f["id"]] != disposition:
                    raise ValueError("conflicting manual dispositions")
                manual_seen[f["id"]] = disposition
            if f["id"] in findings:
                old = findings[f["id"]]
                if (
                    old["root_cause"] != f["root_cause"]
                    or old["asset_id"] != f["asset_id"]
                ):
                    raise ValueError("stable ID collision")
                if (
                    e["kind"] != "manual"
                    and f["id"] not in manual_seen
                    and (old["status"], old["priority"]) != (f["status"], f["priority"])
                ):
                    unresolved_conflicts.add(f["id"])
                old["evidence"].extend(f["evidence"])
                old["original_ids"] = sorted(
                    set(old["original_ids"] + f["original_ids"])
                )
                if e["kind"] == "manual":
                    unresolved_conflicts.discard(f["id"])
                    f["evidence"] = old["evidence"]
                    f["original_ids"] = old["original_ids"]
                    findings[f["id"]] = f
            else:
                findings[f["id"]] = f
    groups = {}
    for control in control_results:
        groups.setdefault((control["asset_id"], control["control_id"]), []).append(
            control
        )
    for (asset_id, control_id), group in groups.items():
        if len({x["state"] for x in group}) > 1:
            collection_errors.append(
                {
                    "asset_id": asset_id,
                    "source": "multiple",
                    "code": "contradictory_control_evidence",
                }
            )
            for control in group:
                control["state"] = "ERROR"
                control["review_required"] = True
                control["confidence"] = "unresolved"
                control["observation"] = (
                    "Contradictory selected evidence requires review"
                )
            findings.pop(stable_id(client, asset_id, control_id), None)
            unresolved_conflicts.discard(stable_id(client, asset_id, control_id))
    if unresolved_conflicts:
        raise ValueError(
            "conflicting non-manual dispositions require manual adjudication"
        )
    result = {
        "schema": SCHEMA,
        "manifest_sha256": manifest_sha,
        "client_id": client,
        "assessment_id": clean(manifest["assessment_id"], "assessment_id"),
        "as_of_utc": manifest["as_of_utc"],
        "scope": clean(manifest["scope"], "scope"),
        "scope_id": clean(manifest.get("scope_id", "unbound"), "scope_id"),
        "scope_sha256": clean(manifest.get("scope_sha256", "unknown"), "scope_sha256"),
        "limitations": clean(manifest["limitations"], "limitations"),
        "assets": asset_list,
        "evidence": records,
        "findings": sorted(findings.values(), key=lambda x: x["id"]),
        "control_results": control_results,
        "collection_errors": [
            {"asset_id": asset_id, "source": source, "code": code}
            for asset_id, source, code in sorted(
                {
                    (item["asset_id"], item["source"], item["code"])
                    for item in collection_errors
                }
            )
        ],
        "review_status": clean(
            manifest.get("review_status", "pending"), "review_status"
        ),
    }
    return result


def plain(value):
    value = re.sub(
        r"[\x00-\x1f\x7f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069]", " ", str(value)
    )
    value = html.escape(value, quote=False)
    value = re.sub(r"([\\`*_{}\[\]()#+!>|~.:])", r"\\\1", value)
    return "\\" + value if value.startswith("-") else value


def plain_or_missing(value):
    return plain(value) if value else "not supplied"


def markdown(report):
    lines = [
        f"# {plain(report['assessment_id'])}",
        "",
        f"Import/report time: {plain(report['as_of_utc'])}  ",
        f"Independent review: {plain(report['review_status'])}",
        "",
        "## Scope",
        "",
        plain(report["scope"]),
        "",
        "Scope ID: "
        + plain(report["scope_id"])
        + "; declared scope SHA256 (unverified at import): "
        + plain(report["scope_sha256"]),
        "",
        "## Assets",
        "",
    ]
    lines.extend(
        f"- {plain(a['id'])}: {plain(a['description'])}" for a in report["assets"]
    )
    lines.extend(["", "## Findings and controls", ""])
    for f in report["findings"]:
        lines.extend(
            [
                f"### {plain(f['id'])}: {plain(f['title'])}",
                "",
                f"Status: {plain(f['status'])}; priority: {plain(f['priority'])}; asset: {plain(f['asset_id'])}",
                "",
                f"Observation: {plain(f['observation'])}",
                "",
                f"Basis: {plain(f['evidence_basis'])}; collected {plain(f['collection_utc'])}; scope {plain(f['scope_id'])}; parser {plain(f['parser_version'])}; confidence {plain(f['confidence'])}",
                "",
                f"Criterion: {plain(f['evaluation_criteria'])}",
                "",
                f"Impact: {plain(f['impact'])}",
                "",
                f"Controls: {plain_or_missing(f['controls'])}",
                "",
                f"Action: {plain_or_missing(f['recommendation'])} (owner: {plain_or_missing(f['owner'])})",
                "",
                f"Verification: {plain_or_missing(f['verification'])}",
                "",
                f"Residual risk: {plain_or_missing(f['residual_risk'])}",
                "",
                f"Review: {plain_or_missing(f['reviewer_disposition'])}",
                "",
                "Evidence: " + ", ".join(plain(x["source"]) for x in f["evidence"]),
                "",
            ]
        )
    lines.extend(["## Collection results", ""])
    for control in report["control_results"]:
        lines.append(
            f"- {plain(control['asset_id'])} / {plain(control['control_id'])}: {plain(control['state'])}; {plain(control['observation'])}; criterion {plain(control['criterion'])}; source {plain(control['source'])}; review required {plain(control['review_required'])}"
        )
    if not report["control_results"]:
        lines.append("No structured control results imported.")
    lines.extend(
        [
            "",
            "Collection errors: "
            + (
                ", ".join(
                    plain(x["code"])
                    + " ("
                    + plain(x["asset_id"])
                    + "/"
                    + plain(x["source"])
                    + ")"
                    for x in report["collection_errors"]
                )
                if report["collection_errors"]
                else "none"
            ),
            "",
        ]
    )
    lines.extend(["## Evidence provenance", ""])
    for e in report["evidence"]:
        line = f"- {plain(e['path'])}: {plain(e['tool'])} {plain(e['version'])}; method {plain(e['method'])}; observed {plain(e['observed_utc'])}; SHA256 {plain(e['sha256'])}"
        if "basis" in e:
            line += f"; basis {plain(e['basis'])}"
        if "source_sha256" in e:
            line += f"; source SHA256 {plain(e['source_sha256'])}"
        if "source_modified_utc" in e:
            line += f"; source file modified {plain(e['source_modified_utc'])} (not collection time)"
        lines.append(line)
        if "selection_note" in e:
            lines.extend(["", "  Selection: " + plain(e["selection_note"])])
    lines.extend(
        [
            "",
            "## Limitations",
            "",
            plain(report["limitations"]),
            "",
            "An empty finding set does not prove an asset is secure. Scanner candidates require validation.",
            "",
        ]
    )
    return "\n".join(line.rstrip() for line in lines)


def write_private(path, data):
    fd, temporary = tempfile.mkstemp(prefix=".assessment-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    p.add_argument("case", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    if any(part.is_symlink() for part in (a.output, *a.output.parents)):
        raise ValueError("output path must not contain symlinks")
    a.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_IMODE(a.output.stat().st_mode) & 0o077:
        raise ValueError("output directory must be private (0700 or stricter)")
    report = run(a.case)
    write_private(
        a.output / "assessment.json",
        json.dumps(report, indent=2, sort_keys=True) + "\n",
    )
    write_private(a.output / "assessment.md", markdown(report))


if __name__ == "__main__":
    try:
        main()
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        IndexError,
        UnicodeError,
        RecursionError,
        OSError,
        json.JSONDecodeError,
    ) as ex:
        print(f"assessment rejected: {ex}", file=sys.stderr)
        sys.exit(2)
