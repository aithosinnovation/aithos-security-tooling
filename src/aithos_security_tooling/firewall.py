"""Fail-closed interpretation of the reviewed Windows Firewall collector output."""

import json
from datetime import datetime
import re


PROFILES = ("Domain", "Private", "Public")
CRITERION = "ActiveStore Enabled=1 and DefaultInboundAction=4 (Block)"
PARSER_VERSION = "1.0.0"


class CollectionError(ValueError):
    """Malformed collector output, never a security finding."""


def valid_utc(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value
    ):
        raise ValueError("invalid UTC timestamp")
    datetime.fromisoformat(value.replace("Z", "+00:00"))


def parse_json(raw):
    if not isinstance(raw, bytes) or len(raw) > 65536:
        raise CollectionError("collector output must be bounded bytes")

    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise CollectionError("duplicate collector JSON key")
            result[key] = value
        return result

    try:
        return json.loads(
            raw.decode("utf-8-sig"),
            object_pairs_hook=unique_pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(
                CollectionError("non-finite collector value")
            ),
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as ex:
        raise CollectionError("malformed collector JSON") from ex


def normalize(data):
    fields = {
        "schema",
        "collector",
        "collector_version",
        "observed_utc",
        "completed_utc",
        "policy_store",
        "collection_status",
        "profiles",
        "error_code",
    }
    if not isinstance(data, dict) or set(data) != fields:
        raise CollectionError("collector fields do not match version 1.0")
    if (
        data["schema"] != "aithos.windows-firewall/1.0"
        or data["collector"] != "windows-firewall-active"
        or data["collector_version"] != "1.0.0"
    ):
        raise CollectionError("unsupported collector identity")
    if data["policy_store"] != "ActiveStore":
        raise CollectionError("effective policy store was not queried")
    try:
        valid_utc(data["observed_utc"])
        valid_utc(data["completed_utc"])
    except ValueError as ex:
        raise CollectionError("collector timestamps missing or invalid") from ex
    if data["completed_utc"] < data["observed_utc"]:
        raise CollectionError("collector time order is invalid")
    status = data["collection_status"]
    if status not in {"ok", "error", "not_tested"} or not isinstance(
        data["profiles"], list
    ):
        raise CollectionError("invalid collection state")
    if status == "ok" and data["error_code"] is not None:
        raise CollectionError("success contains an error code")
    if status != "ok" and (
        data["profiles"]
        or not isinstance(data["error_code"], str)
        or not data["error_code"]
    ):
        raise CollectionError("failed or skipped collection has inconsistent output")
    if (status == "error" and data["error_code"] != "firewall_query_failed") or (
        status == "not_tested" and data["error_code"] != "skipped_by_scope"
    ):
        raise CollectionError("unsupported collection error code")
    groups = {name: [] for name in PROFILES}
    errors = []
    if status == "ok":
        for profile in data["profiles"]:
            if not isinstance(profile, dict) or set(profile) != {
                "name",
                "enabled",
                "default_inbound_action",
            }:
                errors.append("malformed_profile")
                continue
            if profile["name"] not in groups:
                errors.append("unexpected_profile")
                continue
            groups[profile["name"]].append(profile)
    elif status == "error":
        errors.append(data["error_code"])
    results = []
    for name in PROFILES:
        group = groups[name]
        state = "ERROR"
        observation = "Collection did not establish this profile state"
        if status == "not_tested":
            state = "NOT_TESTED"
            observation = "Collection explicitly skipped"
        elif status == "ok" and len(group) == 1:
            enabled = group[0]["enabled"]
            action = group[0]["default_inbound_action"]
            if (
                type(enabled) is int
                and enabled in (0, 1)
                and type(action) is int
                and action in (0, 2, 4)
            ):
                observation = (
                    f"ActiveStore Enabled={enabled}; DefaultInboundAction={action}"
                )
                if action == 0:
                    errors.append("inbound_action_not_configured")
                else:
                    state = "PASS" if enabled == 1 and action == 4 else "FAIL"
            else:
                errors.append("invalid_profile_value")
        elif status == "ok":
            errors.append("missing_profile" if not group else "duplicate_profile")
        results.append(
            {
                "control_id": f"firewall_{name.lower()}",
                "title": f"{name} firewall effective inbound policy",
                "state": state,
                "observation": observation,
                "criterion": CRITERION,
                "confidence": "parsed-selected-field-unverified"
                if state in ("PASS", "FAIL")
                else "unresolved",
                "review_required": state in ("ERROR", "FAIL"),
            }
        )
    if status == "ok" and errors:
        for item in results:
            item["state"] = "ERROR"
            item["observation"] = (
                "Incomplete or contradictory policy collection requires review"
            )
            item["confidence"] = "unresolved"
            item["review_required"] = True
    return {
        "schema": "aithos.control-results/1.0",
        "parser_version": PARSER_VERSION,
        "collector": data["collector"],
        "collector_version": data["collector_version"],
        "observed_utc": data["observed_utc"],
        "completed_utc": data["completed_utc"],
        "results": results,
        "collection_errors": sorted(set(errors)),
        "review_required": bool(errors) or any(x["review_required"] for x in results),
    }
