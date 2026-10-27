"""Signed scope and process-shared execution budgets for the optional SSH collector.

The approval key and budget directory belong to the assessment operator, not a case.
The importer remains offline and does not need either one.
"""

from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

from .assess import read_json, valid_utc

SCOPE_SCHEMA = "aithos.scope/1.0"
MODULES = {"windows-firewall-active"}
METHODS = {"ssh-readonly"}
FIELDS = {
    "schema",
    "scope_id",
    "scope_version",
    "authorization_identity",
    "approval_status",
    "approved_utc",
    "expires_utc",
    "approval_hmac",
    "assets",
    "permitted_methods",
    "read_only",
    "modification_allowed",
    "max_connections",
    "max_requests",
    "max_session_seconds",
    "concurrency_limit",
    "approved_modules",
    "module_hashes",
    "prohibited_operations",
    "network_cidrs",
    "credential_handling",
    "retention_days",
    "max_output_bytes",
    "emergency_stop",
}


class ScopeDenied(ValueError):
    """An operation was outside the signed assessment scope."""


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def utc_now():
    return datetime.now(timezone.utc)


def parse_time(value):
    valid_utc(value)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def require_int(value, name, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ScopeDenied(f"invalid {name}")
    return value


class Scope:
    def __init__(self, document, key, now=None):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ScopeDenied("approval key must be at least 32 bytes")
        if not isinstance(document, dict) or set(document) != FIELDS:
            raise ScopeDenied("scope fields do not match version 1.0")
        if document["schema"] != SCOPE_SCHEMA:
            raise ScopeDenied("unsupported scope schema")
        signature = document["approval_hmac"]
        if not isinstance(signature, str) or not re.fullmatch(
            r"[0-9a-f]{64}", signature
        ):
            raise ScopeDenied("invalid approval signature")
        body = {k: v for k, v in document.items() if k != "approval_hmac"}
        expected = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise ScopeDenied("approval signature mismatch")
        if document["approval_status"] != "approved":
            raise ScopeDenied("scope is not approved")
        for field in ("scope_id", "scope_version", "authorization_identity"):
            if not isinstance(document[field], str) or not re.fullmatch(
                r"[A-Za-z0-9_.@ -]{1,100}", document[field]
            ):
                raise ScopeDenied(f"invalid {field}")
        if document["scope_version"] != "1.0":
            raise ScopeDenied("unsupported scope version")
        approved = parse_time(document["approved_utc"])
        expires = parse_time(document["expires_utc"])
        current = now or utc_now()
        if approved > current or expires <= current or expires <= approved:
            raise ScopeDenied("scope is not currently valid")
        if (
            document["read_only"] is not True
            or document["modification_allowed"] is not False
        ):
            raise ScopeDenied("this executor supports read-only scopes only")
        if document["emergency_stop"] is not True:
            raise ScopeDenied("emergency stop must be enabled")
        if document["credential_handling"] != "existing-ssh-identity":
            raise ScopeDenied("inline or unsupported credential handling")
        for name, minimum, maximum in (
            ("max_connections", 1, 1000),
            ("max_requests", 1, 10000),
            ("max_session_seconds", 1, 86400),
            ("concurrency_limit", 1, 100),
            ("retention_days", 1, 365),
            ("max_output_bytes", 1024, 1048576),
        ):
            require_int(document[name], name, minimum, maximum)
        if document["concurrency_limit"] > document["max_connections"]:
            raise ScopeDenied("concurrency exceeds connection budget")
        methods = document["permitted_methods"]
        modules = document["approved_modules"]
        if (
            not isinstance(methods, list)
            or not methods
            or not all(isinstance(x, str) for x in methods)
            or len(methods) != len(set(methods))
            or not set(methods) <= METHODS
        ):
            raise ScopeDenied("unsupported collection method")
        if (
            not isinstance(modules, list)
            or not modules
            or not all(isinstance(x, str) for x in modules)
            or len(modules) != len(set(modules))
            or not set(modules) <= MODULES
        ):
            raise ScopeDenied("unsupported collection module")
        hashes = document["module_hashes"]
        if (
            not isinstance(hashes, dict)
            or set(hashes) != set(modules)
            or not all(
                isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                for value in hashes.values()
            )
        ):
            raise ScopeDenied("module hashes do not match approved modules")
        prohibited = document["prohibited_operations"]
        required = {"modification", "reboot", "package-upgrade", "intrusive-scan"}
        if (
            not isinstance(prohibited, list)
            or not all(isinstance(x, str) for x in prohibited)
            or not required <= set(prohibited)
        ):
            raise ScopeDenied("mandatory prohibited operations missing")
        cidrs = document["network_cidrs"]
        if not isinstance(cidrs, list) or not cidrs:
            raise ScopeDenied("network restrictions missing")
        try:
            networks = [ipaddress.ip_network(x, strict=True) for x in cidrs]
        except (ValueError, TypeError) as ex:
            raise ScopeDenied("invalid network restriction") from ex
        assets = document["assets"]
        if not isinstance(assets, list) or not assets:
            raise ScopeDenied("authorized assets missing")
        by_id = {}
        for asset in assets:
            if not isinstance(asset, dict) or set(asset) != {
                "id",
                "address",
                "ssh_user",
            }:
                raise ScopeDenied("invalid asset entry")
            if not isinstance(asset["id"], str) or not re.fullmatch(
                r"[a-z][a-z0-9-]{0,63}", asset["id"]
            ):
                raise ScopeDenied("invalid asset identifier")
            if not isinstance(asset["ssh_user"], str) or not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", asset["ssh_user"]
            ):
                raise ScopeDenied("invalid SSH user")
            try:
                address = ipaddress.ip_address(asset["address"])
            except (ValueError, TypeError) as ex:
                raise ScopeDenied("asset must use an exact IP address") from ex
            if not any(address in network for network in networks):
                raise ScopeDenied("asset outside approved networks")
            if asset["id"] in by_id:
                raise ScopeDenied("duplicate asset identifier")
            by_id[asset["id"]] = asset
        self._document = json.loads(canonical(document))
        self._key = key
        self._assets = {name: dict(asset) for name, asset in by_id.items()}
        self.digest = hashlib.sha256(canonical(self._document)).hexdigest()
        self.expires = expires

    @property
    def document(self):
        """A copy prevents callers from widening an already validated scope."""
        return json.loads(canonical(self._document))

    @classmethod
    def load(cls, path, key, now=None):
        path = Path(path)
        if (
            path.is_symlink()
            or not path.is_file()
            or stat.S_IMODE(path.stat().st_mode) & 0o077
        ):
            raise ScopeDenied("scope file must be a private regular file")
        document, _ = read_json(path)
        return cls(document, key, now=now)

    def authorize(self, asset_id, module, method, now=None):
        if (now or utc_now()) >= self.expires:
            raise ScopeDenied("scope expired")
        if asset_id not in self._assets:
            raise ScopeDenied("asset not authorized")
        if (
            method not in self._document["permitted_methods"]
            or module not in self._document["approved_modules"]
        ):
            raise ScopeDenied("method or module not authorized")
        return dict(self._assets[asset_id])


class Budget:
    """A fail-closed ledger. Deploy its parent directory without executor delete rights."""

    def __init__(self, scope, path, now=None):
        self.scope = scope
        self.path = Path(path)
        if (
            self.path.is_symlink()
            or not self.path.is_file()
            or stat.S_IMODE(self.path.stat().st_mode) & 0o077
        ):
            raise ScopeDenied("budget ledger must be a private regular file")
        stream, _ = self._open()
        stream.close()

    @staticmethod
    def initialize(scope, path, now=None):
        path = Path(path)
        if (
            path.is_symlink()
            or not path.parent.is_dir()
            or stat.S_IMODE(path.parent.stat().st_mode) & 0o077
        ):
            raise ScopeDenied("budget parent must be a private directory")
        state = {
            "scope_sha256": scope.digest,
            "started_utc": (now or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "connections_used": 0,
            "requests_used": 0,
            "active": 0,
            "violations": [],
        }
        state["hmac"] = Budget._signature(scope._key, state)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as target:
            target.write(json.dumps(state, sort_keys=True) + "\n")
            target.flush()
            os.fsync(target.fileno())
        return Budget(scope, path, now=now)

    @staticmethod
    def _signature(key, state):
        return hmac.new(
            key,
            canonical({k: v for k, v in state.items() if k != "hmac"}),
            hashlib.sha256,
        ).hexdigest()

    def _open(self):
        fd = os.open(self.path, os.O_RDWR | os.O_NOFOLLOW)
        if (
            not stat.S_ISREG(os.fstat(fd).st_mode)
            or stat.S_IMODE(os.fstat(fd).st_mode) & 0o077
        ):
            os.close(fd)
            raise ScopeDenied("unsafe budget ledger")
        stream = os.fdopen(fd, "r+")
        fcntl.flock(stream, fcntl.LOCK_EX)
        try:
            state = json.load(stream)
            signature = state.get("hmac", "")
            if (
                not isinstance(signature, str)
                or not hmac.compare_digest(
                    signature, self._signature(self.scope._key, state)
                )
                or state.get("scope_sha256") != self.scope.digest
            ):
                raise ScopeDenied("budget ledger integrity failure")
            return stream, state
        except Exception:
            stream.close()
            raise

    def _save(self, stream, state):
        state["hmac"] = self._signature(self.scope._key, state)
        stream.seek(0)
        stream.truncate()
        json.dump(state, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())

    def _reason(self, state, now):
        if (self.path.parent / "STOP").exists():
            return "emergency stop active"
        if now >= self.scope.expires:
            return "scope expired"
        start = parse_time(state["started_utc"])
        if (now - start).total_seconds() >= self.scope.document["max_session_seconds"]:
            return "session duration exceeded"
        if state["connections_used"] >= self.scope.document["max_connections"]:
            return "connection budget exhausted"
        if state["requests_used"] >= self.scope.document["max_requests"]:
            return "request budget exhausted"
        if state["active"] >= self.scope.document["concurrency_limit"]:
            return "concurrency limit reached"
        return None

    def record_violation(self, reason, now=None):
        current = now or utc_now()
        stream, state = self._open()
        with stream:
            state["violations"] = (
                state["violations"]
                + [{"utc": current.strftime("%Y-%m-%dT%H:%M:%SZ"), "reason": reason}]
            )[-100:]
            self._save(stream, state)

    def reserve(self, now=None):
        current = now or utc_now()
        stream, state = self._open()
        with stream:
            reason = self._reason(state, current)
            if reason:
                state["violations"] = (
                    state["violations"]
                    + [
                        {
                            "utc": current.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "reason": reason,
                        }
                    ]
                )[-100:]
                self._save(stream, state)
                raise ScopeDenied(reason)
            state["connections_used"] += 1
            state["requests_used"] += 1
            state["active"] += 1
            self._save(stream, state)
            start = parse_time(state["started_utc"])
            return min(
                (self.scope.expires - current).total_seconds(),
                self.scope.document["max_session_seconds"]
                - (current - start).total_seconds(),
            )

    def release(self):
        stream, state = self._open()
        with stream:
            if type(state["active"]) is not int or state["active"] < 1:
                raise ScopeDenied("budget active count invalid")
            state["active"] -= 1
            self._save(stream, state)

    def snapshot(self):
        stream, state = self._open()
        with stream:
            return {k: v for k, v in state.items() if k != "hmac"}
