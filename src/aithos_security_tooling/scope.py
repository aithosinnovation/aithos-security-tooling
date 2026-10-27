"""Signed scope verification and process-shared budgets for the optional collector."""

import base64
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
import subprocess
import tempfile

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
    "approval_signature",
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
    "budget_directory",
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
    def __init__(
        self,
        document,
        allowed_signers,
        expected_signer_sha256,
        expected_principal,
        now=None,
    ):
        if not isinstance(document, dict) or set(document) != FIELDS:
            raise ScopeDenied("scope fields do not match version 1.0")
        if document["schema"] != SCOPE_SCHEMA:
            raise ScopeDenied("unsupported scope schema")
        for field in ("scope_id", "scope_version", "authorization_identity"):
            if not isinstance(document[field], str) or not re.fullmatch(
                r"[A-Za-z0-9_.@-]{1,100}", document[field]
            ):
                raise ScopeDenied(f"invalid {field}")
        signature = document["approval_signature"]
        if not isinstance(signature, str) or not re.fullmatch(
            r"[A-Za-z0-9+/]+={0,2}", signature
        ):
            raise ScopeDenied("invalid approval signature")
        if len(signature) > 16384:
            raise ScopeDenied("approval signature is oversized")
        if not isinstance(expected_signer_sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", expected_signer_sha256
        ):
            raise ScopeDenied("trusted signer fingerprint is missing or invalid")
        if (
            not isinstance(expected_principal, str)
            or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,100}", expected_principal)
            or document["authorization_identity"] != expected_principal
        ):
            raise ScopeDenied("scope principal differs from independent authorization")
        signer_file = Path(allowed_signers)
        try:
            fd = os.open(signer_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as trusted:
                mode = os.fstat(trusted.fileno()).st_mode
                if not stat.S_ISREG(mode) or stat.S_IMODE(mode) & 0o022:
                    raise ScopeDenied("trusted signer file is unsafe")
                signer_bytes = trusted.read(16385)
            if len(signer_bytes) > 16384:
                raise ScopeDenied("trusted signer file is oversized")
            signer_digest = hashlib.sha256(signer_bytes).hexdigest()
            if not hmac.compare_digest(signer_digest, expected_signer_sha256):
                raise ScopeDenied("trusted signer fingerprint mismatch")
            raw_signature = base64.b64decode(signature, validate=True)
            if not raw_signature.startswith(b"-----BEGIN SSH SIGNATURE-----"):
                raise ValueError("unsupported signature")
            with tempfile.TemporaryDirectory() as temp:
                sig_path = Path(temp) / "scope.sig"
                sig_path.write_bytes(raw_signature)
                signer_copy = Path(temp) / "allowed_signers"
                signer_copy.write_bytes(signer_bytes)
                signer_copy.chmod(0o600)
                result = subprocess.run(  # noqa: S603 - fixed ssh-keygen executable and bounded validated arguments
                    [
                        "/usr/bin/ssh-keygen",
                        "-Y",
                        "verify",
                        "-f",
                        str(signer_copy),
                        "-I",
                        document["authorization_identity"],
                        "-n",
                        "aithos-security-scope",
                        "-s",
                        str(sig_path),
                    ],
                    input=canonical(
                        {k: v for k, v in document.items() if k != "approval_signature"}
                    ),
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
        except ScopeDenied:
            raise
        except (ValueError, OSError, subprocess.TimeoutExpired) as ex:
            raise ScopeDenied("approval signature verification failed") from ex
        if result.returncode != 0:
            raise ScopeDenied("approval signature mismatch")
        if document["approval_status"] != "approved":
            raise ScopeDenied("scope is not approved")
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
        budget_directory = document["budget_directory"]
        if (
            not isinstance(budget_directory, str)
            or len(budget_directory) > 512
            or not Path(budget_directory).is_absolute()
            or ".." in Path(budget_directory).parts
        ):
            raise ScopeDenied("invalid approved budget directory")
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
        self._assets = {name: dict(asset) for name, asset in by_id.items()}
        self.digest = hashlib.sha256(
            canonical(
                {
                    key: value
                    for key, value in self._document.items()
                    if key != "approval_signature"
                }
            )
        ).hexdigest()
        self.signer_sha256 = signer_digest
        self.principal = expected_principal
        self.expires = expires

    @property
    def document(self):
        """A copy prevents callers from widening an already validated scope."""
        return json.loads(canonical(self._document))

    @classmethod
    def load(
        cls, path, allowed_signers, expected_signer_sha256, expected_principal, now=None
    ):
        path = Path(path)
        if (
            path.is_symlink()
            or not path.is_file()
            or stat.S_IMODE(path.stat().st_mode) & 0o077
        ):
            raise ScopeDenied("scope file must be a private regular file")
        document, _ = read_json(path)
        return cls(
            document,
            allowed_signers,
            expected_signer_sha256,
            expected_principal,
            now=now,
        )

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
    """A process-shared ledger bound to one scope digest in a private directory."""

    def __init__(self, scope, directory, ledger_key, now=None):
        if not isinstance(ledger_key, bytes) or len(ledger_key) < 32:
            raise ScopeDenied("ledger key must be at least 32 bytes")
        self.scope = scope
        self._key = ledger_key
        directory = Path(directory)
        if directory != Path(scope.document["budget_directory"]):
            raise ScopeDenied("budget directory differs from signed scope")
        if (
            directory.is_symlink()
            or not directory.is_dir()
            or stat.S_IMODE(directory.stat().st_mode) & 0o077
        ):
            raise ScopeDenied("budget parent must be a private directory")
        self.path = directory / (scope.digest + ".json")
        if (
            self.path.is_symlink()
            or not self.path.is_file()
            or stat.S_IMODE(self.path.stat().st_mode) & 0o077
        ):
            raise ScopeDenied("budget ledger must be a private regular file")
        stream, _ = self._open()
        stream.close()

    @staticmethod
    def initialize(scope, directory, ledger_key, now=None):
        if not isinstance(ledger_key, bytes) or len(ledger_key) < 32:
            raise ScopeDenied("ledger key must be at least 32 bytes")
        directory = Path(directory)
        if directory != Path(scope.document["budget_directory"]):
            raise ScopeDenied("budget directory differs from signed scope")
        path = directory / (scope.digest + ".json")
        if (
            path.is_symlink()
            or directory.is_symlink()
            or not directory.is_dir()
            or stat.S_IMODE(directory.stat().st_mode) & 0o077
        ):
            raise ScopeDenied("budget parent must be a private directory")
        state = {
            "scope_sha256": scope.digest,
            "signer_sha256": scope.signer_sha256,
            "authorization_identity": scope.principal,
            "started_utc": (now or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "connections_used": 0,
            "requests_used": 0,
            "active": 0,
            "violations": [],
        }
        state["hmac"] = Budget._signature(ledger_key, state)
        try:
            fd = os.open(
                path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
        except FileExistsError as ex:
            raise ScopeDenied("scope budget already initialized") from ex
        with os.fdopen(fd, "w") as target:
            target.write(json.dumps(state, sort_keys=True) + "\n")
            target.flush()
            os.fsync(target.fileno())
        return Budget(scope, directory, ledger_key, now=now)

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
            try:
                state = json.load(stream)
            except (json.JSONDecodeError, UnicodeDecodeError) as ex:
                raise ScopeDenied("budget ledger is unreadable") from ex
            if not isinstance(state, dict):
                raise ScopeDenied("budget ledger is not an object")
            signature = state.get("hmac", "")
            if (
                not isinstance(signature, str)
                or not hmac.compare_digest(signature, self._signature(self._key, state))
                or state.get("scope_sha256") != self.scope.digest
                or state.get("signer_sha256") != self.scope.signer_sha256
                or state.get("authorization_identity") != self.scope.principal
            ):
                raise ScopeDenied("budget ledger integrity failure")
            return stream, state
        except Exception:
            stream.close()
            raise

    def _save(self, stream, state):
        state["hmac"] = self._signature(self._key, state)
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
