"""Optional, scope-gated read-only collector. Never used by the offline importer."""

import base64
from dataclasses import dataclass
import hashlib
from importlib import resources
import os
from pathlib import Path
import resource
import stat
import subprocess
import tempfile
import time

from .firewall import CollectionError, normalize, parse_json, PROFILES, PARSER_VERSION
from .scope import ScopeDenied, utc_now


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes = b""
    error_code: str = ""


def limited_run(argv, timeout, max_output_bytes, directory):
    """Run a fixed argv without a shell; bound time and each output file."""

    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (max_output_bytes, max_output_bytes))

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", ""),
        "LANG": "C",
    }
    if "SSH_AUTH_SOCK" in os.environ:
        env["SSH_AUTH_SOCK"] = os.environ["SSH_AUTH_SOCK"]
    if (directory / "STOP").exists():
        return CommandResult(-1, b"", b"", "emergency_stop")
    with (
        tempfile.TemporaryFile(dir=directory) as stdout,
        tempfile.TemporaryFile(dir=directory) as stderr,
    ):
        try:
            process = subprocess.Popen(  # noqa: S603 - fixed argv plus signed numeric target; no shell
                argv,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                env=env,
                preexec_fn=limit_output,
            )
        except OSError:
            return CommandResult(-1, b"", b"", "transport_launch_error")
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            if (directory / "STOP").exists():
                process.kill()
                process.wait()
                return CommandResult(-1, b"", b"", "emergency_stop")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.kill()
                process.wait()
                return CommandResult(-1, b"", b"", "timeout")
            try:
                process.wait(timeout=min(0.2, remaining))
            except subprocess.TimeoutExpired:
                pass
        stdout.seek(0)
        stderr.seek(0)
        output = stdout.read(max_output_bytes + 1)
        errors = stderr.read(max_output_bytes + 1)
    if (
        len(output) > max_output_bytes
        or len(errors) > max_output_bytes
        or process.returncode != 0
        and (len(output) == max_output_bytes or len(errors) == max_output_bytes)
    ):
        return CommandResult(process.returncode, b"", b"", "output_limit")
    return CommandResult(process.returncode, output, errors)


def error_results(code, scope, asset_id, raw_path=None, raw_hash="unknown"):
    """Transport and parser errors are collection results, not vulnerabilities."""
    return {
        "schema": "aithos.control-results/1.0",
        "parser_version": PARSER_VERSION,
        "collector": "windows-firewall-active",
        "collector_version": "1.0.0",
        "observed_utc": "unknown",
        "completed_utc": "unknown",
        "scope_id": scope.document["scope_id"],
        "scope_sha256": scope.digest,
        "signer_sha256": scope.signer_sha256,
        "authorization_identity": scope.principal,
        "asset_id": asset_id,
        "source_sha256": raw_hash,
        "raw_evidence_file": raw_path.name if raw_path else None,
        "results": [
            {
                "control_id": f"firewall_{name.lower()}",
                "title": f"{name} firewall effective inbound policy",
                "state": "ERROR",
                "observation": "Collection failed before a reliable policy observation",
                "criterion": "ActiveStore Enabled=1 and DefaultInboundAction=4 (Block)",
                "confidence": "unresolved",
                "review_required": True,
            }
            for name in PROFILES
        ],
        "collection_errors": [code],
        "review_required": True,
    }


class ScopeExecutor:
    def __init__(self, scope, budget, evidence_dir, runner=limited_run, clock=utc_now):
        if budget.scope.digest != scope.digest:
            raise ScopeDenied("budget belongs to another scope")
        evidence_dir = Path(evidence_dir)
        if (
            evidence_dir.is_symlink()
            or not evidence_dir.is_dir()
            or stat.S_IMODE(evidence_dir.stat().st_mode) & 0o077
        ):
            raise ScopeDenied("evidence directory must be private")
        self.scope = scope
        self.budget = budget
        self.evidence_dir = evidence_dir
        self.runner = runner
        self.clock = clock

    def _preserve_raw(self, asset_id, raw):
        if not raw:
            return None
        fd, path = tempfile.mkstemp(
            prefix=f"{asset_id}-firewall-", suffix=".json", dir=self.evidence_dir
        )
        with os.fdopen(fd, "wb") as target:
            target.write(raw)
            target.flush()
            os.fsync(target.fileno())
        return Path(path)

    def collect_firewall(
        self, asset_id, module="windows-firewall-active", method="ssh-readonly"
    ):
        now = self.clock()
        try:
            asset = self.scope.authorize(asset_id, module, method, now=now)
        except ScopeDenied as ex:
            self.budget.record_violation(str(ex), now=now)
            raise
        script_bytes = (
            resources.files("aithos_security_tooling.collectors")
            .joinpath("windows_firewall.ps1")
            .read_bytes()
        )
        if (
            hashlib.sha256(script_bytes).hexdigest()
            != self.scope.document["module_hashes"][module]
        ):
            self.budget.record_violation("collector revision mismatch", now=now)
            raise ScopeDenied("collector revision mismatch")
        ssh = Path("/usr/bin/ssh")
        if not ssh.is_file():
            self.budget.record_violation("approved SSH executable unavailable", now=now)
            raise ScopeDenied("approved SSH executable unavailable")
        timeout = min(60, self.budget.reserve(now=now))
        try:
            encoded = base64.b64encode(
                script_bytes.decode("utf-8").encode("utf-16le")
            ).decode("ascii")
            target = f"{asset['ssh_user']}@{asset['address']}"
            argv = [
                str(ssh),
                "-F",
                "/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "UpdateHostKeys=no",
                "-o",
                "CheckHostIP=yes",
                "-o",
                "ProxyCommand=none",
                "-o",
                "ProxyJump=none",
                "-o",
                "ControlMaster=no",
                "-o",
                "ControlPath=none",
                "-o",
                "CanonicalizeHostname=no",
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "ConnectionAttempts=1",
                "-o",
                "ServerAliveInterval=5",
                "-o",
                "ServerAliveCountMax=1",
                "-T",
                target,
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                encoded,
            ]
            result = self.runner(
                argv,
                timeout,
                self.scope.document["max_output_bytes"],
                self.budget.path.parent,
            )
            raw_path = self._preserve_raw(asset_id, result.stdout)
            raw_hash = (
                hashlib.sha256(result.stdout).hexdigest()
                if result.stdout
                else "unknown"
            )
            if result.error_code:
                return error_results(
                    result.error_code, self.scope, asset_id, raw_path, raw_hash
                )
            if result.returncode != 0:
                return error_results(
                    "collector_exit_nonzero", self.scope, asset_id, raw_path, raw_hash
                )
            try:
                parsed = normalize(parse_json(result.stdout))
            except CollectionError:
                return error_results(
                    "collector_output_invalid", self.scope, asset_id, raw_path, raw_hash
                )
            parsed.update(
                scope_id=self.scope.document["scope_id"],
                scope_sha256=self.scope.digest,
                signer_sha256=self.scope.signer_sha256,
                authorization_identity=self.scope.principal,
                asset_id=asset_id,
                source_sha256=raw_hash,
                raw_evidence_file=raw_path.name if raw_path else None,
            )
            return parsed
        finally:
            self.budget.release()
