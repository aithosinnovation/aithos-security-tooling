from datetime import datetime, timezone, timedelta
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import threading
import unittest

from aithos_security_tooling.executor import CommandResult, ScopeExecutor
from aithos_security_tooling.scope import Budget, Scope, ScopeDenied, canonical

KEY = b"synthetic-test-approval-key-only-32bytes!!"
NOW = datetime(2026, 10, 27, 12, 0, tzinfo=timezone.utc)
FIREWALL = Path(__file__).parent / "fixtures/firewall/pass.json"
SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "src/aithos_security_tooling/collectors/windows_firewall.ps1"
)


def signed_scope(**changes):
    document = {
        "schema": "aithos.scope/1.0",
        "scope_id": "fictional-scope",
        "scope_version": "1.0",
        "authorization_identity": "Synthetic owner",
        "approval_status": "approved",
        "approved_utc": "2026-10-27T11:00:00Z",
        "expires_utc": "2026-10-27T13:00:00Z",
        "assets": [{"id": "demo", "address": "192.0.2.10", "ssh_user": "fixture"}],
        "permitted_methods": ["ssh-readonly"],
        "read_only": True,
        "modification_allowed": False,
        "max_connections": 1,
        "max_requests": 1,
        "max_session_seconds": 3600,
        "concurrency_limit": 1,
        "approved_modules": ["windows-firewall-active"],
        "module_hashes": {
            "windows-firewall-active": hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
        },
        "prohibited_operations": [
            "modification",
            "reboot",
            "package-upgrade",
            "intrusive-scan",
        ],
        "network_cidrs": ["192.0.2.0/24"],
        "credential_handling": "existing-ssh-identity",
        "retention_days": 30,
        "max_output_bytes": 65536,
        "emergency_stop": True,
    }
    document.update(changes)
    document["approval_hmac"] = hmac.new(
        KEY, canonical(document), hashlib.sha256
    ).hexdigest()
    return document


def setup_execution(temp, document=None, runner=None, now=NOW):
    scope = Scope(document or signed_scope(), KEY, now=now)
    budget = Budget.initialize(scope, Path(temp) / "ledger.json", now=now)
    evidence = Path(temp) / "raw"
    evidence.mkdir(mode=0o700)
    calls = []

    def fake(argv, timeout, max_bytes, directory):
        calls.append(argv)
        if runner:
            return runner(argv, timeout, max_bytes, directory)
        return CommandResult(0, FIREWALL.read_bytes())

    return (
        scope,
        budget,
        ScopeExecutor(scope, budget, evidence, runner=fake, clock=lambda: now),
        calls,
    )


class ScopeTests(unittest.TestCase):
    def test_validated_scope_is_snapshot_not_mutable_input(self):
        data = signed_scope()
        scope = Scope(data, KEY, now=NOW)
        data["max_connections"] = 500
        data["assets"][0]["address"] = "203.0.113.10"
        external_copy = scope.document
        external_copy["max_connections"] = 500
        self.assertEqual(scope.document["max_connections"], 1)
        self.assertEqual(
            scope.authorize("demo", "windows-firewall-active", "ssh-readonly", now=NOW)[
                "address"
            ],
            "192.0.2.10",
        )

    def test_signed_scope_rejects_tampering_and_failed_approval(self):
        data = signed_scope()
        data["max_connections"] = 99
        with self.assertRaisesRegex(ScopeDenied, "signature mismatch"):
            Scope(data, KEY, now=NOW)
        for change in (
            {"approval_status": "pending"},
            {"expires_utc": "2026-10-27T11:59:59Z"},
            {"modification_allowed": True},
            {"credential_handling": "inline-password"},
            {"approved_modules": ["reboot"]},
        ):
            with self.subTest(change=change), self.assertRaises(ScopeDenied):
                Scope(signed_scope(**change), KEY, now=NOW)

    def test_unauthorized_host_and_method_never_launch(self):
        with tempfile.TemporaryDirectory() as temp:
            _, budget, executor, calls = setup_execution(temp)
            with self.assertRaisesRegex(ScopeDenied, "asset not authorized"):
                executor.collect_firewall("other")
            with self.assertRaisesRegex(ScopeDenied, "method or module not authorized"):
                executor.collect_firewall("demo", module="unreviewed")
            self.assertEqual(calls, [])
            self.assertEqual(budget.snapshot()["connections_used"], 0)
            self.assertEqual(len(budget.snapshot()["violations"]), 2)
        with self.assertRaisesRegex(ScopeDenied, "outside approved networks"):
            Scope(
                signed_scope(
                    assets=[
                        {"id": "demo", "address": "203.0.113.10", "ssh_user": "fixture"}
                    ]
                ),
                KEY,
                now=NOW,
            )

    def test_collector_revision_mismatch_never_connects(self):
        with tempfile.TemporaryDirectory() as temp:
            document = signed_scope(module_hashes={"windows-firewall-active": "a" * 64})
            _, budget, executor, calls = setup_execution(temp, document=document)
            with self.assertRaisesRegex(ScopeDenied, "collector revision mismatch"):
                executor.collect_firewall("demo")
            self.assertEqual(calls, [])
            self.assertEqual(budget.snapshot()["connections_used"], 0)
            self.assertEqual(len(budget.snapshot()["violations"]), 1)

    def test_shared_sequential_budget_and_failed_attempts_consume_it(self):
        with tempfile.TemporaryDirectory() as temp:
            scope, budget, executor, calls = setup_execution(
                temp, runner=lambda *_: CommandResult(255, b"", b"private error")
            )
            report = executor.collect_firewall("demo")
            self.assertEqual([x["state"] for x in report["results"]], ["ERROR"] * 3)
            self.assertEqual(report["collection_errors"], ["collector_exit_nonzero"])
            second = ScopeExecutor(
                scope,
                Budget(scope, Path(temp) / "ledger.json", now=NOW),
                executor.evidence_dir,
                runner=lambda *_: CommandResult(0, FIREWALL.read_bytes()),
                clock=lambda: NOW,
            )
            with self.assertRaisesRegex(ScopeDenied, "connection budget exhausted"):
                second.collect_firewall("demo")
            self.assertEqual(len(calls), 1)
            self.assertEqual(budget.snapshot()["connections_used"], 1)
            self.assertEqual(len(budget.snapshot()["violations"]), 1)

    def test_raw_evidence_is_private_even_when_parser_rejects_it(self):
        with tempfile.TemporaryDirectory() as temp:
            _, _, executor, _ = setup_execution(
                temp, runner=lambda *_: CommandResult(0, b"invalid collector output")
            )
            result = executor.collect_firewall("demo")
            self.assertEqual(result["collection_errors"], ["collector_output_invalid"])
            raw = Path(result["raw_evidence_path"])
            self.assertEqual(raw.parent, executor.evidence_dir)
            self.assertEqual(raw.stat().st_mode & 0o777, 0o600)
            self.assertEqual(raw.read_bytes(), b"invalid collector output")
            self.assertEqual(
                result["source_sha256"], hashlib.sha256(raw.read_bytes()).hexdigest()
            )

    def test_command_uses_fixed_ssh_options_and_signed_target(self):
        with tempfile.TemporaryDirectory() as temp:
            _, _, executor, calls = setup_execution(temp)
            result = executor.collect_firewall("demo")
            self.assertEqual([x["state"] for x in result["results"]], ["PASS"] * 3)
            argv = calls[0]
            self.assertEqual(argv[0], "/usr/bin/ssh")
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("ProxyCommand=none", argv)
            self.assertIn("fixture@192.0.2.10", argv)
            self.assertNotIn("sh", argv)

    def test_parallel_attempt_respects_shared_concurrency_limit(self):
        entered = threading.Event()
        release = threading.Event()

        def blocking_runner(*_):
            entered.set()
            release.wait(2)
            return CommandResult(0, FIREWALL.read_bytes())

        with tempfile.TemporaryDirectory() as temp:
            document = signed_scope(max_connections=2, max_requests=2)
            scope, budget, executor, _ = setup_execution(
                temp, document=document, runner=blocking_runner
            )
            worker = threading.Thread(target=lambda: executor.collect_firewall("demo"))
            worker.start()
            self.assertTrue(entered.wait(1))
            other = ScopeExecutor(
                scope,
                Budget(scope, Path(temp) / "ledger.json", now=NOW),
                executor.evidence_dir,
                runner=blocking_runner,
                clock=lambda: NOW,
            )
            with self.assertRaisesRegex(ScopeDenied, "concurrency limit reached"):
                other.collect_firewall("demo")
            release.set()
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(budget.snapshot()["connections_used"], 1)
            self.assertEqual(budget.snapshot()["active"], 0)

    def test_emergency_stop_duration_and_missing_ledger_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            scope, budget, executor, calls = setup_execution(
                temp, document=signed_scope(max_session_seconds=1)
            )
            (Path(temp) / "STOP").write_text("stop")
            with self.assertRaisesRegex(ScopeDenied, "emergency stop"):
                executor.collect_firewall("demo")
            self.assertEqual(calls, [])
            (Path(temp) / "STOP").unlink()
            late = NOW + timedelta(seconds=2)
            with self.assertRaisesRegex(ScopeDenied, "session duration"):
                ScopeExecutor(
                    scope,
                    budget,
                    executor.evidence_dir,
                    runner=lambda *_: None,
                    clock=lambda: late,
                ).collect_firewall("demo")
            (Path(temp) / "ledger.json").unlink()
            with self.assertRaises(ScopeDenied):
                Budget(scope, Path(temp) / "ledger.json", now=NOW)

    def test_signed_scope_file_must_be_private(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "scope.json"
            path.write_text(json.dumps(signed_scope()))
            with self.assertRaisesRegex(ScopeDenied, "private regular file"):
                Scope.load(path, KEY, now=NOW)
            path.chmod(0o600)
            self.assertEqual(
                Scope.load(path, KEY, now=NOW).document["scope_id"], "fictional-scope"
            )


if __name__ == "__main__":
    unittest.main()
