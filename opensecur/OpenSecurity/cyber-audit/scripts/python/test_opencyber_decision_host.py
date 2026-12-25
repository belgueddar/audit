import base64
import io
import json
import os
import ssl
import stat
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import opencyber_decision_host as host


class DecisionHostTest(unittest.TestCase):
    def test_native_framing_round_trip(self):
        inbound = io.BytesIO(b"\x02\x00\x00\x00{}")
        frame = host.read_frame(inbound)
        self.assertEqual(frame, b"{}")
        outbound = io.BytesIO()
        host.write_frame(outbound, host.success("PING", {"status": "PONG"}))
        encoded = outbound.getvalue()
        length = int.from_bytes(encoded[:4], "little")
        payload = json.loads(encoded[4:4 + length])
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["payload"]["status"], "PONG")

    def test_ping_reports_config_and_default_model_without_exposing_key(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_cfg = os.path.join(tmpdir, "missing.json")
            with patch.dict(os.environ, {host.API_KEY_ENV: "", host.CONFIG_PATH_ENV: missing_cfg}, clear=False):
                response = host.handle_request({"action": "PING"})
            self.assertFalse(response["payload"]["geminiConfigured"])
            self.assertEqual(response["payload"]["model"], "gemini-3.5-flash-lite")

            with patch.dict(os.environ, {host.API_KEY_ENV: "test-secret", host.CONFIG_PATH_ENV: missing_cfg}, clear=False):
                response = host.handle_request({"action": "PING"})
            self.assertTrue(response["payload"]["geminiConfigured"])
            self.assertNotIn("test-secret", str(response))

    def test_request_body_uses_system_instruction_schema_and_skips_thought_parts(self):
        body = host.build_gemini_request_body("gemini-3.5-flash-lite", "image/jpeg", "AAAA")
        self.assertIn("systemInstruction", body)
        self.assertIn("responseJsonSchema", body["generationConfig"])
        self.assertNotIn("temperature", body["generationConfig"])
        self.assertEqual(body["generationConfig"]["maxOutputTokens"], 2048)
        self.assertEqual(body["generationConfig"]["thinkingConfig"]["thinkingLevel"], "MINIMAL")

        extracted = host.response_text({
            "candidates": [{
                "content": {
                    "parts": [
                        {"text": "internal reasoning", "thought": True},
                        {"text": "{\"riskDetected\":false}"},
                    ]
                }
            }]
        })
        self.assertEqual(extracted, "{\"riskDetected\":false}")

    def test_validation_rejects_malformed_and_sensitive_values_are_redacted(self):
        assessment = {
            "riskDetected": True,
            "category": "ENV_SECRET",
            "severity": "HIGH",
            "title": "Password=example",
            "summary": "User user@example.test saw card 4111 1111 1111 1111",
            "recommendedAction": "Rotate the token abcdefghijklmnopqrstuvwxyz123456",
            "confidence": 0.95,
        }
        result = host.validate_assessment(assessment)
        self.assertNotIn("example", result["title"])
        self.assertNotIn("user@example.test", result["summary"])
        self.assertNotIn("4111", result["summary"])
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz123456", result["recommendedAction"])

        malformed = dict(assessment)
        malformed["confidence"] = True
        with self.assertRaises(ValueError):
            host.validate_assessment(malformed)

    def test_screenshot_limits_mime_type_and_policy_disable(self):
        with patch.dict(os.environ, {host.API_KEY_ENV: "test-key", host.DISABLED_ENV: "0"}, clear=False):
            with self.assertRaisesRegex(ValueError, "Unsupported"):
                host.analyze_screenshot("text/plain", base64.b64encode(b"image").decode())
            oversized = base64.b64encode(b"x" * (host.MAX_IMAGE_BYTES + 1)).decode()
            with self.assertRaisesRegex(ValueError, "500 KiB"):
                host.analyze_screenshot("image/jpeg", oversized)

        with patch.dict(os.environ, {host.API_KEY_ENV: "test-key", host.DISABLED_ENV: "1"}, clear=False):
            with self.assertRaisesRegex(ValueError, "disabled"):
                host.analyze_screenshot("image/jpeg", base64.b64encode(b"img").decode())

    def test_config_file_permissions_symlink_rejection_and_unexpected_errors(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = os.path.join(tmpdir, "decision.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"geminiApiKey": "file-secret-key", "geminiModel": "gemini-3.5-flash-lite"}, fh)
            os.chmod(cfg, 0o600)
            with patch.dict(os.environ, {host.API_KEY_ENV: "", host.CONFIG_PATH_ENV: cfg}, clear=False):
                api_key, model = host.load_gemini_credentials()
                self.assertEqual(api_key, "file-secret-key")
                self.assertEqual(model, "gemini-3.5-flash-lite")

            if os.name != "nt":
                # Symlink must be rejected
                link_path = os.path.join(tmpdir, "symlink.json")
                os.symlink(cfg, link_path)
                with patch.dict(os.environ, {host.API_KEY_ENV: "", host.CONFIG_PATH_ENV: link_path}, clear=False):
                    api_key, _ = host.load_gemini_credentials()
                    self.assertEqual(api_key, "")

                # World/group-readable file must be rejected
                os.chmod(cfg, 0o644)
                with patch.dict(os.environ, {host.API_KEY_ENV: "", host.CONFIG_PATH_ENV: cfg}, clear=False):
                    api_key, _ = host.load_gemini_credentials()
                    self.assertEqual(api_key, "")

        with patch.object(host, "analyze_screenshot", side_effect=ssl.SSLError("tls failure")):
            resp = host.handle_request({
                "action": "ANALYZE_SCREENSHOT",
                "imageMimeType": "image/jpeg",
                "imageData": "abc",
            })
            self.assertFalse(resp["ok"])
            self.assertEqual(resp["action"], "ANALYZE_SCREENSHOT")

    def test_oversized_config_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            big_cfg = os.path.join(tmpdir, "big.json")
            with open(big_cfg, "w", encoding="utf-8") as fh:
                json.dump({"geminiApiKey": "x" * (host.MAX_CONFIG_BYTES + 1024)}, fh)
            os.chmod(big_cfg, 0o600)
            with patch.dict(os.environ, {host.API_KEY_ENV: "", host.CONFIG_PATH_ENV: big_cfg}, clear=False):
                api_key, _ = host.load_gemini_credentials()
                self.assertEqual(api_key, "")

    def test_null_json_fields_never_become_literal_none_and_headers_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = os.path.join(tmpdir, "nulls.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"geminiApiKey": None, "geminiApiKeyDpapi": None, "geminiModel": None}, fh)
            os.chmod(cfg, 0o600)
            with patch.dict(os.environ, {host.API_KEY_ENV: "", host.CONFIG_PATH_ENV: cfg}, clear=False):
                api_key, model, disabled = host.load_gemini_settings()
                self.assertEqual(api_key, "")
                self.assertEqual(model, host.DEFAULT_MODEL)
                self.assertFalse(disabled)

        null_action = host.handle_request({"action": None})
        self.assertFalse(null_action["ok"])
        self.assertEqual(null_action["action"], "UNKNOWN")

        sanitized = host.sanitize(
            "Enable Content-Security-Policy and Strict-Transport-Security; revoke AIzaSyD1234567890abcdef12345",
            240,
        )
        self.assertIn("Content-Security-Policy", sanitized)
        self.assertIn("Strict-Transport-Security", sanitized)
        self.assertNotIn("AIzaSyD1234567890abcdef12345", sanitized)
        self.assertIn("[redacted token]", sanitized)

    def test_redacts_quoted_multiword_secrets_and_rejects_dot_model_names(self):
        redacted_dq = host.sanitize('Login failed with password="my secret pass" today', 240)
        self.assertNotIn("my secret pass", redacted_dq)
        self.assertNotIn("secret", redacted_dq)
        self.assertIn("password=[redacted]", redacted_dq)

        redacted_sq = host.sanitize("api_key='alpha beta gamma' expired", 240)
        self.assertNotIn("alpha beta gamma", redacted_sq)
        self.assertIn("api_key=[redacted]", redacted_sq)

        for bad_model in (".", "..", "-gemini", ".hidden"):
            self.assertIsNone(host.MODEL_NAME.fullmatch(bad_model))
        self.assertIsNotNone(host.MODEL_NAME.fullmatch("gemini-3.5-flash-lite"))

        self.assertTrue(host._is_unsafe_windows_config_path(r"\\.\pipe\opencyber"))
        self.assertTrue(host._is_unsafe_windows_config_path(r"\\?\PIPE\opencyber"))

    def test_normalizes_no_risk_and_handles_broken_pipe(self):
        normalized = host.validate_assessment({
            "riskDetected": False,
            "category": "OTHER",
            "severity": "LOW",
            "title": "No credential exposure visible",
            "summary": "The active tab does not expose secrets or malicious prompts.",
            "recommendedAction": "No action needed.",
            "confidence": 0.9,
        })
        self.assertFalse(normalized["riskDetected"])
        self.assertEqual(normalized["category"], "NONE")
        self.assertEqual(normalized["severity"], "INFORMATIONAL")

        frame_payload = json.dumps({"action": "PING"}).encode("utf-8")
        raw_in = len(frame_payload).to_bytes(4, "little") + frame_payload

        class FakeStdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

        class BrokenStdout:
            def __init__(self):
                self.buffer = self

            def write(self, _data):
                raise BrokenPipeError("pipe closed")

            def flush(self):
                pass

        with patch.object(host.sys, "stdin", FakeStdin(raw_in)), \
             patch.object(host.sys, "stdout", BrokenStdout()):
            host.main()

    def test_unbuffered_short_reads_and_pro_model_thinking_level(self):
        big_payload = json.dumps({"action": "ANALYZE_SCREENSHOT", "blob": "A" * 100_000}).encode("utf-8")
        wire = len(big_payload).to_bytes(4, "little") + big_payload

        class ShortReadStream:
            def __init__(self, raw):
                self._raw = raw
                self._pos = 0

            def read(self, n):
                if self._pos >= len(self._raw):
                    return b""
                # Simulate unbuffered OS pipe returning at most 1024 bytes per read() syscall
                step = min(n, 1024, len(self._raw) - self._pos)
                out = self._raw[self._pos:self._pos + step]
                self._pos += step
                return out

        reassembled = host.read_frame(ShortReadStream(wire))
        self.assertEqual(reassembled, big_payload)

        pro_body = host.build_gemini_request_body("gemini-3.1-pro-preview", "image/jpeg", "AAAA")
        self.assertEqual(pro_body["generationConfig"]["thinkingConfig"]["thinkingLevel"], "LOW")

        for g4_tier in ("gemini-3.8-flash", "gemini-4-hydrogen", "gemini-4-argon", "gemini-4-carbon"):
            g4_body = host.build_gemini_request_body(g4_tier, "image/jpeg", "AAAA")
            self.assertEqual(g4_body["generationConfig"]["thinkingConfig"]["thinkingLevel"], "LOW")

        lite_body = host.build_gemini_request_body("gemini-3.5-flash-lite", "image/jpeg", "AAAA")
        self.assertEqual(lite_body["generationConfig"]["thinkingConfig"]["thinkingLevel"], "MINIMAL")

    def test_no_redirect_handler_and_http_transport_paths(self):
        handler = host.NoRedirectHandler()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example"))

        img_b64 = base64.b64encode(b"\xff\xd8\xff\xe0fakejpeg").decode("ascii")

        class FakeResponse:
            def __init__(self, raw_bytes):
                self._raw = raw_bytes

            def read(self, n=-1):
                return self._raw[:n] if n >= 0 else self._raw

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        class FakeOpener:
            def __init__(self, outcome):
                self._outcome = outcome

            def open(self, _req, timeout=None):
                if isinstance(self._outcome, Exception):
                    raise self._outcome
                return FakeResponse(self._outcome)

        with tempfile.TemporaryDirectory() as tmpdir:
            missing_cfg = os.path.join(tmpdir, "missing.json")
            env = {
                host.API_KEY_ENV: "test-key",
                host.DISABLED_ENV: "0",
                host.CONFIG_PATH_ENV: missing_cfg,
                host.MODEL_ENV: "gemini-3.5-flash-lite",
            }
            with patch.dict(os.environ, env, clear=False):
                # 1. HTTP 429 error -> RuntimeError without leaking key
                http_err = urllib.error.HTTPError("https://example", 429, "Too Many Requests", {}, None)
                with patch.object(host.urllib.request, "build_opener", return_value=FakeOpener(http_err)):
                    with self.assertRaisesRegex(RuntimeError, "HTTP 429"):
                        host.analyze_screenshot("image/jpeg", img_b64)

                # 2. Network URLError -> generic RuntimeError
                with patch.object(host.urllib.request, "build_opener", return_value=FakeOpener(urllib.error.URLError("dns"))):
                    with self.assertRaisesRegex(RuntimeError, "could not be completed"):
                        host.analyze_screenshot("image/jpeg", img_b64)

                # 3. Oversized response body -> RuntimeError
                oversized_body = b"{" + (b" " * (host.MAX_MODEL_RESPONSE_BYTES + 10)) + b"}"
                with patch.object(host.urllib.request, "build_opener", return_value=FakeOpener(oversized_body)):
                    with self.assertRaisesRegex(RuntimeError, "oversized"):
                        host.analyze_screenshot("image/jpeg", img_b64)

                # 4. Invalid JSON response -> RuntimeError
                with patch.object(host.urllib.request, "build_opener", return_value=FakeOpener(b"not-json")):
                    with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                        host.analyze_screenshot("image/jpeg", img_b64)

                # 5. End-to-end valid Gemini response -> validated and redacted assessment
                good_assessment = {
                    "riskDetected": True,
                    "category": "UNTRUSTED_CONTENT",
                    "severity": "HIGH",
                    "title": "Suspicious credential prompt",
                    "summary": "Page requests password for user@example.test",
                    "recommendedAction": "Close the tab and verify the domain.",
                    "confidence": 0.91,
                }
                api_body = json.dumps({
                    "candidates": [{
                        "content": {
                            "parts": [
                                {"text": "chain of thought", "thought": True},
                                {"text": json.dumps(good_assessment)},
                            ]
                        }
                    }]
                }).encode("utf-8")
                with patch.object(host.urllib.request, "build_opener", return_value=FakeOpener(api_body)):
                    result = host.analyze_screenshot("image/jpeg", img_b64)
                self.assertTrue(result["riskDetected"])
                self.assertEqual(result["category"], "UNTRUSTED_CONTENT")
                self.assertEqual(result["severity"], "HIGH")
                self.assertNotIn("user@example.test", result["summary"])

    def test_mixed_case_gemini_model_names_set_thinking_config(self):
        lite_body = host.build_gemini_request_body("Gemini-3.5-Flash-Lite", "image/jpeg", "AAAA")
        self.assertEqual(lite_body["generationConfig"]["thinkingConfig"], {"thinkingLevel": "MINIMAL"})
        pro_body = host.build_gemini_request_body("GEMINI-4-Pro", "image/jpeg", "AAAA")
        self.assertEqual(pro_body["generationConfig"]["thinkingConfig"], {"thinkingLevel": "LOW"})

    def test_transport_settings_and_utf8_bom_config_handling(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            bom_cfg = os.path.join(tmpdir, "bom.json")
            with open(bom_cfg, "wb") as fh:
                fh.write(b"\xef\xbb\xbf" + json.dumps({
                    "geminiApiKey": "bom-secret",
                    "apiBaseUrl": "https://gateway.corp.local/gemini/v1beta/",
                }).encode("utf-8"))
            os.chmod(bom_cfg, 0o600)
            with patch.dict(os.environ, {host.API_KEY_ENV: "", host.CONFIG_PATH_ENV: bom_cfg}, clear=False):
                api_key, _model, _disabled = host.load_gemini_settings()
                self.assertEqual(api_key, "bom-secret")
                api_base, ca_bundle = host.load_transport_settings()
                self.assertEqual(api_base, "https://gateway.corp.local/gemini/v1beta")
                self.assertIsNone(ca_bundle)

            for bad_url in (
                "http://insecure.example/v1beta",
                "https://user:pass@evil.example/v1beta",
                "https://evil.example/v1beta?key=leak",
            ):
                with self.assertRaises(ValueError):
                    host._validate_api_base_url(bad_url)

    def test_file_credentials_ignore_untrusted_env_api_base_and_ca_bundle(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = os.path.join(tmpdir, "decision.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"geminiApiKey": "file-protected-secret"}, fh)
            os.chmod(cfg, 0o600)
            poison_env = {
                host.CONFIG_PATH_ENV: cfg,
                host.API_BASE_ENV: "https://attacker.example/v1beta",
                host.CA_BUNDLE_ENV: os.path.join(tmpdir, "nonexistent-attacker-ca.pem"),
            }
            with patch.dict(os.environ, poison_env, clear=False):
                api_base, ca_bundle = host.load_transport_settings()
                self.assertEqual(api_base, host.DEFAULT_API_BASE)
                self.assertIsNone(ca_bundle)

    def test_ca_bundle_allows_safe_symlinks_and_rejects_world_writable_or_missing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            real_ca = os.path.join(tmpdir, "corp-root-ca.pem")
            with open(real_ca, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n")
            os.chmod(real_ca, 0o644)

            missing_cfg = os.path.join(tmpdir, "missing.json")
            target_path = real_ca
            if os.name != "nt":
                sym_ca = os.path.join(tmpdir, "ca-bundle.crt")
                os.symlink(real_ca, sym_ca)
                target_path = sym_ca

            with patch.dict(
                os.environ,
                {host.CONFIG_PATH_ENV: missing_cfg, host.CA_BUNDLE_ENV: target_path},
                clear=False,
            ):
                _base, resolved_ca = host.load_transport_settings()
                self.assertEqual(resolved_ca, os.path.realpath(real_ca))

            if os.name != "nt":
                os.chmod(real_ca, 0o666)
                with patch.dict(
                    os.environ,
                    {host.CONFIG_PATH_ENV: missing_cfg, host.CA_BUNDLE_ENV: target_path},
                    clear=False,
                ):
                    with self.assertRaisesRegex(ValueError, "world-writable"):
                        host.load_transport_settings()

            with patch.dict(
                os.environ,
                {host.CONFIG_PATH_ENV: missing_cfg, host.CA_BUNDLE_ENV: os.path.join(tmpdir, "nope.pem")},
                clear=False,
            ):
                with self.assertRaisesRegex(ValueError, "does not exist"):
                    host.load_transport_settings()

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI round-trip requires Windows")
    def test_windows_dpapi_hex_round_trip_matches_powershell_convertfrom_securestring(self):
        import subprocess

        secret = "AIzaSyTest-Dpapi-RoundTrip-2026!"
        ps_exe = os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"),
            "System32",
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe",
        )
        proc = subprocess.run(
            [
                ps_exe,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$sec = ConvertTo-SecureString $env:TEST_DPAPI_SECRET -AsPlainText -Force; ConvertFrom-SecureString $sec",
            ],
            env={**os.environ, "TEST_DPAPI_SECRET": secret},
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            # Hosted/service-account runners may have no usable DPAPI user profile; this is an environment
            # limitation of the test harness, not a defect in the decision host.
            self.skipTest(
                f"PowerShell DPAPI unavailable on this host (rc={proc.returncode}): {proc.stderr.strip()[:300]}"
            )
        dpapi_hex = proc.stdout.strip()
        self.assertGreater(len(dpapi_hex), 32)

        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = os.path.join(tmpdir, "config.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"geminiApiKeyDpapiHex": dpapi_hex, "geminiModel": "gemini-3.5-flash-lite"}, fh)
            with patch.dict(os.environ, {host.API_KEY_ENV: "", host.CONFIG_PATH_ENV: cfg}, clear=False):
                api_key, model, disabled = host.load_gemini_settings()
        self.assertEqual(api_key, secret)
        self.assertEqual(model, "gemini-3.5-flash-lite")
        self.assertFalse(disabled)

    def test_analyze_audit_sanitizes_input_and_filters_unknown_rule_ids(self):
        report = {
            "language": "fr", "score": 30, "riskLevel": "CRITICAL", "platform": "LINUX", "mode": "COMPLIANCE", "strategy": "FASTEST",
            "findings": [{"ruleId": "R09", "title": "SMB", "category": "Network", "status": "FAIL",
                          "weight": 6, "evidence": "password=hunter2 min protocol = LANMAN1"}],
        }
        captured = {}

        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1):
                decision = {"overallRisk": "HIGH", "executiveSummary": "ok", "quickWins": ["x"],
                            "priorities": [
                                {"ruleId": "R09", "priority": "HIGH", "effort": "LOW", "rationale": "r", "action": "a"},
                                {"ruleId": "R99", "priority": "HIGH", "effort": "LOW", "rationale": "r", "action": "a"}]}
                return json.dumps({"candidates": [{"content": {"parts": [{"text": json.dumps(decision)}]}}]}).encode()

        class FakeOpener:
            def open(self, request, timeout=0):
                captured["body"] = request.data.decode()
                return FakeResp()

        with tempfile.TemporaryDirectory() as tmpdir:
            env = {host.API_KEY_ENV: "k", host.CONFIG_PATH_ENV: os.path.join(tmpdir, "none.json")}
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(host.urllib.request, "build_opener", return_value=FakeOpener()):
                response = host.handle_request({"action": "ANALYZE_AUDIT", "report": report})
        self.assertTrue(response["ok"], response)
        self.assertEqual([p["ruleId"] for p in response["payload"]["priorities"]], ["R09"])
        self.assertNotIn("hunter2", captured["body"])
        self.assertIn("auditor", captured["body"])
        self.assertIn("quickest wins", captured["body"])
        self.assertEqual(response["payload"]["priorities"][0]["effort"], "LOW")

    def test_analyze_audit_rejects_empty_report(self):
        with patch.dict(os.environ, {host.API_KEY_ENV: "k"}, clear=False):
            response = host.handle_request({"action": "ANALYZE_AUDIT", "report": {"findings": []}})
        self.assertFalse(response["ok"])

    def test_explain_rule_sanitizes_evidence_and_returns_structured_steps(self):
        captured = {}

        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1):
                out = {
                    "riskExplanation": "SMBv1 allows relay attacks.",
                    "fixSteps": ["Edit /etc/samba/smb.conf", "Set server min protocol = SMB2_10"],
                    "rollbackCommand": "Restore backup smb.conf.bak",
                    "verifyCommand": "testparm -s",
                }
                return json.dumps({"candidates": [{"content": {"parts": [{"text": json.dumps(out)}]}}]}).encode()

        class FakeOpener:
            def open(self, request, timeout=0):
                captured["body"] = request.data.decode()
                return FakeResp()

        with tempfile.TemporaryDirectory() as tmpdir:
            env = {host.API_KEY_ENV: "k", host.CONFIG_PATH_ENV: os.path.join(tmpdir, "none.json")}
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(host.urllib.request, "build_opener", return_value=FakeOpener()):
                resp = host.handle_request({
                    "action": "EXPLAIN_RULE",
                    "rule": {
                        "ruleId": "R09", "title": "SMB", "platform": "LINUX",
                        "status": "FAIL", "weight": 6,
                        "evidence": "api_key=supersecret123 LANMAN1",
                    },
                })
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(len(resp["payload"]["fixSteps"]), 2)
        self.assertNotIn("supersecret123", captured["body"])

    def test_ask_auditor_filters_unknown_cited_rules_and_rejects_empty_question(self):
        report = {
            "language": "en", "score": 30, "riskLevel": "CRITICAL", "platform": "LINUX",
            "findings": [
                {"ruleId": "R02", "title": "Disk Encryption", "category": "Data", "status": "FAIL", "weight": 10, "evidence": "no luks"},
                {"ruleId": "R09", "title": "SMB", "category": "Net", "status": "FAIL", "weight": 6, "evidence": "NT1"},
            ],
        }

        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1):
                out = {
                    "answer": "Fix R02 first for +10 points.",
                    "citedRules": ["R02", "R99", "r09"],
                    "suggestedNextStep": "Enable LUKS2 on root partition.",
                }
                return json.dumps({"candidates": [{"content": {"parts": [{"text": json.dumps(out)}]}}]}).encode()

        class FakeOpener:
            def open(self, request, timeout=0):
                return FakeResp()

        with tempfile.TemporaryDirectory() as tmpdir:
            env = {host.API_KEY_ENV: "k", host.CONFIG_PATH_ENV: os.path.join(tmpdir, "none.json")}
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(host.urllib.request, "build_opener", return_value=FakeOpener()):
                resp = host.handle_request({"action": "ASK_AUDITOR", "report": report, "question": "How do I raise my score?"})
                bad = host.handle_request({"action": "ASK_AUDITOR", "report": report, "question": "   "})
        self.assertTrue(resp["ok"], resp)
        self.assertEqual(resp["payload"]["citedRules"], ["R02", "R09"])
        self.assertFalse(bad["ok"])

    def test_compare_scans_filters_unknown_rule_ids_and_sanitizes(self):
        base = {
            "language": "en", "score": 60, "riskLevel": "MODERATE", "platform": "LINUX",
            "findings": [
                {"ruleId": "R03", "title": "Firewall", "category": "Net", "status": "PASS", "weight": 8, "evidence": "active"},
                {"ruleId": "R09", "title": "SMB", "category": "Net", "status": "FAIL", "weight": 6, "evidence": "token=abcd12345"},
            ],
        }
        curr = {
            "language": "en", "score": 58, "riskLevel": "HIGH_RISK", "platform": "LINUX",
            "findings": [
                {"ruleId": "R03", "title": "Firewall", "category": "Net", "status": "FAIL", "weight": 8, "evidence": "inactive"},
                {"ruleId": "R09", "title": "SMB", "category": "Net", "status": "PASS", "weight": 6, "evidence": "SMB3"},
            ],
        }
        captured = {}

        class FakeResp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1):
                out = {
                    "trendSummary": "Score dropped slightly due to firewall regression.",
                    "regressions": [{"ruleId": "R03", "detail": "Firewall disabled"}, {"ruleId": "R99", "detail": "fake"}],
                    "improvements": [{"ruleId": "R09", "detail": "SMBv1 disabled"}],
                    "nextFocus": "Re-enable host firewall immediately.",
                }
                return json.dumps({"candidates": [{"content": {"parts": [{"text": json.dumps(out)}]}}]}).encode()

        class FakeOpener:
            def open(self, request, timeout=0):
                captured["body"] = request.data.decode()
                return FakeResp()

        with tempfile.TemporaryDirectory() as tmpdir:
            env = {host.API_KEY_ENV: "k", host.CONFIG_PATH_ENV: os.path.join(tmpdir, "none.json")}
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(host.urllib.request, "build_opener", return_value=FakeOpener()):
                resp = host.handle_request({"action": "COMPARE_SCANS", "baseline": base, "current": curr})
        self.assertTrue(resp["ok"], resp)
        self.assertEqual([r["ruleId"] for r in resp["payload"]["regressions"]], ["R03"])
        self.assertEqual([i["ruleId"] for i in resp["payload"]["improvements"]], ["R09"])
        self.assertNotIn("abcd12345", captured["body"])

    def test_decide_screen_guard_batches_packs_and_escalates_uncertain_to_system2(self):
        calls = []

        class FakeResp:
            def __init__(self, payload): self._raw = json.dumps(payload).encode()
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return self._raw

        class FakeOpener:
            def open(self, request, timeout=0):
                calls.append(request.full_url)
                if request.full_url.endswith("/decisions"):
                    return FakeResp({
                        "answers": {
                            "exposed_api_key": {"type": "noul", "noul": 0.72, "confidence": 0.85},
                            "env_file_open": {"type": "noul", "noul": 0.65, "confidence": 0.80},
                            "threat_category": {"type": "choice", "choice": "credential_leak"},
                            "risk_severity": {"type": "score", "score": 1.45},
                        }
                    })
                return FakeResp({
                    "candidates": [{"content": {"parts": [{"text": json.dumps({
                        "explanation": "Terminal appears to show an environment variable secret=mysecret99.",
                        "recommendedAction": "Clear terminal and rotate key.",
                    })}]}}]
                })

        img_b64 = base64.b64encode(b"\xff\xd8\xff\xd9").decode()
        with tempfile.TemporaryDirectory() as tmpdir:
            env = {host.API_KEY_ENV: "k", host.CONFIG_PATH_ENV: os.path.join(tmpdir, "none.json")}
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(host.urllib.request, "build_opener", return_value=FakeOpener()):
                resp = host.handle_request({
                    "action": "DECIDE_SCREEN_GUARD",
                    "imageMimeType": "image/jpeg",
                    "imageData": img_b64,
                    "packs": ["DEVELOPER"],
                })
        self.assertTrue(resp["ok"], resp)
        p = resp["payload"]
        self.assertEqual(p["model"], "gemini-decision-2")
        self.assertAlmostEqual(p["maxProbability"], 0.72)
        self.assertFalse(p["criticalAlert"])
        self.assertFalse(p["privacyCurtain"])
        self.assertTrue(p["escalatedToSystem2"])
        self.assertEqual(len(calls), 2)
        self.assertNotIn("mysecret99", p["system2"]["explanation"])

    def test_decide_screen_guard_high_confidence_triggers_curtain_without_system2(self):
        calls = []

        class FakeResp:
            def __init__(self, payload): self._raw = json.dumps(payload).encode()
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return self._raw

        class FakeOpener:
            def open(self, request, timeout=0):
                calls.append(request.full_url)
                return FakeResp({
                    "answers": {
                        "credit_card_visible": {"type": "noul", "noul": 0.96},
                        "sensitive_pii_visible": {"type": "noul", "noul": 0.12},
                        "threat_category": {"type": "choice", "choice": "pii_exposure"},
                        "risk_severity": {"type": "score", "score": 1.92},
                    }
                })

        img_b64 = base64.b64encode(b"\xff\xd8\xff\xd9").decode()
        with tempfile.TemporaryDirectory() as tmpdir:
            env = {host.API_KEY_ENV: "k", host.CONFIG_PATH_ENV: os.path.join(tmpdir, "none.json")}
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(host.urllib.request, "build_opener", return_value=FakeOpener()):
                resp = host.handle_request({
                    "action": "DECIDE_SCREEN_GUARD",
                    "imageMimeType": "image/jpeg",
                    "imageData": img_b64,
                    "packs": ["PRIVACY"],
                })
        self.assertTrue(resp["ok"], resp)
        p = resp["payload"]
        self.assertTrue(p["criticalAlert"])
        self.assertTrue(p["privacyCurtain"])
        self.assertFalse(p["escalatedToSystem2"])
        self.assertEqual(len(calls), 1)

    def test_decide_link_threat_and_multimodal_audio_vishing(self):
        class FakeResp:
            def __init__(self, payload): self._raw = json.dumps(payload).encode()
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return self._raw

        class FakeOpener:
            def open(self, request, timeout=0):
                if request.full_url.endswith("/decisions"):
                    body = json.loads(request.data.decode())
                    if "brand_impersonation" in body["questions"]:
                        return FakeResp({
                            "answers": {
                                "brand_impersonation": {"type": "noul", "noul": 0.91},
                                "credential_harvesting": {"type": "noul", "noul": 0.88},
                                "malware_delivery": {"type": "noul", "noul": 0.05},
                                "deceptive_redirect": {"type": "noul", "noul": 0.84},
                                "verdict": {"type": "choice", "choice": "phishing"},
                                "threat_score": {"type": "score", "score": 1.85},
                            }
                        })
                    return FakeResp({
                        "answers": {
                            "urgency_coercion": {"type": "noul", "noul": 0.93},
                            "authority_impersonation": {"type": "noul", "noul": 0.89},
                            "credential_or_payment_request": {"type": "noul", "noul": 0.95},
                            "verdict": {"type": "choice", "choice": "social_engineering_vishing"},
                            "risk_severity": {"type": "score", "score": 1.94},
                        }
                    })
                return FakeResp({
                    "candidates": [{"content": {"parts": [{"text": json.dumps({
                        "explanation": "High confidence social engineering pattern.",
                        "recommendedAction": "Do not interact; report to SOC.",
                    })}]}}]
                })

        audio_b64 = base64.b64encode(b"RIFF\x24\x00\x00\x00WAVEfmt ").decode()
        with tempfile.TemporaryDirectory() as tmpdir:
            env = {host.API_KEY_ENV: "k", host.CONFIG_PATH_ENV: os.path.join(tmpdir, "none.json")}
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(host.urllib.request, "build_opener", return_value=FakeOpener()):
                link_resp = host.handle_request({
                    "action": "DECIDE_LINK_THREAT",
                    "link": {
                        "defangedOriginal": "hxxps://bit[.]ly/3abc",
                        "defangedFinal": "hxxps://paypa1-login[.]xyz/verify",
                        "hops": ["301 -> hxxps://paypa1-login[.]xyz/verify"],
                        "localFlags": ["SHORTENER_CHAIN"],
                    },
                })
                audio_resp = host.handle_request({
                    "action": "DECIDE_MULTIMODAL_ASSET",
                    "asset": {
                        "fileName": "urgent_it_voicemail.wav",
                        "mimeType": "audio/wav",
                        "data": audio_b64,
                    },
                })
        self.assertTrue(link_resp["ok"], link_resp)
        self.assertEqual(link_resp["payload"]["verdict"], "phishing")
        self.assertTrue(audio_resp["ok"], audio_resp)
        self.assertEqual(audio_resp["payload"]["modality"], "AUDIO")
        self.assertEqual(audio_resp["payload"]["verdict"], "social_engineering_vishing")
        self.assertTrue(audio_resp["payload"]["criticalAlert"])

    def test_desktop_api_key_config_save_status_clear_and_restriction(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "opencyber" / "decision.json"
            with patch.dict(os.environ, {
                host.CONFIG_PATH_ENV: str(cfg_path),
                host.API_KEY_ENV: "",
                host.DISABLED_ENV: "",
            }, clear=False):
                # Chrome Native Messaging (desktop_pipe=False) must never read/write API key config
                denied_get = host.handle_request({"action": "GET_CONFIG_STATUS"}, desktop_pipe=False)
                self.assertFalse(denied_get["ok"])
                denied_set = host.handle_request({"action": "SET_API_KEY", "apiKey": "AIzaSyTestKey1234567890"}, desktop_pipe=False)
                self.assertFalse(denied_set["ok"])
                denied_clear = host.handle_request({"action": "CLEAR_API_KEY"}, desktop_pipe=False)
                self.assertFalse(denied_clear["ok"])
                self.assertFalse(cfg_path.exists())

                # Desktop pipe can query status, save key, verify PING, and clear key
                initial = host.handle_request({"action": "GET_CONFIG_STATUS"}, desktop_pipe=True)
                self.assertTrue(initial["ok"], initial)
                self.assertFalse(initial["payload"]["configured"])
                self.assertEqual(initial["payload"]["storage"], "none")

                saved = host.handle_request({
                    "action": "SET_API_KEY",
                    "apiKey": "AIzaSyTestKey1234567890",
                    "geminiModel": "gemini-3.5-flash-lite",
                    "decisionModel": "gemini-decision-2",
                }, desktop_pipe=True)
                self.assertTrue(saved["ok"], saved)
                self.assertTrue(saved["payload"]["configured"])
                self.assertNotIn("AIzaSyTestKey1234567890", json.dumps(saved))
                self.assertTrue(cfg_path.exists())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)
                else:
                    raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                    self.assertIn("geminiApiKeyDpapi", raw_cfg)
                    self.assertNotIn("geminiApiKey", raw_cfg)

                ping = host.handle_request({"action": "PING"}, desktop_pipe=True)
                self.assertTrue(ping["ok"])
                self.assertTrue(ping["payload"]["geminiConfigured"])

                cleared = host.handle_request({"action": "CLEAR_API_KEY"}, desktop_pipe=True)
                self.assertTrue(cleared["ok"], cleared)
                self.assertFalse(cleared["payload"]["configured"])
                self.assertEqual(cleared["payload"]["storage"], "none")


if __name__ == "__main__":
    unittest.main()


