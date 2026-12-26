"""Unit and integration tests for NetGuard Audit using an ephemeral local HTTP server."""

import http.server
import threading
import unittest

from netguard_audit.auditor import audit_target, compute_grade, evaluate_headers


class _HardenedHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"SECRET_KEY=demo_exposed")
            return

        self.send_response(200)
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=()")
        self.end_headers()
        self.wfile.write(b"<!doctype html><html><body>ok</body></html>")

    def log_message(self, format: str, *args: object) -> None:
        return


class AuditorTests(unittest.TestCase):
    def test_grade_mapping(self) -> None:
        self.assertEqual(compute_grade(95), "A+")
        self.assertEqual(compute_grade(82), "A")
        self.assertEqual(compute_grade(42), "D")
        self.assertEqual(compute_grade(20), "F")

    def test_header_evaluation_full_score(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=()",
        }
        score, findings = evaluate_headers(headers, check_probes=True)
        self.assertEqual(score, 100)
        self.assertTrue(all(f.passed for f in findings))

    def test_live_local_server_detects_exposed_env(self) -> None:
        server = http.server.HTTPServer(("127.0.0.1", 0), _HardenedHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            report = audit_target(f"http://127.0.0.1:{port}/", skip_exposures=False)
            self.assertEqual(report.status_code, 200)
            self.assertIn("/.env", report.exposed_paths)
            self.assertEqual(report.score, 57)
            self.assertEqual(report.grade, "C")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
