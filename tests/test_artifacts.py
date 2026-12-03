import copy
import hashlib
import http.client
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import URLError
import urllib.request

from xg2010g_flashkit.artifacts import (
    _HTTPSRedirect, download_artifacts, verify_artifacts,
)
from xg2010g_flashkit.errors import SafetyError, TransportError
from xg2010g_flashkit.profiles import PROFILE


class Response(io.BytesIO):
    def __init__(self, data, *, declared=None, url="https://release-assets.githubusercontent.com/example"):
        super().__init__(data)
        self.headers = {} if declared is None else {"Content-Length": str(declared)}
        self.status = 200
        self.url = url

    def geturl(self):
        return self.url


class BrokenResponse(Response):
    def read(self, size=-1):
        if self.tell():
            raise OSError("simulated disconnected stream")
        return super().read(2)


def fake_profile():
    profile = {"artifacts": {}}
    payloads = []
    for role in ("installer", "bl2", "fip", "firmware"):
        data = ("synthetic-" + role).encode()
        payloads.append(data)
        profile["artifacts"][role] = {
            "filename": role + ".bin", "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "url": "https://github.com/example/release/" + role,
        }
    return profile, payloads


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name) / "非 ASCII work directory"
        self.profile, self.payloads = fake_profile()

    def tearDown(self):
        self.temporary.cleanup()

    def download(self):
        return download_artifacts(self.directory, profile=self.profile, progress=lambda _: None)

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_download_all_then_verify_offline(self, make_opener):
        make_opener.return_value.open.side_effect = [Response(d, declared=len(d)) for d in self.payloads]
        result = self.download()
        self.assertEqual(set(result), {"installer", "bl2", "fip", "firmware"})
        self.assertEqual(verify_artifacts(self.directory, profile=self.profile), result)
        self.assertFalse(list(self.directory.glob("*.partial")))
        make_opener.return_value.open.reset_mock(side_effect=True)
        self.assertEqual(self.download(), result)
        make_opener.return_value.open.assert_not_called()

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_existing_wrong_file_is_preserved(self, make_opener):
        self.directory.mkdir()
        existing = self.directory / "installer.bin"
        existing.write_bytes(b"existing user data")
        with self.assertRaises(SafetyError):
            self.download()
        self.assertEqual(existing.read_bytes(), b"existing user data")
        make_opener.return_value.open.assert_not_called()

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_wrong_hash_never_becomes_final_file(self, make_opener):
        make_opener.return_value.open.return_value = Response(b"X" * len(self.payloads[0]))
        with self.assertRaises(SafetyError):
            self.download()
        self.assertEqual(list(self.directory.iterdir()), [])

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_truncated_response_never_becomes_final_file(self, make_opener):
        make_opener.return_value.open.return_value = Response(self.payloads[0][:-1], declared=len(self.payloads[0]))
        with self.assertRaises(SafetyError):
            self.download()
        self.assertEqual(list(self.directory.iterdir()), [])

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_oversized_chunked_response_is_stopped(self, make_opener):
        make_opener.return_value.open.return_value = Response(self.payloads[0] + b"extra")
        with self.assertRaises(SafetyError):
            self.download()
        self.assertEqual(list(self.directory.iterdir()), [])

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_mismatched_content_length_rejected_before_copy(self, make_opener):
        make_opener.return_value.open.return_value = Response(self.payloads[0], declared=1)
        with self.assertRaises(SafetyError):
            self.download()
        self.assertEqual(list(self.directory.iterdir()), [])

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_transport_failure_cleans_only_own_partial(self, make_opener):
        self.directory.mkdir()
        unrelated = self.directory / "keep.partial"
        unrelated.write_bytes(b"preserve")
        make_opener.return_value.open.return_value = BrokenResponse(self.payloads[0])
        with self.assertRaises(TransportError):
            self.download()
        self.assertEqual(list(self.directory.iterdir()), [unrelated])
        self.assertEqual(unrelated.read_bytes(), b"preserve")

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_initial_network_error_can_be_retried_safely(self, make_opener):
        make_opener.return_value.open.side_effect = URLError("offline")
        with self.assertRaises(TransportError):
            self.download()
        make_opener.return_value.open.side_effect = [Response(d) for d in self.payloads]
        self.assertEqual(len(self.download()), 4)

    @patch("xg2010g_flashkit.artifacts.urllib.request.build_opener")
    def test_malformed_http_stream_is_reported_as_transport_failure(self, make_opener):
        def incomplete_read(size):
            raise http.client.IncompleteRead(b"short", 5)

        response = Response(self.payloads[0])
        response.read = incomplete_read
        make_opener.return_value.open.return_value = response
        with self.assertRaises(TransportError):
            self.download()
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_path_traversal_and_windows_names_rejected(self):
        for name in ("../escape", r"..\escape", "/absolute", r"C:\escape", "x:stream", "NUL.bin", "COM1", "trailing."):
            with self.subTest(name=name):
                profile = copy.deepcopy(self.profile)
                profile["artifacts"]["installer"]["filename"] = name
                with self.assertRaises(SafetyError):
                    download_artifacts(self.directory, profile=profile)
        self.assertFalse(self.directory.exists())

    def test_case_insensitive_filename_collision_rejected(self):
        self.profile["artifacts"]["fip"]["filename"] = "INSTALLER.BIN"
        with self.assertRaises(SafetyError):
            self.download()

    def test_missing_role_cannot_pass_offline_verification(self):
        del self.profile["artifacts"]["bl2"]
        with self.assertRaises(SafetyError):
            verify_artifacts(self.directory, profile=self.profile)

    def test_symlink_artifact_is_refused(self):
        self.directory.mkdir()
        outside = self.directory.parent / "outside"
        outside.write_bytes(self.payloads[0])
        try:
            (self.directory / "installer.bin").symlink_to(outside)
        except (NotImplementedError, OSError):
            self.skipTest("Symlink creation not permitted on this Windows runner")
        with self.assertRaises(SafetyError):
            self.download()

    def test_insecure_or_credential_url_rejected(self):
        for url in ("http://example.com/file", "https://user:secret@example.com/file", "https://@example.com/file"):
            with self.subTest(url=url):
                self.profile["artifacts"]["installer"]["url"] = url
                with self.assertRaises(SafetyError):
                    self.download()

    def test_https_redirect_cannot_downgrade_to_http(self):
        request = urllib.request.Request("https://github.com/example")
        with self.assertRaises(SafetyError):
            _HTTPSRedirect().redirect_request(request, None, 302, "Found", {}, "http://example.com/file")

    def test_release_profile_is_pinned_and_has_public_provenance(self):
        self.assertEqual(PROFILE["id"], "naoki66-20261129")
        self.assertEqual(PROFILE["flash_bytes"], 536870912)
        for artifact in PROFILE["artifacts"].values():
            self.assertNotIn("latest", artifact["url"])
            self.assertTrue(artifact["source"].startswith("https://github.com/"))
            self.assertTrue(artifact["license_url"].startswith("https://github.com/"))
            self.assertRegex(artifact["sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
