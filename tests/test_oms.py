"""OMS gate on the pinned Guionista archive. Needs network + model-signing==1.1.1; skips otherwise (CI installs both)."""
import os, sys, io, zipfile, tempfile, unittest, urllib.request, hashlib, subprocess
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import osw_pkg as P
URL = "https://huggingface.co/CommandPrompt/guionista-es.llm/resolve/9745cc46a50744b475198173956c7206ed8315c5/guionista-es.llm"
SHA = os.environ.get("GUIONISTA_SHA256")  # optional extra pin
KEY = os.path.join(os.path.dirname(P.ANCHORS), "llm1-release-2026-12-p256.pub")
try: import model_signing; HAVE = True
except ImportError: HAVE = False
if os.environ.get("OSW_REQUIRE_OMS") == "1" and not HAVE: raise SystemExit("OMS required in CI but model-signing missing")

class OMS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = tempfile.mkdtemp()
        try: cls.data = urllib.request.urlopen(URL, timeout=30).read()
        except Exception as e:
            if os.environ.get("OSW_REQUIRE_OMS") == "1": raise
            raise unittest.SkipTest(f"no network: {e}")
        if SHA: assert hashlib.sha256(cls.data).hexdigest() == SHA
        cls.ok = cls.w("ok.llm", cls.data)
    @classmethod
    def w(cls, n, b): p = os.path.join(cls.t, n); open(p, "wb").write(b); return p
    def rezip(self, change):
        src = zipfile.ZipFile(io.BytesIO(self.data)); out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for i in src.infolist():
                b = src.read(i); b = change.get(i.filename, b); z.writestr(i, b)
            for n, b in change.get("__add__", []): z.writestr(n, b)
        return out.getvalue()
    def test_without_key_is_unverified(self):
        self.assertTrue(P.verify_oms(self.ok, None).startswith("UNVERIFIED"))
    @unittest.skipUnless(HAVE, "model-signing not installed")
    def test_pinned_archive_verifies(self):
        self.assertEqual(P.verify_oms(self.ok, KEY), "VERIFIED")
    @unittest.skipUnless(HAVE, "model-signing not installed")
    def test_changed_byte_fails(self):
        z = zipfile.ZipFile(io.BytesIO(self.data)); b = bytearray(z.read("grants.json")); b[-2] ^= 1
        self.assertTrue(P.verify_oms(self.w("byte.llm", self.rezip({"grants.json": bytes(b)})), KEY).startswith("FAILED"))
    @unittest.skipUnless(HAVE, "model-signing not installed")
    def test_extra_file_fails(self):
        p = self.w("extra.llm", self.rezip({"__add__": [("memory/extra.json", b"{}")]}))
        self.assertTrue(P.verify_oms(p, KEY).startswith("FAILED"))
    @unittest.skipUnless(HAVE, "model-signing not installed")
    def test_wrong_key_fails(self):
        k = os.path.join(self.t, "wrong.pem"); pub = os.path.join(self.t, "wrong.pub")
        subprocess.run(["openssl","ecparam","-name","prime256v1","-genkey","-noout","-out",k], check=True)
        subprocess.run(["openssl","ec","-in",k,"-pubout","-out",pub], check=True, capture_output=True)
        self.assertTrue(P.verify_oms(self.ok, pub).startswith("FAILED"))
    def test_verified_grants_no_authority(self):
        self.assertTrue(P.inspect(self.ok)["human_approval"].startswith("not given"))
if __name__ == "__main__": unittest.main(verbosity=1)
