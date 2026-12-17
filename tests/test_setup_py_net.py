"""setup.py "downloads and starts a process" (medium) must not fire on build scripts that only NAME a library called socket or
use urllib.parse for URL text, and must still fire when a script really imports socket or urllib.request. Inert fixtures."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from whatsexposed.scanner import scan  # noqa: E402

HEAD = "import subprocess\nfrom setuptools import setup, Extension\n"
TAIL = "subprocess.check_call(['cc', '-v'])\nsetup(name='x')\n"


def hooks(body):
    d = tempfile.mkdtemp()
    try:
        with open(os.path.join(d, "setup.py"), "w") as fh:
            fh.write(HEAD + body + TAIL)
        return {(f.rule, f.severity) for f in scan(d).findings if f.rule.startswith("hook.")}
    finally:
        shutil.rmtree(d)


class SetupPyNetTests(unittest.TestCase):
    def test_socket_as_a_library_name_is_quiet(self):
        self.assertEqual(hooks("ext = Extension('m', ['m.c'], libraries=['kstat', 'nsl', 'socket'])\n"), set())
        self.assertEqual(hooks("compiler.add_library('socket')\n"), set())

    def test_url_text_helpers_are_quiet(self):
        self.assertEqual(hooks("from urllib.parse import quote as q\nfrom urllib.error import URLError\n"), set())

    def test_real_network_use_is_still_a_reviewed_launcher(self):
        for body in ("import socket\n", "import os, socket\n", "import os, sys as s, socket\n", "from socket import create_connection\n",
                     "x = __import__('socket')\n", "import importlib\nm = importlib.import_module('socket')\n",
                     "import urllib.request\n", "from urllib.request import urlopen\n", "x = socket.socket()\n"):
            self.assertEqual(hooks(body), {("hook.launcher", "medium")}, body)


if __name__ == "__main__":
    unittest.main()
