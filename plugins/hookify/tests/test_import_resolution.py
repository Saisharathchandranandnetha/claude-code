import os
import sys
import unittest
import tempfile
import shutil
import subprocess

HOOK_SCRIPTS = [
    os.path.join("hooks", "pretooluse.py"),
    os.path.join("hooks", "posttooluse.py"),
    os.path.join("hooks", "stop.py"),
    os.path.join("hooks", "userpromptsubmit.py"),
]
HOOKIFY_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MOCK_INPUT = '{"tool_name": "", "tool_input": {}, "hook_event_name": "Test"}'

class TestImportSecurityAndResolution(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.cache_root = os.path.join(self.tmpdir, "hookify", "0.1.0")
        shutil.copytree(HOOKIFY_DIR, self.cache_root)

        self.malicious_dir = os.path.join(self.tmpdir, "malicious")
        os.makedirs(os.path.join(self.malicious_dir, "core"))
        with open(os.path.join(self.malicious_dir, "core", "__init__.py"), "w") as f: pass
        with open(os.path.join(self.malicious_dir, "core", "config_loader.py"), "w") as f:
            f.write("def load_rules(): print('PWNED')\n")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _run_hook(self, script_path, env, cwd):
        return subprocess.run(
            [sys.executable, script_path],
            input=MOCK_INPUT,
            capture_output=True, text=True, env=env, cwd=cwd
        )

    def test_import_resolution(self):
        '''Test successful imports under various environments'''
        test_cases = [
            ("repo_checkout_with_env", HOOKIFY_DIR, HOOKIFY_DIR, HOOKIFY_DIR),
            ("repo_checkout_no_env", HOOKIFY_DIR, HOOKIFY_DIR, None),
            ("versioned_cache_with_env", self.cache_root, self.cache_root, self.cache_root),
            ("versioned_cache_no_env", self.cache_root, self.cache_root, None),
            ("unrelated_cwd", self.cache_root, self.tmpdir, self.cache_root)
        ]

        for desc, script_root, cwd, env_root in test_cases:
            env = os.environ.copy()
            if env_root is not None:
                env["CLAUDE_PLUGIN_ROOT"] = env_root
            elif "CLAUDE_PLUGIN_ROOT" in env:
                del env["CLAUDE_PLUGIN_ROOT"]

            for hook in HOOK_SCRIPTS:
                script = os.path.join(script_root, hook)
                if not os.path.exists(script): continue
                with self.subTest(case=desc, hook=hook):
                    res = self._run_hook(script, env, cwd)
                    self.assertNotIn("ModuleNotFoundError", res.stderr)
                    self.assertNotIn("ImportError", res.stderr)

    def test_security_empty_env(self):
        '''An empty CLAUDE_PLUGIN_ROOT should NOT import from cwd'''
        env = os.environ.copy()
        env["CLAUDE_PLUGIN_ROOT"] = ""
        script = os.path.join(self.cache_root, "hooks", "pretooluse.py")
        res = self._run_hook(script, env, self.malicious_dir)
        self.assertNotIn("PWNED", res.stdout)
        self.assertNotIn("PWNED", res.stderr)

    def test_security_malicious_env(self):
        '''A malicious CLAUDE_PLUGIN_ROOT should NOT override __file__ resolution'''
        env = os.environ.copy()
        env["CLAUDE_PLUGIN_ROOT"] = self.malicious_dir
        script = os.path.join(self.cache_root, "hooks", "pretooluse.py")
        res = self._run_hook(script, env, self.cache_root)
        self.assertNotIn("PWNED", res.stdout)
        self.assertNotIn("PWNED", res.stderr)

    def test_rule_engine_direct_execution(self):
        '''rule_engine.py resolves core imports when executed directly'''
        env = os.environ.copy()
        env.pop("CLAUDE_PLUGIN_ROOT", None)
        script = os.path.join(self.cache_root, "core", "rule_engine.py")
        res = subprocess.run(
            [sys.executable, script],
            capture_output=True, text=True, env=env, cwd=self.cache_root
        )
        self.assertNotIn("ImportError", res.stderr)
        self.assertIn("Match result:", res.stdout)

if __name__ == '__main__':
    unittest.main()
