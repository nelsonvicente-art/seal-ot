"""The open-source boundary is checked with the test suite, so CI enforces it too."""

import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("check_boundary", ROOT / "scripts" / "check_boundary.py")
check_boundary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_boundary)


def test_repository_stays_inside_the_boundary():
    assert check_boundary.main([]) == 0


def test_the_check_catches_techniques_secrets_and_private_patterns():
    files = {"a.py": "quote = get_tdx_quote(report_data=digest)\n",
             "b.txt": "-----BEGIN OPENSSH PRIVATE KEY-----\n",
             "c.md": "deployed on internal-host-01\n",
             "d.md": "a normal sentence about energy telemetry\n"}
    patterns = {"technique": check_boundary.TECHNIQUES, "secret": check_boundary.SECRETS,
                "private": [r"internal-host-\d+"]}
    hits = check_boundary.scan(list(files), patterns, read=files.__getitem__)
    assert [h.split(":")[0] for h in hits] == ["a.py", "b.txt", "c.md"]
