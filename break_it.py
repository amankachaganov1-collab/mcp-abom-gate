"""Break the gate on purpose, one line at a time, and see whether the tests notice: python break_it.py"""
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SRC = Path(__file__).parent
MUTANTS = {
    "allowlist skipped": ("if spec.name not in self._allowed_tools:", "if False:"),
    "payload cap skipped": ("if len(encoded) > self._max_payload_bytes:", "if False:"),
    "unpinned tool allowed": ("if expected is None:", "if False:"),
    "digest drift ignored": ("if expected != digest:", "if False:"),
    "hidden unicode ignored": ("if _HIDDEN_CHARS_RE.search(raw_text):", "if False:"),
    "html comment ignored": ("if comments:", "if False:"),
    "injection scan disabled": ("if findings:", "if False:"),
    "unicode strip disabled": ('cleaned = _HIDDEN_CHARS_RE.sub("", unicodedata.normalize("NFKC", raw_text))', "cleaned = raw_text"),
    "double unquote removed": ('decoded = unquote(unquote(value)).replace("\\\\", "/")', 'decoded = value.replace("\\\\", "/")'),
    "dotdot check removed": ('if ".." in parts:', "if False:"),
    "private ip check disabled": ("return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified)", "return False"),
    "scheme check disabled": ('if parsed.scheme.lower() not in {"http", "https"}:', "if False:"),
    "integer ip ignored": ("if h.isdigit():", "if False:"),
    "chain link not verified": ('if meta.get("prev_event_hash") != prev:', "if False:"),
}


def run(item):
    name, (old, new) = item
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for file in SRC.glob("*.py"):
            shutil.copy(file, tmp)
        target = Path(tmp) / "mcp_gate.py"
        text = target.read_text(encoding="utf-8")
        if name != "ORIGINAL":
            assert text.count(old) == 1, f"{name}: {text.count(old)} matches"
            target.write_text(text.replace(old, new), encoding="utf-8")
        done = subprocess.run(
            [sys.executable, "-B", "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "test_mcp_gate.py"],
            cwd=tmp, capture_output=True, text=True, timeout=60,
        )
        lines = done.stdout.strip().splitlines()
        return name, done.returncode, lines[-1] if lines else done.stderr.strip()[-80:]


if __name__ == "__main__":
    missed = []
    with ThreadPoolExecutor(5) as pool:
        for name, code, last in pool.map(run, [("ORIGINAL", ("", "")), *MUTANTS.items()]):
            fine = (code == 0) == (name == "ORIGINAL")
            missed += [] if fine else [name]
            print(f"{'ok    ' if fine else 'MISSED'} {name}: {last}")
    sys.exit(1 if missed else 0)
