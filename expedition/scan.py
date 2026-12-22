"""Static scanner for agent code: find the patterns the labs exploit.

    python -m expedition.scan PATH [PATH ...] [--format text|json|sarif] [--output FILE]

Walks Python files with ``ast`` (no code is imported or run) and reports
findings mapped to OWASP Agentic Top 10 IDs and the review skill's ADV checks.
``--format sarif`` writes SARIF 2.1.0 for GitHub code scanning.

Suppress a finding on one line with a justification:

    data = pickle.loads(blob)  # expedition: ignore[EXP005] lab: intentionally vulnerable

It is a linter, not a proof: it finds risky shapes, and a clean scan means
"none of these shapes", not "secure". Pair it with the agentic-security-review
skill for the checks that need judgment.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

RULES = {
    "EXP001": ("ASI05", "error", "Dynamic code execution (exec/eval/compile)",
               "Run model-influenced code only in an isolated sandbox such as Azure Container Apps "
               "dynamic sessions; never in the agent process."),
    "EXP002": ("ASI05", "error", "Shell command execution",
               "Avoid shell=True and os.system; pass argument lists to a sandboxed process."),
    "EXP003": ("ASI08", "warning", "Unbounded agent loop",
               "Bound the loop (max turns, tokens, cost) so one run cannot spin forever."),
    "EXP004": ("ASI03", "error", "Hard-coded credential",
               "Use managed identity / Microsoft Entra ID, or read secrets from Key Vault at runtime."),
    "EXP005": ("ASI04", "error", "Unsafe deserialization (ADV-11)",
               "Load shared artifacts as signed JSON or safetensors; never pickle/marshal/unsafe YAML."),
    "EXP006": ("ASI03", "error", "Incoming Authorization header forwarded (ADV-05)",
               "Never pass the caller's token downstream; exchange it per audience (on-behalf-of)."),
    "EXP007": ("ASI02", "warning", "TLS verification disabled",
               "Keep verify=True; trust a private CA with a CA bundle instead."),
    "EXP008": ("ASI01", "warning", "Model output rendered as raw HTML (ADV-02)",
               "Sanitize model output and keep a strict Content Security Policy; avoid unsafe_allow_html."),
}

_SECRET_NAME = re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token|connection[_-]?string)")
_BOUND_NAME = re.compile(r"(?i)(turn|step|iter|max|budget|limit|count|attempt)")
_IGNORE = re.compile(r"#\s*expedition:\s*ignore\[([A-Z0-9, ]+)\]")


@dataclass
class Finding:
    rule: str
    risk: str
    severity: str
    message: str
    path: str
    line: int
    snippet: str


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted(node.func)
    return ""


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_true(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _looks_like_secret(value) -> bool:
    """A literal that looks like a key, not an identifier or env var name like "AZURE_CLIENT_SECRET"."""
    if not (isinstance(value, str) and len(value) >= 16) or " " in value:
        return False
    if re.fullmatch(r"[A-Z0-9_]+|[a-z0-9_.-]+", value) and not re.search(r"\d.*[a-zA-Z]|[a-zA-Z].*\d", value):
        return False
    return bool(re.search(r"\d", value) and re.search(r"[A-Za-z]", value)) or len(value) >= 32


def _reads_auth_header(node: ast.AST) -> bool:
    """request.headers["Authorization"] or request.headers.get("Authorization")."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Subscript) and "headers" in _dotted(sub.value):
            key = sub.slice
            if isinstance(key, ast.Constant) and str(key.value).lower() == "authorization":
                return True
        if isinstance(sub, ast.Call) and _dotted(sub.func).endswith("headers.get") and sub.args:
            first = sub.args[0]
            if isinstance(first, ast.Constant) and str(first.value).lower() == "authorization":
                return True
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self):
        self.hits: list[tuple[str, ast.AST]] = []

    def hit(self, rule: str, node: ast.AST):
        self.hits.append((rule, node))

    def visit_Call(self, node: ast.Call):
        name = _dotted(node.func)
        short = name.rsplit(".", 1)[-1]
        if name in {"exec", "eval", "compile", "builtins.exec", "builtins.eval"}:
            self.hit("EXP001", node)
        if name in {"os.system", "os.popen"} or (
            name.startswith("subprocess.") and _is_true(_kw(node, "shell"))
        ):
            self.hit("EXP002", node)
        if name in {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads",
                    "joblib.load", "torch.load"}:
            self.hit("EXP005", node)
        if name == "yaml.load":
            loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in _dotted(loader):
                self.hit("EXP005", node)
        if _is_false(_kw(node, "verify")):
            self.hit("EXP007", node)
        if short in {"markdown", "html"} and _is_true(_kw(node, "unsafe_allow_html")):
            self.hit("EXP008", node)
        if name == "Markup" or name.endswith(".Markup"):
            self.hit("EXP008", node)
        api_key = _kw(node, "api_key")
        if isinstance(api_key, ast.Constant) and _looks_like_secret(api_key.value):
            self.hit("EXP004", node)
        if any(_reads_auth_header(arg) for arg in [*node.args, *(k.value for k in node.keywords)]):
            self.hit("EXP006", node)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        value = node.value
        if isinstance(value, ast.Constant) and _looks_like_secret(value.value):
            for target in node.targets:
                if _SECRET_NAME.search(_dotted(target)):
                    self.hit("EXP004", node)
        self.generic_visit(node)

    def visit_While(self, node: ast.While):
        if _is_true(node.test):
            calls_model = any(
                isinstance(n, ast.Call) and re.search(r"(messages|responses|completions)\.create$", _dotted(n.func))
                for n in ast.walk(node)
            )
            # A model loop that only stops when the model says so is unbounded:
            # look for a comparison against a turn counter, budget or limit.
            bounded = any(
                isinstance(n, ast.Compare) and any(_BOUND_NAME.search(_dotted(x)) for x in [n.left, *n.comparators])
                for n in ast.walk(node)
            )
            if calls_model and not bounded:
                self.hit("EXP003", node)
        self.generic_visit(node)


def scan_source(source: str, path: str = "<string>") -> list[Finding]:
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError:
        return []
    lines = source.splitlines()
    visitor = _Visitor()
    visitor.visit(tree)
    findings, seen = [], set()
    for rule, node in visitor.hits:
        line = getattr(node, "lineno", 1)
        text = lines[line - 1] if line <= len(lines) else ""
        ignored = _IGNORE.search(text)
        if (ignored and rule in ignored.group(1).replace(" ", "").split(",")) or (rule, line) in seen:
            continue
        seen.add((rule, line))
        risk, severity, message, _ = RULES[rule]
        findings.append(Finding(rule, risk, severity, message, path, line, text.strip()[:160]))
    return findings


def scan_paths(paths: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for root in map(Path, paths):
        files = [root] if root.is_file() else sorted(root.rglob("*.py"))
        for file in files:
            if any(part in {".venv", "venv", "site-packages", "__pycache__", ".git"} for part in file.parts):
                continue
            findings += scan_source(file.read_text(encoding="utf-8", errors="replace"), file.as_posix())
    return findings


def to_sarif(findings: list[Finding]) -> dict:
    rules = [
        {
            "id": rid,
            "name": message.replace(" ", ""),
            "shortDescription": {"text": message},
            "help": {"text": fix},
            "properties": {"tags": ["security", risk, "owasp-agentic-2026"]},
            "defaultConfiguration": {"level": severity},
        }
        for rid, (risk, severity, message, fix) in RULES.items()
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "expedition-scan", "informationUri":
                                "https://akashtalole.github.io/The-Azure-Skills-Expedition/", "rules": rules}},
            "results": [
                {
                    "ruleId": f.rule,
                    "level": f.severity,
                    "message": {"text": f"{f.message} [{f.risk}]: {RULES[f.rule][3]}"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": f.path},
                        "region": {"startLine": f.line},
                    }}],
                }
                for f in findings
            ],
        }],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan agent code for OWASP Agentic Top 10 patterns")
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    parser.add_argument("--output", help="write to a file instead of stdout")
    parser.add_argument("--fail-on", choices=["error", "warning", "never"], default="error")
    args = parser.parse_args(argv)

    findings = scan_paths(args.paths)
    if args.format == "sarif":
        out = json.dumps(to_sarif(findings), indent=2)
    elif args.format == "json":
        out = json.dumps([asdict(f) for f in findings], indent=2)
    else:
        rows = [f"{f.path}:{f.line}: {f.rule} [{f.risk}] {f.severity}: {f.message}\n    {f.snippet}" for f in findings]
        out = "\n".join(rows + [f"\n{len(findings)} finding(s)."])
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
    else:
        print(out)

    levels = {"error": {"error"}, "warning": {"error", "warning"}, "never": set()}[args.fail_on]
    return 1 if any(f.severity in levels for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
