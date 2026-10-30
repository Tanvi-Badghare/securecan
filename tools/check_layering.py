#!/usr/bin/env python3
"""Fail if a module includes something it is not allowed to depend on.

    python tools/check_layering.py [project-root]

The rules are the architecture (docs/architecture.md). The two that matter most:
  * nothing in the simulated system depends on `attack`: the attacker is outside it, and
  * `detection` and `security` know only about the bus, so they cannot lean on simulator internals.
Runs as the ctest test `layering` when Python is available.
"""
import re
import sys
from pathlib import Path

ALLOWED = {
    "util": set(),
    "bus": set(),
    "sim": {"bus"},
    "security": {"bus"},
    "ecu": {"bus", "security", "sim"},
    "detection": {"bus"},
    # attack holds both the attacker primitives and the scenario harness that drives every
    # other module, so it may use all of them; the reverse is forbidden everywhere above.
    "attack": {"bus", "sim", "security", "ecu", "detection", "util"},
}
INCLUDE = re.compile(r'^\s*#\s*include\s*<securecan/([A-Za-z0-9_]+)/')


def module_of(root: Path, path: Path):
    rel = path.relative_to(root).parts
    if rel[0] == "include" and len(rel) > 2 and rel[1] == "securecan":
        return rel[2]
    if rel[0] == "src" and len(rel) > 2:
        return rel[1]
    return None  # src/main.cpp, tests, tools: not part of a module


def check(root: Path):
    problems = []
    seen = set()
    for top in ("include", "src"):
        for path in sorted((root / top).rglob("*")):
            if path.suffix not in (".hpp", ".cpp"):
                continue
            mod = module_of(root, path)
            if mod is None:
                continue
            seen.add(mod)
            if mod not in ALLOWED:
                problems.append(f"{path.relative_to(root)}: module '{mod}' is not in ALLOWED (add it, with its rules)")
                continue
            for n, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                m = INCLUDE.match(line)
                if not m:
                    continue
                dep = m.group(1)
                if dep == mod:
                    continue
                if dep not in ALLOWED:
                    problems.append(f"{path.relative_to(root)}:{n}: includes unknown module '{dep}'")
                elif dep not in ALLOWED[mod]:
                    problems.append(
                        f"{path.relative_to(root)}:{n}: '{mod}' must not depend on '{dep}' "
                        f"(allowed: {', '.join(sorted(ALLOWED[mod])) or 'nothing'})"
                    )
    return problems, seen


def main(argv):
    root = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent.parent
    problems, seen = check(root)
    if problems:
        print("layering violations:")
        for p in problems:
            print("  " + p)
        return 1
    print(f"layering ok: {len(seen)} modules checked ({', '.join(sorted(seen))})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
