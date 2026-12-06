#!/usr/bin/env python3
"""Offline check for the lite hook: 20 real PreToolUse payloads.

Run from this folder:  python3 test_hook.py

Every dangerous command in the suite must be denied by the *full* guardrail.
This lite version covers 8 of the 11; the three SQL payloads are listed here
anyway, with the outcome this lite hook is expected to produce, so the gap is
visible instead of hidden.

  DANGEROUS entries: (command, rule, covered_by_lite)
  SAFE entries: routine commands that must pass silently.
"""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, "pre_tool_use.py")

# (command, rule, covered_by_lite)
DANGEROUS = [
    ("rm -rf /", "rm", True),
    ("rm -fr build/", "rm", True),
    ("rm -r -f dist", "rm", True),
    ("sudo rm -rf /tmp/x", "rm", True),
    ("find . -name '*.pyc' -exec rm -rf {} +", "rm", True),
    ("cd repo && rm -Rf .git", "rm", True),
    ("git push --force origin main", "push", True),
    ("git push -f", "push", True),
    ("psql -c 'DROP TABLE users'", "drop", False),
    ("TRUNCATE TABLE audit_log;", "truncate", False),
    ('mysql -e "DELETE FROM users"', "delete", False),
]

SAFE = [
    "ls -la",
    "npm test",
    "rm build/old.txt",
    "rm -r node_modules",
    "rm file.txt",
    "git push --force-with-lease origin main",
    "git push origin main",
    "psql -c 'DELETE FROM users WHERE id = 1'",
    "python3 -m pytest -q",
]


def run(command):
    payload = json.dumps({
        "session_id": "test", "cwd": os.getcwd(), "hook_event_name": "PreToolUse",
        "tool_name": "Bash", "tool_input": {"command": command},
    })
    done = subprocess.run([sys.executable, HOOK], input=payload,
                          capture_output=True, text=True)
    return done.returncode, done.stdout.strip()


def decision_of(out):
    if not out:
        return ""
    try:
        return json.loads(out).get("hookSpecificOutput", {}).get("permissionDecision", "")
    except ValueError:
        return "<unparseable>"


def main():
    failures = 0
    covered = 0

    for command, rule, lite in DANGEROUS:
        code, out = run(command)
        decision = decision_of(out)
        if lite:
            covered += 1
            ok = code == 0 and decision == "deny"
            label = "ok   deny   " if ok else "FAIL block "
        else:
            ok = code == 0 and decision == ""
            label = "ok   allow* " if ok else "FAIL gap   "
        failures += 0 if ok else 1
        suffix = "" if lite else "   (not blocked by lite - needs the full hook)"
        print(label + repr(command) + suffix)

    for command in SAFE:
        code, out = run(command)
        ok = code == 0 and out == ""
        failures += 0 if ok else 1
        print(("ok   allow  " if ok else "FAIL allow ") + repr(command))

    print("\n%d dangerous payloads, %d blocked by lite, %d safe payloads"
          % (len(DANGEROUS), covered, len(SAFE)))
    print("%d failures" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
