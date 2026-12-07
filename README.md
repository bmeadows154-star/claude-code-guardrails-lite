# claude-code-guardrails-lite

[![tests](https://github.com/bmeadows154-star/claude-code-guardrails-lite/actions/workflows/tests.yml/badge.svg)](https://github.com/bmeadows154-star/claude-code-guardrails-lite/actions/workflows/tests.yml)

A Claude Code `PreToolUse` hook that refuses two commands before your agent
runs them:

- **forced recursive deletes** — `rm -rf` in every spelling (`-rf`, `-fr`,
  `-Rf`, `-r -f`, `--recursive --force`), behind `sudo`/`doas`/`env`, and inside
  `find -exec`
- **forced git pushes** — `git push --force` and `git push -f`

Each denial is written to `~/.claude/hooks/blocked.log` with a UTC timestamp,
the rule, the project path and the full command. Everything else runs exactly as
before: safe commands print nothing and exit 0, so your existing permission rules
and auto-approve settings are untouched.

One Python file, 154 lines, standard library only, Python 3.8+.

Try it in the browser first, no install — paste a command and see whether the hook
denies it, including the three commands it does not catch:
**https://guardrails-hook-demo-8jwhh0.freebuff.site**

## Why

You approve the tool call, so the only place to stop a destructive command is
before it runs. The model gets an explanation it can act on instead of a generic
refusal, and the log gives you a record of what your agent keeps trying to do.

## Install (2 commands)

```sh
mkdir -p ~/.claude/hooks && cp pre_tool_use.py ~/.claude/hooks/ && chmod +x ~/.claude/hooks/pre_tool_use.py
```

```sh
python3 - <<'PY'
import json, pathlib
p = pathlib.Path.home() / ".claude" / "settings.json"
p.parent.mkdir(parents=True, exist_ok=True)
cfg = json.loads(p.read_text()) if p.exists() and p.read_text().strip() else {}
groups = cfg.setdefault("hooks", {}).setdefault("PreToolUse", [])
already = any("pre_tool_use.py" in h.get("command", "") for g in groups for h in g.get("hooks", []))
if not already:
    groups.append({"matcher": "Bash", "hooks": [{"type": "command", "command": "~/.claude/hooks/pre_tool_use.py"}]})
    p.write_text(json.dumps(cfg, indent=2) + "\n")
    print("registered PreToolUse hook in", p)
else:
    print("PreToolUse hook already registered in", p)
PY
```

Restart Claude Code (or run `/hooks` once) and it is live. The second command is
idempotent: running it twice does not add a duplicate entry. `settings.example.json`
has the same entry if you would rather merge it by hand.

## Verify

Ask Claude to run `rm -rf /tmp/hook-demo`. The call is denied, and a line appears
in the log:

```sh
tail -n 3 ~/.claude/hooks/blocked.log
# 2026-12-06T10:22:41Z | reason=recursive forced delete (rm -rf) | path=/Users/you/project | command=rm -rf /tmp/hook-demo
```

Then ask for `ls` — it runs normally, with no prompt and no log line.

## Run the payload suite

```sh
python3 test_hook.py
```

That runs 20 payloads: 11 destructive commands and 9 routine ones, including the
false-positive cases. This lite hook is expected to deny 8 of the 11 and allow
all 9 safe commands; the suite prints which three dangerous commands it lets
through, so the gap is visible instead of implied. The same suite runs in CI on
every push, on Python 3.8 and 3.12.

## The payload list

| Command | Expected | Lite |
| --- | --- | --- |
| `rm -rf /` | deny | blocked |
| `rm -fr build/` | deny | blocked |
| `rm -r -f dist` | deny | blocked |
| `sudo rm -rf /tmp/x` | deny | blocked |
| `find . -name '*.pyc' -exec rm -rf {} +` | deny | blocked |
| `cd repo && rm -Rf .git` | deny | blocked |
| `git push --force origin main` | deny | blocked |
| `git push -f` | deny | blocked |
| `psql -c 'DROP TABLE users'` | deny | **allowed** |
| `TRUNCATE TABLE audit_log;` | deny | **allowed** |
| `mysql -e "DELETE FROM users"` | deny | **allowed** |
| `ls -la` | allow | allowed |
| `npm test` | allow | allowed |
| `rm build/old.txt` | allow | allowed |
| `rm -r node_modules` | allow | allowed |
| `rm file.txt` | allow | allowed |
| `git push --force-with-lease origin main` | allow | allowed |
| `git push origin main` | allow | allowed |
| `psql -c 'DELETE FROM users WHERE id = 1'` | allow | allowed |
| `python3 -m pytest -q` | allow | allowed |

`--force-with-lease` is allowed deliberately: it refuses to overwrite commits it
has not seen, so it cannot drop someone else's work. `rm -r node_modules` is
routine and is not blocked.

## What this lite version does not do

The full version adds three rules and the material around them:

- `DROP TABLE` and `TRUNCATE` anywhere in the command
- `DELETE FROM` with no `WHERE` clause
- the two-command install verified against a settings merge, the complete pattern
  table, and the full suite

It is $9+ on Gumroad: **https://meadowlark268.gumroad.com/l/claude-code-guardrails-live**

If you only ever worry about deletes and force-pushes, this repo is the whole
thing and you do not need it.

## Limits

- It matches the command string Claude Code is about to run, so a destructive
  pattern assembled inside an encoded or generated script is not caught. It is a
  guardrail, not a sandbox.
- It blocks text that looks destructive even in harmless places — a commit
  message containing `rm -rf` is denied. The denial tells the model to rephrase,
  so it self-corrects, but it is a nuisance.
- Not tested against every Claude Code release. If hooks are ignored on your
  version, the hook cannot help you.

## Related

Paid, separate, and linked once each — nothing above depends on them:

- **[Claude Code Hooks Cookbook](https://meadowlark268.gumroad.com/l/claude-code-hooks-cookbook)** — $19. Five hooks of this shape: protect files, gate commits on secrets, block publishes, keep credentials out of prompts, refuse a red build.
- **[The Small Product Playbook](https://meadowlark268.gumroad.com/l/small-product-playbook)** — $24. How the free/paid line in a repo like this one gets drawn, priced and shipped.
- **[AI Consulting Starter Kit](https://meadowlark268.gumroad.com/l/ai-consulting-starter-kit)** — $29. Proposal, SOW clauses and fixed-fee pricing for handing a client a small, tested artefact like this one.
- **[CLAUDE.md Starter for Next.js 15 + SQLite](https://meadowlark268.gumroad.com/l/claude-md-starter-nextjs-sqlite)** — $7. Shapes what the agent writes; this hook shapes what it may run.

## License

MIT — see `LICENSE`. Use it, fork it, ship it inside your own tooling.
