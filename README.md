# pi-auto-classifier

**Auto command classifier & safety gate for [Pi Agent](https://github.com/badlogic/pi-mono).**
Regex-guards only the most irreversible operations, then a model reviews every command for **destructiveness + compliance**. Model-first, literal-string aware.

## What it does

Every `bash` command Pi wants to run is passed through a two-stage classifier:

```
bash command
    │
    ▼
①  REGEX GATE  (O(1), 0 tokens)   — blocks only *clearly irreversible* operations
    ├─ rm -rf 根/家/上层/.git · dd 写裸盘 · mkfs/swapon · shutdown/reboot
    ├─ git push -f / reset --hard / clean -f / filter-branch · branch -D
    ├─ DROP/TRUNCATE 数据库 · curl|sh 下载执行 · chmod 777 · 覆写系统关键文件
    └─ (any hit → block with reason; else ↓)
    ▼
②  MODEL REVIEW (spawn 子 pi, current main model)
    ├─ semantic verdict: allow | block | rewrite
    ├─ DISTINGUISHES executing from mentioning——
    │   "echo never run rm -rf" / "grep DROP file.sql" / heredoc bodies are NOT blocked,
    │   only real dangerous execution is.
    ├─ two axes: DESTRUCTIVE (irreversible data loss) + COMPLIANCE (secret leak,
    │   system-path writes, downloading+executing remote scripts, exfiltration, privilege)
    └─ returns {verdict, reason, suggested}
    │      block → reason goes back to the main agent to replan
    │      rewrite → command is rewritten & runs
    └      allow → runs
```

No interactive prompts — the review model decides, and its `reason` is fed back to the main agent to adjust.

## Install

```bash
# from a local checkout
pi install ./pi-auto-classifier

# from git
pi install git:github.com/<you>/pi-auto-classifier

# or npm (if published)
pi install npm:pi-auto-classifier
```

then restart Pi or run `/reload`.

## Usage

Actives automatically. No commands to learn — it just guards.

### Configuration

| Env var | Effect |
|---------|--------|
| `COMMAND_GUARD_DEBUG=1` | Write a decision log to `~/command_guard_debug.log` (segments, heads, regex hits, model verdicts). |
| `PI_CMD_GUARD_SKIP=1` | Internal: skip guard for a sub-process (used to prevent recursion in the review child). |

Tuning which commands go to the model vs. the regex gate is done by editing `extensions/index.ts`:
- `EXTREME` array — add/remove high-confidence irreversible regexes.
- `buildPrompt()` — adjust the review model's instructions / axes.

## Security model

- The regex gate is deliberately minimal: it only catches operations that are **irreversible or system-level** and unambiguous.
- Everything else goes to the **model**, which understands context and distinguishes literal text from real execution — fixing v1's "false-positive on any mention of a dangerous word" problem.
- Review child runs with a `SKIP` flag so it never audits its own commands.
- Timeouts / unparseable verdicts fall back to **allow** (the regex gate still caught anything clearly destructive).
- This extension has full system access (like all Pi extensions) — review the source before installing untrusted forks.

## Development

```bash
# structure
pi-auto-classifier/
├── package.json          # pi-package manifest (pi.extensions → ./extensions/index.ts)
├── extensions/index.ts   # the guard
├── README.md
└── LICENSE               # MIT
```

```bash
# try it for one run (no install)
pi -e ./pi-auto-classifier -p "run some command"

# run the regex-classifier sanity tests
node extensions/index.test.mjs
```

## License

MIT. See [LICENSE](./LICENSE).
