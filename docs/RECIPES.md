# Recipes

Short, copy-paste setups. Each says what was tested. whatsexposed only reads files: it never runs a package, an editor task or an agent.

## 1. Check dependencies before their install scripts run

npm runs `preinstall` / `install` / `postinstall` scripts of every dependency. Install without running them, check, then decide:

```sh
npm ci --ignore-scripts
whatsexposed scan . --include-deps --fail-on high     # exit 1 if a dependency's install hook looks malicious
npm rebuild                                           # only now run the scripts (or keep --ignore-scripts)
```

`--include-deps` reads the `package.json` of installed packages (nested `node_modules` and pnpm layouts included, up to 20,000 per scan) and the local
script their install hook runs. It follows `node setup.js`, `node setup` (no extension), `node 'a b.js'`, `cd scripts && node install.js`,
`node -r ./pre.js app.js` and `npm run other`; it does not follow `sh x.sh`, `python x.py`, command substitution or anything a hook downloads. It does
not walk the packages' source, so it is fast (about 2 seconds for 1,400 packages) and is not a malware scanner: a payload in a file
no install hook reaches is not seen. In the GitHub Action set `include-deps: "true"` after an `npm ci --ignore-scripts` step.
Tested on 1,438 popular packages installed with `--ignore-scripts`: 24 medium "runs a command on install" notes, nothing high or
critical. Expect those medium notes on real projects; they mean "this runs code on install", not "malicious".

## 2. VS Code: findings in the Problems view (no extension to build)

whatsexposed writes SARIF; Microsoft's *SARIF Viewer* extension shows it in the editor. Add a manual task to `.vscode/tasks.json`:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "whatsexposed",
      "type": "shell",
      "command": "whatsexposed scan . --sarif > whatsexposed.sarif; true",
      "problemMatcher": []
    }
  ]
}
```

Run it from *Terminal > Run Task*, then open `whatsexposed.sarif`. Do **not** add `"runOptions": {"runOn": "folderOpen"}`: whatsexposed
itself reports run-on-open tasks as a way malware starts, and a task you did not start should not run code. Tested: the SARIF
output is valid SARIF 2.1.0 (version and result count checked); I did not run the task inside VS Code.

## 3. Coding agents: scan after every edit

A Claude Code hook can scan after the agent writes a file and send the findings back to the agent. In `.claude/settings.json`:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit",
        "hooks": [
          { "type": "command", "command": "whatsexposed scan . --fail-on high --fail-on-credentials >&2 || exit 2" }
        ]
      }
    ]
  }
}
```

`--fail-on-credentials` also catches a guessed secret such as `KEY=value` in a `.env`, which is only medium and would not fail the
default gate. The scan covers the whole folder each time; it is fast on a normal repository, so check it on yours before
relying on it. Notes:

- whatsexposed reports this very hook as `hook.auto_run` (medium): a command that runs automatically. That is correct. Review it
  once, keep it in version control, and accept it with `--allowlist` if you want the report quiet.
- Tested: the scanner side (the exit code is 1 on a secret, 0 on a clean folder, and the settings file is reported as above). I did
  not run the hook inside a live Claude Code session, and other agents (Cursor, Codex, Gemini CLI) use different hook formats.
- This is a check on files after they are written. It is not a monitor of what the agent does, and it does not stop a command
  that has already run.
