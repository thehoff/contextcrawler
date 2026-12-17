# GitHub Copilot Hooks

> Part of [`hooks/`](../README.md) — see also [`src/hooks/`](../../src/hooks/README.md) for installation code

## Specifics

- Uses the `contextcrawler hook copilot` Rust binary (not a shell script) -- no `jq` dependency
- Auto-detects two input formats:
  - VS Code Copilot Chat / PascalCase `PreToolUse`: snake_case `tool_name`/`tool_input`, returns `updatedInput` for transparent rewrite
  - Copilot CLI / camelCase `preToolUse`: `toolName`/`toolArgs` (JSON-stringified args, or an object). Unix sends `toolName: "bash"`; native Windows sends `toolName: "powershell"`. Copilot CLI does not support `updatedInput`, so the hook returns `permissionDecision: "deny"` with a suggestion.
- Installed hook JSON is Copilot CLI schema **version 1**, with `bash` and `powershell` command fields (and `command` as the cross-platform fallback). Without `"version": 1`, Copilot CLI rejects the file.

## Install

```bash
# Project-scoped: .github/hooks/ + .github/copilot-instructions.md
# (VS Code Copilot Chat + Copilot CLI in this repo)
contextcrawler init --copilot

# User-level Copilot CLI (all repos):
#   ~/.copilot/hooks/                  macOS / Linux
#   %USERPROFILE%\.copilot\hooks\      Windows
#   $COPILOT_HOME/hooks/               when set
contextcrawler init -g --copilot

contextcrawler init --show --copilot   # status
```

## Testing

Pipe a payload at the built binary:

```bash
# Unix Copilot CLI
printf '%s' '{"toolName":"bash","toolArgs":"{\"command\":\"git status\"}"}' \
  | contextcrawler hook copilot

# Windows Copilot CLI
printf '%s' '{"toolName":"powershell","toolArgs":"{\"command\":\"git status\"}"}' \
  | contextcrawler hook copilot

# VS Code Copilot Chat
printf '%s' '{"tool_name":"runTerminalCommand","tool_input":{"command":"git status"}}' \
  | contextcrawler hook copilot
```
