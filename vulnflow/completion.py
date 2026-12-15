"""Shell completion for vulnflow.sh and the Python CLI (`vulnflow completion`).

Prints one script for bash, and for zsh through bashcompinit. It is generated from the
sources each time, so it can't drift:

- vulnflow.sh: the commands of its top-level `case "${1:-}" in` block, plus SCRIPT_ARGS
  (the fixed arguments of the commands that take any; a test checks every key is a command),
  and the Python CLI's subcommand names after `cli`;
- the Python CLI as `vulnflow`, a shell function `vulnflow() { python3 -m vulnflow "$@"; }`
  (not an alias: zsh expands aliases before completing, so it would complete python3): the
  argparse subcommands, their options and choices, by walking build_parser(); the host
  arguments of agent-bundle/agent-revoke complete from machines.toml through
  `vulnflow _complete hosts` (local file, no network, no secrets).

`python3 -m vulnflow` itself is not hooked: that would replace the completion of every
python3 command. Checked by typing Tab in an interactive zsh 5.9 and bash 5.3 (2026-11-29).
"""

from __future__ import annotations

import argparse
import re
import tomllib
from collections.abc import Iterable
from pathlib import Path

# vulnflow.sh commands with fixed arguments (keep in step with its case block and usage)
SCRIPT_ARGS: dict[str, tuple[str, ...]] = {
    "env-sync": ("--dry-run",),
    "report": ("daily", "weekly", "pqc", "--always"),
    "newsletter": ("weekly", "daily", "alert"),
    "schedule": ("install", "remove", "status"),
    "upgrade": ("dojo", "opencve", "dtrack", "auto", "--now", "--dry-run"),
    "destroy": ("--yes",),
}
# Python CLI positionals that take host names from machines.toml
HOST_ARGS = {("agent-bundle", "hosts"), ("agent-revoke", "hosts")}

_WORD = re.compile(r"^[A-Za-z0-9_.:+-]+$")
_CASE_ITEM = re.compile(r"^  ([a-z][a-z0-9|-]*)\)")


def script_commands(path: Path) -> list[str]:
    """The commands of vulnflow.sh's top-level `case "${1:-}" in` block, in order."""
    out: list[str] = []
    inside = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith('case "${1:-}" in'):
            inside, out = True, []  # the last top-level one is the dispatcher
            continue
        if inside and line.startswith("esac"):
            inside = False
            continue
        m = _CASE_ITEM.match(line) if inside else None
        if m:
            out += [w for w in m.group(1).split("|") if w and w not in out]
    return out


def host_names(machines: Path) -> list[str]:
    """[hosts.<name>] of machines.toml; empty when it is missing or unreadable."""
    try:
        data = tomllib.loads(machines.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    hosts = data.get("hosts")
    return sorted(h for h in hosts if _WORD.match(h)) if isinstance(hosts, dict) else []


def _words(items: Iterable[object]) -> str:
    """Space-separated, keeping only plain words (nothing a shell would interpret)."""
    return " ".join(str(w) for w in items if _WORD.match(str(w)))


def _subparsers(ap: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in ap._actions:  # argparse has no public walker
        if isinstance(action, argparse._SubParsersAction):
            return {n: p for n, p in action.choices.items() if not n.startswith("_")}
    return {}


def _value_options(ap: argparse.ArgumentParser) -> list[argparse.Action]:
    """Options that take a value (not flags)."""
    return [a for a in ap._actions if a.option_strings and a.nargs != 0]


def _options(ap: argparse.ArgumentParser) -> list[str]:
    return [o for a in ap._actions for o in a.option_strings if o.startswith("--")]


def _script_part(script: Path, cli_commands: Iterable[str]) -> str:
    commands = [*script_commands(script), "completion"]
    lines = [
        "_vulnflow_sh() {",
        '  local cur="${COMP_WORDS[COMP_CWORD]}" words=""',
        "  if ((COMP_CWORD == 1)); then",
        f'    words="{_words(dict.fromkeys(commands))}"',
        "  else",
        '    case "${COMP_WORDS[1]}" in',
    ]
    lines += [f'      {cmd}) words="{_words(args)}" ;;' for cmd, args in SCRIPT_ARGS.items()]
    # cli: the Python CLI's subcommands (their own arguments complete through `vulnflow`)
    lines.append(f'      cli) ((COMP_CWORD == 2)) && words="{_words(cli_commands)}" ;;')
    lines += [
        "    esac",
        "  fi",
        '  COMPREPLY=($(compgen -W "$words" -- "$cur"))',
        "}",
        "complete -F _vulnflow_sh vulnflow.sh",
    ]
    return "\n".join(lines)


def _cli_part(ap: argparse.ArgumentParser) -> str:
    subs = _subparsers(ap)
    global_values = sorted(o for a in _value_options(ap) for o in a.option_strings)
    lines = [
        "# through the user's vulnflow function, which runs in the clone",
        "_vulnflow_hosts() { vulnflow _complete hosts 2>/dev/null; }",
        "_vulnflow_py() {",
        '  local cur="${COMP_WORDS[COMP_CWORD]}" prev="${COMP_WORDS[COMP_CWORD-1]}" sub="" i',
        "  local words=",
        "  # the subcommand: the first word that is neither an option nor an option's value",
        "  for ((i = 1; i < COMP_CWORD; i++)); do",
        '    case "${COMP_WORDS[i]}" in',
        f"      {'|'.join(global_values)}) ((i++)) ;;",
        "      -*) ;;",
        '      *) sub="${COMP_WORDS[i]}"; break ;;',
        "    esac",
        "  done",
        '  case "$sub:$prev" in',
    ]
    # values of options: their choices, else file names
    for name, p in [("", ap), *subs.items()]:
        for a in _value_options(p):
            pat = "|".join(f"{name}:{o}" for o in a.option_strings)
            if a.choices:
                lines.append(
                    f'    {pat}) COMPREPLY=($(compgen -W "{_words(a.choices)}" -- "$cur")); return ;;'
                )
            else:
                lines.append(f'    {pat}) COMPREPLY=($(compgen -f -- "$cur")); return ;;')
    lines += ["  esac", '  case "$sub" in']
    lines.append(f'    "") words="{_words([*subs, *_options(ap)])}" ;;')
    for name, p in subs.items():
        words = _options(p)
        hosts = False
        for a in p._actions:
            if a.option_strings:
                continue
            if a.choices:
                words = [*map(str, a.choices), *words]
            if (name, a.dest) in HOST_ARGS:
                hosts = True
        extra = " $(_vulnflow_hosts)" if hosts else ""
        lines.append(f'    {name}) words="{_words(words)}{extra}" ;;')
    lines += [
        "  esac",
        '  COMPREPLY=($(compgen -W "$words" -- "$cur"))',
        "}",
        "complete -F _vulnflow_py vulnflow",
    ]
    return "\n".join(lines)


def bash_script(ap: argparse.ArgumentParser, script: Path | None = None) -> str:
    """The completion script; script: vulnflow.sh (default: next to this package)."""
    script = script or Path(__file__).resolve().parent.parent / "vulnflow.sh"
    parts = [
        "# vulnflow shell completion, generated by `./vulnflow.sh completion` (bash; zsh via",
        "# bashcompinit). Load it with: source <(./vulnflow.sh completion)",
        "# The Python CLI completes as `vulnflow`, a function (not an alias: zsh would complete",
        '# python3): vulnflow() { /path/to/vulnflow.sh cli "$@"; }',
        "if [[ -n ${ZSH_VERSION-} ]]; then",
        "  (($+functions[compdef])) || { autoload -U compinit && compinit; }",
        "  autoload -U +X bashcompinit && bashcompinit",
        "fi",
        _script_part(script, _subparsers(ap)) if script.is_file() else "",
        _cli_part(ap),
    ]
    return "\n".join(p for p in parts if p) + "\n"
