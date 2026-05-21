#!/usr/bin/python3
"""
    Copyright (c) 2025 Penterep Security s.r.o.

    ptguess - Hydra wrapper for credential guessing (PTGUESS)

    ptguess is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    ptguess is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with ptguess.  If not, see <https://www.gnu.org/licenses/>.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import signal
import subprocess
import sys
from shutil import which

sys.path.append(__file__.rsplit("/", 1)[0])

import requests

from ptlibs import ptjsonlib, ptprinthelper
from ptlibs.ptprinthelper import ptprint
from _version import __version__

ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")

# login/password pair as emitted by Hydra on stdout (many modules).
CREDENTIAL_LINE = re.compile(
    r"login:\s*(?P<login>[^\s]+)\s+password:\s*(?P<password>\S+)",
    re.IGNORECASE,
)

# Generic throttling / rate-limit signals in Hydra or server replies (not one fixed SMTP code).
_RATE_LIMIT_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"rate\s*limit",
        r"connection\s+rate\s+limit",
        r"too\s+many\s+(?:connections|attempts|sessions|login)",
        r"throttl",
        r"temporary\s+(?:failure|error)\b.*limit",
        r"\b421\b.*(?:limit|exceed|throttl|block|denied)",
        r"\b429\b",
        r"\b452\b",
        r"\b450\b\s+[\d.]+\s*(?:mailbox\s+)?busy",
        r"try\s+again\s+later",
        r"exceeded.*(?:connection|rate|quota|maximum)",
        r"(?:administratively|globally)\s+denied",
        r"\[WARNING\].*(?:does\s+not\s+allow\s+connecting|could\s+not\s+connect|service\s+not\s+available)",
    )
)


def _strip_ansi(line: str) -> str:
    return ANSI_ESCAPE.sub("", line)


def _line_suggests_rate_limit(line: str) -> bool:
    clean = _strip_ansi(line).strip()
    if not clean:
        return False
    for rx in _RATE_LIMIT_PATTERNS:
        if rx.search(clean):
            return True
    if re.search(r"\[(?:WARNING|ERROR)\]", clean, re.I) and re.search(
        r"(?:rate|limit|throttl|429|421\b|452\b|exceed|too many|not allow connecting)",
        clean,
        re.I,
    ):
        return True
    return False


def _kill_hydra_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, AttributeError):
        proc.terminate()
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError, AttributeError):
            proc.kill()
        proc.wait(timeout=5)


def _parse_credentials_from_log(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in text.splitlines():
        clean = _strip_ansi(line)
        m = CREDENTIAL_LINE.search(clean)
        if not m:
            continue
        login, password = m.group("login"), m.group("password")
        pair = (login, password)
        if pair in seen:
            continue
        seen.add(pair)
        found.append(pair)
    return found


def _shell_split_hydra_args(command: str) -> list[str]:
    command = (command or "").strip()
    if not command:
        return []
    try:
        return shlex.split(command, posix=os.name != "nt")
    except ValueError as e:
        raise ValueError(f"Invalid --command quoting: {e}") from e


ATTACK_MODE_VULN = {
    "weak": "PTV-SVC-AUTHWEAK",
    "recykle": "PTL-SVC-AUTH-RECYLK",
    "default": "PTL-SVC-AUTH-DEFACC",
}

GUESS_NO_BLOCK = "PTV-SVC-GUESSNOBLOCK"


class PtGuess:
    def __init__(self, args: argparse.Namespace) -> None:
        self.ptjson = ptjsonlib.PtJsonLib()
        self.args = args

    def run(self) -> None:
        hydra_bin = which("hydra")
        if not hydra_bin:
            self._emit_json(
                [],
                {"description": "Hydra was not found in PATH."},
                [],
            )
            return

        try:
            parts = _shell_split_hydra_args(self.args.command)
        except ValueError as e:
            self._emit_json([], {"description": str(e)}, [])
            return

        if not parts:
            self._emit_json(
                [],
                {"description": "Empty --command; nothing passed to Hydra."},
                [],
            )
            return

        cmd = [hydra_bin, *parts]
        rate_hit: str | None = None
        collected: list[str] = []

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=True,
        )
        assert proc.stdout is not None
        try:
            for line in iter(proc.stdout.readline, ""):
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                collected.append(line)
                if _line_suggests_rate_limit(line):
                    rate_hit = line.rstrip("\n")
                    _kill_hydra_tree(proc)
                    break
        finally:
            proc.stdout.close()
            if proc.poll() is None:
                _kill_hydra_tree(proc)
            else:
                proc.wait()

        full_log = "".join(collected)

        if rate_hit is not None:
            msg = (
                "Gussing was blocked with message:\r\n"
                f"    {_strip_ansi(rate_hit)}"
            )
            self._emit_json([], {"description": msg}, [])
            return

        vuln_for_creds = ATTACK_MODE_VULN[self.args.attack_mode]
        nodes: list[dict] = []
        for login, password in _parse_credentials_from_log(full_log):
            key = self.ptjson.create_guid()
            nodes.append(
                {
                    "type": "credential",
                    "key": key,
                    "parent": None,
                    "parentType": None,
                    "properties": {
                        "name": login,
                        "login": login,
                        "password": password,
                    },
                    "vulnerabilities": [{"vulnCode": vuln_for_creds}],
                }
            )

        root_vulns = [{"vulnCode": GUESS_NO_BLOCK}]
        self._emit_json(nodes, {}, root_vulns)

    def _emit_json(self, nodes: list, properties: dict, vulnerabilities: list) -> None:
        payload = {
            "nodes": nodes,
            "properties": properties,
            "vulnerabilities": vulnerabilities,
        }
        text = json.dumps(payload, indent=4)
        ptprint(text, "", True)


def get_help():
    return [
        {"description": ["Hydra wrapper for credential guessing"]},
        {"usage": ["ptguess <options>"]},
        {
            "usage_example": [
                'ptguess --command "-L users.txt -P pass.txt pop3://www.example.com" --attack-mode weak',
            ]
        },
        {
            "options": [
                ["", "--command", "<hydra-args>", "Arguments for Hydra (without leading `hydra`)"],
                [
                    "",
                    "--attack-mode",
                    "weak|recykle|default",
                    "Credential vuln code facet (default: weak)",
                ],
                ["-v", "--version", "", "Show script version and exit"],
                ["-h", "--help", "", "Show this help message and exit"],
            ],
        },
    ]


def parse_args():
    parser = argparse.ArgumentParser(add_help=False, description=f"{SCRIPTNAME} <options>")
    parser.add_argument(
        "--command",
        type=str,
        required=True,
        help="Arguments passed to hydra (example: -L u.txt -P p.txt pop3://host)",
    )
    parser.add_argument(
        "--attack-mode",
        type=str,
        choices=("weak", "recykle", "default"),
        default="weak",
        help="Maps to PTV/PTL auth vulnerability codes on credential nodes (default: weak)",
    )
    parser.add_argument("-v", "--version", action="version", version=f"{SCRIPTNAME} {__version__}")

    if len(sys.argv) == 1 or "-h" in sys.argv or "--help" in sys.argv:
        ptprinthelper.help_print(get_help(), SCRIPTNAME, __version__)
        sys.exit(0)

    args = parser.parse_args()
    return args


def main():
    global SCRIPTNAME
    SCRIPTNAME = "ptguess"
    requests.packages.urllib3.disable_warnings()
    args = parse_args()
    PtGuess(args).run()


if __name__ == "__main__":
    main()
