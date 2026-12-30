from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import NoReturn

from . import __version__
from .artifacts import ArtifactError
from .audit import audit_files
from .catalog import get_rule, list_rules
from .config import ConfigError, load_policy
from .crypto import CryptoUnavailableError, require_crypto
from .models import Severity
from .reporting import (
    apply_baseline,
    baseline_fingerprints,
    render_json,
    render_rule_explanation,
    render_sarif,
    render_text,
)


class _ArgumentParser(argparse.ArgumentParser):
    """Exit 3 on usage errors: argparse uses 2, which here means that findings exist."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def parser() -> argparse.ArgumentParser:
    root = _ArgumentParser(
        prog="webauthn-audit", description="Offline-first WebAuthn/passkey ceremony auditor"
    )
    root.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    root.add_argument(
        "--explain",
        metavar="RULE_ID",
        help="inspect a catalog rule's rationale, spec reference, and remediation",
    )
    commands = root.add_subparsers(dest="command")
    lint = commands.add_parser(
        "lint", help="audit options, responses, or paired ceremony envelopes"
    )
    lint.add_argument("artifacts", nargs="+", type=Path)
    lint.add_argument("--config", type=Path)
    lint.add_argument("--profile", choices=("baseline", "passkey", "high-assurance"))
    lint.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    lint.add_argument("--output", type=Path)
    lint.add_argument("--baseline", type=Path)
    lint.add_argument("--fail-on", choices=tuple(item.name.lower() for item in Severity))
    lint.add_argument(
        "--verify-crypto",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="enable or disable optional cryptographic signature/attestation verification "
        "(default: auto when cryptography is installed); enabling it makes every signed artifact "
        "that is not verified a finding",
    )
    lint.add_argument("--no-color", action="store_true")
    commands.add_parser("rules", help="list checks and normative references")
    explain = commands.add_parser(
        "explain", help="show rationale, spec reference, and remediation for a rule ID"
    )
    explain.add_argument("rule_id", metavar="RULE_ID")
    explain.add_argument("--format", choices=("text", "json"), default="text")
    return root


def _handle_explain(rule_id: str, *, fmt: str = "text") -> int:
    rule = get_rule(rule_id)
    if rule is None:
        print(
            f"webauthn-audit: error: unknown rule ID {rule_id!r}; "
            "run 'webauthn-audit rules' to list valid rules",
            file=sys.stderr,
        )
        return 3
    sys.stdout.write(render_rule_explanation(rule, fmt=fmt))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    arg_parser = parser()
    args = arg_parser.parse_args(argv)
    if args.explain:
        return _handle_explain(args.explain)
    if args.command is None:
        arg_parser.print_help(sys.stderr)
        return 3
    if args.command == "rules":
        for rule in list_rules():
            print(
                f"{rule.id}\t{rule.severity.name.lower()}\t{rule.title}\t{rule.references[0].url}"
            )
        return 0
    if args.command == "explain":
        return _handle_explain(args.rule_id, fmt=args.format)
    try:
        policy = load_policy(args.config, profile=args.profile)
        if args.fail_on:
            policy = replace(policy, fail_on=Severity.parse(args.fail_on))
        if args.verify_crypto is not None:
            policy = replace(policy, verify_crypto=args.verify_crypto)
        if policy.verify_crypto is True:
            require_crypto()
        result = audit_files(args.artifacts, policy)
        if args.baseline:
            result = apply_baseline(result, baseline_fingerprints(args.baseline))
    except (ConfigError, ArtifactError, CryptoUnavailableError, ValueError) as exc:
        print(f"webauthn-audit: error: {exc}", file=sys.stderr)
        return 3
    if args.format == "json":
        rendered = render_json(result, policy)
    elif args.format == "sarif":
        rendered = render_sarif(result, policy)
    else:
        use_color = (
            not args.no_color
            and args.output is None
            and sys.stdout.isatty()
            and os.getenv("NO_COLOR") is None
        )
        rendered = render_text(result, policy, color=use_color)
    if args.output:
        try:
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"webauthn-audit: error: cannot write {args.output}: {exc}", file=sys.stderr)
            return 3
    else:
        sys.stdout.write(rendered)
    return 2 if any(f.rule.severity >= policy.fail_on for f in result.active(policy)) else 0
