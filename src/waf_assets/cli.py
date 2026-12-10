"""Command line entry point: ``waf-assets <command> [options]``.

Every command reads its YAML file from the current directory (assets.yaml,
certificates.yaml, apply.yaml) and the credentials WAFAUTHURL / WAFKEY /
WAFSECRET from the environment or a .env file.

Exit codes: 0 OK / nothing to do, 1 some item, conflict or publish/enforce
failed, 2 configuration or usage error (nothing touched).
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .api import ConfigError, WafApiError, load_env_file


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="waf-assets", description="Check Point CloudGuard WAF SaaS: assets, BYOC certificates, publish/enforce.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--env-file", default=None, help="file with WAFAUTHURL / WAFKEY / WAFSECRET (default: .env; exported variables win)")
    sub = p.add_subparsers(dest="command", required=True, metavar="COMMAND")

    d = sub.add_parser("deploy", help="create Web Application assets from assets.yaml")
    d.add_argument("--dry-run", action="store_true", help="validate and print the plan; change nothing")
    d.add_argument("--no-enforce", action="store_true", help="leave the changes pending")
    d.add_argument("-f", "--file", default="assets.yaml", help="default: assets.yaml")

    u = sub.add_parser("upload", help="upload BYOC certificates from certificates.yaml (never links)")
    u.add_argument("--no-enforce", action="store_true", help="leave the changes pending")
    u.add_argument("-f", "--file", default="certificates.yaml", help="default: certificates.yaml")

    a = sub.add_parser("apply", help="link certificates already on the platform to domains, from apply.yaml")
    a.add_argument("--dry-run", action="store_true", help="print the plan; change nothing")
    a.add_argument("--no-enforce", action="store_true", help="leave the changes pending")
    a.add_argument("-f", "--file", default="apply.yaml", help="default: apply.yaml")

    e = sub.add_parser("enforce", help="publish the draft if any and enforce what is pending")
    e.add_argument("--status", action="store_true", help="only print what is pending")
    e.add_argument("--force", action="store_true", help="enforce even if nothing looks pending")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:  # argparse: usage error -> 2, --help/--version -> 0
        return int(e.code or 0)
    try:
        load_env_file(args.env_file or ".env", required=args.env_file is not None)
        if args.command == "deploy":
            from .deploy import run
            return run(dry_run=args.dry_run, no_enforce=args.no_enforce, config_path=args.file)
        if args.command == "upload":
            from .upload import run as run_upload
            return run_upload(no_enforce=args.no_enforce, config_path=args.file)
        if args.command == "apply":
            from .apply import run as run_apply
            return run_apply(dry_run=args.dry_run, no_enforce=args.no_enforce, config_path=args.file)
        from .enforce import run as run_enforce
        return run_enforce(force=args.force, status_only=args.status)
    except ConfigError as e:
        print(f"Configuration error: {e}", file=sys.stderr)
        return 2
    except WafApiError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except Exception as e:
        print(f"Error: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
