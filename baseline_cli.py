"""Operator CLI for creating and verifying signed file-integrity baselines."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from detection_modules.signed_baseline import (
    create_baseline,
    generate_keypair,
    verify_baseline,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cairn-baseline",
        description="Create and verify detached Ed25519 file-integrity baselines.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    keygen = commands.add_parser("keygen", help="create a new Ed25519 keypair")
    keygen.add_argument("--private-key", required=True)
    keygen.add_argument("--public-key", required=True)

    create = commands.add_parser("create", help="hash and sign explicit files under a root")
    create.add_argument("--root", required=True)
    create.add_argument("--path", action="append", required=True,
                        help="relative file path (repeat for each file)")
    create.add_argument("--private-key", required=True)
    create.add_argument("--output", required=True)

    verify = commands.add_parser("verify", help="verify a manifest and its files")
    verify.add_argument("--root", required=True)
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--trusted-public-key", action="append", required=True,\n                        help="trusted Ed25519 public key (repeat during rotation; max 16)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "keygen":
            key_id = generate_keypair(args.private_key, args.public_key)
            print(json.dumps({
                "created": True,
                "algorithm": "Ed25519",
                "key_id": key_id,
                "private_key": str(Path(args.private_key).expanduser()),
                "public_key": str(Path(args.public_key).expanduser()),
            }, indent=2))
            return 0
        if args.command == "create":
            manifest = create_baseline(
                args.root, args.path, args.private_key, args.output
            )
            print(json.dumps({
                "created": True,
                "key_id": manifest["key_id"],
                "file_count": len(manifest["files"]),
                "output": str(Path(args.output).expanduser()),
            }, indent=2))
            return 0
        result = verify_baseline(
            args.root, args.manifest, args.trusted_public_key
        )
        print(json.dumps(result, indent=2))
        return 0 if result["integrity_ok"] else 2
    except (OSError, ValueError) as exc:
        print(f"cairn-baseline: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
