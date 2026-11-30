"""Generate cryptographic hashes from text or files."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import BinaryIO, Iterable


DEFAULT_CHUNK_SIZE = 1024 * 1024
DEFAULT_DIGEST_SIZE = 32
ALGORITHMS = tuple(sorted(hashlib.algorithms_guaranteed))


def _validate_digest_size(digest_size: int) -> None:
    if digest_size <= 0:
        raise ValueError("digest_size must be greater than zero")


def _hexdigest(digest, digest_size: int) -> str:
    if digest.digest_size == 0:
        return digest.hexdigest(digest_size)
    return digest.hexdigest()


def hash_bytes(
    data: bytes,
    algorithm: str = "sha256",
    digest_size: int = DEFAULT_DIGEST_SIZE,
) -> str:
    """Return the hexadecimal digest of bytes."""
    _validate_digest_size(digest_size)
    try:
        digest = hashlib.new(algorithm)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"unsupported hash algorithm: {algorithm}") from exc

    digest.update(data)
    return _hexdigest(digest, digest_size)


def hash_text(
    text: str,
    algorithm: str = "sha256",
    encoding: str = "utf-8",
    digest_size: int = DEFAULT_DIGEST_SIZE,
) -> str:
    """Return the hexadecimal digest of text."""
    return hash_bytes(text.encode(encoding), algorithm, digest_size)


def hash_stream(
    stream: BinaryIO,
    algorithm: str = "sha256",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    digest_size: int = DEFAULT_DIGEST_SIZE,
) -> str:
    """Return the hexadecimal digest of a binary stream."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")
    _validate_digest_size(digest_size)

    try:
        digest = hashlib.new(algorithm)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"unsupported hash algorithm: {algorithm}") from exc

    for chunk in iter(lambda: stream.read(chunk_size), b""):
        digest.update(chunk)
    return _hexdigest(digest, digest_size)


def hash_file(
    path: str | Path,
    algorithm: str = "sha256",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    digest_size: int = DEFAULT_DIGEST_SIZE,
) -> str:
    """Return the hexadecimal digest of a file."""
    file_path = Path(path)
    with file_path.open("rb") as stream:
        return hash_stream(stream, algorithm, chunk_size, digest_size)


def _positive_integer(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a cryptographic hash from text, a file, or standard input.",
    )
    parser.add_argument("text", nargs="?", help="text to hash")
    parser.add_argument(
        "-a",
        "--algorithm",
        choices=ALGORITHMS,
        default="sha256",
        help="hash algorithm (default: sha256)",
    )
    parser.add_argument("-f", "--file", type=Path, help="file to hash")
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="read data as text from standard input",
    )
    parser.add_argument(
        "--encoding",
        default="utf-8",
        help="text encoding (default: utf-8)",
    )
    parser.add_argument(
        "--digest-size",
        type=_positive_integer,
        default=DEFAULT_DIGEST_SIZE,
        metavar="BYTES",
        help="output size in bytes for SHAKE algorithms (default: 32)",
    )
    return parser


def _validate_inputs(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    source_count = sum(
        (
            args.text is not None,
            args.file is not None,
            args.stdin,
        )
    )
    if source_count > 1:
        parser.error("choose only one source: text, --file, or --stdin")


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    _validate_inputs(args, parser)

    try:
        if args.file is not None:
            digest = hash_file(args.file, args.algorithm, digest_size=args.digest_size)
        elif args.stdin:
            digest = hash_text(
                sys.stdin.read(), args.algorithm, args.encoding, args.digest_size
            )
        elif args.text is not None:
            digest = hash_text(args.text, args.algorithm, args.encoding, args.digest_size)
        else:
            parser.error("provide text, --file, or --stdin")
    except LookupError as exc:
        parser.error(f"unknown text encoding: {args.encoding}")
    except UnicodeError as exc:
        parser.error(f"could not encode text using {args.encoding}: {exc}")
    except OSError as exc:
        parser.error(f"could not read file: {exc}")

    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
