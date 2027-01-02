"""Interactive migration preview: no passphrases via command arguments."""
import argparse
from getpass import getpass, GetPassWarning
from pathlib import Path
import sys
import warnings

from .migration import MigrationError, migrate


def main() -> int:
    parser = argparse.ArgumentParser(description="Crown offline migration preview (synthetic data only)")
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass("New vault passphrase: ")
            if password != getpass("Repeat passphrase: "):
                raise MigrationError("Passphrases do not match.")
        count = migrate(args.source, args.destination, password)
        print(f"Verified {count} records in the new encrypted vault.")
        return 0
    except (MigrationError, GetPassWarning, EOFError, KeyboardInterrupt) as exc:
        print(str(exc) if isinstance(exc, MigrationError) else "Migration canceled.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
