"""Allow running RenewalDesk via `python3 -m renewaldesk`."""

from renewaldesk.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
