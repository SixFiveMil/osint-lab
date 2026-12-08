#!/usr/bin/env python3
"""Sync optional free-tier OSINT API keys from .env / environment to BBOT secrets.yml (0600)."""

import os
from pathlib import Path

import yaml
from dotenv import load_dotenv

ENV_PATH = Path(os.environ.get("OSINT_ENV_FILE", ".env"))
BBOT_SECRETS = Path.home() / ".config" / "bbot" / "secrets.yml"


def main() -> None:
    if ENV_PATH.is_file():
        load_dotenv(ENV_PATH, override=True)

    modules: dict[str, dict[str, str]] = {}
    otx = os.environ.get("OTX_API_KEY", "").strip()
    vt = os.environ.get("VT_API_KEY", "").strip()
    gh = os.environ.get("GITHUB_TOKEN", "").strip()
    urlscan = os.environ.get("URLSCAN_API_KEY", "").strip()

    if otx:
        modules["otx"] = {"api_key": otx}
    if vt:
        modules["virustotal"] = {"api_key": vt}
    if gh:
        for mod in ("github_org", "github_usersearch", "github_codesearch"):
            modules[mod] = {"api_key": gh}
    if urlscan:
        modules["urlscan"] = {"api_key": urlscan}

    BBOT_SECRETS.parent.mkdir(parents=True, exist_ok=True)
    if modules:
        content = "# Managed by sync_bbot_secrets.py from environment / .env\n" + yaml.safe_dump(
            {"modules": modules}, sort_keys=True
        )
    else:
        content = "# Managed by sync_bbot_secrets.py (no optional keys configured yet)\nmodules: {}\n"

    BBOT_SECRETS.write_text(content, encoding="utf-8")
    BBOT_SECRETS.chmod(0o600)


if __name__ == "__main__":
    main()

