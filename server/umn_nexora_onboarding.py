"""Retryable, idempotent delivery of UMN NEXORA welcome emails."""
from __future__ import annotations
import json
from server.umn_nexora_hub import deliver_pending_onboarding_emails, init_db

def main() -> int:
    init_db()
    result = deliver_pending_onboarding_emails()
    print("UMN NEXORA onboarding delivery: " + json.dumps(result, sort_keys=True), flush=True)
    return 1 if result["failed"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
