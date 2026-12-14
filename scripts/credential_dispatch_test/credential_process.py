#!/usr/bin/env python3
"""AWS credential_process helper for the offline profile-dispatch test.

Emits a fixed key triple in the credential_process JSON format (version 1), so a
test can assert that a profile carrying only a credential_process key really ran
the process. The AWS SDK appends `2>&1` to the configured command, so nothing may
be printed to stderr; keep stdout as the JSON document only.
"""
import json
import sys


def main() -> int:
    print(
        json.dumps(
            {
                "Version": 1,
                "AccessKeyId": "dispatch_process_key",
                "SecretAccessKey": "dispatch_process_secret",
                "SessionToken": "dispatch_process_token",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
