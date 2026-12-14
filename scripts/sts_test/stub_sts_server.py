#!/usr/bin/env python3
"""Local STS stub for the offline AssumeRole tests.

Answers the STS query protocol's AssumeRole action with canned credentials whose
AccessKeyId encodes the requested DurationSeconds (``sts_stub_key_<duration>``) and
whose Expiration is now + duration, so a test can assert that the requested duration
really reached the wire and that the real expiration reached the secret.

Every request is appended to <state_dir>/requests.log as a CSV row:

    action,role_arn,session_name,duration_seconds,external_id,signer,user_agent

``signer`` is the access key id from the SigV4 Authorization header; ``user_agent`` is
the request's User-Agent header (commas replaced by ``;`` to keep the row parseable). When
<state_dir>/max_duration.txt exists and a request asks for more, the stub answers
the same 400 ValidationError document real STS sends for a DurationSeconds above
the role's MaxSessionDuration.

Usage: stub_sts_server.py <state_dir>   (prints "LISTENING <port>" when ready)
"""
import datetime
import os
import re
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_LOCK = threading.Lock()

SUCCESS_TEMPLATE = """<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>{access_key_id}</AccessKeyId>
      <SecretAccessKey>sts_stub_secret</SecretAccessKey>
      <SessionToken>sts_stub_session_token</SessionToken>
      <Expiration>{expiration}</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <Arn>{role_arn}</Arn>
      <AssumedRoleId>AROASTUB:{session_name}</AssumedRoleId>
    </AssumedRoleUser>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>stub-request-id</RequestId></ResponseMetadata>
</AssumeRoleResponse>
"""

MAX_DURATION_ERROR = """<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>ValidationError</Code>
    <Message>The requested DurationSeconds exceeds the MaxSessionDuration set for this role.</Message>
  </Error>
  <RequestId>stub-request-id</RequestId>
</ErrorResponse>
"""


class StubHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    state_dir = None

    def log_message(self, fmt, *args):  # quiet
        pass

    def _signer(self):
        authorization = self.headers.get("Authorization", "")
        match = re.search(r"Credential=([^/]+)/", authorization)
        return match.group(1) if match else ""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", "replace")
        params = dict(urllib.parse.parse_qsl(body))
        action = params.get("Action", "")
        role_arn = params.get("RoleArn", "")
        session_name = params.get("RoleSessionName", "")
        duration = params.get("DurationSeconds", "")
        external_id = params.get("ExternalId", "")

        user_agent = self.headers.get("User-Agent", "").replace(",", ";")

        with LOG_LOCK:
            with open(os.path.join(self.state_dir, "requests.log"), "a", encoding="utf-8") as handle:
                handle.write(
                    "%s,%s,%s,%s,%s,%s,%s\n"
                    % (action, role_arn, session_name, duration, external_id, self._signer(), user_agent)
                )

        if action != "AssumeRole":
            self._respond(400, MAX_DURATION_ERROR.replace("ValidationError", "InvalidAction"))
            return

        duration_seconds = int(duration) if duration.isdigit() else 3600
        max_duration_path = os.path.join(self.state_dir, "max_duration.txt")
        if os.path.exists(max_duration_path):
            with open(max_duration_path, "r", encoding="utf-8") as handle:
                max_duration = int(handle.read().strip() or "43200")
            if duration_seconds > max_duration:
                self._respond(400, MAX_DURATION_ERROR)
                return

        expiration = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=duration_seconds)
        document = SUCCESS_TEMPLATE.format(
            access_key_id="sts_stub_key_%d" % duration_seconds,
            expiration=expiration.strftime("%Y-%m-%dT%H:%M:%SZ"),
            role_arn=role_arn,
            session_name=session_name,
        )
        self._respond(200, document)

    def _respond(self, status, body):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: stub_sts_server.py <state_dir>", file=sys.stderr)
        return 1
    StubHandler.state_dir = sys.argv[1]
    server = ThreadingHTTPServer(("127.0.0.1", 0), StubHandler)
    print("LISTENING %d" % server.server_address[1], flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
