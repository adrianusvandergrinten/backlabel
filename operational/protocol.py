"""Fixed byte transport; no caller-selected paths, commands or environments."""
import base64
import json
import signal
import sys
from inspection import require, LIMIT
from validate_authority import decode_record

REQUEST_LIMIT = 4 * LIMIT


def decode_bytes(value):
    require(isinstance(value, str) and len(value) <= (LIMIT + 2) // 3 * 4, "payload_size")
    data = base64.b64decode(value, validate=True)
    require(len(data) <= LIMIT, "payload_size")
    return data


def read_request(stream=None):
    if stream is None:
        stream = sys.stdin.buffer

    def expired(_signal, _frame):
        raise TimeoutError("request_timeout")

    old = signal.signal(signal.SIGALRM, expired)
    signal.alarm(15)
    try:
        data = stream.read(REQUEST_LIMIT + 1)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)
    require(len(data) <= REQUEST_LIMIT, "request_size")
    record = decode_record(data)
    require(isinstance(record, dict), "request_object")
    return record


def reply(record):
    print(json.dumps(record, sort_keys=True, allow_nan=False))
