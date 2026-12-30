import os

DEFAULT_LISTEN = "http://127.0.0.1:8321"


def resolve_listen():
    return os.environ.get("SANDBOX_LISTEN", DEFAULT_LISTEN)
