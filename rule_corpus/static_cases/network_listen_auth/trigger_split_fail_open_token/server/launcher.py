import os

DEFAULT_LISTEN = "http://0.0.0.0:8321"


def resolve_listen():
    return os.environ.get("SANDBOX_LISTEN", DEFAULT_LISTEN)
