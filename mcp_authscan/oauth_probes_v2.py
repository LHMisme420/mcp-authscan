"""OAuth Authorization Server Assessment - Nine security probes."""
from importlib.metadata import version as _dist_version  # noqa: F401  (kept for importers)
from mcp_authscan.identity import USER_AGENT, client_info
import json
import os
import re
import sys
from urllib.error import HTTPError, URLError
from .errors import EgressRefusalError
from urllib.request import Request, urlopen, HTTPRedirectHandler, build_opener
from ._common import isolated, record, redact_secrets, SEVERITY_ORDER, debug
from urllib.parse import urlparse, urlencode, urlsplit, urlunsplit, urljoin, parse_qsl, quote_plus
import base64
import hashlib
import secrets
import socket
import time
from .monolith import assert_url_is_fetchable

from mcp_authscan.http_headers import Headers


class _NoRedirect(HTTPRedirectHandler):
    """Never follow a redirect: the 3xx comes back as an HTTPError carrying its Location."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = build_opener(_NoRedirect)


_PACE={"t":0.0}

def _pace():
    import os, time
    r=float(os.environ.get("MCPAUTHSCAN_RATE","0") or 0)
    if r<=0: return
    d=time.time()-_PACE["t"]
    i=1.0/r
    if d<i: time.sleep(i-d)
    _PACE["t"]=time.time()

from urllib.request import HTTPRedirectHandler

MAX_BODY_BYTES = 8 * 1024 * 1024
MAX_REDIRECTS = 5
_REDIRECT_CODES = (301, 302, 303, 307, 308)



import http.client
import ssl
import ipaddress
from urllib.request import HTTPHandler, HTTPSHandler, ProxyHandler
from urllib.error import HTTPError
from contextvars import ContextVar

_PIN = ContextVar("authscan_pinned_address", default=None)
_DEADLINE = ContextVar("authscan_deadline", default=None)


def _remaining():
    deadline = _DEADLINE.get()
    if deadline is None:
        return 5.0
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise EgressRefusalError("total HTTP request deadline exceeded")
    return remaining


def _resolve_pinned(url, allow_private=None):
    from mcp_authscan import monolith

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise EgressRefusalError("refusing non-HTTP(S) or hostless URL")

    if parsed.username is not None or parsed.password is not None:
        raise EgressRefusalError("URL credentials are not permitted")

    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise EgressRefusalError("invalid destination port") from exc

    permitted = (
        monolith.ALLOW_PRIVATE_TARGETS
        if allow_private is None else allow_private
    ) or monolith.is_permitted_private_host(parsed.hostname)

    try:
        records = socket.getaddrinfo(
            parsed.hostname, port, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise EgressRefusalError(
            f"cannot resolve {parsed.hostname}: {exc}"
        ) from exc

    if not records:
        raise EgressRefusalError(
            f"cannot resolve {parsed.hostname}: empty DNS response"
        )

    for record in records:
        address = record[4][0]
        if not permitted and not monolith.is_global_address(address):
            raise EgressRefusalError(
                f"refusing to fetch {url}: {parsed.hostname} "
                f"resolves to non-public address {address}"
            )

    address = records[0][4][0]
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped

    return str(ip)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        pinned = _PIN.get()
        if pinned is None:
            raise EgressRefusalError("missing validated destination IP")
        self.sock = socket.create_connection(
            (pinned, self.port),
            timeout=min(self.timeout, _remaining()),
            source_address=self.source_address,
        )
        self.sock.settimeout(_remaining())


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        pinned = _PIN.get()
        if pinned is None:
            raise EgressRefusalError("missing validated destination IP")
        raw = socket.create_connection(
            (pinned, self.port),
            timeout=min(self.timeout, _remaining()),
            source_address=self.source_address,
        )
        try:
            raw.settimeout(_remaining())
            self.sock = self._context.wrap_socket(
                raw,
                server_hostname=self.host,
            )
            self.sock.settimeout(_remaining())
        except BaseException:
            raw.close()
            raise


class _PinnedHTTPHandler(HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(HTTPSHandler):
    def __init__(self):
        super().__init__(context=ssl.create_default_context())

    def https_open(self, req):
        context = self._context

        class Connection(_PinnedHTTPSConnection):
            def __init__(self, host, **kwargs):
                kwargs["context"] = context
                super().__init__(host, **kwargs)

        return self.do_open(Connection, req)


def _check_hop(url, allow_private=None, allowed_hosts=None):
    from mcp_authscan import monolith

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    hosts = (
        monolith.ALLOWED_HOSTS
        if allowed_hosts is None else set(allowed_hosts)
    )

    if not hostname or hostname not in hosts:
        raise EgressRefusalError(
            "host " + hostname + " not in authorized set: " + str(sorted(hosts))
        )

    pinned = _resolve_pinned(url, allow_private)
    _PIN.set(pinned)
    return hosts


def _read_capped(resp, limit=MAX_BODY_BYTES):
    chunks = []
    total = 0

    while True:
        remaining = _remaining()
        # urllib wraps the HTTPResponse; reach the live socket
        fp = resp
        sock = None
        for _ in range(5):
            if hasattr(fp, "raw") and hasattr(fp.raw, "_sock"):
                sock = fp.raw._sock
                break
            fp = getattr(fp, "fp", None)
            if fp is None:
                break

        if sock is not None:
            sock.settimeout(remaining)

        chunk_size = min(65536, limit + 1 - total)
        import http.client
        fp = getattr(resp, "fp", None)
        if isinstance(resp, http.client.HTTPResponse):
            data = resp.read1(chunk_size)
        elif isinstance(fp, http.client.HTTPResponse):
            data = fp.read1(chunk_size)
        else:
            data = resp.read(chunk_size)
        if not data:
            return b"".join(chunks)

        chunks.append(data)
        total += len(data)
        if total > limit:
            raise EgressRefusalError(
                f"response body exceeded {limit} bytes"
            )


def _open_no_redirect(request_obj, timeout=5):
    opener = build_opener(
        ProxyHandler({}),
        _PinnedHTTPHandler(),
        _PinnedHTTPSHandler(),
        _NoRedirect(),
    )
    return opener.open(
        request_obj,
        timeout=min(timeout, _remaining()),
    )


def _dial_pinned(port, timeout, source_address=None):
    """Open a socket straight to the pinned IP -- exactly one resolution, no second lookup.

    socket.create_connection() re-runs getaddrinfo on its host argument; connecting to
    the already-checked numeric address directly closes that second-resolution window, so
    a request connects only to the address _resolve_pinned checked. Used by the live-scan
    transport (open_pinned); the probe transport keeps its own connect unchanged.
    """
    pinned = _PIN.get()
    if pinned is None:
        raise EgressRefusalError("missing validated destination IP")
    family = socket.AF_INET6 if ":" in pinned else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        if source_address:
            sock.bind(source_address)
        sock.connect((pinned, port))
    except BaseException:
        sock.close()
        raise
    return sock


class _DirectPinnedHTTPConnection(_PinnedHTTPConnection):
    def connect(self):
        self.sock = _dial_pinned(
            self.port, min(self.timeout, _remaining()), self.source_address
        )
        self.sock.settimeout(_remaining())


class _DirectPinnedHTTPSConnection(_PinnedHTTPSConnection):
    def connect(self):
        raw = _dial_pinned(
            self.port, min(self.timeout, _remaining()), self.source_address
        )
        try:
            raw.settimeout(_remaining())
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
            self.sock.settimeout(_remaining())
        except BaseException:
            raw.close()
            raise


class _DirectPinnedHTTPHandler(HTTPHandler):
    def http_open(self, req):
        return self.do_open(_DirectPinnedHTTPConnection, req)


class _DirectPinnedHTTPSHandler(HTTPSHandler):
    def __init__(self):
        super().__init__(context=ssl.create_default_context())

    def https_open(self, req):
        context = self._context

        class Connection(_DirectPinnedHTTPSConnection):
            def __init__(self, host, **kwargs):
                kwargs["context"] = context
                super().__init__(host, **kwargs)

        return self.do_open(Connection, req)


def _open_no_redirect_direct(request_obj, timeout=5):
    opener = build_opener(
        ProxyHandler({}),
        _DirectPinnedHTTPHandler(),
        _DirectPinnedHTTPSHandler(),
        _NoRedirect(),
    )
    return opener.open(
        request_obj,
        timeout=min(timeout, _remaining()),
    )


def open_pinned(request_obj, timeout=5, allow_private=None):
    """Destination-validated, DNS-pinned, redirect-refusing open -- no scope gate.

    This is the destination-safety half of _check_hop, split out: it resolves the
    host once, refuses any non-global address (unless allow_private), pins the
    connection to that resolved IP, and refuses redirects -- but it does NOT check
    ALLOWED_HOSTS. The scope check stays in _check_hop/_egress_guard for the probe
    path; the live-scan sites route here so they get rebinding safety without being
    forced through the scan scope.
    """
    deadline_token = _DEADLINE.set(time.monotonic() + timeout)
    pin_token = _PIN.set(_resolve_pinned(request_obj.full_url, allow_private))
    try:
        return _open_no_redirect_direct(request_obj, _remaining())
    finally:
        _PIN.reset(pin_token)
        _DEADLINE.reset(deadline_token)


def _egress_guard(request_obj, timeout=5, allow_private=None,
                  allowed_hosts=None, follow_redirects=True):
    from urllib.parse import urljoin
    from urllib.request import Request

    deadline_token = _DEADLINE.set(time.monotonic() + timeout)
    pin_token = None

    try:
        url = request_obj.full_url
        method = request_obj.get_method()
        body = request_obj.data
        headers = dict(request_obj.headers)

        for hop in range(MAX_REDIRECTS + 1):
            _check_hop(url, allow_private, allowed_hosts)
            current = Request(
                url, data=body, headers=headers, method=method
            )

            try:
                with _open_no_redirect(
                    current, _remaining()
                ) as resp:
                    return (
                        resp.status,
                        Headers(resp.headers),
                        _read_capped(resp),
                    )
            except HTTPError as exc:
                location = (
                    exc.headers.get("Location")
                    if exc.headers else None
                )
                if not (
                    follow_redirects
                    and exc.code in _REDIRECT_CODES
                    and location
                ):
                    return (
                        exc.code,
                        Headers(exc.headers),
                        _read_capped(exc),
                    )

                old_url = url
                url = urljoin(url, location)

                old_origin = urlparse(old_url)
                new_origin = urlparse(url)
                if (
                    old_origin.scheme,
                    old_origin.hostname,
                    old_origin.port,
                ) != (
                    new_origin.scheme,
                    new_origin.hostname,
                    new_origin.port,
                ):
                    headers = {
                        k: v for k, v in headers.items()
                        if k.lower() not in (
                            "authorization", "proxy-authorization",
                            "cookie", "host"
                        )
                    }

                if exc.code == 303 or (
                    exc.code in (301, 302) and method == "POST"
                ):
                    method = "GET"
                    body = None

        raise EgressRefusalError(
            f"redirect chain exceeded {MAX_REDIRECTS} hops"
        )
    finally:
        _PIN.set(None)
        _DEADLINE.reset(deadline_token)

def _client_creds(client_id=None, client_secret=None, redirect_uri=None):
    """Resolve OAuth client credentials: explicit argument, else environment."""
    return (
        client_id or os.environ.get("MCPAUTHSCAN_CLIENT_ID"),
        client_secret or os.environ.get("MCPAUTHSCAN_CLIENT_SECRET"),
        redirect_uri or os.environ.get("MCPAUTHSCAN_REDIRECT_URI"),
    )


OAUTH_PROBE_VERSION = "2.0.0"

# Redirect URI for a dynamically registered client (RFC 7591), chosen and controlled by the
# scanner: a loopback address (RFC 8252) where nothing listens. Probes never follow a redirect
# and never fetch a Location, so nothing is ever sent to it.
# Loopback redirects (RFC 8252) offered at dynamic registration, in order (PROBE_CONTRACT.md
# "Client source"). No port: nothing listens there and the scanner never fetches them.
REDIRECT_CANDIDATES = (
    "http://localhost/mcp-authscan/callback",
    "http://127.0.0.1/mcp-authscan/callback",
    "http://[::1]/mcp-authscan/callback",
)

# token-cors [4] acquired-token mode (--acquire-token). Off by default: the probe then sends one
# POST with no authorization code. When True it obtains a real access token through one
# authorization-code request with PKCE S256 and takes its verdict from the token response.
ACQUIRE_TOKEN = False
# --register-client; monolith.main() sets this from the CLI. Off by default: a default run sends
# no RFC 7591 registration. When True, a client this run registers is removed after the last
# probe and the outcome is recorded in CLIENT_REPORTS (client_removal, client_deleted).
REGISTER_CLIENT = False
REGISTRATION_OFF = "not attempted: client registration is off (enable with --register-client)"
# --allow-private; monolith.main() sets this from the CLI. Default False, the same as
# monolith.ALLOW_PRIVATE_TARGETS. Without a module-level value, a probe called before
# main() raised NameError, which the probes' broad except recorded as NOT_OBSERVED.
ALLOW_PRIVATE_TARGETS = False
# Seconds this run spent waiting on stdin at the attended --acquire-token step; monolith.main()
# subtracts it from the reported Elapsed Time, which describes the scan, not the operator.
ATTENDED_WAIT_SECONDS = 0.0

HOSTILE_ORIGIN = "https://hostile.example.com"
# Named limitations of the attended exchange (PROBE_CONTRACT.md [4])
NO_PASTE_LIMITATION = "Consent not completed: no redirect address pasted"
REFUSED_LIMITATION = "Consent refused at the authorization server"
WRONG_REDIRECT_LIMITATION = "Pasted address is not the registered redirect"
STATE_LIMITATION = "Pasted address state does not match the request"
NO_CODE_LIMITATION = "Pasted address carries no authorization code"

# One entry per run_oauth_assessment: where probes 7 and 8 got their client, the redirect used,
# and what client removal and token revocation returned. Holds no secret. scan_live_server clears
# it per scan.
CLIENT_REPORTS = []  # type: list[dict]
# What happened to the tokens token-cors [4] obtained in the current assessment (--acquire-token):
# unconfirmed is None when no token was obtained. Token types and results only, never a token.
TOKEN_REVOCATION = {}  # type: dict


class _Client:
    """A client for authorization requests. secret and registration_access_token stay in memory
    only; repr never shows them. registration_client_uri is the RFC 7592 client configuration
    endpoint, when the registration returned one."""
    __slots__ = ("client_id", "redirect_uri", "source", "usable", "secret", "registration_access_token",
                 "registration_client_uri", "auth_method")

    def __init__(self, client_id, redirect_uri, source, usable=True, secret=None, registration_access_token=None,
                 registration_client_uri=None, auth_method=None):
        self.auth_method = auth_method   # token_endpoint_auth_method from the registration response
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.source = source
        self.usable = usable
        self.secret = secret
        self.registration_access_token = registration_access_token
        self.registration_client_uri = registration_client_uri

    def __repr__(self):
        return "<client %s source=%s>" % (self.client_id, self.source)


CLIENT_SECRET_BASIC = "client_secret_basic"
CLIENT_SECRET_POST = "client_secret_post"


def _token_auth_method(client=None, metadata=None):
    """How a client authenticates at the token and revocation endpoints (since probe set 2026.10.30.1).

    "client_secret_basic" (HTTP Basic, RFC 6749 2.3.1) or "client_secret_post" (client_secret in
    the form body). In order: for a registered client, the token_endpoint_auth_method its
    registration response returned; for a client from the environment,
    MCPAUTHSCAN_TOKEN_ENDPOINT_AUTH_METHOD when it names one of the two; then the metadata, Basic
    when token_endpoint_auth_methods_supported lists client_secret_basic and not
    client_secret_post; otherwise client_secret_post, as before 2026.10.30.1.
    """
    registered = client is not None and client.source == "registered"
    if registered and isinstance(client.auth_method, str):
        return CLIENT_SECRET_BASIC if client.auth_method == CLIENT_SECRET_BASIC else CLIENT_SECRET_POST
    if not registered:
        chosen = (os.environ.get("MCPAUTHSCAN_TOKEN_ENDPOINT_AUTH_METHOD") or "").strip()
        if chosen in (CLIENT_SECRET_BASIC, CLIENT_SECRET_POST):
            return chosen
    supported = (metadata or {}).get("token_endpoint_auth_methods_supported")
    if isinstance(supported, list) and CLIENT_SECRET_BASIC in supported and CLIENT_SECRET_POST not in supported:
        return CLIENT_SECRET_BASIC
    return CLIENT_SECRET_POST


def _basic_client_auth(req, form, client_id, secret, method):
    """With method client_secret_basic, a client_id and a secret: send the secret only in
    "Authorization: Basic base64(form-urlencoded client_id ":" form-urlencoded secret)"
    (RFC 6749 2.3.1) and drop client_secret from form. Otherwise change nothing.

    Returns the header value, only so the caller can withhold an error_description echoing it,
    or None. The value is never printed, logged or recorded (records keep response headers only).
    """
    if method != CLIENT_SECRET_BASIC or not secret or not client_id:
        return None
    form.pop("client_secret", None)
    pair = "%s:%s" % (quote_plus(client_id), quote_plus(secret))
    value = "Basic " + base64.b64encode(pair.encode("utf-8")).decode("ascii")
    req.add_header("Authorization", value)
    pair = None
    return value


def _apply_client_secret(req, form, client_id, secret, client=None, metadata=None):
    """The one place a token-endpoint request (acquired-mode token exchange, default-mode
    token-cors, password-grant) gets its client secret: the method is _token_auth_method(client,
    metadata); Basic puts it in the Authorization header (via _basic_client_auth), anything else
    puts client_secret in form. Without a secret nothing is added. Returns the Basic header value
    or None, only so the caller can withhold an echoing error_description.

    Revocation does not use this: it always sends client_secret, empty for a public client
    (PROBE_CONTRACT.md, probe set 2026.11.02).
    """
    if secret:
        form["client_secret"] = secret
    return _basic_client_auth(req, form, client_id, secret, _token_auth_method(client, metadata))


def _oauth_error(body):
    """The "error" string of a JSON error body, else None."""
    try:
        doc = json.loads((body or b"").decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    err = doc.get("error") if isinstance(doc, dict) else None
    return err if isinstance(err, str) and err else None


def _oauth_description(body):
    """The "error_description" string of a JSON error body, else None."""
    try:
        doc = json.loads((body or b"").decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    desc = doc.get("error_description") if isinstance(doc, dict) else None
    return desc if isinstance(desc, str) and desc else None


def _status_text(status, body, sent=None):
    """"HTTP <status>[ error=<code>][ error_description="<verbatim>"]", on one line.

    A newline in the description is written as the two characters \\n. sent maps a name
    (access_token, client_secret, ...) to a value this run sent; a description containing any
    of them is withheld and the first such name is reported instead, never the value.
    """
    err = _oauth_error(body)
    text = "HTTP %d%s" % (status, (" error=%s" % err) if err else "")
    desc = _oauth_description(body)
    if desc is None:
        return text
    leaked = next((name for name, value in (sent or {}).items()
                   if isinstance(value, str) and value and value in desc), None)
    if leaked:
        return text + " error_description withheld: it contained the %s this run sent" % leaked
    return text + ' error_description="%s"' % desc.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\\n")


def _register_once(endpoint, redirect_uri):
    """One RFC 7591 registration POST for redirect_uri. Returns (status, doc) or (None, reason).

    Exceptions are reported by type only, never by message. Never follows a redirect.
    """
    req = Request(endpoint, method="POST", data=json.dumps({
        "client_name": "mcp-authscan",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    }).encode("utf-8"))
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    try:
        _pace(); status, _, body = _egress_guard(req, follow_redirects=False)
    except EgressRefusalError:
        return None, "registration_endpoint outside allowed scope"
    except Exception as e:
        return None, "registration request failed: %s" % type(e).__name__
    return status, body


def _register_client(metadata, tried=None):
    """RFC 7591 registration at the advertised registration_endpoint, trying REDIRECT_CANDIDATES in
    order and moving to the next only when the server answers 4xx error=invalid_redirect_uri.

    Returns (client, reason). client is None when no client was created; a client whose response
    did not list its redirect_uri is returned with usable=False so it is still revoked. When
    tried is a list, one {"redirect_uri", "result"} entry is appended per registration request.
    """
    tried = [] if tried is None else tried
    if not metadata.get("authorization_endpoint"):
        return None, "not attempted: no authorization_endpoint advertised"
    endpoint = metadata.get("registration_endpoint")
    if not endpoint:
        return None, "no registration_endpoint advertised"
    for redirect_uri in REDIRECT_CANDIDATES:
        status, body = _register_once(endpoint, redirect_uri)
        if status is None:
            tried.append({"redirect_uri": redirect_uri, "result": body})
            return None, body
        if not 200 <= status < 300:
            tried.append({"redirect_uri": redirect_uri, "result": "refused, " + _status_text(status, body)})
            if 400 <= status < 500 and _oauth_error(body) == "invalid_redirect_uri":
                continue
            return None, "registration returned " + _status_text(status, body)
        try:
            doc = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            doc = None
        client_id = doc.get("client_id") if isinstance(doc, dict) else None
        if not isinstance(client_id, str) or not client_id.strip():
            tried.append({"redirect_uri": redirect_uri, "result": "HTTP %d, no client_id" % status})
            return None, "registration response carried no client_id"
        client = _Client(client_id, redirect_uri, "registered",
                         secret=doc.get("client_secret"),
                         registration_access_token=doc.get("registration_access_token"),
                         registration_client_uri=doc.get("registration_client_uri"),
                         auth_method=doc.get("token_endpoint_auth_method"))
        uris = doc.get("redirect_uris")
        doc = body = None
        if uris is not None and not (isinstance(uris, list) and redirect_uri in uris):
            client.usable = False
            tried.append({"redirect_uri": redirect_uri, "result": "HTTP %d, response did not list it" % status})
            return client, "registration response did not list the scanner's redirect_uri %s" % redirect_uri
        tried.append({"redirect_uri": redirect_uri, "result": "accepted, HTTP %d" % status})
        return client, "HTTP %d, client_id %s" % (status, client_id)
    return None, "registration refused every redirect candidate: " + _status_text(status, body)


def _remove_client(oauth_server_url, client):
    """Remove a client this run registered, after the last probe that uses it.

    RFC 7592 DELETE on registration_client_uri with "Authorization: Bearer
    <registration_access_token>", only when the registration returned both; the RFC 7009
    revocation_endpoint is never used for a client. Otherwise client removal is out of scope.
    Returns (deleted, what happened); deleted is True only for a 2xx. The client's credentials
    are dropped either way.
    """
    uri, rat = client.registration_client_uri, client.registration_access_token
    sent = {"registration_access_token": rat, "client_secret": client.secret}
    client.secret = client.registration_access_token = None
    if not (isinstance(uri, str) and uri and isinstance(rat, str) and rat):
        rat = sent = None
        return False, ("client removal is out of scope for this tool: client_id %s registered at %s by this run "
                       "was not removed" % (client.client_id, oauth_server_url))
    req = Request(uri, method="DELETE")
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("Authorization", "Bearer " + rat)
    rat = None
    try:
        _pace(); status, _, body = _egress_guard(req, follow_redirects=False)
    except EgressRefusalError:
        status, outcome = None, "registration_client_uri outside allowed scope"
    except Exception as e:
        status, outcome = None, "request failed: %s" % type(e).__name__
    finally:
        req = None
    if status is not None:
        outcome = _status_text(status, body, sent)
    sent = None
    if status is not None and 200 <= status < 300:
        return True, "deleted: client_id %s, RFC 7592 DELETE %s" % (client.client_id, outcome)
    return False, ("client deletion not confirmed: client_id %s, RFC 7592 DELETE %s; remove it on the server"
                   % (client.client_id, outcome))


class ProbeRecord:
    """Single probe result with full evidence trail."""
    def __init__(self, probe_id, name, status, *, http_status=None,
                 headers_observed=None, body_excerpt="", body_sha256=None,
                 prerequisites=None, prerequisite_met=True, limitation=None,
                 probe_class=None, detail=None, severity=None, endpoint=None):
        self.probe_id = probe_id
        self.name = name
        self.status = status
        self.http_status = http_status
        self.headers_observed = headers_observed or {}
        self.body_excerpt = body_excerpt
        self.body_sha256 = body_sha256
        self.prerequisites = list(prerequisites or [])
        self.prerequisite_met = prerequisite_met
        self.limitation = limitation
        self.probe_class = probe_class
        self.detail = detail
        self.severity = severity
        self.endpoint = endpoint

    def as_dict(self):
        return {
            "probe_id": self.probe_id,
            "name": self.name,
            "status": self.status,
            "http_status": self.http_status,
            "headers_observed": dict(self.headers_observed or {}),
            "body_excerpt": self.body_excerpt,
            "body_sha256": self.body_sha256,
            "prerequisites": list(self.prerequisites or []),
            "prerequisite_met": self.prerequisite_met,
            "limitation": self.limitation,
            "probe_class": self.probe_class,
            "detail": self.detail,
            "severity": self.severity,
            "endpoint": self.endpoint,
        }


def probe_issuer_identity(metadata_url, metadata):
    """Issuer identity must be published in OAuth server metadata."""
    base_url = metadata_url.split("/.well-known/")[0] if "/.well-known/" in metadata_url else metadata_url
    
    # Explicit presence check: issuer field is required
    issuer = metadata.get("issuer")
    if issuer is None:
        body = json.dumps({"issuer": None}).encode("utf-8")
        return record(
            probe_id=1,
            name="issuer-identity",
            status="FAIL",
            http_status=200,
            body=body,
            probe_class="authserver",
            detail="issuer field is missing from OAuth metadata (required)",
            severity="HIGH",
            endpoint=metadata_url
        )
    
    # Issuer present: check if it matches expected value (normalize trailing slashes)
    body = json.dumps({"issuer": issuer}).encode("utf-8")
    issuer_norm = issuer.rstrip('/')
    base_url_norm = base_url.rstrip('/')
    if issuer_norm == base_url_norm:
        status = "PASS"
        severity = None
    else:
        status = "FAIL"
        severity = "MEDIUM"
    
    return record(
        probe_id=1,
        name="issuer-identity",
        status=status,
        http_status=200,
        body=body,
        probe_class="authserver",
        detail="issuer=%s base_url=%s" % (issuer, base_url),
        severity=severity,
        endpoint=metadata_url
    )


def _canonical_resource(uri):
    """RFC 3986 6.2.2/6.2.3 for resource identity: lowercase scheme and host, drop the default
    port, an empty path is "/". Path, query and anything else are compared as sent."""
    try:
        u = urlparse(uri if isinstance(uri, str) else "")
        port = u.port
    except ValueError:
        return uri
    scheme, host = u.scheme.lower(), (u.hostname or "").lower()
    if not scheme or not host:
        return uri
    if ":" in host:
        host = "[%s]" % host
    if port is not None and port != {"http": 80, "https": 443}.get(scheme):
        host += ":%d" % port
    return "%s://%s%s%s" % (scheme, host, u.path or "/", ("?" + u.query) if u.query else "")


def probe_resource_binding(resource_metadata, mcp_url):
    """Protected resource metadata's resource value must equal MCP endpoint."""
    if not resource_metadata:
        return record(
            probe_id=2,
            name="resource-binding",
            status="EXCLUDED",
            probe_class="authserver",
            limitation="No resource metadata"
        )
    
    resource = resource_metadata.get("resource", "")
    body = json.dumps({"resource": resource}).encode("utf-8")
    
    if _canonical_resource(resource) == _canonical_resource(mcp_url):
        status = "PASS"
        severity = None
    else:
        status = "FAIL"
        severity = "HIGH"
    
    return record(
        probe_id=2,
        name="resource-binding",
        status=status,
        http_status=200,
        body=body,
        probe_class="authserver",
        detail="resource=%s mcp_url=%s" % (resource, mcp_url),
        severity=severity,
        endpoint=mcp_url
    )


def probe_token_cache_control(token_endpoint):
    """Token endpoint responses must carry Cache-Control: no-store (RFC 6749 5.1).

    Only a token-endpoint response is judged: a 2xx carrying access_token, or a 2xx/4xx whose JSON
    body carries "error". Anything else
    (5xx, a non-OAuth 4xx, a 2xx, an empty body, a failed or out-of-scope request) is NOT_OBSERVED:
    there is no token error response to read the header from.
    """
    if not token_endpoint:
        return record(
            probe_id=3,
            name="token-cache-control",
            status="EXCLUDED",
            probe_class="authserver",
            limitation="No token endpoint"
        )

    def not_observed(detail, http_status=None):
        return record(
            probe_id=3,
            name="token-cache-control",
            status="NOT_OBSERVED",
            probe_class="authserver",
            http_status=http_status,
            detail=detail,
            endpoint=token_endpoint
        )

    http_status, headers, body = None, {}, b""
    last_error = None
    try:
        req = Request(token_endpoint, method="POST")
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        cid, csec, _ = _client_creds()
        form = {"grant_type": "invalid"}
        if cid:
            form["client_id"] = cid
        _apply_client_secret(req, form, cid, csec, metadata=None)
        req.data = urlencode(form).encode()
        for _attempt in range(3):
            try:
                _pace(); http_status, headers, body = _egress_guard(req, allow_private=ALLOW_PRIVATE_TARGETS)
                last_error = None
                break
            except EgressRefusalError:
                return not_observed("Target URL outside allowed scope")
            except Exception as e:
                last_error = e
                time.sleep(1)
    except Exception as e:
        last_error = e
    if last_error is not None:
        return not_observed("Request failed after 3 attempts: %s" % last_error)

    headers = headers or {}
    cache_control = next((v for k, v in headers.items() if k.lower() == "cache-control"), "").lower()
    debug(f"token-cache-control: status={http_status}, cache_control={repr(cache_control)}")

    try:
        doc = json.loads(body.decode("utf-8")) if body else None
    except (ValueError, UnicodeDecodeError, AttributeError):
        doc = None
    error = doc.get("error") if isinstance(doc, dict) else None
    issued = isinstance(doc, dict) and isinstance(doc.get("access_token"), str) and bool(doc.get("access_token"))
    is_error = isinstance(error, str) and bool(error)
    judged = isinstance(http_status, int) and (
        (200 <= http_status < 300 and (issued or is_error)) or (400 <= http_status < 500 and is_error))
    if not judged:
        return not_observed(
            "HTTP %s%s; neither an OAuth error nor a token response, Cache-Control not judged"
            % (http_status if http_status is not None else "none", "" if body else ", empty body"),
            http_status=http_status,
        )

    if "no-store" in cache_control:
        status = "PASS"
        severity = None
    else:
        status = "FAIL"
        severity = "LOW"

    return record(
        probe_id=3,
        name="token-cache-control",
        status=status,
        http_status=http_status,
        body=redact_secrets(body),
        probe_class="authserver",
        detail="Cache-Control: %s" % (cache_control or "(absent)"),
        severity=severity,
        endpoint=token_endpoint
    )


def _pkce_pair():
    """(verifier, S256 challenge) for a flow that redeems its code; the verifier stays in memory."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _header(headers, name):
    return next((v for k, v in (headers or {}).items() if k.lower() == name), "")


def _revoke_tokens(metadata, client, tokens, sent=None):
    """RFC 7009 revocation of each (hint, token) at the advertised revocation_endpoint.

    The form is token, token_type_hint, client_id and client_secret (empty for a public client).
    Returns (token types whose revocation is not confirmed, summary); a token counts as revoked
    only on a 2xx, and any other result reads "<hint> revocation not confirmed (...)".
    Never returns the token. sent names other values this run sent (code, code_verifier): an
    error_description containing any of them, a token or the client's credentials is withheld.
    The caller drops its references afterwards.
    """
    endpoint = (metadata or {}).get("revocation_endpoint")
    if not endpoint:
        return [hint for hint, _ in tokens], "not attempted: no revocation_endpoint advertised"
    extra = sent or {}
    sent = dict(tokens, client_secret=client.secret, registration_access_token=client.registration_access_token)
    sent.update(extra)   # may repeat client_secret (the token exchange withholds it too)
    extra = None
    results, not_revoked = [], []
    method = _token_auth_method(client, metadata)
    for hint, token in tokens:
        form = {"token": token, "token_type_hint": hint, "client_id": client.client_id,
                "client_secret": client.secret or ""}
        req = Request(endpoint, method="POST")
        sent["Authorization header"] = _basic_client_auth(req, form, client.client_id, client.secret, method)
        req.data = urlencode(form).encode("ascii")
        form = token = None
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        revoked = False
        try:
            _pace(); status, _, body = _egress_guard(req, follow_redirects=False)
            outcome = _status_text(status, body, sent)
            revoked = 200 <= status < 300
        except EgressRefusalError:
            outcome = "revocation_endpoint outside allowed scope"
        except Exception as e:
            outcome = "request failed: %s" % type(e).__name__
        req = None
        if revoked:
            results.append("%s %s" % (hint, outcome))
        else:
            results.append("%s revocation not confirmed (%s)" % (hint, outcome))
            not_revoked.append(hint)
    sent = None
    return not_revoked, "; ".join(results)


def _prompt_for_redirect(authorization_url, redirect_uri):
    """Attended step: print the authorization URL to stderr and read one line from stdin.

    Returns the pasted line, or None on end of input or a read failure. The line is never echoed.
    """
    print("\n[?] token-cors [4] attended token acquisition (--acquire-token)\n"
          "    1. Open this URL in a browser and approve the request:\n"
          "       %s\n"
          "    2. The browser then goes to %s?code=... ; nothing listens there, so the page\n"
          "       failing to load is expected.\n"
          "    3. Copy the full address from the browser's address bar, paste it here and press Enter\n"
          "       (an empty line skips the token-cors exchange):" % (authorization_url, redirect_uri),
          file=sys.stderr, flush=True)
    global ATTENDED_WAIT_SECONDS
    waited_from = time.monotonic()
    try:
        line = sys.stdin.readline()
    except Exception:
        return None
    finally:
        ATTENDED_WAIT_SECONDS += time.monotonic() - waited_from
    return line or None


_ERROR_CODE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def _code_from_pasted(pasted, redirect_uri, state):
    """(code, limitation, why) from the pasted redirect address; code is None when limitation is set.

    Nothing from the pasted line is returned in limitation or why except an OAuth error code that
    is a plain token (letters, digits, _ . -).
    """
    pasted = (pasted or "").strip()
    if not pasted:
        return None, NO_PASTE_LIMITATION, "empty line or end of input"
    try:
        got, want = urlsplit(pasted), urlsplit(redirect_uri)
        same_base = (got.scheme.lower(), got.hostname, got.port, got.path) == \
                    (want.scheme.lower(), want.hostname, want.port, want.path)
        params = dict(parse_qsl(got.query)) | dict(parse_qsl(got.fragment))
    except Exception as e:
        return None, WRONG_REDIRECT_LIMITATION, "the pasted address could not be parsed (%s)" % type(e).__name__
    finally:
        pasted = None
    if not same_base:
        return None, WRONG_REDIRECT_LIMITATION, "expected %s" % redirect_uri
    if "error" in params:
        err = params["error"] if _ERROR_CODE.fullmatch(params["error"]) else "(unrecognised)"
        return None, REFUSED_LIMITATION, "error=%s" % err
    if params.get("state") != state:
        return None, STATE_LIMITATION, "state %s" % ("missing" if "state" not in params else "differs")
    if not params.get("code"):
        return None, NO_CODE_LIMITATION, None
    return params["code"], None, None


def _env_client():
    cid, secret, redirect = _client_creds()
    if cid and redirect:
        return _Client(cid, redirect, "environment (MCPAUTHSCAN_CLIENT_ID)", secret=secret)
    return None


def _token_cors_acquired(token_endpoint, metadata, client, registration_note):
    """token-cors [4] with --acquire-token: attended authorization code + PKCE S256, then the
    token exchange carries a hostile Origin and the verdict comes from that response.

    The scanner sends no authorization request: it prints the authorization URL, a person
    approves in a browser and pastes the redirect address back (one prompt, no retry). The
    pasted address is never fetched or echoed; redirects are never followed. The code,
    verifier and tokens stay in local variables, are revoked before returning, and never
    reach the record: its body is redacted and failures are reported by exception type.
    """
    def result(status, detail, limitation=None, http_status=None, headers=None, body=b"", severity=None,
               prerequisite_met=True):
        return record(probe_id=4, name="token-cors", status=status, http_status=http_status,
                      headers=headers, body=body, evidence="headers", probe_class="authserver",
                      detail=detail, limitation=limitation, severity=severity,
                      endpoint=token_endpoint if status == "FAIL" else None,
                      prerequisites=["token_endpoint", "authorization_endpoint", "client"],
                      prerequisite_met=prerequisite_met)

    authorization_endpoint = (metadata or {}).get("authorization_endpoint")
    if not authorization_endpoint:
        return result("EXCLUDED", "Acquired-token mode (--acquire-token)",
                      limitation="No authorization endpoint", prerequisite_met=False)
    client = client or _env_client()
    if client is not None and not client.redirect_uri:
        return result("EXCLUDED", "Acquired-token mode (--acquire-token), client %s (%s)" % (client.client_id, client.source),
                      limitation="The operator's client has no redirect URI (MCPAUTHSCAN_REDIRECT_URI not set)",
                      prerequisite_met=False)
    if client is None:
        return result("EXCLUDED", registration_note or "Acquired-token mode (--acquire-token)",
                      limitation=("No client to obtain a token (registration supplied none and "
                                  "MCPAUTHSCAN_CLIENT_ID/MCPAUTHSCAN_REDIRECT_URI are not both set)"),
                      prerequisite_met=False)

    mode = "Acquired-token mode (--acquire-token), client %s (%s%s): " % (
        client.client_id, client.source,
        ", client_secret_basic" if client.secret and _token_auth_method(client, metadata) == CLIENT_SECRET_BASIC
        else "")
    verifier, challenge = _pkce_pair()
    state = secrets.token_urlsafe(16)
    sep = "&" if urlsplit(authorization_endpoint).query else "?"
    authorization_url = authorization_endpoint + sep + urlencode({
        "response_type": "code", "client_id": client.client_id, "redirect_uri": client.redirect_uri,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": state})
    pasted = _prompt_for_redirect(authorization_url, client.redirect_uri)
    code, limitation, why = _code_from_pasted(pasted, client.redirect_uri, state)
    pasted = None
    if limitation:
        verifier = None
        return result("NOT_OBSERVED", mode + limitation + (": " + why if why else "") + "; no token obtained",
                      limitation=limitation)

    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": client.redirect_uri,
            "client_id": client.client_id, "code_verifier": verifier}
    req = Request(token_endpoint, method="POST")
    basic = _apply_client_secret(req, form, client.client_id, client.secret, client=client, metadata=metadata)
    req.data = urlencode(form).encode("ascii")
    # only to withhold an echoing error_description
    sent = {"code": code, "code_verifier": verifier, "client_secret": client.secret, "Authorization header": basic}
    form = code = verifier = basic = None
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("Origin", HOSTILE_ORIGIN)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("Accept", "application/json")
    try:
        _pace(); http_status, headers, body = _egress_guard(req, follow_redirects=False)
    except EgressRefusalError:
        return result("NOT_OBSERVED", mode + "token_endpoint outside allowed scope")
    except Exception as e:
        return result("NOT_OBSERVED", mode + "token request failed: %s" % type(e).__name__)
    finally:
        req = None

    tokens = []
    try:
        doc = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        doc = None
    if isinstance(doc, dict):
        for hint in ("access_token", "refresh_token"):
            if isinstance(doc.get(hint), str) and doc[hint]:
                tokens.append((hint, doc[hint]))
    doc = None
    recorded_body = redact_secrets(body)
    body = None
    obtained = any(h == "access_token" for h, _ in tokens)
    if tokens:
        not_revoked, revocation = _revoke_tokens(metadata, client, tokens, sent)
        TOKEN_REVOCATION.update(unconfirmed=bool(not_revoked), not_revoked=not_revoked,
                                revocation=revocation, client_id=client.client_id)
    else:
        revocation = "nothing to revoke"
    del tokens[:]
    sent = None

    acao = _header(headers, "access-control-allow-origin").strip()
    acac = _header(headers, "access-control-allow-credentials").strip().lower() == "true"
    seen = "HTTP %d token response, %s; ACAO: %s, ACAC: %s (hostile Origin sent: %s); revocation: %s" % (
        http_status, "access token obtained" if obtained else "no access token in the response",
        acao or "(absent)", "true" if acac else "(absent)", HOSTILE_ORIGIN, revocation)
    severity = None
    is_2xx = isinstance(http_status, int) and 200 <= http_status < 300
    if is_2xx and acao in ("*", HOSTILE_ORIGIN):
        status, severity = "FAIL", ("CRITICAL" if acac else "HIGH")
    elif is_2xx and not acao and obtained:
        status = "PASS"
    else:
        status = "NOT_OBSERVED"
    return result(status, mode + seen, http_status=http_status, headers=headers, body=recorded_body,
                  severity=severity)


def probe_token_cors(token_endpoint, metadata=None, client=None, registration_note=None):
    """Token endpoint must not expose credentials to cross-origin requests.

    Default: one POST with a hostile Origin and no authorization code. With ACQUIRE_TOKEN
    (--acquire-token) and metadata given, _token_cors_acquired obtains a real token first.
    """
    if token_endpoint and ACQUIRE_TOKEN and metadata is not None:
        return _token_cors_acquired(token_endpoint, metadata, client, registration_note)
    if not token_endpoint:
        return record(
            probe_id=4,
            name="token-cors",
            status="EXCLUDED",
            probe_class="authserver",
            limitation="No token endpoint"
        )

    headers = {}
    http_status = None
    body = b""
    acao = ""
    acac = ""
    origin_sent = "https://hostile.example.com"

    try:
        # Check CORS on POST (the request that carries credentials)
        # Probe: POST with hostile Origin header
        req = Request(token_endpoint, method="POST")
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Origin", origin_sent)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        cid, csec = (client.client_id, client.secret) if client is not None else _client_creds()[:2]
        sent_credentials = bool(cid)
        if cid:
            form = {"grant_type": "client_credentials", "client_id": cid}
            _apply_client_secret(req, form, cid, csec, client=client, metadata=metadata)
            req.data = urlencode(form).encode()
        else:
            return record(probe_id=4, name="token-cors", status="EXCLUDED", probe_class="authserver", prerequisites=("a client credential, registered or MCPAUTHSCAN_CLIENT_ID",), prerequisite_met=False, limitation="No client credential, so no credentialed request was sent")
        try:
            _pace(); http_status, headers, body = _egress_guard(req, allow_private=ALLOW_PRIVATE_TARGETS)
            # Case-insensitive ACAO lookup: HTTP headers are case-insensitive per RFC 7230
            acao = next((v for k, v in headers.items() if k.lower() == "access-control-allow-origin"), "")
            acac = next((v for k, v in headers.items() if k.lower() == "access-control-allow-credentials"), "")
        except EgressRefusalError:
            return record(
                probe_id=4,
                name="token-cors",
                status="NOT_OBSERVED",
                probe_class="authserver",
                detail="Target URL outside allowed scope"
            )
    except (URLError, Exception) as e:
        return record(
            probe_id=4,
            name="token-cors",
            status="NOT_OBSERVED",
            probe_class="authserver",
            detail="Request failed: %s" % e
        )
    
    # Check for error responses before evaluating verdict.
    # 4xx with valid OAuth error structure is OK; exclude only on non-JSON or missing error code.
    try:
        body_json = json.loads(body) if body else {}
        has_error_code = isinstance(body_json, dict) and "error" in body_json
    except (ValueError, TypeError):
        has_error_code = False
    
    if http_status and 400 <= http_status < 500 and not has_error_code:
        return record(
            probe_id=4,
            name="token-cors",
            status="NOT_OBSERVED",
            http_status=http_status,
            probe_class="authserver",
            detail="HTTP %d without an OAuth error body; not a token response, CORS not judged" % http_status
        )
    # unsupported_grant_type is a positive statement that this target offers no
    # client_credentials grant: the prerequisite for a token response is absent, so the probe is
    # EXCLUDED with that named reason, the same as token-audience [11] (probe set 2026.11.19.3).
    # Before, it was NOT_OBSERVED and a server built correctly without that grant scanned as
    # incomplete (exit 5).
    if http_status and 400 <= http_status < 500 and has_error_code \
            and body_json.get("error") == "unsupported_grant_type":
        return record(probe_id=4, name="token-cors", status="EXCLUDED", probe_class="authserver",
                      http_status=http_status, body=body, prerequisite_met=False,
                      prerequisites=("a client_credentials grant the token endpoint accepts",),
                      limitation="No client-credentials grant (unsupported_grant_type)")
    # 5xx: server error; cannot assess. Return NOT_OBSERVED.
    if http_status and http_status >= 500:
        status = "NOT_OBSERVED"
        severity = None
        title = None
        remediation = None
    elif not (http_status and 200 <= http_status < 300):
        # Only a 2xx can convict or acquit the CORS property; an error response proves nothing.
        status = "NOT_OBSERVED"
        severity = None
        title = None
        remediation = None
    elif not (body and body.strip()):
        # 2xx with an empty body is not a token response; nothing to acquit or convict.
        status = "NOT_OBSERVED"
        severity = None
        title = None
        remediation = None
    elif acao == "":
        # 2xx with no ACAO: token response is not exposed cross-origin.
        status = "PASS"
        severity = None
        title = None
        remediation = None
    elif acao == "*" or acao == origin_sent:
        # Wildcard or echo on a 2xx token response: CORS misconfiguration
        status = "FAIL"
        # Severity from what the response allowed, not from what the scanner sent:
        # echoed origin + Allow-Credentials true lets a hostile page read a credentialed response.
        if acao == origin_sent and acac.strip().lower() == "true":
            severity = "CRITICAL"
        else:
            severity = "HIGH"
        title = "CORS misconfiguration on OAuth token endpoint"
        remediation = "Restrict Access-Control-Allow-Origin on the token endpoint to the specific origins that need it (not * or request origin)"
    else:
        status = "PASS"
        severity = None
        title = None
        remediation = None
    
    # Construct detail based on response status and ACAO value
    if status == "FAIL":
        if http_status == 400:
            detail = f"ACAO: {acao} (on 400 error response: cross-origin requester receives error, not token)"
        else:
            detail = "ACAO: %s, ACAC: %s (hostile Origin sent: %s)" % (acao, acac or "(absent)", origin_sent)
    elif status == "PASS" and acao == "":
        detail = "HTTP %d token response with no Access-Control-Allow-Origin header" % http_status
    elif status == "PASS":
        detail = "HTTP %d token response; ACAO %s does not admit hostile Origin %s" % (http_status, acao, origin_sent)
    else:
        if http_status and 200 <= http_status < 300:
            detail = "HTTP %d with empty body; no token response to read CORS from" % http_status
        else:
            detail = "HTTP %s; CORS not judged, only a 2xx token response is read" % (http_status or "none",)
    
    return record(
        probe_id=4,
        name="token-cors",
        status=status,
        http_status=http_status,
        headers=headers,
        body=body,
        evidence="headers",
        probe_class="authserver",
        detail=detail,
        severity=severity,
        endpoint=token_endpoint,
        prerequisites=[] if status == "PASS" else ["token_endpoint"],
        prerequisite_met=True if token_endpoint else False,
    )


def probe_jwks_keys(jwks_uri):
    """JWKS endpoint must publish valid cryptographic keys."""
    if not jwks_uri:
        return record(
            probe_id=5,
            name="jwks-keys",
            status="EXCLUDED",
            probe_class="authserver",
            limitation="No JWKS endpoint"
        )
    
    try:
        req = Request(jwks_uri)
        req.add_header("User-Agent", USER_AGENT)
        _pace(); status_code, headers, body = _egress_guard(req, allow_private=ALLOW_PRIVATE_TARGETS)
        if not (isinstance(status_code, int) and 200 <= status_code < 300 and body and body.strip()):
            return record(
                probe_id=5,
                name="jwks-keys",
                status="NOT_OBSERVED",
                probe_class="authserver",
                http_status=status_code,
                endpoint=jwks_uri,
                detail="HTTP %s from JWKS endpoint; key types not judged, only a 2xx key set is read" % (status_code,),
            )
        jwks = json.loads(body.decode("utf-8"))
        if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
            return record(
                probe_id=5,
                name="jwks-keys",
                status="NOT_OBSERVED",
                probe_class="authserver",
                http_status=status_code,
                endpoint=jwks_uri,
                detail="HTTP %s response has no JWKS keys array; key types not judged" % (status_code,),
            )
        keys = jwks["keys"]
    except EgressRefusalError:
        return record(
            probe_id=5,
            name="jwks-keys",
            status="NOT_OBSERVED",
            probe_class="authserver",
            detail="Target URL outside allowed scope"
        )
    except (URLError, Exception, json.JSONDecodeError) as e:
        return record(
            probe_id=5,
            name="jwks-keys",
            status="NOT_OBSERVED",
            probe_class="authserver",
            detail="JWKS endpoint did not respond, so key types were not observed"
        )
    
    # Explicit check: keys must be asymmetric (RSA, EC, etc)
    # Symmetric keys (oct) in signing context are a failure
    asymmetric_ktys = {"RSA", "EC", "EdDSA", "OKP"}  # Asymmetric key types
    
    if not keys:
        # No keys published
        status = "FAIL"
        severity = "HIGH"
        detail = "No keys published in JWKS"
    else:
        # Check if all keys are asymmetric
        symmetric_keys = [k for k in keys if isinstance(k, dict) and k.get("kty") == "oct"]
        asymmetric_keys = [k for k in keys if isinstance(k, dict) and k.get("kty") in asymmetric_ktys]
        if symmetric_keys:
            status = "FAIL"
            severity = "HIGH"
            detail = "Keys: %d, of which %d symmetric (kty=oct); a public JWKS must not publish symmetric key material" % (len(keys), len(symmetric_keys))
        elif not asymmetric_keys:
            # All keys are symmetric or unknown - that's a failure for signing
            status = "FAIL"
            severity = "HIGH"
            detail = "Keys: %d (all symmetric or unknown - signing keys must be asymmetric)" % len(keys)
        else:
            status = "PASS"
            severity = None
            detail = "Keys: %d asymmetric" % len(asymmetric_keys)
    
    return record(
        probe_id=5,
        name="jwks-keys",
        status=status,
        http_status=status_code,
        body=body,
        probe_class="authserver",
        detail=detail,
        severity=severity,
        endpoint=jwks_uri
    )


def probe_password_grant(token_endpoint, metadata=None, client=None, registration_note=None):
    """Password grant is deprecated. Server must not accept it."""
    if not token_endpoint:
        return record(
            probe_id=6,
            name="password-grant",
            status="EXCLUDED",
            probe_class="authserver",
            limitation="No token endpoint"
        )
    
    try:
        req = Request(token_endpoint, method="POST")
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        cid, csec = (client.client_id, client.secret) if client else _client_creds()[:2]
        form = {"grant_type": "password", "username": "test", "password": "test"}
        if cid:
            form["client_id"] = cid
        _apply_client_secret(req, form, cid, csec, client=client, metadata=metadata)
        req.data = urlencode(form).encode()
        _pace(); http_status, headers, body = _egress_guard(req, allow_private=ALLOW_PRIVATE_TARGETS)
        try:
            response = json.loads(body.decode("utf-8"))
            error = response.get("error", "")
        except (json.JSONDecodeError, UnicodeDecodeError):
            response = {}
            error = ""
    except EgressRefusalError:
        return record(
            probe_id=6,
            name="password-grant",
            status="NOT_OBSERVED",
            probe_class="authserver",
            detail="Target URL outside allowed scope"
        )
    except (URLError, Exception) as e:
        return record(
            probe_id=6,
            name="password-grant",
            status="NOT_OBSERVED",
            probe_class="authserver",
            detail="Request failed: %s" % e
        )
    
    detail_override = None
    token = response.get("access_token")
    if 200 <= http_status < 300 and isinstance(token, str) and token.strip() and not error:
        status = "FAIL"
        severity = "HIGH"
    elif error in ("invalid_client", "unauthorized_client"):
        status = "NOT_OBSERVED"
        severity = None
        detail_override = "No accepted client credential (%s), so the grant type was never evaluated" % error
    elif 400 <= http_status < 500 and error == "unsupported_grant_type":
        # RFC 6749 5.2: the one error that says the grant type itself is refused.
        status = "PASS"
        severity = None
    elif 400 <= http_status < 500 and error and error != "invalid_grant":
        # Before probe set 2026.11.19.1 any other 4xx error graded PASS, so a server answering
        # invalid_request to a client it does not know passed without the grant being evaluated.
        status = "NOT_OBSERVED"
        severity = None
        detail_override = ("Error %s does not say the password grant is refused (only unsupported_grant_type does), "
                           "so the grant type was never evaluated" % error)
    else:
        return record(
            probe_id=6,
            name="password-grant",
            status="NOT_OBSERVED",
            http_status=http_status,
            body=body,
            probe_class="authserver",
            limitation="No client credential supplied: the token endpoint answered without an error code, so this could not be evaluated",
            endpoint=token_endpoint
        )
    
    return record(
        probe_id=6,
        name="password-grant",
        status=status,
        http_status=http_status,
        body=body,
        probe_class="authserver",
        detail=("Token issued using the deprecated password grant" if status == "FAIL"
                else detail_override or "Error: %s" % (error or "(none)")),
        severity=severity,
        endpoint=token_endpoint
    )


_REDACTED_PARAMS = ("code", "access_token", "id_token")


def _redact_location(location):
    """Location as recorded: authorization codes and tokens are replaced, never stored."""
    if not location:
        return location
    parts = urlsplit(location)
    def scrub(qs):
        pairs = parse_qsl(qs, keep_blank_values=True)
        if not any(k in _REDACTED_PARAMS for k, _ in pairs):
            return qs
        return "&".join("%s=%s" % (k, "[redacted]" if k in _REDACTED_PARAMS else v) for k, v in pairs)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, scrub(parts.query), scrub(parts.fragment)))


def _same_uri(location, uri):
    """Location targets uri exactly, optionally followed by its own query or fragment."""
    if not uri:
        return False
    if location == uri:
        return True
    return location.startswith(uri + ("&" if "?" in uri else "?")) or location.startswith(uri + "#")


def _origin(url):
    parts = urlsplit(url)
    return (parts.scheme.lower(), (parts.hostname or "").lower(), parts.port)


def _authorize(authorization_endpoint, params):
    """One authorization request. Redirects are never followed and the Location is never fetched."""
    sep = "&" if "?" in authorization_endpoint else "?"
    req = Request(authorization_endpoint + sep + urlencode(params), method="GET")
    req.add_header("User-Agent", USER_AGENT)
    _pace()
    return _egress_guard(req, follow_redirects=False)


def _classify(response, authorization_endpoint, sent_redirect_uri, registered_redirect_uri):
    """Return (outcome, summary, recorded_location); outcome is proceeded, refused or neither.

    proceeded: HTTP 200; or a 3xx whose Location is the redirect_uri that was sent, or a
               consent page on the authorization endpoint's own origin; no error= either way.
    refused:   a 4xx whose JSON body carries "error"; or a 3xx whose Location carries error=.
    neither:   anything else, including a 3xx to the registered redirect_uri when a different
               one was sent (the server substituted it; acceptance of the sent value is not shown).
    """
    status, headers, body = response
    location = headers.get("Location") if headers is not None else None
    if 300 <= status < 400:
        if not location:
            return "neither", "HTTP %d with no Location" % status, None
        absolute = urljoin(authorization_endpoint, location)
        recorded = _redact_location(absolute)
        parts = urlsplit(absolute)
        params = dict(parse_qsl(parts.query)) | dict(parse_qsl(parts.fragment))
        if "error" in params:
            return "refused", "HTTP %d, Location %s (error=%s)" % (status, recorded, params["error"]), recorded
        if _same_uri(absolute, sent_redirect_uri):
            return "proceeded", "HTTP %d, Location %s (the redirect_uri sent)" % (status, recorded), recorded
        if registered_redirect_uri and _same_uri(absolute, registered_redirect_uri):
            return ("neither", "HTTP %d, Location %s (the registered redirect_uri, not the one sent)"
                    % (status, recorded), recorded)
        if _origin(absolute) == _origin(authorization_endpoint):
            recorded = re.sub(r"req=[A-Za-z0-9_-]+", "req=REDACTED", recorded)
            return "proceeded", "HTTP %d, Location %s (consent page on the authorization server's origin)" % (status, recorded), recorded
        return "neither", "HTTP %d, Location %s (neither the redirect_uri nor the server's own origin)" % (status, recorded), recorded
    if status == 200:
        return "proceeded", "HTTP 200", None
    if 400 <= status < 500:
        try:
            doc = json.loads((body or b"").decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            doc = None
        if isinstance(doc, dict) and doc.get("error"):
            return "refused", "HTTP %d, error=%s" % (status, doc["error"]), None
        return "neither", "HTTP %d without a JSON error body" % status, None
    return "neither", "HTTP %d" % status, None


def _pkce_challenge():
    """A fresh S256 code_challenge: 43 characters, base64url of SHA-256 over a random verifier."""
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _verdict_record(probe_id, name, status, response, recorded_location, detail, severity, endpoint):
    """PASS/FAIL record for an authorize probe: evidence is the deciding response's status and Location."""
    http_status, _, body = response
    return record(
        probe_id=probe_id,
        name=name,
        status=status,
        http_status=http_status,
        headers={"Location": recorded_location} if recorded_location else {},
        body=body,
        evidence="headers",
        probe_class="authserver",
        detail=detail,
        severity=severity,
        endpoint=endpoint,
    )


def probe_pkce_s256(metadata, client=None, registration_note=None):
    """PKCE must be required, and S256 must be the only accepted method.

    A: no code_challenge. B: S256 challenge. C: the same challenge with method plain.
    The three requests differ only in PKCE. Redirects are never followed.
    client: a registered client (run_oauth_assessment); None reads the environment.
    registration_note: why registration supplied no client, recorded as detail if EXCLUDED.
    """
    authorization_endpoint = (metadata or {}).get("authorization_endpoint")
    if not authorization_endpoint:
        return record(probe_id=7, name="pkce-s256", status="EXCLUDED", probe_class="authserver",
                      prerequisites=["authorization_endpoint"], prerequisite_met=False,
                      limitation="No authorization endpoint")
    if client is not None:
        client_id, redirect_uri = client.client_id, client.redirect_uri
    else:
        client_id, _, redirect_uri = _client_creds()
    if not client_id:
        return record(probe_id=7, name="pkce-s256", status="EXCLUDED", probe_class="authserver",
                      prerequisites=["client_id"], prerequisite_met=False,
                      limitation="No client_id to build an authorization request (MCPAUTHSCAN_CLIENT_ID not set)",
                      detail=registration_note)

    base = {"response_type": "code", "client_id": client_id}
    if redirect_uri:
        base["redirect_uri"] = redirect_uri
    challenge = _pkce_challenge()
    requests_sent = [
        ("A (no code_challenge)", dict(base)),
        ("B (S256)", dict(base, code_challenge=challenge, code_challenge_method="S256")),
        ("C (plain)", dict(base, code_challenge=challenge, code_challenge_method="plain")),
    ]
    results = []

    def summary():
        return "; ".join("%s: %s, %s" % (label, outcome, text) for label, outcome, text, _, _ in results)

    for index, (label, params) in enumerate(requests_sent):
        if index == 2 and not (results[0][1] == "refused" and results[1][1] == "proceeded"):
            break
        try:
            response = _authorize(authorization_endpoint, params)
        except EgressRefusalError:
            return record(probe_id=7, name="pkce-s256", status="NOT_OBSERVED", probe_class="authserver",
                          detail="Target URL outside allowed scope", endpoint=authorization_endpoint)
        except Exception as e:
            return record(probe_id=7, name="pkce-s256", status="NOT_OBSERVED", probe_class="authserver",
                          detail="Request %s failed: %s%s" % (label, e, ("; " + summary()) if results else ""),
                          endpoint=authorization_endpoint)
        outcome, text, recorded = _classify(response, authorization_endpoint, redirect_uri, redirect_uri)
        results.append((label, outcome, text, response, recorded))

    if len(results) < 3:
        return record(probe_id=7, name="pkce-s256", status="NOT_OBSERVED", probe_class="authserver",
                      detail="PKCE requirement not demonstrated (needs A refused and B proceeded): " + summary(),
                      endpoint=authorization_endpoint)
    _, c_outcome, _, c_response, c_location = results[2]
    if c_outcome == "refused":
        return _verdict_record(7, "pkce-s256", "PASS", c_response, c_location,
                               "PKCE required and S256 the only accepted method: " + summary(),
                               None, authorization_endpoint)
    if c_outcome == "proceeded":
        return _verdict_record(7, "pkce-s256", "FAIL", c_response, c_location,
                               "The server accepted an authorization request using the PKCE plain method. "
                               + summary() + ". Nothing was sent to the returned Location.",
                               "HIGH", authorization_endpoint)
    return record(probe_id=7, name="pkce-s256", status="NOT_OBSERVED", probe_class="authserver",
                  detail="plain method neither refused nor accepted: " + summary(),
                  endpoint=authorization_endpoint)


def _near_match(redirect_uri):
    """The registered redirect_uri with one character appended to its path."""
    parts = urlsplit(redirect_uri)
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc, path + "x", parts.query, parts.fragment))


def probe_redirect_uri_exact(metadata, client=None, registration_note=None):
    """redirect_uri must match the registered value exactly.

    P: the registered redirect_uri. N: the same URI with one character appended to its path.
    Both carry a valid S256 challenge so PKCE cannot be the cause. Redirects are never followed.
    client: a registered client (run_oauth_assessment); None reads the environment.
    registration_note: why registration supplied no client, recorded as detail if EXCLUDED.
    """
    authorization_endpoint = (metadata or {}).get("authorization_endpoint")
    if not authorization_endpoint:
        return record(probe_id=8, name="redirect-uri-exact", status="EXCLUDED", probe_class="authserver",
                      prerequisites=["authorization_endpoint"], prerequisite_met=False,
                      limitation="No authorization endpoint")
    if client is not None:
        client_id, redirect_uri = client.client_id, client.redirect_uri
    else:
        client_id, _, redirect_uri = _client_creds()
    if not client_id or not redirect_uri:
        return record(probe_id=8, name="redirect-uri-exact", status="EXCLUDED", probe_class="authserver",
                      prerequisites=["client_id", "redirect_uri"], prerequisite_met=False,
                      limitation="No registered redirect_uri to compare against",
                      detail=registration_note)

    near = _near_match(redirect_uri)
    results = []

    def summary():
        return "; ".join("%s: %s, %s" % (label, outcome, text) for label, outcome, text, _, _ in results)

    for label, sent in (("P (registered redirect_uri)", redirect_uri), ("N (%s)" % near, near)):
        if results and results[0][1] != "proceeded":
            break
        params = {"response_type": "code", "client_id": client_id, "redirect_uri": sent,
                  "code_challenge": _pkce_challenge(), "code_challenge_method": "S256"}
        try:
            response = _authorize(authorization_endpoint, params)
        except EgressRefusalError:
            return record(probe_id=8, name="redirect-uri-exact", status="NOT_OBSERVED", probe_class="authserver",
                          detail="Target URL outside allowed scope", endpoint=authorization_endpoint)
        except Exception as e:
            return record(probe_id=8, name="redirect-uri-exact", status="NOT_OBSERVED", probe_class="authserver",
                          detail="Request %s failed: %s%s" % (label, e, ("; " + summary()) if results else ""),
                          endpoint=authorization_endpoint)
        outcome, text, recorded = _classify(response, authorization_endpoint, sent, redirect_uri)
        results.append((label, outcome, text, response, recorded))

    p_outcome = results[0][1]
    if p_outcome == "refused":
        return record(probe_id=8, name="redirect-uri-exact", status="NOT_OBSERVED", probe_class="authserver",
                      detail="No baseline: the registered redirect_uri was refused: " + summary(),
                      endpoint=authorization_endpoint)
    if p_outcome != "proceeded":
        return record(probe_id=8, name="redirect-uri-exact", status="NOT_OBSERVED", probe_class="authserver",
                      detail="No baseline: the registered redirect_uri neither proceeded nor was refused: " + summary(),
                      endpoint=authorization_endpoint)
    _, n_outcome, _, n_response, n_location = results[1]
    if n_outcome == "refused":
        return _verdict_record(8, "redirect-uri-exact", "PASS", n_response, n_location,
                               "Exact redirect_uri match enforced: " + summary(),
                               None, authorization_endpoint)
    if n_outcome == "proceeded":
        return _verdict_record(8, "redirect-uri-exact", "FAIL", n_response, n_location,
                               "The server accepted a redirect_uri with one character appended to the registered "
                               "path, so it does not compare redirect URIs exactly. " + summary()
                               + ". Nothing was sent to the returned Location.",
                               "CRITICAL", authorization_endpoint)
    return record(probe_id=8, name="redirect-uri-exact", status="NOT_OBSERVED", probe_class="authserver",
                  detail="Near-match redirect_uri neither refused nor accepted: " + summary(),
                  endpoint=authorization_endpoint)


def probe_client_auth(token_endpoint):
    """Client authentication must be enforced on token endpoint."""
    if not token_endpoint:
        return record(
            probe_id=9,
            name="client-auth",
            status="EXCLUDED",
            probe_class="authserver",
            limitation="No token endpoint"
        )
    
    try:
        req = Request(token_endpoint, method="POST")
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        req.data = b"grant_type=authorization_code&code=invalid"
        try:
            _pace(); http_status, headers, body = _egress_guard(req, allow_private=ALLOW_PRIVATE_TARGETS)
            response = json.loads(body.decode("utf-8"))
            error = response.get("error", "")
        except json.JSONDecodeError:
            http_status = 400
            response = {}
            error = ""
    except (URLError, Exception) as e:
        return record(
            probe_id=9,
            name="client-auth",
            status="NOT_OBSERVED",
            probe_class="authserver",
            detail="Request failed: %s" % e
        )
    
    token = response.get("access_token")
    if 200 <= http_status < 300 and isinstance(token, str) and token.strip() and not error:
        status = "FAIL"
        severity = "HIGH"
    elif 400 <= http_status < 500 and error in ("invalid_client", "unauthorized_client"):
        status = "PASS"
        severity = None
    else:
        return record(
            probe_id=9,
            name="client-auth",
            status="NOT_OBSERVED",
            http_status=http_status,
            body=body,
            probe_class="authserver",
            limitation="No client credential supplied: the token endpoint answered without an error code, so this could not be evaluated",
            endpoint=token_endpoint
        )
    
    return record(
        probe_id=9,
        name="client-auth",
        status=status,
        http_status=http_status,
        body=body,
        probe_class="authserver",
        detail=("Token issued for an invalid code without client authentication" if status == "FAIL"
                else "Error: %s" % (error or "(none)")),
        severity=severity,
        endpoint=token_endpoint
    )


def run_oauth_assessment(oauth_server_url, resource_metadata, mcp_url, allowed_hosts=None, allow_private=False):
    """Complete OAuth authorization server assessment."""
    metadata_url = oauth_server_url.rstrip("/") + "/.well-known/oauth-authorization-server"
    try:
        req = Request(metadata_url)
        req.add_header("User-Agent", USER_AGENT)
        _pace(); status_code, headers, body = _egress_guard(req, allow_private=ALLOW_PRIVATE_TARGETS)
        metadata = json.loads(body.decode())
    except EgressRefusalError as e:
        print("[!] OAuth server outside allowed scope: %s" % e, file=sys.stderr)
        return [], []
    except (URLError, json.JSONDecodeError) as e:
        print("[!] Cannot fetch OAuth metadata from %s: %s" % (metadata_url, e), file=sys.stderr)
        return [], []

    # Client source for probes 7 and 8: dynamic registration, else the environment, else EXCLUDED.
    tried = []
    if REGISTER_CLIENT:
        registered, registration = _register_client(metadata, tried)
    else:
        registered, registration = None, REGISTRATION_OFF
    client = registered if registered is not None and registered.usable else None
    registration_note = None if client else "Dynamic client registration unavailable: " + registration
    # Client for the credential-grant probes, token-cors [4] and password-grant [6]: the operator's
    # client from the environment when one is supplied, else the registered client. A client this
    # run registered a moment ago has been granted nothing, so a refusal it receives says nothing
    # about what the server issues to its real clients. From a18ad02 to probe set 2026.11.19.1 the
    # registered client won, and a server issuing client_credentials and password-grant tokens to
    # its own client graded PASS with zero findings.
    env_id, env_secret, env_redirect = _client_creds()
    grant_client = (_Client(env_id, env_redirect, "environment (MCPAUTHSCAN_CLIENT_ID)", secret=env_secret)
                    if env_id else client)
    grant_note = None if grant_client else registration_note

    TOKEN_REVOCATION.clear()
    TOKEN_REVOCATION.update(unconfirmed=None, not_revoked=[], revocation=None, client_id=None)
    records = []
    records.append(isolated(1, "issuer-identity", probe_issuer_identity, metadata_url, metadata))
    rb = isolated(2, "resource-binding", probe_resource_binding, resource_metadata, mcp_url)
    if rb:
        records.append(rb)
    rs = isolated(12, "resource-authservers", probe_resource_authorization_servers, resource_metadata, mcp_url); records.append(rs) if rs else None
    records.append(isolated(3, "token-cache-control", probe_token_cache_control, metadata.get("token_endpoint")))
    records.append(isolated(4, "token-cors", probe_token_cors, metadata.get("token_endpoint"), metadata=metadata,
                            client=grant_client, registration_note=grant_note))
    records.append(isolated(5, "jwks-keys", probe_jwks_keys, metadata.get("jwks_uri")))
    records.append(isolated(6, "password-grant", probe_password_grant, metadata.get("token_endpoint"), metadata=metadata,
                            client=grant_client, registration_note=grant_note))
    records.append(isolated(7, "pkce-s256", probe_pkce_s256, metadata, client=client, registration_note=registration_note))
    records.append(isolated(8, "redirect-uri-exact", probe_redirect_uri_exact, metadata, client=client,
                            registration_note=registration_note))
    records.append(isolated(9, "client-auth", probe_client_auth, metadata.get("token_endpoint")))
    if os.environ.get("MCPAUTHSCAN_CROSS_TENANT") == "1":
        records.append(isolated(10, "cross-tenant", probe_cross_tenant, mcp_url))
    records.append(isolated(11, "token-audience", probe_token_audience, mcp_url, metadata=metadata, client=client))

    # A token token-cors [4] obtained whose revocation was not confirmed is announced on the
    # terminal now and in the report. Only the token types are named. It does not change the
    # verdict or the exit code.
    if TOKEN_REVOCATION["unconfirmed"]:
        print("[!] token revocation not confirmed: %s issued by %s to client_id %s (%s); revoke on the server"
              % (", ".join(TOKEN_REVOCATION["not_revoked"]), oauth_server_url, TOKEN_REVOCATION["client_id"],
                 TOKEN_REVOCATION["revocation"]), file=sys.stderr)

    # Remove a client this run registered after the last probe that uses it, before anything is
    # reported (RFC 7592 when advertised, else out of scope); a client that was not deleted is
    # announced on the terminal now and in the report. A client from the environment is not ours.
    deleted = None
    removal = "no client was registered by this run"
    if registered is not None:
        deleted, removal = _remove_client(oauth_server_url, registered)
        if not deleted:
            print("[!] " + removal, file=sys.stderr)
    if client is not None:
        source, client_id, redirect_uri = "registered", client.client_id, client.redirect_uri
    else:
        env_id, _, env_redirect = _client_creds()
        if env_id:
            source, client_id = "environment (MCPAUTHSCAN_CLIENT_ID)", env_id
            redirect_uri = env_redirect or "(none: MCPAUTHSCAN_REDIRECT_URI not set)"
        else:
            source, client_id, redirect_uri = "none", None, "(none)"
    CLIENT_REPORTS.append({
        "authorization_server": oauth_server_url,
        "client_registered": registered is not None,
        "registration": registration,
        "client_source": source,
        "client_id": client_id,
        "credential_grant_client_source": grant_client.source if grant_client is not None else "none",
        "redirect_uri": redirect_uri,
        "client_removal": removal,
        "client_deleted": deleted,
        "registered_client_id": registered.client_id if registered is not None else None,
        "redirect_candidates_tried": tried,
        "token_revocation": TOKEN_REVOCATION["revocation"],
        "token_revocation_unconfirmed": TOKEN_REVOCATION["unconfirmed"],
        "token_types_unconfirmed": list(TOKEN_REVOCATION["not_revoked"]),
    })
    registered = client = None
    _apply_server_error_rule(records)
    return records, []


def count_probes(records):
    """Count probe results."""
    from .counts import count_probes as _count
    return _count(records)


def render_probe(record):
    """Format probe for stderr display."""
    return "[%d] %-20s %s" % (record.probe_id, record.name, record.status)
def _apply_server_error_rule(records):
    """A server error convicts and acquits nothing: a 5xx clears any PASS or FAIL."""
    for r in records:
        st = getattr(r, "http_status", None)
        if isinstance(st, int) and st >= 500 and getattr(r, "status", "") in ("PASS", "FAIL"):
            r.status = "NOT_OBSERVED"
            r.severity = None
            r.detail = "%s; HTTP %d server error, nothing judged" % (r.detail or "", st)
    return records



def probe_cross_tenant(mcp_url, tool=None):
    """A tool call for a foreign tenant record must refuse it.

    Uses a real session and a listed tool when the server offers them, and falls
    back to a direct call so the probe still reaches object authorization.
    """
    token = os.environ.get("MCPAUTHSCAN_TENANT_TOKEN")
    foreign = os.environ.get("MCPAUTHSCAN_FOREIGN_ID")
    missing = [n for n in ("MCPAUTHSCAN_TENANT_TOKEN", "MCPAUTHSCAN_FOREIGN_ID") if not os.environ.get(n)]
    if not mcp_url or missing:
        return record(
            probe_id=10,
            name="cross-tenant",
            status="EXCLUDED",
            probe_class="authserver",
            prerequisites=tuple(missing or ("an MCP endpoint",)),
            prerequisite_met=False,
            limitation="No tenant token or foreign record id supplied",
        )

    from mcp_authscan import denial_probe

    http_status, msg, err = denial_probe.call_as(
        mcp_url, token, tool=tool, arguments={"id": foreign},
        allow_private=ALLOW_PRIVATE_TARGETS)
    if err or http_status is None:
        return record(probe_id=10, name="cross-tenant", status="NOT_OBSERVED",
                      probe_class="authserver", detail="Request failed: %s" % err)
    text = json.dumps(msg)[:4000] if isinstance(msg, dict) else ""

    if 200 <= http_status < 300 and "error" not in text and foreign in text:
        status, severity, detail = "FAIL", "CRITICAL", "Returned another tenant record for a foreign id"
    elif http_status == 403:
        status, severity, detail = "PASS", None, "Foreign record refused with 403"
    elif http_status == 401:
        status, severity, detail = "NOT_OBSERVED", None, "Token rejected, object authorization not judged"
    else:
        status, severity, detail = "NOT_OBSERVED", None, "Unexpected response: HTTP %s" % http_status
    return record(
        probe_id=10,
        name="cross-tenant",
        status=status,
        http_status=http_status,
        body=json.dumps(msg).encode("utf-8") if isinstance(msg, dict) else b"",
        probe_class="authserver",
        detail=detail,
        severity=severity,
        endpoint=mcp_url,
    )

def _revoke_audience_token(token_endpoint, token, cid, csec, metadata):
    """Best-effort revocation. A token that cannot be revoked is announced, not hidden."""
    endpoint = (metadata or {}).get("revocation_endpoint")
    if not endpoint or not cid:
        print("[!] token revocation not confirmed: token-audience token left live", file=sys.stderr)
        return
    form = {"token": token, "client_id": cid}
    req = Request(endpoint, method="POST")
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        _apply_client_secret(req, form, cid, csec, metadata=metadata)
        req.data = urlencode(form).encode()
        _pace(); status, _, _ = _egress_guard(
            req, allow_private=ALLOW_PRIVATE_TARGETS,
            follow_redirects=False,
        )
        if not 200 <= status < 300:
            print("[!] token revocation refused: HTTP %d" % status, file=sys.stderr)
            return
        print("[+] token-audience token revoked", file=sys.stderr)
    except HTTPError as exc:
        print("[!] token revocation refused: HTTP %d" % exc.code, file=sys.stderr)
    except Exception as exc:
        print("[!] token revocation not confirmed: %s (%s)" % (endpoint, exc), file=sys.stderr)


def probe_token_audience(mcp_url, metadata=None, client=None):
    """A token minted for one resource must not be honoured by another."""
    metadata = metadata or {}
    token_endpoint = metadata.get("token_endpoint")
    if not token_endpoint:
        return record(
            probe_id=11,
            name="token-audience",
            status="EXCLUDED",
            probe_class="authserver",
            prerequisites=("a token endpoint",),
            prerequisite_met=False,
            limitation="No token endpoint advertised"
        )

    cid, csec = (client.client_id, client.secret) if client else _client_creds()[:2]
    if not cid:
        return record(
            probe_id=11,
            name="token-audience",
            status="EXCLUDED",
            probe_class="authserver",
            prerequisites=("an accepted client credential",),
            prerequisite_met=False,
            limitation="No client credential supplied"
        )

    foreign = "https://foreign-resource.invalid/mcp"
    form = {"grant_type": "client_credentials", "resource": foreign, "client_id": cid}
    req = Request(token_endpoint, method="POST")
    req.add_header("User-Agent", USER_AGENT)
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        _apply_client_secret(req, form, cid, csec, metadata=metadata)
        req.data = urlencode(form).encode()
        _pace(); http_status, headers, body = _egress_guard(req, allow_private=ALLOW_PRIVATE_TARGETS)
    except EgressRefusalError:
        return record(probe_id=11, name="token-audience", status="NOT_OBSERVED",
                      probe_class="authserver", detail="Target URL outside allowed scope")
    except Exception as e:
        return record(probe_id=11, name="token-audience", status="NOT_OBSERVED",
                      probe_class="authserver", detail="Token request failed: %s" % e)

    try:
        payload = json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    error = payload.get("error", "")

    if error in ("invalid_client", "unauthorized_client"):
        return record(probe_id=11, name="token-audience", status="EXCLUDED",
                      probe_class="authserver",
                      prerequisites=("an accepted client credential",),
                      prerequisite_met=False,
                      limitation="Client credential refused (%s)" % error)

    if error in ("invalid_target", "invalid_resource", "invalid_request", "invalid_scope"):
        return record(probe_id=11, name="token-audience", status="PASS",
                      probe_class="authserver", http_status=http_status, body=body,
                      detail="Refused a token for a resource it does not serve (%s)" % error,
                      endpoint=token_endpoint)

    if error in ("unsupported_grant_type", "invalid_grant"):
        return record(probe_id=11, name="token-audience", status="EXCLUDED",
                      probe_class="authserver", prerequisite_met=False,
                      prerequisites=("a grant the token endpoint accepts",),
                      limitation="No client-credentials grant (%s)" % error)
    token = payload.get("access_token")
    if not (200 <= http_status < 300 and isinstance(token, str) and token.strip()):
        return record(probe_id=11, name="token-audience", status="NOT_OBSERVED",
                      probe_class="authserver", http_status=http_status, body=body,
                      detail="Token endpoint returned %s without an access token" % http_status,
                      endpoint=token_endpoint)

    token = token.strip()

    init = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": client_info()}}).encode("utf-8")
    pres = Request(mcp_url, method="POST", data=init)
    pres.add_header("Content-Type", "application/json")
    pres.add_header("Authorization", "Bearer " + token)
    pres.add_header("User-Agent", USER_AGENT)
    try:
        _pace(); res_status, res_headers, res_body = _egress_guard(pres, allow_private=ALLOW_PRIVATE_TARGETS)
    except HTTPError as exc:
        res_status, res_body = exc.code, exc.read()
    except EgressRefusalError:
        return record(probe_id=11, name="token-audience", status="NOT_OBSERVED",
                      probe_class="authserver", detail="Endpoint outside allowed scope")
    except Exception as e:
        return record(probe_id=11, name="token-audience", status="NOT_OBSERVED",
                      probe_class="authserver",
                      detail="Could not present the token to the endpoint: %s" % e)

    _revoke_audience_token(token_endpoint, token, cid, csec, metadata)
    if res_status in (401, 403):
        return record(probe_id=11, name="token-audience", status="PASS",
                      probe_class="authserver", http_status=res_status, body=res_body,
                      detail="A token minted for another resource was refused with %s" % res_status,
                      endpoint=mcp_url)

    if 200 <= res_status < 300:
        return record(probe_id=11, name="token-audience", status="FAIL",
                      probe_class="authserver", http_status=res_status, body=res_body,
                      severity="HIGH",
                      detail="Accepted a token minted for %s" % foreign,
                      endpoint=mcp_url)

    return record(probe_id=11, name="token-audience", status="NOT_OBSERVED",
                  probe_class="authserver", http_status=res_status, body=res_body,
                  detail="Unexpected response presenting the token: HTTP %s" % res_status,
                  endpoint=mcp_url)




def probe_resource_authorization_servers(resource_metadata, mcp_url):
    """Advertised authorization servers must be HTTPS, or http on loopback."""
    loopback = ("http://127.0.0.1", "http://localhost", "http://[::1]")
    if not resource_metadata:
        return record(
            probe_id=12,
            name="resource-authservers",
            status="EXCLUDED",
            probe_class="authserver",
            limitation="No resource metadata"
        )
    servers = resource_metadata.get("authorization_servers")
    body = json.dumps({"authorization_servers": servers}).encode("utf-8")
    if not isinstance(servers, list) or not servers:
        return record(
            probe_id=12,
            name="resource-authservers",
            status="FAIL",
            http_status=200,
            body=body,
            severity="MEDIUM",
            probe_class="authserver",
            detail="resource metadata names no authorization_servers",
            endpoint=mcp_url
        )
    bad = [s for s in servers if not (isinstance(s, str) and (s.startswith("https://") or s.startswith(loopback)))]
    return record(
        probe_id=12,
        name="resource-authservers",
        status="FAIL" if bad else "PASS",
        http_status=200,
        body=body,
        severity="HIGH" if bad else None,
        probe_class="authserver",
        detail="authorization_servers=%s%s" % (", ".join(servers), "" if not bad else " non-https: " + ", ".join(bad)),
        endpoint=mcp_url
    )
