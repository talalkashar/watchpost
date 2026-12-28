"""Agent installer downloads for the Admin page.

An admin saves the name, port and optional address that agents connect to. The Linux bundle is a
tar.gz with scripts/shipper.py, the CA certificate and an install.sh filled in with those values.
It never holds a secret: the API key is asked for during the installation, and only CERTIFICATE
blocks are copied out of the CA file.
"""

import io
import ipaddress
import re
import socket
import ssl
import tarfile
import time
from pathlib import Path

from .config import RESOURCE_DIR
from .db import audit, now_iso, transaction

DEFAULT_PORT = 8443
FOLDER = "watchpost-agent"
_KEYS = {"fqdn": "agent_server_name", "port": "agent_server_port", "ip": "agent_server_ip"}
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_FQDN = re.compile(rf"{_LABEL}(?:\.{_LABEL})+")
_CERTIFICATE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")


class AgentError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def get_settings(conn):
    rows = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings WHERE key LIKE 'agent_server_%'")}
    return {"fqdn": rows.get(_KEYS["fqdn"], ""), "port": int(rows.get(_KEYS["port"], DEFAULT_PORT)),
            "ip": rows.get(_KEYS["ip"], "")}


def _validated(data):
    """These values are written into a shell script that runs as root, so only plain names and numbers pass."""
    if set(data) - set(_KEYS):
        raise AgentError("expected fqdn, port and ip")
    fqdn, port, ip = data.get("fqdn"), data.get("port", DEFAULT_PORT), data.get("ip") or ""
    if not isinstance(fqdn, str) or not isinstance(ip, str):
        raise AgentError("fqdn and ip must be text")
    fqdn, ip = fqdn.strip().lower(), ip.strip()
    if len(fqdn) > 253 or not _FQDN.fullmatch(fqdn) or fqdn.rsplit(".", 1)[1].isdigit():
        raise AgentError("enter a fully qualified domain name such as siem.example.internal, without https:// or a port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise AgentError("port must be a number between 1 and 65535")
    if ip:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            raise AgentError("the server IP must be an IP address, or empty") from None
        if address.is_loopback or address.is_unspecified or getattr(address, "scope_id", None):
            raise AgentError("the server IP must be the address that agents use to reach this server")
        ip = str(address)
    return {"fqdn": fqdn, "port": port, "ip": ip}


def ca_path(config):
    return Path(config.agent_ca) if config.agent_ca else Path(config.db_path).parent / "ca.pem"


def ca_certificate(config):
    """The CA file's certificates as text. Anything else in the file, such as a private key, is left out."""
    try:
        blocks = _CERTIFICATE.findall(ca_path(config).read_text(encoding="ascii"))
        if not blocks:
            raise ValueError("no certificate")
        pem = "".join(block.replace("\r", "") + "\n" for block in blocks)
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=pem)
    except (OSError, ValueError):   # ssl.SSLError is an OSError
        return None
    return pem


def _covers(names, fqdn):
    parent = fqdn.partition(".")[2]
    return any(name.lower() == fqdn or (name.startswith("*.") and name[2:].lower() == parent) for name in names)


def check_endpoint(settings, pem):
    """Ask this machine's own TLS endpoint for its certificate and compare it with the CA and the name."""
    if pem is None or not settings["fqdn"]:
        return {"status": "not_set_up", "names": []}
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False   # compared below, so that a mismatch can say which names are valid
    context.load_verify_locations(cadata=pem)
    try:
        with socket.create_connection(("127.0.0.1", settings["port"]), timeout=1) as raw, \
                context.wrap_socket(raw, server_hostname=settings["fqdn"]) as tls:
            certificate = tls.getpeercert()
    except ssl.SSLCertVerificationError:
        return {"status": "untrusted", "names": []}
    except OSError:
        return {"status": "offline", "names": []}
    names = [value for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"]
    return {"status": "ok" if _covers(names, settings["fqdn"]) else "wrong_name", "names": names}


def overview(conn, config):
    settings, pem = get_settings(conn), ca_certificate(config)
    return {**settings, "ca_found": pem is not None, "ca_path": str(ca_path(config)),
            "check": check_endpoint(settings, pem)}


def save_settings(conn, config, data, actor):
    settings = _validated(data)
    check = check_endpoint(settings, ca_certificate(config))
    if check["status"] == "wrong_name":
        raise AgentError(f"the server certificate is not valid for {settings['fqdn']}. "
                         f"It is valid for: {', '.join(check['names'])[:300] or 'no name'}")
    with transaction(conn):
        for field, key in _KEYS.items():
            conn.execute("INSERT INTO settings(key, value, updated_at, updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO "
                         "UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
                         (key, str(settings[field]), now_iso(), actor))
        audit(conn, actor, "agent_settings_updated", settings["fqdn"], {"port": settings["port"], "ip": settings["ip"]})
    return overview(conn, config)


def _unix_text(path):
    # A Windows checkout has CRLF line endings; Linux would look for an interpreter named "bash\r".
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def linux_bundle(conn, config, actor):
    settings, pem = get_settings(conn), ca_certificate(config)
    if not settings["fqdn"]:
        raise AgentError("save the server name first", 409)
    if pem is None:
        raise AgentError(f"no CA certificate at {ca_path(config)}", 409)
    install = _unix_text(RESOURCE_DIR / "deploy" / "agent-install.sh")
    for marker, value in (("@@SERVER_NAME@@", settings["fqdn"]), ("@@SERVER_PORT@@", str(settings["port"])),
                          ("@@SERVER_IP@@", settings["ip"])):
        install = install.replace(marker, value)
    files = (("install.sh", install, 0o755), ("shipper.py", _unix_text(RESOURCE_DIR / "scripts" / "shipper.py"), 0o755),
             ("ca.pem", pem, 0o644))
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, text, mode in files:
            body = text.encode("utf-8")
            info = tarfile.TarInfo(f"{FOLDER}/{name}")
            info.size, info.mode, info.mtime = len(body), mode, int(time.time())
            tar.addfile(info, io.BytesIO(body))
    audit(conn, actor, "agent_bundle_downloaded", "linux", {"server": settings["fqdn"]})
    return out.getvalue()
