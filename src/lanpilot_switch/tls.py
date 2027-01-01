"""An installation-specific self-signed leaf, never a system-wide trust root."""

import base64
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

NAME = "lanpilot.invalid"


def certificate_context(certificate):
    if not isinstance(certificate, str) or not 0 < len(certificate) < 4096:
        raise ValueError
    der = base64.b64decode(certificate, validate=True)
    leaf = x509.load_der_x509_certificate(der)
    leaf.verify_directly_issued_by(leaf)
    now = datetime.now(timezone.utc)
    public = leaf.public_key()
    if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
        raise ValueError("Unexpected certificate key")
    if not leaf.not_valid_before_utc <= now <= leaf.not_valid_after_utc:
        raise ValueError("Certificate outside its validity period")
    try:
        ca = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("Incomplete certificate") from exc
    if ca or list(eku) != [ExtendedKeyUsageOID.SERVER_AUTH] or list(san) != [x509.DNSName(NAME)]:
        raise ValueError("Unexpected certificate purpose or name")

    class PinnedSocket(ssl.SSLSocket):
        def do_handshake(self, block=False):
            super().do_handshake(block)
            # Check the actual leaf before the HTTP transport can send headers.
            if self.getpeercert(binary_form=True) != der:
                raise ssl.SSLCertVerificationError("Agent certificate changed")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cadata=der)
    context.sslsocket_class = PinnedSocket
    return context


def service_name(request):
    # The endpoint address may change. SAN is fixed and the only trusted
    # certificate in this context is the authenticated, non-CA leaf.
    request.extensions["sni_hostname"] = NAME


def options(uri, certificate, *, external=False):
    if uri.scheme == "http":
        if certificate is not None or uri.host != "127.0.0.1":
            raise ValueError("HTTP is restricted to local tests")
        return {}
    if uri.scheme != "https":
        raise ValueError
    if external and certificate is None:
        return {}  # Only explicit environment overrides use ordinary PKI validation.
    return dict(verify=certificate_context(certificate), event_hooks={"request": [service_name]})
