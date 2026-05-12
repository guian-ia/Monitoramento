"""
security/tls.py
===============
Gerenciamento de TLS para comunicação interna segura.

Funcionalidades:
  - Geração de CA (Certificate Authority) própria do NOC
  - Emissão de certificados TLS para cada serviço interno
  - Contextos SSL configurados para servidor e cliente
  - Validação de certificados por fingerprint (certificate pinning)
  - Renovação automática de certificados próximos ao vencimento
  - Suporte a SANs (Subject Alternative Names) para IPs e hostnames

Algoritmos:
  - Chave: RSA-4096 (CA) / RSA-2048 (serviços)
  - Assinatura: SHA-256
  - Validade: CA = 10 anos, serviços = 1 ano

Serviços cobertos:
  noc-api, influxdb, elasticsearch, grafana, kibana
"""

from __future__ import annotations

import os
import ssl
import socket
import hashlib
import ipaddress
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

from configs.logger import get_logger
from configs.settings import BASE_DIR

log = get_logger("security.tls")

# ── Diretórios ────────────────────────────────────────────────────────────────
TLS_DIR  = BASE_DIR / "security" / "tls"
CA_DIR   = TLS_DIR / "ca"
CERT_DIR = TLS_DIR / "certs"

for d in (TLS_DIR, CA_DIR, CERT_DIR):
    d.mkdir(parents=True, exist_ok=True)

# ── Constantes ────────────────────────────────────────────────────────────────
CA_KEY_BITS      = 4096
SERVICE_KEY_BITS = 2048
CA_VALIDITY_DAYS = 3650    # 10 anos
CERT_VALIDITY_DAYS = 365   # 1 ano
RENEW_BEFORE_DAYS  = 30    # renovar 30 dias antes do vencimento

# Serviços que precisam de certificado
SERVICES = [
    "noc-api",
    "influxdb",
    "elasticsearch",
    "grafana",
    "kibana",
]

# SANs padrão para cada serviço (localhost + nome do serviço Docker)
SERVICE_SANS: dict[str, list[str]] = {
    "noc-api":         ["localhost", "127.0.0.1", "noc-api", "0.0.0.0"],
    "influxdb":        ["localhost", "127.0.0.1", "influxdb"],
    "elasticsearch":   ["localhost", "127.0.0.1", "elasticsearch"],
    "grafana":         ["localhost", "127.0.0.1", "grafana"],
    "kibana":          ["localhost", "127.0.0.1", "kibana"],
}


# ── Modelos de dados ──────────────────────────────────────────────────────────

class CertInfo:
    def __init__(self, cert: x509.Certificate):
        self._cert = cert

    @property
    def subject(self) -> str:
        return self._cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

    @property
    def not_before(self) -> datetime:
        return self._cert.not_valid_before_utc

    @property
    def not_after(self) -> datetime:
        return self._cert.not_valid_after_utc

    @property
    def days_remaining(self) -> int:
        return (self.not_after - datetime.now(timezone.utc)).days

    @property
    def fingerprint_sha256(self) -> str:
        return self._cert.fingerprint(hashes.SHA256()).hex()

    @property
    def serial(self) -> int:
        return self._cert.serial_number

    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) >= self.not_after

    def needs_renewal(self) -> bool:
        return self.days_remaining <= RENEW_BEFORE_DAYS

    def to_dict(self) -> dict:
        return {
            "subject":           self.subject,
            "not_before":        self.not_before.isoformat(),
            "not_after":         self.not_after.isoformat(),
            "days_remaining":    self.days_remaining,
            "fingerprint_sha256": self.fingerprint_sha256,
            "serial":            self.serial,
            "expired":           self.is_expired(),
            "needs_renewal":     self.needs_renewal(),
        }


# ── Gerador de PKI ────────────────────────────────────────────────────────────

class PKIManager:
    """
    Gerencia a infraestrutura de chave pública interna do NOC.

    Uso:
        pki = PKIManager()
        pki.ensure_ca()
        pki.ensure_service_cert("noc-api")
        ctx = pki.server_context("noc-api")   # uso no HTTPServer
        ctx = pki.client_context()             # uso em urllib3/requests
    """

    def __init__(self):
        self._lock = threading.Lock()

    # ── CA ────────────────────────────────────────────────────────────────────

    def ca_exists(self) -> bool:
        return (CA_DIR / "ca.key").exists() and (CA_DIR / "ca.crt").exists()

    def ensure_ca(self) -> CertInfo:
        """Garante que a CA existe, criando se necessário."""
        if self.ca_exists():
            cert = self._load_cert(CA_DIR / "ca.crt")
            if not cert.is_expired():
                log.info(f"CA existente — {cert.days_remaining} dias restantes")
                return cert
            log.warning("CA expirada — gerando nova CA")

        return self._generate_ca()

    def _generate_ca(self) -> CertInfo:
        with self._lock:
            log.info("Gerando Certificate Authority (CA) do NOC...")
            key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=CA_KEY_BITS,
                backend=default_backend(),
            )
            subject = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME,             "BR"),
                x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME,   "SP"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME,        "NOC Infraestrutura"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Security"),
                x509.NameAttribute(NameOID.COMMON_NAME,              "NOC Root CA"),
            ])
            now  = datetime.now(timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + timedelta(days=CA_VALIDITY_DAYS))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ), critical=True)
                .sign(key, hashes.SHA256(), default_backend())
            )
            # Salva com permissões restritas
            key_pem  = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            key_path  = CA_DIR / "ca.key"
            cert_path = CA_DIR / "ca.crt"
            key_path.write_bytes(key_pem);   key_path.chmod(0o600)
            cert_path.write_bytes(cert_pem); cert_path.chmod(0o644)

            info = CertInfo(cert)
            log.info(f"CA gerada — fingerprint: {info.fingerprint_sha256[:16]}... "
                     f"válida até {info.not_after.date()}")
            return info

    # ── Certificados de serviço ───────────────────────────────────────────────

    def ensure_service_cert(self, service: str,
                             extra_sans: Optional[list[str]] = None) -> CertInfo:
        """Garante que o certificado do serviço existe e é válido."""
        cert_path = CERT_DIR / f"{service}.crt"
        key_path  = CERT_DIR / f"{service}.key"

        if cert_path.exists() and key_path.exists():
            cert = self._load_cert(cert_path)
            if not cert.is_expired() and not cert.needs_renewal():
                log.info(f"Certificado {service} OK — {cert.days_remaining} dias restantes")
                return cert
            if cert.needs_renewal():
                log.warning(f"Certificado {service} — renovação necessária "
                            f"({cert.days_remaining} dias restantes)")

        return self._issue_service_cert(service, extra_sans or [])

    def _issue_service_cert(self, service: str,
                             extra_sans: list[str]) -> CertInfo:
        with self._lock:
            if not self.ca_exists():
                self._generate_ca()

            ca_key  = self._load_private_key(CA_DIR / "ca.key")
            ca_cert = self._load_cert_raw(CA_DIR / "ca.crt")

            log.info(f"Emitindo certificado para {service}...")
            key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=SERVICE_KEY_BITS,
                backend=default_backend(),
            )
            subject = x509.Name([
                x509.NameAttribute(NameOID.COUNTRY_NAME,             "BR"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME,        "NOC Infraestrutura"),
                x509.NameAttribute(NameOID.COMMON_NAME,              service),
            ])

            # SANs — combinação de padrões + extras
            sans_raw = list(SERVICE_SANS.get(service, ["localhost"])) + extra_sans
            san_list = []
            for s in sans_raw:
                try:
                    san_list.append(x509.IPAddress(ipaddress.ip_address(s)))
                except ValueError:
                    san_list.append(x509.DNSName(s))

            now  = datetime.now(timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + timedelta(days=CERT_VALIDITY_DAYS))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=True, data_encipherment=False,
                    key_agreement=False, key_cert_sign=False,
                    crl_sign=False, encipher_only=False, decipher_only=False,
                ), critical=True)
                .add_extension(x509.ExtendedKeyUsage([
                    ExtendedKeyUsageOID.SERVER_AUTH,
                    ExtendedKeyUsageOID.CLIENT_AUTH,
                ]), critical=False)
                .sign(ca_key, hashes.SHA256(), default_backend())
            )

            key_pem  = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            key_path  = CERT_DIR / f"{service}.key"
            cert_path = CERT_DIR / f"{service}.crt"
            key_path.write_bytes(key_pem);   key_path.chmod(0o600)
            cert_path.write_bytes(cert_pem); cert_path.chmod(0o644)

            info = CertInfo(cert)
            log.info(f"Certificado {service} emitido — "
                     f"fingerprint: {info.fingerprint_sha256[:16]}... "
                     f"SANs: {[s.value for s in san_list]}")
            return info

    # ── Contextos SSL ─────────────────────────────────────────────────────────

    def server_context(self, service: str) -> ssl.SSLContext:
        """
        Retorna SSLContext para uso em servidor HTTP.
        Requer TLS 1.2+ e cifras seguras.
        """
        cert_path = CERT_DIR / f"{service}.crt"
        key_path  = CERT_DIR / f"{service}.key"

        if not cert_path.exists():
            self.ensure_ca()
            self.ensure_service_cert(service)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version     = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(cert_path), str(key_path))
        ctx.load_verify_locations(str(CA_DIR / "ca.crt"))
        ctx.set_ciphers(
            "ECDHE-ECDSA-AES256-GCM-SHA384:"
            "ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-ECDSA-AES128-GCM-SHA256:"
            "ECDHE-RSA-AES128-GCM-SHA256"
        )
        ctx.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
        log.info(f"SSLContext servidor criado para {service}")
        return ctx

    def client_context(self, verify: bool = True) -> ssl.SSLContext:
        """
        Retorna SSLContext para uso em chamadas HTTP de cliente
        (ex: urllib3, requests) verificando a CA interna.
        """
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if verify:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(str(CA_DIR / "ca.crt"))
        else:
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
        return ctx

    # ── Certificate Pinning ───────────────────────────────────────────────────

    def get_pinned_fingerprints(self) -> dict[str, str]:
        """Retorna fingerprints SHA-256 de todos os certificados de serviço."""
        pins = {}
        for svc in SERVICES:
            path = CERT_DIR / f"{svc}.crt"
            if path.exists():
                cert = self._load_cert(path)
                pins[svc] = cert.fingerprint_sha256
        return pins

    def verify_fingerprint(self, service: str, fingerprint: str) -> bool:
        """Verifica se o fingerprint bate com o certificado em disco (pinning)."""
        path = CERT_DIR / f"{service}.crt"
        if not path.exists():
            return False
        cert = self._load_cert(path)
        return hmac_compare(cert.fingerprint_sha256, fingerprint)

    # ── Auditoria de certificados ─────────────────────────────────────────────

    def audit_all(self) -> list[dict]:
        """Retorna status de todos os certificados."""
        results = []
        # CA
        if self.ca_exists():
            cert = self._load_cert(CA_DIR / "ca.crt")
            d    = cert.to_dict()
            d["service"] = "ca"
            results.append(d)
        # Serviços
        for svc in SERVICES:
            path = CERT_DIR / f"{svc}.crt"
            if path.exists():
                cert = self._load_cert(path)
                d    = cert.to_dict()
                d["service"] = svc
                results.append(d)
        return results

    def check_expiring(self, days: int = RENEW_BEFORE_DAYS) -> list[str]:
        """Retorna lista de serviços com certificados expirando em breve."""
        expiring = []
        for entry in self.audit_all():
            if entry["days_remaining"] <= days:
                expiring.append(entry["service"])
        return expiring

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _load_cert(path: Path) -> CertInfo:
        raw  = path.read_bytes()
        cert = x509.load_pem_x509_certificate(raw, default_backend())
        return CertInfo(cert)

    @staticmethod
    def _load_cert_raw(path: Path) -> x509.Certificate:
        return x509.load_pem_x509_certificate(path.read_bytes(), default_backend())

    @staticmethod
    def _load_private_key(path: Path):
        return serialization.load_pem_private_key(
            path.read_bytes(), password=None, backend=default_backend()
        )

    def ca_cert_pem(self) -> str:
        """Retorna o certificado da CA em PEM (para distribuir aos clientes)."""
        path = CA_DIR / "ca.crt"
        return path.read_text() if path.exists() else ""


def hmac_compare(a: str, b: str) -> bool:
    """Comparação de strings em tempo constante."""
    import hmac as _hmac
    return _hmac.compare_digest(a.encode(), b.encode())
