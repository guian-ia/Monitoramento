"""
Configurações centralizadas — carrega .env e valida variáveis obrigatórias.
"""
import os
from pathlib import Path
from dotenv import load_dotenv
import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=False)

# ── UniFi ─────────────────────────────────────────────
UNIFI_HOST      = os.getenv("UNIFI_HOST", "192.168.1.10")
UNIFI_PORT      = int(os.getenv("UNIFI_PORT", 8443))
UNIFI_USER      = os.getenv("UNIFI_USER", "admin")
UNIFI_PASS      = os.getenv("UNIFI_PASS", "")
UNIFI_SITE      = os.getenv("UNIFI_SITE", "default")
UNIFI_VERIFY_SSL = os.getenv("UNIFI_VERIFY_SSL", "false").lower() == "true"

# ── InfluxDB ───────────────────────────────────────────
INFLUX_URL    = os.getenv("INFLUX_URL", "http://localhost:8086")
INFLUX_TOKEN  = os.getenv("INFLUX_TOKEN", "")
INFLUX_ORG    = os.getenv("INFLUX_ORG", "infra")
INFLUX_BUCKET = os.getenv("INFLUX_BUCKET", "network_metrics")

# ── Elasticsearch ─────────────────────────────────────
ELASTIC_URL  = os.getenv("ELASTIC_URL", "http://localhost:9200")
ELASTIC_USER = os.getenv("ELASTIC_USER", "elastic")
ELASTIC_PASS = os.getenv("ELASTIC_PASS", "")

# ── Alertas ───────────────────────────────────────────
TELEGRAM_TOKEN   = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
SMTP_HOST        = os.getenv("SMTP_HOST", "localhost")
SMTP_PORT        = int(os.getenv("SMTP_PORT", 587))
SMTP_USER        = os.getenv("SMTP_USER", "")
SMTP_PASS        = os.getenv("SMTP_PASS", "")
ALERT_EMAIL_TO   = os.getenv("ALERT_EMAIL_TO", "")

# ── App ───────────────────────────────────────────────
LOG_LEVEL            = os.getenv("LOG_LEVEL", "INFO")
COLLECTION_INTERVAL  = int(os.getenv("COLLECTION_INTERVAL", 30))


def load_devices() -> dict:
    """Carrega configs/devices.yaml e retorna como dict."""
    path = BASE_DIR / "configs" / "devices.yaml"
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_thresholds() -> dict:
    """Carrega configs/thresholds.yaml e retorna como dict."""
    path = BASE_DIR / "configs" / "thresholds.yaml"
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)
