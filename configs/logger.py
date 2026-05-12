"""
Logger centralizado — stdlib logging com formatação colorida e rotação de arquivo.
Interface idêntica ao loguru para facilitar migração futura.
"""
import logging
import logging.handlers
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR  = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)

# ── Cores ANSI ────────────────────────────────────────
_COLORS = {
    "DEBUG":    "\033[36m",   # ciano
    "INFO":     "\033[32m",   # verde
    "WARNING":  "\033[33m",   # amarelo
    "ERROR":    "\033[31m",   # vermelho
    "CRITICAL": "\033[1;31m", # vermelho negrito
}
_RESET = "\033[0m"


class _ColorFormatter(logging.Formatter):
    FMT = "{color}{time}{reset} | {level:<8} | {name}:{line} — {msg}"

    def format(self, record: logging.LogRecord) -> str:
        color = _COLORS.get(record.levelname, "")
        return self.FMT.format(
            color=color,
            time=self.formatTime(record, "%Y-%m-%d %H:%M:%S"),
            reset=_RESET,
            level=record.levelname,
            name=record.name,
            line=record.lineno,
            msg=record.getMessage(),
        )


class _PlainFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        ts = self.formatTime(record, "%Y-%m-%d %H:%M:%S")
        return f"{ts} | {record.levelname:<8} | {record.name}:{record.lineno} — {record.getMessage()}"


def _build_root_logger() -> logging.Logger:
    root = logging.getLogger("monitor")
    if root.handlers:
        return root          # já configurado
    root.setLevel(logging.DEBUG)

    # Console colorido
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.DEBUG)
    ch.setFormatter(_ColorFormatter())
    root.addHandler(ch)

    # Arquivo rotativo diário (retenção 30 arquivos)
    fh = logging.handlers.TimedRotatingFileHandler(
        LOG_DIR / "monitor.log",
        when="midnight", interval=1, backupCount=30,
        encoding="utf-8",
    )
    fh.setLevel(logging.INFO)
    fh.setFormatter(_PlainFormatter())
    root.addHandler(fh)

    # Arquivo exclusivo de erros
    eh = logging.handlers.RotatingFileHandler(
        LOG_DIR / "errors.log",
        maxBytes=10 * 1024 * 1024, backupCount=10,
        encoding="utf-8",
    )
    eh.setLevel(logging.ERROR)
    eh.setFormatter(_PlainFormatter())
    root.addHandler(eh)

    root.propagate = False
    return root


def get_logger(name: str) -> logging.Logger:
    """Retorna logger nomeado filho do logger raiz."""
    _build_root_logger()
    return logging.getLogger(f"monitor.{name}")
