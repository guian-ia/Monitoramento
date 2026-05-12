"""
database/influx_client.py
=========================
Cliente InfluxDB 2.x para persistência de métricas de rede.

Funcionalidades:
  - Escrita em batch com buffer interno (flush automático)
  - Conversão de SwitchMetrics / SNMPSwitchMetrics / PingMetrics → Line Protocol
  - Leitura de séries temporais para alimentar o pipeline de IA
  - Queries prontas: histórico de temperatura, CPU, latência, erros CRC
  - Modo offline: armazena em memória (dict) para testes sem InfluxDB
  - Retry automático em falhas de escrita
  - Health check com reconexão automática
"""

from __future__ import annotations

import time
import json
import threading
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Any, Optional

from configs.logger import get_logger
from configs.settings import (
    INFLUX_URL, INFLUX_TOKEN, INFLUX_ORG, INFLUX_BUCKET,
)

log = get_logger("database.influx")

# ── Constantes ─────────────────────────────────────────────────────────────────
BATCH_SIZE     = 500    # máximo de pontos por requisição
FLUSH_INTERVAL = 10     # segundos entre flushes automáticos
MAX_BUFFER     = 2000   # descarta se buffer exceder este limite


# ── Line Protocol builder ─────────────────────────────────────────────────────

def _escape_tag(value: str) -> str:
    """Escapa espaços e vírgulas em tags InfluxDB."""
    return str(value).replace(" ", r"\ ").replace(",", r"\,").replace("=", r"\=")


def _ts_ns(iso_str: str) -> int:
    """Converte ISO 8601 para nanosegundos Unix (InfluxDB line protocol)."""
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return int(dt.timestamp() * 1_000_000_000)
    except Exception:
        return int(time.time() * 1_000_000_000)


class LineProtocolBuilder:
    """
    Constrói strings no formato InfluxDB Line Protocol:
      measurement,tag1=v1,tag2=v2 field1=f1,field2=f2 timestamp_ns
    """

    @staticmethod
    def from_switch_metrics(m) -> list[str]:
        """SwitchMetrics (UniFi) → list de linhas LP."""
        lines = []
        ts    = _ts_ns(m.timestamp)
        dev   = _escape_tag(m.device_name)
        model = _escape_tag(m.model)

        # Ponto principal do switch
        lines.append(
            f"switch_health,"
            f"device={dev},model={model},source={m.source} "
            f"cpu_pct={m.cpu_pct},"
            f"mem_pct={m.mem_pct},"
            f"temperature_c={m.temperature_c},"
            f"fan_level={m.fan_level}i,"
            f"poe_total_w={m.poe_total_w},"
            f"poe_budget_w={m.poe_budget_w},"
            f"poe_utilization_pct={round(m.poe_total_w/max(m.poe_budget_w,1)*100,2)},"
            f"num_clients={m.num_clients}i,"
            f"uptime_seconds={m.uptime_seconds}i,"
            f"rx_bytes={m.rx_bytes_total}i,"
            f"tx_bytes={m.tx_bytes_total}i "
            f"{ts}"
        )

        # Ponto por porta (apenas portas ativas ou com PoE)
        for p in m.ports:
            if not p.enabled:
                continue
            port_tag = _escape_tag(p.name)
            lines.append(
                f"switch_port,"
                f"device={dev},port={port_tag} "
                f"up={1 if p.up else 0}i,"
                f"speed_mbps={p.speed}i,"
                f"rx_bytes={p.rx_bytes}i,"
                f"tx_bytes={p.tx_bytes}i,"
                f"rx_errors={p.rx_errors}i,"
                f"tx_errors={p.tx_errors}i,"
                f"rx_dropped={p.rx_dropped}i,"
                f"poe_enabled={1 if p.poe_enabled else 0}i,"
                f"poe_power_w={p.poe_power_w},"
                f"poe_voltage={p.poe_voltage},"
                f"poe_current_ma={p.poe_current_ma} "
                f"{ts}"
            )

        return lines

    @staticmethod
    def from_snmp_metrics(m) -> list[str]:
        """SNMPSwitchMetrics → list de linhas LP."""
        lines = []
        ts    = _ts_ns(m.timestamp)
        dev   = _escape_tag(m.device_name)

        lines.append(
            f"snmp_switch,"
            f"device={dev},source={m.source} "
            f"cpu_pct={m.cpu_pct},"
            f"mem_used_pct={m.mem_used_pct},"
            f"uptime_ticks={m.uptime_ticks}i,"
            f"collection_ms={m.collection_time_ms},"
            f"flapping_count={len(m.flapping_ports)}i,"
            f"high_error_count={len(m.high_error_ports)}i "
            f"{ts}"
        )

        for p in m.ports:
            if p.oper_status not in (1, 2):
                continue
            port_tag = _escape_tag(p.if_descr)
            lines.append(
                f"snmp_port,"
                f"device={dev},port={port_tag},if_index={p.if_index}i "
                f"oper_status={p.oper_status}i,"
                f"in_octets={p.in_octets}i,"
                f"out_octets={p.out_octets}i,"
                f"in_errors={p.in_errors}i,"
                f"out_errors={p.out_errors}i,"
                f"in_discards={p.in_discards}i,"
                f"crc_per_min={p.crc_errors_per_min},"
                f"util_in_pct={p.utilization_in_pct},"
                f"util_out_pct={p.utilization_out_pct} "
                f"{ts}"
            )

        return lines

    @staticmethod
    def from_ping_metrics(m) -> list[str]:
        """PingMetrics → list de linhas LP."""
        ts   = _ts_ns(m.timestamp)
        host = _escape_tag(m.host)
        name = _escape_tag(m.name)
        st   = _escape_tag(m.status)
        return [
            f"ping,"
            f"host={host},name={name},status={st} "
            f"rtt_min_ms={m.rtt_min_ms},"
            f"rtt_avg_ms={m.rtt_avg_ms},"
            f"rtt_max_ms={m.rtt_max_ms},"
            f"jitter_ms={m.jitter_ms},"
            f"packet_loss_pct={m.packet_loss_pct},"
            f"probes_sent={m.probes_sent}i,"
            f"probes_recv={m.probes_recv}i "
            f"{ts}"
        ]

    @staticmethod
    def raw(measurement: str, tags: dict, fields: dict, ts_iso: str) -> str:
        """Constrói linha LP genérica."""
        tag_str   = ",".join(f"{_escape_tag(k)}={_escape_tag(v)}"
                             for k, v in tags.items())
        field_str = ",".join(
            f"{k}={v}i" if isinstance(v, int) else
            f"{k}={v}"  if isinstance(v, float) else
            f'{k}="{v}"'
            for k, v in fields.items()
        )
        sep = "," if tag_str else ""
        return f"{measurement}{sep}{tag_str} {field_str} {_ts_ns(ts_iso)}"


# ── Armazenamento em memória para modo offline ────────────────────────────────

class _InMemoryStore:
    """
    Substituto do InfluxDB para testes — armazena pontos em deques por série.
    Suporta query básica por measurement + filtros de tempo.
    """

    def __init__(self, max_points_per_series: int = 10_000):
        self._data: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=max_points_per_series)
        )
        self._lock = threading.Lock()
        self.writes_total = 0
        self.points_total = 0

    def write(self, lines: list[str]) -> bool:
        with self._lock:
            for line in lines:
                if not line.strip():
                    continue
                try:
                    # measurement = tudo antes da primeira vírgula ou espaço
                    measurement = line.split(",")[0].split(" ")[0]
                    self._data[measurement].append({
                        "line": line,
                        "ts":   time.time(),
                    })
                    self.points_total += 1
                except Exception:
                    pass
            self.writes_total += 1
        return True

    def query(self, measurement: str, last_n: int = 100) -> list[dict]:
        with self._lock:
            series = list(self._data.get(measurement, []))
            return series[-last_n:]

    def measurements(self) -> list[str]:
        with self._lock:
            return list(self._data.keys())

    def stats(self) -> dict:
        with self._lock:
            return {
                "measurements": len(self._data),
                "points_total": self.points_total,
                "writes_total": self.writes_total,
                "series": {k: len(v) for k, v in self._data.items()},
            }


# ── HTTP writer mínimo (sem influxdb-client) ──────────────────────────────────

class _InfluxHTTPWriter:
    """
    Escreve no InfluxDB 2.x via API HTTP usando apenas urllib3.
    Evita dependência do SDK oficial (não instalável sem rede).
    """

    def __init__(self, url: str, token: str, org: str, bucket: str):
        self._url    = f"{url}/api/v2/write?org={org}&bucket={bucket}&precision=ns"
        self._headers = {
            "Authorization": f"Token {token}",
            "Content-Type":  "text/plain; charset=utf-8",
        }
        self._healthy = False
        try:
            import urllib3
            self._pool = urllib3.PoolManager(
                timeout=urllib3.Timeout(connect=3, read=10),
                retries=urllib3.Retry(2, backoff_factor=0.5),
            )
            self._healthy = self._check_health(url, token)
        except Exception as exc:
            log.warning(f"InfluxDB não disponível: {exc}")

    def _check_health(self, url: str, token: str) -> bool:
        try:
            import urllib3
            pool = urllib3.PoolManager(timeout=urllib3.Timeout(connect=2, read=3))
            r = pool.request("GET", f"{url}/health",
                             headers={"Authorization": f"Token {token}"})
            ok = r.status == 200
            if ok:
                log.info(f"InfluxDB health OK — {url}")
            return ok
        except Exception:
            return False

    @property
    def healthy(self) -> bool:
        return self._healthy

    def write(self, lines: list[str]) -> bool:
        if not self._healthy:
            return False
        body = "\n".join(l for l in lines if l.strip())
        if not body:
            return True
        try:
            r = self._pool.request("POST", self._url,
                                   body=body.encode("utf-8"),
                                   headers=self._headers)
            if r.status in (204, 200):
                return True
            log.warning(f"InfluxDB write HTTP {r.status}: {r.data[:200]}")
            return False
        except Exception as exc:
            log.error(f"InfluxDB write error: {exc}")
            self._healthy = False
            return False


# ── Cliente principal ─────────────────────────────────────────────────────────

class InfluxClient:
    """
    Cliente InfluxDB com buffer, batch e fallback offline.

    Uso básico:
        client = InfluxClient(offline_mode=True)
        client.write_switch(metrics)
        client.write_snmp(snmp_metrics)
        client.write_ping(ping_metrics)
        client.flush()
        stats = client.stats()
    """

    def __init__(self, offline_mode: bool = False):
        self._offline  = offline_mode
        self._buffer:  list[str] = []
        self._lock     = threading.Lock()
        self._store    = _InMemoryStore()    # sempre presente (fallback)
        self._writer: Optional[_InfluxHTTPWriter] = None

        if not offline_mode:
            self._writer = _InfluxHTTPWriter(
                INFLUX_URL, INFLUX_TOKEN, INFLUX_ORG, INFLUX_BUCKET
            )
            if not self._writer.healthy:
                log.warning("InfluxDB indisponível — usando armazenamento em memória")

        # Timer de flush automático
        self._flush_timer: Optional[threading.Timer] = None
        self._schedule_flush()

        log.info(f"InfluxClient iniciado — modo={'offline' if offline_mode else 'live'}")

    # ── Buffer e flush ────────────────────────────────────────────────────────

    def _schedule_flush(self):
        self._flush_timer = threading.Timer(FLUSH_INTERVAL, self._auto_flush)
        self._flush_timer.daemon = True
        self._flush_timer.start()

    def _auto_flush(self):
        try:
            self.flush()
        finally:
            self._schedule_flush()

    def _buffer_lines(self, lines: list[str]):
        with self._lock:
            if len(self._buffer) + len(lines) > MAX_BUFFER:
                dropped = len(self._buffer) + len(lines) - MAX_BUFFER
                self._buffer = self._buffer[-MAX_BUFFER + len(lines):]
                log.warning(f"Buffer cheio — {dropped} pontos descartados")
            self._buffer.extend(lines)
            if len(self._buffer) >= BATCH_SIZE:
                self._flush_locked()

    def _flush_locked(self):
        """Deve ser chamado com self._lock adquirido."""
        if not self._buffer:
            return
        batch = self._buffer[:BATCH_SIZE]
        self._buffer = self._buffer[BATCH_SIZE:]
        # Sempre persiste no store em memória
        self._store.write(batch)
        # Tenta escrever no InfluxDB real
        if self._writer and self._writer.healthy:
            ok = self._writer.write(batch)
            if not ok:
                log.warning(f"Escrita InfluxDB falhou — {len(batch)} pontos mantidos em memória")

    def flush(self):
        """Força flush de todo o buffer pendente."""
        with self._lock:
            while self._buffer:
                self._flush_locked()

    # ── Métodos de escrita ────────────────────────────────────────────────────

    def write_switch(self, metrics) -> None:
        lines = LineProtocolBuilder.from_switch_metrics(metrics)
        self._buffer_lines(lines)

    def write_snmp(self, metrics) -> None:
        lines = LineProtocolBuilder.from_snmp_metrics(metrics)
        self._buffer_lines(lines)

    def write_ping(self, metrics) -> None:
        lines = LineProtocolBuilder.from_ping_metrics(metrics)
        self._buffer_lines(lines)

    def write_raw(self, measurement: str, tags: dict,
                  fields: dict, ts_iso: Optional[str] = None) -> None:
        ts  = ts_iso or datetime.now(timezone.utc).isoformat()
        lp  = LineProtocolBuilder.raw(measurement, tags, fields, ts)
        self._buffer_lines([lp])

    def write_ai_score(self, device: str, risk_pct: float,
                       anomaly_score: float, model: str) -> None:
        """Persiste scores da IA para histórico e análise de drift."""
        ts = datetime.now(timezone.utc).isoformat()
        self.write_raw(
            measurement="ai_scores",
            tags={"device": device, "model": model},
            fields={"risk_pct": risk_pct, "anomaly_score": anomaly_score},
            ts_iso=ts,
        )

    # ── Leitura (in-memory store) ─────────────────────────────────────────────

    def query_last(self, measurement: str, n: int = 100) -> list[dict]:
        """Retorna os últimos N pontos de uma measurement (in-memory)."""
        return self._store.query(measurement, last_n=n)

    def get_temperature_history(self, device: str, n: int = 60) -> list[float]:
        """Extrai histórico de temperatura de um device para o pipeline de IA."""
        rows = self._store.query("switch_health", last_n=500)
        values = []
        for row in rows:
            line = row["line"]
            if f"device={_escape_tag(device)}" in line:
                try:
                    fields_part = line.split(" ")[1]
                    for field in fields_part.split(","):
                        if field.startswith("temperature_c="):
                            values.append(float(field.split("=")[1]))
                            break
                except Exception:
                    pass
        return values[-n:]

    def get_metric_history(self, measurement: str, field: str,
                           device: str, n: int = 100) -> list[float]:
        """Extrai histórico genérico de um campo para alimentar modelos de IA."""
        rows = self._store.query(measurement, last_n=n * 3)
        values = []
        dev_tag = f"device={_escape_tag(device)}"
        for row in rows:
            line = row["line"]
            if dev_tag not in line:
                continue
            try:
                fields_part = line.split(" ")[1]
                for f in fields_part.split(","):
                    if f.startswith(f"{field}="):
                        raw = f.split("=")[1].rstrip("i")
                        values.append(float(raw))
                        break
            except Exception:
                pass
        return values[-n:]

    # ── Status ────────────────────────────────────────────────────────────────

    def stats(self) -> dict:
        with self._lock:
            buf_size = len(self._buffer)
        s = self._store.stats()
        s["buffer_pending"] = buf_size
        s["influx_healthy"]  = (self._writer.healthy
                                if self._writer else False)
        return s

    def close(self):
        if self._flush_timer:
            self._flush_timer.cancel()
        self.flush()
        log.info("InfluxClient encerrado")
