"""
dashboard/realtime_api.py
=========================
API REST + WebSocket em tempo real para o dashboard NOC.

Endpoints REST:
  GET  /api/health                → status da API
  GET  /api/switches              → lista de switches com métricas atuais
  GET  /api/switches/{name}       → detalhes de um switch
  GET  /api/alerts                → alertas ativos + histórico
  GET  /api/ai/anomalies          → anomalias detectadas
  GET  /api/ai/predictions        → previsões de falha
  GET  /api/ping                  → latência e packet loss
  GET  /api/stats                 → estatísticas do sistema
  POST /api/resolve/{device}/{type} → marcar alerta como resolvido

WebSocket:
  WS  /ws/live                   → stream JSON a cada N segundos com snapshot completo

Implementado com http.server stdlib — sem dependências externas.
Em produção: trocar por FastAPI + uvicorn (drop-in replacement).
"""

from __future__ import annotations

import json
import time
import socket
import struct
import hashlib
import base64
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse, parse_qs

from configs.logger import get_logger
from collectors.unifi_api      import UniFiCollector
from collectors.snmp_collector  import SNMPCollector
from collectors.ping_monitor    import PingMonitor
from database.influx_client     import InfluxClient
from ai.anomaly_detection       import AnomalyDetector
from ai.failure_prediction      import FailurePredictor
from alerts.telegram_alert      import AlertManager

log = get_logger("dashboard.api")

# ── Estado global da API ──────────────────────────────────────────────────────

class AppState:
    """Mantém o estado compartilhado entre requests."""

    def __init__(self, offline_mode: bool = True, dry_run: bool = True):
        self.offline_mode   = offline_mode
        self.start_time     = time.time()
        self.collection_cycle = 0

        # Coletores
        self.unifi  = UniFiCollector(offline_mode=offline_mode)
        self.snmp   = SNMPCollector(offline_mode=offline_mode)
        self.ping   = PingMonitor(offline_mode=offline_mode)

        # Banco
        self.db     = InfluxClient(offline_mode=offline_mode)

        # IA
        self.anomaly    = AnomalyDetector()
        self.predictor  = FailurePredictor()

        # Alertas
        self.alerts     = AlertManager(dry_run=dry_run)

        # Cache do último ciclo de coleta
        self._lock      = threading.Lock()
        self._cache: dict = {}
        self._ws_clients: list = []

        log.info(f"AppState inicializado — offline={offline_mode} dry_run={dry_run}")

    def run_collection_cycle(self) -> dict:
        """Executa um ciclo completo de coleta, análise e persistência."""
        t0  = time.perf_counter()
        now = datetime.now(timezone.utc).isoformat()

        # 1. Coleta
        sw_list   = self.unifi.collect_all()
        snmp_list = self.snmp.collect_all()
        ping_list = self.ping.collect_all(probes=3)

        # 2. Persistência
        for sw in sw_list:
            self.db.write_switch(sw)
        for sm in snmp_list:
            self.db.write_snmp(sm)
        for pm in ping_list:
            self.db.write_ping(pm)

        # 3. IA — anomalias e predições
        anomaly_results = []
        prediction_results = []

        for sw in sw_list:
            snmp_match = next((s for s in snmp_list
                               if s.device_name == sw.device_name), None)
            ping_match = next((p for p in ping_list
                               if p.status != "down"), None)

            # Alimenta preditor
            self.predictor.push_from_collectors(sw, snmp=snmp_match, ping=ping_match)
            self.anomaly.add_sample(sw, snmp=snmp_match)

            # Score de anomalia
            ar = self.anomaly.score(sw, snmp=snmp_match)
            anomaly_results.append(ar.to_dict())
            self.db.write_ai_score(
                sw.device_name, ar.ensemble_score, ar.if_score, "ensemble"
            )

            # Predição de falha
            pred = self.predictor.predict(sw.device_name)
            if pred:
                prediction_results.append(pred.to_dict())

            # 4. Geração de alertas automáticos
            self._process_alerts(sw, snmp_match, ar, pred)

        # Alertas de ping
        for pm in ping_list:
            if pm.status in ("warning", "critical"):
                a = AlertManager.make_ping_alert(
                    pm.name, pm.host, pm.rtt_avg_ms, pm.packet_loss_pct
                )
                self.alerts.send_alert(a)

        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        self.collection_cycle += 1

        snapshot = {
            "timestamp":    now,
            "cycle":        self.collection_cycle,
            "elapsed_ms":   elapsed,
            "switches":     [s.to_dict() for s in sw_list],
            "snmp":         [s.to_dict() for s in snmp_list],
            "ping":         [p.to_dict() for p in ping_list],
            "anomalies":    anomaly_results,
            "predictions":  prediction_results,
            "alerts": {
                "active":  self.alerts.open_alerts(),
                "history": self.alerts.history(n=20),
            },
            "db_stats":     self.db.stats(),
        }

        with self._lock:
            self._cache = snapshot

        log.info(f"Ciclo #{self.collection_cycle} concluído em {elapsed}ms — "
                 f"{len(sw_list)} switches  {len(anomaly_results)} scores  "
                 f"{len(prediction_results)} predições")

        # Notifica WebSocket clients
        self._broadcast_ws(snapshot)
        return snapshot

    def _process_alerts(self, sw, snmp_match, anomaly_result, prediction):
        """Gera alertas a partir dos resultados de coleta e IA."""
        from configs.settings import load_thresholds
        thresh = load_thresholds()

        # Temperatura
        t_warn = thresh["temperature"]["warning"]
        t_crit = thresh["temperature"]["critical"]
        if sw.temperature_c >= t_warn:
            a = AlertManager.make_temperature_alert(
                sw.device_name, sw.temperature_c,
                t_crit if sw.temperature_c >= t_crit else t_warn
            )
            self.alerts.send_alert(a)

        # Risco de falha via IA
        if prediction and prediction.risk_1h_pct >= thresh["ai"]["failure_risk_warning"]:
            a = AlertManager.make_failure_risk_alert(
                sw.device_name,
                prediction.risk_1h_pct,
                prediction.risk_6h_pct,
                prediction.recommendation,
            )
            self.alerts.send_alert(a)

        # CRC via SNMP
        if snmp_match:
            for port in snmp_match.ports:
                if port.crc_errors_per_min >= thresh["crc_errors_per_min"]["warning"]:
                    a = AlertManager.make_crc_alert(
                        sw.device_name, port.if_descr, port.crc_errors_per_min
                    )
                    self.alerts.send_alert(a)
                    break  # um alerta por switch por ciclo

    def get_cache(self) -> dict:
        with self._lock:
            return dict(self._cache)

    def _broadcast_ws(self, snapshot: dict):
        """Envia snapshot para todos os clientes WebSocket conectados."""
        if not self._ws_clients:
            return
        msg = json.dumps({"type": "snapshot", "data": snapshot},
                         default=str).encode("utf-8")
        dead = []
        for client in self._ws_clients:
            try:
                client.send_ws_frame(msg)
            except Exception:
                dead.append(client)
        for d in dead:
            self._ws_clients.remove(d)

    def close(self):
        self.unifi.close()
        self.db.close()
        self.alerts.stop()
        log.info("AppState encerrado")


# ── HTTP Handler ──────────────────────────────────────────────────────────────

def _json_response(handler, data: dict, status: int = 200):
    body = json.dumps(data, default=str, indent=2).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.end_headers()
    handler.wfile.write(body)


def _error(handler, msg: str, status: int = 400):
    _json_response(handler, {"error": msg}, status)


class NOCHandler(BaseHTTPRequestHandler):

    # Injetado pelo servidor
    app: AppState = None

    def log_message(self, fmt, *args):
        log.debug(f"HTTP {self.address_string()} {fmt % args}")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path.rstrip("/")
        app    = self.__class__.app

        # ── /api/health ───────────────────────────────────────────────────────
        if path == "/api/health":
            uptime = round(time.time() - app.start_time)
            _json_response(self, {
                "status":  "ok",
                "uptime_s": uptime,
                "cycle":   app.collection_cycle,
                "version": "1.0.0",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

        # ── /api/switches ─────────────────────────────────────────────────────
        elif path == "/api/switches":
            cache = app.get_cache()
            switches = cache.get("switches", [])
            # Enriquece com scores de anomalia e predição
            anomalies   = {a["device_name"]: a
                           for a in cache.get("anomalies", [])}
            predictions = {p["device_name"]: p
                           for p in cache.get("predictions", [])}
            result = []
            for sw in switches:
                name = sw.get("device_name", "")
                result.append({
                    **sw,
                    "anomaly":    anomalies.get(name),
                    "prediction": predictions.get(name),
                })
            _json_response(self, {"count": len(result), "switches": result})

        # ── /api/switches/{name} ──────────────────────────────────────────────
        elif path.startswith("/api/switches/"):
            name  = path.split("/api/switches/")[1]
            cache = app.get_cache()
            sw    = next((s for s in cache.get("switches", [])
                          if s.get("device_name") == name), None)
            if not sw:
                _error(self, f"Switch '{name}' não encontrado", 404)
            else:
                anomalies   = {a["device_name"]: a
                               for a in cache.get("anomalies", [])}
                predictions = {p["device_name"]: p
                               for p in cache.get("predictions", [])}
                _json_response(self, {
                    **sw,
                    "anomaly":    anomalies.get(name),
                    "prediction": predictions.get(name),
                })

        # ── /api/alerts ───────────────────────────────────────────────────────
        elif path == "/api/alerts":
            _json_response(self, {
                "active":  app.alerts.open_alerts(),
                "history": app.alerts.history(n=50),
                "stats":   app.alerts.stats(),
            })

        # ── /api/ai/anomalies ─────────────────────────────────────────────────
        elif path == "/api/ai/anomalies":
            cache = app.get_cache()
            _json_response(self, {
                "count":     len(cache.get("anomalies", [])),
                "anomalies": cache.get("anomalies", []),
                "detector_trained": app.anomaly.is_trained,
            })

        # ── /api/ai/predictions ───────────────────────────────────────────────
        elif path == "/api/ai/predictions":
            cache = app.get_cache()
            _json_response(self, {
                "count":       len(cache.get("predictions", [])),
                "predictions": cache.get("predictions", []),
                "predictor_stats": app.predictor.stats(),
            })

        # ── /api/ping ─────────────────────────────────────────────────────────
        elif path == "/api/ping":
            cache = app.get_cache()
            _json_response(self, {
                "count": len(cache.get("ping", [])),
                "hosts": cache.get("ping", []),
            })

        # ── /api/stats ────────────────────────────────────────────────────────
        elif path == "/api/stats":
            cache   = app.get_cache()
            uptime  = round(time.time() - app.start_time)
            _json_response(self, {
                "system": {
                    "uptime_s":   uptime,
                    "cycle":      app.collection_cycle,
                    "last_cycle_ms": cache.get("elapsed_ms", 0),
                },
                "database":   app.db.stats(),
                "alerts":     app.alerts.stats(),
                "ai": {
                    "anomaly_trained":    app.anomaly.is_trained,
                    "anomaly_samples":    app.anomaly.dataset_size,
                    "predictor_trained":  app.predictor.is_trained,
                    "predictor_cv_f1":   app.predictor.stats()["cv_f1_score"],
                },
            })

        # ── WebSocket upgrade ─────────────────────────────────────────────────
        elif path == "/ws/live":
            self._handle_websocket()

        else:
            _error(self, f"Endpoint não encontrado: {path}", 404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path   = parsed.path.rstrip("/")
        app    = self.__class__.app

        # ── /api/resolve/{device}/{alert_type} ───────────────────────────────
        if path.startswith("/api/resolve/"):
            parts = path.split("/api/resolve/")[1].split("/", 1)
            if len(parts) != 2:
                _error(self, "Use: /api/resolve/{device}/{alert_type}")
                return
            device, atype = parts
            app.alerts.resolve(device, atype)
            _json_response(self, {
                "resolved": True,
                "device":   device,
                "type":     atype,
            })
        else:
            _error(self, f"Endpoint não encontrado: {path}", 404)

    # ── WebSocket minimal ─────────────────────────────────────────────────────

    def _handle_websocket(self):
        """
        Handshake WebSocket (RFC 6455) + loop de envio.
        Envia snapshot a cada 5s ou quando broadcast é chamado.
        """
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key:
            self.send_error(400, "Not a WebSocket request")
            return

        # Handshake
        accept = base64.b64encode(
            hashlib.sha1(
                (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
            ).digest()
        ).decode()

        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()

        self.__class__.app._ws_clients.append(self)
        log.info(f"WebSocket conectado: {self.address_string()}")

        # Envia snapshot inicial imediatamente
        cache = self.__class__.app.get_cache()
        if cache:
            try:
                self.send_ws_frame(
                    json.dumps({"type": "snapshot", "data": cache},
                               default=str).encode("utf-8")
                )
            except Exception:
                pass

        # Loop de keep-alive (ping a cada 10s)
        try:
            self.connection.settimeout(30)
            while True:
                try:
                    data = self.connection.recv(1024)
                    if not data:
                        break
                    # Ping frame → Pong
                    if data[0] & 0x0F == 0x09:
                        self.send_ws_frame(b"", opcode=0x0A)
                except socket.timeout:
                    # Envia ping para manter conexão viva
                    self.send_ws_frame(b"", opcode=0x09)
                except Exception:
                    break
        finally:
            try:
                self.__class__.app._ws_clients.remove(self)
            except ValueError:
                pass
            log.info(f"WebSocket desconectado: {self.address_string()}")

    def send_ws_frame(self, data: bytes, opcode: int = 0x01):
        """Envia frame WebSocket (texto ou ping/pong)."""
        length = len(data)
        header = bytes([0x80 | opcode])
        if length < 126:
            header += bytes([length])
        elif length < 65536:
            header += bytes([126]) + struct.pack(">H", length)
        else:
            header += bytes([127]) + struct.pack(">Q", length)
        self.wfile.write(header + data)
        self.wfile.flush()


# ── Servidor e loop principal ─────────────────────────────────────────────────

class NOCServer:
    """
    Servidor HTTP/WebSocket com loop de coleta em background.

    Uso:
        server = NOCServer(host='0.0.0.0', port=8000, offline_mode=True)
        server.start()           # inicia em thread background
        server.run_one_cycle()   # executa um ciclo de coleta manual
        server.stop()
    """

    def __init__(self, host: str = "0.0.0.0", port: int = 8000,
                 offline_mode: bool = True, dry_run: bool = True,
                 collection_interval: int = 30):
        self._host     = host
        self._port     = port
        self._interval = collection_interval
        self._running  = False

        self.state = AppState(offline_mode=offline_mode, dry_run=dry_run)

        # Injeta estado no handler
        NOCHandler.app = self.state

        self._httpd = HTTPServer((host, port), NOCHandler)
        self._server_thread:     Optional[threading.Thread] = None
        self._collection_thread: Optional[threading.Thread] = None

    def start(self):
        """Inicia servidor HTTP e loop de coleta em threads background."""
        self.state.alerts.start()
        self._running = True

        # Thread do servidor HTTP
        self._server_thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="noc-http", daemon=True
        )
        self._server_thread.start()

        # Thread do loop de coleta
        self._collection_thread = threading.Thread(
            target=self._collection_loop,
            name="noc-collector", daemon=True
        )
        self._collection_thread.start()

        log.info(f"NOC API em http://{self._host}:{self._port}")

    def _collection_loop(self):
        while self._running:
            try:
                self.state.run_collection_cycle()
            except Exception as exc:
                log.error(f"Erro no ciclo de coleta: {exc}")
            time.sleep(self._interval)

    def run_one_cycle(self) -> dict:
        """Executa um ciclo de coleta manualmente (útil para testes)."""
        return self.state.run_collection_cycle()

    def stop(self):
        self._running = False
        self._httpd.shutdown()
        self.state.close()
        log.info("NOCServer encerrado")


# ── Entrypoint ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import os
    from configs.settings import COLLECTION_INTERVAL

    offline = os.getenv("OFFLINE_MODE", "false").lower() == "true"
    dry_run = os.getenv("DRY_RUN",     "false").lower() == "true"
    port    = int(os.getenv("API_PORT", "8000"))

    log.info("=" * 55)
    log.info("  SISTEMA DE MONITORAMENTO INTELIGENTE DE INFRAESTRUTURA")
    log.info("=" * 55)

    server = NOCServer(
        host="0.0.0.0",
        port=port,
        offline_mode=offline,
        dry_run=dry_run,
        collection_interval=COLLECTION_INTERVAL,
    )
    server.start()

    try:
        import time as _time
        log.info(f"API rodando em http://0.0.0.0:{port} — Ctrl+C para parar")
        while True:
            _time.sleep(1)
    except KeyboardInterrupt:
        log.info("Encerrando...")
        server.stop()
