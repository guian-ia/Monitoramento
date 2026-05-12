"""
ai/anomaly_detection.py
=======================
Detecção de anomalias em métricas de rede usando Isolation Forest + LOF.

Pipeline:
  1. Coleta vetor de features por switch (temperatura, CPU, CRC, latência, PoE...)
  2. Normalização via StandardScaler
  3. Isolation Forest  → score de anomalia global
  4. Local Outlier Factor → score de anomalia local (comparação entre peers)
  5. Ensemble: score final = média ponderada (IF 60% + LOF 40%)
  6. Classificação: normal / suspeito / anomalia
  7. Explicação da anomalia (qual feature contribuiu mais)

Re-treinamento automático a cada N amostras novas.
Persistência do modelo em disco (pickle) para warmup rápido.
"""

from __future__ import annotations

import os
import json
import pickle
import threading
import numpy as np
import pandas as pd
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional
from pathlib import Path

from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from configs.logger import get_logger
from configs.settings import load_thresholds, BASE_DIR

log = get_logger("ai.anomaly")

MODEL_DIR    = BASE_DIR / "ai" / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

# ── Features usadas no modelo ─────────────────────────────────────────────────
FEATURES = [
    "cpu_pct",
    "mem_pct",
    "temperature_c",
    "poe_utilization_pct",
    "num_clients",
    "rx_mbps",
    "tx_mbps",
    "port_error_rate",
    "poe_power_variance",
    "uptime_hours",
]

# ── Modelos de dados ───────────────────────────────────────────────────────────

@dataclass
class AnomalyResult:
    timestamp: str
    device_name: str
    if_score: float        # Isolation Forest score  (-1 a 1, menor = mais anômalo)
    lof_score: float       # LOF score               (maior = mais anômalo)
    ensemble_score: float  # 0–100, maior = mais anômalo
    label: str             # "normal" | "suspeito" | "anomalia"
    top_features: list[dict]   # [{"feature": ..., "z_score": ..., "value": ...}]
    alerts: list[str]
    model_version: str

    def to_dict(self) -> dict:
        return asdict(self)


# ── Extrator de features ──────────────────────────────────────────────────────

class FeatureExtractor:
    """Converte métricas brutas em vetor de features normalizado."""

    @staticmethod
    def from_switch_metrics(sw, snmp=None) -> dict:
        """
        sw   = SwitchMetrics  (UniFi)
        snmp = SNMPSwitchMetrics (opcional, enriquece features)
        """
        rx_mbps = sw.rx_bytes_total / 1_000_000 / max(sw.uptime_seconds, 1)
        tx_mbps = sw.tx_bytes_total / 1_000_000 / max(sw.uptime_seconds, 1)

        # Taxa de erros por porta ativa
        active_ports  = [p for p in sw.ports if p.up]
        total_errors  = sum(p.rx_errors + p.tx_errors for p in active_ports)
        error_rate    = total_errors / max(len(active_ports), 1)

        # Variância de consumo PoE (indica instabilidade)
        poe_values = [p.poe_power_w for p in sw.ports if p.poe_enabled]
        poe_var    = float(np.var(poe_values)) if len(poe_values) > 1 else 0.0

        poe_pct = sw.poe_total_w / max(sw.poe_budget_w, 1) * 100

        features = {
            "cpu_pct":            sw.cpu_pct,
            "mem_pct":            sw.mem_pct,
            "temperature_c":      sw.temperature_c,
            "poe_utilization_pct": round(poe_pct, 2),
            "num_clients":        float(sw.num_clients),
            "rx_mbps":            round(rx_mbps, 4),
            "tx_mbps":            round(tx_mbps, 4),
            "port_error_rate":    round(error_rate, 4),
            "poe_power_variance": round(poe_var, 4),
            "uptime_hours":       round(sw.uptime_seconds / 3600, 2),
        }

        # Enriquece com SNMP se disponível
        if snmp:
            crc_total = sum(p.crc_errors_per_min for p in snmp.ports)
            features["port_error_rate"] = max(
                features["port_error_rate"], crc_total / max(len(snmp.ports), 1)
            )

        return features

    @staticmethod
    def to_array(features: dict) -> np.ndarray:
        return np.array([features.get(f, 0.0) for f in FEATURES], dtype=np.float64)


# ── Dataset rolante ───────────────────────────────────────────────────────────

class RollingDataset:
    """
    Mantém janela deslizante de amostras para treinamento incremental.
    Thread-safe.
    """

    def __init__(self, maxlen: int = 5000):
        self._data: list[np.ndarray] = []
        self._maxlen = maxlen
        self._lock   = threading.Lock()

    def add(self, vector: np.ndarray):
        with self._lock:
            self._data.append(vector)
            if len(self._data) > self._maxlen:
                self._data.pop(0)

    def get_matrix(self) -> np.ndarray:
        with self._lock:
            return np.vstack(self._data) if self._data else np.empty((0, len(FEATURES)))

    def __len__(self):
        with self._lock:
            return len(self._data)


# ── Detector principal ────────────────────────────────────────────────────────

class AnomalyDetector:
    """
    Detector de anomalias ensemble (Isolation Forest + LOF).

    Uso:
        detector = AnomalyDetector()
        detector.add_sample(switch_metrics)        # alimenta dataset
        detector.train()                           # treina com amostras acumuladas
        result = detector.score(switch_metrics)    # pontua uma amostra
    """

    MODEL_VERSION = "1.0.0"

    def __init__(self, contamination: float = 0.02, min_samples: int = 50):
        thresh = load_thresholds()
        self._contamination  = thresh["ai"].get("anomaly_contamination", contamination)
        self._min_samples    = thresh["ai"].get("min_training_samples", min_samples)
        self._dataset        = RollingDataset(maxlen=5000)
        self._scaler         = StandardScaler()
        self._if_model: Optional[IsolationForest] = None
        self._lof_model: Optional[LocalOutlierFactor] = None
        self._trained        = False
        self._train_count    = 0
        self._retrain_every  = 200    # re-treina a cada N novas amostras
        self._lock           = threading.Lock()
        self._extractor      = FeatureExtractor()

        # Tenta carregar modelo pré-treinado do disco
        self._load_model()

    # ── Persistência ─────────────────────────────────────────────────────────

    def _model_path(self) -> Path:
        return MODEL_DIR / "anomaly_detector.pkl"

    def _save_model(self):
        try:
            payload = {
                "scaler":    self._scaler,
                "if_model":  self._if_model,
                "version":   self.MODEL_VERSION,
                "trained_on": len(self._dataset),
            }
            with open(self._model_path(), "wb") as f:
                pickle.dump(payload, f)
            log.info(f"Modelo salvo — {self._model_path()}")
        except Exception as exc:
            log.warning(f"Não foi possível salvar modelo: {exc}")

    def _load_model(self):
        path = self._model_path()
        if not path.exists():
            return
        try:
            with open(path, "rb") as f:
                payload = pickle.load(f)
            self._scaler   = payload["scaler"]
            self._if_model = payload["if_model"]
            self._trained  = True
            log.info(f"Modelo carregado — v{payload.get('version')} "
                     f"({payload.get('trained_on')} amostras)")
        except Exception as exc:
            log.warning(f"Não foi possível carregar modelo: {exc}")

    # ── Treinamento ───────────────────────────────────────────────────────────

    def add_sample(self, sw, snmp=None):
        """Adiciona uma amostra ao dataset de treinamento."""
        features = FeatureExtractor.from_switch_metrics(sw, snmp)
        vector   = FeatureExtractor.to_array(features)
        self._dataset.add(vector)
        self._train_count += 1

        # Re-treina quando acumula amostras suficientes
        if (len(self._dataset) >= self._min_samples and
                self._train_count % self._retrain_every == 0):
            self.train()

    def train(self) -> bool:
        """Treina os modelos com as amostras acumuladas."""
        X = self._dataset.get_matrix()
        if len(X) < self._min_samples:
            log.warning(f"Amostras insuficientes: {len(X)} < {self._min_samples}")
            return False

        with self._lock:
            try:
                # Normalização
                X_scaled = self._scaler.fit_transform(X)

                # Isolation Forest
                self._if_model = IsolationForest(
                    contamination=self._contamination,
                    n_estimators=100,
                    max_samples="auto",
                    random_state=42,
                    n_jobs=-1,
                )
                self._if_model.fit(X_scaled)

                # LOF treinado aqui para uso no score
                self._lof_model = LocalOutlierFactor(
                    n_neighbors=min(20, len(X) - 1),
                    contamination=self._contamination,
                    novelty=True,
                )
                self._lof_model.fit(X_scaled)

                self._trained = True
                log.info(f"Modelos treinados — {len(X)} amostras  "
                         f"contamination={self._contamination}")
                self._save_model()
                return True

            except Exception as exc:
                log.error(f"Erro no treinamento: {exc}")
                return False

    # ── Scoring ───────────────────────────────────────────────────────────────

    def _explain(self, vector: np.ndarray, scaled: np.ndarray) -> list[dict]:
        """Identifica as features mais anômalas por z-score."""
        mean  = self._scaler.mean_
        std   = np.sqrt(self._scaler.var_) + 1e-9
        z     = np.abs((vector - mean) / std)
        top   = np.argsort(z)[::-1][:3]
        return [
            {
                "feature": FEATURES[i],
                "value":   round(float(vector[i]), 3),
                "z_score": round(float(z[i]), 2),
            }
            for i in top
        ]

    def score(self, sw, snmp=None) -> AnomalyResult:
        """
        Pontua uma amostra.
        Retorna AnomalyResult com scores, label e explicação.
        """
        features  = FeatureExtractor.from_switch_metrics(sw, snmp)
        vector    = FeatureExtractor.to_array(features)
        thresh    = load_thresholds()

        # Sem modelo treinado — usa heurística baseada em thresholds
        if not self._trained:
            return self._heuristic_score(sw, features, thresh)

        with self._lock:
            try:
                v_2d   = vector.reshape(1, -1)
                scaled = self._scaler.transform(v_2d)

                # IF score: predict_proba não disponível; usa decision_function
                # Valores negativos = mais anômalo, positivos = normal
                if_raw = float(self._if_model.decision_function(scaled)[0])
                # Normaliza para 0–100 (100 = mais anômalo)
                # Isolation Forest retorna valores geralmente em [-0.5, 0.5]
                if_score_norm = max(0.0, min(100.0, (-if_raw + 0.5) * 100))

                # LOF score
                lof_raw  = float(self._lof_model.decision_function(scaled)[0])
                lof_score_norm = max(0.0, min(100.0, (-lof_raw + 0.5) * 100))

                # Ensemble ponderado
                ensemble = 0.6 * if_score_norm + 0.4 * lof_score_norm

                # Label
                t_anom  = thresh["ai"]["failure_risk_critical"]
                t_susp  = thresh["ai"]["failure_risk_warning"]
                if ensemble >= t_anom:
                    label = "anomalia"
                elif ensemble >= t_susp:
                    label = "suspeito"
                else:
                    label = "normal"

                top_feats = self._explain(vector, scaled[0])
                alerts    = self._build_alerts(sw, features, ensemble, label, thresh)

                return AnomalyResult(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    device_name=sw.device_name,
                    if_score=round(if_score_norm, 2),
                    lof_score=round(lof_score_norm, 2),
                    ensemble_score=round(ensemble, 2),
                    label=label,
                    top_features=top_feats,
                    alerts=alerts,
                    model_version=self.MODEL_VERSION,
                )
            except Exception as exc:
                log.error(f"Erro no scoring {sw.device_name}: {exc}")
                return self._heuristic_score(sw, features, thresh)

    def _heuristic_score(self, sw, features: dict, thresh: dict) -> AnomalyResult:
        """Fallback baseado em thresholds quando modelo não está treinado."""
        score  = 0.0
        alerts = []

        checks = [
            ("temperature_c", thresh["temperature"]["critical"],  30, "CRITICAL: Temperatura"),
            ("temperature_c", thresh["temperature"]["warning"],   15, "WARNING: Temperatura"),
            ("cpu_pct",       thresh["cpu"]["critical"],          20, "CRITICAL: CPU"),
            ("cpu_pct",       thresh["cpu"]["warning"],           10, "WARNING: CPU"),
            ("poe_utilization_pct", thresh["poe"]["critical_pct"],20, "CRITICAL: PoE"),
            ("port_error_rate",     thresh["crc_errors_per_min"]["warning"] / 60, 15, "WARNING: CRC"),
        ]

        for feature, limit, weight, msg in checks:
            val = features.get(feature, 0)
            if val >= limit:
                score += weight
                alerts.append(f"{msg} {feature}={val:.1f} (limite={limit})")

        score = min(score, 100.0)
        label = ("anomalia" if score >= thresh["ai"]["failure_risk_critical"]
                 else "suspeito" if score >= thresh["ai"]["failure_risk_warning"]
                 else "normal")

        top = sorted(features.items(), key=lambda x: x[1], reverse=True)[:3]
        top_feats = [{"feature": k, "value": round(v, 3), "z_score": 0.0}
                     for k, v in top]

        return AnomalyResult(
            timestamp=datetime.now(timezone.utc).isoformat(),
            device_name=sw.device_name,
            if_score=score,
            lof_score=0.0,
            ensemble_score=round(score, 2),
            label=label,
            top_features=top_feats,
            alerts=alerts,
            model_version="heuristic",
        )

    @staticmethod
    def _build_alerts(sw, features: dict, score: float,
                      label: str, thresh: dict) -> list[str]:
        alerts = []
        if sw.temperature_c >= thresh["temperature"]["critical"]:
            alerts.append(f"CRITICAL: Temperatura {sw.temperature_c}°C "
                          f"(limite {thresh['temperature']['critical']}°C)")
        elif sw.temperature_c >= thresh["temperature"]["warning"]:
            alerts.append(f"WARNING: Temperatura {sw.temperature_c}°C")
        if label in ("anomalia", "suspeito"):
            alerts.append(f"IA [{label.upper()}]: score={score:.1f}/100 em {sw.device_name}")
        return alerts

    @property
    def is_trained(self) -> bool:
        return self._trained

    @property
    def dataset_size(self) -> int:
        return len(self._dataset)
