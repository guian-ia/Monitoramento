# 🖥️ Monitoramento Inteligente de Redes — NOC

Sistema de monitoramento de infraestrutura de rede com coleta via SNMP/UniFi, detecção de anomalias por IA, alertas via Telegram e dashboard em tempo real.

---

## Arquitetura

```
monitoramento-inteligente/
├── ai/                  # Detecção de anomalias e predição de falhas (sklearn, XGBoost, Prophet)
├── alerts/              # Alertas via Telegram e e-mail
├── collectors/          # Coleta de métricas (SNMP, UniFi API, ping)
├── configs/             # Configurações centralizadas, devices.yaml, thresholds.yaml
├── dashboard/           # API REST + WebSocket em tempo real (FastAPI)
├── database/            # Cliente InfluxDB 2.x
├── security/            # Autenticação JWT, RBAC, TLS e auditoria
├── tests/               # Testes automatizados
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

### Stack

| Camada | Tecnologia |
|---|---|
| Coleta | SNMP, UniFi API, ICMP ping |
| Banco de métricas | InfluxDB 2.7 |
| Logs e eventos | Elasticsearch 8 + Kibana |
| Dashboard visual | Grafana 10 |
| API / WebSocket | FastAPI + Uvicorn |
| IA / ML | scikit-learn, XGBoost, Prophet, TensorFlow |
| Alertas | python-telegram-bot, SMTP |

---

## Pré-requisitos

- Docker >= 24 e Docker Compose >= 2.20
- Python 3.11+ (apenas para desenvolvimento local)
- Acesso à rede dos dispositivos monitorados

---

## Instalação rápida

### 1. Clone o repositório

```bash
git clone https://github.com/seu-usuario/monitoramento-inteligente.git
cd monitoramento-inteligente
```

### 2. Configure as variáveis de ambiente

```bash
cp configs/.env.example .env
```

Edite o `.env` com suas credenciais reais:

```bash
# Exemplo mínimo
UNIFI_HOST=192.168.1.10
UNIFI_PASS=sua_senha
INFLUX_TOKEN=seu_token_seguro
TELEGRAM_BOT_TOKEN=seu_token_bot
TELEGRAM_CHAT_ID=seu_chat_id
```

> ⚠️ **Nunca commite o arquivo `.env`.** Ele já está no `.gitignore`.

### 3. Suba os serviços

```bash
docker compose up -d
```

Aguarde todos os serviços ficarem saudáveis (cerca de 60 s na primeira vez):

```bash
docker compose ps
```

### 4. Acesse os painéis

| Serviço | URL | Credencial padrão |
|---|---|---|
| NOC API | http://localhost:8000/docs | — |
| Grafana | http://localhost:3000 | admin / admin123 |
| InfluxDB | http://localhost:8086 | admin / admin123456 |
| Kibana | http://localhost:5601 | — |

---

## Configuração de dispositivos

Edite `configs/devices.yaml` para adicionar seus switches e alvos de ping:

```yaml
switches:
  - name: "SW-CORE-01"
    ip: "192.168.1.101"
    snmp_community: "public"
    snmp_version: 2
    role: "core"
    location: "Rack-A1"

ping_targets:
  - host: "8.8.8.8"
    name: "Google DNS"
    critical: true
```

Ajuste os limites de alerta em `configs/thresholds.yaml`:

```yaml
cpu:
  warning: 70
  critical: 90
latency_ms:
  warning: 50
  critical: 150
```

---

## Variáveis de ambiente

| Variável | Descrição | Obrigatória |
|---|---|---|
| `UNIFI_HOST` | IP do UniFi Controller | Sim |
| `UNIFI_PASS` | Senha do controller | Sim |
| `INFLUX_TOKEN` | Token de autenticação do InfluxDB | Sim |
| `INFLUX_ORG` | Organização no InfluxDB | Não (padrão: `infra`) |
| `INFLUX_BUCKET` | Bucket no InfluxDB | Não (padrão: `network_metrics`) |
| `ELASTIC_URL` | URL do Elasticsearch | Não (padrão: `http://localhost:9200`) |
| `TELEGRAM_BOT_TOKEN` | Token do bot Telegram | Não |
| `TELEGRAM_CHAT_ID` | Chat ID para alertas | Não |
| `SMTP_HOST` | Servidor SMTP para e-mail | Não |
| `LOG_LEVEL` | Nível de log (`INFO`, `DEBUG`) | Não (padrão: `INFO`) |
| `COLLECTION_INTERVAL` | Intervalo de coleta em segundos | Não (padrão: `30`) |

---

## Desenvolvimento local

```bash
python -m venv .venv
source .venv/bin/activate        # Linux/macOS
.venv\Scripts\activate           # Windows

pip install -r requirements.txt
cp configs/.env.example .env     # configure o .env

# Rodar a API
python -m dashboard.realtime_api
```

---

## Testes

```bash
pytest tests/ -v
```

---

## Segurança

- Autenticação via JWT (access token 15 min + refresh token 7 dias com rotação)
- RBAC com perfis `admin`, `operator` e `viewer`
- Suporte a TLS mútuo (mTLS)
- Auditoria completa de ações (`security/audit.py`)
- Segredos sempre via variáveis de ambiente — nunca hardcoded

---

## Licença

MIT
