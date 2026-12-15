# Setup

Needs Python 3.11 or 3.12, Docker with Compose, and about 8 GB of RAM. The full `requirements.txt` includes PyTorch and takes several GB of disk.

## 1. Configure

```sh
git clone https://github.com/Ashin-06/PhantomFlow.git
cd PhantomFlow
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
```

In `.env`, set:

- `PG_PASSWORD`, `REDIS_PASSWORD` and `GRAFANA_ADMIN_PASSWORD` to your own values
- `JWT_SECRET` to the output of `python -c "import secrets; print(secrets.token_urlsafe(48))"`
- for a local trial only: `ENV=dev` and `ALLOW_DEV_LOGIN=true`

## 2. Start the services

```sh
docker compose --env-file .env -f docker/docker-compose.yml up -d
```

This starts PostgreSQL on 127.0.0.1:5433, Redis on 6379, Kafka on 9092, Prometheus on 9090 and Grafana on 3001. PostgreSQL creates the tables on its first start only. The password is also fixed then: to change it later, change it in PostgreSQL too.

Load the schema yourself if the database already existed:

```sh
psql -h localhost -p 5433 -U phantom -d phantomflow -f pipeline/schema.sql
```

## 3. Start PhantomFlow

In two terminals:

```sh
python -m pipeline.orchestrator
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

Wait for `Kafka consumer connected`, then open <http://127.0.0.1:8000/dashboard/index.html>. With the development login, any user name and the password `dev` sign you in as an analyst.

## 4. Send it traffic

Try it offline first, with a synthetic capture:

```sh
python -m lab.sample_pcap sample.pcap
python -m capture.pcap_fallback --pcap sample.pcap
```

Within about a minute the dashboard shows a beacon (10.0.0.66), a DNS tunnel (10.0.0.77), an upload (10.0.0.88) and a port scan (10.0.0.99). It also shows C2 alerts for the ordinary browsing of 10.0.0.20: those are false positives of the C2 model.

To capture live traffic, only on a network you are allowed to monitor:

```sh
python -m capture.pcap_fallback --interface eth0
```

This needs root, or Npcap on Windows. `python start_all.py` starts the API, the pipeline and live capture on all interfaces together.

## Sign-in and roles

Without the development login, users sign in through Active Directory (`AD_SERVER_URL`, `AD_BASE_DN`). The groups decide the role:

| Role | Can do |
|---|---|
| analyst | read, triage, queue actions, manage suppression rules |
| tier3 | also approve and undo response actions |
| admin | also start training and reset the data |

## Other settings

| Variable | Meaning |
|---|---|
| `RESPONSE_PROVIDER`, `RESPONSE_ALLOWLIST`, `RESPONSE_BLOCK_TTL_S` | blocking, see [active-response.md](active-response.md) |
| `SIEM_HOST`, `SIEM_PORT` | where alerts go as CEF over UDP syslog (default 127.0.0.1:514) |
| `LEARNING_MODE=true` | only learn per-host baselines, raise no alerts |
| `SECRETS_PROVIDER` | `env`, `aws` or `vault` |
| `ALLOWED_ORIGINS` | web origins allowed to call the API |

## Before exposing it

Put the API behind TLS, keep `ENV=production` and `ALLOW_DEV_LOGIN=false`, and keep PostgreSQL, Redis and Kafka off the network: the pipeline trusts every message in the Kafka topic to be a real flow.

`docker/docker-compose.prod.yml` is a sketch of a replicated setup. It does not start as it is: ZooKeeper, configuration files and secrets are missing.
