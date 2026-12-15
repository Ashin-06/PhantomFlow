# Troubleshooting

| What you see | Cause and fix |
|---|---|
| `set REDIS_PASSWORD in .env` from Compose | Pass the file: `docker compose --env-file .env -f docker/docker-compose.yml up -d` |
| `password authentication failed` | PostgreSQL keeps the password of its first start. Put the old one in `.env`, or change it in PostgreSQL. |
| Sign-in returns 503 | `JWT_SECRET` is missing, an example value, or shorter than 32 characters. |
| Sign-in with `dev` returns 401 | It needs both `ENV=dev` and `ALLOW_DEV_LOGIN=true`. Restart the API after changing `.env`. |
| Dashboard says services are unavailable | `curl http://127.0.0.1:8000/ready` names the one that is down. If PostgreSQL was down when the API started, restart the API. |
| No alerts from the sample capture | Start the pipeline before sending it: the consumer reads new messages only. Look for `Kafka consumer connected`. |
| `ML ensemble unavailable` in the pipeline log | A package from `requirements.txt` is missing, or scikit-learn is not the pinned version. Only the rules run until it is fixed. |
| Alerts missing for known traffic | Look for a suppression rule, and in Hunt, which also shows suppressed alerts. Check `LEARNING_MODE`. |
| Capture starts but sees nothing | Give `--interface`. On Windows install Npcap; on Linux run as root. |
| Approving returns 501 | Enforcement is off, or the action is not an IP block. See [active-response.md](active-response.md). |
| Reset returns 409 | A block is active. Undo it first, or wait until it ends. |
