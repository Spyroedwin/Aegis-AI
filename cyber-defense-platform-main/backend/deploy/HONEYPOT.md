# OpenCanary lab deployment (isolated VM only)

1. On a dedicated VM that sits on the lab network (never on a production segment):
   `pip install opencanary scapy` then copy `deploy/opencanary.conf` to `/etc/opencanaryd/opencanary.conf`
   and run `opencanaryd --start`. Ports <1024 need root (or `setcap cap_net_bind_service`).
2. Move the real SSH service off port 22 on that VM.
3. Backend `.env`: `HONEYPOT_TOKEN=<long random>`; optionally `HONEYPOT_REDIRECT_TO=<vm-ip>:22` and
   `AEGIS_ENFORCE=true` to let an approved `honeypot_redirect` DNAT an attacker to it.
4. On the honeypot VM: `AEGIS_BASE=http://<api-host>:8000 HONEYPOT_TOKEN=... python opencanary_bridge.py`.
5. Any honeypot hit becomes a `honeypot` alert (severity high/critical, confidence 0.95) and goes through the decision engine.
