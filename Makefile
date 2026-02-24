# Configure these for your environment
PROXY_IP   ?= 127.0.0.1
PROXY_HOST ?= $(PROXY_IP)

.PHONY: help install run deploy logs status health metrics

help:
	@echo "Available targets:"
	@echo "  install  - Install dependencies with uv"
	@echo "  run      - Run the proxy locally with debug logging"
	@echo "  deploy   - Deploy via Ansible playbook"
	@echo "  logs     - Tail service logs from remote host"
	@echo "  status   - Show systemd service status on remote host"
	@echo "  health   - Check /health endpoint"
	@echo "  metrics  - Check /metrics endpoint"

install:
	uv sync

run:
	uv run uvicorn anthropic_proxy.main:app \
		--host 127.0.0.1 \
		--port 8443 \
		--ssl-keyfile server.key \
		--ssl-certfile server.crt \
		--log-level debug

deploy:
	cd deploy/ansible && ansible-playbook -i inventory.ini playbook.yml

logs:
	ssh $(PROXY_HOST) journalctl -u anthropic-proxy -f

status:
	ssh $(PROXY_HOST) systemctl status anthropic-proxy

health:
	curl -sk https://$(PROXY_IP):8443/health | python3 -m json.tool

metrics:
	curl -sk https://$(PROXY_IP):8443/metrics | python3 -m json.tool
