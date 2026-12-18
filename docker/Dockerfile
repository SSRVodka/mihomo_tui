FROM docker.io/metacubex/mihomo:Alpha
RUN apk add --no-cache python3 py3-yaml py3-requests
ENTRYPOINT ["python3", "-B", "/app/sub_manager.py", "--config-dir", "/config", "--init"]
