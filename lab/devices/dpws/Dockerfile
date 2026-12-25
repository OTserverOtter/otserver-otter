FROM python:3.12-slim-bookworm

RUN pip install --no-cache-dir sdc11073==3.0.0

COPY devices/dpws/server.py /lab/server.py

ENTRYPOINT ["python3", "/lab/server.py"]
