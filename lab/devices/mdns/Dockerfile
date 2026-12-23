FROM python:3.12-slim-bookworm

RUN pip install --no-cache-dir zeroconf==0.136.2

COPY devices/mdns/server.py /lab/server.py

ENTRYPOINT ["python3", "/lab/server.py"]
