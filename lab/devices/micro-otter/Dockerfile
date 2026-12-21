FROM python:3.14.2-slim-trixie@sha256:1a3c6dbfd2173971abba880c3cc2ec4643690901f6ad6742d0827bae6cefc925

RUN useradd --create-home --uid 10001 fixture
COPY devices/micro-otter/server.py devices/micro-otter/openssl.cnf /fixture/
USER fixture
WORKDIR /home/fixture
ENV OPENSSL_CONF=/fixture/openssl.cnf
CMD ["python3", "/fixture/server.py"]
