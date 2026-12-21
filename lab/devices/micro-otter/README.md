# Independent Micro-Otter lab endpoint

This fixture is not the Rust Micro-Otter implementation. Python's HTTP server and
OpenSSL serve fixed inventory-v1 data on TCP 7984. The pinned image generates a fresh
ML-DSA-65 key and self-signed certificate inside the container at startup, under a
nonroot user. The OpenSSL configuration restricts TLS to version 1.3, the
X25519MLKEM768 group, and the two Micro-Otter cipher suites. No port needs to be
published.

The verifier requires an OpenSSL 3.5-or-newer `openssl` executable in the scanner
test container. Its independent `s_client` fetch asserts the negotiated protocol,
group, peer signature, and exact JSON. It computes the SHA-256 pin from the
certificate received on the isolated lab network, then runs the scanner with that
pin and with a deliberately different pin. This is trust on first use for a
disposable isolated test network, not an authenticated bootstrap suitable for a
real deployment. The scanner validates the inventory against the canonical schema.

The fixture implements only the unauthenticated root and inventory GETs needed by
these tests. It does not test password or mutual-TLS authentication.
