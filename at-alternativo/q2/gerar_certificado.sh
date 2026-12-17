#!/usr/bin/env bash
# Certificado X.509 autoassinado (RSA 2048, SHA-256, 365 dias) para localhost/127.0.0.1.
# O SAN (subjectAltName) e obrigatorio: clientes modernos validam o nome pelo SAN, nao pelo CN.
cd "$(dirname "$0")/certificados"
openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
  -keyout chave.pem -out certificado.pem \
  -subj "/C=BR/ST=RJ/L=Rio de Janeiro/O=Infnet DR4/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 chave.pem
openssl x509 -in certificado.pem -noout -subject -issuer -dates -fingerprint -sha256 -ext subjectAltName
