#!/bin/sh
set -eu
DIR="${OTONO_TLS_DIR:-/etc/otono/agent-tls}"
HOST="$(hostname -f 2>/dev/null || hostname)"
mkdir -p "$DIR"
chmod 700 "$DIR"
cd "$DIR"
if [ ! -f ca.crt ]; then
  openssl genrsa -out ca.key 4096 >/dev/null 2>&1
  openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -subj "/CN=Otono Agent CA" -out ca.crt
fi
cat > server.ext <<EOF
subjectAltName=DNS:localhost,DNS:$HOST,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF
openssl genrsa -out server.key 3072 >/dev/null 2>&1
openssl req -new -key server.key -subj "/CN=otono-agent" -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 825 -sha256 -extfile server.ext
cat > client.ext <<EOF
extendedKeyUsage=clientAuth
EOF
openssl genrsa -out client.key 3072 >/dev/null 2>&1
openssl req -new -key client.key -subj "/CN=otonod" -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 825 -sha256 -extfile client.ext
rm -f server.csr client.csr server.ext client.ext
chmod 600 ca.key server.key
chmod 640 client.key
chmod 644 ca.crt server.crt client.crt
chown root:otono ca.crt server.crt client.crt client.key
chown root:otono "$DIR"
chmod 750 "$DIR"
chmod 750 /etc/otono
echo "CA:     $DIR/ca.crt"
echo "server: $DIR/server.crt"
echo "client: $DIR/client.crt"
