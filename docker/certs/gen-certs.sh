#!/usr/bin/env bash
# Demo PKI for the FEX docker-compose stack.
#
# Generates a local CA plus one server cert per TLS-terminating service,
# with SANs covering the real oden2 FQDNs (compose network aliases), the
# compose service names, and localhost — so every proxy_ssl_verify /
# proxy_ssl_name in the nginx configs keeps working unchanged, and the
# browser gets a warning-free cert once the CA is trusted.
#
# Output: certs/out/<service>/{server.crt,server.key,ca.crt}  (gitignored)
# Re-run with --force to regenerate everything.
set -euo pipefail

cd "$(dirname "$0")"
OUT=out

if [[ -f "$OUT/ca.crt" && "${1:-}" != "--force" ]]; then
    echo "CA already exists at $OUT/ca.crt — nothing to do (use --force to regenerate)."
    exit 0
fi

rm -rf "$OUT"
mkdir -p "$OUT"

echo "==> Generating demo CA"
openssl req -x509 -newkey rsa:4096 -nodes -days 3650 \
    -keyout "$OUT/ca.key" -out "$OUT/ca.crt" \
    -subj "/O=FEX Demo/CN=FEX Demo CA" 2>/dev/null

# gen_cert <service-dir> <SAN list>
gen_cert() {
    local svc="$1" sans="$2"
    local dir="$OUT/$svc"
    mkdir -p "$dir"
    echo "==> $svc"

    openssl req -newkey rsa:2048 -nodes \
        -keyout "$dir/server.key" -out "$dir/server.csr" \
        -subj "/O=FEX Demo/CN=$svc" 2>/dev/null

    # clientAuth too: frontends present these certs as proxy_ssl_certificate
    cat > "$dir/ext.cnf" <<EOF
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = $sans
EOF

    openssl x509 -req -days 3650 \
        -in "$dir/server.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
        -CAcreateserial -extfile "$dir/ext.cnf" \
        -out "$dir/server.crt" 2>/dev/null

    rm -f "$dir/server.csr" "$dir/ext.cnf"
    cp "$OUT/ca.crt" "$dir/ca.crt"
}

gen_cert apihub \
    "DNS:se01fz99fxa003.int.oden2.com,DNS:se01fz99fxa003,DNS:apihub-nginx,DNS:localhost,IP:127.0.0.1,IP:10.72.195.196"

gen_cert datamover \
    "DNS:fex-datamover.int.oden2.com,DNS:se01fz99fxd003.int.oden2.com,DNS:se01fz99fxd004.int.oden2.com,DNS:se01fz99fxd003,DNS:se01fz99fxd004,DNS:datamover-nginx,DNS:localhost,IP:127.0.0.1,IP:10.72.195.209,IP:10.72.195.207,IP:10.72.195.208"

gen_cert openldap \
    "DNS:openldap,DNS:se01fz99ad003.int.oden2.com,DNS:se01fz99ad003,DNS:localhost,IP:127.0.0.1"

gen_cert frontend-external \
    "DNS:se01fz99fxf003.int.oden2.com,DNS:se01fz99fxf003,DNS:frontend-external,DNS:localhost,IP:127.0.0.1"

gen_cert frontend-internal \
    "DNS:se01fz99fxm003.int.oden2.com,DNS:se01fz99fxm003,DNS:frontend-internal,DNS:localhost,IP:127.0.0.1"

echo
echo "Done. Certs in $PWD/$OUT/<service>/"
echo
echo "To stop browser warnings, trust the demo CA (macOS):"
echo "  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain $PWD/$OUT/ca.crt"
