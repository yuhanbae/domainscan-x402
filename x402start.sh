#!/bin/bash
# domainscan-x402 supervisor (absolute paths only — pkill -f must match)
mkdir -p /data/home/x402svc
cat > /data/home/x402svc/x402start.sh <<'SMEOF'
#!/bin/bash
while :; do
  env X402_PAYTO=0xd36aAbDD5E4b306A6C363454F27E343B57c23C02 PRICE_USD=0.05 \
    /data/home/x402svc/venv/bin/python /data/home/x402svc/svc.py >> /data/home/x402svc/svc.log 2>&1
  echo "[supervise] exited, restart in 10s" >> /data/home/x402svc/svc.log
  sleep 10
done
SMEOF
chmod +x /data/home/x402svc/x402start.sh
pkill -f "x402svc/svc.py" 2>/dev/null
pkill -f "python svc.py" 2>/dev/null
pkill -f "x402start.sh" 2>/dev/null
sleep 3
setsid nohup /data/home/x402svc/x402start.sh >/dev/null 2>&1 < /dev/null &
sleep 16
ps -eo pid,args | grep -E "x402svc/svc.py|x402start.sh" | grep -v grep | head -4
MARK=$(wc -l < /data/home/x402svc/svc.log)
echo "=== 402 test ==="
curl -s -m 30 -X POST http://127.0.0.1:8000/scan -H "Content-Type: application/json" -d '{"domain":"example.com"}' -D /tmp/h.txt -o /tmp/b.json -w "[%{http_code}]\n"
grep -i "^HTTP" /tmp/h.txt
echo "--- payment-required header (decoded):"
grep -i payment-required /tmp/h.txt | cut -d: -f2 | tr -d ' \r' | base64 -d 2>/dev/null | head -c 600; echo
echo "--- free preview body:"; head -c 300 /tmp/b.json; echo
echo "=== fresh log:"; tail -n +$((MARK+1)) /data/home/x402svc/svc.log | tail -6