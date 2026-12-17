# slow

Audit & reverse engineering SC 1FORCR NEXUS (installer VPN, SlowDNS/dnstt, Xray VLESS/VMess/Trojan).

Lihat [`REPORT.md`](REPORT.md) untuk laporan lengkap.

## Isi

- `setup-autoscript-compat.sh`, `setup-summary-api.sh` - payload asli dari server (hash terverifikasi)
- `payload/` - binary dnstt amd64/arm64 + slowdns (packed)
- `extracted/` - 111 komponen embedded hasil ekstraksi (`INDEX.tsv` = peta baris asal)
- `upstream/` - source dnstt original v1.20260501.0
- `re/` - slowdns unpacked + strings, dan source fork hasil rekonstruksi (`dnstt-build/`)
- `tools/patch_dnstt.py` - patch vendor yang diekstrak dari installer
- `extract_embedded.py` - tool ekstraksi heredoc

## Reproduksi

```bash
sha256sum setup-autoscript-compat.sh   # c9d396c6...
python3 extract_embedded.py setup-autoscript-compat.sh extracted
python3 tools/patch_dnstt.py re/dnstt-build/dnstt.zip re/dnstt-build v1.20260501.0
```
