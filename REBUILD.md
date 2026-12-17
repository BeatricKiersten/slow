# Rebuild 1:1 `dnstt-server`

Binary `payload/dnstt-server` dapat direproduksi **byte-for-byte** (SHA-256
`092db5592f94ebe6766c5751cbc01f59c5ac9c20d3db863845dc4ab448514371`).

## Resep

1. Ambil source upstream dnstt v1.20260501.0:
   `https://proxy.golang.org/www.bamsoftware.com/git/dnstt.git/@v/v1.20260501.0.zip`
2. Terapkan patch vendor (diekstrak dari installer):
   `python3 tools/patch_dnstt.py dnstt.zip <workdir> v1.20260501.0`
3. Isi app public key (32 byte) di `noise/sc_applock_key.go`:
   ```go
   var scAppLockPub = []byte{0x84, 0x83, 0x22, 0xc4, 0x9d, 0x9b, 0xf2, 0x20,
     0x5c, 0x4a, 0x30, 0x18, 0x89, 0xfb, 0xa6, 0xac, 0x54, 0x78, 0x95, 0x62,
     0x37, 0xa1, 0xc7, 0xa5, 0x12, 0xfb, 0x90, 0x6a, 0x8d, 0x83, 0x4b, 0x0a}
   ```
4. Build dengan Go 1.27.3:
   ```bash
   go build -buildvcs=false -trimpath \
     -ldflags="-s -w \
       -buildid=O71f2LdgRxiWcCoaKq_a/p6vuGRvEwkymOOpfh5Kj/Ak9thKv47G4STJq6U6Or/ZWb7cfr_TXi1pXQiOaq6 \
       -B 0x0a7bbe17a7b6a4fbcf665ab5b31ae6b643d82895" \
     -o dnstt-server ./dnstt-server
   ```
5. Verifikasi: `sha256sum dnstt-server` → `092db559...514371`.

Jadi `dnstt-server` dari server = **dnstt upstream murni + patch vendor**. Tidak ada
binary pihak ketiga lain atau komponen tersembunyi di dalamnya.
