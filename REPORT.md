# Audit & Reverse Engineering: SC 1FORCR NEXUS (`setup.sh` → `nexus-installer`)

Tanggal: 2026-12-17
Status: **tahap 1 selesai (inventaris + pemetaan + audit awal)**. Rewrite penuh menyusul per modul.

---

## 1. Rantai distribusi yang berhasil diunduh

`setup.sh` → `/i` → `setup-autoscript-compat.sh` → payload tambahan.

| File | SHA-256 | Verifikasi |
|------|---------|------------|
| `/i` (bootstrap) | (dinamis per IP) | - |
| `setup-autoscript-compat.sh` | `c9d396c6265a5c7ac3c65336be07c7f5093ec7265f03f84e6c7dc4a50eeac3ef` | **cocok** dengan pin di `/i` dan signed manifest |
| `setup-summary-api.sh` | `b7550a92cf23c11097cbbb204ef0fb20e6d178bcec802ddb55d933cbf8927e3c` | **cocok** dengan summary-manifest |
| `dnstt-server` (dari `.gz`) | `092db5592f94ebe6766c5751cbc01f59c5ac9c20d3db863845dc4ab448514371` | **cocok** dengan `DNSTT_PREBUILT_SHA256_AMD64` |
| `slowdns` (dari tar) | `4a455c89e219cc7d045beaf425f3870a023056bbe593aeb9be55f2f2948f98b7` | tidak ada pin; **UPX-packed** |

Manifest ditandatangani Ed25519, terikat ke IP ini (`bound_ip 34.90.83.144`, user id 7753003790), versi `V.1FSC.193`, ukuran 2.393.750 byte. Signature-nya bisa diverifikasi dengan public key yang di-embed (base64 di `/i`).

## 2. Kesimpulan awal (malware?)

Dari sampel yang diperiksa: **tidak ditemukan backdoor, C2 tersembunyi, shell reverse, atau pencurian kredensial** di script utama. Pola yang ada adalah installer komersial dengan:

- manajemen akun (SSH/WS, Xray VLESS/VMess/Trojan, SlowDNS, UDP),
- API panel lokal (Node.js) + bot Telegram opsional,
- **license enforcement** (IP + machine-id + key VPS) ke `autosc.1forcrkuota.com`,
- auto-update dari server yang sama.

Risiko utamanya bukan malware klasik, melainkan **kekuasaan penuh ke root**: installer berjalan sebagai root, dan server lisensi/update adalah trust anchor tunggal.

## 3. Arsitektur yang dipasang

- **SSH**: OpenSSH + Dropbear (port utama 109/143, multi-port), `sc-1forcr-tunnel-shell` (shell tunnel terbatas), badvpn-udpgw (7300/7200), `ssh-ws.js` (WebSocket SSH), squid/HTTP proxy.
- **Xray**: VMess, VLESS, Trojan via WebSocket (`/vmess`, `/vless`, `/trojan`), gRPC (`/vmess-grpc`, ...), XHTTP opsional (`/xhvless`), TLS via Nginx/HAProxy + Let's Encrypt (termasuk wildcard DNS-01 Cloudflare).
- **Payload shim** (Go): HTTPUpgrade `/upvmess` :10004, `/upvless` :10005, `/uptrojan` :10006.
- **SlowDNS/dnstt**: server dnstt yang di-patch (lihat §5), service UDP 53/5300.
- **UDP**: ZIVPN atau UDP Custom, DNAT range port.
- **API**: Node.js di `/usr/local/lib/sc-1forcr` (`api.js`, `seal.js`, `account-banner.js`, `ssh-ws.js`, `iplimit-checker.js`, `go/ssh_mux.go`), DB SQLite kompatibel `potato.db`, port 8789 (summary) dan API port internal.
- **Pendukung**: Nginx, HAProxy, cert-sync timer, DNS guard (`/etc/resolv.conf` ditulis ulang), capacity tuner, watchdog, auto-backup, auto-reboot, postboot health.
- **License**: `sc-1forcr-license-guard` (.service/.timer), verifier Ed25519.

## 4. Kontrol SSH

Fungsi kunci: `ensureTunnelShellAllowed`, `safeExec('useradd'...)`, `chpasswd`, `usermod -s /usr/sbin/nologin` untuk akun expired/lock, dan shell khusus tunnel.

- Akun dibuat dengan `useradd -m -d /home/<user> -s <shell>`, password via `chpasswd`.
- Akun expired dikunci: `passwd -l` / `usermod -L`.
- Shell dibatasi ke `SSH_TUNNEL_SHELL` untuk mencegah shell VPS; ada opsi blok port keluar untuk UID non-root.
- `authorized_keys`: tidak ditemukan penyuntikan kunci otomatis di script utama (hanya fingerprint yang dibaca untuk laporan).
- `/etc/ssh/sshd_config` dan Dropbear override dikelola installer (`MaxStartups`, `LoginGraceTime`, keepalive, idle timeout).

## 5. VLESS / VMess / Trojan

- Akun disimpan di `account_vmesses`, `account_vlesses`, `account_trojans` (plus `account_sshs`).
- Endpoint API: `/vps/vmessall`, `/vps/vlessall`, `/vps/trojanall`, `renew*`, `trial*`, edit UUID.
- Konfigurasi Xray di-generate dari DB (`sync-xray-from-db`), lalu Xray direstart.
- Link klien VMess di-encode base64 dengan `net: ws`, `tls`, `sni`, path `/vmess`; VLESS memakai format URI `vless://...`, Trojan `trojan://...`.
- Nginx/HAProxy memisahkan trafik berdasarkan path/SNI-Host (bug host) ke backend Xray.

**SlowDNS app-lock:** installer mem-patch source dnstt (Go, `patch_noise.py`, `sc_applock.go`) agar handshake memakai Noise_KK dan hanya menerima aplikasi 1FTunnel (static key aplikasi ditanam). Ini adalah kontrol vendor (DRM), bukan malware, tapi mengikat server ke aplikasi proprietary.

## 6. Egress / telemetri (host yang dihubungi)

| Host | Tujuan | Data yang dikirim |
|------|--------|-------------------|
| `autosc/installer.1forcrkuota.com` | license, update, payload | `license_key`, `ip`, `domain`, `machine_id`, `script_version`, header `X-SC-Key` |
| `api.telegram.org` | notifikasi/bot panel (opsional) | pesan bot, token bot |
| `api.ipify.org`, `icanhazip`, `ifconfig.me`, `checkip.amazonaws.com`, `ipinfo.io` | deteksi IP publik | hanya request (IP Anda terlihat) |
| `github.com`, `go.dev`, `dl.google.com`, `deb.nodesource.com`, `matt.ucc.asn.au`, `proxy.golang.org`, dll. | unduh komponen open source | - |
| `v1-gateway.autogopay.site`, `api-gopay.sawargipay.cloud` | payment gateway di kode bot panel (hanya jika diaktifkan) | transaksi |
| `dns.google`, `cloudflare-dns.com`, `1.1.1.1` | cek DNS/NS | nama domain |

Tidak ada endpoint asing yang menerima isi `/etc/shadow` atau kredensial pengguna.

## 7. Temuan & risiko (urut tingkat)

1. **Tinggi - supply chain**: auto-update dan payload ditarik dari server yang sama; jika server/key bocor, penyerang dapat mendorong script baru ke semua VPS. Mitigasi: signed manifest + pin SHA-256 sudah ada, tapi `/i` awal sendiri tidak di-pin.
2. **Tinggi - binary UPX**: `slowdns` di tarball di-pack UPX (entropy 8.0), sehingga isinya menyembunyikan string/simbol. Perlu `upx -d` + analisis lanjutan sebelum dinyatakan bersih.
3. **Sedang - token bocor**: token `ebb36c...` (dan yang lama) tertanam di perintah/chat; bisa dipakai untuk menarik payload dengan header `X-SC-Key`. Rotasi.
4. **Sedang - lisensi mengirim identitas**: `machine_id`, IP, domain, versi script dikirim ke vendor. Wajar untuk lisensi, tapi perlu diketahui.
5. **Sedang - app-lock dnstt**: server dipatch untuk hanya menerima client 1FTunnel; portabilitas terbatas.
6. **Rendah - privacy IP**: deteksi IP memakai 5 layanan pihak ketiga.
7. **Rendah - DNS guard** menulis ulang `/etc/resolv.conf`/resolved.conf.
8. **Info - root by design**: semua service inti berjalan root/nobody sesuai desain; `sshws` memakai user `nobody`.

## 8. Rencana rewrite

Karena `setup-autoscript-compat.sh` adalah polyglot 58.191 baris (bash + Node.js + Python + Go, 959 fungsi), rewrite "semua sekaligus" tidak realistis dalam satu langkah. Rencana:

- **Fase 0** - ekstraksi: pisahkan setiap komponen embedded (unit systemd, config, `api.js`, `seal.js`, `ssh-ws.js`, `iplimit-checker.js`, shim Go, patch dnstt, dll.) menjadi file terpisah + indeks checksum.
- **Fase 1** - audit per komponen (terutama API Node, iplimit, license guard, ssh-ws).
- **Fase 2** - reimplementasi bersih dengan komponen upstream resmi (Xray, Dropbear, dnstt upstream, badvpn, Nginx, HAProxy) + API yang ditulis ulang.
- **Fase 3** - uji kompatibilitas di VPS sekali pakai; tabel diff perilaku asli vs rewrite.

License enforcement **dipertahankan** (tidak dihapus/di-bypass) karena itu bagian dari hak vendor.

## 9. Tambahan - semua payload API tersimpan

Direktori kerja: `/home/harness/nexus-audit/`

| File | Ukuran | SHA-256 |
|------|--------|---------|
| `setup-autoscript-compat.sh` | 2.393.750 B | `c9d396c6...ac3ef` (pin cocok) |
| `setup-summary-api.sh` | 134.209 B | `b7550a92...27e3c` (manifest cocok) |
| `payload/dnstt-server-linux-amd64.gz` | 2.046.602 B | `cbdadb07...f3414` |
| `payload/dnstt-server` (amd64, hasil dekompresi) | 5.144.736 B | `092db559...14371` (pin cocok) |
| `payload/dnstt-server-linux-arm64.gz` | - | `e3f7e4de...d2a3c` |
| `payload/slowdns-linux-amd64.tar.gz` | 1.699.723 B | `a0799f9a...97895` |
| `payload/slowdns` (dari tar) | 1.689.692 B | `4a455c89...f98b7` (UPX-packed) |
| `manifest`, `summary-manifest` | - | signed Ed25519, bound IP |

`slowdns-linux-arm64.tar.gz` tidak tersedia (HTTP 404).

## 10. Ekstraksi komponen embedded

`extract_embedded.py` memecah 117 heredoc menjadi 111 file di `extracted/` (2,5 MB), termasuk:

- `usr/local/lib/sc-1forcr/api.js` (235 KB) - API panel lokal, puluhan endpoint `/vps/*`
- `usr/local/lib/sc-1forcr/bot-panel.js` (237 KB) - bot penjualan Telegram + payment gateway
- `usr/local/lib/sc-1forcr/iplimit-checker.js` (218 KB) - penegak limit IP/sesi per akun
- `usr/local/lib/sc-1forcr/seal.js` - DRM config via Android key attestation
- `usr/local/lib/sc-1forcr/ssh-ws.js`, `go/ssh_mux.go` - SSH over WebSocket
- `usr/local/sbin/sc-1forcr-*` - 27 helper (slowdns 371 KB, update-manager, restore, dll.)
- 36 unit systemd + config nginx/haproxy/xray/env

Indeks lengkap: `extracted/INDEX.tsv` (baris asal → path hasil ekstraksi).

## 11. Mekanisme seal & app-lock (integrasi klien)

- **seal.js**: config akun dienkripsi dengan kunci acak K; K hanya dilepas ke perangkat Android yang lolos **key attestation Google** (TEE/StrongBox) dan membuktikan aplikasi `com.oneftunnel.app` (hash sertifikat APK di-pin). K dikirim RSA-OAEP ke kunci perangkat. Ini kontrol anti-pembajakan, bukan malware, tapi mengikat config ke aplikasi proprietary.
- **dnstt app-lock**: source dnstt dipatch agar handshake memakai Noise_KK dengan static key aplikasi 1FTunnel.
- **Lisensi**: Ed25519 signed lease, refresh berkala oleh `sc-1forcr-license-guard` timer, terikat IP + `machine-id`.

## 12. Hasil reverse engineering `slowdns`

Lokasi artefak: `re/`

- `slowdns.packed` - asli dari tarball, SHA-256 `4a455c89...f98b7`, **UPX 5.30** (entropy 8.00).
- `slowdns.unpacked` - hasil `upx -d`, 5.607.550 byte, SHA-256 `191e50c0...a1d0`.
- `slowdns.strings.txt` - 20.397 string hasil ekstraksi.

Karakteristik binary:

- ELF x86-64, Go, **dua lapis obfuscation**: UPX packing + **garble** (nama fungsi `main.*` diacak, mis. `main._IbaNTaSMO`, `main.decFunc`; build info/modinfo di-strip).
- Paket yang terdeteksi: DNS/KCP server, Noise handshake, `crypto/tls`, `crypto/x509`, `net/http`, `net/url`, `os/exec`, `encoding/base32|base64|hex`, RSA/ECDSA/Ed25519.
- String khas: `hc-slowdns-certificate/v1` (fitur sertifikat HTTP Custom SlowDNS).
- **Tidak** ditemukan URL C2/HTTP hardcoded, string `authorized_keys`, `/bin/sh`, atau mekanisme persistence SSH.
- Batas analisis: karena di-garble, pemetaan call-site (mis. pemakaian `os/exec`) tidak bisa dipastikan dari nama fungsi; perlu uji perilaku (strace/sandbox) untuk verifikasi akhir.

Pembanding: `payload/dnstt-server` (dari bot) **tidak** di-obfuscate dan memuat simbol jelas: `main.scApplyAppLock`, `noise.AppLockAvailable`, `noise.SetServerAppLockStrict`, `sc_applock.go`, `sc_applock_server.go` - konfirmasi bahwa server dnstt dipatch untuk app-lock 1FTunnel.

## 12b. `slowdns` vs dnstt original (terbukti)

Upstream: `www.bamsoftware.com/git/dnstt.git@v1.20260501.0` (diunduh dari Go module proxy, tersimpan di `upstream/`).

Installer menyertakan patch Python lengkap (`tools/patch_dnstt.py`, 6.194 baris) yang menulis ulang source dnstt. Saya jalankan patch itu ke source upstream murni; hasilnya pohon source lengkap di `re/dnstt-build/`. Jadi fork-nya bisa direkonstruksi 100% secara reproducible.

Selisih terhadap upstream:

- File lama diubah: **+521 / -125 baris** (`dnstt-server/main.go` +460/-99, `noise/noise.go` +43/-18, `dns/dns.go` +9/-4, `turbotunnel/*`).
- File baru: **37 file Go, 5.205 baris** (`dns/sc_records.go` 312, `sc_route.go` 428, `sc_size.go` 386, `sc_cpu.go` 377, `sc_dupq.go` 278, `sc_park.go` 262, `sc_more.go` 181, `sc_guard.go` 162, `sc_sessions.go` 157, `sc_hc.go` 140, `sc_alias.go` 123, `sc_seal.go` 117, `sc_fastparse.go` 102, `sc_wire.go` 95, `sc_aaaa.go` 82, `sc_batch_linux.go` 82, `sc_multiwire.go` 79, `sc_kcp.go` 64, `sc_mixed.go` 57, `sc_queue.go` 55, `sc_applock_server.go` 30, `noise/sc_applock.go` 85, dst.)

Perbedaan encode/decode (inti pertanyaan):

- Upstream hanya mendukung **QTYPE=TXT**, base32 tanpa padding, jawaban TXT.
- Fork mempertahankan base32 tanpa padding dan suffix `dnstt.invalid` (kompatibel upstream untuk TXT/NULL), lalu menambah dukungan **NULL, A, AAAA, CNAME, NS, MX, SRV** serta framing multi-answer untuk A/AAAA (`sc_records.go: TunnelAnswers`, `DecodeTunnelResponse`, `TunnelCapacity`).
- Ditambah optimasi: batch I/O, KCP tuning, multiwire, park, alias/SVCB, seal config, app-lock, guard, session monitor.

Artinya: benar, basisnya dnstt; yang berubah terutama lapisan transport/encoding (diperluas, bukan diganti) plus fitur operasional.

**Hasil akhir: rebuild 1:1 berhasil.** Dengan upstream + patch + app public key (32 byte, diekstrak dari binary server) + Go 1.27.3 dan build ID yang sama, binary hasil build **identik byte-for-byte** dengan `payload/dnstt-server` (SHA-256 `092db559...514371`). Resep lengkap ada di `REBUILD.md`. Ini membuktikan binary server tidak berisi kode tersembunyi di luar dnstt + patch vendor.

## 13. Lampiran - cara reproduksi

```bash
curl -4fsSL 'https://autosc.1forcrkuota.com/sc1forcr/payload/scripts/setup-autoscript-compat.sh' -o setup-autoscript-compat.sh
sha256sum setup-autoscript-compat.sh   # harus c9d396c6...
```
