package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type quotaSession struct {
	ID          string
	LocalPort   int
	ClientIP    string
	ClientToSSH uint64
	SSHToClient uint64
	UpdatedAt   int64
	Active      bool
}

type quotaCountingReader struct {
	reader    io.Reader
	session   *quotaSession
	direction string
}

var (
	quotaMu        sync.Mutex
	quotaSessions  = map[string]*quotaSession{}
	quotaStateFile = "/var/lib/sc-1forcr/sshws-quota.tsv"
)

func envOr(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func writeAll(conn net.Conn, data []byte) error {
	remaining := data
	for len(remaining) > 0 {
		n, err := conn.Write(remaining)
		if err != nil {
			return err
		}
		remaining = remaining[n:]
	}
	return nil
}

func tuneTCP(conn net.Conn, keepAliveSeconds int) {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tcp.SetNoDelay(true)
	if keepAliveSeconds > 0 {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(time.Duration(keepAliveSeconds) * time.Second)
	}
}

func dialTCP(host string, port int, keepAliveSeconds int) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 10*time.Second)
	if err != nil {
		return nil, err
	}
	tuneTCP(conn, keepAliveSeconds)
	return conn, nil
}

func (r *quotaCountingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		addQuotaBytes(r.session, r.direction, uint64(n))
	}
	return n, err
}

func addQuotaBytes(session *quotaSession, direction string, n uint64) {
	if session == nil || n == 0 {
		return
	}
	if direction == "up" {
		atomic.AddUint64(&session.ClientToSSH, n)
	} else {
		atomic.AddUint64(&session.SSHToClient, n)
	}
	atomic.StoreInt64(&session.UpdatedAt, time.Now().Unix())
}

func localTCPPort(conn net.Conn) int {
	if conn == nil {
		return 0
	}
	_, rawPort, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port <= 0 {
		return 0
	}
	return port
}

func normalizeClientIP(raw string) string {
	v := strings.TrimSpace(strings.Trim(raw, "[]"))
	if v == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = strings.TrimSpace(strings.Trim(host, "[]"))
	}
	ip := net.ParseIP(v)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func remoteClientIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	raw := strings.TrimSpace(addr.String())
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return normalizeClientIP(host)
	}
	return normalizeClientIP(raw)
}

func consumeProxyV1(reader *bufio.Reader) (string, bool, error) {
	prefix, err := reader.Peek(6)
	if err != nil || string(prefix) != "PROXY " {
		return "", false, nil
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return "", true, err
	}
	if len(line) > 108 {
		return "", true, fmt.Errorf("proxy protocol line too long")
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) >= 2 && strings.EqualFold(fields[1], "UNKNOWN") {
		return "", true, nil
	}
	if len(fields) < 6 || !(strings.EqualFold(fields[1], "TCP4") || strings.EqualFold(fields[1], "TCP6")) {
		return "", true, fmt.Errorf("invalid proxy protocol line")
	}
	ip := normalizeClientIP(fields[2])
	if ip == "" {
		return "", true, fmt.Errorf("invalid proxy source ip")
	}
	return ip, true, nil
}

func httpHeaderIP(raw []byte, name string) string {
	target := strings.ToLower(strings.TrimSpace(name))
	for _, line := range strings.Split(string(raw), "\r\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 || strings.ToLower(strings.TrimSpace(parts[0])) != target {
			continue
		}
		value := strings.TrimSpace(strings.SplitN(parts[1], ",", 2)[0])
		return normalizeClientIP(value)
	}
	return ""
}

func registerQuotaSession(upstream net.Conn, clientIP string) *quotaSession {
	port := localTCPPort(upstream)
	if port <= 0 {
		return nil
	}
	now := time.Now()
	session := &quotaSession{
		ID:        fmt.Sprintf("%d-%d", now.UnixNano(), port),
		LocalPort: port,
		ClientIP:  normalizeClientIP(clientIP),
		UpdatedAt: now.Unix(),
		Active:    true,
	}
	quotaMu.Lock()
	quotaSessions[session.ID] = session
	quotaMu.Unlock()
	return session
}

func finishQuotaSession(session *quotaSession) {
	if session == nil {
		return
	}
	quotaMu.Lock()
	session.Active = false
	atomic.StoreInt64(&session.UpdatedAt, time.Now().Unix())
	quotaMu.Unlock()
	flushQuotaState()
}

func flushQuotaState() {
	path := strings.TrimSpace(quotaStateFile)
	if path == "" {
		return
	}
	now := time.Now().Unix()
	cutoff := now - 21600
	lines := []string{"# session_id\tlocal_port\tclient_to_ssh\tssh_to_client\tupdated_at\tactive\tclient_ip"}
	quotaMu.Lock()
	for id, session := range quotaSessions {
		updatedAt := atomic.LoadInt64(&session.UpdatedAt)
		if !session.Active && updatedAt < cutoff {
			delete(quotaSessions, id)
			continue
		}
		active := "0"
		if session.Active {
			active = "1"
		}
		lines = append(lines, fmt.Sprintf("%s\t%d\t%d\t%d\t%d\t%s\t%s", session.ID, session.LocalPort, atomic.LoadUint64(&session.ClientToSSH), atomic.LoadUint64(&session.SSHToClient), updatedAt, active, session.ClientIP))
	}
	quotaMu.Unlock()
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := ioutil.WriteFile(tmp, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

func startQuotaFlusher() {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			flushQuotaState()
		}
	}()
}

type relayClose struct {
	direction string
	bytes     int64
	err       error
	at        time.Time
}

var sshCloseLog struct {
	sync.Mutex
	window int64
	count  int
}

func copyRelay(dst io.Writer, src io.Reader, session *quotaSession, direction string, done chan<- relayClose) {
	n, err := io.Copy(dst, &quotaCountingReader{reader: src, session: session, direction: direction})
	done <- relayClose{direction: direction, bytes: n, err: err, at: time.Now()}
}

func relayCloseReason(result relayClose) (side, operation, reason string) {
	source, target := "gateway", "dropbear"
	if result.direction == "down" {
		source, target = target, source
	}
	if result.err == nil {
		return source, "read", "eof"
	}
	side, operation = "unknown", "copy"
	var opErr *net.OpError
	if errors.As(result.err, &opErr) {
		switch opErr.Op {
		case "read":
			side, operation = source, "read"
		case "write":
			side, operation = target, "write"
		}
	}
	var netErr net.Error
	switch {
	case errors.Is(result.err, syscall.ECONNRESET):
		reason = "reset"
	case errors.Is(result.err, syscall.EPIPE):
		reason = "broken_pipe"
	case errors.Is(result.err, io.ErrUnexpectedEOF):
		reason = "unexpected_eof"
	case errors.As(result.err, &netErr) && netErr.Timeout():
		reason = "timeout"
	default:
		reason = "io_error"
	}
	return side, operation, reason
}

func finishRelay(client, upstream net.Conn, session *quotaSession, started time.Time, result relayClose) {
	finishQuotaSession(session)
	_ = upstream.Close()
	_ = client.Close()
	if session == nil {
		return
	}

	// Keep bursts of failed handshakes from flooding the journal.
	window := time.Now().Unix() / 10
	sshCloseLog.Lock()
	if sshCloseLog.window != window {
		sshCloseLog.window, sshCloseLog.count = window, 0
	}
	sshCloseLog.count++
	count := sshCloseLog.count
	sshCloseLog.Unlock()
	const maxCloseLogs = 60
	if count > maxCloseLogs {
		if count == maxCloseLogs+1 {
			fmt.Fprintln(os.Stderr, "[sshws-close] rate_limit=10s remaining_suppressed=true")
		}
		return
	}
	side, operation, reason := relayCloseReason(result)
	gatewayPort := 0
	if addr, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		gatewayPort = addr.Port
	}
	fmt.Fprintf(os.Stderr, "[sshws-close] dropbear_peer_port=%d gateway_peer_port=%d duration_ms=%d side=%s operation=%s reason=%s direction=%s copy_bytes=%d client_to_ssh_bytes=%d ssh_to_client_bytes=%d\n",
		session.LocalPort, gatewayPort, result.at.Sub(started).Milliseconds(), side, operation, reason, result.direction, result.bytes,
		atomic.LoadUint64(&session.ClientToSSH), atomic.LoadUint64(&session.SSHToClient))
}

func tunnelBoth(client, upstream net.Conn, session *quotaSession) {
	started := time.Now()
	done := make(chan relayClose, 2)
	go copyRelay(client, upstream, session, "down", done)
	go copyRelay(upstream, client, session, "up", done)
	finishRelay(client, upstream, session, started, <-done)
}

func flushReaderBufferedTo(reader *bufio.Reader, dst net.Conn) error {
	n := reader.Buffered()
	if n <= 0 {
		return nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(reader, buf); err != nil {
		return err
	}
	return writeAll(dst, buf)
}

func readHttpHeader(reader *bufio.Reader, maxHeaderBytes int) ([]byte, string, string, error) {
	var raw bytes.Buffer
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			return nil, "", "", err
		}
		raw.Write(line)
		if raw.Len() > maxHeaderBytes {
			return nil, "", "", fmt.Errorf("header too large")
		}
		// Sebagian klien menutup header dengan LF saja ("\n\n"), bukan
		// "\r\n\r\n". Keduanya diterima; "\r\n\r\n" tidak ikut cocok ke
		// cabang "\n\n" karena dua byte terakhirnya "\r\n".
		b := raw.Bytes()
		if bytes.HasSuffix(b, []byte("\r\n\r\n")) || bytes.HasSuffix(b, []byte("\n\n")) {
			break
		}
	}
	rawStr := raw.String()
	firstLine := rawStr
	if i := strings.IndexByte(firstLine, '\n'); i >= 0 {
		firstLine = firstLine[:i]
	}
	first := strings.ToLower(strings.TrimSpace(firstLine))
	header := strings.ToLower(rawStr)
	return raw.Bytes(), first, header, nil
}

func looksHttpLike(first string) bool {
	parts := strings.Fields(strings.ToLower(strings.TrimSpace(first)))
	if len(parts) < 2 {
		return false
	}
	if !strings.Contains(parts[len(parts)-1], "http/") {
		return false
	}
	return true
}

// Payload injector dengan [split] sering menyuntik teks HTTP palsu setelah
// 101 (misalnya "HTTP/enhanced 200 OK\r\n\n", "HTTP/ 200 OK\r\n\r\n", request
// PATCH/GET kedua, atau potongan kecil seperti "\n" literal dan awalan method
// "PAT") sebelum identitas SSH klien. Penutupnya bermacam-macam dan bisa
// datang terpotong di batas paket, jadi penyaring ini tidak pernah menunggu
// penutup tertentu: ia menahan semua byte selama masih berupa teks ASCII yang
// bisa dicetak sampai identitas SSH muncul, lalu membuang semua yang
// mendahuluinya. Byte biner pertama (atau melewati batas) menandakan ini bukan
// teks sampah, jadi sisanya diteruskan apa adanya; SSH mentah dan protokol
// non-teks tidak terganggu.
const maxSSHJunkBytes = 16 * 1024

var (
	sshIdentPrefix = []byte("SSH-")
	sshIdent20     = []byte("SSH-2.0")
	sshIdent1x     = []byte("SSH-1.")
)

// sshIdentIndex mencari awal identitas SSH klien di dalam b. "SSH-2.0" dan
// "SSH-1." dianggap identitas di mana pun ia muncul, termasuk kalau tergabung
// tanpa newline dengan sampah di depannya (misalnya "...OK\r\n\\nSSH-2.0").
// "SSH-" polos hanya diterima di awal buffer atau tepat setelah newline,
// supaya teks sampah seperti "User-Agent: SSH-Tunnel" tidak salah dipotong.
// Mengembalikan -1 kalau identitas belum ada.
func sshIdentIndex(b []byte) int {
	best := -1
	if i := bytes.Index(b, sshIdent20); i >= 0 {
		best = i
	}
	if i := bytes.Index(b, sshIdent1x); i >= 0 && (best < 0 || i < best) {
		best = i
	}
	off := 0
	for off < len(b) {
		i := bytes.Index(b[off:], sshIdentPrefix)
		if i < 0 {
			break
		}
		pos := off + i
		if pos == 0 || b[pos-1] == '\n' {
			if best < 0 || pos < best {
				best = pos
			}
			break
		}
		off = pos + 1
	}
	return best
}

// isTextJunk benar selama semua byte adalah teks ASCII yang bisa dicetak atau
// spasi/tab/CR/LF. Teks seperti itu ditahan sampai identitas SSH muncul; byte
// biner pertama menandakan ini bukan sampah HTTP sehingga diteruskan apa adanya.
func isTextJunk(b []byte) bool {
	for _, ch := range b {
		if ch == '\t' || ch == '\r' || ch == '\n' {
			continue
		}
		if ch < 0x20 || ch > 0x7e {
			return false
		}
	}
	return true
}

var lastSSHWSAnomalyLog int64

// logSSHWSAnomaly mencatat kejanggalan jalur SSH-WS dengan batas frekuensi
// global (maksimal sekali tiap 30 detik) supaya journald VPS kecil tidak
// kebanjiran. Cuplikan byte selalu lewat escapeSnippet supaya karakter kontrol
// tidak merusak terminal yang membaca journal.
func logSSHWSAnomaly(format string, args ...interface{}) {
	now := time.Now().UnixNano()
	prev := atomic.LoadInt64(&lastSSHWSAnomalyLog)
	if prev != 0 && now-prev < int64(30*time.Second) {
		return
	}
	if !atomic.CompareAndSwapInt64(&lastSSHWSAnomalyLog, prev, now) {
		return
	}
	// journald sudah menambahkan timestamp, jadi cukup tulis ke stderr tanpa
	// prefix waktu sendiri. Memakai fmt/os yang sudah diimpor (tanpa paket log).
	fmt.Fprintf(os.Stderr, "[sshws] "+format+"\n", args...)
}

func escapeSnippet(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	var sb strings.Builder
	for _, ch := range b {
		if ch >= 0x20 && ch <= 0x7e {
			sb.WriteByte(ch)
		} else {
			fmt.Fprintf(&sb, "\\x%02x", ch)
		}
	}
	return sb.String()
}

type sshJunkSkipConn struct {
	net.Conn
	pend     []byte
	clientIP string
	err      error
	done     bool
}

func (c *sshJunkSkipConn) Read(p []byte) (int, error) {
	for !c.done {
		if len(c.pend) > 0 {
			if idx := sshIdentIndex(c.pend); idx >= 0 {
				c.pend = c.pend[idx:]
				c.done = true
				break
			}
			if !isTextJunk(c.pend) {
				c.done = true
				break
			}
			if len(c.pend) > maxSSHJunkBytes {
				logSSHWSAnomaly("identitas SSH tidak muncul setelah %d byte dari %s; cuplikan: %s",
					len(c.pend), c.clientIP, escapeSnippet(c.pend, 48))
				c.done = true
				break
			}
		}
		buf := make([]byte, 2048)
		n, err := c.Conn.Read(buf)
		if n > 0 {
			c.pend = append(c.pend, buf[:n]...)
		}
		if err != nil {
			c.done = true
			c.err = err
		}
	}
	if len(c.pend) > 0 {
		n := copy(p, c.pend)
		c.pend = c.pend[n:]
		return n, nil
	}
	if c.err != nil {
		err := c.err
		c.err = nil
		return 0, err
	}
	return c.Conn.Read(p)
}

// Sisi klien tunnel SSH setelah 101: data yang sudah ada di buffer reader ikut
// lewat penyaring yang sama dengan data berikutnya.
func sshClientSide(client net.Conn, reader *bufio.Reader, clientIP string) net.Conn {
	c := &sshJunkSkipConn{Conn: client, clientIP: clientIP}
	if n := reader.Buffered(); n > 0 {
		c.pend = make([]byte, n)
		if _, err := io.ReadFull(reader, c.pend); err != nil {
			c.pend = nil
		}
	}
	return c
}

// ── Seal 1FTunnel lewat tunnel payload/WebSocket (V.1FSC.161) ───────────────
// Config 1FTunnel yang diamankan server meminta kunci akunnya ke API AutoSC
// ("POST /vps/seal/...") lewat tunnel yang sama dengan SSH-nya, sesudah 101,
// sebelum login SSH: jalur bug/payload tetap jalan tanpa kuota. Banner Dropbear
// langsung diteruskan, jadi klien yang menunggu server lebih dulu tidak
// tertunda; hanya klien yang byte pertamanya 'P' yang diintip lebih jauh.

const sealPrefix = "POST /vps/seal/"

var sealPeekWait = 2 * time.Second

// sealJunkOffset mencari "POST /vps/seal/" sesudah teks sampah payload [split]
// (request kedua, "HTTP/... 200 OK" palsu, "\n" literal tanpa newline asli)
// yang dikirim klien sebelum permintaan seal (V.1FSC.183). Mengembalikan
// posisinya, -1 kalau belum ada, atau -2 kalau b pasti bukan seal (identitas
// SSH atau byte biner sebelum seal, atau buffer penuh).
func sealJunkOffset(b []byte, limit int) int {
	if pos := bytes.Index(b, []byte(sealPrefix)); pos >= 0 {
		if isTextJunk(b[:pos]) && sshIdentIndex(b[:pos]) < 0 {
			return pos
		}
		return -2
	}
	if sshIdentIndex(b) >= 0 || !isTextJunk(b) || len(b) >= limit {
		return -2
	}
	return -1
}

// sealPeek menunggu (paling lama sealPeekWait) sampai jelas apakah klien
// meminta seal. Klien SSH biasa diputuskan seketika: identitas "SSH-" atau byte
// biner langsung berarti SSH, dan klien yang diam menunggu banner tetap
// mendapat banner Dropbear yang sudah diteruskan. Hanya teks yang masih bisa
// menjadi sampah + seal yang ditunggu lebih lama.
func sealPeek(client net.Conn, reader *bufio.Reader) (int, bool) {
	_ = client.SetReadDeadline(time.Now().Add(sealPeekWait))
	defer client.SetReadDeadline(time.Time{})
	limit := reader.Size()
	if limit > maxSSHJunkBytes {
		limit = maxSSHJunkBytes
	}
	want := 1
	for want <= limit {
		_, err := reader.Peek(want)
		// Periksa SEMUA yang sudah masuk, bukan hanya want byte: identitas SSH
		// sering datang sekaligus dalam satu paket.
		b, _ := reader.Peek(reader.Buffered())
		if len(b) > 0 {
			switch pos := sealJunkOffset(b, limit); {
			case pos >= 0:
				return pos, true
			case pos == -2:
				return 0, false
			}
		}
		if err != nil {
			return 0, false
		}
		// Ambil semua yang sudah ada, minimal satu byte baru.
		want = reader.Buffered() + 1
	}
	return 0, false
}

func tunnelSSHOrSeal(client net.Conn, reader *bufio.Reader, clientIP string, sshUp net.Conn, httpHost string, httpPort, keepAliveSeconds int) {
	started := time.Now()
	session := registerQuotaSession(sshUp, clientIP)
	done := make(chan relayClose, 2)
	go copyRelay(client, sshUp, session, "down", done)
	skip, isSeal := sealPeek(client, reader)
	if isSeal {
		_ = sshUp.Close()
		<-done
		finishQuotaSession(session)
		defer client.Close()
		if skip > 0 {
			_, _ = reader.Discard(skip)
		}
		httpUp, err := dialTCP(httpHost, httpPort, keepAliveSeconds)
		if err != nil {
			return
		}
		if err := flushReaderBufferedTo(reader, httpUp); err != nil {
			_ = httpUp.Close()
			return
		}
		tunnelBoth(client, httpUp, nil)
		return
	}
	go func() {
		copyRelay(sshUp, sshClientSide(client, reader, clientIP), session, "up", done)
	}()
	finishRelay(client, sshUp, session, started, <-done)
}

// ── Multi path Xray WS ──────────────────────────────────────────────────────
// Klien VMess/VLESS/Trojan WS dengan path bebas (/bebas, /worryfree, ...)
// masuk ke mux ini lewat nginx "location /". Klien WebSocket asli selalu
// mengirim Sec-WebSocket-Key, sedangkan payload SSH-WS (HTTP Custom dan
// sejenisnya) umumnya tidak. Untuk klien WebSocket asli, mux menjawab 101
// sendiri, membaca frame pertama, mengenali protokolnya, lalu meneruskan
// koneksi ke inbound Xray dengan path standarnya. Data "SSH-..." setelah jabat
// tangan tetap diteruskan ke SSH seperti biasa.

type xrayRoute struct {
	name string
	port int
	path string
}

var (
	multipathEnabled  = true
	xrayRealIPEnabled = false
	xrayHost          = "127.0.0.1"
	xrayRoutes        = map[string]xrayRoute{}
	firstFrameWait    = 3 * time.Second
	xrayConfigPaths   = []string{"/usr/local/etc/xray/config.json", "/etc/xray/config.json"}

	vlessMu        sync.Mutex
	vlessIDs       map[[16]byte]bool
	vlessCheckedAt time.Time
	vlessFileStamp string
)

func envBool(key string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return fallback
}

func initMultipath() {
	multipathEnabled = envBool("XRAY_MULTIPATH_ENABLE", true)
	xrayRealIPEnabled = envBool("XRAY_REAL_IP_ENABLE", false)
	xrayHost = envOr("XRAY_WS_HOST", "127.0.0.1")
	xrayRoutes = map[string]xrayRoute{
		"vmess":  {name: "vmess", port: envInt("XRAY_WS_VMESS_PORT", 10001), path: envOr("XRAY_WS_VMESS_PATH", "/vmess")},
		"vless":  {name: "vless", port: envInt("XRAY_WS_VLESS_PORT", 10002), path: envOr("XRAY_WS_VLESS_PATH", "/vless")},
		"trojan": {name: "trojan", port: envInt("XRAY_WS_TROJAN_PORT", 10003), path: envOr("XRAY_WS_TROJAN_PATH", "/trojan")},
	}
	if p := strings.TrimSpace(os.Getenv("XRAY_CONFIG_PATH")); p != "" {
		xrayConfigPaths = []string{p}
	}
}

// Penanda untuk api.js dan menu: path bebas hanya diiklankan kalau mux yang
// sedang jalan memang mendukungnya. Update aman tidak me-restart mux, jadi
// binary baru baru aktif setelah restart atau reboot.
func markMultipathRuntime() {
	path := envOr("SSHWS_MULTIPATH_MARKER", "/run/sc-1forcr/sshws-multipath")
	if !multipathEnabled {
		_ = os.Remove(path)
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	_ = ioutil.WriteFile(path, []byte("1\n"), 0644)
}

// Nilai header asli (huruf besar-kecil dipertahankan; Sec-WebSocket-Key peka huruf).
func headerValue(raw []byte, name string) string {
	target := strings.ToLower(strings.TrimSpace(name))
	for _, line := range strings.Split(string(raw), "\r\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 && strings.ToLower(strings.TrimSpace(parts[0])) == target {
			return strings.TrimSpace(parts[1])
		}
	}
	return ""
}

func wsAcceptKey(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// Early data Xray/V2Ray (?ed=...) dibawa di Sec-WebSocket-Protocol, sama
// dengan cara Xray membacanya.
func decodeEarlyData(protocol string) []byte {
	v := strings.TrimSpace(protocol)
	if v == "" {
		return nil
	}
	v = strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(v)
	data, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return nil
	}
	return data
}

// Payload frame WS pertama dari klien (sudah di-unmask), paling banyak max
// byte, tanpa memakan data dari reader. isFrame=false kalau data pertama
// bukan frame klien WebSocket (misalnya SSH mentah).
func peekFirstFrame(reader *bufio.Reader, max int) ([]byte, bool) {
	head, err := reader.Peek(2)
	if err != nil || len(head) < 2 {
		return nil, false
	}
	opcode := head[0] & 0x0f
	if head[0]&0x70 != 0 || head[1]&0x80 == 0 || (opcode != 0x0 && opcode != 0x1 && opcode != 0x2) {
		return nil, false
	}
	length := uint64(head[1] & 0x7f)
	hdr := 2
	switch length {
	case 126:
		ext, err := reader.Peek(4)
		if err != nil {
			return nil, true
		}
		length = uint64(binary.BigEndian.Uint16(ext[2:4]))
		hdr = 4
	case 127:
		ext, err := reader.Peek(10)
		if err != nil {
			return nil, true
		}
		length = binary.BigEndian.Uint64(ext[2:10])
		hdr = 10
	}
	hdr += 4
	want := max
	if length < uint64(want) {
		want = int(length)
	}
	buf, _ := reader.Peek(hdr + want)
	if len(buf) <= hdr {
		return nil, true
	}
	mask := buf[hdr-4 : hdr]
	payload := buf[hdr:]
	out := make([]byte, len(payload))
	for i := range payload {
		out[i] = payload[i] ^ mask[i%4]
	}
	return out, true
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// UUID dari id klien Xray: UUID biasa, atau string 1-30 karakter yang Xray
// petakan ke UUIDv5 dengan namespace nol.
func parseXrayID(id string) ([16]byte, bool) {
	var out [16]byte
	text := strings.TrimSpace(id)
	if l := len(text); l < 32 || l > 36 {
		if l == 0 || l > 30 {
			return out, false
		}
		h := sha1.New()
		h.Write(out[:])
		h.Write([]byte(text))
		sum := h.Sum(nil)
		copy(out[:], sum[:16])
		out[6] = (out[6] & 0x0f) | (5 << 4)
		out[8] = (out[8] & (0xff >> 2)) | (0x02 << 6)
		return out, true
	}
	clean := strings.Replace(text, "-", "", -1)
	if len(clean) != 32 {
		return out, false
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

// Daftar UUID VLESS dari config Xray, dibaca ulang kalau file berubah (dicek
// paling sering tiap 5 detik). nil = tidak bisa dibaca.
func currentVlessIDs() map[[16]byte]bool {
	vlessMu.Lock()
	defer vlessMu.Unlock()
	if time.Since(vlessCheckedAt) < 5*time.Second {
		return vlessIDs
	}
	vlessCheckedAt = time.Now()
	for _, path := range xrayConfigPaths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		stamp := fmt.Sprintf("%s|%d|%d", path, info.Size(), info.ModTime().UnixNano())
		if stamp == vlessFileStamp {
			return vlessIDs
		}
		data, err := ioutil.ReadFile(path)
		if err != nil {
			continue
		}
		var cfg struct {
			Inbounds []struct {
				Protocol string `json:"protocol"`
				Settings struct {
					Clients []struct {
						ID string `json:"id"`
					} `json:"clients"`
				} `json:"settings"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			continue
		}
		ids := map[[16]byte]bool{}
		for _, inbound := range cfg.Inbounds {
			if strings.ToLower(inbound.Protocol) != "vless" {
				continue
			}
			for _, c := range inbound.Settings.Clients {
				if id, ok := parseXrayID(c.ID); ok {
					ids[id] = true
				}
			}
		}
		vlessIDs = ids
		vlessFileStamp = stamp
		return vlessIDs
	}
	vlessIDs = nil
	vlessFileStamp = ""
	return nil
}

// Protokol dari awal payload: Trojan = 56 hex + CRLF; VLESS = versi 0 lalu
// UUID yang terdaftar (atau versi 0 saja kalau config tidak terbaca); selain
// itu VMess, yang header AEAD-nya memang tampak acak.
func classifyXrayPayload(p []byte) string {
	if len(p) >= 58 && p[56] == '\r' && p[57] == '\n' {
		hexOK := true
		for i := 0; i < 56; i++ {
			if !isHexByte(p[i]) {
				hexOK = false
				break
			}
		}
		if hexOK {
			return "trojan"
		}
	}
	if len(p) >= 17 && p[0] == 0 {
		ids := currentVlessIDs()
		if ids == nil {
			return "vless"
		}
		var id [16]byte
		copy(id[:], p[1:17])
		if ids[id] {
			return "vless"
		}
	}
	return "vmess"
}

// Header untuk inbound Xray: baris request diganti path standar, header
// internal tidak ikut, dan IP asli dikirim seperti nginx bila real IP aktif.
func buildXrayRequest(rawHeader []byte, route xrayRoute, clientIP string) []byte {
	var b bytes.Buffer
	b.WriteString("GET " + route.path + " HTTP/1.1\r\n")
	lines := strings.Split(string(rawHeader), "\r\n")
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(strings.SplitN(line, ":", 2)[0]))
		switch name {
		case "x-sc-sshws-ip", "x-sc-real-ip-proxy":
			continue
		case "x-forwarded-for":
			if xrayRealIPEnabled {
				continue
			}
		}
		b.WriteString(line + "\r\n")
	}
	if xrayRealIPEnabled && clientIP != "" {
		b.WriteString("X-Forwarded-For: " + clientIP + "\r\n")
		b.WriteString("X-SC-Real-IP-Proxy: 1\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

func connectSSHAfterUpgrade(client net.Conn, reader *bufio.Reader, clientIP, sshHost string, sshPort, keepAliveSeconds int) {
	sshUp, err := dialTCP(sshHost, sshPort, keepAliveSeconds)
	if err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})
	tunnelBoth(sshClientSide(client, reader, clientIP), sshUp, registerQuotaSession(sshUp, clientIP))
}

func handleRealWebSocket(client net.Conn, reader *bufio.Reader, rawHeader []byte, wsKey, clientIP, sshHost string, sshPort, keepAliveSeconds int) {
	protocol := headerValue(rawHeader, "sec-websocket-protocol")
	early := decodeEarlyData(protocol)
	resp := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " + wsAcceptKey(wsKey) + "\r\n"
	if len(early) > 0 {
		resp += "Sec-WebSocket-Protocol: " + protocol + "\r\n"
	}
	if err := writeAll(client, []byte(resp+"\r\n")); err != nil {
		return
	}

	kind := ""
	if len(early) > 0 {
		kind = classifyXrayPayload(early)
	} else {
		_ = client.SetReadDeadline(time.Now().Add(firstFrameWait))
		if head, err := reader.Peek(4); err == nil && string(head) == "SSH-" {
			connectSSHAfterUpgrade(client, reader, clientIP, sshHost, sshPort, keepAliveSeconds)
			return
		}
		payload, isFrame := peekFirstFrame(reader, 64)
		if !isFrame || (len(payload) >= 4 && string(payload[:4]) == "SSH-") {
			// Bukan frame WebSocket (atau klien menunggu banner server):
			// perlakukan sama seperti SSH-WS biasa.
			connectSSHAfterUpgrade(client, reader, clientIP, sshHost, sshPort, keepAliveSeconds)
			return
		}
		kind = classifyXrayPayload(payload)
	}

	route, ok := xrayRoutes[kind]
	if !ok {
		return
	}
	up, err := dialTCP(xrayHost, route.port, keepAliveSeconds)
	if err != nil {
		return
	}
	if err := writeAll(up, buildXrayRequest(rawHeader, route, clientIP)); err != nil {
		_ = up.Close()
		return
	}
	upReader := bufio.NewReaderSize(up, 4096)
	_ = up.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, status, _, err := readHttpHeader(upReader, 16*1024)
	if err != nil || !strings.Contains(status, " 101") {
		_ = up.Close()
		return
	}
	_ = up.SetReadDeadline(time.Time{})
	_ = client.SetReadDeadline(time.Time{})
	if err := flushReaderBufferedTo(upReader, client); err != nil {
		_ = up.Close()
		return
	}
	if err := flushReaderBufferedTo(reader, up); err != nil {
		_ = up.Close()
		return
	}
	tunnelBoth(client, up, nil)
}

func handleConn(client net.Conn, sshHost string, sshPort int, httpHost string, httpPort int, readerBufferSize int, keepAliveSeconds int) {
	defer client.Close()
	tuneTCP(client, keepAliveSeconds)
	reader := bufio.NewReaderSize(client, readerBufferSize)
	peerIP := remoteClientIP(client.RemoteAddr())
	clientIP := peerIP
	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	proxyIP, proxySeen, err := consumeProxyV1(reader)
	if err != nil {
		return
	}
	if proxyIP != "" {
		clientIP = proxyIP
	}
	trustInternalHeader := !proxySeen && peerIP == ""
	afterConnect := false

	peek, err := reader.Peek(4)
	if err == nil && string(peek) == "SSH-" {
		sshUp, err := dialTCP(sshHost, sshPort, keepAliveSeconds)
		if err != nil {
			return
		}
		if err := flushReaderBufferedTo(reader, sshUp); err != nil {
			_ = sshUp.Close()
			return
		}
		_ = client.SetReadDeadline(time.Time{})
		tunnelBoth(client, sshUp, registerQuotaSession(sshUp, clientIP))
		return
	}

	_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer client.SetReadDeadline(time.Time{})

	for i := 0; i < 8; i++ {
		rawHeader, first, header, err := readHttpHeader(reader, 128*1024)
		if err != nil {
			return
		}
		if trustInternalHeader {
			if headerIP := httpHeaderIP(rawHeader, "x-sc-sshws-ip"); headerIP != "" {
				clientIP = headerIP
			}
		}

	    if strings.HasPrefix(first, "connect ") {
				_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				afterConnect = true
				// Setelah CONNECT, klien SSH-over-CONNECT biasa langsung
				// mengirim identitas SSH atau diam menunggu banner server.
				// readHttpHeader akan menunggu penutup header selamanya untuk
				// kedua kasus itu sehingga koneksi macet sampai deadline. Jadi
				// intip dulu dengan deadline pendek: identitas SSH atau klien
				// yang diam diarahkan langsung ke tunnel SSH, selain itu lanjut
				// parse request HTTP berikutnya di loop (jalur injektor [split]).
				_ = client.SetReadDeadline(time.Now().Add(firstFrameWait))
				peekConnect, perr := reader.Peek(4)
				if perr != nil {
					if ne, ok := perr.(net.Error); ok && ne.Timeout() {
						connectSSHAfterUpgrade(client, reader, clientIP, sshHost, sshPort, keepAliveSeconds)
						return
					}
					return
				}
				if string(peekConnect) == "SSH-" {
					connectSSHAfterUpgrade(client, reader, clientIP, sshHost, sshPort, keepAliveSeconds)
					return
				}
				_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
				continue
			}

			if strings.Contains(header, "upgrade: websocket") || strings.Contains(header, "upgrade:") {
				if multipathEnabled {
					if wsKey := headerValue(rawHeader, "sec-websocket-key"); wsKey != "" {
						handleRealWebSocket(client, reader, rawHeader, wsKey, clientIP, sshHost, sshPort, keepAliveSeconds)
						return
					}
				}
				sshUp, err := dialTCP(sshHost, sshPort, keepAliveSeconds)
				if err != nil {
					return
				}
				_, _ = client.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
				_ = client.SetReadDeadline(time.Time{})
				tunnelSSHOrSeal(client, reader, clientIP, sshUp, httpHost, httpPort, keepAliveSeconds)
				return
			}

			// Mode longgar SSL-only: setelah CONNECT, request HTTP lanjutan
			// tanpa header Upgrade yang rapi tetap diarahkan jadi tunnel SSH.
			if afterConnect && looksHttpLike(first) {
				sshUp, err := dialTCP(sshHost, sshPort, keepAliveSeconds)
				if err != nil {
					return
				}
				_, _ = client.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
				_ = client.SetReadDeadline(time.Time{})
				tunnelSSHOrSeal(client, reader, clientIP, sshUp, httpHost, httpPort, keepAliveSeconds)
				return
			}

		// keep API and xray ws paths reachable through the same mux.
		if strings.Contains(first, " /vps/") || strings.Contains(first, " /vmess") || strings.Contains(first, " /vless") || strings.Contains(first, " /trojan") {
			httpUp, err := dialTCP(httpHost, httpPort, keepAliveSeconds)
			if err != nil {
				return
			}
			_ = client.SetReadDeadline(time.Time{})
			if err := writeAll(httpUp, rawHeader); err != nil {
				_ = httpUp.Close()
				return
			}
			if err := flushReaderBufferedTo(reader, httpUp); err != nil {
				_ = httpUp.Close()
				return
			}
			tunnelBoth(client, httpUp, nil)
			return
		}

			if looksHttpLike(first) {
				_, _ = client.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"))
				continue
			}

		// fallback to raw SSH.
		sshUp, err := dialTCP(sshHost, sshPort, keepAliveSeconds)
		if err != nil {
			return
		}
		_ = client.SetReadDeadline(time.Time{})
		if err := writeAll(sshUp, rawHeader); err != nil {
			_ = sshUp.Close()
			return
		}
		if err := flushReaderBufferedTo(reader, sshUp); err != nil {
			_ = sshUp.Close()
			return
		}
		tunnelBoth(client, sshUp, registerQuotaSession(sshUp, clientIP))
		return
	}
}

func main() {
	port := envInt("SSH_WS_PORT", 2082)
	sshHost := envOr("SSH_WS_TARGET_HOST", "127.0.0.1")
	sshPort := envInt("SSH_WS_TARGET_PORT", 109)
	httpHost := envOr("SSH_HTTP_BACKEND_HOST", "127.0.0.1")
	httpPort := envInt("SSH_HTTP_BACKEND_PORT", 80)
	quotaStateFile = envOr("SSHWS_QUOTA_STATE_FILE", "/var/lib/sc-1forcr/sshws-quota.tsv")
	readerBufferKB := envInt("SSHWS_READER_BUFFER_KB", 16)
	if readerBufferKB < 8 {
		readerBufferKB = 8
	}
	if readerBufferKB > 64 {
		readerBufferKB = 64
	}
	readerBufferSize := readerBufferKB * 1024
	keepAliveSeconds := envInt("SSHWS_TCP_KEEPALIVE_SECONDS", 30)
	if keepAliveSeconds < 0 {
		keepAliveSeconds = 30
	}
	if keepAliveSeconds > 3600 {
		keepAliveSeconds = 3600
	}

	initMultipath()
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err == nil {
		markMultipathRuntime()
	}
	if err != nil {
		fmt.Printf("listen error: %v\n", err)
		os.Exit(1)
	}
	startQuotaFlusher()
	fmt.Printf("ssh-ws go mux on 127.0.0.1:%d -> ssh %s:%d, http %s:%d, buffer=%dKB, keepalive=%ds, multipath=%v\n", port, sshHost, sshPort, httpHost, httpPort, readerBufferKB, keepAliveSeconds, multipathEnabled)

	for {
		conn, err := ln.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go handleConn(conn, sshHost, sshPort, httpHost, httpPort, readerBufferSize, keepAliveSeconds)
	}
}
