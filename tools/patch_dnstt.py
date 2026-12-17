import sys, io, os, zipfile
zippath, dest, ver = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(zippath) as z:
    for n in z.namelist():
        if n.startswith('/') or '..' in n.split('/'):
            raise SystemExit('unsafe path in zip: ' + n)
    z.extractall(dest)
mod = os.path.join(dest, 'www.bamsoftware.com', 'git', 'dnstt.git@' + ver)
mainpath = os.path.join(mod, 'dnstt-server', 'main.go')
conspath = os.path.join(mod, 'turbotunnel', 'consts.go')
src = io.open(mainpath, encoding='utf-8').read()
orig = src
def repl(old, new):
    global src
    if src.count(old) != 1:
        raise SystemExit('anchor count %d != 1: %r' % (src.count(old), old[:50]))
    src = src.replace(old, new)
repl("\tresponseTTL = 60\n",
     "\tresponseTTL = 60\n\n\t// rrTypeNULL (RFC 1035 3.3.10): raw bytes in RDATA, no character-string\n\t// chunking. Clients with record type NULL send QTYPE=NULL; answer in kind.\n\trrTypeNULL = 10\n")
repl("\tif question.Type != dns.RRTypeTXT {\n\t\t// We only support QTYPE == TXT.\n",
     "\tif question.Type != dns.RRTypeTXT && question.Type != rrTypeNULL {\n\t\t// We only support QTYPE == TXT or NULL.\n")
repl(
"\t// We require clients to support EDNS(0) with a minimum payload size;\n"
"\t// otherwise we would have to set a small KCP MTU (only around 200\n"
"\t// bytes). https://tools.ietf.org/html/rfc6891#section-7 \"If there is a\n"
"\t// problem with processing the OPT record itself, such as an option\n"
"\t// value that is badly formatted or that includes out-of-range values, a\n"
"\t// FORMERR MUST be returned.\"\n"
"\tif payloadSize < maxUDPPayload {\n"
"\t\tresp.Flags |= dns.RcodeFormatError\n"
"\t\tlog.Printf(\"FORMERR: requester payload size %d is too small (minimum %d)\", payloadSize, maxUDPPayload)\n"
"\t\treturn resp, nil\n"
"\t}\n",
"\t// Accept any EDNS buffer (clamped to >= 512 above); KCP MTU floors at the\n"
"\t// 512 minimum and sendLoop sizes each response to the requester's buffer.\n"
"\t_ = payloadSize\n")
repl("\t\t\trec.Resp.Answer[0].Data = dns.EncodeRDataTXT(payload.Bytes())\n",
     "\t\t\tif rec.Resp.Answer[0].Type == rrTypeNULL {\n"
     "\t\t\t\trec.Resp.Answer[0].Data = append([]byte(nil), payload.Bytes()...)\n"
     "\t\t\t} else {\n"
     "\t\t\t\trec.Resp.Answer[0].Data = dns.EncodeRDataTXT(payload.Bytes())\n"
     "\t\t\t}\n")
repl("\t\t\tlimit := maxEncodedPayload\n",
     "\t\t\tlimit := maxPayloadForResponse(rec.Resp, rec.Size)\n")
repl("type record struct {\n\tResp     *dns.Message\n\tAddr     net.Addr\n\tClientID turbotunnel.ClientID\n}\n",
     "type record struct {\n\tResp     *dns.Message\n\tAddr     net.Addr\n\tClientID turbotunnel.ClientID\n\tSize     int\n}\n")
repl("\t\tresp, payload := responseFor(&query, domain)\n",
     "\t\tresp, payload := responseFor(&query, domain)\n\t\tsize := requesterPayloadSize(&query)\n")
repl("\t\t\tcase ch <- &record{resp, addr, clientID}:\n",
     "\t\t\tcase ch <- &record{resp, addr, clientID, size}:\n")
repl("\tmaxEncodedPayload := computeMaxEncodedPayload(maxUDPPayload)\n\t// 2 bytes accounts for a packet length prefix.\n",
     "\t// KCP segments must fit the smallest response (a requester at the 512-byte\n"
     "\t// EDNS minimum), so the MTU floors at 512's capacity; larger requesters go\n"
     "\t// faster because sendLoop packs several segments per response.\n"
     "\tkcpLimit := maxUDPPayload\n\tif kcpLimit > 512 {\n\t\tkcpLimit = 512\n\t}\n"
     "\tmaxEncodedPayload := computeMaxEncodedPayload(kcpLimit)\n\t// 2 bytes accounts for a packet length prefix.\n")
repl("// sendLoop repeatedly receives records from ch. Those that represent an error\n",
     "// requesterPayloadSize returns the requester's advertised EDNS UDP payload\n"
     "// size, clamped to [512, maxUDPPayload].\n"
     "func requesterPayloadSize(query *dns.Message) int {\n"
     "\tsize := 512\n\tfor _, rr := range query.Additional {\n\t\tif rr.Type == dns.RRTypeOPT {\n"
     "\t\t\tif int(rr.Class) > size {\n\t\t\t\tsize = int(rr.Class)\n\t\t\t}\n\t\t\tbreak\n\t\t}\n\t}\n"
     "\tif size < 512 {\n\t\tsize = 512\n\t}\n\tif size > maxUDPPayload {\n\t\tsize = maxUDPPayload\n\t}\n\treturn size\n}\n\n"
     "// maxPayloadForResponse returns the largest inner-payload length whose\n"
     "// encoding in resp.Answer[0] keeps the message within sizeCap, for this\n"
     "// response's actual name and record type.\n"
     "func maxPayloadForResponse(resp *dns.Message, sizeCap int) int {\n"
     "\tif len(resp.Answer) == 0 {\n\t\treturn 0\n\t}\n"
     "\tsaved := resp.Answer[0].Data\n\tdefer func() { resp.Answer[0].Data = saved }()\n"
     "\tisNull := resp.Answer[0].Type == rrTypeNULL\n\tlow, high := 0, sizeCap+1\n"
     "\tfor low+1 < high {\n\t\tmid := (low + high) / 2\n"
     "\t\tif isNull {\n\t\t\tresp.Answer[0].Data = make([]byte, mid)\n"
     "\t\t} else {\n\t\t\tresp.Answer[0].Data = dns.EncodeRDataTXT(make([]byte, mid))\n\t\t}\n"
     "\t\tbuf, err := resp.WireFormat()\n"
     "\t\tif err == nil && len(buf) <= sizeCap {\n\t\t\tlow = mid\n\t\t} else {\n\t\t\thigh = mid\n\t\t}\n"
     "\t}\n\treturn low\n}\n\n"
     "// sendLoop repeatedly receives records from ch. Those that represent an error\n")
repl("\t\tconn.SetNoDelay(\n\t\t\t0, // default nodelay\n\t\t\t0, // default interval\n\t\t\t0, // default resend\n\t\t\t1, // nc=1 => congestion window off\n\t\t)\n",
     "\t\tconn.SetNoDelay(\n\t\t\t1,  // nodelay on (fast flush)\n\t\t\t10, // 10ms flush interval\n\t\t\t2,  // fast resend after 2 dup-acks\n\t\t\t1,  // nc=1 => congestion window off\n\t\t)\n")
# --- sc-fast2: MTU KCP per sesi (ukuran segmen sesuai buffer EDNS tiap
# klien) + window KCP dari env SLOWDNS_KCP_WINDOW. Dipakai di atas sc-fast1.
# F2-A: clientEdns map + helpers + kcpWindow, and widen acceptSessions signature.
repl(
    "// acceptSessions listens for incoming KCP connections and passes them to\n"
    "// acceptStreams.\n"
    "func acceptSessions(ln *kcp.Listener, privkey []byte, mtu int, upstream string) error {\n",
    "// clientEdns records the EDNS UDP payload size each tunnel client advertised,\n"
    "// keyed by ClientID (turbotunnel also uses ClientID as the KCP remote address).\n"
    "// acceptSessions reads it to pick a per-session KCP MTU: a client that\n"
    "// advertised a large buffer gets large, fast segments, while a small-buffer\n"
    "// client still gets one segment per DNS response. Entries drop when the\n"
    "// session ends, and the map is capped so query floods cannot grow it forever.\n"
    "var (\n"
    "\tclientEdnsMu sync.Mutex\n"
    "\tclientEdns   = make(map[turbotunnel.ClientID]int)\n"
    ")\n\n"
    "const clientEdnsMax = 8192\n\n"
    "func clientEdnsRecord(cid turbotunnel.ClientID, size int) {\n"
    "\tclientEdnsMu.Lock()\n"
    "\tif cur, ok := clientEdns[cid]; ok {\n"
    "\t\tif size > cur {\n"
    "\t\t\tclientEdns[cid] = size\n"
    "\t\t}\n"
    "\t} else if len(clientEdns) < clientEdnsMax {\n"
    "\t\tclientEdns[cid] = size\n"
    "\t}\n"
    "\tclientEdnsMu.Unlock()\n"
    "}\n\n"
    "func clientEdnsSize(cid turbotunnel.ClientID) int {\n"
    "\tclientEdnsMu.Lock()\n"
    "\tn := clientEdns[cid]\n"
    "\tclientEdnsMu.Unlock()\n"
    "\treturn n\n"
    "}\n\n"
    "func clientEdnsForget(cid turbotunnel.ClientID) {\n"
    "\tclientEdnsMu.Lock()\n"
    "\tdelete(clientEdns, cid)\n"
    "\tclientEdnsMu.Unlock()\n"
    "}\n\n"
    "// kcpWindow is the KCP window (in packets) per session. It defaults to the\n"
    "// turbotunnel queue half-depth but can be lowered on a small VPS via the\n"
    "// SLOWDNS_KCP_WINDOW env var, so a larger per-session MTU does not multiply\n"
    "// RAM when many clients connect at once.\n"
    "func kcpWindow() int {\n"
    "\tif s := os.Getenv(\"SLOWDNS_KCP_WINDOW\"); s != \"\" {\n"
    "\t\tvar n int\n"
    "\t\tif _, err := fmt.Sscanf(s, \"%d\", &n); err == nil && n >= 128 && n <= 16384 {\n"
    "\t\t\treturn n\n"
    "\t\t}\n"
    "\t}\n"
    "\treturn turbotunnel.QueueSize / 2\n"
    "}\n\n"
    "// acceptSessions listens for incoming KCP connections and passes them to\n"
    "// acceptStreams. mtu is the fallback (512-floor) MTU for a client we have not\n"
    "// seen a query from yet; mtuCeil caps the per-session MTU chosen from each\n"
    "// client's advertised EDNS buffer.\n"
    "func acceptSessions(ln *kcp.Listener, privkey []byte, mtu, mtuCeil int, upstream string) error {\n")

# F2-B: per-session window + MTU (sized to the client's advertised EDNS buffer).
repl(
    "\t\tconn.SetWindowSize(turbotunnel.QueueSize/2, turbotunnel.QueueSize/2)\n"
    "\t\tif rc := conn.SetMtu(mtu); !rc {\n"
    "\t\t\tpanic(rc)\n"
    "\t\t}\n",
    "\t\t// Per-session window (tunable) and MTU. The MTU is sized to the EDNS\n"
    "\t\t// buffer this client advertised, so capable clients get large segments.\n"
    "\t\twin := kcpWindow()\n"
    "\t\tconn.SetWindowSize(win, win)\n"
    "\t\tpermtu := mtu\n"
    "\t\tedns := 0\n"
    "\t\tif cid, ok := conn.RemoteAddr().(turbotunnel.ClientID); ok {\n"
    "\t\t\tedns = clientEdnsSize(cid)\n"
    "\t\t\tif edns > 0 {\n"
    "\t\t\t\tif cand := computeMaxEncodedPayload(edns) - 2; cand > permtu {\n"
    "\t\t\t\t\tpermtu = cand\n"
    "\t\t\t\t}\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t\tif permtu > mtuCeil {\n"
    "\t\t\tpermtu = mtuCeil\n"
    "\t\t}\n"
    "\t\tif rc := conn.SetMtu(permtu); !rc {\n"
    "\t\t\tpanic(rc)\n"
    "\t\t}\n"
    "\t\tlog.Printf(\"session %08x edns %d mtu %d win %d\", conn.GetConv(), edns, permtu, win)\n")

# F2-C: forget the client's EDNS entry when its session ends (bounds the map).
repl(
    "\t\t\tdefer func() {\n"
    "\t\t\t\tlog.Printf(\"end session %08x\", conn.GetConv())\n"
    "\t\t\t\tconn.Close()\n"
    "\t\t\t}()\n",
    "\t\t\tdefer func() {\n"
    "\t\t\t\tlog.Printf(\"end session %08x\", conn.GetConv())\n"
    "\t\t\t\tif cid, ok := conn.RemoteAddr().(turbotunnel.ClientID); ok {\n"
    "\t\t\t\t\tclientEdnsForget(cid)\n"
    "\t\t\t\t}\n"
    "\t\t\t\tconn.Close()\n"
    "\t\t\t}()\n")

# F2-D: compute the per-session MTU ceiling in run() (full maxUDPPayload capacity).
repl(
    "\tmaxEncodedPayload := computeMaxEncodedPayload(kcpLimit)\n"
    "\t// 2 bytes accounts for a packet length prefix.\n"
    "\tmtu := maxEncodedPayload - 2\n",
    "\tmaxEncodedPayload := computeMaxEncodedPayload(kcpLimit)\n"
    "\t// 2 bytes accounts for a packet length prefix.\n"
    "\tmtu := maxEncodedPayload - 2\n"
    "\t// mtuCeil is the largest MTU any requester could support (full\n"
    "\t// maxUDPPayload), used to cap the per-session MTU in acceptSessions.\n"
    "\tmtuCeil := computeMaxEncodedPayload(maxUDPPayload) - 2\n")

# F2-E: pass the ceiling to acceptSessions.
repl(
    "\t\terr := acceptSessions(ln, privkey, mtu, upstream)\n",
    "\t\terr := acceptSessions(ln, privkey, mtu, mtuCeil, upstream)\n")

# F2-F: record each client's advertised EDNS size as its packets arrive.
repl(
    "\t\tif n == len(clientID) {\n"
    "\t\t\t// Discard padding and pull out the packets contained in\n",
    "\t\tif n == len(clientID) {\n"
    "\t\t\tclientEdnsRecord(clientID, size)\n"
    "\t\t\t// Discard padding and pull out the packets contained in\n")
# --- sc-fast3: ganti binary-search maxPayloadForResponse dengan hitung
# aritmatika (hasil identik, ~24x lebih ringan, nol alokasi di loop).
# F3: ganti binary-search maxPayloadForResponse (serialisasi ulang ~11x per
# respons) dengan hitung aritmatika (satu WireFormat untuk overhead, lalu
# kurangi). Hasil identik, jauh lebih hemat CPU + nol alokasi di loop.
repl(
    "\tisNull := resp.Answer[0].Type == rrTypeNULL\n"
    "\tlow, high := 0, sizeCap+1\n"
    "\tfor low+1 < high {\n"
    "\t\tmid := (low + high) / 2\n"
    "\t\tif isNull {\n"
    "\t\t\tresp.Answer[0].Data = make([]byte, mid)\n"
    "\t\t} else {\n"
    "\t\t\tresp.Answer[0].Data = dns.EncodeRDataTXT(make([]byte, mid))\n"
    "\t\t}\n"
    "\t\tbuf, err := resp.WireFormat()\n"
    "\t\tif err == nil && len(buf) <= sizeCap {\n"
    "\t\t\tlow = mid\n"
    "\t\t} else {\n"
    "\t\t\thigh = mid\n"
    "\t\t}\n"
    "\t}\n"
    "\treturn low\n",
    "\t// One serialization with empty RDATA gives the fixed overhead; the\n"
    "\t// payload length is then solved arithmetically (the old code binary-\n"
    "\t// searched, re-serializing the whole message ~log2(sizeCap) times).\n"
    "\tresp.Answer[0].Data = nil\n"
    "\tbuf, err := resp.WireFormat()\n"
    "\tif err != nil {\n"
    "\t\treturn 0\n"
    "\t}\n"
    "\tavail := sizeCap - len(buf)\n"
    "\tif avail <= 0 {\n"
    "\t\treturn 0\n"
    "\t}\n"
    "\tif resp.Answer[0].Type == rrTypeNULL {\n"
    "\t\t// NULL RDATA is raw: each payload byte adds exactly one wire byte.\n"
    "\t\treturn avail\n"
    "\t}\n"
    "\t// TXT splits payload into 255-byte character-strings, each with a 1-byte\n"
    "\t// length prefix: L payload bytes encode to L + ceil(L/255) wire bytes.\n"
    "\tl := avail\n"
    "\tfor l > 0 && l+(l+254)/255 > avail {\n"
    "\t\tl--\n"
    "\t}\n"
    "\treturn l\n")
if src == orig:
    raise SystemExit('no change applied to main.go')
io.open(mainpath, 'w', encoding='utf-8', newline='\n').write(src)
cc = io.open(conspath, encoding='utf-8').read()
if cc.count('const QueueSize = 128') != 1:
    raise SystemExit('QueueSize anchor not found')
cc = cc.replace('const QueueSize = 128', 'const QueueSize = 8192')
io.open(conspath, 'w', encoding='utf-8', newline='\n').write(cc)
# sc-fast4: IPC lokal untuk ClientID -> socket upstream dan trafik dari klien.
# Tidak ada listener publik/flush file berkala. Data hanya disalin saat diminta.
repl('func handleStream(stream *smux.Stream, upstream string, conv uint32) error {',
     'func handleStream(stream *smux.Stream, upstream string, conv uint32, clientID string) error {')
repl('\tupstreamTCPConn := upstreamConn.(*net.TCPConn)\n',
     '\tupstreamTCPConn := upstreamConn.(*net.TCPConn)\n\ttracked := scTrackStream(upstreamTCPConn, clientID)\n\tdefer scUntrackStream(tracked)\n')
repl('\t\t_, err := io.Copy(upstreamTCPConn, stream)\n',
     '\t\t_, err := io.Copy(scSessionWriter(upstreamTCPConn, tracked), stream)\n')
repl('\t\t\terr := handleStream(stream, upstream, conn.GetConv())\n',
     '\t\t\tclientID := ""\n\t\t\tif cid, ok := conn.RemoteAddr().(turbotunnel.ClientID); ok {\n\t\t\t\tclientID = fmt.Sprintf("%x", cid[:])\n\t\t\t}\n\t\t\terr := handleStream(stream, upstream, conn.GetConv(), clientID)\n')
repl('\tdefer dnsConn.Close()\n', '\tdefer dnsConn.Close()\n\tstopMonitor := scStartSessionMonitor()\n\tdefer stopMonitor()\n')
repl('\tvar genKey bool\n', '\tvar genKey bool\n\tvar scOnlineSocket string\n')
repl('\tflag.Parse()\n',
     '\tflag.StringVar(&scOnlineSocket, "sc-online", "", "read SC session monitor Unix socket")\n\tflag.Parse()\n\tif scOnlineSocket != "" {\n\t\tif err := scReadSessionMonitor(scOnlineSocket); err != nil {\n\t\t\tfmt.Fprintln(os.Stderr, err)\n\t\t\tos.Exit(1)\n\t\t}\n\t\treturn\n\t}\n')
io.open(mainpath, 'w', encoding='utf-8', newline='\n').write(src)
io.open(os.path.join(mod, 'dnstt-server', 'sc_sessions.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
    "bytes"
    "fmt"
    "io"
    "log"
    "net"
    "os"
    "sync"
    "sync/atomic"
    "time"
)

// Satu ClientID dapat memiliki banyak stream SSH; penghitung tunnel melakukan
// deduplikasi ClientID setelah username dibuktikan oleh tracker autentikasi SSH.
type scSession struct {
    up uint64
    port int
    clientID string
    started int64
}

var scSessionsMu sync.Mutex
var scSessions = make(map[int]*scSession)
var scMonitorEnabled bool
var scMonitorStarted = time.Now().UnixNano()

func scTrackStream(conn *net.TCPConn, clientID string) *scSession {
    if !scMonitorEnabled || len(clientID) != 16 { return nil }
    addr, ok := conn.LocalAddr().(*net.TCPAddr)
    if !ok { return nil }
    s := &scSession{port: addr.Port, clientID: clientID, started: time.Now().UnixNano()}
    scSessionsMu.Lock()
    scSessions[s.port] = s
    scSessionsMu.Unlock()
    return s
}

func scUntrackStream(s *scSession) {
    if s == nil { return }
    scSessionsMu.Lock()
    if scSessions[s.port] == s { delete(scSessions, s.port) }
    scSessionsMu.Unlock()
}

type scCountingWriter struct { io.Writer; session *scSession }
func (w scCountingWriter) Write(p []byte) (int, error) {
    n, err := w.Writer.Write(p)
    if n > 0 { atomic.AddUint64(&w.session.up, uint64(n)) }
    return n, err
}

func scSessionWriter(conn *net.TCPConn, s *scSession) io.Writer {
    if s == nil { return conn }
    return scCountingWriter{conn, s}
}

func scSessionSnapshot() []byte {
    var b bytes.Buffer
    fmt.Fprintf(&b, "SC_SLOWDNS_SESSIONS_V1|%d|%d\n", os.Getpid(), scMonitorStarted)
    scSessionsMu.Lock()
    for _, s := range scSessions {
        fmt.Fprintf(&b, "%d|%s|%d|%d\n", s.port, s.clientID, atomic.LoadUint64(&s.up), s.started)
    }
    scSessionsMu.Unlock()
    b.WriteString("END\n")
    return b.Bytes()
}

func scStartSessionMonitor() func() {
    path := os.Getenv("SLOWDNS_SESSION_SOCKET")
    if path == "" { return func() {} }
    if st, err := os.Lstat(path); err == nil {
        if st.Mode()&os.ModeSocket == 0 {
            log.Printf("SlowDNS monitor: path bukan socket")
            return func() {}
        }
        if err := os.Remove(path); err != nil { return func() {} }
    }
    ln, err := net.Listen("unix", path)
    if err != nil {
        log.Printf("SlowDNS monitor tidak tersedia: %v", err)
        return func() {}
    }
    if err := os.Chmod(path, 0600); err != nil {
        ln.Close()
        os.Remove(path)
        return func() {}
    }
    scMonitorEnabled = true
    go func() {
        for {
            conn, err := ln.Accept()
            if err != nil { return }
            conn.SetWriteDeadline(time.Now().Add(time.Second))
            conn.Write(scSessionSnapshot())
            conn.Close()
        }
    }()
    return func() { ln.Close(); os.Remove(path) }
}

func scReadSessionMonitor(path string) error {
    conn, err := net.DialTimeout("unix", path, time.Second)
    if err != nil { return err }
    defer conn.Close()
    conn.SetReadDeadline(time.Now().Add(time.Second))
    _, err = io.Copy(os.Stdout, io.LimitReader(conn, 1<<20))
    return err
}
''')
# sc-fast5: jalur respons normal tanpa serializer sementara/name-cache. Bentuk
# selain satu question + satu answer TXT/NULL dengan nama sama tetap memakai
# serializer upstream. Byte wire, EDNS, TTL, dan kapasitas payload tidak berubah.
repl(
    '\tbuf, err := resp.WireFormat()\n\tif err != nil {\n\t\treturn 0\n\t}\n\tavail := sizeCap - len(buf)\n',
    '\toverhead, ok := scResponseOverhead(resp)\n'
    '\tif !ok {\n\t\tbuf, err := resp.WireFormat()\n\t\tif err != nil {\n\t\t\treturn 0\n\t\t}\n\t\toverhead = len(buf)\n\t}\n'
    '\tavail := sizeCap - overhead\n')
repl('\t\tbuf, err := rec.Resp.WireFormat()\n',
     '\t\tbuf, err := scResponseWireFormat(rec.Resp)\n')
io.open(mainpath, 'w', encoding='utf-8', newline='\n').write(src)
io.open(os.path.join(mod, 'dnstt-server', 'sc_wire.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
    "bytes"
    "encoding/binary"

    "www.bamsoftware.com/git/dnstt.git/dns"
)

// Hitung overhead hanya untuk bentuk respons yang dibangun responseFor.
// Nama question pertama belum terkompresi; answer menunjuk ke offset 12.
// Root memakai satu byte nol, termasuk OPT. Tidak ada cache global/buffer pool.
func scResponseOverhead(resp *dns.Message) (int, bool) {
    if len(resp.Question) != 1 || len(resp.Answer) != 1 ||
        len(resp.Authority) != 0 || len(resp.Additional) > 1 {
        return 0, false
    }
    q, a := &resp.Question[0], &resp.Answer[0]
    if (a.Type != dns.RRTypeTXT && a.Type != rrTypeNULL) ||
        q.Type != a.Type || len(q.Name) != len(a.Name) {
        return 0, false
    }
    nameLen := 1
    for i, label := range q.Name {
        if len(label) == 0 || len(label) > 63 || !bytes.Equal(label, a.Name[i]) {
            return 0, false
        }
        nameLen += 1 + len(label)
    }
    if nameLen > 255 {
        return 0, false
    }
    answerNameLen := 2
    if len(q.Name) == 0 {
        answerNameLen = 1
    }
    overhead := 12 + nameLen + 4 + answerNameLen + 10
    if len(resp.Additional) == 1 {
        opt := &resp.Additional[0]
        if opt.Type != dns.RRTypeOPT || len(opt.Name) != 0 || len(opt.Data) > 65535 {
            return 0, false
        }
        overhead += 11 + len(opt.Data)
    }
    return overhead, true
}

func scAppend16(buf []byte, value uint16) []byte {
    return append(buf, byte(value >> 8), byte(value))
}

func scAppendRRBody(buf []byte, rr *dns.RR) []byte {
    buf = scAppend16(buf, rr.Type)
    buf = scAppend16(buf, rr.Class)
    buf = append(buf, byte(rr.TTL >> 24), byte(rr.TTL >> 16), byte(rr.TTL >> 8), byte(rr.TTL))
    buf = scAppend16(buf, uint16(len(rr.Data)))
    return append(buf, rr.Data...)
}

// Satu alokasi dengan ukuran tepat; kepemilikan buffer tetap per respons.
// Seluruh bentuk lain dan error integer overflow memakai implementasi upstream.
func scResponseWireFormat(resp *dns.Message) ([]byte, error) {
    overhead, ok := scResponseOverhead(resp)
    if !ok || len(resp.Answer[0].Data) > 65535 {
        return resp.WireFormat()
    }
    q, a := &resp.Question[0], &resp.Answer[0]
    buf := make([]byte, 12, overhead + len(a.Data))
    binary.BigEndian.PutUint16(buf[0:2], resp.ID)
    binary.BigEndian.PutUint16(buf[2:4], resp.Flags)
    binary.BigEndian.PutUint16(buf[4:6], 1)
    binary.BigEndian.PutUint16(buf[6:8], 1)
    binary.BigEndian.PutUint16(buf[10:12], uint16(len(resp.Additional)))
    for _, label := range q.Name {
        buf = append(buf, byte(len(label)))
        buf = append(buf, label...)
    }
    buf = append(buf, 0)
    buf = scAppend16(buf, q.Type)
    buf = scAppend16(buf, q.Class)
    if len(q.Name) == 0 {
        buf = append(buf, 0)
    } else {
        buf = append(buf, 0xc0, 0x0c)
    }
    buf = scAppendRRBody(buf, a)
    if len(resp.Additional) == 1 {
        buf = append(buf, 0)
        buf = scAppendRRBody(buf, &resp.Additional[0])
    }
    return buf, nil
}
''')
# sc-fast6: satu buffer baca untuk umur recvLoop. Parser DNS menyalin label dan
# RDATA; payload base32/nextPacket juga punya buffer sendiri. Record tertunda
# tidak meminjam buf ini, sehingga paket berikutnya boleh menimpanya.
repl('\tfor {\n\t\tvar buf [4096]byte\n\t\tn, addr, err := dnsConn.ReadFrom(buf[:])',
     '\tvar buf [4096]byte\n\tfor {\n\t\tn, addr, err := dnsConn.ReadFrom(buf[:])')
io.open(mainpath, 'w', encoding='utf-8', newline='\n').write(src)
# NewName hanya perlu validasi batas 255 byte. Hindari membangun nama/cache
# sementara untuk menghitung panjang. Validasi label upstream tetap didahulukan
# agar ErrZeroLengthLabel/ErrLabelTooLong tidak berubah ketika nama terlalu panjang.
dnspath = os.path.join(mod, 'dns', 'dns.go')
ds = io.open(dnspath, encoding='utf-8').read()
old = '\t// Check the total length.\n\tbuilder := newMessageBuilder()\n\tbuilder.WriteName(name)\n\tif len(builder.Bytes()) > 255 {\n'
if ds.count(old) != 1:
    raise SystemExit('NewName length anchor not found')
ds = ds.replace(old,
    '\t// Panjang wire nama = byte root + panjang setiap label dan prefiksnya.\n'
    '\tlength := 1\n\tfor _, label := range labels {\n'
    '\t\t// Batasi akumulator, tetapi seluruh label telah divalidasi di atas.\n'
    '\t\tif length <= 255 {\n\t\t\tlength += 1 + len(label)\n\t\t}\n\t}\n'
    '\tif length > 255 {\n')
io.open(dnspath, 'w', encoding='utf-8', newline='\n').write(ds)
# sc-fast7: format RR bersama klien Android; TXT/NULL tetap kompatibel.
from pathlib import Path
io.open(os.path.join(mod, 'dns', 'sc_records.go'), 'w', encoding='utf-8', newline='\n').write('package dns\n\n// Shared by the Android client and AutoSC server. TXT/NULL retain upstream wire compatibility.\nimport (\n\t"bytes"\n\t"encoding/base32"\n\t"encoding/binary"\n\t"errors"\n\t"io"\n\t"strings"\n)\n\nvar tunnelEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)\nvar tunnelSuffix = Name{[]byte("dnstt"), []byte("invalid")}\nvar errTunnelRecord = errors.New("invalid tunnel DNS record")\n\nfunc TunnelType(t uint16) bool {\n\tswitch t {\n\tcase 1, 2, 5, 10, 15, 16, 28, 33:\n\t\treturn true\n\t}\n\treturn false\n}\n\n// TunnelCapacity includes the two-byte packet prefixes carried inside the payload.\n// nameLen is the uncompressed question name length, including the root label.\nfunc TunnelCapacity(t uint16, size, nameLen int) int {\n\tbase := 12 + nameLen + 4 + 11 // header, question, OPT\n\tavail := size - base - 12     // one answer header with compressed owner name\n\tif avail < 0 {\n\t\treturn 0\n\t}\n\tswitch t {\n\tcase 10:\n\t\treturn avail\n\tcase 16:\n\t\tn := avail\n\t\tfor n > 0 && n+(n+254)/255 > avail {\n\t\t\tn--\n\t\t}\n\t\treturn n\n\tcase 1, 28:\n\t\tunit, chunk := 16, 3\n\t\tif t == 28 {\n\t\t\tunit, chunk = 28, 15\n\t\t}\n\t\tcount := (size - base) / unit\n\t\tif count > 256 {\n\t\t\tcount = 256\n\t\t}\n\t\tif count < 1 {\n\t\t\treturn 0\n\t\t}\n\t\treturn count*chunk - 2\n\tcase 2, 5, 15, 33:\n\t\tprefix := 0\n\t\tif t == 15 {\n\t\t\tprefix = 2\n\t\t}\n\t\tif t == 33 {\n\t\t\tprefix = 6\n\t\t}\n\t\tavail -= prefix\n\t\tif avail > 255 {\n\t\t\tavail = 255\n\t\t}\n\t\t// The suffix occupies 15 octets. Each data label adds a length octet.\n\t\tfor n := 147; n >= 0; n-- {\n\t\t\tchars := tunnelEncoding.EncodedLen(n)\n\t\t\tlabels := (chars + 62) / 63\n\t\t\tif chars+labels+15 <= avail {\n\t\t\t\treturn n\n\t\t\t}\n\t\t}\n\t}\n\treturn 0\n}\n\nfunc TunnelAnswers(q Question, ttl uint32, payload []byte) ([]RR, error) {\n\trr := RR{Name: q.Name, Type: q.Type, Class: q.Class, TTL: ttl}\n\tswitch q.Type {\n\tcase 16:\n\t\trr.Data = EncodeRDataTXT(payload)\n\tcase 10:\n\t\trr.Data = append([]byte(nil), payload...)\n\tcase 2, 5, 15, 33:\n\t\tencoded := strings.ToLower(tunnelEncoding.EncodeToString(payload))\n\t\tlabels := Name{}\n\t\tfor len(encoded) > 0 {\n\t\t\tn := len(encoded)\n\t\t\tif n > 63 {\n\t\t\t\tn = 63\n\t\t\t}\n\t\t\tlabels = append(labels, []byte(encoded[:n]))\n\t\t\tencoded = encoded[n:]\n\t\t}\n\t\tlabels = append(labels, tunnelSuffix...)\n\t\tif _, err := NewName(labels); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\tprefix := 0\n\t\tif q.Type == 15 {\n\t\t\tprefix = 2\n\t\t}\n\t\tif q.Type == 33 {\n\t\t\tprefix = 6\n\t\t}\n\t\trr.Data = make([]byte, prefix)\n\t\tfor _, label := range labels {\n\t\t\trr.Data = append(rr.Data, byte(len(label)))\n\t\t\trr.Data = append(rr.Data, label...)\n\t\t}\n\t\trr.Data = append(rr.Data, 0)\n\tcase 1, 28:\n\t\twidth := 4\n\t\tif q.Type == 28 {\n\t\t\twidth = 16\n\t\t}\n\t\tchunk := width - 1\n\t\tif len(payload)+2 > 256*chunk {\n\t\t\treturn nil, errTunnelRecord\n\t\t}\n\t\tframed := make([]byte, 2+len(payload))\n\t\tbinary.BigEndian.PutUint16(framed, uint16(len(payload)))\n\t\tcopy(framed[2:], payload)\n\t\tresult := make([]RR, 0, (len(framed)+chunk-1)/chunk)\n\t\tfor i, off := 0, 0; off < len(framed); i, off = i+1, off+chunk {\n\t\t\tpart := rr\n\t\t\tpart.Data = make([]byte, width)\n\t\t\tpart.Data[0] = byte(i)\n\t\t\tcopy(part.Data[1:], framed[off:])\n\t\t\tresult = append(result, part)\n\t\t}\n\t\treturn result, nil\n\tdefault:\n\t\treturn nil, errTunnelRecord\n\t}\n\treturn []RR{rr}, nil\n}\n\n// DecodeTunnelResponse resolves compressed RDATA names against the original message,\n// rather than interpreting a copied RDATA slice as an independent DNS packet.\nfunc DecodeTunnelResponse(wire []byte, domain Name, kind uint16) ([]byte, error) {\n\tmsg, err := MessageFromWireFormat(wire)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tif msg.Flags&0x820f != 0x8000 || len(msg.Question) != 1 || msg.Question[0].Type != kind {\n\t\treturn nil, errTunnelRecord\n\t}\n\tif _, ok := msg.Question[0].Name.TrimSuffix(domain); !ok {\n\t\treturn nil, errTunnelRecord\n\t}\n\t// Preserve the one-parse fast path for the default TXT/NULL transports.\n\tif kind == 16 || kind == 10 {\n\t\tif len(msg.Answer) != 1 {\n\t\t\treturn nil, errTunnelRecord\n\t\t}\n\t\trr := msg.Answer[0]\n\t\tif rr.Type != kind || rr.Class != ClassIN || !tunnelNameEqual(rr.Name, msg.Question[0].Name) {\n\t\t\treturn nil, errTunnelRecord\n\t\t}\n\t\tif kind == 10 {\n\t\t\treturn rr.Data, nil\n\t\t}\n\t\treturn DecodeRDataTXT(rr.Data)\n\t}\n\tvar r *bytes.Reader\n\tif kind != 1 && kind != 28 {\n\t\tr = bytes.NewReader(wire)\n\t\tr.Seek(12, io.SeekStart)\n\t\tif _, err = readQuestion(r); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t}\n\tvar single []byte\n\tfound := false\n\tparts := make(map[int][]byte)\n\twidth := 4\n\tif kind == 28 {\n\t\twidth = 16\n\t}\n\tfor _, answer := range msg.Answer {\n\t\trr := answer\n\t\tvar end int64\n\t\tif r != nil {\n\t\t\trr, err = readRR(r)\n\t\t\tif err != nil {\n\t\t\t\treturn nil, err\n\t\t\t}\n\t\t\tend, _ = r.Seek(0, io.SeekCurrent)\n\t\t}\n\t\tif rr.Type != kind || rr.Class != ClassIN || !tunnelNameEqual(rr.Name, msg.Question[0].Name) {\n\t\t\tcontinue\n\t\t}\n\t\tswitch kind {\n\t\tcase 1, 28:\n\t\t\tif len(rr.Data) != width {\n\t\t\t\treturn nil, errTunnelRecord\n\t\t\t}\n\t\t\tindex := int(rr.Data[0])\n\t\t\tpart := rr.Data[1:]\n\t\t\tif old, ok := parts[index]; ok && !bytes.Equal(old, part) {\n\t\t\t\treturn nil, errTunnelRecord\n\t\t\t}\n\t\t\tparts[index] = part\n\t\tcase 16, 10, 2, 5, 15, 33:\n\t\t\tif found {\n\t\t\t\treturn nil, errTunnelRecord\n\t\t\t}\n\t\t\tfound = true\n\t\t\tswitch kind {\n\t\t\tcase 16:\n\t\t\t\tsingle, err = DecodeRDataTXT(rr.Data)\n\t\t\tcase 10:\n\t\t\t\tsingle = rr.Data\n\t\t\tdefault:\n\t\t\t\tprefix := 0\n\t\t\t\tif kind == 15 {\n\t\t\t\t\tprefix = 2\n\t\t\t\t}\n\t\t\t\tif kind == 33 {\n\t\t\t\t\tprefix = 6\n\t\t\t\t}\n\t\t\t\tif len(rr.Data) < prefix+1 {\n\t\t\t\t\treturn nil, errTunnelRecord\n\t\t\t\t}\n\t\t\t\tnr := bytes.NewReader(wire)\n\t\t\t\tnr.Seek(end-int64(len(rr.Data))+int64(prefix), io.SeekStart)\n\t\t\t\tname, e := readName(nr)\n\t\t\t\tif e != nil {\n\t\t\t\t\treturn nil, e\n\t\t\t\t}\n\t\t\t\tpos, _ := nr.Seek(0, io.SeekCurrent)\n\t\t\t\tif pos != end {\n\t\t\t\t\treturn nil, errTunnelRecord\n\t\t\t\t}\n\t\t\t\tlabels, ok := name.TrimSuffix(tunnelSuffix)\n\t\t\t\tif !ok {\n\t\t\t\t\treturn nil, errTunnelRecord\n\t\t\t\t}\n\t\t\t\tsingle, err = tunnelEncoding.DecodeString(strings.ToUpper(string(bytes.Join(labels, nil))))\n\t\t\t}\n\t\t\tif err != nil {\n\t\t\t\treturn nil, err\n\t\t\t}\n\t\tdefault:\n\t\t\treturn nil, errTunnelRecord\n\t\t}\n\t}\n\tif kind != 1 && kind != 28 {\n\t\tif !found {\n\t\t\treturn nil, errTunnelRecord\n\t\t}\n\t\treturn single, nil\n\t}\n\tif len(parts) == 0 {\n\t\treturn nil, errTunnelRecord\n\t}\n\tjoined := make([]byte, 0, len(parts)*(width-1))\n\tfor i := 0; i < len(parts); i++ {\n\t\tp, ok := parts[i]\n\t\tif !ok {\n\t\t\treturn nil, errTunnelRecord\n\t\t}\n\t\tjoined = append(joined, p...)\n\t}\n\tif len(joined) < 2 {\n\t\treturn nil, errTunnelRecord\n\t}\n\tn := int(binary.BigEndian.Uint16(joined))\n\tif n > len(joined)-2 || (n+2+width-2)/(width-1) != len(parts) {\n\t\treturn nil, errTunnelRecord\n\t}\n\treturn joined[2 : 2+n], nil\n}\n\nfunc tunnelNameEqual(a, b Name) bool {\n\tif len(a) != len(b) {\n\t\treturn false\n\t}\n\tfor i := range a {\n\t\tif !bytes.EqualFold(a[i], b[i]) {\n\t\t\treturn false\n\t\t}\n\t}\n\treturn true\n}\n')
def patch_server(mod):
    path = Path(mod) / 'dnstt-server/main.go'
    src = path.read_text(encoding='utf-8')
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise RuntimeError('server anchor count: ' + repr(old[:90]))
        src = src.replace(old, new)
    replace('if question.Type != dns.RRTypeTXT && question.Type != rrTypeNULL {',
            'if !dns.TunnelType(question.Type) {')
    replace('\t_ = payloadSize', '''\tcapacitySize := payloadSize
    if capacitySize > maxUDPPayload { capacitySize = maxUDPPayload }
    if len(payload) >= 8 && ((question.Type == 1 && capacitySize < 1232) || dns.TunnelCapacity(question.Type, capacitySize, 255) < 52) {
        resp.Flags |= dns.RcodeFormatError
        return resp, nil
    }''')
    # Keep the existing bounded map and lock. New types need their own downstream MTU.
    replace('clientEdns   = make(map[turbotunnel.ClientID]int)',
            'clientEdns   = make(map[turbotunnel.ClientID]int)\n clientKinds = make(map[turbotunnel.ClientID]uint16)')
    replace('delete(clientEdns, cid)', 'delete(clientEdns, cid)\n delete(clientKinds, cid)')
    replace('func clientEdnsRecord(cid turbotunnel.ClientID, size int) {',
            'func clientEdnsRecord(cid turbotunnel.ClientID, size int, kinds ...uint16) {')
    replace('} else if len(clientEdns) < clientEdnsMax {\n\t\tclientEdns[cid] = size',
            '} else if len(clientEdns) < clientEdnsMax {\n\t\tclientEdns[cid] = size\n        if len(kinds) != 0 { clientKinds[cid] = kinds[0] }')
    replace('clientEdnsRecord(clientID, size)', 'clientEdnsRecord(clientID, size, query.Question[0].Type)')
    replace('\t\t\tedns = clientEdnsSize(cid)', '''\t\t\tedns = clientEdnsSize(cid)
            clientEdnsMu.Lock()
            kind := clientKinds[cid]
            clientEdnsMu.Unlock()
            if kind != 0 && kind != dns.RRTypeTXT && kind != rrTypeNULL {
                // Fixed for the lifetime of the ClientID; never shrink a live KCP session.
                permtu = dns.TunnelCapacity(kind, 512, 255) - 2
                if kind == 1 { permtu = dns.TunnelCapacity(kind, 1232, 255) - 2 }
                edns = 0
            }''')
    replace('\tsaved := resp.Answer[0].Data', '''\tif kind := resp.Answer[0].Type; kind != dns.RRTypeTXT && kind != rrTypeNULL {
        nameLen := 1
        for _, label := range resp.Question[0].Name { nameLen += len(label)+1 }
        return dns.TunnelCapacity(kind, sizeCap, nameLen)
    }
    saved := resp.Answer[0].Data''')
    old='''\t\t\tif rec.Resp.Answer[0].Type == rrTypeNULL {
\t\t\t\trec.Resp.Answer[0].Data = append([]byte(nil), payload.Bytes()...)
\t\t\t} else {
\t\t\t\trec.Resp.Answer[0].Data = dns.EncodeRDataTXT(payload.Bytes())
\t\t\t}'''
    replace(old, '''            answers, encodeErr := dns.TunnelAnswers(rec.Resp.Question[0], responseTTL, payload.Bytes())
            if encodeErr != nil { continue }
            rec.Resp.Answer = answers''')
    # io.open, bukan Path.write_text(newline=): parameter itu baru ada di
    # Python 3.10, sedangkan Ubuntu 20.04 (3.8) dan Debian 11 (3.9) masih dipakai.
    io.open(str(path), 'w', encoding='utf-8', newline='\n').write(src)


patch_server(mod)

# sc-fast8: interval KCP dan ACK langsung dari environment, dibaca sekali saat
# server start. Default identik sc-fast7 (10 ms, ACK biasa); nilai rusak kembali
# ke default. Window, MTU per sesi, EDNS, tipe record, dan smux tidak berubah.
def patch_kcp_tuning(mod):
    path = os.path.join(mod, 'dnstt-server', 'main.go')
    src = io.open(path, encoding='utf-8').read()
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise RuntimeError('kcp anchor count: ' + repr(old[:90]))
        src = src.replace(old, new)
    replace('mtu, mtuCeil int, upstream string) error {\n\tfor {\n\t\tconn, err := ln.AcceptKCP()\n',
            'mtu, mtuCeil int, upstream string) error {\n\tkcpTuning := scLoadKCPTuning()\n'
            '\tfor {\n\t\tconn, err := ln.AcceptKCP()\n')
    replace('\t\t\t10, // 10ms flush interval\n',
            '\t\t\tkcpTuning.interval, // SLOWDNS_KCP_INTERVAL, default 10 ms\n')
    replace('\t\t\t1,  // nc=1 => congestion window off\n\t\t)\n',
            '\t\t\t1,  // nc=1 => congestion window off\n\t\t)\n'
            '\t\t// SLOWDNS_KCP_ACK_NODELAY=1: ACK dikirim segera untuk tiap paket masuk.\n'
            '\t\tconn.SetACKNoDelay(kcpTuning.ackNoDelay)\n')
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)
    io.open(os.path.join(mod, 'dnstt-server', 'sc_kcp.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"log"
	"os"
	"strconv"
	"strings"
)

// Pengaturan KCP dari environment (sc-fast8). Default sama persis dengan
// sc-fast7: interval 10 ms dan ACK tidak dikirim langsung. Nilai kosong atau
// rusak selalu kembali ke default supaya salah ketik tidak memperlambat tunnel.
const (
	scKCPIntervalDefault = 10
	scKCPIntervalMin     = 10
	scKCPIntervalMax     = 50
)

type scKCPTuning struct {
	interval   int
	ackNoDelay bool
}

// scParseKCPInterval menerima milidetik bulat 10..50. ok=false berarti ditolak.
func scParseKCPInterval(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return scKCPIntervalDefault, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < scKCPIntervalMin || n > scKCPIntervalMax {
		return scKCPIntervalDefault, false
	}
	return n, true
}

// scParseKCPAckNoDelay: 1/true/yes/on menyalakan; 0/false/no/off/kosong mematikan.
func scParseKCPAckNoDelay(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false", "no", "off":
		return false, true
	case "1", "true", "yes", "on":
		return true, true
	}
	return false, false
}

// scLoadKCPTuning dipanggil sekali saat acceptSessions mulai; semua sesi memakai
// nilai yang sama sampai service di-restart.
func scLoadKCPTuning() scKCPTuning {
	var t scKCPTuning
	var ok bool
	raw := os.Getenv("SLOWDNS_KCP_INTERVAL")
	if t.interval, ok = scParseKCPInterval(raw); !ok {
		log.Printf("SLOWDNS_KCP_INTERVAL=%q tidak valid (%d..%d); memakai %d ms",
			raw, scKCPIntervalMin, scKCPIntervalMax, scKCPIntervalDefault)
	}
	raw = os.Getenv("SLOWDNS_KCP_ACK_NODELAY")
	if t.ackNoDelay, ok = scParseKCPAckNoDelay(raw); !ok {
		log.Printf("SLOWDNS_KCP_ACK_NODELAY=%q tidak valid (0/1); ACK langsung mati", raw)
	}
	log.Printf("KCP interval %d ms ack-nodelay %t window %d", t.interval, t.ackNoDelay, kcpWindow())
	return t
}
''')


patch_kcp_tuning(mod)

# sc-fast9: tahan banjir sesi palsu. Terbukti di sg4 (12-11-2026): query sampah
# dengan ClientID acak membuat 1.297 sesi KCP yang tidak pernah handshake dan
# tidak pernah ditutup (tiap sesi di-flush tiap 10 ms selamanya -> dnstt rata
# 115% satu core), map EDNS penuh sehingga klien asli turun ke MTU 173, dan tiap
# ClientID sampah mendapat antrean kirim QueueSize slot (~196 KB) selama 4 menit.
# (1) handshake Noise wajib selesai dalam batas waktu; (2) entri EDNS ClientID
# yang lama tidak bertanya dibuang saat map penuh; (3) antrean kirim besar baru
# dibuat saat server benar-benar menulis paket ke klien itu.
def patch_session_guard(mod):
    path = os.path.join(mod, 'dnstt-server', 'main.go')
    src = io.open(path, encoding='utf-8').read()
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise RuntimeError('guard anchor count: ' + repr(old[:90]))
        src = src.replace(old, new)
    # (1) batas waktu handshake. Error timeout kcp-go bukan net.Error, jadi
    # timeout dikenali dari tenggat yang sudah lewat.
    replace('\t// Put a Noise channel on top of the KCP conn.\n'
            '\trw, err := noise.NewServer(conn, privkey)\n'
            '\tif err != nil {\n\t\treturn err\n\t}\n',
            '\t// Put a Noise channel on top of the KCP conn. SC: handshake wajib selesai\n'
            '\t// sebelum tenggat; sesi dari paket sampah tidak boleh hidup selamanya.\n'
            '\thandshakeDeadline := time.Now().Add(scHandshakeTimeout)\n'
            '\tconn.SetReadDeadline(handshakeDeadline)\n'
            '\trw, err := noise.NewServer(conn, privkey)\n'
            '\tif err != nil {\n\t\treturn scHandshakeError(err, handshakeDeadline)\n\t}\n'
            '\tconn.SetReadDeadline(time.Time{})\n')
    replace('\t\t\tif err != nil && !errors.Is(err, io.ErrClosedPipe) {\n'
            '\t\t\t\tlog.Printf("session %08x acceptStreams: %v", conn.GetConv(), err)\n',
            '\t\t\tif err != nil && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, errSCHandshakeTimeout) {\n'
            '\t\t\t\tlog.Printf("session %08x acceptStreams: %v", conn.GetConv(), err)\n')
    replace('\tkcpTuning := scLoadKCPTuning()\n',
            '\tkcpTuning := scLoadKCPTuning()\n\tscLoadSessionGuard()\n')
    # (2) entri EDNS kedaluwarsa. Semua akses map tetap di bawah clientEdnsMu.
    replace('func clientEdnsRecord(cid turbotunnel.ClientID, size int, kinds ...uint16) {\n'
            '\tclientEdnsMu.Lock()\n',
            'func clientEdnsRecord(cid turbotunnel.ClientID, size int, kinds ...uint16) {\n'
            '\tclientEdnsMu.Lock()\n\tscEdnsSweepIfFull(cid)\n')
    replace('\t}\n\tclientEdnsMu.Unlock()\n}\n\nfunc clientEdnsSize(',
            '\t}\n\tscEdnsMarkSeen(cid)\n\tclientEdnsMu.Unlock()\n}\n\nfunc clientEdnsSize(')
    replace('\tdelete(clientEdns, cid)\n delete(clientKinds, cid)\n',
            '\tdelete(clientEdns, cid)\n delete(clientKinds, cid)\n\tdelete(clientSeen, cid)\n')
    # (3) sendLoop tidak lagi membuat antrean kirim untuk ClientID yang belum
    # pernah dikirimi paket. wake membangunkan penantian saat antrean dibuat.
    replace('\t\t\t\tunstash := ttConn.Unstash(rec.ClientID)\n'
            '\t\t\t\toutgoing := ttConn.OutgoingQueue(rec.ClientID)\n',
            '\t\t\t\tunstash, outgoing, wake := ttConn.PeekQueues(rec.ClientID)\n')
    replace('\t\t\t\t\t\tcase <-timer.C:\n\t\t\t\t\t\t\ttimerExpired = true\n'
            '\t\t\t\t\t\tcase nextRec = <-ch:\n\t\t\t\t\t\t}\n',
            '\t\t\t\t\t\tcase <-timer.C:\n\t\t\t\t\t\t\ttimerExpired = true\n'
            '\t\t\t\t\t\tcase nextRec = <-ch:\n'
            '\t\t\t\t\t\tcase <-wake:\n'
            '\t\t\t\t\t\t\t// Antrean kirim baru dibuat: ambil ulang, timer tetap jalan.\n'
            '\t\t\t\t\t\t\tcontinue\n'
            '\t\t\t\t\t\t}\n')
    # (4) buffer terima socket UDP DNS diminta sendiri, bukan rmem_default global.
    replace('\t\t\tfmt.Fprintf(os.Stderr, "opening UDP listener: %v\\n", err)\n'
            '\t\t\tos.Exit(1)\n\t\t}\n',
            '\t\t\tfmt.Fprintf(os.Stderr, "opening UDP listener: %v\\n", err)\n'
            '\t\t\tos.Exit(1)\n\t\t}\n'
            '\t\tscSetUDPReadBuffer(dnsConn)\n')
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)

    rpath = os.path.join(mod, 'turbotunnel', 'remotemap.go')
    rsrc = io.open(rpath, encoding='utf-8').read()
    def rreplace(old, new):
        nonlocal rsrc
        if rsrc.count(old) != 1:
            raise RuntimeError('remotemap anchor count: ' + repr(old[:90]))
        rsrc = rsrc.replace(old, new)
    rreplace('\tSendQueue chan []byte\n\tStash     chan []byte\n}\n',
             '\tSendQueue chan []byte\n\tStash     chan []byte\n'
             '\t// Wake (SC) menerima satu tanda saat SendQueue dibuat.\n'
             '\tWake chan struct{}\n}\n')
    rreplace('\t\t\tSendQueue: make(chan []byte, QueueSize),\n\t\t\tStash:     make(chan []byte, 1),\n',
             '\t\t\tStash:     make(chan []byte, 1),\n\t\t\tWake:      make(chan struct{}, 1),\n')
    rreplace('\treturn m.inner.Lookup(addr, time.Now()).SendQueue\n',
             '\treturn m.inner.Lookup(addr, time.Now()).ensureSendQueue()\n')
    rreplace('\t\tclose(record.SendQueue)\n',
             '\t\tif record.SendQueue != nil {\n\t\t\tclose(record.SendQueue)\n\t\t}\n')
    io.open(rpath, 'w', encoding='utf-8', newline='\n').write(rsrc)

    io.open(os.path.join(mod, 'turbotunnel', 'sc_lazy.go'), 'w', encoding='utf-8', newline='\n').write(r'''package turbotunnel

import (
	"net"
	"time"
)

// Antrean kirim malas (SC sc-fast9). Record dibuat ringan oleh Lookup; antrean
// QueueSize slot baru dialokasikan saat ada paket untuk addr (SendQueue/WriteTo),
// supaya ClientID dari query sampah tidak memakan ~196 KB masing-masing.

// ensureSendQueue dipanggil dengan RemoteMap.lock terpegang.
func (record *remoteRecord) ensureSendQueue() chan []byte {
	if record.SendQueue == nil {
		record.SendQueue = make(chan []byte, QueueSize)
		select {
		case record.Wake <- struct{}{}:
		default:
		}
	}
	return record.SendQueue
}

// Peek mengembalikan stash, antrean kirim (nil kalau belum pernah ada paket
// untuk addr), dan kanal wake, tanpa membuat antrean kirim. LastSeen diperbarui
// seperti Lookup biasa.
func (m *RemoteMap) Peek(addr net.Addr) (<-chan []byte, <-chan []byte, <-chan struct{}) {
	m.lock.Lock()
	defer m.lock.Unlock()
	record := m.inner.Lookup(addr, time.Now())
	return record.Stash, record.SendQueue, record.Wake
}

// PeekQueues: lihat RemoteMap.Peek. OutgoingQueue tetap selalu membuat antrean.
func (c *QueuePacketConn) PeekQueues(addr net.Addr) (<-chan []byte, <-chan []byte, <-chan struct{}) {
	return c.remotes.Peek(addr)
}
''')

    io.open(os.path.join(mod, 'dnstt-server', 'sc_guard.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"errors"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Buffer terima socket UDP DNS (sc-fast9). Bawaan Linux ~208 KB meluap saat
// lonjakan query (id3: 3,8 juta paket dibuang dalam 3 jam). 2 MiB diminta dan
// kernel menggandakannya jadi 4 MiB selama net.core.rmem_max mengizinkan
// (installer menaikkannya ke >= 4 MiB). SLOWDNS_UDP_RCVBUF=0 = bawaan OS.
const (
	scUDPRcvbufDefault = 2 << 20
	scUDPRcvbufMin     = 64 << 10
	scUDPRcvbufMax     = 32 << 20
)

func scParseUDPRcvbuf(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return scUDPRcvbufDefault, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > scUDPRcvbufMax || (n > 0 && n < scUDPRcvbufMin) {
		return scUDPRcvbufDefault, false
	}
	return n, true
}

func scSetUDPReadBuffer(c net.PacketConn) {
	raw := os.Getenv("SLOWDNS_UDP_RCVBUF")
	size, ok := scParseUDPRcvbuf(raw)
	if !ok {
		log.Printf("SLOWDNS_UDP_RCVBUF=%q tidak valid (0 atau %d..%d byte); memakai %d",
			raw, scUDPRcvbufMin, scUDPRcvbufMax, size)
	}
	if size == 0 {
		return
	}
	s, ok := c.(interface{ SetReadBuffer(int) error })
	if !ok {
		return
	}
	if err := s.SetReadBuffer(size); err != nil {
		log.Printf("UDP receive buffer %d byte gagal: %v", size, err)
		return
	}
	log.Printf("UDP receive buffer diminta %d byte (dibatasi net.core.rmem_max)", size)
}

// Penjaga banjir sesi palsu (sc-fast9).
const (
	scHandshakeTimeoutDefault = 30 * time.Second
	scHandshakeTimeoutMin     = 3 * time.Second
	scHandshakeTimeoutMax     = 300 * time.Second
	// Entri EDNS ClientID yang tidak bertanya selama ini boleh dibuang saat map
	// penuh. Klien hidup bertanya paling lambat tiap ~10 detik.
	scEdnsTTL = int64(idleTimeout / time.Second)
	// Sapuan map paling sering sekali per sekian detik.
	scEdnsSweepEvery = 10
)

var (
	// scHandshakeTimeout dihitung sejak sesi KCP dibuat. Klien asli mengirim
	// pesan handshake di paket pertamanya, jadi 30 detik sangat longgar.
	scHandshakeTimeout    = scHandshakeTimeoutDefault
	errSCHandshakeTimeout = errors.New("handshake Noise tidak selesai sebelum tenggat")
	scHandshakeTimeouts   uint64
	// clientSeen: waktu terakhir (detik Unix) tiap ClientID di clientEdns
	// bertanya. Dijaga clientEdnsMu, kuncinya selalu sama dengan clientEdns.
	clientSeen      = make(map[turbotunnel.ClientID]int64)
	scEdnsLastSweep int64
)

// scParseHandshakeTimeout menerima detik bulat 3..300; kosong = default.
func scParseHandshakeTimeout(raw string) (time.Duration, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return scHandshakeTimeoutDefault, true
	}
	n, err := strconv.Atoi(raw)
	d := time.Duration(n) * time.Second
	if err != nil || d < scHandshakeTimeoutMin || d > scHandshakeTimeoutMax {
		return scHandshakeTimeoutDefault, false
	}
	return d, true
}

// scLoadSessionGuard dipanggil sekali saat acceptSessions mulai.
func scLoadSessionGuard() {
	raw := os.Getenv("SLOWDNS_HANDSHAKE_TIMEOUT")
	d, ok := scParseHandshakeTimeout(raw)
	if !ok {
		log.Printf("SLOWDNS_HANDSHAKE_TIMEOUT=%q tidak valid (3..300 detik); memakai %d", raw, int(d/time.Second))
	}
	scHandshakeTimeout = d
	log.Printf("handshake timeout %d s", int(d/time.Second))
	go scHandshakeReport()
}

// scHandshakeError mengganti error handshake yang terjadi setelah tenggat
// dengan errSCHandshakeTimeout (tidak dilog per sesi, hanya dihitung).
func scHandshakeError(err error, deadline time.Time) error {
	if err != nil && !time.Now().Before(deadline) {
		atomic.AddUint64(&scHandshakeTimeouts, 1)
		return errSCHandshakeTimeout
	}
	return err
}

// scHandshakeReport menulis satu baris per menit selama ada sesi yang ditutup
// karena handshake tidak selesai, supaya banjir sesi palsu terlihat di journal.
func scHandshakeReport() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		if n := atomic.SwapUint64(&scHandshakeTimeouts, 0); n > 0 {
			log.Printf("handshake timeout: %d sesi tanpa handshake ditutup dalam 1 menit terakhir", n)
		}
	}
}

// scEdnsSweepIfFull dipanggil dengan clientEdnsMu terkunci sebelum entri
// dicatat. Kalau map penuh dan cid belum ada, entri yang tidak bertanya selama
// scEdnsTTL dibuang (paling sering sekali per scEdnsSweepEvery detik).
func scEdnsSweepIfFull(cid turbotunnel.ClientID) {
	if _, ok := clientEdns[cid]; ok || len(clientEdns) < clientEdnsMax {
		return
	}
	now := time.Now().Unix()
	if now-scEdnsLastSweep < scEdnsSweepEvery {
		return
	}
	scEdnsLastSweep = now
	for k, seen := range clientSeen {
		if now-seen >= scEdnsTTL {
			delete(clientEdns, k)
			delete(clientKinds, k)
			delete(clientSeen, k)
		}
	}
}

// scEdnsMarkSeen dipanggil dengan clientEdnsMu terkunci setelah entri dicatat.
func scEdnsMarkSeen(cid turbotunnel.ClientID) {
	if _, ok := clientEdns[cid]; ok {
		clientSeen[cid] = time.Now().Unix()
	}
}
''')


patch_session_guard(mod)

# sc-fast10: kuota SSH lewat SlowDNS. Monitor sesi (sc-fast4) hanya menghitung
# byte klien untuk bukti aktivitas, dan stream langsung hilang saat putus.
# Sekarang byte download ikut dihitung, dan stream yang putus disimpan 30 menit
# (maks 4096) dengan penghitung akhirnya, supaya pemeriksa kuota tidak
# kehilangan trafik sejak sampel terakhir. Format monitor naik ke V2: baris
# stream hidup = format V1 + kolom down; baris "E|" = stream yang sudah putus.
def patch_session_bytes(mod):
    spath = os.path.join(mod, 'dnstt-server', 'sc_sessions.go')
    ssrc = io.open(spath, encoding='utf-8').read()
    def sreplace(old, new):
        nonlocal ssrc
        if ssrc.count(old) != 1:
            raise RuntimeError('sessions anchor count: ' + repr(old[:90]))
        ssrc = ssrc.replace(old, new)
    sreplace(r'''type scSession struct {
    up uint64
    port int
''', r'''type scSession struct {
    up uint64
    down uint64
    ended int64
    port int
''')
    sreplace(r'''func scUntrackStream(s *scSession) {
    if s == nil { return }
    scSessionsMu.Lock()
    if scSessions[s.port] == s { delete(scSessions, s.port) }
    scSessionsMu.Unlock()
}
''', r'''// Stream yang sudah putus disimpan sebentar beserta penghitung akhirnya.
const (
    scEndedKeepNanos = int64(30 * time.Minute)
    scEndedMax = 4096
)

var scEnded []*scSession

func scPruneEndedLocked(now int64) {
    drop := 0
    for drop < len(scEnded) && (now-scEnded[drop].ended > scEndedKeepNanos || len(scEnded)-drop > scEndedMax) {
        drop++
    }
    if drop > 0 {
        n := copy(scEnded, scEnded[drop:])
        for i := n; i < len(scEnded); i++ { scEnded[i] = nil }
        scEnded = scEnded[:n]
    }
}

func scUntrackStream(s *scSession) {
    if s == nil { return }
    now := time.Now().UnixNano()
    scSessionsMu.Lock()
    if scSessions[s.port] == s { delete(scSessions, s.port) }
    s.ended = now
    scEnded = append(scEnded, s)
    scPruneEndedLocked(now)
    scSessionsMu.Unlock()
}

// Byte dari Dropbear ke klien (download), untuk kuota.
type scDownWriter struct { io.Writer; session *scSession }
func (w scDownWriter) Write(p []byte) (int, error) {
    n, err := w.Writer.Write(p)
    if n > 0 { atomic.AddUint64(&w.session.down, uint64(n)) }
    return n, err
}

func scStreamWriter(stream io.Writer, s *scSession) io.Writer {
    if s == nil { return stream }
    return scDownWriter{stream, s}
}
''')
    sreplace(r'''    fmt.Fprintf(&b, "SC_SLOWDNS_SESSIONS_V1|%d|%d\n", os.Getpid(), scMonitorStarted)
    scSessionsMu.Lock()
    for _, s := range scSessions {
        fmt.Fprintf(&b, "%d|%s|%d|%d\n", s.port, s.clientID, atomic.LoadUint64(&s.up), s.started)
    }
    scSessionsMu.Unlock()
''', r'''    fmt.Fprintf(&b, "SC_SLOWDNS_SESSIONS_V2|%d|%d\n", os.Getpid(), scMonitorStarted)
    scSessionsMu.Lock()
    for _, s := range scSessions {
        fmt.Fprintf(&b, "%d|%s|%d|%d|%d\n", s.port, s.clientID, atomic.LoadUint64(&s.up), s.started, atomic.LoadUint64(&s.down))
    }
    scPruneEndedLocked(time.Now().UnixNano())
    for _, s := range scEnded {
        fmt.Fprintf(&b, "E|%d|%s|%d|%d|%d|%d\n", s.port, s.clientID, atomic.LoadUint64(&s.up), s.started, atomic.LoadUint64(&s.down), s.ended)
    }
    scSessionsMu.Unlock()
''')
    io.open(spath, 'w', encoding='utf-8', newline='\n').write(ssrc)

    path = os.path.join(mod, 'dnstt-server', 'main.go')
    src = io.open(path, encoding='utf-8').read()
    old = '\t\t_, err := io.Copy(stream, upstreamTCPConn)\n'
    if src.count(old) != 1:
        raise RuntimeError('download anchor count: ' + str(src.count(old)))
    src = src.replace(old, '\t\t_, err := io.Copy(scStreamWriter(stream, tracked), upstreamTCPConn)\n')
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)


patch_session_bytes(mod)

# sc-fast11: ukuran respons terbukti per klien. Lewat resolver publik (8.8.8.8,
# 1.1.1.1, 9.9.9.9) buffer EDNS di query adalah milik resolver, bukan milik app.
# App yang mengiklankan buffer kecil (512 / tanpa EDNS) ke resolver menerima
# TC=1 tanpa jawaban setiap kali respons lebih besar dari buffernya, sehingga
# sesi tidak pernah naik (terbukti di sg4 14-11-2026: buffer klien 512/1024/
# tanpa EDNS gagal lewat 8.8.8.8, 1.1.1.1, dan 9.9.9.9; 1100 ke atas jalan).
# Respons TXT/NULL kini dibatasi ke ukuran yang sudah terbukti sampai (mulai
# 512, MTU KCP 215). Ukuran lebih besar dicoba lewat respons probe yang membawa
# segmen PUSH KCP baru dan diisi padding sampai ukuran probe; terbukti saat
# klien menerima segmen itu (una melewatinya atau ACK sn+ts yang sama) tanpa
# transmisi ulang di respons lain. Terbukti = batas dan MTU sesi naik; gagal =
# pencarian biner ke bawah. Detail di sc_size.go.
def patch_response_size(mod):
    path = os.path.join(mod, 'dnstt-server', 'main.go')
    src = io.open(path, encoding='utf-8').read()
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise RuntimeError('size anchor count %d: %r' % (src.count(old), old[:90]))
        src = src.replace(old, new)
    # recvLoop tahu klien mana yang sedang diuji tanpa kunci tambahan.
    replace('func clientEdnsRecord(cid turbotunnel.ClientID, size int, kinds ...uint16) {',
            'func clientEdnsRecord(cid turbotunnel.ClientID, size int, kinds ...uint16) bool {')
    replace('\tscEdnsMarkSeen(cid)\n\tclientEdnsMu.Unlock()\n}\n',
            '\tscEdnsMarkSeen(cid)\n\twatch := scSizeWatchLocked(cid)\n\tclientEdnsMu.Unlock()\n\treturn watch\n}\n')
    replace('\tdelete(clientSeen, cid)\n\tclientEdnsMu.Unlock()\n',
            '\tdelete(clientSeen, cid)\n\tdelete(clientSize, cid)\n\tclientEdnsMu.Unlock()\n')
    replace('\t\t\tclientEdnsRecord(clientID, size, query.Question[0].Type)\n',
            '\t\t\twatch := clientEdnsRecord(clientID, size, query.Question[0].Type)\n')
    replace('\t\t\t\t// Feed the incoming packet to KCP.\n\t\t\t\tttConn.QueueIncoming(p, clientID)\n',
            '\t\t\t\tif watch {\n\t\t\t\t\tscSizeCheckClient(clientID, p)\n\t\t\t\t}\n'
            '\t\t\t\t// Feed the incoming packet to KCP.\n\t\t\t\tttConn.QueueIncoming(p, clientID)\n')
    # MTU awal TXT/NULL = kapasitas respons 512 byte; naik lewat bukti.
    replace('\t\t\tif edns > 0 {\n'
            '\t\t\t\tif cand := computeMaxEncodedPayload(edns) - 2; cand > permtu {\n'
            '\t\t\t\t\tpermtu = cand\n'
            '\t\t\t\t}\n'
            '\t\t\t}\n',
            '\t\t\t// sc-fast11: EDNS di query bisa milik resolver, jadi MTU awal\n'
            '\t\t\t// TXT/NULL tetap kapasitas respons 512 byte. MTU naik setelah\n'
            '\t\t\t// klien terbukti menerima respons lebih besar (sc_size.go).\n')
    replace('\t\tif rc := conn.SetMtu(permtu); !rc {\n\t\t\tpanic(rc)\n\t\t}\n',
            '\t\tif rc := conn.SetMtu(permtu); !rc {\n\t\t\tpanic(rc)\n\t\t}\n\t\tscSizeAttach(conn, permtu)\n')
    replace('\tmtuCeil := computeMaxEncodedPayload(maxUDPPayload) - 2\n',
            '\tmtuCeil := computeMaxEncodedPayload(maxUDPPayload) - 2\n\tscMTUCeil = mtuCeil\n')
    # sendLoop: batas terbukti + satu perpanjangan probe per respons.
    replace('\t\tif rec.Resp.Rcode() == dns.RcodeNoError && len(rec.Resp.Question) == 1 {\n',
            '\t\tvar scPayload []byte\n'
            '\t\tscProbe := 0\n'
            '\t\tif rec.Resp.Rcode() == dns.RcodeNoError && len(rec.Resp.Question) == 1 {\n')
    replace('\t\t\tlimit := maxPayloadForResponse(rec.Resp, rec.Size)\n',
            '\t\t\tplan := scSizeCaps(rec)\n'
            '\t\t\tlimit := maxPayloadForResponse(rec.Resp, plan.base)\n'
            '\t\t\tprobeLimit, probeExtra, probing := 0, 0, false\n'
            '\t\t\tif plan.probe > plan.base {\n'
            '\t\t\t\tprobeLimit = maxPayloadForResponse(rec.Resp, plan.probe)\n'
            '\t\t\t\tprobeExtra = probeLimit - limit\n'
            '\t\t\t}\n')
    replace('\t\t\t\t} else if limit < 0 {\n',
            '\t\t\t\t} else if limit < 0 && !scSizeExtend(&limit, &probeExtra, &probing, p, plan.fresh) {\n')
    replace('            answers, encodeErr := dns.TunnelAnswers(rec.Resp.Question[0], responseTTL, payload.Bytes())\n',
            '            if !probing && probeLimit > 0 && scPayloadHasFreshPush(payload.Bytes(), plan.fresh) {\n'
            '                probing = true\n'
            '            }\n'
            '            if probing {\n'
            '                scSizePad(&payload, probeLimit)\n'
            '                scProbe = plan.probe\n'
            '            }\n'
            '            if probing || plan.track {\n'
            '                scPayload = payload.Bytes()\n'
            '            }\n'
            '            answers, encodeErr := dns.TunnelAnswers(rec.Resp.Question[0], responseTTL, payload.Bytes())\n')
    # Dicatat sebelum dikirim, supaya ACK klien tidak pernah mendahului catatan.
    replace('\t\t// Now we actually send the message as a UDP packet.\n',
            '\t\tif scPayload != nil {\n\t\t\tscSizeSent(rec.ClientID, scPayload, len(buf), scProbe)\n\t\t}\n'
            '\t\t// Now we actually send the message as a UDP packet.\n')
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)

    gpath = os.path.join(mod, 'dnstt-server', 'sc_guard.go')
    gsrc = io.open(gpath, encoding='utf-8').read()
    old = '\t\t\tdelete(clientSeen, k)\n'
    if gsrc.count(old) != 1:
        raise RuntimeError('size sweep anchor count: ' + str(gsrc.count(old)))
    gsrc = gsrc.replace(old, old + '\t\t\tdelete(clientSize, k)\n')
    io.open(gpath, 'w', encoding='utf-8', newline='\n').write(gsrc)

    io.open(os.path.join(mod, 'dnstt-server', 'sc_size.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bytes"
	"encoding/binary"
	"log"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Ukuran respons terbukti per klien (sc-fast11).
//
// Lewat resolver publik, buffer EDNS di query adalah milik resolver (>= 1232),
// bukan milik app. App yang mengiklankan buffer lebih kecil menerima TC=1
// tanpa jawaban setiap kali respons lebih besar, jadi sesi macet. Respons
// TXT/NULL dibatasi ke ukuran yang sudah terbukti sampai ke klien (mulai 512,
// MTU KCP awal 215). Ukuran lebih besar dicoba lewat respons probe: respons
// pertama yang membawa segmen PUSH KCP baru (biasanya balasan handshake Noise),
// atau respons yang datanya melebihi batas terbukti, lalu diisi paket padding
// sampai tepat ukuran probe. Paket padding berisi nol: kcp-go klien
// membuangnya (kurang dari 24 byte, atau conv 0 tidak cocok).
//
// Probe dini itu penting untuk RAM: selama MTU masih 215, data unduhan besar
// dipecah menjadi segmen 191 byte yang masing-masing memegang buffer 1500 byte
// kcp-go, sehingga window 2048 segmen penuh (~3 MB per sesi, bukan ~1,7 MB).
// Dengan probe di balasan handshake, MTU sudah naik sebelum unduhan dimulai.
//
// Probe terbukti sampai kalau klien menerima salah satu segmennya: una klien
// melewati sn segmen itu, atau ACK dengan sn+ts transmisi yang sama. kcp-go
// hanya mengirim ACK satuan untuk segmen terakhir/di luar urutan, jadi una
// bukti utama. Karena itu hanya transmisi pertama (sn >= freshSn) yang dicatat
// sebagai bukti, dan catatan batal kalau sn yang sama dikirim ulang di respons
// lain. Selama sesi diuji, setiap respons dicatat supaya freshSn tepat.
//
// Terbukti = batas naik dan MTU KCP sesi dinaikkan (aman: segmen lama yang
// kecil tetap muat). Probe tanpa bukti dalam scSizeTimeout dihitung gagal
// (ukuran awal dicoba scSizeTopTries kali karena paket bisa hilang biasa).
// Ukuran berikutnya dicari secara biner di antara terbukti dan gagal terkecil,
// sampai selisihnya kurang dari scSizeMinStep. Setelah itu sesi tidak diuji
// dan tidak dicatat lagi.
const (
	scSizeFloor    = 512
	scSizeTimeout  = int64(2500 * time.Millisecond)
	scSizeWatchFor = int64(15 * time.Second)
	scSizeTopTries = 2
	scSizeMinStep  = 128
	scSizeRing     = 8
	scSizePerProbe = 4
	scKCPOverhead  = 24
	scKCPCmdPush   = 81
	scKCPCmdAck    = 82
)

type scSizeState struct {
	proven, ceil, top int    // terbukti, ukuran probe berikut, batas awal
	failedAt          int    // ukuran probe gagal terkecil (top+1 = belum ada)
	fails             int    // probe gagal beruntun di ukuran awal
	pendingSize       int    // ukuran probe yang buktinya ditunggu (0 = tidak ada)
	pendingAt         int64  // UnixNano probe dikirim
	watchUntil        int64  // paket klien dibaca sampai saat ini (0 = tidak)
	freshSn           uint32 // segmen PUSH dengan sn >= ini belum pernah dikirim
	sn, ts            [scSizeRing]uint32
	sizes             [scSizeRing]int // 0 = kosong / tidak berlaku lagi
	next              int
	mtu               int
	sess              *kcp.UDPSession
}

// scSizePlan: batas respons biasa, batas probe (0 = tanpa probe), apakah isi
// respons perlu dicatat (scSizeSent), dan sn pertama yang belum pernah dikirim.
type scSizePlan struct {
	base, probe int
	track       bool
	fresh       uint32
}

var (
	// Dijaga clientEdnsMu. Umur entri = umur sesi KCP: dibuat saat sesi
	// diterima, dibuang bersama clientEdns saat sesi berakhir atau disapu.
	clientSize = make(map[turbotunnel.ClientID]*scSizeState)
	// scMTUCeil diisi run() sebelum goroutine mulai.
	scMTUCeil int
	scZeros   [2048]byte
)

// scSizeAttach dipanggil acceptSessions setelah MTU awal sesi dipasang.
func scSizeAttach(conn *kcp.UDPSession, mtu int) {
	cid, ok := conn.RemoteAddr().(turbotunnel.ClientID)
	if !ok {
		return
	}
	st := &scSizeState{proven: scSizeFloor, ceil: maxUDPPayload, top: maxUDPPayload, failedAt: maxUDPPayload + 1, mtu: mtu, sess: conn}
	clientEdnsMu.Lock()
	clientSize[cid] = st
	clientEdnsMu.Unlock()
}

// scSizeWatchLocked (clientEdnsMu terkunci): true selama probe klien ini masih
// bisa dibuktikan, supaya hanya paket klien itu yang dibaca header KCP-nya.
func scSizeWatchLocked(cid turbotunnel.ClientID) bool {
	st := clientSize[cid]
	if st == nil || st.watchUntil == 0 {
		return false
	}
	if time.Now().UnixNano() < st.watchUntil {
		return true
	}
	st.watchUntil = 0
	return false
}

// scSizeCaps menyusun rencana ukuran untuk respons ini. Tipe selain TXT/NULL
// punya MTU sendiri dan tidak diubah.
func scSizeCaps(rec *record) scSizePlan {
	if t := rec.Resp.Question[0].Type; t != dns.RRTypeTXT && t != rrTypeNULL {
		return scSizePlan{base: rec.Size}
	}
	clientEdnsMu.Lock()
	defer clientEdnsMu.Unlock()
	st := clientSize[rec.ClientID]
	if st == nil {
		return scSizePlan{base: scMinInt(rec.Size, scSizeFloor)}
	}
	if st.pendingSize != 0 && time.Now().UnixNano()-st.pendingAt > scSizeTimeout {
		scSizeFailLocked(st)
	}
	plan := scSizePlan{
		base:  scMinInt(rec.Size, st.proven),
		track: st.ceil > st.proven || st.pendingSize != 0 || st.watchUntil != 0,
		fresh: st.freshSn,
	}
	if st.pendingSize == 0 && st.ceil > st.proven {
		if probe := scMinInt(rec.Size, st.ceil); probe > plan.base {
			plan.probe = probe
		}
	}
	return plan
}

// scSizeNextLocked memilih ukuran probe berikut (pencarian biner).
func scSizeNextLocked(st *scSizeState) {
	st.ceil = (st.proven + st.failedAt) / 2
	if st.ceil > st.top {
		st.ceil = st.top
	}
	if st.ceil-st.proven < scSizeMinStep {
		st.ceil = st.proven
	}
}

// scSizeFailLocked: probe tidak terbukti sampai sebelum tenggat.
func scSizeFailLocked(st *scSizeState) {
	failed := st.pendingSize
	st.pendingSize = 0
	st.fails++
	if failed >= st.top && st.fails < scSizeTopTries {
		return
	}
	st.fails = 0
	if failed < st.failedAt {
		st.failedAt = failed
	}
	scSizeNextLocked(st)
	if st.ceil == st.proven && st.sess != nil {
		log.Printf("session %08x respons dibatasi %d byte (respons %d byte tidak sampai ke klien)", st.sess.GetConv(), st.proven, st.failedAt)
	}
}

// scSizeExtend: paket p tidak muat di batas terbukti. Kalau probe diizinkan,
// p membawa data baru (segmen PUSH yang belum pernah dikirim), dan p muat di
// ruang probe, respons ini dijadikan probe dengan menaikkan batasnya sekali.
func scSizeExtend(limit, extra *int, probing *bool, p []byte, fresh uint32) bool {
	if *extra <= 0 || *limit+*extra < 0 || !scKCPHasFreshPush(p, fresh) {
		return false
	}
	*limit += *extra
	*extra = 0
	*probing = true
	return true
}

// scPayloadHasFreshPush: payload respons (paket berawalan panjang 2 byte)
// memuat segmen PUSH transmisi pertama.
func scPayloadHasFreshPush(payload []byte, fresh uint32) bool {
	for len(payload) >= 2 {
		n := int(binary.BigEndian.Uint16(payload))
		payload = payload[2:]
		if n > len(payload) {
			return false
		}
		if scKCPHasFreshPush(payload[:n], fresh) {
			return true
		}
		payload = payload[n:]
	}
	return false
}

// scKCPHasFreshPush memeriksa apakah paket KCP p memuat segmen PUSH dengan
// sn >= fresh (transmisi pertama).
func scKCPHasFreshPush(p []byte, fresh uint32) bool {
	for off := 0; off+scKCPOverhead <= len(p); {
		if p[off+4] == scKCPCmdPush && int32(binary.LittleEndian.Uint32(p[off+12:])-fresh) >= 0 {
			return true
		}
		n := binary.LittleEndian.Uint32(p[off+20:])
		if uint64(n) > uint64(len(p)-off-scKCPOverhead) {
			return false
		}
		off += scKCPOverhead + int(n)
	}
	return false
}

// scSizePad mengisi payload probe dengan satu paket nol sampai limit, supaya
// respons tepat seukuran probe dan buktinya berlaku untuk ukuran itu.
func scSizePad(payload *bytes.Buffer, limit int) {
	n := limit - payload.Len() - 2
	if n < 1 || n > len(scZeros) {
		return
	}
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(n))
	payload.Write(prefix[:])
	payload.Write(scZeros[:n])
}

// scSizeSent dipanggil sebelum respons dikirim, selama sesi diuji atau saat
// respons ini probe (probe = ukuran probe, 0 = bukan probe). payload = paket
// berawalan panjang 2 byte dari sendLoop, size = ukuran wire. Setiap segmen
// PUSH membatalkan catatan probe lama untuk sn yang sama (transmisi ulang).
// Kalau respons ini probe, hanya segmen transmisi pertama yang dicatat: una
// klien yang melewati segmen kiriman ulang tidak membuktikan probe ini sampai.
func scSizeSent(cid turbotunnel.ClientID, payload []byte, size, probe int) {
	if probe > size {
		size = probe
	}
	clientEdnsMu.Lock()
	defer clientEdnsMu.Unlock()
	st := clientSize[cid]
	if st == nil {
		return
	}
	probing := probe > 0 && size > st.proven
	added := 0
	for len(payload) >= 2 {
		n := int(binary.BigEndian.Uint16(payload))
		payload = payload[2:]
		if n > len(payload) {
			break
		}
		p := payload[:n]
		payload = payload[n:]
		for off := 0; off+scKCPOverhead <= len(p); {
			l := binary.LittleEndian.Uint32(p[off+20:])
			if p[off+4] == scKCPCmdPush {
				ts := binary.LittleEndian.Uint32(p[off+8:])
				sn := binary.LittleEndian.Uint32(p[off+12:])
				for i := range st.sn {
					if st.sizes[i] != 0 && st.sn[i] == sn {
						st.sizes[i] = 0
					}
				}
				if int32(sn-st.freshSn) >= 0 {
					if probing && added < scSizePerProbe {
						st.sn[st.next], st.ts[st.next], st.sizes[st.next] = sn, ts, size
						st.next = (st.next + 1) % scSizeRing
						added++
					}
					st.freshSn = sn + 1
				}
			}
			if uint64(l) > uint64(len(p)-off-scKCPOverhead) {
				break
			}
			off += scKCPOverhead + int(l)
		}
	}
	if added > 0 {
		now := time.Now().UnixNano()
		st.pendingSize = size
		st.pendingAt = now
		st.watchUntil = now + scSizeWatchFor
	}
}

// scSizeCheckClient membaca header segmen KCP dari klien yang sedang diuji.
// Probe terbukti kalau una klien melewati sn segmennya atau ada ACK dengan
// sn+ts yang sama; batas dan MTU sesi lalu naik.
func scSizeCheckClient(cid turbotunnel.ClientID, p []byte) {
	if len(p) < scKCPOverhead {
		return
	}
	clientEdnsMu.Lock()
	st := clientSize[cid]
	if st == nil {
		clientEdnsMu.Unlock()
		return
	}
	best := 0
	for off := 0; off+scKCPOverhead <= len(p); {
		cmd := p[off+4]
		ts := binary.LittleEndian.Uint32(p[off+8:])
		sn := binary.LittleEndian.Uint32(p[off+12:])
		una := binary.LittleEndian.Uint32(p[off+16:])
		l := binary.LittleEndian.Uint32(p[off+20:])
		for i := range st.sn {
			if st.sizes[i] == 0 {
				continue
			}
			if int32(una-st.sn[i]) > 0 || (cmd == scKCPCmdAck && sn == st.sn[i] && ts == st.ts[i]) {
				if st.sizes[i] > best {
					best = st.sizes[i]
				}
				st.sizes[i] = 0
			}
		}
		if uint64(l) > uint64(len(p)-off-scKCPOverhead) {
			break
		}
		off += scKCPOverhead + int(l)
	}
	if best == 0 {
		clientEdnsMu.Unlock()
		return
	}
	if best >= st.pendingSize {
		st.pendingSize = 0
		st.fails = 0
	}
	if best <= st.proven {
		clientEdnsMu.Unlock()
		return
	}
	st.proven = best
	if st.failedAt <= st.proven {
		st.failedAt = st.top + 1
	}
	scSizeNextLocked(st)
	if st.pendingSize == 0 && st.ceil <= st.proven {
		st.watchUntil = 0
	}
	sess, cur, proven := st.sess, st.mtu, st.proven
	clientEdnsMu.Unlock()
	if sess == nil {
		return
	}
	m := computeMaxEncodedPayload(proven) - 2
	if m > scMTUCeil {
		m = scMTUCeil
	}
	if m <= cur {
		return
	}
	clientEdnsMu.Lock()
	if clientSize[cid] != st || m <= st.mtu {
		clientEdnsMu.Unlock()
		return
	}
	st.mtu = m
	clientEdnsMu.Unlock()
	sess.SetMtu(m)
	log.Printf("session %08x mtu %d (respons %d byte terbukti sampai)", sess.GetConv(), m, proven)
}

func scMinInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
''')


patch_response_size(mod)

# sc-fast12: SlowDNS untuk Xray lewat domain NS kedua. Satu proses dnstt dan
# satu kunci melayani dua domain: query untuk -xray-domain menandai ClientID
# sebagai jalur Xray, dan stream sesi itu diteruskan ke inbound WebSocket Xray
# lokal sesuai path di baris permintaan HTTP pertama (-xray-route). Jalur SSH
# tetap ke Dropbear seperti sebelumnya. ON/OFF tiap jalur dibaca dari file state
# helper (ROUTE_SSH/ROUTE_XRAY), dicek paling sering tiap 3 detik, tanpa restart:
# query jalur yang OFF dijawab NXDOMAIN tanpa membuat sesi KCP.
def patch_xray_route(mod):
    path = os.path.join(mod, 'dnstt-server', 'main.go')
    src = io.open(path, encoding='utf-8').read()
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise RuntimeError('route anchor count %d: %r' % (src.count(old), old[:90]))
        src = src.replace(old, new)
    replace('\tflag.StringVar(&scOnlineSocket, "sc-online", "", "read SC session monitor Unix socket")\n',
            '\tflag.StringVar(&scOnlineSocket, "sc-online", "", "read SC session monitor Unix socket")\n'
            '\tscRouteFlags()\n')
    replace('\t\terr = run(privkey, domain, upstream, dnsConn)\n',
            '\t\tif err := scRouteSetup(domain); err != nil {\n'
            '\t\t\tfmt.Fprintf(os.Stderr, "%v\\n", err)\n'
            '\t\t\tos.Exit(1)\n'
            '\t\t}\n'
            '\t\terr = run(privkey, domain, upstream, dnsConn)\n')
    replace('\tprefix, ok := question.Name.TrimSuffix(domain)\n',
            '\tprefix, ok := scTrimTunnelDomain(question.Name, domain)\n')
    replace('\t\tresp, payload := responseFor(&query, domain)\n',
            '\t\tresp, payload := responseFor(&query, domain)\n'
            '\t\t// Jalur yang OFF: NXDOMAIN tanpa sesi KCP (hemat CPU).\n'
            '\t\troute := scQueryRoute(&query, domain)\n'
            '\t\tif route == scRouteRefused {\n'
            '\t\t\tif resp != nil && resp.Rcode() == dns.RcodeNoError {\n'
            '\t\t\t\tresp.Flags |= dns.RcodeNameError\n'
            '\t\t\t}\n'
            '\t\t\tpayload = nil\n'
            '\t\t}\n')
    replace('\t\t\twatch := clientEdnsRecord(clientID, size, query.Question[0].Type)\n',
            '\t\t\twatch := clientEdnsRecord(clientID, size, query.Question[0].Type, uint16(route))\n')
    replace('        if len(kinds) != 0 { clientKinds[cid] = kinds[0] }\n',
            '        if len(kinds) != 0 { clientKinds[cid] = kinds[0] }\n'
            '\t\tif len(kinds) > 1 && kinds[1] == scRouteXray {\n'
            '\t\t\tclientRoute[cid] = scRouteXray\n'
            '\t\t}\n')
    replace('\tdelete(clientSize, cid)\n\tclientEdnsMu.Unlock()\n',
            '\tdelete(clientSize, cid)\n\tdelete(clientRoute, cid)\n\tclientEdnsMu.Unlock()\n')
    replace('\t\t\terr := handleStream(stream, upstream, conn.GetConv(), clientID)\n',
            '\t\t\terr := scHandleStream(conn, stream, upstream, clientID)\n')
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)

    gpath = os.path.join(mod, 'dnstt-server', 'sc_guard.go')
    gsrc = io.open(gpath, encoding='utf-8').read()
    old = '\t\t\tdelete(clientSize, k)\n'
    if gsrc.count(old) != 1:
        raise RuntimeError('route sweep anchor count: ' + str(gsrc.count(old)))
    gsrc = gsrc.replace(old, old + '\t\t\tdelete(clientRoute, k)\n')
    io.open(gpath, 'w', encoding='utf-8', newline='\n').write(gsrc)

    # Monitor sesi: stream Xray ikut dicatat sebagai baris "X|..." (hanya ada
    # kalau -xray-domain dipasang, jadi pembaca lama tidak pernah melihatnya).
    spath = os.path.join(mod, 'dnstt-server', 'sc_sessions.go')
    ssrc = io.open(spath, encoding='utf-8').read()
    old = '    scPruneEndedLocked(time.Now().UnixNano())\n    for _, s := range scEnded {\n'
    if ssrc.count(old) != 1:
        raise RuntimeError('route monitor anchor count: ' + str(ssrc.count(old)))
    ssrc = ssrc.replace(old,
        '    for _, s := range scXSessions {\n'
        '        fmt.Fprintf(&b, "X|%d|%s|%d|%d|%d\\n", s.port, s.clientID, atomic.LoadUint64(&s.up), s.started, atomic.LoadUint64(&s.down))\n'
        '    }\n' + old)
    io.open(spath, 'w', encoding='utf-8', newline='\n').write(ssrc)

    io.open(os.path.join(mod, 'dnstt-server', 'sc_route.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Jalur SlowDNS kedua untuk Xray (sc-fast12).
//
// Satu proses dan satu kunci melayani dua domain NS. Query untuk -xray-domain
// menandai ClientID sebagai jalur Xray (tanda pertama yang menang); stream sesi
// itu dibaca baris permintaan HTTP-nya ("GET /vless HTTP/1.1"), lalu
// diteruskan apa adanya ke inbound WebSocket Xray lokal milik path itu
// (-xray-route). Tujuan wajib alamat loopback, jadi salah konfigurasi tidak
// membuka proxy ke luar. Koneksi masuk langsung ke port inbound, sehingga log
// akses Xray mencatat port sumber dnstt dan tracker xray-live bisa memetakan
// stream ke akun; kuota tetap dari statistik per akun Xray.
//
// The route switches are reloaded from -routes-file at most once every 3 seconds.
// Without ROUTE_HC, the HC endpoint follows ROUTE_SSH for older state files.
// The file is read again only when its size or modification time changes.
const (
	scRouteSSH     = 0
	scRouteXray    = 1
	scRouteRefused = -1

	scXrayHeadTimeout  = 20 * time.Second
	scXrayHeadMax      = 2048
	scRoutesCheckEvery = int64(3 * time.Second)
	scRoutesFileMax    = 64 << 10
)

var (
	scXrayDomainFlag string
	scXrayRouteFlag  string
	scRoutesFileFlag string

	scXrayDomain dns.Name
	scXrayRoutes map[string]string

	// Nilai nol = ON: jalur yang belum disetel (mis. test yang memanggil
	// recvLoop langsung) tidak pernah mati diam-diam.
	scRouteSSHOff  atomic.Bool
	scRouteXrayOff atomic.Bool
	scRouteHCOff   atomic.Bool

	// Hanya disentuh goroutine recvLoop (dan scRouteSetup sebelum goroutine mulai).
	scRoutesNextCheck atomic.Int64
	scRoutesReloadMu sync.Mutex
	scRoutesModTime   int64
	scRoutesSize      int64

	// Dijaga clientEdnsMu; hanya jalur Xray yang disimpan (tidak ada = SSH).
	clientRoute = make(map[turbotunnel.ClientID]uint16)

	errSCRouteDisabled = errors.New("jalur SlowDNS ini sedang OFF")

	// Stream jalur Xray untuk monitor sesi (baris "X|"), dijaga scSessionsMu.
	scXSessions = make(map[int]*scSession)
)

func scRouteFlags() {
	flag.StringVar(&scXrayDomainFlag, "xray-domain", "", "second tunnel domain whose sessions are forwarded to Xray")
	flag.StringVar(&scXrayRouteFlag, "xray-route", "", "Xray WebSocket routes PATH=HOST:PORT[,PATH=HOST:PORT...] (loopback only)")
	flag.StringVar(&scRoutesFileFlag, "routes-file", "", "file with ROUTE_SSH/ROUTE_XRAY/ROUTE_HC switches (0/1), re-read when it changes")
}

// scParseXrayRoutes: "/vmess=127.0.0.1:10001,/vless=127.0.0.1:10002".
func scParseXrayRoutes(raw string) (map[string]string, error) {
	routes := make(map[string]string)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("xray-route %q: format PATH=HOST:PORT", item)
		}
		path, addr := item[:eq], item[eq+1:]
		if !strings.HasPrefix(path, "/") || len(path) > 128 || strings.ContainsAny(path, " ?#\t") {
			return nil, fmt.Errorf("xray-route %q: path tidak valid", item)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || port == "" || port == "0" {
			return nil, fmt.Errorf("xray-route %q: alamat tidak valid", item)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("xray-route %q: tujuan wajib alamat loopback", item)
		}
		routes[path] = addr
	}
	if len(routes) == 0 {
		return nil, errors.New("xray-route kosong")
	}
	return routes, nil
}

// scRouteSetup dipanggil sekali setelah flag dibaca, sebelum goroutine mulai.
func scRouteSetup(domain dns.Name) error {
	scRouteSSHOff.Store(false)
	scRouteXrayOff.Store(false)
	scRouteHCOff.Store(false)
	scXrayDomain = nil
	scXrayRoutes = nil
	if scXrayDomainFlag == "" {
		if scXrayRouteFlag != "" {
			return errors.New("-xray-route butuh -xray-domain")
		}
	} else {
		name, err := dns.ParseName(scXrayDomainFlag)
		if err != nil || len(name) == 0 {
			return fmt.Errorf("invalid xray domain %+q: %v", scXrayDomainFlag, err)
		}
		if scNameEqualFold(name, domain) {
			return errors.New("xray-domain tidak boleh sama dengan domain SSH")
		}
		routes, err := scParseXrayRoutes(scXrayRouteFlag)
		if err != nil {
			return err
		}
		scXrayDomain, scXrayRoutes = name, routes
		log.Printf("xray route: %s (%d path)", name, len(routes))
	}
	scRoutesNextCheck.Store(0)
	scRoutesMaybeReload(time.Now().UnixNano())
	return nil
}

// scLabelEqualFold: label sama, huruf ASCII tanpa membedakan besar-kecil.
// Tanpa alokasi (bytes.ToLower membuat salinan per label).
func scLabelEqualFold(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

func scNameEqualFold(a, b dns.Name) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !scLabelEqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

func scNameHasSuffix(name, suffix dns.Name) bool {
	if len(suffix) == 0 || len(name) < len(suffix) {
		return false
	}
	off := len(name) - len(suffix)
	for i := range suffix {
		if !scLabelEqualFold(name[off+i], suffix[i]) {
			return false
		}
	}
	return true
}

// scXrayWins: name milik domain Xray (domain yang lebih spesifik menang kalau
// keduanya cocok, misalnya x.ns.contoh.com di bawah ns.contoh.com).
func scXrayWins(name, domain dns.Name) bool {
	if len(scXrayDomain) == 0 || !scNameHasSuffix(name, scXrayDomain) {
		return false
	}
	return len(scXrayDomain) > len(domain) || !scNameHasSuffix(name, domain)
}

// scTrimTunnelDomain menggantikan name.TrimSuffix(domain) di responseFor.
func scTrimTunnelDomain(name, domain dns.Name) (dns.Name, bool) {
	if scXrayWins(name, domain) {
		return name[:len(name)-len(scXrayDomain)], true
	}
	return name.TrimSuffix(domain)
}

// scQueryRoute: jalur query ini, atau scRouteRefused kalau jalurnya OFF.
// Dipanggil hanya dari recvLoop.
func scQueryRoute(query *dns.Message, domain dns.Name) int {
	scRoutesMaybeReload(0)
	route := scRouteSSH
	if len(query.Question) == 1 && scXrayWins(query.Question[0].Name, domain) {
		route = scRouteXray
	}
	if route == scRouteXray && scRouteXrayOff.Load() || route == scRouteSSH && scRouteSSHOff.Load() {
		return scRouteRefused
	}
	return route
}

// scRoutesMaybeReload membaca ulang -routes-file kalau berubah. now 0 = ambil
// jam sendiri (sekali per query; murah dibanding parsing DNS).
func scRoutesMaybeReload(now int64) {
	if scRoutesFileFlag == "" {
		return
	}
	if now == 0 {
		now = time.Now().UnixNano()
	}
	if now < scRoutesNextCheck.Load() || !scRoutesReloadMu.TryLock() {
		return
	}
	defer scRoutesReloadMu.Unlock()
	if now < scRoutesNextCheck.Load() {
		return
	}
	scRoutesNextCheck.Store(now + scRoutesCheckEvery)
	st, err := os.Stat(scRoutesFileFlag)
	if err != nil || !st.Mode().IsRegular() || st.Size() > scRoutesFileMax {
		return
	}
	if st.ModTime().UnixNano() == scRoutesModTime && st.Size() == scRoutesSize {
		return
	}
	data, err := os.ReadFile(scRoutesFileFlag)
	if err != nil {
		return
	}
	scRoutesModTime, scRoutesSize = st.ModTime().UnixNano(), st.Size()
	sshOn, xrayOn, hcOn := scParseRoutes(data)
	sshChanged := scRouteSSHOff.Swap(!sshOn) != !sshOn
	xrayChanged := scRouteXrayOff.Swap(!xrayOn) != !xrayOn
	hcChanged := scRouteHCOff.Swap(!hcOn) != !hcOn
	if sshChanged || xrayChanged || hcChanged {
		log.Printf("jalur SlowDNS: ssh %s, xray %s, http custom %s", scOnOff(sshOn), scOnOff(xrayOn), scOnOff(hcOn))
	}
}

func scParseRoutes(data []byte) (sshOn, xrayOn, hcOn bool) {
	sshOn, xrayOn = true, true
	var hasHC bool
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		switch {
		case bytes.Equal(line, []byte("ROUTE_SSH=0")):
			sshOn = false
		case bytes.Equal(line, []byte("ROUTE_XRAY=0")):
			xrayOn = false
		case bytes.Equal(line, []byte("ROUTE_HC=1")):
			hcOn, hasHC = true, true
		case bytes.Equal(line, []byte("ROUTE_HC=0")):
			hcOn, hasHC = false, true
		}
	}
	if !hasHC {
		hcOn = sshOn
	}
	return
}

func scOnOff(on bool) string {
	if on {
		return "ON"
	}
	return "OFF"
}

func scSessionRoute(conn *kcp.UDPSession) int {
	cid, ok := conn.RemoteAddr().(turbotunnel.ClientID)
	if !ok {
		return scRouteSSH
	}
	clientEdnsMu.Lock()
	route := clientRoute[cid]
	clientEdnsMu.Unlock()
	if route == scRouteXray {
		return scRouteXray
	}
	return scRouteSSH
}

// scHandleStream menggantikan handleStream di acceptStreams.
func scHandleStream(conn *kcp.UDPSession, stream *smux.Stream, upstream, clientID string) error {
	if scSessionRoute(conn) == scRouteXray {
		if scRouteXrayOff.Load() {
			return errSCRouteDisabled
		}
		return scHandleXrayStream(stream, conn.GetConv(), clientID)
	}
	if scRouteSSHOff.Load() {
		return errSCRouteDisabled
	}
	return handleStream(stream, upstream, conn.GetConv(), clientID)
}

// scXrayTarget: tujuan untuk baris permintaan "GET /path?query HTTP/1.1".
func scXrayTarget(line []byte) (string, bool) {
	if !bytes.HasPrefix(line, []byte("GET ")) {
		return "", false
	}
	rest := line[4:]
	sp := bytes.IndexByte(rest, ' ')
	if sp <= 0 || !bytes.HasPrefix(rest[sp+1:], []byte("HTTP/1.")) {
		return "", false
	}
	path := rest[:sp]
	if i := bytes.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	addr, ok := scXrayRoutes[string(path)]
	return addr, ok
}

func scTrackXrayStream(conn *net.TCPConn, clientID string) *scSession {
	if !scMonitorEnabled || len(clientID) != 16 {
		return nil
	}
	addr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil
	}
	s := &scSession{port: addr.Port, clientID: clientID, started: time.Now().UnixNano()}
	scSessionsMu.Lock()
	scXSessions[s.port] = s
	scSessionsMu.Unlock()
	return s
}

func scUntrackXrayStream(s *scSession) {
	if s == nil {
		return
	}
	scSessionsMu.Lock()
	if scXSessions[s.port] == s {
		delete(scXSessions, s.port)
	}
	scSessionsMu.Unlock()
}

// scHandleXrayStream meneruskan stream WebSocket Xray ke inbound lokal milik
// path-nya. Baris pertama dibaca dengan tenggat; byte permintaan diteruskan
// utuh (Xray sendiri yang menjawab upgrade WebSocket).
func scHandleXrayStream(stream *smux.Stream, conv uint32, clientID string) error {
	stream.SetReadDeadline(time.Now().Add(scXrayHeadTimeout))
	br := bufio.NewReaderSize(stream, scXrayHeadMax)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("stream %08x:%d xray request: %v", conv, stream.ID(), err)
	}
	target, ok := scXrayTarget(line)
	if !ok {
		return fmt.Errorf("stream %08x:%d xray path tidak dikenal", conv, stream.ID())
	}
	head := append([]byte(nil), line...)
	stream.SetReadDeadline(time.Time{})

	dialer := net.Dialer{Timeout: upstreamDialTimeout}
	upstreamConn, err := dialer.Dial("tcp", target)
	if err != nil {
		return fmt.Errorf("stream %08x:%d connect xray: %v", conv, stream.ID(), err)
	}
	defer upstreamConn.Close()
	upstreamTCPConn := upstreamConn.(*net.TCPConn)
	tracked := scTrackXrayStream(upstreamTCPConn, clientID)
	defer scUntrackXrayStream(tracked)

	up := scSessionWriter(upstreamTCPConn, tracked)
	if _, err := up.Write(head); err != nil {
		return fmt.Errorf("stream %08x:%d write xray: %v", conv, stream.ID(), err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(scStreamWriter(stream, tracked), upstreamTCPConn)
		if err != nil && err != io.EOF && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy stream←xray: %v", conv, stream.ID(), err)
		}
		upstreamTCPConn.CloseRead()
		stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(up, br)
		if err != nil && err != io.EOF && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy xray←stream: %v", conv, stream.ID(), err)
		}
		upstreamTCPConn.CloseWrite()
	}()
	wg.Wait()
	return nil
}
''')


patch_xray_route(mod)

# sc-fast13 (V.1FSC.136): hemat CPU per query tanpa mengubah format DNS yang
# dilihat klien. (1) -udp boleh beberapa alamat (pisah koma): bind langsung
# IP:53 + port listen cadangan dalam satu proses; tiap query membawa soket
# asalnya dan dijawab dari soket yang sama, tetap satu sendLoop. (2) sendLoop
# memakai satu timer untuk semua query (dulu time.NewTimer per query) dan paket
# kedua dst. diambil tanpa blok (dulu timer.Reset(0) per respons). Semantik
# sama: satu jawaban per query, paket pertama ditunggu sampai maxResponseDelay
# atau sampai query baru datang. (3) Batch recvmmsg/sendmmsg (Linux,
# SLOWDNS_UDP_BATCH, default mati); batch dikirim sebelum sendLoop menunggu,
# jadi jawaban tidak tertahan. (4) Query yang dibuang karena antrean jawaban
# penuh dihitung dan diringkas per menit; log per query dibatasi 5 baris per
# menit per jenis. (5) Satu alokasi untuk nama+payload query, panjang paket
# ditulis tanpa binary.Write.
def patch_cpu_saver(mod):
    path = os.path.join(mod, 'dnstt-server', 'main.go')
    src = io.open(path, encoding='utf-8').read()
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise RuntimeError('cpu anchor count %d: %r' % (src.count(old), old[:90]))
        src = src.replace(old, new)
    # (1) record membawa soket asal query.
    replace('\tClientID turbotunnel.ClientID\n\tSize     int\n}\n',
            '\tClientID turbotunnel.ClientID\n\tSize     int\n'
            '\tConn     net.PacketConn // soket asal query (nil = soket utama sendLoop)\n}\n')
    # recvLoop: pembaca paket (batch opsional), log dibatasi.
    replace('\tvar buf [4096]byte\n\tfor {\n\t\tn, addr, err := dnsConn.ReadFrom(buf[:])\n'
            '\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\n'
            '\t\t// Got a UDP packet. Try to parse it as a DNS message.\n'
            '\t\tquery, err := dns.MessageFromWireFormat(buf[:n])\n'
            '\t\tif err != nil {\n\t\t\tlog.Printf("cannot parse DNS query: %v", err)\n',
            '\trd := scNewPacketReader(dnsConn)\n\tfor {\n\t\tpkt, addr, err := rd.read()\n'
            '\t\tif err != nil {\n\t\t\treturn err\n\t\t}\n\n'
            '\t\t// Got a UDP packet. Try to parse it as a DNS message.\n'
            '\t\tquery, err := dns.MessageFromWireFormat(pkt)\n'
            '\t\tif err != nil {\n\t\t\tscLogf("cannot parse DNS query: %v", err)\n')
    replace('\t\tn = copy(clientID[:], payload)\n', '\t\tn := copy(clientID[:], payload)\n')
    replace('\t\t\tcase ch <- &record{resp, addr, clientID, size}:\n\t\t\tdefault:\n\t\t\t}\n',
            '\t\t\tcase ch <- &record{resp, addr, clientID, size, dnsConn}:\n\t\t\tdefault:\n'
            '\t\t\t\t// Antrean jawaban penuh: query tidak dijawab (dihitung).\n'
            '\t\t\t\tscRecordDropped()\n\t\t\t}\n')
    for old in ('log.Printf("FORMERR: more than one OPT RR")',
                'log.Printf("BADVERS: EDNS version %d != 0", version)',
                'log.Printf("FORMERR: too few or too many questions (%d)", len(query.Question))',
                'log.Printf("NXDOMAIN: not authoritative for %s", question.Name)',
                'log.Printf("NOTIMPL: unrecognized OPCODE %d", query.Opcode())',
                'log.Printf("NXDOMAIN: base32 decoding: %v", err)',
                'log.Printf("NXDOMAIN: %d bytes are too short to contain a ClientID", n)',
                'log.Printf("resp WireFormat: %v", err)',
                'log.Printf("truncating response of %d bytes to max of %d", len(buf), maxUDPPayload)'):
        replace(old, 'scLogf(' + old[len('log.Printf('):])
    # (5) Nama query: satu alokasi untuk gabungan label dan hasil decode.
    replace('\tencoded := bytes.ToUpper(bytes.Join(prefix, nil))\n'
            '\tpayload := make([]byte, base32Encoding.DecodedLen(len(encoded)))\n',
            '\tencoded, payload := scJoinUpperDecodeBuf(prefix)\n')
    replace('\t\t\t\tbinary.Write(&payload, binary.BigEndian, uint16(len(p)))\n',
            '\t\t\t\tpayload.WriteByte(byte(len(p) >> 8))\n\t\t\t\tpayload.WriteByte(byte(len(p)))\n')
    if 'binary.' not in src:
        replace('\t"encoding/binary"\n', '')
    # (2)+(3) sendLoop.
    replace('\tvar nextRec *record\n\tfor {\n\t\trec := nextRec\n\t\tnextRec = nil\n\n'
            '\t\tif rec == nil {\n\t\t\tvar ok bool\n\t\t\trec, ok = <-ch\n\t\t\tif !ok {\n\t\t\t\tbreak\n\t\t\t}\n\t\t}\n',
            '\tvar nextRec *record\n'
            '\t// Satu timer untuk semua query, dibuat berhenti.\n'
            '\ttimer := time.NewTimer(time.Hour)\n'
            '\ttimer.Stop()\n'
            '\tw := scNewPacketWriter()\n'
            '\tfor {\n\t\trec := nextRec\n\t\tnextRec = nil\n\n'
            '\t\tif rec == nil {\n\t\t\tvar ok bool\n'
            '\t\t\tselect {\n'
            '\t\t\tcase rec, ok = <-ch:\n'
            '\t\t\tdefault:\n'
            '\t\t\t\t// Tidak ada query menunggu: kirim batch tertunda dulu.\n'
            '\t\t\t\tif err := w.flush(); err != nil {\n\t\t\t\t\treturn err\n\t\t\t\t}\n'
            '\t\t\t\trec, ok = <-ch\n'
            '\t\t\t}\n'
            '\t\t\tif !ok {\n\t\t\t\tbreak\n\t\t\t}\n\t\t}\n')
    replace('\t\t\ttimer := time.NewTimer(maxResponseDelay)\n\t\t\ttimerExpired := false\n\t\t\tfor {\n',
            '\t\t\t// waiting = timer sedang jalan untuk query ini.\n'
            '\t\t\twaiting, first := false, true\n\t\t\tfor {\n')
    replace('\t\t\t\t\tdefault:\n'
            '\t\t\t\t\t\tselect {\n'
            '\t\t\t\t\t\tcase p = <-unstash:\n'
            '\t\t\t\t\t\tcase p = <-outgoing:\n'
            '\t\t\t\t\t\tcase <-timer.C:\n'
            '\t\t\t\t\t\t\ttimerExpired = true\n'
            '\t\t\t\t\t\tcase nextRec = <-ch:\n',
            '\t\t\t\t\tdefault:\n'
            '\t\t\t\t\t\tif !first {\n'
            '\t\t\t\t\t\t\t// Paket kedua dst. harus sudah tersedia\n'
            '\t\t\t\t\t\t\t// (p kosong = respons ini selesai).\n'
            '\t\t\t\t\t\t\tbreak\n'
            '\t\t\t\t\t\t}\n'
            '\t\t\t\t\t\tif !waiting {\n'
            '\t\t\t\t\t\t\t// Akan menunggu: kirim batch tertunda dulu.\n'
            '\t\t\t\t\t\t\tif err := w.flush(); err != nil {\n'
            '\t\t\t\t\t\t\t\treturn err\n'
            '\t\t\t\t\t\t\t}\n'
            '\t\t\t\t\t\t\ttimer.Reset(maxResponseDelay)\n'
            '\t\t\t\t\t\t\twaiting = true\n'
            '\t\t\t\t\t\t}\n'
            '\t\t\t\t\t\tselect {\n'
            '\t\t\t\t\t\tcase p = <-unstash:\n'
            '\t\t\t\t\t\tcase p = <-outgoing:\n'
            '\t\t\t\t\t\tcase <-timer.C:\n'
            '\t\t\t\t\t\t\twaiting = false\n'
            '\t\t\t\t\t\tcase nextRec = <-ch:\n')
    replace('\t\t\t\t// We wait for the first packet in a bundle\n'
            '\t\t\t\t// only. The second and later packets must be\n'
            '\t\t\t\t// immediately available or they will be omitted\n'
            '\t\t\t\t// from this bundle.\n'
            '\t\t\t\tif !timerExpired && !timer.Stop() {\n'
            '\t\t\t\t\t<-timer.C\n'
            '\t\t\t\t}\n'
            '\t\t\t\ttimer.Reset(0)\n'
            '\t\t\t\ttimerExpired = false\n\n'
            '\t\t\t\tif len(p) == 0 {\n'
            '\t\t\t\t\t// timer expired or receive on ch, we\n'
            '\t\t\t\t\t// are done with this response.\n'
            '\t\t\t\t\tbreak\n'
            '\t\t\t\t}\n',
            '\t\t\t\t// We wait for the first packet in a bundle\n'
            '\t\t\t\t// only. The second and later packets must be\n'
            '\t\t\t\t// immediately available or they will be omitted\n'
            '\t\t\t\t// from this bundle.\n'
            '\t\t\t\tif len(p) == 0 {\n'
            '\t\t\t\t\t// timer expired or receive on ch, we\n'
            '\t\t\t\t\t// are done with this response.\n'
            '\t\t\t\t\tbreak\n'
            '\t\t\t\t}\n'
            '\t\t\t\tfirst = false\n')
    replace('\t\t\t\tpayload.Write(p)\n\t\t\t}\n\t\t\tif !timerExpired && !timer.Stop() {\n\t\t\t\t<-timer.C\n\t\t\t}\n',
            '\t\t\t\tpayload.Write(p)\n\t\t\t}\n'
            '\t\t\t// Timer yang belum diterima dihentikan (Go >= 1.23: nilai\n'
            '\t\t\t// basi tidak pernah terkirim; sebelumnya dikuras di sini).\n'
            '\t\t\tif waiting && !timer.Stop() {\n\t\t\t\tselect {\n\t\t\t\tcase <-timer.C:\n\t\t\t\tdefault:\n\t\t\t\t}\n\t\t\t}\n')
    replace('\t\t// Now we actually send the message as a UDP packet.\n'
            '\t\t_, err = dnsConn.WriteTo(buf, rec.Addr)\n'
            '\t\tif err != nil {\n'
            '\t\t\t// net.ErrClosed means we\'ll never be able to send on\n'
            '\t\t\t// dnsConn, so terminate the loop. Treat all other\n'
            '\t\t\t// errors as temporary and simply log them.\n'
            '\t\t\tif errors.Is(err, net.ErrClosed) {\n'
            '\t\t\t\treturn err\n'
            '\t\t\t}\n'
            '\t\t\tlog.Printf("WriteTo error: %v", err)\n'
            '\t\t\tcontinue\n'
            '\t\t}\n'
            '\t}\n'
            '\treturn nil\n}\n',
            '\t\t// Now we actually send the message as a UDP packet, from the\n'
            '\t\t// socket that received the query (sc-fast13). Without batch\n'
            '\t\t// this is a plain WriteTo; errors other than a closed socket\n'
            '\t\t// are logged (rate-limited) and the packet is skipped.\n'
            '\t\tconn := rec.Conn\n'
            '\t\tif conn == nil {\n'
            '\t\t\tconn = dnsConn\n'
            '\t\t}\n'
            '\t\tif err := w.send(conn, buf, rec.Addr); err != nil {\n'
            '\t\t\treturn err\n'
            '\t\t}\n'
            '\t}\n'
            '\treturn w.flush()\n}\n')
    # run(): soket tambahan (-udp beberapa alamat) dan laporan per menit.
    replace('func run(privkey []byte, domain dns.Name, upstream string, dnsConn net.PacketConn) error {\n'
            '\tdefer dnsConn.Close()\n',
            'func run(privkey []byte, domain dns.Name, upstream string, dnsConn net.PacketConn, extraConns ...net.PacketConn) error {\n'
            '\tdefer dnsConn.Close()\n'
            '\tfor _, c := range extraConns {\n'
            '\t\tdefer c.Close()\n'
            '\t}\n')
    replace('\tch := make(chan *record, 100)\n\tdefer close(ch)\n',
            '\tch := make(chan *record, 100)\n\tdefer close(ch)\n'
            '\tstopReport := make(chan struct{})\n'
            '\tdefer close(stopReport)\n'
            '\tgo scCPUReport(cap(ch), stopReport)\n')
    replace('\t\terr := recvLoop(domain, dnsConn, ttConn, ch)\n'
            '\t\tif err != nil {\n'
            '\t\t\tlog.Printf("recvLoop: %v", err)\n'
            '\t\t}\n'
            '\t}()\n',
            '\t\terr := recvLoop(domain, dnsConn, ttConn, ch)\n'
            '\t\tif err != nil {\n'
            '\t\t\tlog.Printf("recvLoop: %v", err)\n'
            '\t\t}\n'
            '\t}()\n'
            '\tfor _, c := range extraConns {\n'
            '\t\tc := c\n'
            '\t\tgo func() {\n'
            '\t\t\tdefer done()\n'
            '\t\t\terr := recvLoop(domain, c, ttConn, ch)\n'
            '\t\t\tif err != nil {\n'
            '\t\t\t\tlog.Printf("recvLoop %v: %v", c.LocalAddr(), err)\n'
            '\t\t\t}\n'
            '\t\t}()\n'
            '\t}\n')
    # main(): -udp daftar alamat.
    replace('\tflag.StringVar(&udpAddr, "udp", "", "UDP address to listen on (required)")\n',
            '\tflag.StringVar(&udpAddr, "udp", "", "UDP address(es) to listen on, comma-separated (required)")\n')
    replace('\t\tdnsConn, err := net.ListenPacket("udp", udpAddr)\n'
            '\t\tif err != nil {\n'
            '\t\t\tfmt.Fprintf(os.Stderr, "opening UDP listener: %v\\n", err)\n'
            '\t\t\tos.Exit(1)\n'
            '\t\t}\n'
            '\t\tscSetUDPReadBuffer(dnsConn)\n',
            '\t\tdnsConn, scExtraConns, err := scListenUDP(udpAddr)\n'
            '\t\tif err != nil {\n'
            '\t\t\tfmt.Fprintf(os.Stderr, "opening UDP listener: %v\\n", err)\n'
            '\t\t\tos.Exit(1)\n'
            '\t\t}\n')
    replace('\t\terr = run(privkey, domain, upstream, dnsConn)\n',
            '\t\terr = run(privkey, domain, upstream, dnsConn, scExtraConns...)\n')
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)
    io.open(os.path.join(mod, 'dnstt-server', 'sc_cpu.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Hemat CPU per query (sc-fast13, V.1FSC.136).
//
// - Log per query dibatasi: tiap format log paling banyak scLogBurst baris per
//   menit, sisanya hanya dihitung lalu diringkas sekali per menit. Banjir
//   query scanner ke UDP 53 dulu menulis satu baris journal per query.
// - Query yang dibuang karena antrean jawaban (record) penuh dihitung dan
//   diringkas tiap menit, sebagai dasar sebelum kapasitasnya diubah.
// - -udp menerima beberapa alamat (pisah koma): bind langsung IP:53 plus port
//   listen cadangan dalam satu proses, jadi sesi dan kunci tetap satu.
// - Batch recvmmsg/sendmmsg (Linux, SLOWDNS_UDP_BATCH=2..64, default mati).
const (
	scLogBurst       = 5
	scUDPBatchMax    = 64
	scUDPReadBufSize = 4096
)

var (
	scLogMu      sync.Mutex
	scLogCounts  = map[string]*scLogCount{}
	scRecordDrop uint64
)

type scLogCount struct {
	minute     int64
	shown      int
	suppressed uint64
}

// scLogf menggantikan log.Printf untuk log yang bisa muncul per query/paket.
func scLogf(format string, args ...interface{}) {
	minute := time.Now().Unix() / 60
	scLogMu.Lock()
	c := scLogCounts[format]
	if c == nil {
		c = &scLogCount{minute: minute}
		scLogCounts[format] = c
	}
	if c.minute != minute {
		c.minute = minute
		c.shown = 0
	}
	show := c.shown < scLogBurst
	if show {
		c.shown++
	} else {
		c.suppressed++
	}
	scLogMu.Unlock()
	if show {
		log.Printf(format, args...)
	}
}

func scRecordDropped() { atomic.AddUint64(&scRecordDrop, 1) }

// scCPUReport menulis ringkasan tiap menit: query yang dibuang karena antrean
// jawaban penuh, dan log per query yang tidak ditampilkan.
func scCPUReport(queueCap int, stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		scCPUReportOnce(queueCap)
	}
}

func scCPUReportOnce(queueCap int) {
	if n := atomic.SwapUint64(&scRecordDrop, 0); n > 0 {
		log.Printf("antrean jawaban penuh: %d query dibuang dalam 1 menit terakhir (kapasitas %d)", n, queueCap)
	}
	scLogMu.Lock()
	var lines []string
	for format, c := range scLogCounts {
		if c.suppressed > 0 {
			lines = append(lines, fmt.Sprintf("%d x %q", c.suppressed, format))
			c.suppressed = 0
		}
	}
	scLogMu.Unlock()
	if len(lines) > 0 {
		log.Printf("log per query diringkas (1 menit): %s", strings.Join(lines, ", "))
	}
}

// scJoinUpperDecodeBuf menggabung label nama (huruf besar ASCII) dan
// menyiapkan buffer hasil decode base32 dalam satu alokasi. Dulu tiga alokasi
// per query (bytes.Join, bytes.ToUpper, make). Label DNS tunnel ASCII; byte
// non-ASCII tetap gagal decode base32 seperti sebelumnya.
func scJoinUpperDecodeBuf(labels [][]byte) (encoded, payload []byte) {
	n := 0
	for _, l := range labels {
		n += len(l)
	}
	buf := make([]byte, n+base32Encoding.DecodedLen(n))
	encoded = buf[:0:n]
	for _, l := range labels {
		encoded = append(encoded, l...)
	}
	for i, c := range encoded {
		if 'a' <= c && c <= 'z' {
			encoded[i] = c - ('a' - 'A')
		}
	}
	return encoded, buf[n:]
}

// scListenUDP membuka satu soket per alamat di daftar (pisah koma). Dengan
// beberapa alamat, alamat yang gagal (mis. IP:53 sudah dipakai program lain)
// dilewati dan dilog; gagal semua = error. Soket pertama yang berhasil menjadi
// soket utama.
func scListenUDP(list string) (net.PacketConn, []net.PacketConn, error) {
	var addrs []string
	for _, a := range strings.Split(list, ",") {
		if a = strings.TrimSpace(a); a != "" {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return nil, nil, errors.New("alamat -udp kosong")
	}
	var conns []net.PacketConn
	var firstErr error
	for _, a := range addrs {
		c, err := net.ListenPacket("udp", a)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if len(addrs) > 1 {
				log.Printf("UDP listener %s gagal: %v; dilewati", a, err)
			}
			continue
		}
		scSetUDPReadBuffer(c)
		if len(addrs) > 1 {
			log.Printf("UDP listener %s", c.LocalAddr())
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		return nil, nil, firstErr
	}
	return conns[0], conns[1:], nil
}

// ── Batch UDP ─────────────────────────────────────────────────────────────

// scMsg satu paket di batch baca/tulis.
type scMsg struct {
	buf  []byte
	n    int
	addr net.Addr
}

// scBatchIO: implementasi Linux memakai recvmmsg/sendmmsg (x/net). readBatch
// mengisi ms[i].n dan ms[i].addr; writeBatch mengirim ms[i].buf[:ms[i].n] ke
// ms[i].addr dan mengembalikan jumlah yang terkirim.
type scBatchIO interface {
	readBatch(ms []scMsg) (int, error)
	writeBatch(ms []scMsg) (int, error)
}

// scNewBatchIO diganti test; default = implementasi platform (nil di luar Linux).
var scNewBatchIO = scPlatformBatchIO

// scUDPBatchSize: SLOWDNS_UDP_BATCH 2..64 = paket per syscall, selain itu 0
// (mati, satu paket per syscall seperti dnstt resmi).
func scUDPBatchSize() int {
	raw := strings.TrimSpace(os.Getenv("SLOWDNS_UDP_BATCH"))
	if raw == "" || raw == "0" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 2 || n > scUDPBatchMax {
		log.Printf("SLOWDNS_UDP_BATCH=%q tidak valid (0 atau 2..%d); batch mati", raw, scUDPBatchMax)
		return 0
	}
	return n
}

var (
	scBatchOnce sync.Once
	scBatchN    int
)

func scBatchSize() int {
	scBatchOnce.Do(func() {
		scBatchN = scUDPBatchSize()
		if scBatchN > 0 {
			log.Printf("batch UDP %d paket per syscall", scBatchN)
		}
	})
	return scBatchN
}

// scBatchUnsupported: kernel/seccomp menolak recvmmsg/sendmmsg -> kembali ke
// satu paket per syscall (pola yang sama dengan kcp-go).
func scBatchUnsupported(err error) bool {
	var se *os.SyscallError
	return errors.As(err, &se) && (se.Syscall == "recvmmsg" || se.Syscall == "sendmmsg")
}

// scPacketReader membaca query satu per satu dari soket; dengan batch, satu
// recvmmsg mengisi beberapa query sekaligus lalu dikeluarkan berurutan.
// Buffer dipakai ulang: pemanggil wajib selesai memakai paket sebelum read
// berikutnya (parser DNS menyalin label/RDATA, nextPacket menyalin payload).
type scPacketReader struct {
	conn  net.PacketConn
	buf   [scUDPReadBufSize]byte
	batch scBatchIO
	msgs  []scMsg
	n, i  int
}

func scNewPacketReader(conn net.PacketConn) *scPacketReader {
	r := &scPacketReader{conn: conn}
	if size := scBatchSize(); size > 0 {
		if b := scNewBatchIO(conn); b != nil {
			r.batch = b
			r.msgs = make([]scMsg, size)
			for i := range r.msgs {
				r.msgs[i].buf = make([]byte, scUDPReadBufSize)
			}
		}
	}
	return r
}

func (r *scPacketReader) read() ([]byte, net.Addr, error) {
	if r.batch != nil {
		if r.i < r.n {
			m := &r.msgs[r.i]
			r.i++
			return m.buf[:m.n], m.addr, nil
		}
		n, err := r.batch.readBatch(r.msgs)
		if err == nil && n > 0 {
			r.n, r.i = n, 1
			return r.msgs[0].buf[:r.msgs[0].n], r.msgs[0].addr, nil
		}
		if err != nil && !scBatchUnsupported(err) {
			return nil, nil, err
		}
		if err != nil {
			log.Printf("batch UDP baca tidak didukung (%v); kembali ke satu paket per syscall", err)
		}
		r.batch = nil
	}
	n, addr, err := r.conn.ReadFrom(r.buf[:])
	if err != nil {
		return nil, nil, err
	}
	return r.buf[:n], addr, nil
}

// scPacketWriter mengirim jawaban DNS. Tanpa batch: WriteTo langsung (perilaku
// lama). Dengan batch: jawaban ditahan sampai batch penuh atau sampai sendLoop
// akan menunggu (flush), jadi tidak ada jawaban yang tertahan selama sendLoop
// menganggur. Error kirim selain soket tertutup hanya dilog (dibatasi) dan
// paket itu dilewati, sama seperti WriteTo dulu.
type scPacketWriter struct {
	size    int
	conn    net.PacketConn // soket tujuan batch yang tertunda
	pending []scMsg
	batches map[net.PacketConn]scBatchIO
}

func scNewPacketWriter() *scPacketWriter {
	return &scPacketWriter{size: scBatchSize(), batches: map[net.PacketConn]scBatchIO{}}
}

func scWriteOne(conn net.PacketConn, buf []byte, addr net.Addr) error {
	if _, err := conn.WriteTo(buf, addr); err != nil {
		// net.ErrClosed means we'll never be able to send on dnsConn, so
		// terminate the loop. Treat all other errors as temporary.
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		scLogf("WriteTo error: %v", err)
	}
	return nil
}

func (w *scPacketWriter) send(conn net.PacketConn, buf []byte, addr net.Addr) error {
	if w.size == 0 {
		return scWriteOne(conn, buf, addr)
	}
	if len(w.pending) > 0 && w.conn != conn {
		// Satu batch = satu soket.
		if err := w.flush(); err != nil {
			return err
		}
	}
	w.conn = conn
	w.pending = append(w.pending, scMsg{buf: buf, n: len(buf), addr: addr})
	if len(w.pending) >= w.size {
		return w.flush()
	}
	return nil
}

func (w *scPacketWriter) flush() error {
	if len(w.pending) == 0 {
		return nil
	}
	all := w.pending
	w.pending = w.pending[:0]
	conn := w.conn
	// Jawaban yang sudah dikirim tidak ditahan GC lewat backing array.
	defer func() {
		for i := range all {
			all[i] = scMsg{}
		}
	}()
	b, ok := w.batches[conn]
	if !ok {
		b = scNewBatchIO(conn)
		w.batches[conn] = b
	}
	msgs := all
	for len(msgs) > 0 {
		if b == nil {
			if err := scWriteOne(conn, msgs[0].buf[:msgs[0].n], msgs[0].addr); err != nil {
				return err
			}
			msgs = msgs[1:]
			continue
		}
		n, err := b.writeBatch(msgs)
		if n > 0 {
			msgs = msgs[n:]
		}
		if err == nil {
			if n == 0 {
				// Tidak ada kemajuan tanpa error: kirim satu per satu.
				b = nil
			}
			continue
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if scBatchUnsupported(err) {
			log.Printf("batch UDP kirim tidak didukung (%v); kembali ke satu paket per syscall", err)
			w.batches[conn] = nil
			b = nil
			continue
		}
		// sendmmsg gagal di paket pertama sisa batch (paket sebelumnya sudah
		// terkirim): lewati paket itu, sama seperti WriteTo error dulu.
		scLogf("WriteTo error: %v", err)
		if len(msgs) > 0 {
			msgs = msgs[1:]
		}
	}
	return nil
}
''')
    io.open(os.path.join(mod, 'dnstt-server', 'sc_batch_linux.go'), 'w', encoding='utf-8', newline='\n').write(r'''//go:build linux

package main

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Batch recvmmsg/sendmmsg lewat x/net (sudah dipakai kcp-go untuk hal yang
// sama, jadi tanpa dependensi baru). Soket IPv4 memakai ipv4.PacketConn,
// soket dual-stack/IPv6 memakai ipv6.PacketConn, seperti kcp-go.
type scXConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

type scLinuxBatch struct {
	x  scXConn
	rd []ipv4.Message
	wr []ipv4.Message
}

func scPlatformBatchIO(c net.PacketConn) scBatchIO {
	uc, ok := c.(*net.UDPConn)
	if !ok {
		return nil
	}
	addr, ok := uc.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	var x scXConn
	if addr.IP.To4() != nil {
		x = ipv4.NewPacketConn(uc)
	} else {
		x = ipv6.NewPacketConn(uc)
	}
	return &scLinuxBatch{x: x}
}

func (b *scLinuxBatch) readBatch(ms []scMsg) (int, error) {
	if len(b.rd) != len(ms) {
		b.rd = make([]ipv4.Message, len(ms))
		for i := range b.rd {
			b.rd[i].Buffers = make([][]byte, 1)
		}
	}
	for i := range ms {
		b.rd[i].Buffers[0] = ms[i].buf
		b.rd[i].Addr = nil
		b.rd[i].N = 0
	}
	n, err := b.x.ReadBatch(b.rd, 0)
	for i := 0; i < n; i++ {
		ms[i].n = b.rd[i].N
		ms[i].addr = b.rd[i].Addr
	}
	return n, err
}

func (b *scLinuxBatch) writeBatch(ms []scMsg) (int, error) {
	if cap(b.wr) < len(ms) {
		b.wr = make([]ipv4.Message, len(ms))
	}
	wr := b.wr[:len(ms)]
	for i := range ms {
		if len(wr[i].Buffers) != 1 {
			wr[i].Buffers = make([][]byte, 1)
		}
		wr[i].Buffers[0] = ms[i].buf[:ms[i].n]
		wr[i].Addr = ms[i].addr
	}
	n, err := b.x.WriteBatch(wr, 0)
	for i := range wr {
		wr[i].Buffers[0] = nil
		wr[i].Addr = nil
	}
	return n, err
}
''')
    io.open(os.path.join(mod, 'dnstt-server', 'sc_batch_other.go'), 'w', encoding='utf-8', newline='\n').write(r'''//go:build !linux

package main

import "net"

// Di luar Linux tidak ada recvmmsg/sendmmsg: selalu satu paket per syscall.
func scPlatformBatchIO(net.PacketConn) scBatchIO { return nil }
''')


patch_cpu_saver(mod)


# sc-fast14 (V.1FSC.139): kapasitas antrean jawaban lewat -record-queue.
def patch_record_queue(mod):
    path = os.path.join(mod, 'dnstt-server', 'main.go')
    src = io.open(path, encoding='utf-8').read()
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise RuntimeError('queue anchor count %d: %r' % (src.count(old), old[:90]))
        src = src.replace(old, new)
    replace('\tch := make(chan *record, 100)\n', '\tch := make(chan *record, scRecordQueueCap())\n')
    replace('\tscRouteFlags()\n\tflag.Parse()\n', '\tscRouteFlags()\n\tscQueueFlags()\n\tflag.Parse()\n')
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)
    io.open(os.path.join(mod, 'dnstt-server', 'sc_queue.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"flag"
	"fmt"
	"log"
)

// Antrean jawaban (sc-fast14). recvLoop menaruh tiap query valid di kanal
// record, lalu sendLoop (satu goroutine) menjawabnya berurutan. Upstream
// memakai kapasitas tetap 100: query yang datang saat antrean penuh dibuang
// (dihitung sejak sc-fast13), resolver mengulang, dan klien kehilangan paket.
// Di id2 (2 vCPU, ~4.000 query/detik) itu 700-3.700 query per menit.
//
// Isi antrean hanya query (beberapa ratus byte per entri), jadi batasnya
// latensi, bukan RAM: saat sendLoop tertinggal, query di ujung antrean
// menunggu panjang antrean dibagi laju jawab. Installer mengisi -record-queue
// per tier VPS; tanpa flag = scRecordQueueDefault.
const (
	scRecordQueueDefault = 512
	scRecordQueueMin     = 100
	scRecordQueueMax     = 8192
)

var scRecordQueueFlag int

func scQueueFlags() {
	flag.IntVar(&scRecordQueueFlag, "record-queue", 0,
		fmt.Sprintf("capacity of the DNS answer queue (%d..%d, 0 = %d)",
			scRecordQueueMin, scRecordQueueMax, scRecordQueueDefault))
}

// scClampRecordQueue: 0/negatif = bawaan, di luar batas = dijepit ke batas.
func scClampRecordQueue(n int) int {
	switch {
	case n <= 0:
		return scRecordQueueDefault
	case n < scRecordQueueMin:
		return scRecordQueueMin
	case n > scRecordQueueMax:
		return scRecordQueueMax
	}
	return n
}

// scRecordQueueCap dipanggil sekali di run().
func scRecordQueueCap() int {
	n := scClampRecordQueue(scRecordQueueFlag)
	if scRecordQueueFlag > 0 && n != scRecordQueueFlag {
		log.Printf("-record-queue %d di luar %d..%d; memakai %d",
			scRecordQueueFlag, scRecordQueueMin, scRecordQueueMax, n)
	}
	log.Printf("antrean jawaban: kapasitas %d query", n)
	return n
}
''')


patch_record_queue(mod)


def patch_hc_relay(mod):
    path = os.path.join(mod, 'dnstt-server', 'main.go')
    src = io.open(path, encoding='utf-8').read()
    def replace(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise RuntimeError('HC relay anchor count %d: %r' % (src.count(old), old[:90]))
        src = src.replace(old, new)

    replace('\tscRouteFlags()\n', '\tscRouteFlags()\n\tscHCFlags()\n')
    replace('\t\terr = run(privkey, domain, upstream, dnsConn, scExtraConns...)\n',
            '\t\tif err := scHCSetup(domain); err != nil {\n'
            '\t\t\tfmt.Fprintln(os.Stderr, err)\n'
            '\t\t\tos.Exit(1)\n'
            '\t\t}\n'
            '\t\terr = run(privkey, domain, upstream, dnsConn, scExtraConns...)\n')
    replace('\t\tresp, payload := responseFor(&query, domain)\n',
            '\t\tif scHC != nil && scHC.forward(&query, pkt, dnsConn, addr) {\n'
            '\t\t\tcontinue\n'
            '\t\t}\n'
            '\t\tresp, payload := responseFor(&query, domain)\n')
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)

    io.open(os.path.join(mod, 'dnstt-server', 'sc_hc.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

const scHCPendingLimit = 4096

var (
	scHCDomainFlag   string
	scHCUpstreamFlag string
	scHC             *scHCRelay
)

type scHCRequest struct {
	id       uint16
	original uint16
	question dns.Question
	socket   net.PacketConn
	peer     net.Addr
	expires  time.Time
}

type scHCRelay struct {
	domain   dns.Name
	upstream *net.UDPConn
	mu       sync.Mutex
	nextID   uint16
	pending  [scHCPendingLimit]scHCRequest
}

func scHCFlags() {
	flag.StringVar(&scHCDomainFlag, "hc-domain", "", "delegate this DNS suffix to an HTTP Custom SlowDNS server")
	flag.StringVar(&scHCUpstreamFlag, "hc-upstream", "", "HTTP Custom SlowDNS UDP listener (loopback IP and port)")
}

func scHCSetup(primary dns.Name) error {
	if scHCDomainFlag == "" && scHCUpstreamFlag == "" {
		return nil
	}
	domain, err := dns.ParseName(scHCDomainFlag)
	if err != nil || len(domain) == 0 || scHCOverlaps(domain, primary) || scHCOverlaps(domain, scXrayDomain) {
		return errors.New("HC domain must be valid and separate from the SSH and Xray domains")
	}
	endpoint, err := netip.ParseAddrPort(scHCUpstreamFlag)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() < 1024 {
		return errors.New("HC upstream must be an unprivileged UDP port on a loopback IP")
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		return fmt.Errorf("open HC relay: %w", err)
	}
	scHC = &scHCRelay{domain: domain, upstream: conn}
	go scHC.readReplies()
	return nil
}

func scHCOverlaps(a, b dns.Name) bool {
	if len(b) == 0 {
		return false
	}
	_, below := a.TrimSuffix(b)
	_, above := b.TrimSuffix(a)
	return below || above
}

func (r *scHCRelay) forward(query *dns.Message, wire []byte, socket net.PacketConn, peer net.Addr) bool {
	if len(query.Question) != 1 {
		return false
	}
	question := query.Question[0]
	if _, match := question.Name.TrimSuffix(r.domain); !match {
		return false
	}
	// The manager combines the HC and global SSH settings in ROUTE_HC.
	scRoutesMaybeReload(0)
	if scRouteHCOff.Load() || query.Flags&0x8000 != 0 || query.Opcode() != 0 || question.Class != 1 {
		return true
	}

	request := scHCRequest{
		original: binary.BigEndian.Uint16(wire),
		question: question,
		socket: socket,
		peer: peer,
		expires: time.Now().Add(4 * time.Second),
	}
	r.mu.Lock()
	request.id = r.nextID
	r.nextID++
	// Overwrite the oldest slot under load. Outstanding queries use bounded memory.
	r.pending[request.id%scHCPendingLimit] = request
	r.mu.Unlock()
	binary.BigEndian.PutUint16(wire, request.id)
	_, _ = r.upstream.Write(wire)
	return true
}

func (r *scHCRelay) readReplies() {
	defer r.upstream.Close()
	var wire [65535]byte
	for {
		n, err := r.upstream.Read(wire[:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil || n < 12 {
			continue
		}
		reply, err := dns.MessageFromWireFormat(wire[:n])
		if err != nil || reply.Flags&0x8000 == 0 || len(reply.Question) != 1 {
			continue
		}
		id := binary.BigEndian.Uint16(wire[:n])
		question := reply.Question[0]
		r.mu.Lock()
		slot := &r.pending[id%scHCPendingLimit]
		request := *slot
		valid := request.peer != nil && request.id == id &&
			time.Now().Before(request.expires) && question.Type == request.question.Type &&
			question.Class == request.question.Class && scNameEqualFold(question.Name, request.question.Name)
		if valid {
			*slot = scHCRequest{}
		}
		r.mu.Unlock()
		if valid && !scRouteHCOff.Load() {
			binary.BigEndian.PutUint16(wire[:n], request.original)
			_, _ = request.socket.WriteTo(wire[:n], request.peer)
		}
	}
}
''')


patch_hc_relay(mod)


# sc-fast17..19 (V.1FSC.150-152): resolver operator (terukur XL, 29-11-2026) mengirim
# query yang sama ke server berkali-kali; salinan dijawab dengan byte yang sama
# (SLOWDNS_DUPQ). Sesi AAAA menaikkan MTU KCP setelah respons besar terbukti
# sampai, dengan window kirim diperkecil proporsional (SLOWDNS_AAAA_GROW).
# sc-fast19: record SVCB/HTTPS (format HTTP Custom: key65280) ikut MTU adaptif.
# Keduanya default nyala, env-only (0 = perilaku sc-fast16).
def _sc17_patch(path, pairs):
    src = io.open(path, encoding='utf-8').read()
    for old, new in pairs:
        if src.count(old) != 1:
            raise RuntimeError('sc-fast17 anchor count %d in %s: %r' % (src.count(old), path, old[:90]))
        src = src.replace(old, new)
    io.open(path, 'w', encoding='utf-8', newline='\n').write(src)


def patch_dup_query(mod):
    srv = os.path.join(mod, 'dnstt-server')
    _sc17_patch(os.path.join(srv, 'main.go'), [
        ('\tConn     net.PacketConn // soket asal query (nil = soket utama sendLoop)\n}\n',
         '\tConn     net.PacketConn // soket asal query (nil = soket utama sendLoop)\n'
         '\tDup      uint64         // kunci salinan query (sc-fast17), 0 = tidak dilacak\n}\n'),
        ('\t\tvar clientID turbotunnel.ClientID\n'
         '\t\tn := copy(clientID[:], payload)\n'
         '\t\tpayload = payload[n:]\n'
         '\t\tif n == len(clientID) {\n',
         '\t\tvar clientID turbotunnel.ClientID\n'
         '\t\tn := copy(clientID[:], payload)\n'
         '\t\tpayload = payload[n:]\n'
         '\t\tvar dupKey uint64\n'
         '\t\tif n == len(clientID) && resp != nil && resp.Rcode() == dns.RcodeNoError {\n'
         '\t\t\t// Salinan query dari resolver dijawab dengan byte yang sama (sc_dupq.go).\n'
         '\t\t\tvar handled bool\n'
         '\t\t\tif dupKey, handled = scDupCheck(pkt, &query, dnsConn, addr, size); handled {\n'
         '\t\t\t\tcontinue\n'
         '\t\t\t}\n'
         '\t\t}\n'
         '\t\tif n == len(clientID) {\n'),
        ('\t\t\tcase ch <- &record{resp, addr, clientID, size, dnsConn}:\n'
         '\t\t\tdefault:\n'
         '\t\t\t\t// Antrean jawaban penuh: query tidak dijawab (dihitung).\n'
         '\t\t\t\tscRecordDropped()\n',
         '\t\t\tcase ch <- &record{resp, addr, clientID, size, dnsConn, dupKey}:\n'
         '\t\t\tdefault:\n'
         '\t\t\t\t// Antrean jawaban penuh: query tidak dijawab (dihitung).\n'
         '\t\t\t\tscRecordDropped()\n'
         '\t\t\t\tscDupForget(dupKey)\n'),
        ('\t\tif scPayload != nil {\n'
         '\t\t\tscSizeSent(rec.ClientID, scPayload, len(buf), scProbe)\n'
         '\t\t}\n',
         '\t\tif scPayload != nil {\n'
         '\t\t\tscSizeSent(rec.ClientID, scPayload, len(buf), scProbe)\n'
         '\t\t}\n'
         '\t\t// Simpan jawaban ini untuk salinan query yang sama, lalu jawab\n'
         '\t\t// salinan yang sudah menunggu (sc_dupq.go).\n'
         '\t\tscDupAnswered(rec.Dup, buf)\n'),
        ('\tgo scCPUReport(cap(ch), stopReport)\n',
         '\tscDupLoad()\n'
         '\tgo scCPUReport(cap(ch), stopReport)\n'),
    ])

    _sc17_patch(os.path.join(srv, 'sc_cpu.go'), [
        ('func scCPUReportOnce(queueCap int) {\n',
         'func scCPUReportOnce(queueCap int) {\n'
         '\tscDupReport()\n'),
    ])

    io.open(os.path.join(srv, 'sc_dupq.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bytes"
	"encoding/binary"
	"hash/maphash"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

// Salinan query dari resolver (sc-fast17, SLOWDNS_DUPQ, default nyala).
//
// Resolver operator mengirim query yang sama ke server lebih dari sekali.
// Terukur lewat DNS XL (29-11-2026, AAAA, 20 detik download): 13.516 qname
// unik datang sebagai 24.910 query. Sebagian salinan tiba hampir bersamaan
// (0-20 ms), sisanya retry tiap ±100 ms dengan ID dan port sumber baru selama
// jawaban belum sampai (loss jalur VPS<->resolver ±10%). Server lama
// menganggap tiap salinan poll baru dan mengisinya dengan paket KCP berbeda,
// padahal resolver hanya meneruskan satu jawaban ke klien. Paket di jawaban
// yang dibuang resolver hilang dan dikirim ulang KCP (65% segmen PUSH adalah
// retransmisi, unduhan 0,7 Mbps).
//
// Salinan dikenali dari qname (tanpa beda huruf) + qtype + ada/tidaknya OPT,
// selama scDupTTL. Query tunnel selalu unik (ClientID + padding acak), jadi
// qname sama berarti salinan. Kalau jawaban asli sudah dibuat, salinan
// langsung menerima byte jawaban yang sama, dengan ID dan ejaan huruf qname
// dari salinan itu (0x20). Kalau jawaban asli belum dibuat, salinan
// menunggu dan dikirimi byte yang sama begitu jawaban asli selesai. Payload
// upstream salinan tidak dimasukkan ke KCP lagi. Salinan yang buffer EDNS-nya
// lebih kecil dari jawaban tersimpan diproses seperti query baru.
//
// Memori dibatasi: paling banyak scDupMaxEntries entri (jawaban <= 1232 byte)
// dan scDupMaxWaiters penunggu per entri. Entri tertua dibuang lebih dulu.
const (
	scDupTTL        = int64(2500 * time.Millisecond)
	scDupMaxEntries = 8192
	scDupMaxWaiters = 4
	scDupMaxName    = 255
)

type scDupWaiter struct {
	conn net.PacketConn
	addr net.Addr
	id   uint16
	name []byte // qname wire salinan (ejaan huruf asli)
	size int
}

type scDupEntry struct {
	key     []byte // qname wire huruf kecil + qtype + flag OPT
	at      int64
	wire    []byte // nil = jawaban asli belum dibuat
	waiters []scDupWaiter
}

type scDupRing struct {
	key uint64
	at  int64
}

type scDupTable struct {
	mu       sync.Mutex
	seed     maphash.Seed
	m        map[uint64]*scDupEntry
	ring     []scDupRing
	head     int
	count    int
	replayed atomic.Uint64
	attached atomic.Uint64
	dropped  atomic.Uint64
}

var scDup *scDupTable

// scParseDupq: kosong/1/true/yes/on menyalakan; 0/false/no/off mematikan.
func scParseDupq(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return true, false
}

// scDupLoad dipanggil sekali dari run() sebelum recvLoop/sendLoop mulai.
func scDupLoad() {
	raw := os.Getenv("SLOWDNS_DUPQ")
	on, ok := scParseDupq(raw)
	if !ok {
		log.Printf("SLOWDNS_DUPQ=%q tidak valid (0/1); salinan query tetap dijawab sama", raw)
	}
	log.Printf("salinan query dijawab sama: %t", on)
	if on {
		scDup = newSCDupTable(scDupMaxEntries)
	}
}

func newSCDupTable(max int) *scDupTable {
	return &scDupTable{
		seed: maphash.MakeSeed(),
		m:    make(map[uint64]*scDupEntry),
		ring: make([]scDupRing, max),
	}
}

// scDupReport dipanggil scCPUReportOnce tiap menit.
func scDupReport() {
	t := scDup
	if t == nil {
		return
	}
	r, a, d := t.replayed.Swap(0), t.attached.Swap(0), t.dropped.Swap(0)
	if r+a+d > 0 {
		log.Printf("salinan query 1 menit: %d dijawab ulang, %d menunggu jawaban asli, %d dibuang", r, a, d)
	}
}

// scDupName mengembalikan akhir qname di query mentah (offset sesudah label
// root), atau -1 kalau nama memakai kompresi/tidak utuh.
func scDupName(pkt []byte) int {
	off := 12
	for off < len(pkt) {
		l := int(pkt[off])
		if l == 0 {
			return off + 1
		}
		if l&0xc0 != 0 || off+1+l > len(pkt) || off+1+l-12 > scDupMaxName {
			return -1
		}
		off += 1 + l
	}
	return -1
}

func scDupHasOPT(query *dns.Message) bool {
	for _, rr := range query.Additional {
		if rr.Type == dns.RRTypeOPT {
			return true
		}
	}
	return false
}

// scDupPatch menyalin ID dan ejaan huruf qname salinan ke jawaban.
func scDupPatch(wire []byte, id uint16, name []byte) []byte {
	out := append([]byte(nil), wire...)
	binary.BigEndian.PutUint16(out, id)
	if 12+len(name) <= len(out) {
		copy(out[12:], name)
	}
	return out
}

// scDupCheck dipanggil recvLoop untuk query tunnel NOERROR dengan ClientID
// utuh. handled=true: query ini salinan dan sudah dijawab/menunggu, lewati.
// key != 0: query pertama; teruskan ke sendLoop di record.Dup.
func scDupCheck(pkt []byte, query *dns.Message, conn net.PacketConn, addr net.Addr, size int) (uint64, bool) {
	t := scDup
	if t == nil || len(pkt) < 12 {
		return 0, false
	}
	end := scDupName(pkt)
	if end < 0 || end+4 > len(pkt) {
		return 0, false
	}
	var buf [scDupMaxName + 4]byte
	n := end - 12
	for i, c := range pkt[12:end] {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	buf[n], buf[n+1] = pkt[end], pkt[end+1]
	buf[n+2] = 0
	if scDupHasOPT(query) {
		buf[n+2] = 1
	}
	k := buf[:n+3]
	key := maphash.Bytes(t.seed, k) | 1
	id := binary.BigEndian.Uint16(pkt)
	now := time.Now().UnixNano()

	t.mu.Lock()
	e := t.m[key]
	if e != nil && now-e.at <= scDupTTL && bytes.Equal(e.key, k) {
		if e.wire != nil {
			if len(e.wire) > size {
				// Buffer salinan lebih kecil: proses sebagai query baru.
				t.mu.Unlock()
				return 0, false
			}
			out := scDupPatch(e.wire, id, pkt[12:end])
			t.mu.Unlock()
			t.replayed.Add(1)
			_ = scWriteOne(conn, out, addr)
			return 0, true
		}
		if len(e.waiters) < scDupMaxWaiters {
			e.waiters = append(e.waiters, scDupWaiter{conn, addr, id, append([]byte(nil), pkt[12:end]...), size})
			t.mu.Unlock()
			t.attached.Add(1)
			return 0, true
		}
		t.mu.Unlock()
		t.dropped.Add(1)
		return 0, true
	}
	t.insertLocked(key, &scDupEntry{key: append([]byte(nil), k...), at: now}, now)
	t.mu.Unlock()
	return key, false
}

// insertLocked (t.mu terkunci) membuang entri kedaluwarsa/tertua lalu
// menyimpan e. Entri lama dengan kunci sama ditimpa.
func (t *scDupTable) insertLocked(key uint64, e *scDupEntry, now int64) {
	for t.count > 0 {
		old := t.ring[t.head]
		if t.count < len(t.ring) && now-old.at <= scDupTTL {
			break
		}
		if cur := t.m[old.key]; cur != nil && cur.at == old.at {
			delete(t.m, old.key)
		}
		t.head = (t.head + 1) % len(t.ring)
		t.count--
	}
	t.m[key] = e
	t.ring[(t.head+t.count)%len(t.ring)] = scDupRing{key, e.at}
	t.count++
}

// scDupForget: record query pertama tidak masuk antrean jawaban (penuh),
// jadi salinannya nanti diproses seperti query baru.
func scDupForget(key uint64) {
	t := scDup
	if t == nil || key == 0 {
		return
	}
	t.mu.Lock()
	if e := t.m[key]; e != nil && e.wire == nil {
		delete(t.m, key)
	}
	t.mu.Unlock()
}

// scDupAnswered dipanggil sendLoop dengan jawaban final query pertama.
func scDupAnswered(key uint64, wire []byte) {
	t := scDup
	if t == nil || key == 0 {
		return
	}
	t.mu.Lock()
	e := t.m[key]
	if e == nil || e.wire != nil {
		t.mu.Unlock()
		return
	}
	e.wire = append([]byte(nil), wire...)
	waiters := e.waiters
	e.waiters = nil
	t.mu.Unlock()
	for _, w := range waiters {
		if len(wire) > w.size {
			continue
		}
		_ = scWriteOne(w.conn, scDupPatch(wire, w.id, w.name), w.addr)
		t.replayed.Add(1)
	}
}
''')

    io.open(os.path.join(srv, 'slowdns_dupq_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

type scDupTestConn struct {
	net.PacketConn
	mu   sync.Mutex
	sent [][]byte
}

func (c *scDupTestConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.sent = append(c.sent, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}

func scDupTestQuery(t *testing.T, id uint16, name string, opt bool) ([]byte, dns.Message) {
	t.Helper()
	n, err := dns.ParseName(name)
	if err != nil {
		t.Fatal(err)
	}
	q := dns.Message{ID: id, Flags: 0x0100, Question: []dns.Question{{Name: n, Type: 28, Class: 1}}}
	if opt {
		q.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, TTL: 0, Data: []byte{}}}
	}
	wire, err := q.WireFormat()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := dns.MessageFromWireFormat(wire)
	if err != nil {
		t.Fatal(err)
	}
	return wire, parsed
}

func TestSCDupReplaysIdenticalAnswer(t *testing.T) {
	scDup = newSCDupTable(64)
	defer func() { scDup = nil }()
	conn := &scDupTestConn{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}

	first, fq := scDupTestQuery(t, 1, "abcdefgh.t.example.com", true)
	key, handled := scDupCheck(first, &fq, conn, addr, 1232)
	if handled || key == 0 {
		t.Fatalf("first query: key=%d handled=%v", key, handled)
	}
	// Copy arrives while the first is still being answered: it waits.
	waitCopy, wq := scDupTestQuery(t, 2, "ABCDEFGH.t.example.com", true)
	if k, h := scDupCheck(waitCopy, &wq, conn, addr, 1232); !h || k != 0 {
		t.Fatalf("waiting copy: key=%d handled=%v", k, h)
	}
	answer := append([]byte(nil), first...)
	answer[2] |= 0x80
	answer = append(answer, 0xde, 0xad, 0xbe, 0xef)
	scDupAnswered(key, answer)
	if len(conn.sent) != 1 {
		t.Fatalf("waiter answers = %d", len(conn.sent))
	}
	got := conn.sent[0]
	nameLen := len(waitCopy) - 12 - 4 - 11 // header, qtype+qclass, OPT
	if binary.BigEndian.Uint16(got) != 2 || len(got) != len(answer) {
		t.Fatalf("waiter answer id/len: %x", got)
	}
	if !bytes.Equal(got[12:12+nameLen], waitCopy[12:12+nameLen]) {
		t.Fatalf("waiter answer does not carry the copy's qname case")
	}
	if !bytes.Equal(got[2:12], answer[2:12]) || !bytes.Equal(got[12+nameLen:], answer[12+nameLen:]) {
		t.Fatalf("waiter answer body differs")
	}
	// A later retry is answered at once with the same bytes.
	retry, rq := scDupTestQuery(t, 3, "abcdefgh.t.example.com", true)
	if k, h := scDupCheck(retry, &rq, conn, addr, 1232); !h || k != 0 || len(conn.sent) != 2 {
		t.Fatalf("retry: key=%d handled=%v sent=%d", k, h, len(conn.sent))
	}
	if binary.BigEndian.Uint16(conn.sent[1]) != 3 || !bytes.Equal(conn.sent[1][2:], answer[2:]) {
		t.Fatalf("retry answer differs")
	}
	// The answer was stored once; the original answer bytes are not modified.
	if binary.BigEndian.Uint16(answer) != 1 {
		t.Fatalf("original answer modified")
	}
}

func TestSCDupDistinguishesQueries(t *testing.T) {
	scDup = newSCDupTable(64)
	defer func() { scDup = nil }()
	conn := &scDupTestConn{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	a, aq := scDupTestQuery(t, 1, "aaaaaaaa.t.example.com", true)
	b, bq := scDupTestQuery(t, 2, "aaaaaaab.t.example.com", true)
	noOpt, nq := scDupTestQuery(t, 3, "aaaaaaaa.t.example.com", false)
	ka, ha := scDupCheck(a, &aq, conn, addr, 1232)
	kb, hb := scDupCheck(b, &bq, conn, addr, 1232)
	kn, hn := scDupCheck(noOpt, &nq, conn, addr, 512)
	if ha || hb || hn || ka == 0 || kb == 0 || kn == 0 || ka == kb || ka == kn {
		t.Fatalf("distinct queries treated as copies: %d %d %d", ka, kb, kn)
	}
}

func TestSCDupSmallerBufferIsFresh(t *testing.T) {
	scDup = newSCDupTable(64)
	defer func() { scDup = nil }()
	conn := &scDupTestConn{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	q, qq := scDupTestQuery(t, 1, "cccccccc.t.example.com", true)
	key, _ := scDupCheck(q, &qq, conn, addr, 1232)
	scDupAnswered(key, make([]byte, 900))
	if k, h := scDupCheck(q, &qq, conn, addr, 512); h || k != 0 {
		t.Fatalf("copy with small buffer: key=%d handled=%v", k, h)
	}
	if len(conn.sent) != 0 {
		t.Fatalf("oversized replay sent")
	}
}

func TestSCDupForgetAndEviction(t *testing.T) {
	scDup = newSCDupTable(2)
	defer func() { scDup = nil }()
	conn := &scDupTestConn{}
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
	q, qq := scDupTestQuery(t, 1, "dddddddd.t.example.com", true)
	key, _ := scDupCheck(q, &qq, conn, addr, 1232)
	scDupForget(key)
	if k, h := scDupCheck(q, &qq, conn, addr, 1232); h || k == 0 {
		t.Fatalf("forgotten query not fresh: key=%d handled=%v", k, h)
	}
	for _, name := range []string{"eeeeeeee.t.example.com", "ffffffff.t.example.com", "gggggggg.t.example.com"} {
		w, wq := scDupTestQuery(t, 9, name, true)
		scDupCheck(w, &wq, conn, addr, 1232)
	}
	if len(scDup.m) > 2 || scDup.count > 2 {
		t.Fatalf("table exceeds bound: map=%d ring=%d", len(scDup.m), scDup.count)
	}
}

func TestSCParseDupq(t *testing.T) {
	for raw, want := range map[string]bool{"": true, "1": true, "on": true, "0": false, "off": false} {
		if got, ok := scParseDupq(raw); !ok || got != want {
			t.Fatalf("%q -> %v %v", raw, got, ok)
		}
	}
	if got, ok := scParseDupq("maybe"); ok || !got {
		t.Fatalf("invalid value should default on and report invalid")
	}
}
''')


patch_dup_query(mod)


def patch_aaaa_grow(mod):
    srv = os.path.join(mod, 'dnstt-server')
    _sc17_patch(os.path.join(srv, 'sc_size.go'), [
        # Plan: AAAA responses keep their full size (unchanged), but are tracked until the
        # session MTU has grown.
        ('\tif t := rec.Resp.Question[0].Type; t != dns.RRTypeTXT && t != rrTypeNULL {\n'
         '\t\treturn scSizePlan{base: rec.Size}\n'
         '\t}\n',
         '\tif t := rec.Resp.Question[0].Type; t != dns.RRTypeTXT && t != rrTypeNULL {\n'
         '\t\tif scGrowKind(t) {\n'
         '\t\t\treturn scSizeCapsGrow(rec)\n'
         '\t\t}\n'
         '\t\treturn scSizePlan{base: rec.Size}\n'
         '\t}\n'),
        # Every tracked AAAA response larger than the proven size is its own probe.
        ('\tprobing := probe > 0 && size > st.proven\n',
         '\tprobing := (probe > 0 || scGrowKind(clientKinds[cid])) && size > st.proven\n'),
        # MTU from a proven size: AAAA uses its own record capacity.
        ('\tsess, cur, proven := st.sess, st.mtu, st.proven\n'
         '\tclientEdnsMu.Unlock()\n',
         '\tsess, cur, proven := st.sess, st.mtu, st.proven\n'
         '\tgrowKind := clientKinds[cid]\n'
         '\tclientEdnsMu.Unlock()\n'),
        ('\tm := computeMaxEncodedPayload(proven) - 2\n',
         '\tm := computeMaxEncodedPayload(proven) - 2\n'
         '\tif scGrowKind(growKind) {\n'
         '\t\tm = dns.TunnelCapacity(growKind, proven, 255) - 2\n'
         '\t}\n'),
        # Keep the bytes in flight of a grown AAAA session equal to its starting MTU.
        ('\tsess.SetMtu(m)\n',
         '\tsess.SetMtu(m)\n'
         '\tif scGrowKind(growKind) {\n'
         '\t\tscGrowWindow(sess, growKind, m)\n'
         '\t}\n'),
    ])

    _sc17_patch(os.path.join(srv, 'main.go'), [
        # A grown AAAA packet that does not fit this response (small EDNS buffer) waits for
        # the next response instead of producing an oversized answer.
        ('\t\t\t\tlimit -= 2 + len(p)\n'
         '\t\t\t\tif payload.Len() == 0 {\n',
         '\t\t\t\tlimit -= 2 + len(p)\n'
         '\t\t\t\tif payload.Len() == 0 && limit < 0 && scGrowKind(rec.Resp.Question[0].Type) {\n'
         '\t\t\t\t\t_ = ttConn.Stash(p, rec.ClientID)\n'
         '\t\t\t\t\tbreak\n'
         '\t\t\t\t}\n'
         '\t\t\t\tif payload.Len() == 0 {\n'),
    ])

    _sc17_patch(os.path.join(srv, 'sc_wire.go'), [
        # A/AAAA responses (up to 256 records) skip the generic encoder, whose name
        # compression formats the owner name once per record.
        ('func scResponseWireFormat(resp *dns.Message) ([]byte, error) {\n',
         'func scResponseWireFormat(resp *dns.Message) ([]byte, error) {\n'
         '    if out, ok := scMultiWire(resp); ok {\n'
         '        return out, nil\n'
         '    }\n'),
    ])

    io.open(os.path.join(srv, 'sc_multiwire.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bytes"
	"encoding/binary"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

// Encoder langsung untuk respons tunnel (sc-fast18 A/AAAA, sc-fast23 semua tipe).
// Respons berisi satu question dan nol sampai 256 answer bernama sama dengan
// question. Encoder upstream memanggil Name.String() per nama untuk kompresi
// (pprof loopback AAAA ±23% CPU dnstt; perf id2 SVCB/HTTPS ±9%). RDATA dnstt
// selalu opaque (tidak pernah dikompresi), jadi hasilnya identik byte demi
// byte dengan WireFormat() untuk tipe apa pun (diuji): question tidak
// terkompresi di offset 12, tiap answer menunjuk ke 0xc00c, OPT memakai nama
// root satu byte. Bentuk lain memakai encoder biasa.
func scMultiWire(resp *dns.Message) ([]byte, bool) {
	if len(resp.Question) != 1 || len(resp.Answer) > 256 ||
		len(resp.Authority) != 0 || len(resp.Additional) > 1 {
		return nil, false
	}
	q := &resp.Question[0]
	if len(q.Name) == 0 {
		return nil, false
	}
	nameLen := 1
	for _, label := range q.Name {
		if len(label) == 0 || len(label) > 63 {
			return nil, false
		}
		nameLen += 1 + len(label)
	}
	if nameLen > 255 {
		return nil, false
	}
	size := 12 + nameLen + 4
	for i := range resp.Answer {
		a := &resp.Answer[i]
		if len(a.Data) > 65535 || len(a.Name) != len(q.Name) {
			return nil, false
		}
		for j, label := range a.Name {
			if !bytes.Equal(label, q.Name[j]) {
				return nil, false
			}
		}
		size += 2 + 10 + len(a.Data)
	}
	if len(resp.Additional) == 1 {
		opt := &resp.Additional[0]
		if opt.Type != dns.RRTypeOPT || len(opt.Name) != 0 || len(opt.Data) > 65535 {
			return nil, false
		}
		size += 11 + len(opt.Data)
	}
	buf := make([]byte, 12, size)
	binary.BigEndian.PutUint16(buf[0:2], resp.ID)
	binary.BigEndian.PutUint16(buf[2:4], resp.Flags)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(resp.Answer)))
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(resp.Additional)))
	for _, label := range q.Name {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	buf = scAppend16(buf, q.Type)
	buf = scAppend16(buf, q.Class)
	for i := range resp.Answer {
		buf = append(buf, 0xc0, 0x0c)
		buf = scAppendRRBody(buf, &resp.Answer[i])
	}
	if len(resp.Additional) == 1 {
		buf = append(buf, 0)
		buf = scAppendRRBody(buf, &resp.Additional[0])
	}
	return buf, true
}
''')

    io.open(os.path.join(srv, 'slowdns_multiwire_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func scRandomTunnelName(r *rand.Rand) (dns.Name, error) {
	labels := []string{}
	for n := 1 + r.Intn(4); n > 0; n-- {
		l := 1 + r.Intn(63)
		b := make([]byte, l)
		for i := range b {
			b[i] = "abcdefghijklmnopqrstuvwxyzABC234567"[r.Intn(35)]
		}
		labels = append(labels, string(b))
	}
	labels = append(labels, "t9", "ns-sg4-1forcr", "zivpn", "site")
	return dns.ParseName(strings.Join(labels, "."))
}

func TestSCMultiWireMatchesUpstream(t *testing.T) {
	r := rand.New(rand.NewSource(17))
	kinds := []uint16{1, scRRTypeAAAA, 16, 10, scRRTypeSVCB, scRRTypeHTTPS, 5, 15, 2, 33}
	checked := 0
	for iter := 0; iter < 6000; iter++ {
		name, err := scRandomTunnelName(r)
		if err != nil {
			continue
		}
		kind := kinds[iter%len(kinds)]
		q := dns.Question{Name: name, Type: kind, Class: 1}
		resp := &dns.Message{ID: uint16(r.Intn(65536)), Flags: 0x8400, Question: []dns.Question{q}}
		switch iter % 7 {
		case 0:
			// Tanpa answer (NXDOMAIN / jawaban kosong).
			resp.Flags |= uint16(r.Intn(2)) * 3
		case 1:
			// RDATA mentah sampai 1200 byte.
			data := make([]byte, r.Intn(1201))
			r.Read(data)
			resp.Answer = []dns.RR{{Name: name, Type: kind, Class: 1, TTL: uint32(r.Intn(1 << 20)), Data: data}}
		default:
			payload := make([]byte, r.Intn(1200))
			r.Read(payload)
			answers, err := dns.TunnelAnswers(q, 60, payload)
			if err != nil {
				payload = payload[:r.Intn(len(payload)/4+1)]
				if answers, err = dns.TunnelAnswers(q, 60, payload); err != nil {
					continue
				}
			}
			resp.Answer = answers
		}
		if iter%2 == 0 {
			optData := []byte{}
			if iter%6 == 0 {
				optData = make([]byte, r.Intn(20))
				r.Read(optData)
			}
			resp.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, TTL: uint32(r.Intn(3)) << 15, Data: optData}}
		}
		want, err := resp.WireFormat()
		if err != nil {
			t.Fatal(err)
		}
		got, ok := scMultiWire(resp)
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("iter %d type %d: fast encoder differs (ok=%v, %d vs %d bytes)", iter, kind, ok, len(got), len(want))
		}
		if cap(got) != len(got) {
			t.Fatalf("iter %d: size estimate %d, wrote %d", iter, cap(got), len(got))
		}
		if via, _ := scResponseWireFormat(resp); !bytes.Equal(via, want) {
			t.Fatalf("iter %d: scResponseWireFormat differs", iter)
		}
		checked++
	}
	if checked < 5000 {
		t.Fatalf("only %d responses checked", checked)
	}
}

func TestSCMultiWireLeavesOtherShapes(t *testing.T) {
	name, _ := dns.ParseName("abc.t9.example.com")
	other, _ := dns.ParseName("abd.t9.example.com")
	shorter, _ := dns.ParseName("t9.example.com")
	opt := dns.RR{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232}
	for _, resp := range []*dns.Message{
		// Nama answer berbeda dari question.
		{Question: []dns.Question{{Name: name, Type: 28, Class: 1}}, Answer: []dns.RR{{Name: other, Type: 28, Class: 1, Data: make([]byte, 16)}}},
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}, Answer: []dns.RR{{Name: shorter, Type: 16, Class: 1, Data: []byte{1, 'x'}}}},
		// Authority, dua question, additional bukan OPT, nama root.
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}, Authority: []dns.RR{{Name: name, Type: 6, Class: 1}}},
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}, {Name: name, Type: 1, Class: 1}}},
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}, Additional: []dns.RR{{Name: name, Type: 16, Class: 1}}},
		{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}, Additional: []dns.RR{opt, opt}},
		{Question: []dns.Question{{Name: dns.Name{}, Type: 16, Class: 1}}},
	} {
		if _, ok := scMultiWire(resp); ok {
			t.Fatalf("unexpected fast path for %+v", resp)
		}
		if _, err := scResponseWireFormat(resp); err != nil {
			t.Fatalf("fallback encoder failed for %+v: %v", resp, err)
		}
	}
}

func BenchmarkSCResponseSVCB(b *testing.B) {
	name, _ := dns.ParseName("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.lmnopq.nsx-id2-1forcr.zivpn.site")
	q := dns.Question{Name: name, Type: scRRTypeSVCB, Class: 1}
	answers, _ := dns.TunnelAnswers(q, 60, make([]byte, 900))
	resp := &dns.Message{ID: 7, Flags: 0x8400, Question: []dns.Question{q}, Answer: answers,
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}}}
	b.Run("upstream", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := resp.WireFormat(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("fast", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := scResponseWireFormat(resp); err != nil {
				b.Fatal(err)
			}
		}
	})
}
''')

    _sc17_patch(os.path.join(mod, 'dns', 'sc_records.go'), [
        # SVCB/HTTPS (sc-fast19): one record, SvcPriority 1, root target, one private-use
        # SvcParam key65280 holding the payload -- the layout HTTP Custom uses through
        # carrier resolvers that refuse TXT/NULL.
        ('var errTunnelRecord = errors.New("invalid tunnel DNS record")\n',
         'var errTunnelRecord = errors.New("invalid tunnel DNS record")\n'
         '\n'
         '// SVCB/HTTPS tunnel RDATA: SvcPriority(2) + root target(1) + key(2) + length(2).\n'
         'const (\n'
         '\tsvcbOverhead = 7\n'
         '\tsvcbKey      = 65280\n'
         ')\n'),
        ('\tcase 1, 2, 5, 10, 15, 16, 28, 33:\n\t\treturn true\n',
         '\tcase 1, 2, 5, 10, 15, 16, 28, 33, 37, 44, 52, 61, 64, 65:\n\t\treturn true\n'),
        ('\tcase 10:\n\t\treturn avail\n\tcase 16:\n',
         '\tcase 10, 37, 44, 52, 61:\n\t\treturn avail\n'
         '\tcase 64, 65:\n'
         '\t\tavail -= svcbOverhead\n'
         '\t\tif avail < 0 {\n'
         '\t\t\treturn 0\n'
         '\t\t}\n'
         '\t\tif avail > 65535-svcbOverhead {\n'
         '\t\t\tavail = 65535 - svcbOverhead\n'
         '\t\t}\n'
         '\t\treturn avail\n'
         '\tcase 16:\n'),
        ('\tcase 10:\n\t\trr.Data = append([]byte(nil), payload...)\n\tcase 2, 5, 15, 33:\n',
         '\tcase 10, 37, 44, 52, 61:\n\t\trr.Data = append([]byte(nil), payload...)\n'
         '\tcase 64, 65:\n'
         '\t\tif len(payload) > 65535-svcbOverhead {\n'
         '\t\t\treturn nil, errTunnelRecord\n'
         '\t\t}\n'
         '\t\trr.Data = make([]byte, svcbOverhead, svcbOverhead+len(payload))\n'
         '\t\tbinary.BigEndian.PutUint16(rr.Data[0:], 1)\n'
         '\t\tbinary.BigEndian.PutUint16(rr.Data[3:], svcbKey)\n'
         '\t\tbinary.BigEndian.PutUint16(rr.Data[5:], uint16(len(payload)))\n'
         '\t\trr.Data = append(rr.Data, payload...)\n'
         '\tcase 2, 5, 15, 33:\n'),
    ])

    io.open(os.path.join(mod, 'dns', 'sc_svcb_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package dns

import (
	"bytes"
	"testing"
)

// Layout must match HTTP Custom: priority 1, root target, key65280 = payload.
func TestSCSVCBAnswerLayout(t *testing.T) {
	name, _ := ParseName("abcd.t.example.com")
	for _, kind := range []uint16{64, 65} {
		if !TunnelType(kind) {
			t.Fatalf("type %d not accepted", kind)
		}
		answers, err := TunnelAnswers(Question{Name: name, Type: kind, Class: ClassIN}, 60, []byte{1, 2, 3})
		if err != nil || len(answers) != 1 {
			t.Fatal(kind, err)
		}
		if want := []byte{0, 1, 0, 0xff, 0, 0, 3, 1, 2, 3}; !bytes.Equal(answers[0].Data, want) {
			t.Fatalf("type %d rdata %x", kind, answers[0].Data)
		}
		resp := Message{Flags: 0x8400, Question: []Question{{Name: name, Type: kind, Class: ClassIN}}}
		resp.Answer, _ = TunnelAnswers(resp.Question[0], 60, bytes.Repeat([]byte{7}, TunnelCapacity(kind, 1232, 255)))
		resp.Additional = []RR{{Name: Name{}, Type: RRTypeOPT, Class: 4096}}
		wire, err := resp.WireFormat()
		if err != nil || len(wire) > 1232 {
			t.Fatalf("type %d full response %d bytes, %v", kind, len(wire), err)
		}
	}
}
''')

    io.open(os.path.join(srv, 'sc_aaaa.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"os"
	"strings"

	"github.com/xtaci/kcp-go/v5"
	"www.bamsoftware.com/git/dnstt.git/dns"
)

// MTU KCP sesi AAAA ikut ukuran respons yang terbukti sampai (sc-fast17,
// SLOWDNS_AAAA_GROW, default nyala).
//
// Sesi AAAA mulai dengan MTU 116 (kapasitas respons 512 byte untuk nama 255
// byte), jadi tiap segmen hanya membawa 92 byte data dan 24 byte header KCP,
// dan klien mengirim satu ACK per segmen. Resolver operator (XL) meneruskan
// respons AAAA sampai 1232 byte, sehingga satu respons berisi empat segmen
// kecil. Respons AAAA sudah memakai ukuran penuh, jadi tidak perlu paket
// padding: segmen PUSH transmisi pertama di respons yang lebih besar dari
// ukuran terbukti dicatat lewat scSizeSent, dan begitu klien membuktikannya
// (una/ACK, scSizeCheckClient) MTU sesi dinaikkan ke kapasitas AAAA ukuran itu
// (maksimal 491 di 1232 byte). Paket ber-MTU besar yang tidak muat di respons
// ber-EDNS kecil ditahan (stash) untuk respons berikutnya. Klien dnstt lama
// tetap kompatibel: kcp-go menerima segmen sebesar apa pun, MTU hanya
// membatasi pengirim.
const (
	scRRTypeAAAA  = 28
	scRRTypeSVCB  = 64
	scRRTypeHTTPS = 65
)

var scAAAAGrow = scParseAAAAGrow(os.Getenv("SLOWDNS_AAAA_GROW"))

func scParseAAAAGrow(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// scGrowKind: tipe record yang MTU sesinya naik lewat bukti tanpa padding
// (AAAA, dan sejak sc-fast19 SVCB/HTTPS seperti HTTP Custom).
func scGrowKind(t uint16) bool {
	return scAAAAGrow && (t == scRRTypeAAAA || t == scRRTypeSVCB || t == scRRTypeHTTPS)
}

// scSizeCapsGrow: ukuran respons tidak berubah; respons dilacak selama MTU
// sesi masih bisa naik.
func scSizeCapsGrow(rec *record) scSizePlan {
	plan := scSizePlan{base: rec.Size}
	clientEdnsMu.Lock()
	if st := clientSize[rec.ClientID]; st != nil && rec.Size > st.proven &&
		st.mtu < scMinInt(scMTUCeil, scGrowMaxMTU(rec.Resp.Question[0].Type)) {
		plan.track = true
		plan.fresh = st.freshSn
	}
	clientEdnsMu.Unlock()
	return plan
}

// scGrowWindow: window KCP dihitung dalam segmen. Segmen yang 4x lebih besar
// tanpa window yang diperkecil berarti 4x lebih banyak byte menunggu query di
// antrean keluar (terukur di loopback: retransmisi 16% -> 63%, kecepatan
// turun), karena RTO habis sebelum salinan pertama keluar. Window kirim
// diperkecil supaya byte di perjalanan tetap sama dengan MTU awal; window
// terima tetap.
func scGrowWindow(sess *kcp.UDPSession, kind uint16, mtu int) {
	base := dns.TunnelCapacity(kind, 512, 255) - 2
	win := kcpWindow()
	snd := win * base / mtu
	if snd < 128 {
		snd = 128
	}
	sess.SetWindowSize(snd, win)
}

// scGrowMaxMTU: MTU terbesar = kapasitas respons -mtu untuk nama 255 byte,
// dibatasi batas MTU kcp-go (1500).
func scGrowMaxMTU(kind uint16) int {
	return scMinInt(dns.TunnelCapacity(kind, maxUDPPayload, 255)-2, 1400)
}
''')

    io.open(os.path.join(srv, 'slowdns_aaaa_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func TestSCAAAAGrowParse(t *testing.T) {
	for raw, want := range map[string]bool{"": true, "1": true, "on": true, "0": false, "off": false, " NO ": false} {
		if got := scParseAAAAGrow(raw); got != want {
			t.Fatalf("%q -> %v", raw, got)
		}
	}
}

func TestSCAAAAMTUFromProvenSize(t *testing.T) {
	// The starting MTU (512-byte response, 255-byte name) and the grown MTU at 1232.
	if got := dns.TunnelCapacity(scRRTypeAAAA, 512, 255) - 2; got != 116 {
		t.Fatalf("AAAA MTU at 512 = %d, want 116", got)
	}
	if got := dns.TunnelCapacity(scRRTypeAAAA, 1232, 255) - 2; got != 491 {
		t.Fatalf("AAAA MTU at 1232 = %d, want 491", got)
	}
	// SVCB/HTTPS (sc-fast19): 209 at 512 bytes, 929 at 1232 bytes.
	for _, kind := range []uint16{scRRTypeSVCB, scRRTypeHTTPS} {
		if got := dns.TunnelCapacity(kind, 512, 255) - 2; got != 209 {
			t.Fatalf("type %d MTU at 512 = %d, want 209", kind, got)
		}
		if got := dns.TunnelCapacity(kind, 1232, 255) - 2; got != 929 {
			t.Fatalf("type %d MTU at 1232 = %d, want 929", kind, got)
		}
		if !scGrowKind(kind) {
			t.Fatalf("type %d does not grow", kind)
		}
	}
	if scGrowKind(16) || scGrowKind(10) || scGrowKind(1) {
		t.Fatalf("TXT/NULL/A must keep their own sizing")
	}
	// Any packet of the grown MTU still fits a 1232-byte response for the longest name.
	if dns.TunnelCapacity(scRRTypeAAAA, 1232, 255) < 491+2 {
		t.Fatalf("grown MTU does not fit a 1232-byte response")
	}
}
''')



patch_aaaa_grow(mod)

# sc-fast20 (V.1FSC.153): klien yang mencampur tipe record dalam satu sesi
# (terukur 29-11-2026 di sg4: query A dan AAAA bergantian dengan ClientID sama)
# tidak ikut MTU adaptif. Sejak sc-fast17 MTU sesinya naik lewat bukti AAAA
# (491), lalu paket sebesar itu masuk respons A dan menjadi 2,2-2,9 KB:
# dipotong ke 1232 dengan TC=1 (ratusan sampai 5.900 respons rusak per menit).
# Sekarang sesi campuran tidak dinaikkan, dan paket pertama yang tidak muat di
# respons sesi yang MTU-nya sudah naik ditahan untuk respons berikutnya.
def patch_mixed_kinds(mod):
    srv = os.path.join(mod, 'dnstt-server')
    _sc17_patch(os.path.join(srv, 'main.go'), [
        # Every later query of a known client: a different record family marks it mixed.
        ('\tif cur, ok := clientEdns[cid]; ok {\n'
         '\t\tif size > cur {\n'
         '\t\t\tclientEdns[cid] = size\n'
         '\t\t}\n',
         '\tif cur, ok := clientEdns[cid]; ok {\n'
         '\t\tif size > cur {\n'
         '\t\t\tclientEdns[cid] = size\n'
         '\t\t}\n'
         '\t\tif len(kinds) != 0 {\n'
         '\t\t\tscNoteKindLocked(cid, kinds[0])\n'
         '\t\t}\n'),
        (' delete(clientKinds, cid)\n',
         ' delete(clientKinds, cid)\n'
         '\tdelete(clientMixed, cid)\n'
         '\tdelete(clientGrown, cid)\n'),
        # A packet of a grown session that does not fit this response waits for the next
        # one (any record type), instead of an oversized answer cut to TC=1.
        ('\t\t\t\tif payload.Len() == 0 && limit < 0 && scGrowKind(rec.Resp.Question[0].Type) {\n',
         '\t\t\t\tif payload.Len() == 0 && limit < 0 && (scGrowKind(rec.Resp.Question[0].Type) || scClientGrown(rec.ClientID)) {\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_guard.go'), [
        ('\t\t\tdelete(clientKinds, k)\n',
         '\t\t\tdelete(clientKinds, k)\n'
         '\t\t\tdelete(clientMixed, k)\n'
         '\t\t\tdelete(clientGrown, k)\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_size.go'), [
        ('\tprobing := (probe > 0 || scGrowKind(clientKinds[cid])) && size > st.proven\n',
         '\tprobing := (probe > 0 || (scGrowKind(clientKinds[cid]) && !clientMixed[cid])) && size > st.proven\n'),
        ('\tgrowKind := clientKinds[cid]\n'
         '\tclientEdnsMu.Unlock()\n'
         '\tif sess == nil {\n',
         '\tgrowKind := clientKinds[cid]\n'
         '\tmixed := clientMixed[cid]\n'
         '\tclientEdnsMu.Unlock()\n'
         '\tif sess == nil || mixed {\n'),
        ('\tsess.SetMtu(m)\n',
         '\tsess.SetMtu(m)\n'
         '\tscMarkGrown(cid)\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_aaaa.go'), [
        ('\tif st := clientSize[rec.ClientID]; st != nil && rec.Size > st.proven &&\n',
         '\tif st := clientSize[rec.ClientID]; st != nil && !clientMixed[rec.ClientID] && rec.Size > st.proven &&\n'),
    ])

    io.open(os.path.join(srv, 'sc_mixed.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Klien bertipe record campuran (sc-fast20). MTU KCP dipakai untuk semua
// respons sesi, jadi hanya klien yang memakai satu keluarga tipe yang boleh
// naik MTU-nya. Klien yang mengirim A dan AAAA bergantian pernah mendapat
// segmen 491 byte di respons A (4 byte per record): respons 2,2-2,9 KB,
// dipotong ke batas -mtu dengan TC=1, datanya hilang.
var (
	// Dijaga clientEdnsMu; dibuang bersama clientKinds (sesi berakhir/disapu).
	clientMixed = make(map[turbotunnel.ClientID]bool)
	clientGrown = make(map[turbotunnel.ClientID]bool)
)

// scKindFamily: tipe dengan tata letak respons yang sama satu keluarga.
func scKindFamily(t uint16) uint16 {
	switch t {
	case scRRTypeHTTPS:
		return scRRTypeSVCB
	case rrTypeNULL:
		return dns.RRTypeTXT
	}
	return t
}

// scNoteKindLocked (clientEdnsMu terkunci): query klien yang sudah dikenal
// dengan keluarga tipe lain dari query pertamanya menandai sesi campuran.
func scNoteKindLocked(cid turbotunnel.ClientID, t uint16) {
	if clientMixed[cid] {
		return
	}
	if first, ok := clientKinds[cid]; ok && scKindFamily(first) != scKindFamily(t) {
		clientMixed[cid] = true
	}
}

// scMarkGrown: MTU sesi sudah dinaikkan di atas MTU awal.
func scMarkGrown(cid turbotunnel.ClientID) {
	clientEdnsMu.Lock()
	if _, ok := clientKinds[cid]; ok {
		clientGrown[cid] = true
	}
	clientEdnsMu.Unlock()
}

// scClientGrown: paket sesi ini bisa lebih besar dari kapasitas respons tipe
// lain atau EDNS kecil, jadi paket pertama yang tidak muat ditahan.
func scClientGrown(cid turbotunnel.ClientID) bool {
	clientEdnsMu.Lock()
	grown := clientGrown[cid]
	clientEdnsMu.Unlock()
	return grown
}
''')

    io.open(os.path.join(srv, 'slowdns_mixed_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"testing"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

func TestSCMixedKindsStopGrowth(t *testing.T) {
	var a, b, c turbotunnel.ClientID
	a[0], b[0], c[0] = 0xa1, 0xa2, 0xa3
	defer clientEdnsForget(a)
	defer clientEdnsForget(b)
	defer clientEdnsForget(c)
	// AAAA first, then A: mixed.
	clientEdnsRecord(a, 1232, scRRTypeAAAA, 0)
	clientEdnsRecord(a, 1232, scRRTypeAAAA, 0)
	clientEdnsRecord(a, 1232, 1, 0)
	// SVCB and HTTPS share one layout: not mixed. TXT/NULL likewise.
	clientEdnsRecord(b, 1232, scRRTypeSVCB, 0)
	clientEdnsRecord(b, 1232, scRRTypeHTTPS, 0)
	clientEdnsRecord(c, 1232, 16, 0)
	clientEdnsRecord(c, 1232, rrTypeNULL, 0)
	clientEdnsMu.Lock()
	ma, mb, mc := clientMixed[a], clientMixed[b], clientMixed[c]
	clientEdnsMu.Unlock()
	if !ma || mb || mc {
		t.Fatalf("mixed a=%v b=%v c=%v, want true false false", ma, mb, mc)
	}
	if scClientGrown(a) {
		t.Fatalf("not grown yet")
	}
	scMarkGrown(a)
	if !scClientGrown(a) {
		t.Fatalf("grown mark lost")
	}
	clientEdnsForget(a)
	clientEdnsMu.Lock()
	_, leftMixed := clientMixed[a]
	_, leftGrown := clientGrown[a]
	clientEdnsMu.Unlock()
	if leftMixed || leftGrown {
		t.Fatalf("entries kept after the session ended")
	}
}
''')


patch_mixed_kinds(mod)


# App lock (V.1FSC.156): asymmetric Noise_KK auth. The server holds only the app PUBLIC
# key; the 1FTunnel APK holds the private key, so only the 1FTunnel client can connect
# when SLOWDNS_APP_LOCK=on. A source build bakes no key (stays open); the AutoSC prebuilt
# binary carries the public key. Sharing the binary leaks nothing that can imitate the app.
def patch_app_lock(mod):
    srv = os.path.join(mod, 'dnstt-server')
    noise_dir = os.path.join(mod, 'noise')
    _sc17_patch(os.path.join(noise_dir, 'noise.go'), [
        ('func newConfig() noise.Config {\n\treturn noise.Config{\n\t\tCipherSuite: cipherSuite,\n\t\tPattern:     noise.HandshakeNK,\n\t\tPrologue:    []byte("dnstt 2020-04-13"),\n\t}\n}\n',
         'func newConfig() noise.Config {\n\treturn newConfigP(noise.HandshakeNK)\n}\n\n// newConfigP is newConfig with an explicit handshake pattern. The base handshake is the\n// anonymous Noise_NK; the app lock uses Noise_KK so the client authenticates with the\n// 1FTunnel app static key (see sc_applock.go). The prologue is unchanged from upstream.\nfunc newConfigP(pattern noise.HandshakePattern) noise.Config {\n\treturn noise.Config{\n\t\tCipherSuite: cipherSuite,\n\t\tPattern:     pattern,\n\t\tPrologue:    []byte("dnstt 2020-04-13"),\n\t}\n}\n'),
        ('\tconfig := newConfig()\n\tconfig.Initiator = true\n\tconfig.PeerStatic = serverPubkey\n',
         '\tconfig := newConfig()\n\tconfig.Initiator = true\n\tconfig.PeerStatic = serverPubkey\n\t// App lock: authenticate as the 1FTunnel app with Noise_KK when the app keypair is\n\t// baked and the client lock is on (see sc_applock.go). Otherwise this stays the\n\t// anonymous NK handshake.\n\tif kp, ok := scClientStaticKeypair(); ok {\n\t\tconfig.Pattern = noise.HandshakeKK\n\t\tconfig.StaticKeypair = kp\n\t}\n'),
        ('\tconfig := newConfig()\n\tconfig.Initiator = false\n\tconfig.StaticKeypair = noise.DHKey{\n\t\tPrivate: serverPrivkey,\n\t\tPublic:  PubkeyFromPrivkey(serverPrivkey),\n\t}\n\thandshakeState, err := noise.NewHandshakeState(config)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\n\t// -> e, es\n\tmsg, err := readMessage(rwc)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tpayload, _, _, err := handshakeState.ReadMessage(nil, msg)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tif len(payload) != 0 {\n\t\treturn nil, errors.New("unexpected client payload")\n\t}\n',
         '\t// -> e, es (NK)  or  -> e, es, ss (KK, app lock)\n\tmsg, err := readMessage(rwc)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\t// Try each accepted mode against the one first handshake message. App lock (Noise_KK)\n\t// is tried first: the app public key is pre-shared on this side, and the message-1 tag\n\t// verifies only when the client holds the app private key. Unless strict, the anonymous\n\t// NK handshake is also accepted so earlier clients keep working during a rollout.\n\tvar handshakeState *noise.HandshakeState\n\tfor _, mode := range scServerModes() {\n\t\tconfig := newConfigP(mode.pattern)\n\t\tconfig.Initiator = false\n\t\tconfig.StaticKeypair = noise.DHKey{\n\t\t\tPrivate: serverPrivkey,\n\t\t\tPublic:  PubkeyFromPrivkey(serverPrivkey),\n\t\t}\n\t\tif mode.appLock {\n\t\t\tconfig.PeerStatic = scAppPubkey()\n\t\t}\n\t\ths, hsErr := noise.NewHandshakeState(config)\n\t\tif hsErr != nil {\n\t\t\tcontinue\n\t\t}\n\t\tpayload, _, _, rdErr := hs.ReadMessage(nil, msg)\n\t\tif rdErr != nil || len(payload) != 0 {\n\t\t\tcontinue\n\t\t}\n\t\thandshakeState = hs\n\t\tbreak\n\t}\n\tif handshakeState == nil {\n\t\treturn nil, errors.New("unexpected client payload")\n\t}\n'),
    ])
    io.open(os.path.join(noise_dir, 'sc_applock.go'), 'w', encoding='utf-8', newline='\n').write('package noise\n\nimport (\n\t"sync/atomic"\n\n\t"github.com/flynn/noise"\n)\n\n// App lock (1FTunnel), asymmetric. See patch_noise.py.\n//\n// The 1FTunnel app holds a static Curve25519 private key; every server binary holds only the\n// matching public key. The client authenticates with Noise_KK: both static keys are pre-shared\n// (neither is sent on the wire), ss = DH(appPriv, serverPub) is mixed into the first message, and\n// the server\'s AEAD tag verifies only when the client really holds the app private key. A client\n// without it is rejected at the first handshake message. Sharing a server binary leaks only the\n// public key, which cannot impersonate the app. The keys live in sc_applock_key.go, injected at\n// build time: the native lib bakes the private key (XOR-obfuscated) and the public key; the\n// prebuilt server bakes only the public key; a source build bakes neither, so the lock is\n// unavailable and the handshake matches upstream (Noise_NK).\n\nvar scAppLockClientOn atomic.Bool\nvar scAppLockStrict atomic.Bool\n\n// scAppPrivkey returns the app static private key, or nil when none is baked (server/source build).\nfunc scAppPrivkey() []byte {\n\tif len(scAppLockPrivXor) == 0 || len(scAppLockPrivPad) == 0 {\n\t\treturn nil\n\t}\n\tk := make([]byte, len(scAppLockPrivXor))\n\tfor i := range k {\n\t\tk[i] = scAppLockPrivXor[i] ^ scAppLockPrivPad[i%len(scAppLockPrivPad)]\n\t}\n\treturn k\n}\n\n// scAppPubkey returns the app static public key (baked into both the client and the server).\nfunc scAppPubkey() []byte { return scAppLockPub }\n\n// SetClientAppLock makes the client authenticate as the 1FTunnel app (Noise_KK). No effect\n// without a baked app private key (source build).\nfunc SetClientAppLock(on bool) { scAppLockClientOn.Store(on && len(scAppPrivkey()) == KeyLen) }\n\n// SetServerAppLockStrict makes the server reject the anonymous NK handshake, so only the\n// 1FTunnel app (verified by the app static key) is accepted. Ignored when no app key is baked.\nfunc SetServerAppLockStrict(on bool) { scAppLockStrict.Store(on && len(scAppPubkey()) == KeyLen) }\n\n// AppLockAvailable reports whether this binary can verify the app key (public key baked in).\nfunc AppLockAvailable() bool { return len(scAppPubkey()) == KeyLen }\n\n// scClientStaticKeypair returns the app static keypair for the client handshake, and true when\n// the client lock is on and a keypair is baked.\nfunc scClientStaticKeypair() (noise.DHKey, bool) {\n\tif !scAppLockClientOn.Load() {\n\t\treturn noise.DHKey{}, false\n\t}\n\tpriv := scAppPrivkey()\n\tpub := scAppPubkey()\n\tif len(priv) != KeyLen || len(pub) != KeyLen {\n\t\treturn noise.DHKey{}, false\n\t}\n\treturn noise.DHKey{Private: priv, Public: pub}, true\n}\n\n// scServerMode is one handshake the server tries against the first client message.\ntype scServerMode struct {\n\tpattern noise.HandshakePattern\n\tappLock bool\n}\n\n// scServerModes lists the modes the server accepts, app lock (Noise_KK) first. The anonymous NK\n// handshake is included unless strict mode is on, so earlier clients keep working during a\n// rollout. When no app public key is baked, only NK is possible.\nfunc scServerModes() []scServerMode {\n\tvar out []scServerMode\n\tif len(scAppPubkey()) == KeyLen {\n\t\tout = append(out, scServerMode{noise.HandshakeKK, true})\n\t}\n\tif !scAppLockStrict.Load() {\n\t\tout = append(out, scServerMode{noise.HandshakeNK, false})\n\t}\n\tif len(out) == 0 {\n\t\tout = append(out, scServerMode{noise.HandshakeNK, false})\n\t}\n\treturn out\n}\n')
    io.open(os.path.join(noise_dir, 'sc_applock_key.go'), 'w', encoding='utf-8', newline='\n').write('package noise\n\n// Injected at build time. The 1FTunnel native lib bakes the app private key (XOR-obfuscated) and\n// the public key; the AutoSC prebuilt server bakes only the public key. Empty here: a source build\n// has no app key, so the app lock is unavailable and the handshake matches upstream (Noise_NK).\nvar scAppLockPrivXor = []byte{}\nvar scAppLockPrivPad = []byte{1}\nvar scAppLockPub = []byte{}\n')
    io.open(os.path.join(srv, 'sc_applock_server.go'), 'w', encoding='utf-8', newline='\n').write('package main\n\nimport (\n\t"log"\n\t"os"\n\t"strings"\n\n\t"www.bamsoftware.com/git/dnstt.git/noise"\n)\n\n// SLOWDNS_APP_LOCK=on makes the server accept only the 1FTunnel client (verified by the app static\n// key via Noise_KK) and reject the anonymous handshake used by stock dnstt and earlier apps. It\n// needs a binary built with the app public key (the AutoSC prebuilt); a source build has none, so\n// the lock cannot engage and the server stays open to every client.\nfunc scApplyAppLock() {\n\ton := false\n\tswitch strings.ToLower(strings.TrimSpace(os.Getenv("SLOWDNS_APP_LOCK"))) {\n\tcase "1", "on", "true", "yes":\n\t\ton = true\n\t}\n\tif !on {\n\t\treturn\n\t}\n\tif !noise.AppLockAvailable() {\n\t\tlog.Printf("SLOWDNS_APP_LOCK on, but this binary has no app key; staying open")\n\t\treturn\n\t}\n\tnoise.SetServerAppLockStrict(true)\n\tlog.Printf("app lock on: only the 1FTunnel client is accepted")\n}\n')
    _sc17_patch(os.path.join(srv, 'main.go'), [
        ('\tlog.Printf("effective MTU %d", mtu)\n',
         '\tlog.Printf("effective MTU %d", mtu)\n\tscApplyAppLock()\n'),
    ])

patch_app_lock(mod)


# sc-fast23 (V.1FSC.158): query tunnel diurai langsung (upstream memakai binary.Read
# per field + satu alokasi per label; perf id2 +-6% CPU dnstt). Bentuk lain dan semua
# error tetap lewat parser upstream (pesan error sama). Encoder langsung sc-fast18
# sekarang mencakup semua tipe record (SVCB/HTTPS = 89% query di id2).
def patch_fast_query(mod):
    srv = os.path.join(mod, 'dnstt-server')
    _sc17_patch(os.path.join(srv, 'main.go'), [
        ('\t\tquery, err := dns.MessageFromWireFormat(pkt)\n',
         '\t\tquery, err := scParseQuery(pkt)\n'),
    ])
    io.open(os.path.join(srv, 'sc_fastparse.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"encoding/binary"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

// Parser query cepat (sc-fast23). Upstream membaca tiap field lewat
// binary.Read (refleksi) dan satu alokasi per label; perf id2 ±6% CPU dnstt.
// Bentuk query tunnel selalu sama: header, satu question tanpa pointer
// kompresi, paling banyak satu RR tambahan bernama root (OPT), tanpa byte
// sisa. Bentuk itu diurai langsung ke satu salinan (label tidak pernah
// menunjuk buffer batch yang dipakai ulang; cap tiap slice dibatasi).
// Hasilnya sama dengan dns.MessageFromWireFormat (diuji reflect.DeepEqual);
// bentuk lain dan semua error memakai parser upstream, jadi pesan error sama.
func scParseQuery(buf []byte) (dns.Message, error) {
	if msg, ok := scFastParseQuery(buf); ok {
		return msg, nil
	}
	return dns.MessageFromWireFormat(buf)
}

func scFastParseQuery(buf []byte) (dns.Message, bool) {
	var msg dns.Message
	if len(buf) < 12 {
		return msg, false
	}
	if binary.BigEndian.Uint16(buf[4:]) != 1 || binary.BigEndian.Uint16(buf[6:]) != 0 ||
		binary.BigEndian.Uint16(buf[8:]) != 0 {
		return msg, false
	}
	arCount := binary.BigEndian.Uint16(buf[10:])
	if arCount > 1 {
		return msg, false
	}
	off := 12
	labels := 0
	for {
		if off >= len(buf) {
			return msg, false
		}
		l := int(buf[off])
		if l == 0 {
			off++
			break
		}
		if l&0xc0 != 0 {
			// Pointer kompresi atau tipe label cadangan: parser upstream.
			return msg, false
		}
		off += 1 + l
		labels++
	}
	nameEnd := off
	if labels == 0 || nameEnd-12 > 255 || off+4 > len(buf) {
		return msg, false
	}
	qType := binary.BigEndian.Uint16(buf[off:])
	qClass := binary.BigEndian.Uint16(buf[off+2:])
	off += 4
	optStart, optLen := 0, 0
	var opt dns.RR
	if arCount == 1 {
		if off+11 > len(buf) || buf[off] != 0 {
			return msg, false
		}
		opt.Type = binary.BigEndian.Uint16(buf[off+1:])
		opt.Class = binary.BigEndian.Uint16(buf[off+3:])
		opt.TTL = binary.BigEndian.Uint32(buf[off+5:])
		optLen = int(binary.BigEndian.Uint16(buf[off+9:]))
		off += 11
		optStart = off
		off += optLen
		if off > len(buf) {
			return msg, false
		}
	}
	if off != len(buf) {
		return msg, false
	}

	// Satu salinan untuk label dan data OPT.
	store := make([]byte, nameEnd-12+optLen)
	copy(store, buf[12:nameEnd])
	copy(store[nameEnd-12:], buf[optStart:optStart+optLen])
	name := make(dns.Name, 0, labels)
	for p := 0; store[p] != 0; {
		l := int(store[p])
		name = append(name, store[p+1:p+1+l:p+1+l])
		p += 1 + l
	}
	msg.ID = binary.BigEndian.Uint16(buf[0:])
	msg.Flags = binary.BigEndian.Uint16(buf[2:])
	msg.Question = []dns.Question{{Name: name, Type: qType, Class: qClass}}
	if arCount == 1 {
		s := nameEnd - 12
		opt.Data = store[s : s+optLen : s+optLen]
		msg.Additional = []dns.RR{opt}
	}
	return msg, true
}
''')

    io.open(os.path.join(srv, 'slowdns_fastparse_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"math/rand"
	"reflect"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func scRandomQueryWire(r *rand.Rand) []byte {
	name, err := scRandomTunnelName(r)
	if err != nil {
		name, _ = dns.ParseName("a.t9.example.com")
	}
	kinds := []uint16{1, 28, 16, 10, 64, 65, 5, 15, 2, 33, 255}
	q := &dns.Message{ID: uint16(r.Intn(65536)), Flags: uint16(r.Intn(65536)),
		Question: []dns.Question{{Name: name, Type: kinds[r.Intn(len(kinds))], Class: uint16(1 + r.Intn(2))}}}
	switch r.Intn(4) {
	case 0:
	case 1:
		q.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: uint16(512 + r.Intn(4000)), TTL: uint32(r.Intn(1 << 16)), Data: []byte{}}}
	case 2:
		data := make([]byte, r.Intn(40))
		r.Read(data)
		q.Additional = []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: data}}
	case 3:
		// Bentuk yang harus lewat parser upstream.
		switch r.Intn(4) {
		case 0:
			q.Additional = []dns.RR{{Name: name, Type: 16, Class: 1, Data: []byte{1, 'x'}}}
		case 1:
			q.Answer = []dns.RR{{Name: name, Type: 16, Class: 1, Data: []byte{1, 'x'}}}
		case 2:
			q.Question = append(q.Question, q.Question[0])
		case 3:
			opt := dns.RR{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}
			q.Additional = []dns.RR{opt, opt}
		}
	}
	wire, err := q.WireFormat()
	if err != nil {
		panic(err)
	}
	return wire
}

func scCheckParse(t *testing.T, iter int, wire []byte) bool {
	t.Helper()
	want, wantErr := dns.MessageFromWireFormat(wire)
	fast, fastOK := scFastParseQuery(wire)
	got, gotErr := scParseQuery(wire)
	if (wantErr == nil) != (gotErr == nil) || (wantErr != nil && wantErr.Error() != gotErr.Error()) {
		t.Fatalf("iter %d: error differs: upstream %v, fast %v", iter, wantErr, gotErr)
	}
	if wantErr != nil {
		if fastOK {
			t.Fatalf("iter %d: fast path accepted a query upstream rejects (%v)", iter, wantErr)
		}
		return false
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("iter %d: message differs\nfast     %#v\nupstream %#v", iter, got, want)
	}
	if fastOK {
		if !reflect.DeepEqual(fast, want) {
			t.Fatalf("iter %d: fast message differs", iter)
		}
		// Hasil tidak boleh menunjuk buffer masukan (buffer batch dipakai ulang).
		saved := append([]byte(nil), wire...)
		for i := range wire {
			wire[i] ^= 0xff
		}
		if !reflect.DeepEqual(fast, want) {
			t.Fatalf("iter %d: fast message aliases the input buffer", iter)
		}
		copy(wire, saved)
		// Append ke label tidak boleh menimpa label berikutnya.
		if len(fast.Question[0].Name) > 1 {
			before := append([]byte(nil), fast.Question[0].Name[1]...)
			_ = append(fast.Question[0].Name[0], 'Z')
			if string(before) != string(fast.Question[0].Name[1]) {
				t.Fatalf("iter %d: label capacity not limited", iter)
			}
		}
	}
	return fastOK
}

func TestSCFastParseMatchesUpstream(t *testing.T) {
	r := rand.New(rand.NewSource(23))
	fast := 0
	for iter := 0; iter < 20000; iter++ {
		wire := scRandomQueryWire(r)
		if iter%3 == 1 {
			// Rusak: potong, tambah byte sisa, atau ubah byte acak.
			switch r.Intn(3) {
			case 0:
				wire = wire[:r.Intn(len(wire))]
			case 1:
				wire = append(wire, byte(r.Intn(256)))
			case 2:
				wire[r.Intn(len(wire))] = byte(r.Intn(256))
			}
		}
		if scCheckParse(t, iter, wire) {
			fast++
		}
	}
	if fast < 8000 {
		t.Fatalf("fast path used for only %d queries", fast)
	}
}

func TestSCFastParseCompressedAndRoot(t *testing.T) {
	// Question dengan pointer kompresi dan question root: parser upstream.
	compressed := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 16, 0, 1}
	scCheckParse(t, 0, compressed)
	root := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 1}
	if scCheckParse(t, 1, root) {
		t.Fatal("root question must use the upstream parser")
	}
	long := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for i := 0; i < 5; i++ {
		long = append(long, 63)
		long = append(long, make([]byte, 63)...)
		for j := len(long) - 63; j < len(long); j++ {
			long[j] = 'a'
		}
	}
	long = append(long, 0, 0, 16, 0, 1)
	scCheckParse(t, 2, long) // nama > 255 byte: error upstream yang sama
}

func BenchmarkSCParseQuery(b *testing.B) {
	r := rand.New(rand.NewSource(5))
	name, _ := dns.ParseName("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.lmnopqrstu.nsx-id2-1forcr.zivpn.site")
	_ = r
	q := &dns.Message{ID: 9, Flags: 0x0100, Question: []dns.Question{{Name: name, Type: 64, Class: 1}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}}}
	wire, _ := q.WireFormat()
	b.Run("upstream", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := dns.MessageFromWireFormat(wire); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("fast", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := scParseQuery(wire); err != nil {
				b.Fatal(err)
			}
		}
	})
}
''')


patch_fast_query(mod)


# sc-fast24 (V.1FSC.159): query tanpa data diparkir per klien (tanpa memblok sendLoop)
# sampai paket klien itu ada atau SLOWDNS_PARK_MS lewat. Upstream menjawab kosong begitu
# query lain masuk dari klien mana pun; di id2 47-49% jawaban kosong.
def patch_query_park(mod):
    srv = os.path.join(mod, 'dnstt-server')
    tun = os.path.join(mod, 'turbotunnel')
    _sc17_patch(os.path.join(srv, 'main.go'), [
        ('\tDup      uint64         // kunci salinan query (sc-fast17), 0 = tidak dilacak\n}',
         '\tDup      uint64         // kunci salinan query (sc-fast17), 0 = tidak dilacak\n\tParked   bool           // sc-fast24: pernah diparkir; dijawab tanpa menunggu\n}'),
        ('case ch <- &record{resp, addr, clientID, size, dnsConn, dupKey}:',
         'case ch <- &record{resp, addr, clientID, size, dnsConn, dupKey, false}:'),
        ('\tw := scNewPacketWriter()\n\tfor {\n\t\trec := nextRec\n\t\tnextRec = nil\n\n\t\tif rec == nil {\n\t\t\tvar ok bool\n\t\t\tselect {\n\t\t\tcase rec, ok = <-ch:\n\t\t\tdefault:\n\t\t\t\t// Tidak ada query menunggu: kirim batch tertunda dulu.\n\t\t\t\tif err := w.flush(); err != nil {\n\t\t\t\t\treturn err\n\t\t\t\t}\n\t\t\t\trec, ok = <-ch\n\t\t\t}\n\t\t\tif !ok {\n\t\t\t\tbreak\n\t\t\t}\n\t\t}\n',
         '\tw := scNewPacketWriter()\n\tpark := scNewParker(ttConn, scParkDurationFromEnv())\n\tlog.Printf("query parking %v", time.Duration(park.dur))\n\tfor {\n\t\trec := nextRec\n\t\tnextRec = nil\n\n\t\tif rec == nil {\n\t\t\t// Query parkir yang kini punya data atau sudah habis waktunya dulu.\n\t\t\trec = park.ready()\n\t\t}\n\t\tif rec == nil {\n\t\t\tvar ok bool\n\t\t\tselect {\n\t\t\tcase rec, ok = <-ch:\n\t\t\tdefault:\n\t\t\t\t// Tidak ada query menunggu: kirim batch tertunda dulu.\n\t\t\t\tif err := w.flush(); err != nil {\n\t\t\t\t\treturn err\n\t\t\t\t}\n\t\t\t\trec, ok = park.wait(ch)\n\t\t\t}\n\t\t\tif !ok {\n\t\t\t\tbreak\n\t\t\t}\n\t\t\tif rec == nil {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t}\n\t\tif park.take(rec) {\n\t\t\tcontinue\n\t\t}\n'),
        ('\t\t\t\t\t\tif !first {\n\t\t\t\t\t\t\t// Paket kedua dst. harus sudah tersedia',
         '\t\t\t\t\t\tif !first || rec.Parked {\n\t\t\t\t\t\t\t// Query parkir (sc-fast24) tidak menunggu.\n\t\t\t\t\t\t\t// Paket kedua dst. harus sudah tersedia'),
        ('            rec.Resp.Answer = answers\n',
         '            rec.Resp.Answer = answers\n            park.touch(rec.ClientID)\n'),
    ])
    _sc17_patch(os.path.join(tun, 'queuepacketconn.go'), [
        ('\tcase c.remotes.SendQueue(addr) <- buf:\n\t\treturn len(buf), nil',
         '\tcase c.remotes.SendQueue(addr) <- buf:\n\t\tsignalDataWake()\n\t\treturn len(buf), nil'),
    ])
    io.open(os.path.join(tun, 'sc_wake.go'), 'w', encoding='utf-8', newline='\n').write(r'''package turbotunnel

import "sync/atomic"

// DataWake (SC sc-fast24) receives one signal after WriteTo queued a packet for any
// client, so dnstt-server's sendLoop can answer a parked query as soon as data for
// that client exists instead of polling. Off (no signal, no cost) until enabled.
var DataWake = make(chan struct{}, 1)

var dataWakeOn atomic.Bool

// EnableDataWake turns the signal on; called once when query parking is enabled.
func EnableDataWake() { dataWakeOn.Store(true) }

func signalDataWake() {
	if dataWakeOn.Load() {
		select {
		case DataWake <- struct{}{}:
		default:
		}
	}
}
''')

    io.open(os.path.join(srv, 'sc_park.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Parkir query per klien (sc-fast24).
//
// Upstream menahan query sampai paket pertama untuk kliennya ada (maks 1 detik),
// TAPI berhenti menunggu begitu query lain masuk dari klien mana pun: satu
// sendLoop melayani semua klien, jadi menunggu satu klien menahan semua. Di
// server ramai query datang tiap <1 ms, sehingga query hampir selalu dijawab
// kosong kalau antrean kliennya kebetulan kosong sesaat (id2: 47-49% jawaban
// kosong). Klien 1FTunnel hanya mengirim query baru setelah jawaban berisi data,
// jadi tiap jawaban kosong juga mengecilkan jumlah query yang beredar.
//
// Di sini query yang belum punya data diparkir per klien (tanpa memblok
// sendLoop) sampai paket untuk klien itu ada (sinyal turbotunnel.DataWake dari
// WriteTo, tanpa polling) atau batas waktu parkir lewat (lalu dijawab kosong,
// seperti dulu). Query terlama dilayani lebih dulu. Format DNS tidak berubah.
//
// SLOWDNS_PARK_MS (0 = mati, perilaku sc-fast23; maks 1000 = maxResponseDelay).
// Bawaan MATI: A/B langsung di id2 (01-12-2026, 3x0 vs 3x80 ms, 25 detik per
// putaran) tidak menunjukkan beda jawaban kosong, byte per query, maupun CPU per
// Mbps (klien mengirim poll lebih banyak dari yang bisa diisi data), jadi efek ke
// speed hanya bisa dinilai di HP. Untuk uji pakai 80 ms: resolver XL mengulang
// query yang belum dijawab setelah ~90-110 ms (port dan ID baru, terukur
// 29-11-2026), jadi parkir lebih lama hanya menambah salinan query.
const (
	scParkDefaultMs    = 0
	scParkMaxMs        = 1000
	scParkMaxPerClient = 1024
	scParkMaxClients   = 4096
	scParkMaxTotal     = 16384
)

type scParkEntry struct {
	rec      *record
	deadline int64
	done     bool
}

type scParkClient struct {
	entries  []*scParkEntry
	unstash  <-chan []byte
	outgoing <-chan []byte
	wake     <-chan struct{}
}

type scParker struct {
	dur      int64
	tt       *turbotunnel.QueuePacketConn
	clients  map[turbotunnel.ClientID]*scParkClient
	order    []*scParkEntry
	count    int
	rescan   bool
	timer    *time.Timer
	timerSet bool
}

func scParkDurationFromEnv() time.Duration {
	v := strings.TrimSpace(os.Getenv("SLOWDNS_PARK_MS"))
	ms := scParkDefaultMs
	if v != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.ToLower(v), "ms"))
		if err != nil || n < 0 {
			log.Printf("SLOWDNS_PARK_MS %q tidak valid; pakai %d ms", v, scParkDefaultMs)
		} else {
			ms = n
		}
	}
	if ms > scParkMaxMs {
		ms = scParkMaxMs
	}
	return time.Duration(ms) * time.Millisecond
}

func scNewParker(tt *turbotunnel.QueuePacketConn, dur time.Duration) *scParker {
	p := &scParker{dur: int64(dur), tt: tt, clients: make(map[turbotunnel.ClientID]*scParkClient)}
	if dur > 0 {
		turbotunnel.EnableDataWake()
		p.timer = time.NewTimer(time.Hour)
		p.stopTimer()
	}
	return p
}

func (p *scParker) stopTimer() {
	if !p.timer.Stop() {
		select {
		case <-p.timer.C:
		default:
		}
	}
	p.timerSet = false
}

// hasData: stash atau antrean kirim klien berisi paket. Antrean kirim yang baru
// dibuat (sc-fast9, lazy) diketahui lewat kanal wake lalu dibaca ulang.
func (p *scParker) hasData(cid turbotunnel.ClientID, c *scParkClient) bool {
	if len(c.unstash) > 0 || (c.outgoing != nil && len(c.outgoing) > 0) {
		return true
	}
	if c.outgoing == nil {
		select {
		case <-c.wake:
			c.unstash, c.outgoing, c.wake = p.tt.PeekQueues(cid)
			return len(c.unstash) > 0 || (c.outgoing != nil && len(c.outgoing) > 0)
		default:
		}
	}
	return false
}

// take memarkir rec kalau kliennya belum punya data. false = jawab sekarang.
// rec yang tidak diparkir karena batas penuh tetap ditandai Parked supaya
// sendLoop tidak menunggu untuknya (menunggu memblok semua klien).
func (p *scParker) take(rec *record) bool {
	if p.dur <= 0 || rec.Parked || rec.Resp.Rcode() != dns.RcodeNoError || len(rec.Resp.Question) != 1 {
		return false
	}
	rec.Parked = true
	c := p.clients[rec.ClientID]
	if c == nil {
		unstash, outgoing, wake := p.tt.PeekQueues(rec.ClientID)
		c = &scParkClient{unstash: unstash, outgoing: outgoing, wake: wake}
		if p.hasData(rec.ClientID, c) || p.count >= scParkMaxTotal || len(p.clients) >= scParkMaxClients {
			return false
		}
		p.clients[rec.ClientID] = c
	} else if len(c.entries) >= scParkMaxPerClient || p.count >= scParkMaxTotal {
		return false
	}
	e := &scParkEntry{rec: rec, deadline: time.Now().UnixNano() + p.dur}
	c.entries = append(c.entries, e)
	p.order = append(p.order, e)
	p.count++
	return true
}

func (p *scParker) popClient(cid turbotunnel.ClientID, c *scParkClient) *record {
	return p.removeEntry(cid, c, 0)
}

func (p *scParker) removeEntry(cid turbotunnel.ClientID, c *scParkClient, i int) *record {
	e := c.entries[i]
	copy(c.entries[i:], c.entries[i+1:])
	c.entries[len(c.entries)-1] = nil
	c.entries = c.entries[:len(c.entries)-1]
	if len(c.entries) == 0 {
		delete(p.clients, cid)
	}
	e.done = true
	rec := e.rec
	e.rec = nil
	p.count--
	return rec
}

// ready mengembalikan query parkir yang siap dijawab: kedaluwarsa (jawaban
// kosong) atau kliennya sekarang punya data. nil = tidak ada.
func (p *scParker) ready() *record {
	if p.count == 0 {
		return nil
	}
	now := time.Now().UnixNano()
	for len(p.order) > 0 {
		e := p.order[0]
		if e.done {
			p.order[0] = nil
			p.order = p.order[1:]
			continue
		}
		if e.deadline > now {
			break
		}
		// Entri tertua klien ini biasanya e (FIFO, durasi parkir sama).
		cid := e.rec.ClientID
		if c := p.clients[cid]; c != nil {
			for i, x := range c.entries {
				if x == e {
					return p.removeEntry(cid, c, i)
				}
			}
		}
		e.done = true
	}
	select {
	case <-turbotunnel.DataWake:
		p.rescan = true
	default:
	}
	if !p.rescan {
		return nil
	}
	for cid, c := range p.clients {
		if p.hasData(cid, c) {
			// Klien lain mungkin juga punya data: periksa lagi di putaran berikut.
			return p.popClient(cid, c)
		}
	}
	p.rescan = false
	return nil
}

// touch: sendLoop baru menyimpan paket ke stash klien (respons penuh); query
// parkir klien itu boleh memakainya.
func (p *scParker) touch(cid turbotunnel.ClientID) {
	if p.count > 0 && p.clients[cid] != nil {
		p.rescan = true
	}
}

// wait menunggu query baru, data untuk klien yang parkir, atau batas parkir
// tertua. (nil, true) = periksa ready lagi.
func (p *scParker) wait(ch <-chan *record) (*record, bool) {
	if p.count == 0 {
		r, ok := <-ch
		return r, ok
	}
	var next int64
	for _, e := range p.order {
		if !e.done {
			next = e.deadline
			break
		}
	}
	d := time.Duration(next - time.Now().UnixNano())
	if d < 0 {
		d = 0
	}
	p.timer.Reset(d)
	p.timerSet = true
	select {
	case r, ok := <-ch:
		p.stopTimer()
		return r, ok
	case <-turbotunnel.DataWake:
		p.stopTimer()
		p.rescan = true
		return nil, true
	case <-p.timer.C:
		p.timerSet = false
		return nil, true
	}
}
''')

    io.open(os.path.join(srv, 'slowdns_park_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"net"
	"sync"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

type scParkTestConn struct {
	mu  sync.Mutex
	out chan scParkTestReply
}

type scParkTestReply struct {
	id   uint16
	data int
	at   time.Time
}

func (c *scParkTestConn) ReadFrom([]byte) (int, net.Addr, error) { select {} }
func (c *scParkTestConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	msg, err := dns.MessageFromWireFormat(b)
	if err != nil {
		panic(err)
	}
	n := 0
	for _, a := range msg.Answer {
		if p, err := dns.DecodeRDataTXT(a.Data); err == nil {
			n += len(p)
		}
	}
	c.out <- scParkTestReply{msg.ID, n, time.Now()}
	return len(b), nil
}
func (c *scParkTestConn) Close() error                     { return nil }
func (c *scParkTestConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *scParkTestConn) SetDeadline(time.Time) error      { return nil }
func (c *scParkTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scParkTestConn) SetWriteDeadline(time.Time) error { return nil }

func scParkTestRecord(t *testing.T, id uint16, cid turbotunnel.ClientID) *record {
	name, err := dns.ParseName("aaaa.t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	resp := &dns.Message{
		ID:         id,
		Flags:      0x8400,
		Question:   []dns.Question{{Name: name, Type: dns.RRTypeTXT, Class: dns.ClassIN}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}},
	}
	return &record{Resp: resp, Addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(id)}, ClientID: cid, Size: 1232}
}

func scParkRun(t *testing.T, parkMs string) (*turbotunnel.QueuePacketConn, chan *record, *scParkTestConn) {
	t.Setenv("SLOWDNS_PARK_MS", parkMs)
	tt := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, time.Minute)
	ch := make(chan *record, 64)
	conn := &scParkTestConn{out: make(chan scParkTestReply, 64)}
	go sendLoop(conn, tt, ch, 1000)
	t.Cleanup(func() { close(ch); tt.Close() })
	return tt, ch, conn
}

func scParkExpect(t *testing.T, conn *scParkTestConn, within time.Duration) scParkTestReply {
	t.Helper()
	select {
	case r := <-conn.out:
		return r
	case <-time.After(within):
		t.Fatalf("no reply within %v", within)
	}
	return scParkTestReply{}
}

func scParkExpectNone(t *testing.T, conn *scParkTestConn, during time.Duration) {
	t.Helper()
	select {
	case r := <-conn.out:
		t.Fatalf("unexpected reply %+v", r)
	case <-time.After(during):
	}
}

func TestSCParkAnswersWithDataInsteadOfEmpty(t *testing.T) {
	tt, ch, conn := scParkRun(t, "400")
	x := turbotunnel.ClientID{1}
	y := turbotunnel.ClientID{2}
	start := time.Now()
	ch <- scParkTestRecord(t, 1, x)
	// Another client's query must not end the wait of client x's query (it did upstream).
	ch <- scParkTestRecord(t, 2, y)
	scParkExpectNone(t, conn, 60*time.Millisecond)
	if _, err := tt.WriteTo([]byte("hello-x"), x); err != nil {
		t.Fatal(err)
	}
	r := scParkExpect(t, conn, time.Second)
	if r.id != 1 || r.data == 0 {
		t.Fatalf("parked query of x answered %+v, want id 1 with data", r)
	}
	// y never gets data: answered empty once its park time is over.
	r = scParkExpect(t, conn, time.Second)
	if r.id != 2 || r.data != 0 {
		t.Fatalf("y answered %+v, want empty id 2", r)
	}
	if waited := r.at.Sub(start); waited < 350*time.Millisecond || waited > 900*time.Millisecond {
		t.Fatalf("empty answer after %v, want about 400 ms", waited)
	}
}

func TestSCParkServesOldestFirstAndDataAtOnce(t *testing.T) {
	tt, ch, conn := scParkRun(t, "500")
	x := turbotunnel.ClientID{3}
	ch <- scParkTestRecord(t, 10, x)
	ch <- scParkTestRecord(t, 11, x)
	scParkExpectNone(t, conn, 40*time.Millisecond)
	tt.WriteTo([]byte("one"), x)
	if r := scParkExpect(t, conn, time.Second); r.id != 10 || r.data == 0 {
		t.Fatalf("got %+v, want oldest (10) with data", r)
	}
	tt.WriteTo([]byte("two"), x)
	if r := scParkExpect(t, conn, time.Second); r.id != 11 || r.data == 0 {
		t.Fatalf("got %+v, want 11 with data", r)
	}
	// Data already queued: a new query is answered at once, not parked.
	tt.WriteTo([]byte("three"), x)
	time.Sleep(20 * time.Millisecond)
	ch <- scParkTestRecord(t, 12, x)
	if r := scParkExpect(t, conn, 100*time.Millisecond); r.id != 12 || r.data == 0 {
		t.Fatalf("got %+v, want 12 with data at once", r)
	}
}

func TestSCParkOffKeepsUpstreamBehaviour(t *testing.T) {
	_, ch, conn := scParkRun(t, "0")
	x := turbotunnel.ClientID{4}
	y := turbotunnel.ClientID{5}
	ch <- scParkTestRecord(t, 20, x)
	ch <- scParkTestRecord(t, 21, y)
	// Upstream: the second query ends the wait of the first (empty), then waits itself.
	if r := scParkExpect(t, conn, 200*time.Millisecond); r.id != 20 || r.data != 0 {
		t.Fatalf("got %+v, want empty 20 at once", r)
	}
}

func TestSCParkDurationEnv(t *testing.T) {
	for _, c := range []struct {
		v    string
		want time.Duration
	}{{"", 0}, {"0", 0}, {"150", 150 * time.Millisecond}, {"80ms", 80 * time.Millisecond},
		{"5000", time.Second}, {"x", 0}, {"-1", 0}} {
		t.Setenv("SLOWDNS_PARK_MS", c.v)
		if got := scParkDurationFromEnv(); got != c.want {
			t.Fatalf("%q: got %v want %v", c.v, got, c.want)
		}
	}
}
''')


patch_query_park(mod)


# sc-fast25 (V.1FSC.160): config 1FTunnel yang diamankan server meminta kuncinya ke
# API AutoSC lewat SlowDNS (pengguna tanpa kuota). Stream domain SSH yang dibuka
# dengan "POST /vps/seal/" diteruskan ke -seal-upstream (loopback), bukan Dropbear.
def patch_seal_route(mod):
    srv = os.path.join(mod, 'dnstt-server')
    _sc17_patch(os.path.join(srv, 'main.go'), [
        ('func handleStream(stream *smux.Stream, upstream string, conv uint32, clientID string) error {',
         'func handleStream(stream *smux.Stream, upstream string, conv uint32, clientID string, head ...[]byte) error {'),
        ('\ttracked := scTrackStream(upstreamTCPConn, clientID)\n\tdefer scUntrackStream(tracked)\n',
         '\ttracked := scTrackStream(upstreamTCPConn, clientID)\n\tdefer scUntrackStream(tracked)\n\t// sc-fast25: byte yang sudah dibaca untuk mengenali stream seal.\n\tfor _, h := range head {\n\t\tif len(h) == 0 {\n\t\t\tcontinue\n\t\t}\n\t\tif _, err := scSessionWriter(upstreamTCPConn, tracked).Write(h); err != nil {\n\t\t\treturn fmt.Errorf("stream %08x:%d write upstream: %v", conv, stream.ID(), err)\n\t\t}\n\t}\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_route.go'), [
        ('\treturn handleStream(stream, upstream, conn.GetConv(), clientID)\n}',
         '\treturn scHandleSSHStream(stream, upstream, conn.GetConv(), clientID)\n}'),
        ('\tflag.StringVar(&scRoutesFileFlag, "routes-file", "", "file with ROUTE_SSH/ROUTE_XRAY/ROUTE_HC switches (0/1), re-read when it changes")\n',
         '\tflag.StringVar(&scRoutesFileFlag, "routes-file", "", "file with ROUTE_SSH/ROUTE_XRAY/ROUTE_HC switches (0/1), re-read when it changes")\n\tflag.StringVar(&scSealUpstreamFlag, "seal-upstream", "", "AutoSC API HOST:PORT (loopback) for 1FTunnel config seal requests on the SSH domain")\n'),
    ])
    io.open(os.path.join(srv, 'sc_seal.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/xtaci/smux"
)

// Jalur seal (sc-fast25). Config 1FTunnel yang diamankan server meminta kunci
// akunnya ke API AutoSC (/vps/seal/*) sebelum login SSH. Lewat SlowDNS tidak ada
// jalur lain ke VPS (pengguna tanpa kuota), jadi stream di domain SSH yang dibuka
// dengan "POST /vps/seal/" diteruskan ke API (-seal-upstream, loopback saja),
// bukan ke Dropbear. 1FTunnel (JSch) selalu mengirim versi SSH lebih dulu, jadi
// stream SSH biasa langsung dikenali dari byte pertamanya ('S' != 'P'); klien
// yang menunggu banner server lebih dulu menunggu paling lama scSealPeekTimeout.

const (
	scSealPrefix      = "POST /vps/seal/"
	scSealPeekTimeout = 1500 * time.Millisecond
)

var (
	scSealUpstreamFlag string
	scSealOnce         sync.Once
	scSealUpstream     string
)

func scSealAddr() string {
	scSealOnce.Do(func() {
		raw := scSealUpstreamFlag
		if raw == "" {
			return
		}
		host, port, err := net.SplitHostPort(raw)
		ip := net.ParseIP(host)
		if err != nil || port == "" || port == "0" || ip == nil || !ip.IsLoopback() {
			log.Printf("seal-upstream %q: wajib HOST:PORT loopback; jalur seal mati", raw)
			return
		}
		scSealUpstream = raw
	})
	return scSealUpstream
}

// scSealPeek membaca awal stream sampai cukup untuk memutuskan. match = stream
// seal; head = byte yang sudah terbaca (diteruskan ke tujuan mana pun).
func scSealPeek(stream io.Reader, setDeadline func(time.Time) error) (head []byte, match bool) {
	buf := make([]byte, len(scSealPrefix))
	n := 0
	_ = setDeadline(time.Now().Add(scSealPeekTimeout))
	defer setDeadline(time.Time{})
	for n < len(buf) {
		m, err := stream.Read(buf[n:])
		n += m
		if !bytes.HasPrefix([]byte(scSealPrefix), buf[:n]) {
			return buf[:n], false
		}
		if err != nil {
			return buf[:n], false
		}
	}
	return buf[:n], true
}

func scHandleSSHStream(stream *smux.Stream, upstream string, conv uint32, clientID string) error {
	seal := scSealAddr()
	if seal == "" {
		return handleStream(stream, upstream, conv, clientID)
	}
	head, match := scSealPeek(stream, stream.SetReadDeadline)
	if !match {
		return handleStream(stream, upstream, conv, clientID, head)
	}
	return scPipeSeal(stream, seal, conv, head)
}

// scPipeSeal meneruskan satu permintaan seal ke API lalu jawabannya kembali.
func scPipeSeal(stream *smux.Stream, seal string, conv uint32, head []byte) error {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	up, err := dialer.Dial("tcp", seal)
	if err != nil {
		return fmt.Errorf("stream %08x:%d connect seal: %v", conv, stream.ID(), err)
	}
	defer up.Close()
	if _, err := up.Write(head); err != nil {
		return fmt.Errorf("stream %08x:%d write seal: %v", conv, stream.ID(), err)
	}
	// Satu permintaan kecil; batasi waktu supaya stream tidak menggantung.
	_ = up.SetDeadline(time.Now().Add(60 * time.Second))
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, io.LimitReader(stream, 1<<20))
		if tcp, ok := up.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
		close(done)
	}()
	_, err = io.Copy(stream, io.LimitReader(up, 1<<20))
	stream.Close()
	<-done
	if err != nil && !errors.Is(err, io.ErrClosedPipe) && err != io.EOF {
		return fmt.Errorf("stream %08x:%d copy seal: %v", conv, stream.ID(), err)
	}
	return nil
}
''')

    io.open(os.path.join(srv, 'slowdns_seal_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bufio"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

// scSealTestListener answers every connection with reply after reading what the
// peer sent first (up to the first newline), and reports that first line.
func scSealTestListener(t *testing.T, reply string) (string, chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				line, _ := bufio.NewReader(c).ReadString('\n')
				got <- line
				_, _ = io.WriteString(c, reply)
			}(c)
		}
	}()
	return ln.Addr().String(), got
}

func scSealTestPair(t *testing.T) (*smux.Session, *smux.Session) {
	t.Helper()
	a, b := net.Pipe()
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	server, err := smux.Server(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, err := smux.Client(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return server, client
}

func scSealTestRun(t *testing.T, sealAddr, sshAddr string, send string) string {
	t.Helper()
	server, client := scSealTestPair(t)
	scSealUpstreamFlag = sealAddr
	scSealOnce = sync.Once{}
	scSealUpstream = ""
	go func() {
		st, err := server.AcceptStream()
		if err != nil {
			return
		}
		_ = scHandleSSHStream(st, sshAddr, 1, "")
		st.Close()
	}()
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if send != "" {
		if _, err := io.WriteString(st, send); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply, _ := io.ReadAll(io.LimitReader(st, 4096))
	return string(reply)
}

func TestSCSealRoutesSealRequestsToTheAPI(t *testing.T) {
	sealAddr, sealGot := scSealTestListener(t, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	sshAddr, sshGot := scSealTestListener(t, "SSH-2.0-dropbear\r\n")
	reply := scSealTestRun(t, sealAddr, sshAddr, "POST /vps/seal/unlock HTTP/1.1\r\nHost: seal\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(reply, "HTTP/1.1 200 OK") {
		t.Fatalf("reply %q", reply)
	}
	if line := <-sealGot; line != "POST /vps/seal/unlock HTTP/1.1\r\n" {
		t.Fatalf("API saw %q", line)
	}
	select {
	case line := <-sshGot:
		t.Fatalf("dropbear must not see a seal request, got %q", line)
	default:
	}
}

func TestSCSealLeavesSSHStreamsAlone(t *testing.T) {
	sealAddr, sealGot := scSealTestListener(t, "HTTP/1.1 500 X\r\n\r\n")
	sshAddr, sshGot := scSealTestListener(t, "SSH-2.0-dropbear\r\n")
	reply := scSealTestRun(t, sealAddr, sshAddr, "SSH-2.0-JSCH_0.2\r\n")
	if !strings.HasPrefix(reply, "SSH-2.0-dropbear") {
		t.Fatalf("reply %q", reply)
	}
	if line := <-sshGot; line != "SSH-2.0-JSCH_0.2\r\n" {
		t.Fatalf("dropbear saw %q (peeked bytes must reach it unchanged)", line)
	}
	select {
	case line := <-sealGot:
		t.Fatalf("API must not see SSH, got %q", line)
	default:
	}
}

func TestSCSealPrefixLookalikeGoesToSSH(t *testing.T) {
	sealAddr, _ := scSealTestListener(t, "HTTP/1.1 500 X\r\n\r\n")
	sshAddr, sshGot := scSealTestListener(t, "SSH-2.0-dropbear\r\n")
	_ = scSealTestRun(t, sealAddr, sshAddr, "POST /vps/other HTTP/1.1\r\n")
	if line := <-sshGot; line != "POST /vps/other HTTP/1.1\r\n" {
		t.Fatalf("dropbear saw %q", line)
	}
}

func TestSCSealServerFirstClientStillConnects(t *testing.T) {
	sealAddr, _ := scSealTestListener(t, "HTTP/1.1 500 X\r\n\r\n")
	// A client that waits for the server banner sends nothing: after the peek
	// timeout the stream goes to SSH as before.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "SSH-2.0-dropbear\r\n")
		time.Sleep(200 * time.Millisecond)
	}()
	start := time.Now()
	reply := scSealTestRun(t, sealAddr, ln.Addr().String(), "")
	if !strings.HasPrefix(reply, "SSH-2.0-dropbear") {
		t.Fatalf("reply %q", reply)
	}
	if waited := time.Since(start); waited < scSealPeekTimeout || waited > scSealPeekTimeout+3*time.Second {
		t.Fatalf("banner after %v", waited)
	}
}

func TestSCSealUpstreamMustBeLoopback(t *testing.T) {
	for _, c := range []struct{ raw, want string }{
		{"127.0.0.1:8088", "127.0.0.1:8088"}, {"[::1]:8088", "[::1]:8088"},
		{"10.0.0.1:8088", ""}, {"127.0.0.1", ""}, {"", ""},
	} {
		scSealUpstreamFlag = c.raw
		scSealOnce = sync.Once{}
		scSealUpstream = ""
		if got := scSealAddr(); got != c.want {
			t.Fatalf("%q -> %q, want %q", c.raw, got, c.want)
		}
	}
	scSealUpstreamFlag = ""
	scSealOnce = sync.Once{}
	scSealUpstream = ""
}
''')


patch_seal_route(mod)


# sc-fast26 (V.1FSC.162): penanda antrean untuk klien 1FTunnel yang mendukungnya
# (poll padding 9 byte). Klien lain tidak berubah.
def patch_more_marker(mod):
    srv = os.path.join(mod, 'dnstt-server')
    _sc17_patch(os.path.join(srv, 'main.go'), [
        ('\t\t\twatch := clientEdnsRecord(clientID, size, query.Question[0].Type, uint16(route))\n',
         '\t\t\tscMoreNote(clientID, payload)\n'
         '\t\t\twatch := clientEdnsRecord(clientID, size, query.Question[0].Type, uint16(route))\n'),
        ('\tdelete(clientRoute, cid)\n\tclientEdnsMu.Unlock()\n',
         '\tdelete(clientRoute, cid)\n\tclientEdnsMu.Unlock()\n\tscMoreForget(cid)\n'),
        ('\tlog.Printf("query parking %v", time.Duration(park.dur))\n',
         '\tscAge := scNewMoreAge()\n'
         '\tlog.Printf("query parking %v, klien penanda %v (umur antrean %v)", time.Duration(park.dur), time.Duration(park.moreDur), time.Duration(scAge.age))\n'),
        ('\t\t\t\tprobeExtra = probeLimit - limit\n\t\t\t}\n',
         '\t\t\t\tprobeExtra = probeLimit - limit\n\t\t\t}\n'
         '\t\t\t// sc-fast26: klien penanda (penanda hanya kalau masih ada tempat).\n'
         '\t\t\tscMore := scMoreCapable(rec.ClientID)\n'),
        ('\t\t\t\t\tttConn.Stash(p, rec.ClientID)\n\t\t\t\t\tbreak\n',
         '\t\t\t\t\tttConn.Stash(p, rec.ClientID)\n\t\t\t\t\tlimit += 2 + len(p) // paket tidak ikut respons ini\n\t\t\t\t\tbreak\n'),
        ('\t\t\twaiting, first := false, true\n',
         '\t\t\twaiting, first := false, true\n\t\t\tscWoke := false\n'),
        ('\t\t\t\t\t\tif !first || rec.Parked {\n',
         '\t\t\t\t\t\tif !first || rec.Parked || scWoke {\n'),
        ('\t\t\t\t\t\t\t// Antrean kirim baru dibuat: ambil ulang, timer tetap jalan.\n\t\t\t\t\t\t\tcontinue\n\t\t\t\t\t\t}\n',
         '\t\t\t\t\t\t\t// Antrean kirim baru dibuat: ambil ulang, timer tetap jalan.\n\t\t\t\t\t\t\tcontinue\n'
         '\t\t\t\t\t\tcase <-park.wakeChan():\n'
         '\t\t\t\t\t\t\t// sc-fast26: ada data untuk klien yang parkir. Akhiri tunggu\n'
         '\t\t\t\t\t\t\t// seperti saat query lain masuk (upstream); data klien ini\n'
         '\t\t\t\t\t\t\t// sendiri tetap diambil lewat putaran berikut.\n'
         '\t\t\t\t\t\t\tpark.rescan = true\n\t\t\t\t\t\t\tscWoke = true\n\t\t\t\t\t\t\tcontinue\n'
         '\t\t\t\t\t\t}\n'),
        ('            if !probing && probeLimit > 0 && scPayloadHasFreshPush(payload.Bytes(), plan.fresh) {\n',
         '            if scMore && payload.Len() > 0 && limit >= scMoreReserve {\n'
         '                scMoreAppend(&payload, scAge.more(rec.ClientID, park.parkedFor(rec.ClientID) == 0 && scMoreBacklog(ttConn, rec.ClientID)))\n'
         '            }\n'
         '            if !probing && probeLimit > 0 && scPayloadHasFreshPush(payload.Bytes(), plan.fresh) {\n'),
    ])
    # Buffer salinan upstream -> stream 16 KiB per stream (dulu 32 KiB dari
    # TCPConn.WriteTo bawaan): id3 06-12-2026 ±700 stream = 28 MB dari 51 MB heap hidup.
    _sc17_patch(os.path.join(srv, 'main.go'), [
        ('\t\t_, err := io.Copy(scStreamWriter(stream, tracked), upstreamTCPConn)\n',
         '\t\t_, err := scCopyDown(scStreamWriter(stream, tracked), upstreamTCPConn)\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_route.go'), [
        ('\t\t_, err := io.Copy(scStreamWriter(stream, tracked), upstreamTCPConn)\n',
         '\t\t_, err := scCopyDown(scStreamWriter(stream, tracked), upstreamTCPConn)\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_guard.go'), [
        ('\t\t\tdelete(clientKinds, k)\n',
         '\t\t\tdelete(clientKinds, k)\n\t\t\tscMoreForget(k)\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_park.go'), [
        ('\tdur      int64\n\ttt       *turbotunnel.QueuePacketConn\n',
         '\tdur      int64\n\tmoreDur  int64 // sc-fast26: parkir khusus klien penanda (dur 0)\n\ttt       *turbotunnel.QueuePacketConn\n'),
        ('\tp := &scParker{dur: int64(dur), tt: tt, clients: make(map[turbotunnel.ClientID]*scParkClient)}\n\tif dur > 0 {\n',
         '\tp := &scParker{dur: int64(dur), tt: tt, clients: make(map[turbotunnel.ClientID]*scParkClient)}\n'
         '\tif dur <= 0 {\n\t\tp.moreDur = int64(scMoreParkFromEnv())\n\t}\n'
         '\tif dur > 0 || p.moreDur > 0 {\n'),
        ('\tif p.dur <= 0 || rec.Parked || rec.Resp.Rcode() != dns.RcodeNoError || len(rec.Resp.Question) != 1 {\n',
         '\t// Satu durasi berlaku dalam satu waktu (urutan kedaluwarsa tetap FIFO).\n'
         '\tdur := p.dur\n'
         '\tif dur <= 0 && p.moreDur > 0 && scMoreCapable(rec.ClientID) {\n\t\tdur = p.moreDur\n\t}\n'
         '\tif dur <= 0 || rec.Parked || rec.Resp.Rcode() != dns.RcodeNoError || len(rec.Resp.Question) != 1 {\n'),
        ('\te := &scParkEntry{rec: rec, deadline: time.Now().UnixNano() + p.dur}\n',
         '\te := &scParkEntry{rec: rec, deadline: time.Now().UnixNano() + dur}\n'),
    ])
    io.open(os.path.join(srv, 'sc_more.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bytes"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// Penanda antrean (sc-fast26).
//
// Klien dnstt mengirim poll baru setelah jawaban berisi data. Klien 1FTunnel
// mengirim DUA poll setelah jawaban "penuh" supaya jumlah query yang beredar
// tumbuh. Dengan MTU sesi 929, setiap jawaban berisi satu segmen KCP terlihat
// penuh, jadi tiap paket data memancing dua poll dan separuh query dijawab
// kosong (id3, 06-12-2026: 46% jawaban kosong, 7.000 query/detik dari satu klien
// yang mengunduh 32 Mbps). Setiap query, kosong atau berisi, berbiaya CPU sama.
//
// Klien yang mendukung penanda memberi tahu lewat padding poll 9 byte (klien
// lama 8 byte). Untuk klien itu saja, jawaban yang berisi data membawa paket
// 2 byte {0xfe, more}: more=1 kalau antrean klien di server masih berisi
// setelah jawaban ini. Klien lalu menambah poll hanya saat server memang masih
// punya data. Klien lain (HTTP Custom, dnstt biasa, 1FTunnel lama) tidak pernah
// menerima penanda, jadi jawaban mereka tidak berubah satu byte pun.
//
// more=1 hanya kalau tidak ada query klien itu yang sedang parkir (query parkir
// akan menyerap antrean, bench: ratusan poll parkir kedaluwarsa kosong saat
// syarat ini belum ada) dan antrean klien sudah berisi terus minimal
// SLOWDNS_MORE_AGE_MS (bawaan 30 ms): query yang sedang di jalan akan menguras
// lonjakan singkat sendiri, jadi menambah poll untuk lonjakan seperti itu hanya
// menghasilkan query yang nanti dijawab kosong (bench: 98% jawaban more=1 dan
// jawaban kosong tetap 46% tanpa syarat umur ini).
//
// Penanda hanya ditambahkan kalau masih ada tempat 4 byte di jawaban, supaya
// segmen yang pas-pasan (MTU sesi dihitung untuk nama 255 byte) tetap muat di
// jawaban query bernama panjang. Jawaban berisi data tanpa penanda membuat klien
// memakai aturan "penuh" lama untuk jawaban itu.
//
// Parkir query klien penanda (SLOWDNS_MORE_PARK_MS) bawaannya MATI: diuji di HP
// lewat XL ke id3 (06-12-2026), parkir 60 ms membuat resolver XL mengirim
// salinan query (34% vs 17% tanpa parkir, jeda 20-60 ms) tanpa menurunkan query
// per MB. Kodenya dipertahankan untuk uji resolver lain.
//
// Dicoba juga dan DICABUT: MTU SVCB dari panjang nama poll (±1120 alih-alih 929).
// Segmen sebesar itu hanya muat di jawaban poll, padahal poll baru muncul dari
// jawaban berisi data, jadi unduhan macet (fast.com 17 Kbps). Jangan diulang
// tanpa jalan keluar untuk segmen yang tidak muat di query bernama panjang.
const (
	scMorePollPadding = 224 + 9
	scMoreMarker      = 0xfe
	scMoreReserve     = 4 // panjang 2 byte + isi 2 byte
	scMoreParkDefault = 0
	scMoreAgeDefault  = 30
	scMoreAgeMax      = 8192 // klien dengan antrean berisi yang dilacak
)

var scMoreClients sync.Map // turbotunnel.ClientID -> struct{}

// SLOWDNS_MORE_MARKER=0 mematikan fitur ini (tidak ada klien yang dianggap
// penanda, jawaban semua klien sama dengan sc-fast25).
var scMoreOn = strings.TrimSpace(os.Getenv("SLOWDNS_MORE_MARKER")) != "0"

// scMoreNote dipanggil recvLoop dengan payload query setelah ClientID.
func scMoreNote(cid turbotunnel.ClientID, payload []byte) {
	if scMoreOn && len(payload) > 0 && payload[0] == scMorePollPadding {
		if _, ok := scMoreClients.Load(cid); !ok {
			scMoreClients.Store(cid, struct{}{})
		}
	}
}

func scMoreCapable(cid turbotunnel.ClientID) bool {
	_, ok := scMoreClients.Load(cid)
	return ok
}

func scMoreForget(cid turbotunnel.ClientID) {
	scMoreClients.Delete(cid)
}

// scMoreBacklog: stash atau antrean kirim klien masih berisi paket.
func scMoreBacklog(tt *turbotunnel.QueuePacketConn, cid turbotunnel.ClientID) bool {
	unstash, outgoing, _ := tt.PeekQueues(cid)
	return len(unstash) > 0 || (outgoing != nil && len(outgoing) > 0)
}

func scMoreAppend(payload *bytes.Buffer, more bool) {
	b := byte(0)
	if more {
		b = 1
	}
	payload.Write([]byte{0, 2, scMoreMarker, b})
}

// wakeChan: sinyal data baru selama ada query parkir, nil (tidak pernah siap)
// kalau tidak ada. Dipakai sendLoop saat menunggu paket pertama query lain.
func (p *scParker) wakeChan() <-chan struct{} {
	if p.count > 0 {
		return turbotunnel.DataWake
	}
	return nil
}

// scMoreAge melacak sejak kapan antrean tiap klien penanda berisi. Hanya
// dipakai goroutine sendLoop, jadi tanpa kunci.
type scMoreAge struct {
	since map[turbotunnel.ClientID]int64
	age   int64
}

func scNewMoreAge() *scMoreAge {
	return &scMoreAge{since: make(map[turbotunnel.ClientID]int64), age: int64(scMoreEnvMs("SLOWDNS_MORE_AGE_MS", scMoreAgeDefault))}
}

// more: antrean klien berisi setelah jawaban ini dan sudah berisi terus
// minimal age.
func (a *scMoreAge) more(cid turbotunnel.ClientID, backlog bool) bool {
	if !backlog {
		delete(a.since, cid)
		return false
	}
	now := time.Now().UnixNano()
	s, ok := a.since[cid]
	if !ok {
		if len(a.since) >= scMoreAgeMax {
			a.since = make(map[turbotunnel.ClientID]int64)
		}
		a.since[cid] = now
		return a.age <= 0
	}
	return now-s >= a.age
}

// parkedFor: jumlah query klien ini yang sedang parkir.
func (p *scParker) parkedFor(cid turbotunnel.ClientID) int {
	if c := p.clients[cid]; c != nil {
		return len(c.entries)
	}
	return 0
}

func scMoreEnvMs(key string, def int) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	ms := def
	if v != "" {
		n, err := strconv.Atoi(strings.TrimSuffix(strings.ToLower(v), "ms"))
		if err != nil || n < 0 {
			log.Printf("%s %q tidak valid; pakai %d ms", key, v, def)
		} else {
			ms = n
		}
	}
	if ms > scParkMaxMs {
		ms = scParkMaxMs
	}
	return time.Duration(ms) * time.Millisecond
}

func scMoreParkFromEnv() time.Duration {
	return scMoreEnvMs("SLOWDNS_MORE_PARK_MS", scMoreParkDefault)
}

// scCopyDownBufSize: buffer salinan TCP upstream -> stream smux per stream.
// io.Copy dari *net.TCPConn memakai WriteTo bawaan yang memegang buffer 32 KiB
// selama umur stream, termasuk stream yang diam. Xray SlowDNS membuka satu
// stream per koneksi aplikasi (id3 06-12-2026: ±700 stream = 28 MB dari 51 MB
// heap hidup). 16 KiB tetap jauh di atas yang dibutuhkan stream SlowDNS
// (segmen KCP ±929 byte, puluhan Mbps per klien).
const scCopyDownBufSize = 16 << 10

func scCopyDown(dst io.Writer, src io.Reader) (int64, error) {
	// Pembungkus menyembunyikan WriteTo (TCPConn) dan ReadFrom supaya buffer
	// ini yang dipakai.
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, make([]byte, scCopyDownBufSize))
}
''')
    io.open(os.path.join(srv, 'slowdns_more_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

type scMoreReply struct {
	id      uint16
	packets [][]byte
	at      time.Time
}

type scMoreTestConn struct {
	out chan scMoreReply
	raw chan []byte
}

func (c *scMoreTestConn) ReadFrom([]byte) (int, net.Addr, error) { select {} }
func (c *scMoreTestConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if m, err := dns.MessageFromWireFormat(b); err == nil && len(m.Question) == 1 && m.Question[0].Type != dns.RRTypeTXT {
		c.raw <- append([]byte(nil), b...)
		return len(b), nil
	}
	msg, err := dns.MessageFromWireFormat(b)
	if err != nil {
		panic(err)
	}
	var payload []byte
	for _, a := range msg.Answer {
		if p, err := dns.DecodeRDataTXT(a.Data); err == nil {
			payload = append(payload, p...)
		}
	}
	var packets [][]byte
	for len(payload) >= 2 {
		n := int(binary.BigEndian.Uint16(payload))
		if 2+n > len(payload) {
			panic("paket terpotong")
		}
		packets = append(packets, payload[2:2+n])
		payload = payload[2+n:]
	}
	c.out <- scMoreReply{msg.ID, packets, time.Now()}
	return len(b), nil
}
func (c *scMoreTestConn) Close() error                     { return nil }
func (c *scMoreTestConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *scMoreTestConn) SetDeadline(time.Time) error      { return nil }
func (c *scMoreTestConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scMoreTestConn) SetWriteDeadline(time.Time) error { return nil }

func scMoreRun(t *testing.T, parkMs, moreMs string) (*turbotunnel.QueuePacketConn, chan *record, *scMoreTestConn) {
	if _, set := os.LookupEnv("SLOWDNS_MORE_AGE_MS"); !set {
		t.Setenv("SLOWDNS_MORE_AGE_MS", "0")
	}
	t.Setenv("SLOWDNS_PARK_MS", parkMs)
	t.Setenv("SLOWDNS_MORE_PARK_MS", moreMs)
	tt := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, time.Minute)
	ch := make(chan *record, 64)
	conn := &scMoreTestConn{out: make(chan scMoreReply, 64), raw: make(chan []byte, 64)}
	go sendLoop(conn, tt, ch, 1000)
	t.Cleanup(func() { close(ch); tt.Close() })
	return tt, ch, conn
}

func scMoreExpect(t *testing.T, conn *scMoreTestConn, within time.Duration) scMoreReply {
	t.Helper()
	select {
	case r := <-conn.out:
		return r
	case <-time.After(within):
		t.Fatalf("tidak ada jawaban dalam %v", within)
	}
	return scMoreReply{}
}

// marker: -1 = tidak ada penanda, 0/1 = nilai more.
func scMoreMarkerOf(t *testing.T, r scMoreReply) (data int, marker int) {
	t.Helper()
	marker = -1
	for i, p := range r.packets {
		if len(p) == 2 && p[0] == scMoreMarker {
			if marker != -1 || i != len(r.packets)-1 {
				t.Fatalf("penanda ganda/bukan paket terakhir: %q", r.packets)
			}
			marker = int(p[1])
			continue
		}
		data++
	}
	return
}

func scMoreCapableID(t *testing.T, b byte) turbotunnel.ClientID {
	cid := turbotunnel.ClientID{0x5c, b}
	scMoreNote(cid, []byte{scMorePollPadding, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	t.Cleanup(func() { scMoreForget(cid) })
	return cid
}

func TestSCMoreNoteOnlyPadding9(t *testing.T) {
	old := turbotunnel.ClientID{0x5c, 0x01}
	scMoreNote(old, []byte{224 + 8, 0, 0, 0, 0, 0, 0, 0, 0})
	scMoreNote(old, []byte{224 + 3, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'})
	scMoreNote(old, nil)
	if scMoreCapable(old) {
		t.Fatal("klien padding 8/3 tidak boleh dianggap penanda")
	}
	cid := scMoreCapableID(t, 0x02)
	if !scMoreCapable(cid) {
		t.Fatal("padding 9 harus menandai klien")
	}
	scMoreForget(cid)
	if scMoreCapable(cid) {
		t.Fatal("forget tidak membuang klien")
	}
}

func TestSCMoreMarkerReportsBacklog(t *testing.T) {
	tt, ch, conn := scMoreRun(t, "0", "0")
	cid := scMoreCapableID(t, 0x03)
	big := make([]byte, 300)
	for i := 0; i < 3; i++ {
		tt.WriteTo(big, cid)
	}
	ch <- scParkTestRecord(t, 1, cid)
	r := scMoreExpect(t, conn, time.Second)
	data, marker := scMoreMarkerOf(t, r)
	if data != 1 || marker != 1 {
		t.Fatalf("jawaban 1: %d paket data, penanda %d; mau 1 paket + more=1", data, marker)
	}
	ch <- scParkTestRecord(t, 2, cid)
	if data, marker = scMoreMarkerOf(t, scMoreExpect(t, conn, time.Second)); data != 1 || marker != 1 {
		t.Fatalf("jawaban 2: %d paket, penanda %d; mau 1 + more=1", data, marker)
	}
	ch <- scParkTestRecord(t, 3, cid)
	if data, marker = scMoreMarkerOf(t, scMoreExpect(t, conn, time.Second)); data != 1 || marker != 0 {
		t.Fatalf("jawaban 3: %d paket, penanda %d; mau 1 + more=0", data, marker)
	}
	// Paket kecil yang muat bersama: satu jawaban, antrean habis.
	tt.WriteTo([]byte("a"), cid)
	tt.WriteTo([]byte("b"), cid)
	time.Sleep(10 * time.Millisecond)
	ch <- scParkTestRecord(t, 4, cid)
	if data, marker = scMoreMarkerOf(t, scMoreExpect(t, conn, time.Second)); data != 2 || marker != 0 {
		t.Fatalf("jawaban 4: %d paket, penanda %d; mau 2 + more=0", data, marker)
	}
}

func TestSCMoreNoMarkerForOtherClients(t *testing.T) {
	tt, ch, conn := scMoreRun(t, "0", "60")
	cid := turbotunnel.ClientID{0x5c, 0x04}
	big := make([]byte, 300)
	for i := 0; i < 2; i++ {
		tt.WriteTo(big, cid)
	}
	ch <- scParkTestRecord(t, 1, cid)
	if data, marker := scMoreMarkerOf(t, scMoreExpect(t, conn, time.Second)); data != 1 || marker != -1 {
		t.Fatalf("klien lama: %d paket, penanda %d; mau 1 paket tanpa penanda", data, marker)
	}
	// Tanpa data: klien lama dijawab kosong seperti upstream (tidak diparkir).
	ch <- scParkTestRecord(t, 2, cid)
	ch <- scParkTestRecord(t, 3, turbotunnel.ClientID{0x5c, 0x05})
	r := scMoreExpect(t, conn, time.Second)
	if r.id != 2 {
		t.Fatalf("jawaban %d, mau 2", r.id)
	}
	if data, _ := scMoreMarkerOf(t, r); data != 1 {
		// paket kedua yang masih antre
		t.Fatalf("jawaban 2 berisi %d paket, mau 1", data)
	}
}

func TestSCMoreParksCapableClientOnly(t *testing.T) {
	tt, ch, conn := scMoreRun(t, "0", "300")
	cid := scMoreCapableID(t, 0x06)
	other := turbotunnel.ClientID{0x5c, 0x07}
	start := time.Now()
	ch <- scParkTestRecord(t, 1, cid)
	ch <- scParkTestRecord(t, 2, other)
	// Query klien penanda tidak dijawab kosong saat query lain masuk.
	select {
	case r := <-conn.out:
		t.Fatalf("jawaban terlalu cepat: %+v", r)
	case <-time.After(60 * time.Millisecond):
	}
	tt.WriteTo([]byte("hello"), cid)
	// Data klien penanda mengakhiri tunggu query klien lain (kosong), lalu
	// query parkir dijawab dengan data, jauh sebelum maxResponseDelay 1 detik.
	got := map[uint16]int{}
	for i := 0; i < 2; i++ {
		r := scMoreExpect(t, conn, 500*time.Millisecond)
		got[r.id], _ = scMoreMarkerOf(t, r)
	}
	if got[1] != 1 || got[2] != 0 {
		t.Fatalf("jawaban %v, mau id1 berisi data dan id2 kosong", got)
	}
	if waited := time.Since(start); waited > 400*time.Millisecond {
		t.Fatalf("selesai setelah %v", waited)
	}
	// Tanpa data: query parkir kedaluwarsa setelah batasnya.
	t0 := time.Now()
	ch <- scParkTestRecord(t, 3, cid)
	r := scMoreExpect(t, conn, 2*time.Second)
	if d, _ := scMoreMarkerOf(t, r); r.id != 3 || d != 0 {
		t.Fatalf("jawaban %+v, mau id3 kosong", r)
	}
	if w := time.Since(t0); w < 250*time.Millisecond || w > 900*time.Millisecond {
		t.Fatalf("kedaluwarsa setelah %v, mau ±300 ms", w)
	}
}

func TestSCMoreParkEnv(t *testing.T) {
	for _, c := range []struct {
		v    string
		want time.Duration
	}{{"", 0}, {"0", 0}, {"80", 80 * time.Millisecond}, {"40ms", 40 * time.Millisecond}, {"x", 0}, {"-1", 0}, {"5000", time.Second}} {
		t.Setenv("SLOWDNS_MORE_PARK_MS", c.v)
		if got := scMoreParkFromEnv(); got != c.want {
			t.Fatalf("%q -> %v, mau %v", c.v, got, c.want)
		}
	}
	// Parkir global (SLOWDNS_PARK_MS) mematikan durasi khusus supaya urutan FIFO tetap.
	t.Setenv("SLOWDNS_MORE_PARK_MS", "60")
	if p := scNewParker(nil, 80*time.Millisecond); p.moreDur != 0 {
		t.Fatalf("moreDur %d saat parkir global aktif", p.moreDur)
	}
}

func TestSCMoreAgeNeedsPersistentBacklog(t *testing.T) {
	t.Setenv("SLOWDNS_MORE_AGE_MS", "40")
	a := scNewMoreAge()
	cid := turbotunnel.ClientID{0x5c, 0x08}
	if a.more(cid, true) {
		t.Fatal("antrean baru berisi: belum more")
	}
	if a.more(cid, true) {
		t.Fatal("antrean berisi <40 ms: belum more")
	}
	time.Sleep(50 * time.Millisecond)
	if !a.more(cid, true) {
		t.Fatal("antrean berisi >40 ms: more")
	}
	if a.more(cid, false) || a.more(cid, true) {
		t.Fatal("antrean sempat kosong: hitung ulang")
	}
	if _, ok := a.since[cid]; !ok {
		t.Fatal("since harus tercatat")
	}
	a.more(cid, false)
	if len(a.since) != 0 {
		t.Fatal("antrean kosong harus membuang catatan")
	}
	t.Setenv("SLOWDNS_MORE_AGE_MS", "0")
	if !scNewMoreAge().more(cid, true) {
		t.Fatal("umur 0: more langsung")
	}
}

// Segmen yang pas mengisi jawaban SVCB untuk nama terpanjang tetap terkirim:
// penanda dilewati kalau tidak ada tempat. Versi uji yang mencadangkan 4 byte di
// depan menyimpan segmen seperti ini ke stash dan menjawab kosong.
func TestSCMoreFullSegmentStillFits(t *testing.T) {
	tt, ch, conn := scMoreRun(t, "0", "0")
	cid := scMoreCapableID(t, 0x0b)
	labels := [][]byte{}
	for i := 0; i < 3; i++ {
		labels = append(labels, []byte(strings.Repeat("a", 63)))
	}
	labels = append(labels, []byte(strings.Repeat("b", 29)), []byte("nsx-id3-1forcr"), []byte("zivpn"), []byte("site"))
	name, err := dns.NewName(labels)
	if err != nil {
		t.Fatal(err)
	}
	nameLen := 1
	for _, l := range name {
		nameLen += len(l) + 1
	}
	const svcb = 64
	m := dns.TunnelCapacity(svcb, 1232, nameLen) - 2
	tt.WriteTo(make([]byte, m), cid)
	resp := &dns.Message{ID: 9, Flags: 0x8400,
		Question:   []dns.Question{{Name: name, Type: svcb, Class: dns.ClassIN}},
		Additional: []dns.RR{{Name: dns.Name{}, Type: dns.RRTypeOPT, Class: 1232, Data: []byte{}}}}
	ch <- &record{Resp: resp, Addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 9}, ClientID: cid, Size: 1232}
	var wire []byte
	select {
	case wire = <-conn.raw:
	case <-time.After(time.Second):
		t.Fatal("tidak ada jawaban")
	}
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil || len(msg.Answer) != 1 || msg.Flags&0x0200 != 0 || len(wire) > 1232 {
		t.Fatalf("jawaban rusak/terpotong: %v %d %04x %d", err, len(msg.Answer), msg.Flags, len(wire))
	}
	if payload := msg.Answer[0].Data[7:]; len(payload) != 2+m {
		t.Fatalf("payload %d byte, mau %d (segmen penuh tanpa penanda)", len(payload), 2+m)
	}
}

type scCopyCountReader struct {
	data []byte
	max  int
}

func (r *scCopyCountReader) Read(p []byte) (int, error) {
	if len(p) > r.max {
		r.max = len(p)
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// WriteTo seperti *net.TCPConn: tidak boleh dipakai (buffer 32 KiB miliknya).
func (r *scCopyCountReader) WriteTo(w io.Writer) (int64, error) {
	panic("WriteTo dipakai")
}

func TestSCCopyDownUsesSmallBuffer(t *testing.T) {
	src := &scCopyCountReader{data: make([]byte, 100000)}
	var dst bytes.Buffer
	n, err := scCopyDown(&dst, src)
	if err != nil || n != 100000 || dst.Len() != 100000 {
		t.Fatalf("n=%d err=%v len=%d", n, err, dst.Len())
	}
	if src.max != scCopyDownBufSize {
		t.Fatalf("buffer baca %d, mau %d", src.max, scCopyDownBufSize)
	}
}
''')


patch_more_marker(mod)


# sc-fast27 (V.1FSC.165): config 1FTunnel Xray (VMess/VLESS/Trojan) yang diamankan
# server juga meminta kuncinya lewat SlowDNS. Stream di domain Xray yang baris
# pertamanya "POST /vps/seal/" diteruskan ke -seal-upstream (API), bukan ke inbound
# Xray. Byte yang sudah dibaca bufio ikut diteruskan.
def patch_xray_seal(mod):
    srv = os.path.join(mod, 'dnstt-server')
    _sc17_patch(os.path.join(srv, 'sc_seal.go'), [
        ('func scPipeSeal(stream *smux.Stream, seal string, conv uint32, head []byte) error {\n',
         'func scPipeSeal(stream *smux.Stream, seal string, conv uint32, head []byte, src ...io.Reader) error {\n'
         '\t// sc-fast27: jalur Xray membaca stream lewat bufio; sisa buffernya ikut.\n'
         '\tvar in io.Reader = stream\n'
         '\tif len(src) > 0 && src[0] != nil {\n\t\tin = src[0]\n\t}\n'),
        ('\t\t_, _ = io.Copy(up, io.LimitReader(stream, 1<<20))\n',
         '\t\t_, _ = io.Copy(up, io.LimitReader(in, 1<<20))\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_route.go'), [
        ('\ttarget, ok := scXrayTarget(line)\n\tif !ok {\n',
         '\t// sc-fast27: permintaan kunci config 1FTunnel Xray yang diamankan server.\n'
         '\tif seal := scSealAddr(); seal != "" && bytes.HasPrefix(line, []byte(scSealPrefix)) {\n'
         '\t\thead := append([]byte(nil), line...)\n'
         '\t\tstream.SetReadDeadline(time.Time{})\n'
         '\t\treturn scPipeSeal(stream, seal, conv, head, br)\n'
         '\t}\n'
         '\ttarget, ok := scXrayTarget(line)\n\tif !ok {\n'),
    ])
    _sc17_patch(os.path.join(srv, 'sc_route.go'), [
        ('"AutoSC API HOST:PORT (loopback) for 1FTunnel config seal requests on the SSH domain"',
         '"AutoSC API HOST:PORT (loopback) for 1FTunnel config seal requests (SSH and Xray domains)"'),
    ])
    io.open(os.path.join(srv, 'slowdns_xray_seal_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"bufio"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Request line, headers, and body of a seal request on the Xray domain all reach
// the API, including bytes bufio had already read past the first line.
func TestSCSealXrayStreamGoesToTheAPI(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		var all strings.Builder
		for {
			line, err := br.ReadString('\n')
			all.WriteString(line)
			if err != nil || line == "\r\n" {
				break
			}
		}
		body := make([]byte, 7)
		_, _ = io.ReadFull(br, body)
		all.Write(body)
		got <- all.String()
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}()
	server, client := scSealTestPair(t)
	scSealUpstreamFlag = ln.Addr().String()
	scSealOnce = sync.Once{}
	scSealUpstream = ""
	go func() {
		st, err := server.AcceptStream()
		if err != nil {
			return
		}
		_ = scHandleXrayStream(st, 1, "")
		st.Close()
	}()
	st, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	req := "POST /vps/seal/unlock HTTP/1.1\r\nHost: x\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
	if _, err := io.WriteString(st, req); err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply, _ := io.ReadAll(io.LimitReader(st, 4096))
	if !strings.HasPrefix(string(reply), "HTTP/1.1 200 OK") {
		t.Fatalf("reply %q", reply)
	}
	if seen := <-got; seen != req {
		t.Fatalf("api saw %q", seen)
	}
}
''')


patch_xray_seal(mod)


# sc-fast29: domain NS lama tetap dilayani (-domain-alias / -xray-domain-alias).
# Config pembeli menyimpan domain NS; tanpa alias, mengganti NS mematikan semua
# config lama walau kuncinya sama. Tanpa flag alias, pencocokan lama dipakai apa adanya.
def patch_ns_alias(mod):
    def edit(rel, pairs):
        path = os.path.join(mod, 'dnstt-server', rel)
        src = io.open(path, encoding='utf-8').read()
        for old, new in pairs:
            if src.count(old) != 1:
                raise RuntimeError('ns alias anchor count %d: %r' % (src.count(old), old[:90]))
            src = src.replace(old, new)
        io.open(path, 'w', encoding='utf-8', newline='\n').write(src)
    edit('main.go', [
        ('\tscHCFlags()\n', '\tscHCFlags()\n\tscAliasFlags()\n'),
        ('\t\terr = run(privkey, domain, upstream, dnsConn, scExtraConns...)\n',
         '\t\tif err := scAliasSetup(domain); err != nil {\n'
         '\t\t\tfmt.Fprintln(os.Stderr, err)\n'
         '\t\t\tos.Exit(1)\n'
         '\t\t}\n'
         '\t\terr = run(privkey, domain, upstream, dnsConn, scExtraConns...)\n'),
    ])
    edit('sc_route.go', [
        ('func scTrimTunnelDomain(name, domain dns.Name) (dns.Name, bool) {\n',
         'func scTrimTunnelDomain(name, domain dns.Name) (dns.Name, bool) {\n'
         '\tif len(scAliases) != 0 {\n'
         '\t\tif _, n := scAliasMatch(name, domain); n > 0 {\n'
         '\t\t\treturn name[:len(name)-n], true\n'
         '\t\t}\n'
         '\t\treturn nil, false\n'
         '\t}\n'),
        ('\tif len(query.Question) == 1 && scXrayWins(query.Question[0].Name, domain) {\n',
         '\tif len(query.Question) == 1 && scNameIsXray(query.Question[0].Name, domain) {\n'),
    ])
    io.open(os.path.join(mod, 'dnstt-server', 'sc_alias.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"strings"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

// Domain NS lama tetap dilayani (sc-fast29).
//
// Config SlowDNS pembeli menyimpan domain NS. Saat pemilik mengganti NS, config
// lama mati walau kunci server sama. -domain-alias dan -xray-domain-alias
// mendaftarkan domain lain yang dilayani persis seperti domain SSH / Xray:
// kunci, jalur, saklar ON/OFF, dan sesi sama. Jawaban DNS memakai nama dari
// query, jadi klien tidak tahu domain mana yang "utama". Tanpa alias, semua
// jalur kode tetap seperti sc-fast28 (pencocokan lama dipakai apa adanya).
//
// Domain yang paling panjang (paling spesifik) menang kalau beberapa cocok,
// sama seperti aturan domain Xray di bawah domain SSH.
const scAliasMax = 8

type scAlias struct {
	name  dns.Name
	route int
}

var (
	scSSHAliasFlag  string
	scXrayAliasFlag string

	// Diisi sekali oleh scAliasSetup sebelum goroutine mulai; setelah itu hanya dibaca.
	scAliases []scAlias
)

func scAliasFlags() {
	flag.StringVar(&scSSHAliasFlag, "domain-alias", "", "old tunnel domains still served like the SSH domain, comma-separated")
	flag.StringVar(&scXrayAliasFlag, "xray-domain-alias", "", "old tunnel domains still served like -xray-domain, comma-separated")
}

func scParseAliasList(raw string, route int, taken []dns.Name) ([]scAlias, []dns.Name, error) {
	var out []scAlias
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, err := dns.ParseName(item)
		if err != nil || len(name) == 0 {
			return nil, nil, fmt.Errorf("domain alias tidak valid %+q: %v", item, err)
		}
		for _, other := range taken {
			if scNameEqualFold(name, other) {
				return nil, nil, fmt.Errorf("domain alias %s sudah dipakai domain lain", name)
			}
		}
		if scHC != nil && scHCOverlaps(name, scHC.domain) {
			return nil, nil, fmt.Errorf("domain alias %s bertumpang tindih dengan domain HC", name)
		}
		out = append(out, scAlias{name: name, route: route})
		taken = append(taken, name)
	}
	if len(out) > scAliasMax {
		return nil, nil, fmt.Errorf("domain alias maksimal %d per jalur", scAliasMax)
	}
	return out, taken, nil
}

// scAliasSetup dipanggil sekali setelah scRouteSetup dan scHCSetup.
func scAliasSetup(domain dns.Name) error {
	scAliases = nil
	taken := []dns.Name{domain}
	if len(scXrayDomain) != 0 {
		taken = append(taken, scXrayDomain)
	}
	ssh, taken, err := scParseAliasList(scSSHAliasFlag, scRouteSSH, taken)
	if err != nil {
		return err
	}
	xray, _, err := scParseAliasList(scXrayAliasFlag, scRouteXray, taken)
	if err != nil {
		return err
	}
	if len(xray) != 0 && len(scXrayDomain) == 0 {
		return errors.New("-xray-domain-alias butuh -xray-domain")
	}
	scAliases = append(ssh, xray...)
	if len(scAliases) != 0 {
		log.Printf("ns alias: %d SSH, %d Xray", len(ssh), len(xray))
	}
	return nil
}

// scAliasMatch: jalur dan panjang (label) domain terpanjang yang menjadi akhiran
// name; n 0 = bukan domain kita. Hanya dipakai kalau ada alias.
func scAliasMatch(name, domain dns.Name) (route int, n int) {
	route = scRouteSSH
	if scNameHasSuffix(name, domain) {
		n = len(domain)
	}
	if len(scXrayDomain) > n && scNameHasSuffix(name, scXrayDomain) {
		route, n = scRouteXray, len(scXrayDomain)
	}
	for i := range scAliases {
		a := &scAliases[i]
		if len(a.name) > n && scNameHasSuffix(name, a.name) {
			route, n = a.route, len(a.name)
		}
	}
	return route, n
}

// scNameIsXray menggantikan scXrayWins di scQueryRoute.
func scNameIsXray(name, domain dns.Name) bool {
	if len(scAliases) == 0 {
		return scXrayWins(name, domain)
	}
	route, n := scAliasMatch(name, domain)
	return n > 0 && route == scRouteXray
}
''')
    io.open(os.path.join(mod, 'dnstt-server', 'slowdns_alias_test.go'), 'w', encoding='utf-8', newline='\n').write(r'''package main

import (
	"strings"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func scAliasTestName(t *testing.T, s string) dns.Name {
	t.Helper()
	name, err := dns.ParseName(s)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func scAliasTestSetup(t *testing.T, xray, sshAlias, xrayAlias string) dns.Name {
	t.Helper()
	domain := scAliasTestName(t, "ns.contoh.net")
	scXrayDomainFlag, scXrayRouteFlag, scRoutesFileFlag = xray, "", ""
	if xray != "" {
		scXrayRouteFlag = "/vless=127.0.0.1:10002"
	}
	scHC = nil
	if err := scRouteSetup(domain); err != nil {
		t.Fatal(err)
	}
	scSSHAliasFlag, scXrayAliasFlag = sshAlias, xrayAlias
	t.Cleanup(func() {
		scSSHAliasFlag, scXrayAliasFlag, scAliases = "", "", nil
		scXrayDomainFlag, scXrayRouteFlag = "", ""
		_ = scRouteSetup(domain)
	})
	return domain
}

func scAliasRoute(name, domain dns.Name) int {
	return scQueryRoute(&dns.Message{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}}, domain)
}

// Old NS names keep working: same route, prefix trimmed by the matching domain.
func TestSCAliasServesOldDomains(t *testing.T) {
	domain := scAliasTestSetup(t, "nsx.contoh.net", " old.contoh.net, Lama.Contoh.ORG ", "oldx.contoh.net")
	if err := scAliasSetup(domain); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		prefix int
		route  int
		ok     bool
	}{
		{"abc.def.ns.contoh.net", 2, scRouteSSH, true},
		{"abc.old.contoh.net", 1, scRouteSSH, true},
		{"abc.def.LAMA.contoh.org", 2, scRouteSSH, true},
		{"abc.nsx.contoh.net", 1, scRouteXray, true},
		{"a.b.c.oldx.contoh.net", 3, scRouteXray, true},
		{"abc.other.contoh.net", 0, scRouteSSH, false},
		{"contoh.net", 0, scRouteSSH, false},
	}
	for _, c := range cases {
		name := scAliasTestName(t, c.name)
		prefix, ok := scTrimTunnelDomain(name, domain)
		if ok != c.ok || len(prefix) != c.prefix {
			t.Fatalf("%s: prefix %d ok %v", c.name, len(prefix), ok)
		}
		if ok {
			if got := scAliasRoute(name, domain); got != c.route {
				t.Fatalf("%s: route %d, want %d", c.name, got, c.route)
			}
		}
	}
}

// The ON/OFF switches apply to aliases of each route.
func TestSCAliasFollowsRouteSwitch(t *testing.T) {
	domain := scAliasTestSetup(t, "nsx.contoh.net", "old.contoh.net", "oldx.contoh.net")
	if err := scAliasSetup(domain); err != nil {
		t.Fatal(err)
	}
	scRouteSSHOff.Store(true)
	defer scRouteSSHOff.Store(false)
	if got := scAliasRoute(scAliasTestName(t, "a.old.contoh.net"), domain); got != scRouteRefused {
		t.Fatalf("SSH alias with SSH OFF: %d", got)
	}
	if got := scAliasRoute(scAliasTestName(t, "a.oldx.contoh.net"), domain); got != scRouteXray {
		t.Fatalf("Xray alias with SSH OFF: %d", got)
	}
}

// The most specific domain wins, as with the Xray domain under the SSH domain.
func TestSCAliasLongestSuffixWins(t *testing.T) {
	domain := scAliasTestSetup(t, "x.ns.contoh.net", "", "y.x.ns.contoh.net")
	if err := scAliasSetup(domain); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{
		"a.ns.contoh.net":     scRouteSSH,
		"a.x.ns.contoh.net":   scRouteXray,
		"a.y.x.ns.contoh.net": scRouteXray,
	} {
		n := scAliasTestName(t, name)
		if got := scAliasRoute(n, domain); got != want {
			t.Fatalf("%s: route %d, want %d", name, got, want)
		}
	}
	prefix, ok := scTrimTunnelDomain(scAliasTestName(t, "a.b.y.x.ns.contoh.net"), domain)
	if !ok || len(prefix) != 2 {
		t.Fatalf("prefix %d ok %v", len(prefix), ok)
	}
}

// Without aliases the old matching code is used unchanged.
func TestSCAliasNoneKeepsOldMatching(t *testing.T) {
	domain := scAliasTestSetup(t, "nsx.contoh.net", "", "")
	if err := scAliasSetup(domain); err != nil {
		t.Fatal(err)
	}
	if len(scAliases) != 0 {
		t.Fatal("aliases from empty flags")
	}
	if _, ok := scTrimTunnelDomain(scAliasTestName(t, "a.old.contoh.net"), domain); ok {
		t.Fatal("unknown domain accepted")
	}
	if got := scAliasRoute(scAliasTestName(t, "a.nsx.contoh.net"), domain); got != scRouteXray {
		t.Fatalf("route %d", got)
	}
}

func TestSCAliasRejectsBadInput(t *testing.T) {
	for _, c := range []struct{ xray, ssh, xa, want string }{
		{"nsx.contoh.net", "ns.contoh.net", "", "sudah dipakai"},
		{"nsx.contoh.net", "NSX.contoh.net", "", "sudah dipakai"},
		{"nsx.contoh.net", "old.contoh.net", "OLD.contoh.net", "sudah dipakai"},
		{"", "", "oldx.contoh.net", "butuh -xray-domain"},
		{"", "a..b", "", "tidak valid"},
		{"", "a1.x,a2.x,a3.x,a4.x,a5.x,a6.x,a7.x,a8.x,a9.x", "", "maksimal"},
	} {
		domain := scAliasTestSetup(t, c.xray, c.ssh, c.xa)
		err := scAliasSetup(domain)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%+v: err %v", c, err)
		}
	}
}

func TestSCAliasRejectsHCOverlap(t *testing.T) {
	domain := scAliasTestSetup(t, "", "old.hc.contoh.net", "")
	scHC = &scHCRelay{domain: scAliasTestName(t, "hc.contoh.net")}
	defer func() { scHC = nil }()
	if err := scAliasSetup(domain); err == nil || !strings.Contains(err.Error(), "HC") {
		t.Fatalf("err %v", err)
	}
}
''')


patch_ns_alias(mod)

