"""AgentCBOM handshake sensor: passive TLS handshake observer for an agent host.

Captures packets on an interface (AF_PACKET, Linux, needs CAP_NET_RAW),
reassembles the first bytes of each TCP stream that involves the agent host,
and parses the plaintext TLS 1.3 handshake messages:
  ClientHello  -> SNI, supported_groups, key_share groups offered, PSK offered, ALPN
  ServerHello  -> selected version, cipher suite, selected key-exchange group,
                  HelloRetryRequest, PSK accepted (resumption)
Streams whose first client bytes are an HTTP request line are recorded as
cleartext. Nothing beyond the handshake is inspected; no payload is stored.

Output (JSONL): {"ev":"hs", ...} when a handshake completes or a cleartext
stream is identified, and {"ev":"close", ...} on FIN/RST.
"""
import argparse
import json
import os
import signal
import socket
import struct
import time

GROUPS = {0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
          0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
          0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
          0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
          0x6399: "X25519Kyber768Draft00"}
SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256"}
VERSIONS = {0x0304: "1.3", 0x0303: "1.2", 0x0302: "1.1", 0x0301: "1.0"}
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")
MAX_BUF = 1 << 16


def gname(g):
    return GROUPS.get(g, f"0x{g:04x}")


def handshake_messages(buf):
    """Return (messages, saw_encrypted) from the plaintext handshake records at the start of a stream."""
    hs, off, enc = b"", 0, False
    while off + 5 <= len(buf):
        ctype, _ver, ln = buf[off], buf[off + 1:off + 3], struct.unpack("!H", buf[off + 3:off + 5])[0]
        if off + 5 + ln > len(buf):
            break
        if ctype == 22:
            hs += buf[off + 5:off + 5 + ln]
        elif ctype == 23:
            enc = True
            break
        off += 5 + ln
    msgs, o = [], 0
    while o + 4 <= len(hs):
        t, ln = hs[o], int.from_bytes(hs[o + 1:o + 4], "big")
        if o + 4 + ln > len(hs):
            break
        msgs.append((t, hs[o + 4:o + 4 + ln]))
        o += 4 + ln
    return msgs, enc


def parse_exts(b, o):
    if o + 2 > len(b):
        return {}
    end = o + 2 + struct.unpack("!H", b[o:o + 2])[0]
    o += 2
    out = {}
    while o + 4 <= end:
        et, el = struct.unpack("!HH", b[o:o + 4])
        out[et] = b[o + 4:o + 4 + el]
        o += 4 + el
    return out


def parse_client_hello(b):
    o = 2 + 32
    o += 1 + b[o]
    o += 2 + struct.unpack("!H", b[o:o + 2])[0]
    o += 1 + b[o]
    ex = parse_exts(b, o)
    r = {}
    if 0 in ex and len(ex[0]) > 5:
        n = struct.unpack("!H", ex[0][3:5])[0]
        r["sni"] = ex[0][5:5 + n].decode(errors="replace")
    if 10 in ex:
        d = ex[10]
        r["offered_groups"] = [gname(struct.unpack("!H", d[i:i + 2])[0]) for i in range(2, 2 + struct.unpack("!H", d[:2])[0], 2)]
    if 51 in ex:
        d, i, ks = ex[51], 2, []
        while i + 4 <= len(d):
            g, kl = struct.unpack("!HH", d[i:i + 4])
            ks.append(gname(g))
            i += 4 + kl
        r["keyshare_groups"] = ks
    r["psk_offered"] = 41 in ex
    if 16 in ex:
        d, i, al = ex[16], 2, []
        while i < len(d):
            n = d[i]
            al.append(d[i + 1:i + 1 + n].decode(errors="replace"))
            i += 1 + n
        r["alpn_offered"] = al
    return r


def parse_server_hello(b):
    rnd = b[2:34]
    o = 34
    o += 1 + b[o]
    suite = struct.unpack("!H", b[o:o + 2])[0]
    o += 3
    ex = parse_exts(b, o)
    r = {"hrr": rnd == HRR_RANDOM, "cipher": SUITES.get(suite, f"0x{suite:04x}")}
    r["version"] = VERSIONS.get(struct.unpack("!H", ex[43][:2])[0], "?") if 43 in ex else VERSIONS.get(struct.unpack("!H", b[:2])[0], "?")
    if 51 in ex and len(ex[51]) >= 2:
        r["group"] = gname(struct.unpack("!H", ex[51][:2])[0])
    r["resumed"] = 41 in ex
    return r


class Flow:
    __slots__ = ("key", "t_syn", "isn", "segs", "buf", "done", "hrr", "ch")

    def __init__(self, key, t):
        self.key, self.t_syn = key, t
        self.isn = [None, None]
        self.segs = [{}, {}]
        self.buf = [b"", b""]
        self.done = False
        self.hrr = False
        self.ch = None


class Sensor:
    def __init__(self, iface, agent_ip, out):
        self.agent_ip = socket.inet_aton(agent_ip)
        self.out = open(out, "a", buffering=1)
        self.flows = {}
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, 33, 64 << 20)  # SO_RCVBUFFORCE
        except OSError:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 20)
        self.sock.bind((iface, 0))
        self.l2 = 14  # set per packet from the link type the kernel reports
        self.sock.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS: kernel receive time per packet
        self.sock.settimeout(0.5)
        self.stats = {"packets": 0, "tcp_in_scope": 0, "hs": 0, "cleartext": 0, "incomplete": 0}
        self.running = True

    def emit(self, rec):
        self.out.write(json.dumps(rec, separators=(",", ":")) + "\n")

    def assemble(self, f, d):
        segs, isn = f.segs[d], f.isn[d]
        if isn is None:
            return
        buf = f.buf[d]
        nxt = (isn + 1 + len(buf)) & 0xFFFFFFFF
        while nxt in segs:
            buf += segs.pop(nxt)
            nxt = (isn + 1 + len(buf)) & 0xFFFFFFFF
        f.buf[d] = buf[:MAX_BUF]

    def try_parse(self, f, now):
        cb, sb = f.buf
        if f.ch is None and cb:
            if cb[0] != 22:
                if cb.startswith(HTTP_METHODS):
                    self.emit({"ev": "hs", "conn": f.key, "t_syn": f.t_syn, "t_obs": now, "cleartext": True, "proto": "http/1.1"})
                    self.stats["cleartext"] += 1
                else:
                    self.emit({"ev": "hs", "conn": f.key, "t_syn": f.t_syn, "t_obs": now, "cleartext": True, "proto": "unknown"})
                f.done = True
                return
            msgs, _ = handshake_messages(cb)
            for t, body in msgs:
                if t == 1:
                    f.ch = parse_client_hello(body)
                    break
        if f.ch is None or not sb:
            return
        msgs, _ = handshake_messages(sb)
        sh = [parse_server_hello(body) for t, body in msgs if t == 2]
        if not sh:
            return
        final = [s for s in sh if not s["hrr"]]
        if not final:
            return
        cmsgs, _ = handshake_messages(cb)
        rec = {"ev": "hs", "conn": f.key, "t_syn": f.t_syn, "t_obs": now, "cleartext": False,
               **f.ch, **final[-1], "hrr": any(s["hrr"] for s in sh), "client_hellos": sum(1 for t, _ in cmsgs if t == 1)}
        self.emit(rec)
        self.stats["hs"] += 1
        f.done = True

    def handle(self, pkt, now):
        if self.l2:
            if len(pkt) < 34 or pkt[12:14] != b"\x08\x00":
                return
            ip = pkt[14:]
        else:
            if len(pkt) < 20 or pkt[0] >> 4 != 4:
                return
            ip = pkt
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 6:
            return
        src, dst = ip[12:16], ip[16:20]
        if src != self.agent_ip and dst != self.agent_ip:
            return
        tcp = ip[ihl:]
        sport, dport, seq = struct.unpack("!HHI", tcp[:8])
        doff = (tcp[12] >> 4) * 4
        flags = tcp[13]
        payload = tcp[doff:struct.unpack("!H", ip[2:4])[0] - ihl]
        self.stats["tcp_in_scope"] += 1
        from_client = src == self.agent_ip
        c_ip, c_port, s_ip, s_port = (src, sport, dst, dport) if from_client else (dst, dport, src, sport)
        key = f"{socket.inet_ntoa(c_ip)}:{c_port}->{socket.inet_ntoa(s_ip)}:{s_port}"
        d = 0 if from_client else 1
        syn, ack, fin, rst = flags & 0x02, flags & 0x10, flags & 0x01, flags & 0x04
        f = self.flows.get(key)
        if syn and not ack and from_client:
            f = Flow(key, now)
            f.isn[0] = seq
            self.flows[key] = f
            return
        if f is None:
            return
        if syn and ack and not from_client:
            f.isn[1] = seq
            return
        if payload and not f.done and f.isn[d] is not None:
            off = (seq - f.isn[d] - 1) & 0xFFFFFFFF
            if off < MAX_BUF:
                f.segs[d][seq] = bytes(payload)
                self.assemble(f, d)
                try:
                    self.try_parse(f, now)
                except (IndexError, struct.error, KeyError):
                    pass
        if fin or rst:
            if not f.done:
                self.stats["incomplete"] += 1
                self.emit({"ev": "hs", "conn": key, "t_syn": f.t_syn, "t_obs": now, "incomplete": True})
                f.done = True
            self.emit({"ev": "close", "conn": key, "t": now})
            self.flows.pop(key, None)

    def run(self):
        while self.running:
            try:
                pkt, anc, _flags, addr = self.sock.recvmsg(65535, socket.CMSG_SPACE(16))
            except (InterruptedError, socket.timeout):
                continue
            except OSError:
                break
            hatype = addr[3]  # ARPHRD: 1 Ethernet, 772 loopback (14-byte header); 65534 TUN (raw IP)
            if addr[2] == 4 and hatype == 772:  # PACKET_OUTGOING: loopback shows each packet twice
                continue
            self.l2 = 14 if hatype in (1, 772) else 0
            ts = None
            for lvl, typ, data in anc:
                if lvl == socket.SOL_SOCKET and typ == 35 and len(data) >= 16:
                    sec, nsec = struct.unpack("qq", data[:16])
                    ts = sec + nsec / 1e9
            self.stats["packets"] += 1
            self.handle(pkt, ts if ts is not None else time.time())

    def kernel_stats(self):
        try:
            raw = self.sock.getsockopt(263, 6, 8)  # SOL_PACKET, PACKET_STATISTICS
            p, dr = struct.unpack("II", raw)
            return {"kernel_packets": p, "kernel_drops": dr}
        except OSError:
            return {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--agent-ip", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    s = Sensor(a.iface, a.agent_ip, a.out)

    def stop(*_):
        s.running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    t0 = time.time()
    try:
        s.run()
    finally:
        st = {"ev": "stats", "t": time.time(), "uptime_s": time.time() - t0, **s.stats, **s.kernel_stats()}
        s.out.write(json.dumps(st) + "\n")
        s.out.close()
        s.sock.close()


if __name__ == "__main__":
    main()
