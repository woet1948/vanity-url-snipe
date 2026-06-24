// @1945194519451945
"use strict";
process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";
const WebSocket = require('ws');
const tls = require('tls');
const fs = require('fs');
const config = {
    token: "",            
    serverid: "",         
    logChannelId: "",     
    wsCount: 1             
};
const guilds = new Map();
const ownGuildVanities = new Set();
let mfa = null;
let lastSeq = null;
let hbIntervals = [];   
const tlsConnections = [];
let tlsIndex = 0;
const baseHeaders = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
    'Authorization': config.token,
    'Host': 'canary.discord.com',
    'Connection': 'keep-alive',
    'X-Super-Properties': 'eyJvcyI6IldpbmRvd3MiLCJicm93c2VyIjoiRmlyZWZveCIsImRldmljZSI6IiIsInN5c3RlbV9sb2NhbGUiOiJ0ci1UUiIsImJyb3dzZXJfdXNlcl9hZ2VudCI6Ik1vemlsbGEvNS4wIChXaW5kb3dzIE5UIDEwLjA7IFdpbjY0OyB4NjQ7IHJ2OjEzMy4wKSBHZWNrby8yMDEwMDEwMSBGaXJlZm94LzEzMy4wIiwiYnJvd3Nlcl92ZXJzaW9uIjoiMTMzLjAiLCJvc192ZXJzaW9uIjoiMTAiLCJyZWZlcnJlciI6Imh0dHBzOi8vd3d3Lmdvb2dsZS5jb20vIiwicmVmZXJyaW5nX2RvbWFpbiI6Ind3dy5nb29nbGUuY29tIiwic2VhcmNoX2VuZ2luZSI6Imdvb2dsZSIsInJlZmVycmVyX2N1cnJlbnQiOiIiLCJyZWZlcnJpbmdfZG9tYWluX2N1cnJlbnQiOiIiLCJyZWxlYXNlX2NoYW5uZWwiOiJjYW5hcnkiLCJjbGllbnRfYnVpbGRfbnVtYmVyIjozNTYxNDAsImNsaWVudF9ldmVudF9zb3VyY2UiOm51bGwsImhhc19jbGllbnRfbW9kcyI6ZmFsc2V9'
};
function loadMfa() {
    try {
        if (fs.existsSync('./mfa.txt')) {
            const fileContent = fs.readFileSync('./mfa.txt', 'utf8').trim();
            if (fileContent) {
                try {
                    const data = JSON.parse(fileContent);
                    if (data.token) return data.token;
                } catch {
                    return fileContent;
                }
            }
        }
    } catch (e) {
        return null;
    }
    return null;
}
function saveMfa(token) {
    try {
        const data = {
            token: token,
            saved_at: new Date().toISOString()
        };
        fs.writeFileSync('./mfa.txt', JSON.stringify(data, null, 2), 'utf8');
        return true;
    } catch (e) {
        return false;
    }
}
function readMfaToken() {
    const saved = loadMfa();
    if (saved && saved !== mfa) {
        mfa = saved;
    } else if (!saved && mfa) {
        mfa = null;
    }
}
function watchMfaFile() {
    if (fs.existsSync('./mfa.txt')) {
        fs.watch('./mfa.txt', (eventType) => {
            if (eventType === 'change') {
                readMfaToken();
            }
        });
    } else {
        fs.writeFileSync('./mfa.txt', '', 'utf8');
        watchMfaFile();
    }
}
function createSocket(id) {
    return new Promise((resolve) => {
        const socket = tls.connect({
            host: 'canary.discord.com',
            port: 443,
            ciphers: 'ECDHE-RSA-AES128-GCM-SHA256',
            secureProtocol: 'TLSv1_2_method'
        }, () => {
        });
        socket.setKeepAlive(true, 0);
        if (typeof socket.setNoDelay === 'function') socket.setNoDelay(true);
        socket.id = id;
        socket.ready = false;
        socket.on('secureConnect', () => {
            socket.ready = true;
            resolve(socket);
        });
        socket.on('close', () => {
            socket.ready = false;
            setTimeout(() => createSocket(id).then(s => tlsConnections[id] = s), 1000);
        });
        socket.on('error', () => {
            socket.ready = false;
            setTimeout(() => createSocket(id).then(s => tlsConnections[id] = s), 1000);
        });
    });
}
async function initSockets(count = 12) {
    for (let i = 0; i < count; i++) {
        tlsConnections[i] = await createSocket(i);
    }
    console.log(`TLS soketleri hazır: ${tlsConnections.length}`);
}
function requestRaw(method, path, customHeaders = {}, body = null) {
    const sockets = tlsConnections.filter(s => s && s.ready);
    if (sockets.length === 0) return Promise.reject(new Error('No ready TLS sockets'));
    const h = { ...baseHeaders, ...customHeaders };
    if (body && !h['Content-Length']) h['Content-Length'] = Buffer.byteLength(body);
    let req = `${method} ${path} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(h)) {
        req += `${k}: ${v}\r\n`;
    }
    req += '\r\n';
    const headBuf = Buffer.from(req, 'utf8');
    const bodyBuf = body ? Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body)) : Buffer.alloc(0);
    const fullBuf = Buffer.concat([headBuf, bodyBuf]);
    return new Promise((resolve, reject) => {
        let responded = false;
        const listeners = [];
        const timeout = setTimeout(() => {
            if (!responded) {
                responded = true;
                listeners.forEach(({ socket, fn }) => socket.removeListener('data', fn));
                return reject(new Error('Request timeout'));
            }
        }, 1200);
        sockets.forEach((socket) => {
            try { socket.setNoDelay(true); socket.setKeepAlive(true, 0); } catch (e) {}
            let rawResponse = Buffer.alloc(0);
            const onData = (chunk) => {
                if (responded) return;
                rawResponse = Buffer.concat([rawResponse, chunk]);
                const headerEnd = rawResponse.indexOf('\r\n\r\n');
                if (headerEnd !== -1) {
                    responded = true;
                    clearTimeout(timeout);
                    listeners.forEach(({ socket, fn }) => {
                        try { socket.removeListener('data', fn); } catch (e) {}
                    });
                    const bodyPart = rawResponse.slice(headerEnd + 4).toString();
                    resolve(bodyPart);
                }
            };
            listeners.push({ socket, fn: onData });
            socket.on('data', onData);
            try {
                socket.write(fullBuf);
            } catch (e) {
            }
        });
    });
}
async function fastPatchRaw(url, bodyObj) {
    const path = `/api/v10/guilds/${config.serverid}/vanity-url`;
    const bodyStr = typeof bodyObj === 'string' ? bodyObj : JSON.stringify(bodyObj);
    const headers = {
        'Authorization': config.token,
        'X-Discord-MFA-Authorization': mfa || '',
        'Content-Type': 'application/json',
        'Host': 'canary.discord.com',
        'Connection': 'keep-alive'
    };
    const resText = await requestRaw('PATCH', path, headers, bodyStr);
    try {
        return JSON.parse(resText);
    } catch {
        return { raw: resText };
    }
}
async function sendLog(message) {
    if (!config.logChannelId || !mfa) return;
    try {
        const path = `/api/v9/channels/${config.logChannelId}/messages`;
        const bodyStr = JSON.stringify({ content: message });
        await requestRaw('POST', path, {
            'Authorization': config.token,
            'X-Discord-MFA-Authorization': mfa,
            'Content-Type': 'application/json',
            'Host': 'canary.discord.com',
            'Connection': 'keep-alive'
        }, bodyStr);
    } catch (e) {
    }
}
async function instantSnipe(urlCode) {
    if (!mfa) {
        console.log('MFA yok, snipe atılamıyor.');
        return;
    }
    const bodyObj = { code: urlCode };
    const tasks = [];
    const socketsCount = Math.max(1, tlsConnections.length);
    for (let i = 0; i < socketsCount; i++) {
        tasks.push(
            fastPatchRaw(urlCode, bodyObj).then(data => ({ success: true, data })).catch(err => ({ success: false, error: err.message }))
        );
    }
    const results = await Promise.allSettled(tasks);
    const ok = results.find(r => r.status === 'fulfilled' && r.value && r.value.success && r.value.data && (r.value.data.code === urlCode || (r.value.data && r.value.data.raw && r.value.data.raw.includes(urlCode))));
    if (ok) {
        sendLog(`@everyone { code: "${urlCode}", rateys: 0 }`);
        return { success: true, detail: ok };
    }
    sendLog(`davet kodu geçersiz veya kullanılmış - ${urlCode}`);
    return { success: false, results };
}
const wsClients = [];
function createAndConnectWSInstance(index) {
    const wsUrl = 'wss://gateway-us-east1-b.discord.gg/?v=10&encoding=json';
    const ws = new WebSocket(wsUrl, {
        handshakeTimeout: 5000
    });
    ws.id = index;
    ws.on('open', () => {
        try {
            const sock = ws._socket;
            if (sock) {
                if (typeof sock.setNoDelay === 'function') sock.setNoDelay(true);
                if (typeof sock.setKeepAlive === 'function') sock.setKeepAlive(true, 0);
            }
        } catch (e) {}

        ws.send(JSON.stringify({
            op: 2,
            d: {
                token: config.token,
                intents: 1,
                properties: {
                    $os: "linux",
                    $browser: "firefox",
                    $device: "woet"
                }
            }
        }));
    });
    let localLastSeq = null;
    ws.on('message', (data) => {
        try {
            const msg = JSON.parse(data);
            if (msg.s) {
                lastSeq = msg.s;
                localLastSeq = msg.s;
            }
            if (msg.op === 10) {
                const hbInterval = Math.max(1, Math.floor(msg.d.heartbeat_interval * 0.60));
                if (hbIntervals[index]) clearInterval(hbIntervals[index]);
                hbIntervals[index] = setInterval(() => {
                    if (ws.readyState === 1) {
                        ws.send(JSON.stringify({ op: 1, d: localLastSeq }));
                    }
                }, hbInterval);
            }
            if (msg.op === 0) {
                if (msg.t === 'READY') {
                    const vanityGuilds = (msg.d.guilds || []).filter(g => g.vanity_url_code);
                    vanityGuilds.forEach(g => {
                        guilds.set(g.id, g.vanity_url_code);
                        if (g.owner_id === msg.d.user.id ||
                            (g.permissions && (parseInt(g.permissions) & 8) === 8)) {
                            ownGuildVanities.add(g.vanity_url_code);
                        }
                        console.log('READY vanity:', g.vanity_url_code);
                    });
                }
                if (msg.t === 'GUILD_UPDATE') {
                    const stored = guilds.get(msg.d.id);
                    if (stored && stored !== msg.d.vanity_url_code) {
                        console.log('DETECTED CHANGE:', stored);
                        setImmediate(() => instantSnipe(stored));
                    }
                    if (stored && !msg.d.vanity_url_code && ownGuildVanities.has(stored)) {
                        console.log('GUILD_REMOVE -> snipe:', stored);
                        setImmediate(() => instantSnipe(stored));
                    }
                    if (msg.d.vanity_url_code) {
                        guilds.set(msg.d.id, msg.d.vanity_url_code);
                    } else {
                        guilds.delete(msg.d.id);
                    }
                }
                if (msg.t === 'GUILD_DELETE') {
                    const deletedGuild = guilds.get(msg.d.id);
                    if (deletedGuild) {
                        console.log('GUILD_DELETE', deletedGuild);
                        sendLog(`**SUNUCUDAN ATILDIK!** Vanity: \`${deletedGuild}\``);
                        guilds.delete(msg.d.id);
                    }
                }
            }
        } catch (e) {
        }
    });
    ws.on('close', () => {
        if (hbIntervals[index]) clearInterval(hbIntervals[index]);
        setTimeout(() => {
            try {
                createAndConnectWSInstance(index);
            } catch (e) {}
        }, 1000);
    });
    ws.on('error', () => {
        try { ws.terminate(); } catch (e) {}
    });
    wsClients.push(ws);
}
function connectWS() {
    const count = Math.max(1, Math.floor(config.wsCount || 1));
    for (let i = 0; i < count; i++) {
        createAndConnectWSInstance(i);
    }
    console.log(`Açılan websocket sayısı: ${count}`);
}
async function init() {
    await initSockets(12);     
    readMfaToken();
    watchMfaFile();
    setInterval(readMfaToken, 5000);
    connectWS();
}
init()
process.on('SIGINT', () => {
    tlsConnections.forEach(s => { try { s.destroy(); } catch (e) {} });
    wsClients.forEach(w => { try { w.terminate(); } catch (e) {} });
    process.exit(0);
});
// geleceğini bilseydim yoluna milyonlarca gül sererdim
