const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const WEB_PORT = Number(process.env.PORT || 3000);
const MC_WS_PORT = Number(process.env.MC_WS_PORT || 8080);
const RELAY_URL = (process.env.RELAY_URL || "").replace(/\/$/, "");
const RELAY_KEY = process.env.RELAY_KEY || "";
const HOST_PIN = process.env.HOST_PIN || "0404";

// 最新のプレイヤー座標マップ: name -> { name, x, y, z, yaw, wallMask, updatedAt }
const mcPositions = new Map();
let mcConnected = false;

// ホスト管理のルール設定（全参加者の画面と音声ルールに即座に反映）
const roomSettings = {
    showCoords: true,
    showDist: true,
    showWall: true,
    maxDist: 20,
    modeIsolation: true,
    specHearAlive: true
};

// ============================================================
// 軽量 WebSocket サーバーヘルパー (RFC 6455 / 外部パッケージ不要)
// ============================================================
function upgradeToWebSocket(req, socket, onMessage, onClose) {
    const key = req.headers["sec-websocket-key"];
    if (!key) { socket.destroy(); return null; }
    const accept = crypto
        .createHash("sha1")
        .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        .digest("base64");

    const proto = req.headers["sec-websocket-protocol"];
    socket.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        (proto ? `Sec-WebSocket-Protocol: ${proto.split(",")[0].trim()}\r\n` : "") +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    let buf = Buffer.alloc(0);
    let closed = false;
    let cipher = null;
    let decipher = null;

    const sendFrame = (opcode, payloadBuf) => {
        if (closed || socket.destroyed) return;
        const data = (opcode === 0x1 || opcode === 0x2) && cipher ? cipher.update(payloadBuf) : payloadBuf;
        const len = data.length;
        let header;
        if (len < 126) {
            header = Buffer.alloc(2);
            header[0] = 0x80 | opcode;
            header[1] = len;
        } else if (len < 65536) {
            header = Buffer.alloc(4);
            header[0] = 0x80 | opcode;
            header[1] = 126;
            header.writeUInt16BE(len, 2);
        } else {
            header = Buffer.alloc(10);
            header[0] = 0x80 | opcode;
            header[1] = 127;
            header.writeUInt32BE(0, 2);
            header.writeUInt32BE(len, 6);
        }
        try { socket.write(Buffer.concat([header, data])); } catch (_) {}
    };

    const client = {
        send: (str) => sendFrame(0x1, Buffer.from(str, "utf8")),
        enableCrypto: (aesKey) => {
            const iv = aesKey.subarray(0, 16);
            cipher = crypto.createCipheriv("aes-256-cfb8", aesKey, iv);
            decipher = crypto.createDecipheriv("aes-256-cfb8", aesKey, iv);
        },
        close: () => { if (!closed) { closed = true; try { socket.end(); } catch (_) {} } }
    };

    socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
            const b0 = buf[0], b1 = buf[1];
            const opcode = b0 & 0x0f;
            const masked = (b1 & 0x80) !== 0;
            let payloadLen = b1 & 0x7f;
            let offset = 2;
            if (payloadLen === 126) {
                if (buf.length < 4) return;
                payloadLen = buf.readUInt16BE(2);
                offset = 4;
            } else if (payloadLen === 127) {
                if (buf.length < 10) return;
                payloadLen = buf.readUInt32BE(6);
                offset = 10;
            }
            const maskLen = masked ? 4 : 0;
            if (buf.length < offset + maskLen + payloadLen) return;

            let payload = buf.subarray(offset + maskLen, offset + maskLen + payloadLen);
            if (masked) {
                const mask = buf.subarray(offset, offset + 4);
                const out = Buffer.alloc(payloadLen);
                for (let i = 0; i < payloadLen; i++) out[i] = payload[i] ^ mask[i % 4];
                payload = out;
            }
            buf = buf.subarray(offset + maskLen + payloadLen);

            if (opcode === 0x8) { // close
                client.close();
                return;
            } else if (opcode === 0x9) { // ping -> pong
                sendFrame(0xA, payload);
            } else if (opcode === 0x1 || opcode === 0x2) {
                const plain = decipher ? decipher.update(payload) : payload;
                onMessage(plain.toString("utf8"), client);
            }
        }
    });

    const cleanup = (err) => {
        if (closed) return;
        closed = true;
        if (err) console.log("[WS Error]", err.message || err);
        if (onClose) onClose(client);
    };
    socket.on("close", () => cleanup());
    socket.on("error", (err) => cleanup(err));
    return client;
}

// ============================================================
// 1. Minecraft /wsserver 用 WebSocket サーバー (ポート 8080)
// ============================================================
let mcClients = new Map(); // client -> { privateKey, salt, encReqId, encrypted }
let debugLogCount = 0;
const mcCmdMap = new Map(); // reqId -> kind
let latestVictimNames = [];

function subscribeMcEvent(client, eventName) {
    client.send(JSON.stringify({
        header: {
            version: 1,
            requestId: crypto.randomUUID(),
            messagePurpose: "subscribe"
        },
        body: { eventName }
    }));
}

function sendMcCmd(client, cmdLine, kind) {
    const reqId = crypto.randomUUID();
    mcCmdMap.set(reqId, { kind, sentAt: Date.now() });
    client.send(JSON.stringify({
        header: {
            version: 1,
            requestId: reqId,
            messagePurpose: "commandRequest"
        },
        body: {
            version: 1,
            commandLine: cmdLine
        }
    }));
}

function startMcEncryption(client) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    const spkiB64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const salt = crypto.randomBytes(16);
    const encReqId = crypto.randomUUID();
    mcClients.set(client, { privateKey, salt, encReqId, encrypted: false });

    client.send(JSON.stringify({
        header: {
            version: 1,
            requestId: encReqId,
            messagePurpose: "commandRequest"
        },
        body: {
            version: 1,
            commandLine: `enableencryption "${spkiB64}" "${salt.toString("base64")}"`
        }
    }));
}

function handleMcMessage(msgText, client) {
    let msg;
    try { msg = JSON.parse(msgText); } catch (_) { return; }
    const state = mcClients.get(client);

    // 暗号化ハンドシェイク応答
    if (state && !state.encrypted && msg?.header?.requestId === state.encReqId) {
        const peerPubB64 = msg?.body?.publicKey;
        if (peerPubB64) {
            try {
                const peerPub = crypto.createPublicKey({ key: Buffer.from(peerPubB64, "base64"), format: "der", type: "spki" });
                const sharedSecret = crypto.diffieHellman({ privateKey: state.privateKey, publicKey: peerPub });
                const aesKey = crypto.createHash("sha256").update(Buffer.concat([state.salt, sharedSecret])).digest();
                client.enableCrypto(aesKey);
                state.encrypted = true;
                console.log("[MC] 暗号化セッション確立！全員の座標同期を開始します。");
                subscribeMcEvent(client, "PlayerTravelled");
                subscribeMcEvent(client, "PlayerTeleported");
            } catch (e) {
                console.log("[MC] 暗号化確立エラー:", e.message);
            }
        } else {
            console.log("[MC] 暗号化応答なし:", JSON.stringify(msg?.body || {}));
        }
        return;
    }

    // コマンド応答 (testfor @a / querytarget @a)
    if (msg?.header?.messagePurpose === "commandResponse") {
        const cmdMeta = mcCmdMap.get(msg.header.requestId);
        if (!cmdMeta) return;
        mcCmdMap.delete(msg.header.requestId);
        const body = msg.body || {};

        if (cmdMeta.kind === "testfor" && Array.isArray(body.victim)) {
            latestVictimNames = body.victim;
            sendMcCmd(client, "querytarget @a", "querytarget");
        } else if (cmdMeta.kind === "wall" && typeof body.statusMessage === "string") {
            const txt = body.statusMessage;
            const grab = (obj) => {
                const mm = txt.match(new RegExp(`${obj}:\\s*(-?\\d+)`));
                return mm ? Number(mm[1]) : null;
            };
            const sx = grab("lpk_x"), sy = grab("lpk_y"), sz = grab("lpk_z"), syaw = grab("lpk_yaw"), swall = grab("lpk_wall"), smode = grab("lpk_mode"), svc = grab("lpk_vc");
            const prev = mcPositions.get(cmdMeta.name);
            const now = Date.now();
            const nextVc = svc !== null ? svc : (prev?.vcFlags || 0);
            const useCamPos = (nextVc & 32) !== 0;
            if (sx !== null && sy !== null && sz !== null) {
                mcPositions.set(cmdMeta.name, {
                    name: cmdMeta.name,
                    x: (!useCamPos && prev && now - prev.updatedAt < 1200) ? prev.x : sx / 10,
                    y: (!useCamPos && prev && now - prev.updatedAt < 1200) ? prev.y : sy / 10,
                    z: (!useCamPos && prev && now - prev.updatedAt < 1200) ? prev.z : sz / 10,
                    yaw: (!useCamPos && prev && now - prev.updatedAt < 1200) ? prev.yaw : (syaw ?? 0),
                    wallMask: useCamPos ? 0 : (swall !== null ? swall : (prev?.wallMask || 0)),
                    gameMode: smode !== null ? smode : (prev?.gameMode ?? 0),
                    vcFlags: nextVc,
                    updatedAt: now
                });
            } else if (prev) {
                if (swall !== null) prev.wallMask = useCamPos ? 0 : swall;
                if (smode !== null) prev.gameMode = smode;
                if (svc !== null) prev.vcFlags = svc;
            }
        } else if (cmdMeta.kind === "querytarget" && typeof body.details === "string") {
            try {
                const arr = JSON.parse(body.details);
                const now = Date.now();
                arr.forEach((info, idx) => {
                    const name = latestVictimNames[idx];
                    if (name && info?.position) {
                        const prev = mcPositions.get(name);
                        const useCamPos = ((prev?.vcFlags || 0) & 32) !== 0;
                        if (useCamPos && prev) {
                            prev.updatedAt = now;
                            return;
                        }
                        mcPositions.set(name, {
                            name,
                            x: info.position.x,
                            y: info.position.y,
                            z: info.position.z,
                            yaw: typeof info.yRot === "number" ? info.yRot : 0,
                            wallMask: prev?.wallMask || 0,
                            gameMode: prev?.gameMode ?? 0,
                            vcFlags: prev?.vcFlags || 0,
                            updatedAt: now
                        });
                    }
                });
            } catch (_) {}
        }
        return;
    }

    if (debugLogCount < 4) {
        debugLogCount++;
        console.log("[MC RAW]", msg?.header?.messagePurpose, msg?.header?.eventName, JSON.stringify(msg?.body || {}).slice(0, 180));
    }
    if (msg?.header?.messagePurpose !== "event") return;
    const evName = msg?.header?.eventName;
    const body = msg.body || {};

    if (evName === "PlayerTravelled" || evName === "PlayerTeleported") {
        const pl = body.player || {};
        const name = pl.name || body.sender;
        const pos = pl.position;
        if (name && pos && typeof pos.x === "number") {
            const prev = mcPositions.get(name);
            if (((prev?.vcFlags || 0) & 32) !== 0) return;
            mcPositions.set(name, {
                name,
                x: pos.x,
                y: pos.y,
                z: pos.z,
                yaw: typeof pl.yRot === "number" ? pl.yRot : 0,
                wallMask: prev?.wallMask || 0,
                gameMode: prev?.gameMode ?? 0,
                vcFlags: prev?.vcFlags || 0,
                updatedAt: Date.now()
            });
        }
    }
}

const mcServer = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("LocalPechakucha Minecraft WebSocket Endpoint");
});
mcServer.on("upgrade", (req, socket) => {
    const client = upgradeToWebSocket(
        req,
        socket,
        (txt, c) => handleMcMessage(txt, c),
        (c) => {
            mcClients.delete(c);
            mcConnected = mcClients.size > 0;
            console.log("[MC] 切断されました");
        }
    );
    if (client) {
        mcConnected = true;
        debugLogCount = 0;
        console.log("[MC] マイクラと接続しました！暗号化セッションを開始します...");
        startMcEncryption(client);
    }
});

// 500msごとに暗号化セッション済みのマイクラから全プレイヤー座標を取得
setInterval(() => {
    const now = Date.now();
    for (const [k, v] of mcCmdMap) {
        if (now - v.sentAt > 8000) mcCmdMap.delete(k);
    }
    for (const [client, st] of mcClients) {
        if (st.encrypted) sendMcCmd(client, "testfor @a", "testfor");
    }
}, 500);

// 1000msごとに壁越しビットマスク(lpk_wall)＆ゲームモード(lpk_mode)を分散取得
setInterval(() => {
    if (latestVictimNames.length === 0) return;
    for (const [client, st] of mcClients) {
        if (!st.encrypted) continue;
        latestVictimNames.forEach((name, idx) => {
            setTimeout(() => {
                if (!mcClients.has(client)) return;
                const safe = name.includes(" ") ? `"${name}"` : name;
                const reqId = crypto.randomUUID();
                mcCmdMap.set(reqId, { kind: "wall", name, sentAt: Date.now() });
                client.send(JSON.stringify({
                    header: { version: 1, requestId: reqId, messagePurpose: "commandRequest" },
                    body: { version: 1, commandLine: `scoreboard players list ${safe}` }
                }));
            }, idx * 100);
        });
    }
}, 1000);

// 外部公開サーバー(Render等)への転送設定があれば250msごとにPOST送信
let relayLoggedOk = false;
setInterval(() => {
    if (RELAY_URL && mcPositions.size > 0) {
        const payload = JSON.stringify({ key: RELAY_KEY, players: [...mcPositions.values()] });
        fetch(`${RELAY_URL}/api/positions`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: payload
        }).then((res) => {
            if (!relayLoggedOk && res.ok) {
                relayLoggedOk = true;
                console.log(`[RELAY] 公開サーバーへ座標の転送を開始しました！ (${RELAY_URL})`);
            } else if (!res.ok) {
                console.log(`[RELAY] 転送エラー HTTP ${res.status}`);
            }
        }).catch((err) => {
            console.log("[RELAY] 通信エラー:", err.message);
        });
    }
}, 250);

// ============================================================
// 2. 通話用 Webサーバー & ブラウザ WebRTC シグナリング (ポート 3000)
// ============================================================
const voicePeers = new Map(); // peerId -> { id, mcName, client }
const publicHtml = fs.readFileSync(path.join(__dirname, "public", "index.html"), "utf8");

const webServer = http.createServer((req, res) => {
    if (req.method === "GET" && (req.url === "/" || req.url.startsWith("/?"))) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(publicHtml);
        return;
    }
    if (req.method === "POST" && req.url === "/api/positions") {
        let body = "";
        req.on("data", chunk => { body += chunk; if (body.length > 65536) req.destroy(); });
        req.on("end", () => {
            try {
                const data = JSON.parse(body);
                if (RELAY_KEY && data.key !== RELAY_KEY) {
                    res.writeHead(403); res.end("Forbidden"); return;
                }
                const now = Date.now();
                for (const p of data.players || []) {
                    if (p && p.name) mcPositions.set(p.name, { ...p, updatedAt: now });
                }
                mcConnected = true;
                res.writeHead(200, { "Content-Type": "application/json" });
                res.end('{"ok":true}');
            } catch (_) {
                res.writeHead(400); res.end("Bad Request");
            }
        });
        return;
    }
    res.writeHead(404); res.end("Not Found");
});

function removeVoicePeer(targetId, closeClient = false) {
    const old = voicePeers.get(targetId);
    if (!old) return;
    voicePeers.delete(targetId);
    if (closeClient) {
        try { old.client.close(); } catch (_) {}
    }
    for (const other of voicePeers.values()) {
        other.client.send(JSON.stringify({ type: "peer-left", id: targetId }));
    }
}

webServer.on("upgrade", (req, socket) => {
    const peerId = crypto.randomUUID().slice(0, 8);
    const client = upgradeToWebSocket(
        req,
        socket,
        (txt) => {
            let msg;
            try { msg = JSON.parse(txt); } catch (_) { return; }
            const curPeer = voicePeers.get(peerId);
            if (curPeer) curPeer.lastSeen = Date.now();
            if (msg.type === "hb") return;
            if (msg.type === "join") {
                const mcName = String(msg.mcName || "").trim();
                // 同じプレイヤー名の古いゾンビ接続があれば即座に追い出して分身を防止
                if (mcName) {
                    const lower = mcName.toLowerCase();
                    for (const [oldId, oldPeer] of [...voicePeers.entries()]) {
                        if (oldId !== peerId && oldPeer.mcName && oldPeer.mcName.toLowerCase() === lower) {
                            removeVoicePeer(oldId, true);
                        }
                    }
                }
                voicePeers.set(peerId, { id: peerId, mcName, client, lastSeen: Date.now() });
                client.send(JSON.stringify({ type: "welcome", id: peerId, peers: [...voicePeers.values()].filter(x => x.id !== peerId && x.mcName).map(x => ({ id: x.id, mcName: x.mcName })) }));
                for (const other of voicePeers.values()) {
                    if (other.id !== peerId) {
                        other.client.send(JSON.stringify({ type: "peer-joined", id: peerId, mcName }));
                    }
                }
            } else if (msg.type === "update-settings") {
                if (String(msg.pin || "") !== HOST_PIN) {
                    client.send(JSON.stringify({ type: "settings-err", message: "ホストPINが違います！" }));
                    return;
                }
                const s = msg.settings || {};
                if (typeof s.showCoords === "boolean") roomSettings.showCoords = s.showCoords;
                if (typeof s.showDist === "boolean") roomSettings.showDist = s.showDist;
                if (typeof s.showWall === "boolean") roomSettings.showWall = s.showWall;
                if (typeof s.maxDist === "number") roomSettings.maxDist = Math.max(6, Math.min(50, Math.round(s.maxDist)));
                if (typeof s.modeIsolation === "boolean") roomSettings.modeIsolation = s.modeIsolation;
                if (typeof s.specHearAlive === "boolean") roomSettings.specHearAlive = s.specHearAlive;
                client.send(JSON.stringify({ type: "settings-ok" }));
            } else if (msg.to && voicePeers.has(msg.to)) {
                voicePeers.get(msg.to).client.send(JSON.stringify({ ...msg, from: peerId }));
            }
        },
        () => {
            removeVoicePeer(peerId, false);
        }
    );
    if (client && !voicePeers.has(peerId)) {
        // join前でもオンラインプレイヤーリストを送るため仮登録
        voicePeers.set(peerId, { id: peerId, mcName: "", client, lastSeen: Date.now() });
    }
});

// 250msごとに全ブラウザへ最新座標・通話状況を一斉配信（ゾンビ接続も自動掃除）
setInterval(() => {
    const now = Date.now();
    for (const [pid, peer] of [...voicePeers.entries()]) {
        if (peer.lastSeen && now - peer.lastSeen > 25000) {
            removeVoicePeer(pid, true);
        }
    }
    for (const [k, v] of mcPositions) {
        if (now - v.updatedAt > 600000) mcPositions.delete(k);
    }
    if (mcPositions.size === 0 && mcClients.size === 0) mcConnected = false;

    const snapshot = JSON.stringify({
        type: "state",
        mcConnected,
        settings: roomSettings,
        players: [...mcPositions.values()],
        peers: [...voicePeers.values()].filter(x => x.mcName).map(x => ({ id: x.id, mcName: x.mcName }))
    });
    for (const p of voicePeers.values()) {
        p.client.send(snapshot);
    }
}, 250);

webServer.listen(WEB_PORT, () => {
    console.log("==================================================");
    console.log("  ローカルぺちゃくちゃ 近接ボイスチャットサーバー");
    console.log("==================================================");
    console.log(`  [通話Web画面]  http://localhost:${WEB_PORT}`);
    if (!RELAY_URL) {
        console.log(`  [マイクラ接続] /wsserver ws://localhost:${MC_WS_PORT}`);
    } else {
        console.log(`  [外部転送先]   ${RELAY_URL}`);
    }
    console.log("==================================================");
});

if (!process.env.DISABLE_MC_WS) {
    mcServer.listen(MC_WS_PORT, "0.0.0.0");
}
