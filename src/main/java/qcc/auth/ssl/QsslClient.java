package qcc.auth.ssl;

import com.sun.net.httpserver.Headers;
import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.MlKem1024;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;

/**
 * QCC-SSL v1 客户端（HTTP 绑定），可选双向认证。
 *
 *   QsslClient c = new QsslClient("http://23.238.114.9:9181", "QUJjSVg1…", "node");
 *   c.clientAuth(我的地址, 我的公钥, 我的签名函数);          // 可选：向对方证明“我是谁”
 *   InnerHttp.Response r = c.request("POST", "/internal/frame", "application/octet-stream", bytes);
 *
 * 握手：生成一次性 ML-KEM-1024 密钥对 → ClientHello → 核对 ServerHello（addr = 请求的 id、公钥推导地址 = addr、
 *       ML-DSA-87 验签 TH）→ 解封 ct 得 ss → 派生密钥。第一个记录（seq 0，携带 ClientFinished）：
 *       开启双向认证时是 POST /v1/qssl/client-auth，否则是 GET /v1/qssl/ping。
 * 会话：线程安全；记录 seq 递增，可以并发发送（服务端重放窗口 64）。服务端回“未知会话 / 已过期”
 *       （服务器重启、空闲 30 分钟、满 24 小时）时自动重新握手并重发一次。
 * 只做传输：服务端身份 = 调用方给的 id（应先从链上名单取得）；本类核对对方确实持有这个 id 的私钥。
 */
public final class QsslClient {

    /** 握手 / 记录失败（含对方错误码；code 0 = 本地或网络错误）。 */
    public static final class QsslException extends IOException {
        public final int code;
        public QsslException(int code, String message) { super(message); this.code = code; }
    }

    private static final SecureRandom RND = new SecureRandom();
    private static final Duration CONNECT = Duration.ofSeconds(5);

    private final String base, id, idType;
    private final HttpClient http;
    private final Duration timeout;
    private volatile String clientAddr;
    private volatile byte[] clientPk;
    private volatile Function<byte[], byte[]> clientSigner;
    private volatile Session session;

    private record Session(byte[] sid, QsslCrypto.Keys keys, AtomicLong seq, String serverAddr, String ref, long created) {}

    public QsslClient(String baseUrl, String id, String idType) { this(baseUrl, id, idType, Duration.ofSeconds(15)); }

    public QsslClient(String baseUrl, String id, String idType, Duration timeout) {
        this.base = baseUrl.replaceAll("/+$", "");
        this.id = id;
        this.idType = idType;
        this.timeout = timeout;
        this.http = HttpClient.newBuilder().connectTimeout(CONNECT).build();
    }

    /** 开启双向认证：每个会话建立时用这把私钥证明 addr。下次握手生效。 */
    public QsslClient clientAuth(String addr, byte[] publicKey, Function<byte[], byte[]> signer) {
        if (!QccAddress.derive(publicKey).equals(addr)) throw new IllegalArgumentException("公钥推导地址 ≠ " + addr);
        this.clientAddr = addr;
        this.clientPk = publicKey.clone();
        this.clientSigner = signer;
        this.session = null;
        return this;
    }

    /** 当前会话对方的签名地址（未建立 = null）。 */
    public String serverAddr() { Session s = session; return s == null ? null : s.serverAddr(); }

    /** 当前会话的 ref（node 身份：对方声明的节点名单交易）。 */
    public String serverRef() { Session s = session; return s == null ? null : s.ref(); }

    /** 丢弃当前会话（下次请求重新握手）。 */
    public void reset() { session = null; }

    /** 发送一个内层请求，返回内层响应。会话失效时自动重新握手并重发一次。 */
    public InnerHttp.Response request(String method, String target, String contentType, byte[] body) throws IOException {
        Headers h = new Headers();
        if (contentType != null) h.set("Content-Type", contentType);
        byte[] inner = InnerHttp.serializeRequest(method, target, h, body);
        for (int attempt = 0; ; attempt++) {
            Session s = ensure();
            try {
                return exchange(s, s.seq().getAndIncrement(), 0, inner);
            } catch (QsslException e) {
                if ((e.code == 7 || e.code == 8) && attempt == 0) {          // 未知会话 / 已过期 → 重新握手一次
                    synchronized (this) { if (session == s) session = null; }
                    continue;
                }
                throw e;
            }
        }
    }

    // ═══ 握手 ═════════════════════════════════════════════════════

    private Session ensure() throws IOException {
        Session s = session;
        if (s != null) return s;
        synchronized (this) {
            if (session != null) return session;
            session = handshake();
            return session;
        }
    }

    private Session handshake() throws IOException {
        MlKem1024.ClientKey kem = MlKem1024.generate();
        byte[] cr = random(QsslCrypto.RANDOM_LEN);
        Map<String, Object> ch = new LinkedHashMap<>();
        ch.put("v", QsslCrypto.MAGIC);
        ch.put("suite", QsslCrypto.SUITE);
        ch.put("cr", QsslCrypto.b64(cr));
        ch.put("id", id);
        ch.put("idType", idType);
        ch.put("ek", QsslCrypto.b64(kem.ek()));
        HttpResponse<byte[]> r = post("/v1/qssl/hello", "application/json", Json.write(ch).getBytes(StandardCharsets.UTF_8));
        if (r.statusCode() != 200) throw remoteError(r, "握手");

        Map<String, Object> sh;
        byte[] sr, sid, ct, pk, sig;
        String addr, ref;
        boolean pub;
        try {
            sh = StrictJson.parseObject(r.body());
            sr = QsslCrypto.unb64(StrictJson.str(sh, "sr"));
            sid = QsslCrypto.unb64(StrictJson.str(sh, "sid"));
            ct = QsslCrypto.unb64(StrictJson.str(sh, "ct"));
            pk = QsslCrypto.unb64(StrictJson.str(sh, "pk"));
            sig = QsslCrypto.unb64(StrictJson.str(sh, "sig"));
            addr = StrictJson.str(sh, "addr");
            ref = sh.get("ref") instanceof String x ? x : "";
            pub = StrictJson.bool(sh, "public");
        } catch (RuntimeException e) {
            throw new QsslException(5, "ServerHello 格式错误：" + e.getMessage());
        }
        if (sr.length != QsslCrypto.RANDOM_LEN || sid.length != QsslCrypto.SID_LEN) throw new QsslException(5, "ServerHello 字段长度错误");
        if ("node".equals(idType) && !addr.equals(id)) throw new QsslException(3, "对方地址 " + addr + " ≠ 请求的 nodeId " + id);
        if (!QccAddress.derive(pk).equals(addr)) throw new QsslException(3, "对方公钥推导地址 ≠ " + addr);
        byte[] th = QsslCrypto.transcript(new QsslCrypto.Hello(QsslCrypto.MAGIC, QsslCrypto.SUITE, cr, id, idType, kem.ek(),
                sr, sid, ct, addr, pk, pub, ref));
        if (!MlDsa87.verifyBytes(pk, QsslCrypto.sigInput(th), sig)) throw new QsslException(3, "对方签名验证失败（不是 " + addr + "，或握手被篡改）");
        byte[] ss = kem.decapsulate(ct);
        QsslCrypto.Keys keys = QsslCrypto.derive(ss, th);
        Arrays.fill(ss, (byte) 0);

        Session s = new Session(sid, keys, new AtomicLong(1), addr, ref, System.currentTimeMillis());
        byte[] first;
        String ca = clientAddr;
        if (ca != null) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("addr", ca);
            m.put("pk", QsslCrypto.b64(clientPk));
            m.put("sig", QsslCrypto.b64(clientSigner.apply(QsslCrypto.clientAuthInput(th, ca))));
            Headers h = new Headers();
            h.set("Content-Type", "application/json");
            first = InnerHttp.serializeRequest("POST", QsslServer.CLIENT_AUTH_PATH, h, Json.write(m).getBytes(StandardCharsets.UTF_8));
        } else {
            first = InnerHttp.serializeRequest("GET", QsslServer.PING_PATH, null, null);
        }
        byte[] cf = QsslCrypto.clientFinished(keys.finKey(), th);
        InnerHttp.Response fr = exchange(s, 0, QsslCrypto.FLAG_FINISHED, cf, first);
        Arrays.fill(keys.finKey(), (byte) 0);
        if (ca != null && fr.status() != 200)
            throw new QsslException(4, "对方不接受本节点身份 " + ca + "（HTTP " + fr.status() + " " + new String(fr.body(), StandardCharsets.UTF_8) + "）");
        return s;
    }

    // ═══ 记录 ═════════════════════════════════════════════════════

    private InnerHttp.Response exchange(Session s, long seq, int flags, byte[] inner) throws IOException {
        return exchange(s, seq, flags, new byte[0], inner);
    }

    private InnerHttp.Response exchange(Session s, long seq, int flags, byte[] cf, byte[] inner) throws IOException {
        if (inner.length > QsslCrypto.MAX_PLAINTEXT) throw new QsslException(5, "请求超过 16 MB");
        byte[] wire = QsslCrypto.seal(s.keys().c2sKey(), s.keys().c2sIv(), s.sid(), QsslCrypto.DIR_C2S, seq, flags, cf, inner);
        HttpResponse<byte[]> r = post("/v1/qssl/rec", "application/octet-stream", wire);
        if (r.statusCode() != 200) throw remoteError(r, "记录 seq " + seq);
        QsslCrypto.Record rec;
        try { rec = QsslCrypto.parse(r.body()); }
        catch (RuntimeException e) { throw new QsslException(5, "响应记录格式错误：" + e.getMessage()); }
        if (rec.seq() != seq || rec.flags() != 0 || !Arrays.equals(rec.sid(), s.sid())) throw new QsslException(5, "响应记录 sid / seq 不匹配");
        byte[] plain = QsslCrypto.open(s.keys().s2cKey(), s.keys().s2cIv(), QsslCrypto.DIR_S2C, rec);
        if (plain == null) throw new QsslException(10, "响应解密失败");
        try { return InnerHttp.parseResponse(plain); }
        catch (RuntimeException e) { throw new QsslException(5, "内层响应格式错误：" + e.getMessage()); }
    }

    private HttpResponse<byte[]> post(String path, String type, byte[] body) throws IOException {
        HttpRequest req = HttpRequest.newBuilder(URI.create(base + path)).timeout(timeout)
                .header("Content-Type", type).POST(HttpRequest.BodyPublishers.ofByteArray(body)).build();
        try {
            return http.send(req, HttpResponse.BodyHandlers.ofByteArray());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new QsslException(0, "被中断");
        }
    }

    private static QsslException remoteError(HttpResponse<byte[]> r, String what) {
        int code = 0;
        String msg = new String(r.body(), StandardCharsets.UTF_8);
        try {
            Map<String, Object> j = StrictJson.parseObject(r.body());
            code = (int) StrictJson.num(j, "error");
            msg = StrictJson.str(j, "message");
        } catch (RuntimeException ignored) { }
        return new QsslException(code, what + "：HTTP " + r.statusCode() + " " + msg);
    }

    private static byte[] random(int n) { byte[] b = new byte[n]; RND.nextBytes(b); return b; }
}
