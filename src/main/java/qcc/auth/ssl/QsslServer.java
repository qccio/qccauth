package qcc.auth.ssl;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import qcc.auth.crypto.MlKem1024;
import qcc.auth.crypto.Sha3;
import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * QCC-SSL v1.0.0 服务端（链上协议 d264bf33…ce85，HTTP 绑定）—— qcc-auth 的 SSL 开关。
 *
 *   POST {base}/v1/qssl/hello  JSON ClientHello → JSON ServerHello
 *   POST {base}/v1/qssl/rec    c2s 记录 → s2c 记录（同一 seq）
 *
 * 应用接入（com.sun.net.httpserver）：
 *   QsslServer q = new QsslServer(QsslServer.node(() -> 本节点身份), LogLevel.VERBOSE);
 *   server.createContext("/v1/qssl/hello", q.helloHandler());
 *   server.createContext("/v1/qssl/rec",   q.recordHandler(path -> 允许经 QCC-SSL 访问的原处理器或 null));
 * 其他 HTTP 框架：直接调用 {@link #hello(byte[], String)} / {@link #record(byte[], String, InnerHandler)}。
 *
 * 身份由应用提供（{@link IdentityResolver}）：本组件只负责握手、密钥、记录，不管私钥保管。
 * 内层请求一律不能再访问 /v1/qssl/*（下面两个除外）；其余路径是否开放由应用的 routes 决定（返回 null = 404）。
 *
 * 双向认证扩展（v1.1，向后兼容：老服务器对这两个内层路径回 404）：
 *   POST /v1/qssl/client-auth  {"addr","pk","sig"}，sig = ML-DSA-87( "QSSL1 client auth" ‖ TH ‖ addr )
 *       服务端核对 pk → addr、验签，再交给应用 {@link ClientVerifier} 决定是否接受（如：是否在链上节点名单里）。
 *       通过后本会话绑定这个客户端身份，之后的内层请求可以用 {@link #peer()} / 交换对象属性 {@link #PEER_ATTR} 取得。
 *       签名绑定本次握手的 TH，录下来也挪用不到别的会话。
 *   GET  /v1/qssl/ping         → 200，只用来完成握手（携带 ClientFinished 的第一个记录）
 *
 * 日志：VERBOSE = 握手与记录逐步讲解；BRIEF = 每次握手 / 记录一行；OFF = 只记拒绝与错误。
 */
public final class QsslServer {

    /** 服务端身份：签名地址、ML-DSA-87 公钥（2592 B）、签名函数、ref（node：qcc-name-nodes 交易；name：命名记录引用）。 */
    public record Identity(String addr, byte[] publicKey, Function<byte[], byte[]> signer, String ref) {}

    /** 按 ClientHello 的 id / idType 给出服务端身份；null = 不认识（unknownIdentity）。可抛 {@link QsslError} 给出其他错误码。 */
    public interface IdentityResolver { Identity resolve(String id, String idType); }

    /** namespace 节点：idType=node，id 必须等于本节点地址。self 返回 null 表示本节点没有节点私钥。 */
    public static IdentityResolver node(Supplier<Identity> self) {
        return (id, idType) -> {
            Identity me = self.get();
            if (me == null) throw new QsslError(3, "本节点没有节点私钥，不提供 QCC-SSL");
            if (!"node".equals(idType)) throw new QsslError(3, "本服务器只提供 idType=node（namespace 节点身份）");
            if (!me.addr().equals(id)) throw new QsslError(3, "请求的 nodeId " + id + " 不是本节点（本节点 " + me.addr() + "）");
            return me;
        };
    }

    /** 双向认证：应用决定是否接受这个已证明私钥的客户端地址（例如：是否在链上节点名单里）。 */
    public interface ClientVerifier { boolean allowed(String addr); }

    public static final String CLIENT_AUTH_PATH = "/v1/qssl/client-auth", PING_PATH = "/v1/qssl/ping";
    /** recordHandler 交给原处理器的交换对象上，已认证客户端地址所在的属性名（未认证 = 没有该属性）。 */
    public static final String PEER_ATTR = "qssl.peer";
    private static final ThreadLocal<String> PEER = new ThreadLocal<>();

    /** 当前内层请求所在会话已认证的客户端地址；未认证 / 不在内层请求中 = null。 */
    public static String peer() { return PEER.get(); }

    /** 内层 HTTP 请求的处理者（应用提供）。 */
    public interface InnerHandler { InnerHttp.Response handle(InnerHttp.Request req) throws Exception; }

    /** HTTP 回复（外层）。 */
    public record Reply(int status, String contentType, byte[] body) {}

    /** 协议错误：code 为链上协议 errors 1–10。 */
    public static final class QsslError extends RuntimeException {
        public final int code;
        public QsslError(int code, String message) { super(message); this.code = code; }
    }

    public enum LogLevel { VERBOSE, BRIEF, OFF;
        public static LogLevel of(String s) { return s == null || s.isBlank() ? VERBOSE : valueOf(s.trim().toUpperCase()); }
    }

    static final long HANDSHAKE_TIMEOUT_MS = 30_000;

    /**
     * 会话策略（服务端决定，客户端遇到过期会自动重新握手）。
     * @param idleMs     空闲多久丢弃会话（默认 30 分钟）
     * @param maxAgeMs   会话最长寿命（默认 24 小时）
     * @param recheckMs  已认证客户端多久重新问一次 ClientVerifier：0 = 每个请求都问（默认）；-1 = 只在握手时问一次。
     *                   不再被接受 → 会话立即丢弃，回 403 identityNotAuthorised（客户端不自动重试）。
     *                   ClientVerifier 应是内存查询（如链上名单的本地缓存），0 的开销可以忽略。
     */
    public record Policy(long idleMs, long maxAgeMs, long recheckMs) {
        public static final Policy DEFAULT = new Policy(1_800_000, 86_400_000, 0);
        public Policy {
            if (idleMs <= 0 || maxAgeMs <= 0 || recheckMs < -1) throw new IllegalArgumentException("QCC-SSL 会话策略无效");
        }
        /** 按配置构造：空闲分钟、最长小时、重查秒（0 = 每个请求，-1 = 只在握手时）。 */
        public static Policy of(long idleMinutes, long maxHours, long recheckSeconds) {
            return new Policy(idleMinutes * 60_000, maxHours * 3_600_000, recheckSeconds < 0 ? -1 : recheckSeconds * 1000);
        }
        String describe() {
            return "空闲 " + idleMs / 60_000 + " 分钟 / 最长 " + maxAgeMs / 3_600_000 + " 小时 / 名单重查："
                    + (recheckMs == 0 ? "每个请求" : recheckMs < 0 ? "仅握手时" : recheckMs / 1000 + " 秒");
        }
    }
    static final int MAX_SESSIONS = 20_000;
    static final int MAX_WIRE = QsslCrypto.MAX_PLAINTEXT + QsslCrypto.SID_LEN + 9 + QsslCrypto.CF_LEN + QsslCrypto.TAG_LEN;
    static final int MAX_HELLO = 64 * 1024;

    private static final SecureRandom RND = new SecureRandom();
    private static final Set<String> HELLO_FIELDS = Set.of("v", "suite", "cr", "id", "idType", "ek");

    private final IdentityResolver identity;
    private volatile ClientVerifier clients;
    private volatile Policy policy = Policy.DEFAULT;
    private volatile LogLevel log;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final AtomicLong handshakes = new AtomicLong();
    private volatile long lastSweep;

    public QsslServer(IdentityResolver identity, LogLevel log) {
        this.identity = identity;
        this.log = log == null ? LogLevel.VERBOSE : log;
    }

    public void setLogLevel(LogLevel level) { this.log = level == null ? LogLevel.VERBOSE : level; }

    /** 开启双向认证（null = 关闭，client-auth 回 404）。 */
    public QsslServer clientVerifier(ClientVerifier v) { this.clients = v; return this; }
    /** 会话策略（null = 默认）。只影响之后的判断，已建立的会话按新策略计算。 */
    public QsslServer policy(Policy p) { this.policy = p == null ? Policy.DEFAULT : p; return this; }
    public Policy policy() { return policy; }
    public int sessionCount() { return sessions.size(); }

    /**
     * JDK HttpServer 关闭 Nagle（TCP_NODELAY）。必须在创建 HttpServer 之前调用（JDK 只在首次使用时读取一次）。
     * 不开时，响应头与正文分两个小包发出，第二个包要等客户端的延迟 ACK，每个请求白白多出 100–200 ms
     * （qccio 实测：同一连接上请求 456 ms → 267 ms，跨太平洋 ping 约 310 ms）。
     * 启动参数里已有 -Dsun.net.httpserver.nodelay=… 时以启动参数为准。
     */
    public static void enableNoDelay() {
        if (System.getProperty("sun.net.httpserver.nodelay") == null) System.setProperty("sun.net.httpserver.nodelay", "true");
    }

    /** ML-KEM-1024 启动自检（对照 kyber-py 向量 + 往返）：null = 通过。未通过时 hello 一律拒绝。 */
    public static String selfCheck() { return MlKem1024.startupCheck(); }

    // ═══ 会话 ═════════════════════════════════════════════════════

    static final class Session {
        final long no;
        final String sidHex;
        final byte[] sid, th;
        final QsslCrypto.Keys keys;
        final long created;
        long lastUsed, records, peerChecked;
        boolean finished;
        volatile String peer;             // 双向认证后的客户端地址
        long highest = -1, bitmap;        // 重放窗口：已见最大 seq 与其下 64 个的位图

        Session(long no, byte[] sid, byte[] th, QsslCrypto.Keys keys, long now) {
            this.no = no; this.sid = sid; this.sidHex = Sha3.toHex(sid); this.th = th; this.keys = keys;
            this.created = now; this.lastUsed = now;
        }

        String expired(long now, Policy p) {
            if (!finished && now - created > HANDSHAKE_TIMEOUT_MS) return "握手未在 30 秒内完成";
            if (now - lastUsed > p.idleMs()) return "空闲超过 " + p.idleMs() / 60_000 + " 分钟";
            if (now - created > p.maxAgeMs()) return "会话已满 " + p.maxAgeMs() / 3_600_000 + " 小时";
            return null;
        }

        /** seq 是否可接受（未用过，且不低于窗口下沿）。 */
        boolean fresh(long seq) {
            if (seq > highest) return true;
            long d = highest - seq;
            return d < QsslCrypto.REPLAY_WINDOW && (bitmap & (1L << d)) == 0;
        }

        void mark(long seq) {
            if (seq > highest) {
                long shift = seq - highest;
                bitmap = shift >= 64 ? 0 : bitmap << shift;
                bitmap |= 1;
                highest = seq;
            } else {
                bitmap |= 1L << (highest - seq);
            }
        }
    }

    // ═══ ClientHello → ServerHello ═════════════════════════════════

    public Reply hello(byte[] body, String client) {
        long t0 = System.nanoTime(), no = handshakes.incrementAndGet();

        // ① 解析 ClientHello
        String v, suite, id, idType;
        byte[] cr, ek;
        try {
            if (body.length > MAX_HELLO) throw new IllegalArgumentException("ClientHello 过大");
            Map<String, Object> j = StrictJson.parseObject(body);
            StrictJson.rejectUnknown(j, HELLO_FIELDS, "ClientHello");
            v = StrictJson.str(j, "v");
            suite = StrictJson.str(j, "suite");
            id = StrictJson.str(j, "id");
            idType = StrictJson.str(j, "idType");
            cr = QsslCrypto.unb64(StrictJson.str(j, "cr"));
            ek = QsslCrypto.unb64(StrictJson.str(j, "ek"));
        } catch (Exception e) {
            say("握手 #" + no + " 来自 " + client + "：ClientHello 格式错误 " + e.getMessage());
            return error(5, "ClientHello 格式错误：" + e.getMessage());
        }
        verbose("");
        verbose("┏━━ QCC-SSL 握手 #" + no + "  来自 " + client + " ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
        verbose("┃ ① 收到 ClientHello  v=" + v + "  suite=" + suite);
        verbose("┃     请求身份 id=" + id + "（idType=" + idType + "）");
        verbose("┃     客户端随机数 cr = " + QsslCrypto.head(cr) + "（" + cr.length + " B）");
        verbose("┃     客户端临时公钥 ek = " + ek.length + " B，指纹 " + QsslCrypto.fp(ek));
        verbose("┃     · ek 是客户端为这一次握手临时生成的 ML-KEM-1024 公钥，对应的私钥 dk 只在客户端内存里，用完即弃。");
        verbose("┃       所以即使将来服务器私钥泄露，也解不开今天录下的流量（前向安全）。");

        if (!QsslCrypto.MAGIC.equals(v)) return fail(no, 1, "不支持的版本 " + v);
        if (!QsslCrypto.SUITE.equals(suite)) return fail(no, 2, "不支持的套件 " + suite);
        if (cr.length != QsslCrypto.RANDOM_LEN) return fail(no, 5, "cr 必须是 32 字节");
        if (ek.length != MlKem1024.EK_LEN) return fail(no, 5, "ek 必须是 " + MlKem1024.EK_LEN + " 字节");
        String kem = selfCheck();
        if (kem != null) return fail(no, 2, "服务器 ML-KEM-1024 自检未通过：" + kem);

        // ② 身份
        Identity me;
        try {
            me = identity.resolve(id, idType);
        } catch (QsslError e) {
            return fail(no, e.code, e.getMessage());
        }
        if (me == null) return fail(no, 3, "不认识的身份 " + id + "（" + idType + "）");
        verbose("┃ ② 身份核对：" + idType + " " + id + " → 签名地址 " + me.addr() + " → 通过");
        verbose("┃     · 客户端事先已从链上查到这个身份对应的地址（node：tag 所有者发布的 qcc-name-nodes 名单）。");

        sweep();
        if (sessions.size() >= MAX_SESSIONS) return error(5, "会话过多，稍后重试");

        // ③ ML-KEM 封装
        long t1 = System.nanoTime();
        MlKem1024.Encapsulated enc;
        try {
            enc = MlKem1024.encapsulate(ek);
        } catch (IllegalArgumentException e) {
            return fail(no, 5, "ek 不是合法的 ML-KEM-1024 公钥");
        }
        long t2 = System.nanoTime();
        verbose("┃ ③ ML-KEM-1024 封装（" + ms(t1, t2) + "）：用 ek 封装出");
        verbose("┃     密文 ct = " + enc.ct().length + " B（公开发给客户端），共享密钥 ss = " + enc.ss().length + " B，指纹 " + QsslCrypto.fp(enc.ss()));
        verbose("┃     · ss 从不上网。只有持有 dk 的客户端才能从 ct 解出同一个 ss —— 这一步就是\"协商密钥\"。");

        // ④ 随机数、会话号
        byte[] sr = random(QsslCrypto.RANDOM_LEN), sid = random(QsslCrypto.SID_LEN);
        verbose("┃ ④ 服务器随机数 sr = " + QsslCrypto.head(sr) + "，会话号 sid = " + Sha3.toHex(sid));

        // ⑤ transcript
        String ref = me.ref() == null ? "" : me.ref();
        byte[] th = QsslCrypto.transcript(new QsslCrypto.Hello(v, suite, cr, id, idType, ek, sr, sid, enc.ct(), me.addr(),
                me.publicKey(), false, ref));
        verbose("┃ ⑤ 握手记录哈希 TH = SHA3-256(cr, ek, sr, sid, ct, 地址, 公钥, ref …) = " + Sha3.toHex(th));
        verbose("┃     · 双方各自用自己发出 / 收到的原始字节计算 TH；中间人改动任何一个字段，两边的 TH 就不同。");

        // ⑥ 签名
        long t3 = System.nanoTime();
        byte[] sig = me.signer().apply(QsslCrypto.sigInput(th));
        long t4 = System.nanoTime();
        verbose("┃ ⑥ 私钥签名（ML-DSA-87，" + ms(t3, t4) + "）：sig = Sign(\"QSSL1 server signature\" ‖ TH)，" + sig.length + " B");
        verbose("┃     · 这是\"证书\"的替代：签名证明\"我持有 " + me.addr() + " 的私钥\"，并且绑定了本次的 ek 与 ct，");
        verbose("┃       中间人无法把它挪用到别的握手里。公钥随 ServerHello 发送（0 资产地址在链上没有公钥）。");

        // ⑦ 密钥派生
        QsslCrypto.Keys keys = QsslCrypto.derive(enc.ss(), th);
        Arrays.fill(enc.ss(), (byte) 0);
        verbose("┃ ⑦ 密钥派生：prk = HKDF-Extract(salt=TH, ikm=ss)，再 HKDF-Expand 出 5 把密钥（日志只显示指纹）");
        verbose("┃     c2sKey " + QsslCrypto.fp(keys.c2sKey()) + "  c2sIv " + QsslCrypto.fp(keys.c2sIv()) + "   （客户端 → 服务器 加密）");
        verbose("┃     s2cKey " + QsslCrypto.fp(keys.s2cKey()) + "  s2cIv " + QsslCrypto.fp(keys.s2cIv()) + "   （服务器 → 客户端 加密）");
        verbose("┃     finKey " + QsslCrypto.fp(keys.finKey()) + "                       （校验客户端 Finished）");
        verbose("┃     · ss 与 prk 派生后立即擦除。两个方向用不同的密钥，互相不能重放。");

        Session s = new Session(no, sid, th, keys, System.currentTimeMillis());
        sessions.put(s.sidHex, s);

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sr", QsslCrypto.b64(sr));
        m.put("sid", QsslCrypto.b64(sid));
        m.put("ct", QsslCrypto.b64(enc.ct()));
        m.put("addr", me.addr());
        m.put("pk", QsslCrypto.b64(me.publicKey()));
        m.put("public", false);
        m.put("ref", ref);
        m.put("sig", QsslCrypto.b64(sig));
        byte[] out = Json.write(m).getBytes(StandardCharsets.UTF_8);
        verbose("┃ ⑧ 发送 ServerHello（" + out.length + " B，用时 " + ms(t0, System.nanoTime()) + "），等待客户端的 Finished（30 秒内）");
        verbose("┗━━ 此时服务器还不知道对方是否真的解出了 ss —— 要等第一个记录里的 cf 来证明");
        brief("握手 #" + no + " " + client + " → sid " + s.sidHex.substring(0, 12) + "… 待确认（" + ms(t0, System.nanoTime()) + "）");
        return new Reply(200, "application/json; charset=utf-8", out);
    }

    // ═══ 记录 ═════════════════════════════════════════════════════

    public Reply record(byte[] body, String client, InnerHandler inner) {
        QsslCrypto.Record r;
        try {
            if (body.length > MAX_WIRE) throw new IllegalArgumentException("记录过大");
            r = QsslCrypto.parse(body);
        } catch (Exception e) {
            return error(5, "记录格式错误：" + e.getMessage());
        }
        String sidHex = Sha3.toHex(r.sid());
        Session s = sessions.get(sidHex);
        if (s == null) {
            say("记录 sid " + sidHex.substring(0, 12) + "… 未知会话（可能已过期或服务器重启）→ 客户端需重新握手");
            return error(7, "未知会话，请重新握手");
        }
        long now = System.currentTimeMillis();
        byte[] plain;
        boolean first;
        synchronized (s) {
            String exp = s.expired(now, policy);
            if (exp != null) {
                sessions.remove(sidHex);
                say("会话 #" + s.no + " " + exp + " → 已丢弃");
                return error(8, "会话已过期（" + exp + "），请重新握手");
            }
            first = !s.finished;
            if (first) {
                verbose("");
                verbose("┏━━ 会话 #" + s.no + "  第一个记录 seq=" + r.seq() + " flags=" + r.flags() + (r.flags() == 1 ? "（含 ClientFinished）" : ""));
                if (r.seq() != 0 || r.flags() != QsslCrypto.FLAG_FINISHED) {
                    sessions.remove(sidHex);
                    say("┗━━ ✗ 会话 #" + s.no + " 第一个记录必须是 seq 0 且携带 ClientFinished → 丢弃会话");
                    return error(6, "第一个记录必须是 seq 0 且携带 ClientFinished");
                }
                byte[] expect = QsslCrypto.clientFinished(s.keys.finKey(), s.th);
                verbose("┃ ⑨ 校验 ClientFinished：期望 cf = HMAC-SHA3-256(finKey, \"QSSL1 client finished\" ‖ TH) = " + QsslCrypto.head(expect));
                verbose("┃     收到 cf = " + QsslCrypto.head(r.cf()));
                if (!QsslCrypto.equal(expect, r.cf())) {
                    sessions.remove(sidHex);
                    say("┗━━ ✗ 会话 #" + s.no + " cf 不一致：客户端没有算出同一个 finKey（没有正确解封 ct，或握手被篡改）→ 丢弃会话");
                    return error(6, "ClientFinished 校验失败");
                }
                verbose("┃     ✓ 一致 —— 客户端确实解出了同一个 ss、看到了同一个 TH。握手完成，双方共享 4 把记录密钥。");
            } else if (r.flags() != 0) {
                return error(5, "只有 seq 0 可以携带 ClientFinished");
            }
            if (!s.fresh(r.seq())) {
                say("会话 #" + s.no + " seq=" + r.seq() + " 重放或超出窗口（已见最大 " + s.highest + "）→ 拒绝");
                return error(9, "重放或超出窗口的 seq");
            }
            plain = QsslCrypto.open(s.keys.c2sKey(), s.keys.c2sIv(), QsslCrypto.DIR_C2S, r);
            if (plain == null) {
                if (first) sessions.remove(sidHex);
                say((first ? "┗━━ " : "") + "✗ 会话 #" + s.no + " seq=" + r.seq() + " AES-GCM 认证失败（密文被改动或密钥不符）");
                return error(10, "解密失败");
            }
            s.mark(r.seq());
            s.lastUsed = now;
            s.records++;
            if (first) {
                s.finished = true;
                Arrays.fill(s.keys.finKey(), (byte) 0);
            }
        }

        String revoked = recheck(s, now);
        if (revoked != null) {
            sessions.remove(sidHex);
            say("会话 #" + s.no + " 客户端 " + revoked + " 已不被接受（不在名单里）→ 丢弃会话");
            return error(4, "客户端身份 " + revoked + " 已不被接受");
        }
        InnerHttp.Response res = dispatch(plain, s, r.seq(), first, inner);
        byte[] wire = QsslCrypto.seal(s.keys.s2cKey(), s.keys.s2cIv(), r.sid(), QsslCrypto.DIR_S2C, r.seq(), 0, new byte[0],
                InnerHttp.serialize(res));
        if (first) {
            verbose("┃ ⑫ 响应加密：s2cKey，nonce = s2cIv XOR seq，AAD 方向=1(s2c)，同一 seq=" + r.seq() + "，记录 " + wire.length + " B");
            verbose("┗━━ 会话 #" + s.no + " 已建立（sid " + s.sidHex.substring(0, 12) + "…），之后每个请求都是一个 seq 递增的加密记录");
        } else {
            verbose("[qssl] 会话 #" + s.no + " seq=" + r.seq() + " 响应 " + res.status() + "，s2c 记录 " + wire.length + " B");
        }
        return new Reply(200, "application/octet-stream", wire);
    }

    private InnerHttp.Response dispatch(byte[] plain, Session s, long seq, boolean first, InnerHandler inner) {
        InnerHttp.Request req;
        try {
            req = InnerHttp.parse(plain);
        } catch (IllegalArgumentException e) {
            say("会话 #" + s.no + " seq=" + seq + " 内层 HTTP 报文无效：" + e.getMessage());
            return InnerHttp.error(400, "{\"error\":\"bad inner request\"}");
        }
        if (first) {
            verbose("┃ ⑩ 解密 c2s 记录（AES-256-GCM，c2sKey，nonce = c2sIv XOR seq，AAD 含 sid/方向/seq/flags）");
            verbose("┃     明文 " + plain.length + " B = 内层 HTTP 请求：" + req.method() + " " + req.target());
        } else {
            verbose("[qssl] 会话 #" + s.no + " seq=" + seq + " 解密 " + plain.length + " B → " + req.method() + " " + req.target());
        }
        InnerHttp.Response res;
        if (req.path().equals(CLIENT_AUTH_PATH) && req.method().equals("POST")) {
            return clientAuth(req, s, seq);
        } else if (req.path().equals(PING_PATH)) {
            return InnerHttp.error(200, "{\"ok\":true}");
        } else if (req.path().startsWith("/v1/qssl")) {
            res = null;
        } else {
            PEER.set(s.peer);
            try {
                res = inner.handle(req);
            } catch (Exception e) {
                say("会话 #" + s.no + " seq=" + seq + " 内层处理异常：" + e);
                return InnerHttp.error(500, "{\"error\":\"inner handler failed\"}");
            } finally {
                PEER.remove();
            }
        }
        if (res == null) {
            say("会话 #" + s.no + " seq=" + seq + " 内层路径 " + req.path() + " 不对 QCC-SSL 开放 → 404");
            return InnerHttp.error(404, "{\"error\":\"path not available over QCC-SSL\"}");
        }
        if (first) verbose("┃ ⑪ 交给应用原有的 " + req.path() + " 处理器 → HTTP " + res.status() + "，" + res.body().length + " B");
        brief("会话 #" + s.no + " seq=" + seq + " " + req.method() + " " + req.path() + " → " + res.status());
        return res;
    }

    /** 已认证会话按策略重新问 ClientVerifier：仍被接受 = null，否则返回该地址。记录已解密成功之后才调用（防止伪造记录踢掉会话）。 */
    private String recheck(Session s, long now) {
        String addr = s.peer;
        Policy p = policy;
        if (addr == null || p.recheckMs() < 0) return null;
        synchronized (s) {
            if (p.recheckMs() > 0 && now - s.peerChecked < p.recheckMs()) return null;
            s.peerChecked = now;
        }
        ClientVerifier v = clients;
        boolean ok;
        try { ok = v != null && v.allowed(addr); } catch (Exception e) { ok = false; }
        return ok ? null : addr;
    }

    /** 双向认证：客户端证明持有 addr 的私钥，且应用接受这个地址 → 会话绑定 addr。 */
    private InnerHttp.Response clientAuth(InnerHttp.Request req, Session s, long seq) {
        ClientVerifier v = clients;
        if (v == null) return InnerHttp.error(404, "{\"error\":\"client auth not offered\"}");
        String addr;
        try {
            Map<String, Object> j = StrictJson.parseObject(req.body());
            StrictJson.rejectUnknown(j, Set.of("addr", "pk", "sig"), "client-auth");
            addr = StrictJson.str(j, "addr");
            byte[] pk = QsslCrypto.unb64(StrictJson.str(j, "pk")), sig = QsslCrypto.unb64(StrictJson.str(j, "sig"));
            if (!qcc.auth.crypto.QccAddress.derive(pk).equals(addr)) {
                say("会话 #" + s.no + " 客户端认证：公钥推导地址 ≠ " + addr + " → 拒绝");
                return InnerHttp.error(403, "{\"error\":\"pk does not match addr\"}");
            }
            if (!qcc.auth.crypto.MlDsa87.verifyBytes(pk, QsslCrypto.clientAuthInput(s.th, addr), sig)) {
                say("会话 #" + s.no + " 客户端认证：" + addr + " 签名验证失败 → 拒绝");
                return InnerHttp.error(403, "{\"error\":\"bad signature\"}");
            }
        } catch (Exception e) {
            return InnerHttp.error(400, "{\"error\":\"bad client-auth\"}");
        }
        String cur = s.peer;
        if (cur != null && !cur.equals(addr)) return InnerHttp.error(409, "{\"error\":\"session already bound to another address\"}");
        boolean ok;
        try { ok = v.allowed(addr); } catch (Exception e) { ok = false; }
        if (!ok) {
            say("会话 #" + s.no + " 客户端认证：" + addr + " 已证明私钥，但应用不接受（不在名单里）→ 403");
            return InnerHttp.error(403, "{\"error\":\"identityNotAuthorised\"}");
        }
        s.peer = addr;
        synchronized (s) { s.peerChecked = System.currentTimeMillis(); }
        verbose("[qssl] 会话 #" + s.no + " seq=" + seq + " 客户端认证通过：" + addr + "（签名绑定 TH，本会话之后的请求都带这个身份）");
        brief("会话 #" + s.no + " 客户端认证 " + addr);
        return InnerHttp.error(200, "{\"ok\":true,\"addr\":\"" + addr + "\"}");
    }

    // ═══ com.sun.net.httpserver 适配 ═══════════════════════════════

    /** POST /v1/qssl/hello 的处理器。 */
    public HttpHandler helloHandler() {
        return ex -> {
            if (!post(ex)) return;
            send(ex, hello(read(ex, MAX_HELLO), ip(ex)));
        };
    }

    /**
     * POST /v1/qssl/rec 的处理器。
     * @param routes 内层路径 → 应用原有处理器；null = 不开放（404）。处理器看到的远端地址是真实客户端（限流照常）。
     */
    public HttpHandler recordHandler(Function<String, HttpHandler> routes) {
        return ex -> {
            if (!post(ex)) return;
            InetSocketAddress remote = ex.getRemoteAddress(), local = ex.getLocalAddress();
            send(ex, record(read(ex, MAX_WIRE), ip(ex), req -> {
                HttpHandler h = routes.apply(req.path());
                if (h == null) return null;
                InnerHttp.Exchange in = new InnerHttp.Exchange(req, remote, local);
                String p = peer();
                if (p != null) in.setAttribute(PEER_ATTR, p);
                h.handle(in);
                return in.response();
            }));
        };
    }

    private static boolean post(HttpExchange ex) throws java.io.IOException {
        if ("POST".equals(ex.getRequestMethod())) return true;
        send(ex, error(5, "需要 POST"));
        return false;
    }

    private static String ip(HttpExchange ex) { return ex.getRemoteAddress().getAddress().getHostAddress(); }

    private static void send(HttpExchange ex, Reply r) throws java.io.IOException {
        ex.getResponseHeaders().set("Content-Type", r.contentType());
        ex.sendResponseHeaders(r.status(), r.body().length == 0 ? -1 : r.body().length);
        if (r.body().length > 0) try (OutputStream os = ex.getResponseBody()) { os.write(r.body()); }
        ex.close();
    }

    private static byte[] read(HttpExchange ex, int max) throws java.io.IOException {
        try (InputStream in = ex.getRequestBody()) {
            byte[] b = in.readNBytes(max + 1);
            return b.length > max ? new byte[max + 1] : b;      // 超长交给 hello / record 按格式错误拒绝
        }
    }

    // ═══ 工具 ═════════════════════════════════════════════════════

    private void sweep() {
        long now = System.currentTimeMillis();
        if (now - lastSweep < 10_000) return;
        lastSweep = now;
        Policy p = policy;
        sessions.values().removeIf(s -> { synchronized (s) { return s.expired(now, p) != null; } });
    }

    private Reply fail(long no, int code, String msg) {
        say("┗━━ ✗ 握手 #" + no + " 拒绝：" + msg + "（错误 " + code + " " + NAMES[code] + "）");
        return error(code, msg);
    }

    public static final String[] NAMES = {"", "unsupportedVersion", "unsupportedSuite", "unknownIdentity", "identityNotAuthorised",
            "badMessage", "badFinished", "unknownSession", "sessionExpired", "replayOrOutOfOrder", "decryptFailed"};

    static int httpStatus(int code) {
        return switch (code) {
            case 3, 7 -> 404;
            case 4, 6 -> 403;
            case 8 -> 410;
            case 9 -> 409;
            default -> 400;
        };
    }

    static Reply error(int code, String msg) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("error", code);
        m.put("name", NAMES[code]);
        m.put("message", msg);
        return new Reply(httpStatus(code), "application/json; charset=utf-8", Json.write(m).getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] random(int n) { byte[] b = new byte[n]; RND.nextBytes(b); return b; }

    private static String ms(long a, long b) { return String.format("%.1f ms", (b - a) / 1e6); }

    private void verbose(String s) {
        if (log == LogLevel.VERBOSE) System.out.println(s.isEmpty() ? "" : s.startsWith("[qssl]") ? s : "[qssl] " + s);
    }

    private void brief(String s) { if (log == LogLevel.BRIEF) System.out.println("[qssl] " + s); }

    /** 拒绝与异常：任何级别都打印。 */
    private void say(String s) { System.out.println(s.startsWith("[qssl]") ? s : "[qssl] " + s); }
}
