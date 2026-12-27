package qcc.auth.ssl;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpHandler;
import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.MlKem1024;
import qcc.auth.crypto.QccAddress;
import qcc.auth.crypto.Sha3;
import qcc.auth.json.StrictJson;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * QCC-SSL 自测：
 *   1. 对照独立 Python 实现的向量（testdata/qssl-vectors.json）：HKDF、TH、5 把密钥、cf、记录逐字节一致，ML-KEM 解封、ML-DSA 验签
 *   2. 进程内完整握手（本测试扮演客户端）+ 加密请求 + 各种攻击 / 错误场景
 * 需在工程根目录运行：./gradlew qsslTest
 */
public final class QsslSelfTest {

    /** 极简断言器：打印每一项，累计失败数。 */
    static final class Check {
        int failed;
        void ck(boolean cond, String msg) { if (!cond) failed++; System.out.println((cond ? "  OK   " : "  FAIL ") + msg); }
        int failed() { return failed; }
    }

    public static int run(String[] a) throws Exception {
        Check c = new Check();
        System.out.println("ML-DSA-87：" + MlDsa87.source() + "   ML-KEM-1024：" + MlKem1024.source());
        c.ck(MlKem1024.startupCheck() == null, "ML-KEM-1024 启动自检（kyber-py 向量解封 + 往返）");
        Map<String, Object> v = StrictJson.parseObject(Files.readAllBytes(Path.of("testdata/qssl-vectors.json")));
        Map<String, Object> ch = StrictJson.obj(v, "clientHello"), sh = StrictJson.obj(v, "serverHello");
        Map<String, Object> kv = StrictJson.obj(v, "keys"), kem = StrictJson.obj(v, "kem"), hk = StrictJson.obj(v, "hkdf");

        // ── 1. 向量 ──
        byte[] prk = QsslCrypto.extract(Sha3.fromHex(StrictJson.str(hk, "salt")), Sha3.fromHex(StrictJson.str(hk, "ikm")));
        c.ck(Sha3.toHex(prk).equals(StrictJson.str(hk, "prk"))
                && Sha3.toHex(QsslCrypto.expand(prk, Sha3.fromHex(StrictJson.str(hk, "info")), 42)).equals(StrictJson.str(hk, "okm42")),
                "HKDF-SHA3-256（RFC 5869 结构，42 字节跨块输出）与 Python 一致");

        byte[] ek = b(ch, "ek"), ct = b(sh, "ct"), pk = b(sh, "pk"), sig = b(sh, "sig");
        byte[] ss = MlKem1024.decapsulate(Sha3.fromHex(StrictJson.str(kem, "dk")), ct);
        c.ck(Sha3.toHex(ss).equals(StrictJson.str(kem, "ss")), "ML-KEM-1024 解封 kyber-py 的密文，ss 一致（" + MlKem1024.source() + "）");

        QsslCrypto.Hello h = new QsslCrypto.Hello(StrictJson.str(ch, "v"), StrictJson.str(ch, "suite"), b(ch, "cr"),
                StrictJson.str(ch, "id"), StrictJson.str(ch, "idType"), ek, b(sh, "sr"), b(sh, "sid"), ct,
                StrictJson.str(sh, "addr"), pk, StrictJson.bool(sh, "public"), StrictJson.str(sh, "ref"));
        byte[] th = QsslCrypto.transcript(h);
        c.ck(Sha3.toHex(th).equals(StrictJson.str(v, "TH")), "transcript 哈希 TH 一致");
        c.ck(QccAddress.derive(pk).equals(h.addr()), "公钥推导 QCC 地址 = addr");
        c.ck(MlDsa87.verifyBytes(pk, QsslCrypto.sigInput(th), sig), "ML-DSA-87 验签 dilithium-py 对 sigInput 的签名（二进制消息）");
        byte[] th2 = th.clone();
        th2[0] ^= 1;
        c.ck(!MlDsa87.verifyBytes(pk, QsslCrypto.sigInput(th2), sig), "TH 改 1 位 → 验签失败");

        QsslCrypto.Keys k = QsslCrypto.derive(ss, th);
        c.ck(Sha3.toHex(k.c2sKey()).equals(StrictJson.str(kv, "c2sKey")) && Sha3.toHex(k.c2sIv()).equals(StrictJson.str(kv, "c2sIv"))
                && Sha3.toHex(k.s2cKey()).equals(StrictJson.str(kv, "s2cKey")) && Sha3.toHex(k.s2cIv()).equals(StrictJson.str(kv, "s2cIv"))
                && Sha3.toHex(k.finKey()).equals(StrictJson.str(kv, "finKey")), "5 把会话密钥一致");
        byte[] cf = QsslCrypto.clientFinished(k.finKey(), th);
        c.ck(Sha3.toHex(cf).equals(StrictJson.str(v, "cf")), "ClientFinished cf 一致");

        List<Object> recs = StrictJson.arr(v, "records");
        boolean recOk = true;
        for (Object o : recs) {
            @SuppressWarnings("unchecked") Map<String, Object> r = (Map<String, Object>) o;
            int dir = (int) StrictJson.num(r, "dir"), flags = (int) StrictJson.num(r, "flags");
            long seq = StrictJson.num(r, "seq");
            byte[] plain = StrictJson.str(r, "plain").getBytes(StandardCharsets.UTF_8);
            byte[] key = dir == 0 ? k.c2sKey() : k.s2cKey(), iv = dir == 0 ? k.c2sIv() : k.s2cIv();
            byte[] wire = QsslCrypto.seal(key, iv, h.sid(), dir, seq, flags, (flags & 1) != 0 ? cf : new byte[0], plain);
            recOk &= Sha3.toHex(wire).equals(StrictJson.str(r, "wire"));
            recOk &= Arrays.equals(QsslCrypto.open(key, iv, dir, QsslCrypto.parse(wire)), plain);
        }
        c.ck(recOk, "3 个记录（c2s seq0 含 cf / s2c seq0 / c2s seq1）逐字节一致并可解密");

        // ── 2. 进程内握手 ──
        byte[] sk = Sha3.fromHex(StrictJson.str(v, "serverSk"));
        String nodeId = QccAddress.derive(pk), ref = StrictJson.str(sh, "ref");
        QsslServer.Identity me = new QsslServer.Identity(nodeId, pk, m -> MlDsa87.signRaw(sk, m), ref);
        Map<String, HttpHandler> routes = new HashMap<>();
        routes.put("/v1/status", ex -> {
            byte[] body = ("{\"ok\":true,\"method\":\"" + ex.getRequestMethod() + "\",\"bodyLen\":" + ex.getRequestBody().readAllBytes().length
                    + ",\"from\":\"" + ex.getRemoteAddress().getAddress().getHostAddress() + "\"}").getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(body); }
            ex.close();
        });
        QsslServer srv = new QsslServer(QsslServer.node(() -> me), QsslServer.LogLevel.VERBOSE);

        System.out.println("  ── 以下是一次完整握手的服务端日志（verbose）──");
        Client cl = new Client(srv, routes, ek, Sha3.fromHex(StrictJson.str(kem, "dk")));
        String err = cl.handshake(nodeId, "node");
        c.ck(err == null, "握手：ServerHello 验签通过、地址 = nodeId、ref = nodesTx" + (err == null ? "" : "：" + err));
        InnerHttp.Response r0 = cl.request(0, 1, "GET /v1/status HTTP/1.1\r\n\r\n");
        c.ck(r0 != null && r0.status() == 200 && new String(r0.body(), StandardCharsets.UTF_8).contains("\"from\":\"203.0.113.7\""),
                "seq 0（含 cf）→ 内层 GET /v1/status 200，处理器看到的是真实客户端 IP");
        srv.setLogLevel(QsslServer.LogLevel.OFF);
        System.out.println("  ── 以下为错误场景（日志只显示拒绝原因）──");
        InnerHttp.Response r1 = cl.request(1, 0, "POST /v1/status HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
        c.ck(r1 != null && r1.status() == 200 && new String(r1.body(), StandardCharsets.UTF_8).contains("\"bodyLen\":5"), "seq 1 POST 带请求体");
        c.ck(cl.rawStatus(1, 0, "GET /v1/status HTTP/1.1\r\n\r\n") == 409, "重放 seq 1 → 409 replayOrOutOfOrder");
        c.ck(cl.request(70, 0, "GET /v1/status HTTP/1.1\r\n\r\n") != null, "乱序：跳到 seq 70 可以（并行请求）");
        c.ck(cl.rawStatus(5, 0, "GET /v1/status HTTP/1.1\r\n\r\n") == 409, "seq 5 低于窗口下沿（70-64）→ 409");
        c.ck(cl.request(69, 0, "GET /v1/status HTTP/1.1\r\n\r\n") != null, "窗口内未用过的 seq 69 → 接受");
        c.ck(cl.rawStatus(71, 1, "GET /v1/status HTTP/1.1\r\n\r\n") == 400, "非 seq 0 带 Finished 标志 → 400 badMessage");
        InnerHttp.Response adm = cl.request(72, 0, "POST /admin/remove?id=x HTTP/1.1\r\n\r\n");
        c.ck(adm != null && adm.status() == 404, "内层访问应用未开放的 /admin/* → 404");
        InnerHttp.Response nest = cl.request(73, 0, "POST /v1/qssl/hello HTTP/1.1\r\n\r\n");
        c.ck(nest != null && nest.status() == 404, "内层再访问 /v1/qssl/* → 404");
        InnerHttp.Response badInner = cl.request(74, 0, "GET /v1/status\r\n\r\n");
        c.ck(badInner != null && badInner.status() == 400, "内层 HTTP 报文格式错误 → 加密的 400（通道不受影响）");
        c.ck(cl.tamperedStatus(75) == 400, "密文被改 1 位 → 400 decryptFailed");
        c.ck(cl.request(75, 0, "GET /v1/status HTTP/1.1\r\n\r\n") != null, "被改的记录不占用 seq，原样重发可以");

        Client c2 = new Client(srv, routes, ek, Sha3.fromHex(StrictJson.str(kem, "dk")));
        c.ck(c2.handshake(nodeId, "node") == null, "第二个会话握手");
        c.ck(c2.rawStatus(1, 0, "GET /v1/status HTTP/1.1\r\n\r\n") == 403, "未发 Finished 先发 seq 1 → 403 badFinished");
        c.ck(c2.rawStatus(0, 1, "GET /v1/status HTTP/1.1\r\n\r\n") == 404, "…且会话已丢弃 → 再发 404 unknownSession");

        Client c3 = new Client(srv, routes, ek, Sha3.fromHex(StrictJson.str(kem, "dk")));
        c3.handshake(nodeId, "node");
        c3.keys.finKey()[0] ^= 1;                                       // 模拟没解出同一个 ss
        c.ck(c3.rawStatus(0, 1, "GET /v1/status HTTP/1.1\r\n\r\n") == 403, "cf 错误 → 403 badFinished");

        Client c4 = new Client(srv, routes, ek, Sha3.fromHex(StrictJson.str(kem, "dk")));
        c.ck(c4.handshakeStatus(nodeId, "node", "QSSL2", QsslCrypto.SUITE) == 400, "版本 QSSL2 → 400 unsupportedVersion");
        c.ck(c4.handshakeStatus(nodeId, "node", QsslCrypto.MAGIC, "X") == 400, "未知套件 → 400 unsupportedSuite");
        c.ck(c4.handshakeStatus("QWasmDyBQzCTdUhj6NLyfAzU6z5sTSdhM1", "node", QsslCrypto.MAGIC, QsslCrypto.SUITE) == 404,
                "请求别的 nodeId → 404 unknownIdentity");
        c.ck(c4.handshakeStatus("alice.qcc", "name", QsslCrypto.MAGIC, QsslCrypto.SUITE) == 404, "idType=name（本服务器不提供）→ 404");
        QsslServer none = new QsslServer(QsslServer.node(() -> null), QsslServer.LogLevel.OFF);
        c.ck(new Client(none, routes, ek, null).handshakeStatus(nodeId, "node", QsslCrypto.MAGIC, QsslCrypto.SUITE) == 404,
                "无节点私钥（backup）→ 404，不提供 QCC-SSL");
        c.ck(cl.rawRecord(new byte[10]) == 400, "过短的记录 → 400");
        return c.failed();
    }

    private static byte[] b(Map<String, Object> m, String k) { return QsslCrypto.unb64(StrictJson.str(m, k)); }

    /** 自测客户端：完整执行客户端一侧的握手与记录（核对方式与 Dart 客户端相同）。 */
    static final class Client {
        final QsslServer srv;
        final Map<String, HttpHandler> routes;
        final byte[] ek, dk;
        byte[] sid, th;
        QsslCrypto.Keys keys;

        Client(QsslServer srv, Map<String, HttpHandler> routes, byte[] ek, byte[] dk) {
            this.srv = srv; this.routes = routes; this.ek = ek; this.dk = dk;
        }

        static final InetSocketAddress REMOTE = new InetSocketAddress("203.0.113.7", 50000), LOCAL = new InetSocketAddress("127.0.0.1", 9180);

        /** 与 QsslServer.recordHandler 相同的路由方式：路径 → 原处理器，进程内执行。 */
        QsslServer.InnerHandler inner() {
            return req -> {
                HttpHandler h = routes.get(req.path());
                if (h == null) return null;
                InnerHttp.Exchange ex = new InnerHttp.Exchange(req, REMOTE, LOCAL);
                h.handle(ex);
                return ex.response();
            };
        }

        String hello(String id, String idType, String ver, String suite) {
            return "{\"v\":\"" + ver + "\",\"suite\":\"" + suite + "\",\"cr\":\"" + QsslCrypto.b64(cr) + "\",\"id\":\"" + id
                    + "\",\"idType\":\"" + idType + "\",\"ek\":\"" + QsslCrypto.b64(ek) + "\"}";
        }

        final byte[] cr = new byte[32];
        { new java.security.SecureRandom().nextBytes(cr); }

        int handshakeStatus(String id, String idType, String ver, String suite) throws Exception {
            return srv.hello(hello(id, idType, ver, suite).getBytes(StandardCharsets.UTF_8), "203.0.113.7").status();
        }

        String handshake(String id, String idType) throws Exception {
            QsslServer.Reply r = srv.hello(hello(id, idType, QsslCrypto.MAGIC, QsslCrypto.SUITE).getBytes(StandardCharsets.UTF_8), "203.0.113.7");
            if (r.status() != 200) return "HTTP " + r.status() + " " + new String(r.body(), StandardCharsets.UTF_8);
            Map<String, Object> s = StrictJson.parseObject(r.body());
            byte[] pk = b(s, "pk"), ct = b(s, "ct");
            sid = b(s, "sid");
            String addr = StrictJson.str(s, "addr");
            if (!addr.equals(id)) return "addr ≠ 请求的 nodeId";
            if (!QccAddress.derive(pk).equals(addr)) return "公钥推导地址 ≠ addr";
            th = QsslCrypto.transcript(new QsslCrypto.Hello(QsslCrypto.MAGIC, QsslCrypto.SUITE, cr, id, idType, ek,
                    b(s, "sr"), sid, ct, addr, pk, StrictJson.bool(s, "public"), StrictJson.str(s, "ref")));
            if (!MlDsa87.verifyBytes(pk, QsslCrypto.sigInput(th), b(s, "sig"))) return "签名验证失败";
            keys = QsslCrypto.derive(MlKem1024.decapsulate(dk, ct), th);
            return null;
        }

        byte[] wire(long seq, int flags, String inner) {
            byte[] cf = (flags & 1) != 0 ? QsslCrypto.clientFinished(keys.finKey(), th) : new byte[0];
            return QsslCrypto.seal(keys.c2sKey(), keys.c2sIv(), sid, 0, seq, flags, cf, inner.getBytes(StandardCharsets.ISO_8859_1));
        }

        int rawRecord(byte[] w) { return srv.record(w, "203.0.113.7", inner()).status(); }
        int rawStatus(long seq, int flags, String inner) throws Exception { return rawRecord(wire(seq, flags, inner)); }

        int tamperedStatus(long seq) throws Exception {
            byte[] w = wire(seq, 0, "GET /v1/status HTTP/1.1\r\n\r\n");
            w[w.length - 20] ^= 1;
            return rawRecord(w);
        }

        /** 发送记录并解密响应；失败返回 null。 */
        InnerHttp.Response request(long seq, int flags, String inner) throws Exception {
            QsslServer.Reply r = srv.record(wire(seq, flags, inner), "203.0.113.7", inner());
            if (r.status() != 200) return null;
            QsslCrypto.Record rec = QsslCrypto.parse(r.body());
            if (rec.seq() != seq || rec.flags() != 0 || !Arrays.equals(rec.sid(), sid)) return null;
            byte[] plain = QsslCrypto.open(keys.s2cKey(), keys.s2cIv(), 1, rec);
            if (plain == null) return null;
            String text = new String(plain, StandardCharsets.ISO_8859_1);
            int sp = text.indexOf(' '), e = text.indexOf("\r\n\r\n");
            int status = Integer.parseInt(text.substring(sp + 1, sp + 4));
            return new InnerHttp.Response(status, new Headers(), Arrays.copyOfRange(plain, e + 4, plain.length));
        }
    }

    public static void main(String[] a) throws Exception {
        int f = run(a);
        System.out.println(f == 0 ? "\n✓ 全部通过" : "\n✗ 失败 " + f + " 项");
        System.exit(f == 0 ? 0 : 1);
    }
}
