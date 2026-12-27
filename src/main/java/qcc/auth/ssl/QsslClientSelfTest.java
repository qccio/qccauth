package qcc.auth.ssl;

import com.sun.net.httpserver.HttpServer;
import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.MlKem1024;
import qcc.auth.crypto.QccAddress;
import qcc.auth.json.Json;
import qcc.auth.json.StrictJson;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;

/**
 * QsslClient + 双向认证自测（真实 HTTP，本机回环）。
 *   java -cp qccauth.jar qcc.auth.ssl.QsslClientSelfTest
 */
public final class QsslClientSelfTest {

    static int pass, fail;

    static void ck(boolean ok, String name) {
        System.out.println((ok ? "  OK   " : "  FAIL ") + name);
        if (ok) pass++; else fail++;
    }

    public static void main(String[] a) throws Exception {
        System.out.println("ML-DSA-87：" + MlDsa87.source() + "   ML-KEM-1024：" + MlKem1024.source());
        ck(MlKem1024.startupCheck() == null, "ML-KEM-1024 启动自检");
        MlKem1024.ClientKey k = MlKem1024.generate();
        MlKem1024.Encapsulated e = MlKem1024.encapsulate(k.ek());
        ck(java.util.Arrays.equals(k.decapsulate(e.ct()), e.ss()), "客户端一次性密钥：生成 → 对方封装 → 本方解封，ss 一致");

        MlDsa87.Keys srvKey = MlDsa87.generate(), cliKey = MlDsa87.generate(), strangerKey = MlDsa87.generate();
        String srvId = QccAddress.derive(srvKey.pub()), cliId = QccAddress.derive(cliKey.pub()), stranger = QccAddress.derive(strangerKey.pub());
        Set<String> allowed = ConcurrentHashMap.newKeySet();
        allowed.add(cliId);

        AtomicReference<QsslServer> current = new AtomicReference<>();
        QsslServer.Identity me = new QsslServer.Identity(srvId, srvKey.pub(), m -> MlDsa87.sign(srvKey.priv(), m), "nodes-tx-ref");
        current.set(new QsslServer(QsslServer.node(() -> me), QsslServer.LogLevel.OFF).clientVerifier(allowed::contains));

        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 64);
        http.setExecutor(Executors.newFixedThreadPool(8));
        http.createContext("/v1/qssl/hello", ex -> current.get().helloHandler().handle(ex));
        http.createContext("/v1/qssl/rec", ex -> current.get().recordHandler(path -> path.startsWith("/internal/") ? h -> {
            byte[] in = h.getRequestBody().readAllBytes();
            Object peer = h.getAttribute(QsslServer.PEER_ATTR);
            if (path.equals("/internal/secure") && peer == null) {
                h.sendResponseHeaders(403, -1);
                return;
            }
            byte[] out = ("{\"peer\":\"" + (peer == null ? "" : peer) + "\",\"len\":" + in.length + ",\"sum\":" + sum(in) + "}")
                    .getBytes(StandardCharsets.UTF_8);
            h.getResponseHeaders().set("Content-Type", "application/json");
            h.sendResponseHeaders(200, out.length);
            try (OutputStream os = h.getResponseBody()) { os.write(out); }
        } : null).handle(ex));
        http.start();
        String base = "http://127.0.0.1:" + http.getAddress().getPort();

        // 1. 单向（只认证服务端）
        QsslClient anon = new QsslClient(base, srvId, "node");
        InnerHttp.Response r = anon.request("POST", "/internal/echo", "application/octet-stream", "hello".getBytes());
        ck(r.status() == 200 && body(r).contains("\"peer\":\"\"") && body(r).contains("\"len\":5"), "单向：握手 + 加密请求，服务端看到的客户端身份为空");
        ck(srvId.equals(anon.serverAddr()) && "nodes-tx-ref".equals(anon.serverRef()), "客户端核对了服务端地址与 ref");
        ck(anon.request("GET", "/internal/secure", null, null).status() == 403, "未认证会话访问要求身份的路径 → 应用拒绝");

        // 2. 双向
        QsslClient mutual = new QsslClient(base, srvId, "node").clientAuth(cliId, cliKey.pub(), m -> MlDsa87.sign(cliKey.priv(), m));
        r = mutual.request("POST", "/internal/secure", "application/octet-stream", new byte[]{1, 2, 3});
        ck(r.status() == 200 && body(r).contains("\"peer\":\"" + cliId + "\""), "双向：服务端处理器拿到已认证的客户端地址");

        // 3. 不在名单里
        QsslClient out = new QsslClient(base, srvId, "node").clientAuth(stranger, strangerKey.pub(), m -> MlDsa87.sign(strangerKey.priv(), m));
        ck(code(() -> out.request("GET", "/internal/secure", null, null)) == 4, "已证明私钥但不在名单里 → 握手失败（identityNotAuthorised）");

        // 4. 冒充：用别人的地址 + 自己的公钥
        ck(threw(() -> new QsslClient(base, srvId, "node").clientAuth(cliId, strangerKey.pub(), m -> MlDsa87.sign(strangerKey.priv(), m))),
                "客户端配置：公钥推导地址 ≠ 声称的地址 → 直接拒绝");

        // 5. 请求了错误的服务端身份
        ck(code(() -> new QsslClient(base, stranger, "node").request("GET", "/internal/echo", null, null)) == 3, "请求的 nodeId 不是对方 → 404 unknownIdentity");

        // 6. 签名不绑定本会话 TH → 拒绝（手工握手）
        ck(replayRejected(current.get(), srvId, cliId, cliKey), "客户端认证签名绑定 TH：用错误 TH 的签名 → 403");

        // 7. 并发
        ExecutorService pool = Executors.newFixedThreadPool(16);
        List<Future<Integer>> fs = new ArrayList<>();
        for (int i = 0; i < 64; i++) {
            final int n = i;
            fs.add(pool.submit(() -> mutual.request("POST", "/internal/secure", "application/octet-stream", new byte[n]).status()));
        }
        boolean allOk = true;
        for (Future<Integer> f : fs) allOk &= f.get() == 200;
        pool.shutdown();
        ck(allOk, "同一会话 64 个并发请求全部 200（乱序到达在重放窗口内）");

        // 8. 大报文
        byte[] big = new byte[2 * 1024 * 1024];
        new java.util.Random(7).nextBytes(big);
        r = mutual.request("POST", "/internal/secure", "application/octet-stream", big);
        ck(r.status() == 200 && body(r).contains("\"sum\":" + sum(big)), "2 MB 报文往返校验一致");

        // 9. 服务器重启（会话全部丢失）→ 客户端自动重新握手
        current.set(new QsslServer(QsslServer.node(() -> me), QsslServer.LogLevel.OFF).clientVerifier(allowed::contains));
        r = mutual.request("POST", "/internal/secure", "application/octet-stream", new byte[]{9});
        ck(r.status() == 200 && body(r).contains(cliId), "服务器重启后：未知会话 → 自动重新握手并重发，身份照旧");

        // 10. 会话策略：空闲超时（200 ms）→ 客户端自动重新握手
        current.get().policy(new QsslServer.Policy(200, 86_400_000, 0));
        Thread.sleep(400);
        r = mutual.request("POST", "/internal/secure", "application/octet-stream", new byte[]{1});
        ck(r.status() == 200 && body(r).contains(cliId), "自定义空闲超时生效：过期 → 自动重新握手");

        // 11. 名单重查 = 仅握手时（-1）：移出名单后，已建立的会话继续可用
        current.get().policy(QsslServer.Policy.of(30, 24, -1));
        allowed.remove(cliId);
        ck(mutual.request("POST", "/internal/secure", "application/octet-stream", new byte[]{2}).status() == 200,
                "策略 recheck=-1：移出名单后旧会话仍可用（只在握手时查）");

        // 12. 默认策略（每个请求都查）：移出名单后，已建立的会话下一个请求立即被拒
        current.get().policy(null);
        ck(code(() -> mutual.request("GET", "/internal/secure", null, null)) == 4, "默认策略：移出名单后，现有会话下一个请求立即 403");
        ck(code(() -> mutual.request("GET", "/internal/secure", null, null)) == 4, "移出名单后重新握手 → 被拒");
        allowed.add(cliId);
        ck(mutual.request("GET", "/internal/secure", null, null).status() == 200, "重新加入名单 → 恢复");

        http.stop(0);
        System.out.println("\nQsslClientSelfTest: " + pass + " 通过, " + fail + " 失败");
        System.exit(fail == 0 ? 0 : 1);
    }

    /** 手工握手（进程内），用错误 TH 签名做客户端认证。 */
    static boolean replayRejected(QsslServer srv, String srvId, String cliId, MlDsa87.Keys cliKey) {
        MlKem1024.ClientKey k = MlKem1024.generate();
        byte[] cr = new byte[32];
        new java.security.SecureRandom().nextBytes(cr);
        Map<String, Object> ch = new LinkedHashMap<>();
        ch.put("v", QsslCrypto.MAGIC); ch.put("suite", QsslCrypto.SUITE); ch.put("cr", QsslCrypto.b64(cr));
        ch.put("id", srvId); ch.put("idType", "node"); ch.put("ek", QsslCrypto.b64(k.ek()));
        QsslServer.Reply rep = srv.hello(Json.write(ch).getBytes(StandardCharsets.UTF_8), "127.0.0.1");
        Map<String, Object> sh = StrictJson.parseObject(rep.body());
        byte[] sid = QsslCrypto.unb64(StrictJson.str(sh, "sid")), ct = QsslCrypto.unb64(StrictJson.str(sh, "ct"));
        byte[] th = QsslCrypto.transcript(new QsslCrypto.Hello(QsslCrypto.MAGIC, QsslCrypto.SUITE, cr, srvId, "node", k.ek(),
                QsslCrypto.unb64(StrictJson.str(sh, "sr")), sid, ct, StrictJson.str(sh, "addr"),
                QsslCrypto.unb64(StrictJson.str(sh, "pk")), StrictJson.bool(sh, "public"), StrictJson.str(sh, "ref")));
        QsslCrypto.Keys keys = QsslCrypto.derive(k.decapsulate(ct), th);
        byte[] wrongTh = th.clone();
        wrongTh[0] ^= 1;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("addr", cliId);
        m.put("pk", QsslCrypto.b64(cliKey.pub()));
        m.put("sig", QsslCrypto.b64(MlDsa87.sign(cliKey.priv(), QsslCrypto.clientAuthInput(wrongTh, cliId))));
        byte[] inner = InnerHttp.serializeRequest("POST", QsslServer.CLIENT_AUTH_PATH, null, Json.write(m).getBytes(StandardCharsets.UTF_8));
        byte[] wire = QsslCrypto.seal(keys.c2sKey(), keys.c2sIv(), sid, 0, 0, QsslCrypto.FLAG_FINISHED, QsslCrypto.clientFinished(keys.finKey(), th), inner);
        QsslServer.Reply rr = srv.record(wire, "127.0.0.1", req -> null);
        byte[] plain = QsslCrypto.open(keys.s2cKey(), keys.s2cIv(), 1, QsslCrypto.parse(rr.body()));
        return InnerHttp.parseResponse(plain).status() == 403;
    }

    interface Call { Object run() throws Exception; }

    static int code(Call c) {
        try { c.run(); return -1; }
        catch (QsslClient.QsslException e) { return e.code; }
        catch (Exception e) { return -2; }
    }

    static boolean threw(Call c) {
        try { c.run(); return false; } catch (Exception e) { return true; }
    }

    static String body(InnerHttp.Response r) { return new String(r.body(), StandardCharsets.UTF_8); }

    static long sum(byte[] b) { long s = 0; for (byte x : b) s = s * 31 + x; return s; }
}
