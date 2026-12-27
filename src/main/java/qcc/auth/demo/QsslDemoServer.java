package qcc.auth.demo;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import qcc.auth.crypto.MlDsa87;
import qcc.auth.crypto.QccAddress;
import qcc.auth.crypto.Sha3;
import qcc.auth.json.Json;
import qcc.auth.ssl.QsslServer;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;

/**
 * 本机 QCC-SSL 演示服务器：不连链、不动任何节点，只用来学习 / 调试握手（客户端用 qccssl 的演示模式）。
 *   ./gradlew qsslDemo        或   java -cp qccauth.jar qcc.auth.demo.QsslDemoServer [端口=9188] [密钥文件]
 * 密钥文件：去掉 # 注释后第 1 行公钥 hex、第 2 行私钥 hex（默认 testdata/qssl-test-key.txt 是公开的测试密钥，切勿用于真实服务）。
 * 内层可访问：GET /v1/status、POST /v1/echo。
 */
public final class QsslDemoServer {

    public static void main(String[] a) throws Exception {
        QsslServer.enableNoDelay();
        int port = a.length > 0 ? Integer.parseInt(a[0]) : 9188;
        Path keyFile = Path.of(a.length > 1 ? a[1] : "testdata/qssl-test-key.txt");
        List<String> kl = Files.readAllLines(keyFile).stream().filter(l -> !l.isBlank() && !l.startsWith("#")).toList();
        byte[] pk = Sha3.fromHex(kl.get(0).strip()), sk = Sha3.fromHex(kl.get(1).strip());
        String nodeId = QccAddress.derive(pk);
        String kem = QsslServer.selfCheck();
        if (kem != null) { System.err.println("ML-KEM-1024 自检失败：" + kem); System.exit(1); }

        Map<String, HttpHandler> routes = Map.of(
                "/v1/status", ex -> reply(ex, "{\"demo\":true,\"nodeId\":\"" + nodeId + "\",\"time\":" + System.currentTimeMillis() + "}"),
                "/v1/echo", ex -> reply(ex, "{\"echo\":" + Json.write(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)) + "}"));
        QsslServer.Identity me = new QsslServer.Identity(nodeId, pk, m -> MlDsa87.signRaw(sk, m), "");
        QsslServer q = new QsslServer(QsslServer.node(() -> me), QsslServer.LogLevel.VERBOSE);

        HttpServer hs = HttpServer.create(new InetSocketAddress(port), 64);
        hs.createContext("/v1/qssl/hello", q.helloHandler());
        hs.createContext("/v1/qssl/rec", q.recordHandler(routes::get));
        hs.setExecutor(Executors.newFixedThreadPool(4));
        hs.start();
        System.out.println("QCC-SSL 演示服务器 http://127.0.0.1:" + port + "  nodeId " + nodeId);
        System.out.println("  ML-DSA-87 " + MlDsa87.source() + "  ML-KEM-1024 自检通过");
        System.out.println("  ⚠ 测试密钥、未上链：客户端须用演示模式（跳过链上名单核对）");
    }

    private static void reply(com.sun.net.httpserver.HttpExchange ex, String json) throws java.io.IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(200, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
        ex.close();
    }
}
