package qcc.auth.ssl;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpPrincipal;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 记录明文里的内层 HTTP/1.1 报文（RFC 9112，不带 Host）。
 * 请求在进程内交给应用原有的处理器执行（不走网络、不经回环），响应再序列化回 HTTP/1.1 报文。
 * 只支持 Content-Length 定长报文体（不支持 chunked）。
 */
public final class InnerHttp {

    private InnerHttp() {}

    public record Request(String method, String target, Headers headers, byte[] body) {
        public String path() { int q = target.indexOf('?'); return q < 0 ? target : target.substring(0, q); }
    }

    public record Response(int status, Headers headers, byte[] body) {}

    public static Request parse(byte[] m) {
        int end = indexOf(m, new byte[]{'\r', '\n', '\r', '\n'});
        if (end < 0) throw new IllegalArgumentException("内层请求缺少头部结束标记");
        String head = new String(m, 0, end, StandardCharsets.ISO_8859_1);
        String[] lines = head.split("\r\n", -1);
        String[] rl = lines[0].split(" ", -1);
        if (rl.length != 3 || !rl[2].equals("HTTP/1.1")) throw new IllegalArgumentException("内层请求行格式错误：" + lines[0]);
        if (!rl[0].matches("[A-Z]{3,7}")) throw new IllegalArgumentException("内层请求方法无效");
        if (!rl[1].startsWith("/")) throw new IllegalArgumentException("内层请求目标必须是 /路径");
        Headers h = new Headers();
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c <= 0) throw new IllegalArgumentException("内层请求头格式错误");
            h.add(lines[i].substring(0, c).trim(), lines[i].substring(c + 1).trim());
        }
        if (h.containsKey("Transfer-Encoding")) throw new IllegalArgumentException("内层请求不支持 Transfer-Encoding，请用 Content-Length");
        int len = 0;
        String cl = h.getFirst("Content-Length");
        if (cl != null) {
            try { len = Integer.parseInt(cl); } catch (NumberFormatException e) { throw new IllegalArgumentException("Content-Length 无效"); }
        }
        int bodyStart = end + 4;
        if (len < 0 || bodyStart + len != m.length) throw new IllegalArgumentException("内层请求长度与 Content-Length 不符");
        byte[] body = new byte[len];
        System.arraycopy(m, bodyStart, body, 0, len);
        return new Request(rl[0], rl[1], h, body);
    }

    public static byte[] serialize(Response r) {
        ByteArrayOutputStream o = new ByteArrayOutputStream(r.body().length + 256);
        StringBuilder sb = new StringBuilder("HTTP/1.1 ").append(r.status()).append(' ').append(reason(r.status())).append("\r\n");
        for (Map.Entry<String, List<String>> e : r.headers().entrySet()) {
            if (e.getKey().equalsIgnoreCase("Content-Length") || e.getKey().equalsIgnoreCase("Transfer-Encoding")) continue;
            for (String v : e.getValue()) sb.append(e.getKey()).append(": ").append(v).append("\r\n");
        }
        sb.append("Content-Length: ").append(r.body().length).append("\r\n\r\n");
        o.writeBytes(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        o.writeBytes(r.body());
        return o.toByteArray();
    }

    /** 客户端：序列化内层请求（HTTP/1.1，Content-Length 定长）。target 以 / 开头，可带查询串。 */
    public static byte[] serializeRequest(String method, String target, Headers headers, byte[] body) {
        if (!method.matches("[A-Z]{3,7}")) throw new IllegalArgumentException("方法无效：" + method);
        if (!target.startsWith("/") || target.contains(" ") || target.contains("\r") || target.contains("\n"))
            throw new IllegalArgumentException("目标无效：" + target);
        byte[] b = body == null ? new byte[0] : body;
        StringBuilder sb = new StringBuilder(method).append(' ').append(target).append(" HTTP/1.1\r\n");
        if (headers != null)
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase("Content-Length") || e.getKey().equalsIgnoreCase("Transfer-Encoding")) continue;
                for (String v : e.getValue()) {
                    if (v.contains("\r") || v.contains("\n")) throw new IllegalArgumentException("请求头含换行：" + e.getKey());
                    sb.append(e.getKey()).append(": ").append(v).append("\r\n");
                }
            }
        if (b.length > 0 || !method.equals("GET")) sb.append("Content-Length: ").append(b.length).append("\r\n");
        sb.append("\r\n");
        ByteArrayOutputStream o = new ByteArrayOutputStream(b.length + sb.length());
        o.writeBytes(sb.toString().getBytes(StandardCharsets.ISO_8859_1));
        o.writeBytes(b);
        return o.toByteArray();
    }

    /** 客户端：解析内层响应。 */
    public static Response parseResponse(byte[] m) {
        int end = indexOf(m, new byte[]{'\r', '\n', '\r', '\n'});
        if (end < 0) throw new IllegalArgumentException("内层响应缺少头部结束标记");
        String[] lines = new String(m, 0, end, StandardCharsets.ISO_8859_1).split("\r\n", -1);
        String[] sl = lines[0].split(" ", 3);
        if (sl.length < 2 || !sl[0].equals("HTTP/1.1")) throw new IllegalArgumentException("内层响应状态行格式错误：" + lines[0]);
        int status;
        try { status = Integer.parseInt(sl[1]); } catch (NumberFormatException e) { throw new IllegalArgumentException("内层响应状态码无效"); }
        Headers h = new Headers();
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c <= 0) throw new IllegalArgumentException("内层响应头格式错误");
            h.add(lines[i].substring(0, c).trim(), lines[i].substring(c + 1).trim());
        }
        int len = m.length - end - 4;
        String cl = h.getFirst("Content-Length");
        if (cl != null && Integer.parseInt(cl) != len) throw new IllegalArgumentException("内层响应长度与 Content-Length 不符");
        byte[] body = new byte[len];
        System.arraycopy(m, end + 4, body, 0, len);
        return new Response(status, h, body);
    }

    public static Response error(int status, String json) {
        Headers h = new Headers();
        h.set("Content-Type", "application/json; charset=utf-8");
        return new Response(status, h, json.getBytes(StandardCharsets.UTF_8));
    }

    private static String reason(int s) {
        return switch (s) {
            case 200 -> "OK"; case 202 -> "Accepted"; case 204 -> "No Content"; case 400 -> "Bad Request";
            case 403 -> "Forbidden"; case 404 -> "Not Found"; case 405 -> "Method Not Allowed"; case 409 -> "Conflict";
            case 429 -> "Too Many Requests"; case 500 -> "Internal Server Error"; case 503 -> "Service Unavailable";
            default -> "Status";
        };
    }

    private static int indexOf(byte[] a, byte[] p) {
        outer:
        for (int i = 0; i + p.length <= a.length; i++) {
            for (int j = 0; j < p.length; j++) if (a[i + j] != p[j]) continue outer;
            return i;
        }
        return -1;
    }

    /** 进程内的 HttpExchange：把内层请求交给原处理器，收集它写出的响应。远端地址 = 真实客户端（限流照常按客户端 IP）。 */
    public static final class Exchange extends HttpExchange {
        private final Request req;
        private final URI uri;
        private final InetSocketAddress remote, local;
        private final Headers resHeaders = new Headers();
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private final Map<String, Object> attrs = new HashMap<>();
        private int code = -1;
        private InputStream in;
        private OutputStream os = out;

        public Exchange(Request req, InetSocketAddress remote, InetSocketAddress local) {
            this.req = req;
            this.uri = URI.create(req.target());
            this.remote = remote;
            this.local = local;
            this.in = new ByteArrayInputStream(req.body());
        }

        public Response response() {
            return new Response(code < 0 ? 500 : code, resHeaders, out.toByteArray());
        }

        @Override public Headers getRequestHeaders() { return req.headers(); }
        @Override public Headers getResponseHeaders() { return resHeaders; }
        @Override public URI getRequestURI() { return uri; }
        @Override public String getRequestMethod() { return req.method(); }
        @Override public HttpContext getHttpContext() { return null; }
        @Override public void close() { }
        @Override public InputStream getRequestBody() { return in; }
        @Override public OutputStream getResponseBody() { return os; }
        @Override public void sendResponseHeaders(int rCode, long responseLength) { code = rCode; }
        @Override public InetSocketAddress getRemoteAddress() { return remote; }
        @Override public int getResponseCode() { return code; }
        @Override public InetSocketAddress getLocalAddress() { return local; }
        @Override public String getProtocol() { return "HTTP/1.1"; }
        @Override public Object getAttribute(String name) { return attrs.get(name); }
        @Override public void setAttribute(String name, Object value) { attrs.put(name, value); }
        @Override public void setStreams(InputStream i, OutputStream o) { if (i != null) in = i; if (o != null) os = o; }
        @Override public HttpPrincipal getPrincipal() { return null; }
    }
}
