package qcc.auth.ssl;

import qcc.auth.crypto.Sha3;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * QCC-SSL 流式绑定（qssl-stream/1）的密码学与编解码部分：外层帧、密钥派生、有序加密记录、内层帧、换钥、断线恢复。
 * 握手字段、transcript、ServerHello 签名、记录格式与 QCC-SSL v1.0.0 完全相同（{@link QsslCrypto}）；
 * 只有密钥派生的标签不同，所以两种绑定的密钥不会相同，握手消息不能互相挪用。
 * 本类不涉及网络与身份核对；测试向量：testdata/qssl-stream-vectors.json（独立 Python 实现生成）。
 */
public final class QsslStream {

    private QsslStream() {}

    /** 客户端连上 TCP 后先发这 8 字节。网关只看前 4 字节 "QSSL" 就能与 TLS（0x16）、HTTP 区分。 */
    public static final byte[] PREFACE = "QSSLS/1\n".getBytes(StandardCharsets.US_ASCII);

    // ── 外层帧类型 ──
    public static final int CLIENT_HELLO = 1, SERVER_HELLO = 2, RESUME_HELLO = 3, RESUME_ACCEPT = 4, RECORD = 0x10, ERROR = 0x7f;

    // ── 内层帧类型 ──
    public static final int OPEN = 1, OPENED = 2, RESET = 3, DATA = 4, EOF = 5, WINDOW = 6, CTRL = 7,
            PING = 0x10, PONG = 0x11, REKEY = 0x12, GOAWAY = 0x13, AUTH = 0x14, AUTH_OK = 0x15;

    public static final int MAX_DATA = 32 * 1024, MAX_JSON = 64 * 1024, FRAME_HEAD = 7;
    public static final int MAX_PLAIN = FRAME_HEAD + MAX_JSON + 0xffff;
    public static final int MAX_OUTER = 1 + QsslCrypto.SID_LEN + 9 + QsslCrypto.CF_LEN + MAX_PLAIN + QsslCrypto.TAG_LEN;
    public static final int INITIAL_WINDOW = 256 * 1024;
    /** 单把密钥的上限：到任何一项之前必须换钥。 */
    public static final long REKEY_RECORDS = 1L << 20, REKEY_BYTES = 1L << 30, REKEY_MS = 3_600_000;

    /** 协议错误：收到后必须立即断开连接。 */
    public static final class ProtocolException extends IOException { public ProtocolException(String m) { super(m); } }

    // ═══ 外层帧：u32(长度) ‖ u8(类型) ‖ 正文（长度 = 1 + 正文） ═══════════════

    public record Outer(int type, byte[] body) {}

    public static byte[] outer(int type, byte[] body) {
        return ByteBuffer.allocate(5 + body.length).putInt(1 + body.length).put((byte) type).put(body).array();
    }

    public static void writeOuter(OutputStream o, int type, byte[] body) throws IOException { o.write(outer(type, body)); o.flush(); }

    /** 先检查长度再分配内存。对端正常关闭时抛 EOFException。 */
    public static Outer readOuter(DataInputStream in, int max) throws IOException {
        int n = in.readInt();
        if (n < 1 || n > max) throw new ProtocolException("外层帧长度 " + Integer.toUnsignedString(n) + " 超出范围");
        int type = in.readUnsignedByte();
        byte[] b = new byte[n - 1];
        in.readFully(b);
        return new Outer(type, b);
    }

    // ═══ 密钥派生 ═════════════════════════════════════════════════

    /** c2s / s2c = 两个方向的流量种子；resume = 断线恢复种子；finC / finS = Finished 密钥。 */
    public record Secrets(byte[] c2s, byte[] s2c, byte[] resume, byte[] finC, byte[] finS) {}

    /** 完整握手：prk = HKDF-Extract(salt = TH, ikm = ss)。 */
    public static Secrets secrets(byte[] ss, byte[] th) { return fromPrk(QsslCrypto.extract(th, ss)); }

    /** 断线恢复：ikm = 新的 ML-KEM 共享密钥 ‖ 上一次的恢复种子（两者缺一都算不出）。 */
    public static Secrets resumed(byte[] ss, byte[] oldResume, byte[] th2) {
        byte[] ikm = QsslCrypto.cat(ss, oldResume);
        try { return fromPrk(QsslCrypto.extract(th2, ikm)); } finally { Arrays.fill(ikm, (byte) 0); }
    }

    private static Secrets fromPrk(byte[] prk) {
        try {
            return new Secrets(QsslCrypto.expand(prk, "QSSL1 stream c2s", 32), QsslCrypto.expand(prk, "QSSL1 stream s2c", 32),
                    QsslCrypto.expand(prk, "QSSL1 stream resume", 32), QsslCrypto.expand(prk, "QSSL1 stream client finished", 32),
                    QsslCrypto.expand(prk, "QSSL1 stream server finished", 32));
        } finally { Arrays.fill(prk, (byte) 0); }
    }

    public static byte[] finished(byte[] finKey, byte[] th) { return QsslCrypto.hmac(finKey, "QSSL1 stream finished".getBytes(StandardCharsets.US_ASCII), th); }

    /** 客户端身份签名输入："QSSL1 stream client auth" ‖ TH ‖ lp(utf8(addr))。 */
    public static byte[] authInput(byte[] th, String addr) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes("QSSL1 stream client auth".getBytes(StandardCharsets.US_ASCII));
        o.writeBytes(th);
        QsslCrypto.str(o, addr);
        return o.toByteArray();
    }

    // ── 断线恢复 ──

    /** ResumeHello.mac = HMAC(HKDF-Expand(resume, "QSSL1 stream binder"), "QSSL1 stream resume hello" ‖ rid ‖ cr ‖ lp(ek))。 */
    public static byte[] binder(byte[] resume, byte[] rid, byte[] cr, byte[] ek) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes("QSSL1 stream resume hello".getBytes(StandardCharsets.US_ASCII));
        o.writeBytes(rid); o.writeBytes(cr); QsslCrypto.lp(o, ek);
        return QsslCrypto.hmac(QsslCrypto.expand(resume, "QSSL1 stream binder", 32), o.toByteArray());
    }

    /** TH2 = SHA3-256("QSSL1 stream resume transcript" ‖ TH(上一次) ‖ rid ‖ cr ‖ lp(ek) ‖ sr ‖ sid ‖ lp(ct))。 */
    public static byte[] resumeTranscript(byte[] thPrev, byte[] rid, byte[] cr, byte[] ek, byte[] sr, byte[] sid, byte[] ct) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.writeBytes("QSSL1 stream resume transcript".getBytes(StandardCharsets.US_ASCII));
        o.writeBytes(thPrev); o.writeBytes(rid); o.writeBytes(cr); QsslCrypto.lp(o, ek); o.writeBytes(sr); o.writeBytes(sid); QsslCrypto.lp(o, ct);
        return Sha3.hash(o.toByteArray());
    }

    // ═══ 内层帧：u8(类型) ‖ u32(流号) ‖ u16(填充长度) ‖ 正文 ‖ 全 0 填充 ══════════

    public record Frame(int type, int stream, byte[] payload) {}

    public static byte[] encode(Frame f, int pad) {
        if (pad < 0 || pad > 0xffff) throw new IllegalArgumentException("填充长度无效");
        ByteBuffer b = ByteBuffer.allocate(FRAME_HEAD + f.payload().length + pad);
        return b.put((byte) f.type()).putInt(f.stream()).putShort((short) pad).put(f.payload()).array();
    }

    public static Frame decode(byte[] p) throws ProtocolException {
        if (p.length < FRAME_HEAD) throw new ProtocolException("内层帧过短");
        ByteBuffer b = ByteBuffer.wrap(p);
        int type = b.get() & 0xff, stream = b.getInt(), pad = b.getShort() & 0xffff, n = p.length - FRAME_HEAD - pad;
        if (n < 0) throw new ProtocolException("填充长度超出帧");
        int bad = 0;
        for (int i = p.length - pad; i < p.length; i++) bad |= p[i];
        if (bad != 0) throw new ProtocolException("填充必须全为 0");
        if (n > (type == DATA ? MAX_DATA : MAX_JSON)) throw new ProtocolException("内层帧正文过大");
        return new Frame(type, stream, Arrays.copyOfRange(p, FRAME_HEAD, FRAME_HEAD + n));
    }

    /** 终端按键：正文补到 32 的倍数，隐藏按键字节数。 */
    public static int shellPad(int n) { return (32 - n % 32) % 32; }

    // ═══ 有序加密记录 ═══════════════════════════════════════════════

    /**
     * 一个方向的加密状态。TCP / WebSocket 保证顺序，所以 seq 必须严格 0,1,2…：缺号、重复、乱序都是攻击或错误 → 断开。
     * 换钥：发送 REKEY 帧（用旧密钥加密）之后，下一条记录起用新密钥；seq 继续递增，不归零。非线程安全：调用方加锁。
     */
    public static final class Direction {
        private final byte[] sid;
        private final int dir;
        private byte[] secret, key, iv;
        private long seq, sinceRecords, sinceBytes, sinceMs = System.currentTimeMillis();
        private int generation;

        public Direction(byte[] sid, int dir, byte[] secret) { this.sid = sid.clone(); this.dir = dir; this.secret = secret.clone(); keys(); }

        private void keys() { key = QsslCrypto.expand(secret, "QSSL1 stream key", 32); iv = QsslCrypto.expand(secret, "QSSL1 stream iv", 12); }

        private void ratchet() {
            byte[] next = QsslCrypto.expand(secret, "QSSL1 stream next", 32);
            Arrays.fill(secret, (byte) 0); Arrays.fill(key, (byte) 0);
            secret = next; keys(); generation++;
            sinceRecords = sinceBytes = 0; sinceMs = System.currentTimeMillis();
        }

        public long seq() { return seq; }
        public int generation() { return generation; }

        /** 距上限还有 1/8 时就该换钥，给在途数据留余量。 */
        public boolean needRekey() {
            return sinceRecords >= REKEY_RECORDS / 8 * 7 || sinceBytes >= REKEY_BYTES / 8 * 7 || System.currentTimeMillis() - sinceMs >= REKEY_MS / 8 * 7;
        }

        /** cf 非空 = 携带 Finished（只能是 seq 0）。 */
        public byte[] seal(Frame f, int pad, byte[] cf) {
            boolean fin = cf != null && cf.length > 0;
            if (fin != (seq == 0)) throw new IllegalStateException("Finished 必须且只能在 seq 0");
            if (sinceRecords >= REKEY_RECORDS || sinceBytes >= REKEY_BYTES) throw new IllegalStateException("超过单把密钥上限，必须先换钥");
            byte[] p = encode(f, pad);
            byte[] w = QsslCrypto.seal(key, iv, sid, dir, seq, fin ? QsslCrypto.FLAG_FINISHED : 0, fin ? cf : new byte[0], p);
            advance(f, p.length);
            return w;
        }

        /** expectCf：seq 0 时期望的 Finished。任何失败都抛异常，调用方必须断开连接。 */
        public Frame open(byte[] wire, byte[] expectCf) throws ProtocolException {
            QsslCrypto.Record r;
            try { r = QsslCrypto.parse(wire); } catch (IllegalArgumentException e) { throw new ProtocolException(e.getMessage()); }
            if (!QsslCrypto.equal(r.sid(), sid)) throw new ProtocolException("sid 不符");
            if (r.seq() != seq) throw new ProtocolException("seq " + r.seq() + "，应为 " + seq);
            if ((r.flags() == QsslCrypto.FLAG_FINISHED) != (seq == 0)) throw new ProtocolException("Finished 必须且只能在 seq 0");
            if (seq == 0 && (expectCf == null || !QsslCrypto.equal(r.cf(), expectCf))) throw new ProtocolException("Finished 校验失败");
            if (sinceRecords >= REKEY_RECORDS || sinceBytes >= REKEY_BYTES) throw new ProtocolException("对方超过单把密钥上限仍未换钥");
            byte[] p = QsslCrypto.open(key, iv, dir, r);
            if (p == null) throw new ProtocolException("解密失败");
            Frame f = decode(p);
            if (f.type() == REKEY && (f.stream() != 0 || f.payload().length != 0)) throw new ProtocolException("REKEY 帧格式错误");
            advance(f, p.length);
            return f;
        }

        private void advance(Frame f, int bytes) { seq++; sinceRecords++; sinceBytes += bytes; if (f.type() == REKEY) ratchet(); }

        public void erase() { Arrays.fill(secret, (byte) 0); Arrays.fill(key, (byte) 0); }
    }
}
