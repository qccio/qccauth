package qcc.auth.ssl;

import qcc.auth.crypto.Sha3;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/**
 * QCC-SSL v1.0.0（链上协议 d264bf33…ce85）的密码学部分：transcript、HKDF-SHA3-256、Finished、记录加解密。
 * 全部按链上协议原文实现，并用独立 Python 实现生成的向量核对（QsslSelfTest，testdata/qssl-vectors.json）。
 */
public final class QsslCrypto {

    public static final String MAGIC = "QSSL1";
    public static final String SUITE = "QSSL1-MLKEM1024-MLDSA87-AES256GCM-SHA3256";
    public static final int RANDOM_LEN = 32, SID_LEN = 16, CF_LEN = 32, TAG_LEN = 16;
    public static final int REPLAY_WINDOW = 64;
    public static final long MAX_RECORDS = 1L << 32;
    public static final int MAX_PLAINTEXT = 16 * 1024 * 1024;
    public static final byte DIR_C2S = 0, DIR_S2C = 1;
    public static final int FLAG_FINISHED = 1;

    private QsslCrypto() {}

    // ── 编码 ──────────────────────────────────────────────────────

    /** lp(x) = u32 大端长度 ‖ x */
    static void lp(ByteArrayOutputStream o, byte[] b) {
        o.writeBytes(ByteBuffer.allocate(4).putInt(b.length).array());
        o.writeBytes(b);
    }

    /** str(s) = lp(UTF-8(s)) */
    static void str(ByteArrayOutputStream o, String s) { lp(o, s.getBytes(StandardCharsets.UTF_8)); }

    static byte[] u64(long n) { return ByteBuffer.allocate(8).putLong(n).array(); }

    public static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

    /** base64url 无填充；带 '=' 或非法字符一律拒绝。 */
    public static byte[] unb64(String s) {
        if (s == null || s.indexOf('=') >= 0) throw new IllegalArgumentException("base64url 无填充格式错误");
        return Base64.getUrlDecoder().decode(s);
    }

    // ── transcript ────────────────────────────────────────────────

    /** 握手双方的全部字段（已解码）。 */
    public record Hello(String v, String suite, byte[] cr, String id, String idType, byte[] ek,
                        byte[] sr, byte[] sid, byte[] ct, String addr, byte[] pk, boolean isPublic, String ref) {}

    /**
     * TH = SHA3-256( "QSSL1 transcript" ‖ str(v) ‖ str(suite) ‖ cr ‖ str(id) ‖ str(idType) ‖ lp(ek)
     *                ‖ sr ‖ sid ‖ lp(ct) ‖ str(addr) ‖ lp(pk) ‖ u8(public) ‖ str(ref) )
     */
    public static byte[] transcript(Hello h) {
        ByteArrayOutputStream o = new ByteArrayOutputStream(4096 + h.pk().length);
        o.writeBytes("QSSL1 transcript".getBytes(StandardCharsets.US_ASCII));
        str(o, h.v()); str(o, h.suite()); o.writeBytes(h.cr()); str(o, h.id()); str(o, h.idType()); lp(o, h.ek());
        o.writeBytes(h.sr()); o.writeBytes(h.sid()); lp(o, h.ct()); str(o, h.addr()); lp(o, h.pk());
        o.write(h.isPublic() ? 1 : 0); str(o, h.ref());
        return Sha3.hash(o.toByteArray());
    }

    /** sigInput = "QSSL1 server signature" ‖ TH */
    public static byte[] sigInput(byte[] th) {
        return cat("QSSL1 server signature".getBytes(StandardCharsets.US_ASCII), th);
    }

    // ── 密钥派生 ──────────────────────────────────────────────────

    public static byte[] hmac(byte[] key, byte[]... parts) {
        try {
            Mac m = Mac.getInstance("HmacSHA3-256");
            m.init(new SecretKeySpec(key, "HmacSHA3-256"));      // 本协议的 key（TH / prk / finKey）都是 32 字节，不会为空
            for (byte[] p : parts) m.update(p);
            return m.doFinal();
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA3-256 不可用", e);
        }
    }

    /** HKDF-Extract(salt, ikm) = HMAC(salt, ikm) */
    public static byte[] extract(byte[] salt, byte[] ikm) { return hmac(salt, ikm); }

    /** HKDF-Expand(prk, info, n)（RFC 5869，HMAC-SHA3-256） */
    public static byte[] expand(byte[] prk, String info, int n) { return expand(prk, info.getBytes(StandardCharsets.US_ASCII), n); }

    public static byte[] expand(byte[] prk, byte[] info, int n) {
        byte[] out = new byte[n], t = new byte[0];
        int off = 0;
        for (int i = 1; off < n; i++) {
            t = hmac(prk, t, info, new byte[]{(byte) i});
            int k = Math.min(t.length, n - off);
            System.arraycopy(t, 0, out, off, k);
            off += k;
        }
        return out;
    }

    /** 由 ss 与 TH 派生的会话密钥。 */
    public record Keys(byte[] c2sKey, byte[] c2sIv, byte[] s2cKey, byte[] s2cIv, byte[] finKey) {
        void erase() { Arrays.fill(c2sKey, (byte) 0); Arrays.fill(s2cKey, (byte) 0); Arrays.fill(finKey, (byte) 0); }
    }

    /** prk = HKDF-Extract(salt=TH, ikm=ss)；派生后 prk 立即擦除。 */
    public static Keys derive(byte[] ss, byte[] th) {
        byte[] prk = extract(th, ss);
        try {
            return new Keys(expand(prk, "QSSL1 c2s key", 32), expand(prk, "QSSL1 c2s iv", 12),
                    expand(prk, "QSSL1 s2c key", 32), expand(prk, "QSSL1 s2c iv", 12),
                    expand(prk, "QSSL1 finished", 32));
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    /** cf = HMAC-SHA3-256(finKey, "QSSL1 client finished" ‖ TH) */
    public static byte[] clientFinished(byte[] finKey, byte[] th) {
        return hmac(finKey, "QSSL1 client finished".getBytes(StandardCharsets.US_ASCII), th);
    }

    /**
     * 客户端认证（双向 QCC-SSL 扩展）的签名输入："QSSL1 client auth" ‖ TH ‖ utf8(addr)。
     * 绑定本次握手的 TH：签名只对这一个会话有效，录下来也挪用不到别的会话。
     */
    public static byte[] clientAuthInput(byte[] th, String addr) {
        byte[] p = "QSSL1 client auth".getBytes(StandardCharsets.US_ASCII), a = addr.getBytes(StandardCharsets.UTF_8);
        byte[] r = new byte[p.length + th.length + a.length];
        System.arraycopy(p, 0, r, 0, p.length);
        System.arraycopy(th, 0, r, p.length, th.length);
        System.arraycopy(a, 0, r, p.length + th.length, a.length);
        return r;
    }

    // ── 记录 ──────────────────────────────────────────────────────

    /** 解析后的记录（未解密）。 */
    public record Record(byte[] sid, long seq, int flags, byte[] cf, byte[] aead) {}

    /** wire = sid(16) ‖ u64(seq) ‖ u8(flags) ‖ [cf(32) 若 flags bit0] ‖ AEAD 密文 */
    public static Record parse(byte[] w) {
        if (w.length < SID_LEN + 9 + TAG_LEN) throw new IllegalArgumentException("记录过短");
        ByteBuffer b = ByteBuffer.wrap(w);
        byte[] sid = new byte[SID_LEN];
        b.get(sid);
        long seq = b.getLong();
        int flags = b.get() & 0xff;
        if ((flags & ~FLAG_FINISHED) != 0) throw new IllegalArgumentException("flags 含未定义的位");
        if (seq < 0 || seq >= MAX_RECORDS) throw new IllegalArgumentException("seq 超出范围");
        byte[] cf = new byte[0];
        if ((flags & FLAG_FINISHED) != 0) {
            if (b.remaining() < CF_LEN + TAG_LEN) throw new IllegalArgumentException("记录过短");
            cf = new byte[CF_LEN];
            b.get(cf);
        }
        byte[] aead = new byte[b.remaining()];
        b.get(aead);
        if (aead.length < TAG_LEN) throw new IllegalArgumentException("记录过短");
        return new Record(sid, seq, flags, cf, aead);
    }

    /** nonce = iv XOR (4 个 0 字节 ‖ u64(seq)) */
    static byte[] nonce(byte[] iv, long seq) {
        byte[] n = iv.clone(), s = u64(seq);
        for (int i = 0; i < 8; i++) n[4 + i] ^= s[i];
        return n;
    }

    /** aad = "QSSL1 record" ‖ sid ‖ u8(direction) ‖ u64(seq) ‖ u8(flags) */
    static byte[] aad(byte[] sid, int dir, long seq, int flags) {
        ByteArrayOutputStream o = new ByteArrayOutputStream(64);
        o.writeBytes("QSSL1 record".getBytes(StandardCharsets.US_ASCII));
        o.writeBytes(sid); o.write(dir); o.writeBytes(u64(seq)); o.write(flags);
        return o.toByteArray();
    }

    public static byte[] seal(byte[] key, byte[] iv, byte[] sid, int dir, long seq, int flags, byte[] cf, byte[] plain) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce(iv, seq)));
            c.updateAAD(aad(sid, dir, seq, flags));
            byte[] ctext = c.doFinal(plain);
            ByteArrayOutputStream o = new ByteArrayOutputStream(SID_LEN + 9 + cf.length + ctext.length);
            o.writeBytes(sid); o.writeBytes(u64(seq)); o.write(flags); o.writeBytes(cf); o.writeBytes(ctext);
            return o.toByteArray();
        } catch (Exception e) {
            throw new IllegalStateException("AES-256-GCM 加密失败", e);
        }
    }

    /** 解密；认证失败返回 null。 */
    public static byte[] open(byte[] key, byte[] iv, int dir, Record r) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce(iv, r.seq())));
            c.updateAAD(aad(r.sid(), dir, r.seq(), r.flags()));
            return c.doFinal(r.aead());
        } catch (javax.crypto.AEADBadTagException e) {
            return null;
        } catch (Exception e) {
            throw new IllegalStateException("AES-256-GCM 解密失败", e);
        }
    }

    // ── 工具 ──────────────────────────────────────────────────────

    public static boolean equal(byte[] a, byte[] b) { return MessageDigest.isEqual(a, b); }

    /** 日志用指纹：SHA3-256 前 8 字节（不暴露密钥本身）。 */
    public static String fp(byte[] secret) { return Sha3.toHex(Arrays.copyOf(Sha3.hash(secret), 8)); }

    /** 日志用：公开数据的前 8 字节 hex。 */
    public static String head(byte[] pub) { return Sha3.toHex(Arrays.copyOf(pub, Math.min(8, pub.length))) + "…"; }

    static byte[] cat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
}
