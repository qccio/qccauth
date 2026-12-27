package qcc.auth.crypto;

import javax.crypto.KEM;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * ML-KEM-1024（FIPS 203）门面，QCC-SSL 服务端用：对客户端临时公钥 ek 封装，得到 (ct, ss)。
 *
 * 后端在类加载时选定：
 *   1. JDK 24+ 原生（javax.crypto.KEM，JEP 496）
 *   2. 否则 classpath 上的 BouncyCastle 1.79+（QCC 用 1.81）→ BcMlKem
 * 都是 FIPS 203 定稿版；启动时 {@link #selfCheck(byte[], byte[], byte[])} 用独立实现（kyber-py）生成的
 * 向量做一次解封对照 + 一次封装/解封往返，不一致则 QCC-SSL 不启用。
 */
public final class MlKem1024 {

    public static final int EK_LEN = 1568, DK_LEN = 3168, CT_LEN = 1568, SS_LEN = 32;

    /** 封装结果：ct 发给对方，ss 只留在本地。 */
    public record Encapsulated(byte[] ct, byte[] ss) {}

    /** 客户端临时密钥：ek（1568 字节，发给服务器）+ 解封函数（私钥只在本对象内，用完即弃）。 */
    public record ClientKey(byte[] ek, java.util.function.Function<byte[], byte[]> decapsulator) {
        public byte[] decapsulate(byte[] ct) { return decapsulator.apply(ct); }
    }

    interface Backend {
        String name();
        Encapsulated encapsulate(byte[] ek);
        /** 自检用：标准编码的 dk（3168 字节）解封。 */
        byte[] decapsulate(byte[] dk, byte[] ct);
        /** 自检用：本后端生成密钥对 → 用裸 ek 走 {@link #encapsulate} → 本后端解封，ss 一致返回 true。 */
        boolean roundTrip();
        /** 客户端：生成一次性密钥对。 */
        ClientKey generate();
    }

    private static final Backend B = choose();

    private static Backend choose() {
        if (JdkKem.available()) return new JdkKem();
        try {
            Class.forName("org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator");
            return (Backend) Class.forName("qcc.auth.crypto.BcMlKem").getDeclaredConstructor().newInstance();
        } catch (Throwable ignored) { }
        return null;
    }

    private MlKem1024() {}

    public static boolean available() { return B != null; }

    private static volatile String checked;

    /** 启动自检（kyber-py 向量解封对照 + 往返），结果缓存。返回 null = 通过，否则为原因。 */
    public static synchronized String startupCheck() {
        if (checked == null) { String r = MlKemKat.check(); checked = r == null ? "" : r; }
        return checked.isEmpty() ? null : checked;
    }
    public static String source() { return B == null ? "无" : B.name(); }

    public static Encapsulated encapsulate(byte[] ek) {
        if (B == null) throw new IllegalStateException("没有可用的 ML-KEM-1024 实现（需要 JDK 24+ 或 bcprov 1.79+）");
        if (ek == null || ek.length != EK_LEN) throw new IllegalArgumentException("ek 必须是 " + EK_LEN + " 字节");
        Encapsulated e = B.encapsulate(ek);
        if (e.ct().length != CT_LEN || e.ss().length != SS_LEN) throw new IllegalStateException("ML-KEM 输出长度异常");
        return e;
    }

    /** 客户端（QsslClient）：生成一次性 ML-KEM-1024 密钥对，每次握手一个。 */
    public static ClientKey generate() {
        if (B == null) throw new IllegalStateException("没有可用的 ML-KEM-1024 实现（需要 JDK 24+ 或 bcprov 1.79+）");
        ClientKey k = B.generate();
        if (k.ek().length != EK_LEN) throw new IllegalStateException("ML-KEM ek 长度异常");
        return k;
    }

    /** 解封（标准编码 dk 3168 字节）。服务端不需要，只供自测扮演客户端。 */
    public static byte[] decapsulate(byte[] dk, byte[] ct) {
        if (B == null) throw new IllegalStateException("没有可用的 ML-KEM-1024 实现");
        return B.decapsulate(dk, ct);
    }

    /**
     * 启动自检。返回 null = 通过；否则返回失败原因。
     * @param dk/ct/ss 独立实现生成的向量（解封对照）；传 null 则只做往返测试
     */
    public static String selfCheck(byte[] dk, byte[] ct, byte[] ss) {
        if (B == null) return "没有可用的 ML-KEM-1024 实现（需要 JDK 24+ 或 bcprov 1.79+）";
        try {
            if (dk != null && !Arrays.equals(B.decapsulate(dk, ct), ss)) return B.name() + " 解封结果与独立实现不一致";
            if (!B.roundTrip()) return B.name() + " 封装 / 解封往返不一致";
            return null;
        } catch (Throwable t) {
            return B.name() + " 自检异常：" + t;
        }
    }

    // ── JDK 原生 ─────────────────────────────────────────────────

    /** JCA 只认 X.509 / PKCS#8，裸密钥前补固定 DER 头（OID 2.16.840.1.101.3.4.4.3）。 */
    static final class JdkKem implements Backend {
        private static final byte[] SPKI = hex("30820632" + "300b0609608648016503040403" + "0382062100");
        // PKCS#8 { INTEGER 0, AlgId, OCTET STRING { OCTET STRING(3168 字节 expandedKey) } }
        private static final byte[] PKCS8 = hex("30820c78" + "020100" + "300b0609608648016503040403" + "04820c64" + "04820c60");

        static boolean available() {
            try { KEM.getInstance("ML-KEM"); KeyFactory.getInstance("ML-KEM"); return true; }
            catch (Exception e) { return false; }
        }

        @Override public String name() { return "JDK " + System.getProperty("java.version") + " 原生"; }

        @Override public Encapsulated encapsulate(byte[] ek) {
            try {
                PublicKey pk = KeyFactory.getInstance("ML-KEM").generatePublic(new X509EncodedKeySpec(cat(SPKI, ek)));
                KEM.Encapsulated e = KEM.getInstance("ML-KEM").newEncapsulator(pk).encapsulate();
                return new Encapsulated(e.encapsulation(), e.key().getEncoded());
            } catch (Exception e) {
                throw new IllegalArgumentException("ek 无效：" + e.getMessage(), e);
            }
        }

        @Override public byte[] decapsulate(byte[] dk, byte[] ct) {
            try {
                PrivateKey sk = KeyFactory.getInstance("ML-KEM").generatePrivate(new PKCS8EncodedKeySpec(cat(PKCS8, dk)));
                return KEM.getInstance("ML-KEM").newDecapsulator(sk).decapsulate(ct).getEncoded();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override public ClientKey generate() {
            try {
                var kp = java.security.KeyPairGenerator.getInstance("ML-KEM-1024").generateKeyPair();
                byte[] spki = kp.getPublic().getEncoded();
                if (!Arrays.equals(Arrays.copyOf(spki, SPKI.length), SPKI)) throw new IllegalStateException("ML-KEM 公钥编码异常");
                PrivateKey sk = kp.getPrivate();
                return new ClientKey(Arrays.copyOfRange(spki, SPKI.length, spki.length), ct -> {
                    try { return KEM.getInstance("ML-KEM").newDecapsulator(sk).decapsulate(ct).getEncoded(); }
                    catch (Exception e) { throw new IllegalArgumentException("ML-KEM 解封失败：" + e.getMessage(), e); }
                });
            } catch (IllegalStateException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override public boolean roundTrip() {
            try {
                var kp = java.security.KeyPairGenerator.getInstance("ML-KEM-1024").generateKeyPair();
                byte[] spki = kp.getPublic().getEncoded();
                if (!Arrays.equals(Arrays.copyOf(spki, SPKI.length), SPKI)) return false;
                Encapsulated e = encapsulate(Arrays.copyOfRange(spki, SPKI.length, spki.length));
                byte[] ss = KEM.getInstance("ML-KEM").newDecapsulator(kp.getPrivate()).decapsulate(e.ct()).getEncoded();
                return Arrays.equals(ss, e.ss());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    static byte[] cat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }
}
