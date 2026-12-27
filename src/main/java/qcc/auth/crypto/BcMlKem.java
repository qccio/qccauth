package qcc.auth.crypto;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * BouncyCastle（bcprov 1.79+，QCC 用 1.81）ML-KEM-1024 后端。JDK 23 及以下使用。
 * 公钥 / 私钥均为 FIPS 203 标准编码（ek 1568 字节、dk 3168 字节），与 liboqs、kyber-py 相同。
 */
final class BcMlKem implements MlKem1024.Backend {

    private final SecureRandom rnd = new SecureRandom();

    @Override public String name() { return "BouncyCastle"; }

    @Override
    public MlKem1024.Encapsulated encapsulate(byte[] ek) {
        MLKEMPublicKeyParameters pub = new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, ek);
        SecretWithEncapsulation s = new MLKEMGenerator(rnd).generateEncapsulated(pub);
        try {
            return new MlKem1024.Encapsulated(s.getEncapsulation(), s.getSecret());
        } finally {
            try { s.destroy(); } catch (Exception ignored) { }
        }
    }

    @Override
    public byte[] decapsulate(byte[] dk, byte[] ct) {
        MLKEMPrivateKeyParameters priv = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024, dk);
        return new MLKEMExtractor(priv).extractSecret(ct);
    }

    @Override
    public MlKem1024.ClientKey generate() {
        MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();
        g.init(new MLKEMKeyGenerationParameters(rnd, MLKEMParameters.ml_kem_1024));
        AsymmetricCipherKeyPair kp = g.generateKeyPair();
        MLKEMPrivateKeyParameters priv = (MLKEMPrivateKeyParameters) kp.getPrivate();
        return new MlKem1024.ClientKey(((MLKEMPublicKeyParameters) kp.getPublic()).getEncoded(),
                ct -> new MLKEMExtractor(priv).extractSecret(ct));
    }

    @Override
    public boolean roundTrip() {
        MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();
        g.init(new MLKEMKeyGenerationParameters(rnd, MLKEMParameters.ml_kem_1024));
        AsymmetricCipherKeyPair kp = g.generateKeyPair();
        byte[] ek = ((MLKEMPublicKeyParameters) kp.getPublic()).getEncoded();
        MlKem1024.Encapsulated e = encapsulate(ek);
        byte[] ss = new MLKEMExtractor((MLKEMPrivateKeyParameters) kp.getPrivate()).extractSecret(e.ct());
        return Arrays.equals(ss, e.ss());
    }
}
