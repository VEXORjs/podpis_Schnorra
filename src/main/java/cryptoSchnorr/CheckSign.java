package cryptoSchnorr;

import java.math.BigInteger;
import java.security.MessageDigest;

public class CheckSign {
    public boolean verify(BigInteger p, BigInteger q, BigInteger g, BigInteger y, BigInteger[] sign, String data) throws Exception {
        BigInteger r = sign[0];
        BigInteger s = sign[1];

        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest((r.toString() + data).getBytes());

        BigInteger e = new BigInteger(1, hash).mod(q);

        BigInteger v = g.modPow(s, p)
                .multiply(y.modPow(e, p))
                .mod(p);

        return v.equals(r);
    }
}