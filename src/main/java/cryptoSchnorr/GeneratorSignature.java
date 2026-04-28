package cryptoSchnorr;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.SecureRandom;

public class GeneratorSignature {
    private BigInteger p, q, g, x, y;

    public GeneratorSignature(BigInteger p, BigInteger q) {
        this.p = p;
        this.q = q;
        this.g = findGenerator(p, q);

        SecureRandom random = new SecureRandom();
        // Losujemy x z zakresu <1, q-1>
        this.x = new BigInteger(q.bitLength(), random).mod(q.subtract(BigInteger.ONE)).add(BigInteger.ONE);

        // Obliczamy y = g^x mod p
        this.y = g.modPow(x, p);
    }

    public GeneratorSignature(BigInteger p, BigInteger q, BigInteger x) {
        this.p = p;
        this.q = q;
        this.x = x;
        this.g = findGenerator(p, q);
        this.y = g.modPow(x, p);
    }

    // Metoda pomocnicza do znalezienia generatora g
    public static BigInteger findGenerator(BigInteger p, BigInteger q) {
        BigInteger exponent = p.subtract(BigInteger.ONE).divide(q);
        BigInteger h = BigInteger.TWO;
        BigInteger g;

        while (true) {
            g = h.modPow(exponent, p);
            if (g.compareTo(BigInteger.ONE) > 0) {
                return g;
            }
            h = h.add(BigInteger.ONE);
        }
    }

    // Metoda podpisująca wiadomość
    public BigInteger[] sign(String data) throws Exception {
        SecureRandom random = new SecureRandom();

        BigInteger k;
        do {
            k = new BigInteger(q.bitLength(), random);
        } while (k.compareTo(BigInteger.ONE) <= 0 || k.compareTo(q) >= 0);

        // r = g^k mod p
        BigInteger r = g.modPow(k, p);

        MessageDigest md = MessageDigest.getInstance("SHA-256");

        byte[] hash = md.digest((r.toString() + data).getBytes());

        BigInteger e = new BigInteger(1, hash).mod(q);

        BigInteger s = k.subtract(x.multiply(e)).mod(q);
        if (s.signum() < 0) s = s.add(q);

        return new BigInteger[]{r, s};
    }

    public BigInteger getX() { return x; }
    public BigInteger getY() { return y; }
    public BigInteger getG() { return g; }
}