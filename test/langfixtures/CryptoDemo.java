import java.security.*;
import javax.crypto.*;
import io.jsonwebtoken.*;

public class CryptoDemo {
    void demo() throws Exception {
        MessageDigest a = MessageDigest.getInstance("SHA-256");
        MessageDigest b = MessageDigest.getInstance("MD5");
        Mac c = Mac.getInstance("HmacSHA256");
        Signature d = Signature.getInstance("SHA256withRSA");
        Signature e = Signature.getInstance("SHA256withECDSA");
        Signature f = Signature.getInstance("Ed25519");
        Cipher g = Cipher.getInstance("AES/GCM/NoPadding");
        Cipher h = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Cipher i = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        KeyPairGenerator j = KeyPairGenerator.getInstance("RSA");
        KeyPairGenerator k = KeyPairGenerator.getInstance("EC");
        KeyAgreement l = KeyAgreement.getInstance("X25519");
        SecretKeyFactory m = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        MessageDigest n = MessageDigest.getInstance(name);
        String o = Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact();
        String p = Jwts.builder().signWith(key, Jwts.SIG.ES384).compact();
        MessageDigest q = MessageDigest.getInstance("SHA-1"); // cupel: ignore
    }
}
