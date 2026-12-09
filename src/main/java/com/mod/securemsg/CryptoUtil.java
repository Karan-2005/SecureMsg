package com.mod.securemsg;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.Arrays;

public final class CryptoUtil {
    private static final SecureRandom RNG = new SecureRandom();
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private CryptoUtil() {}

    public static byte[] random(int n) { byte[] b = new byte[n]; RNG.nextBytes(b); return b; }

    // ---------- RSA ----------
    public static KeyPair rsaKeyPair() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048, RNG);
        return g.generateKeyPair();
    }

    public static PublicKey publicKey(byte[] der) throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    public static PrivateKey privateKey(byte[] der) throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    static byte[] rsa(int mode, Key key, byte[] data) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
        c.init(mode, key, OAEP);
        return c.doFinal(data);
    }

    // ---------- Message: AES-256-CTR + HMAC-SHA256 (encrypt-then-MAC), keys wrapped with RSA ----------
    public record Sealed(byte[] wrappedKey, byte[] iv, byte[] ciphertext, byte[] mac) {}

    public static Sealed seal(String plaintext, PublicKey recipient) throws GeneralSecurityException {
        byte[] encKey = random(32), macKey = random(32), iv = random(16);
        try {
            byte[] ct = aesCtr(Cipher.ENCRYPT_MODE, encKey, iv, plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] mac = hmac(macKey, iv, ct);
            byte[] wrapped = rsa(Cipher.ENCRYPT_MODE, recipient, concat(encKey, macKey));
            return new Sealed(wrapped, iv, ct, mac);
        } finally {
            Arrays.fill(encKey, (byte) 0);
            Arrays.fill(macKey, (byte) 0);
        }
    }

    public static String open(Sealed s, PrivateKey sk) throws GeneralSecurityException {
        byte[] keys = rsa(Cipher.DECRYPT_MODE, sk, s.wrappedKey());
        byte[] encKey = Arrays.copyOfRange(keys, 0, 32), macKey = Arrays.copyOfRange(keys, 32, 64);
        try {
            if (!MessageDigest.isEqual(hmac(macKey, s.iv(), s.ciphertext()), s.mac()))
                throw new GeneralSecurityException("MAC check failed - message was tampered with");
            return new String(aesCtr(Cipher.DECRYPT_MODE, encKey, s.iv(), s.ciphertext()), StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(keys, (byte) 0);
            Arrays.fill(encKey, (byte) 0);
            Arrays.fill(macKey, (byte) 0);
        }
    }

    static byte[] aesCtr(int mode, byte[] key, byte[] iv, byte[] data) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        return c.doFinal(data);
    }

    static byte[] hmac(byte[] key, byte[]... parts) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] p : parts) m.update(p);
        return m.doFinal();
    }

    // ---------- Passwords + private key at rest ----------
    public static byte[] pbkdf2(char[] password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, 210_000, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    public static byte[] aesGcm(int mode, byte[] key, byte[] iv, byte[] data) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return c.doFinal(data);
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
}
