package com.mod.securemsg;

import javax.crypto.Cipher;
import java.security.*;
import java.sql.*;
import java.util.Arrays;

public class UserService {

    public record User(int id, String username, String email, PublicKey publicKey) {}
    public record Session(int id, String username, PrivateKey privateKey) {}

    public void register(String username, String email, char[] password) throws Exception {
        KeyPair kp = CryptoUtil.rsaKeyPair();
        byte[] pwSalt = CryptoUtil.random(16), pkSalt = CryptoUtil.random(16), pkIv = CryptoUtil.random(12);
        byte[] pwHash = CryptoUtil.pbkdf2(password, pwSalt);
        byte[] wrapKey = CryptoUtil.pbkdf2(password, pkSalt);
        byte[] encPriv = CryptoUtil.aesGcm(Cipher.ENCRYPT_MODE, wrapKey, pkIv, kp.getPrivate().getEncoded());
        Arrays.fill(wrapKey, (byte) 0);

        String sql = "INSERT INTO users (username,email,pw_hash,pw_salt,public_key,enc_private_key,pk_salt,pk_iv) VALUES (?,?,?,?,?,?,?,?)";
        try (Connection c = Db.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, username);
            ps.setString(2, email);
            ps.setBytes(3, pwHash);
            ps.setBytes(4, pwSalt);
            ps.setBytes(5, kp.getPublic().getEncoded());
            ps.setBytes(6, encPriv);
            ps.setBytes(7, pkSalt);
            ps.setBytes(8, pkIv);
            ps.executeUpdate();
        }
    }

    public Session login(String username, char[] password) throws Exception {
        String sql = "SELECT id,pw_hash,pw_salt,enc_private_key,pk_salt,pk_iv FROM users WHERE username=?";
        try (Connection c = Db.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) throw new SecurityException("Invalid username or password");
                byte[] hash = CryptoUtil.pbkdf2(password, rs.getBytes("pw_salt"));
                if (!MessageDigest.isEqual(hash, rs.getBytes("pw_hash")))
                    throw new SecurityException("Invalid username or password");

                byte[] wrapKey = CryptoUtil.pbkdf2(password, rs.getBytes("pk_salt"));
                byte[] privDer = CryptoUtil.aesGcm(Cipher.DECRYPT_MODE, wrapKey,
                        rs.getBytes("pk_iv"), rs.getBytes("enc_private_key"));
                Arrays.fill(wrapKey, (byte) 0);
                return new Session(rs.getInt("id"), username, CryptoUtil.privateKey(privDer));
            }
        }
    }

    public User find(String username) throws Exception {
        String sql = "SELECT id,username,email,public_key FROM users WHERE username=?";
        try (Connection c = Db.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                return new User(rs.getInt("id"), rs.getString("username"), rs.getString("email"),
                        CryptoUtil.publicKey(rs.getBytes("public_key")));
            }
        }
    }
}
