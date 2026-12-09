package com.mod.securemsg;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;

public class MessageService {
    private final UserService users;
    private final EmailService email;

    public MessageService(UserService users, EmailService email) {
        this.users = users;
        this.email = email;
    }

    public void send(UserService.Session from, String toUsername, String text) throws Exception {
        UserService.User to = users.find(toUsername);
        if (to == null) throw new IllegalArgumentException("No such user: " + toUsername);

        CryptoUtil.Sealed s = CryptoUtil.seal(text, to.publicKey());
        String sql = "INSERT INTO messages (sender_id,recipient_id,wrapped_key,iv,ciphertext,mac) VALUES (?,?,?,?,?,?)";
        try (Connection c = Db.get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setInt(1, from.id());
            ps.setInt(2, to.id());
            ps.setBytes(3, s.wrappedKey());
            ps.setBytes(4, s.iv());
            ps.setBytes(5, s.ciphertext());
            ps.setBytes(6, s.mac());
            ps.executeUpdate();
        }
        // Notification only - message content never goes over email
        email.notifyNewMessage(to.email(), from.username());
    }

    public List<String> inbox(UserService.Session me) throws Exception {
        List<String> out = new ArrayList<>();
        String sql = """
                SELECT m.id, u.username AS sender, m.wrapped_key, m.iv, m.ciphertext, m.mac, m.sent_at
                FROM messages m JOIN users u ON u.id = m.sender_id
                WHERE m.recipient_id = ? ORDER BY m.sent_at""";
        try (Connection c = Db.get()) {
            try (PreparedStatement ps = c.prepareStatement(sql)) {
                ps.setInt(1, me.id());
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        CryptoUtil.Sealed s = new CryptoUtil.Sealed(rs.getBytes("wrapped_key"),
                                rs.getBytes("iv"), rs.getBytes("ciphertext"), rs.getBytes("mac"));
                        String body;
                        try {
                            body = CryptoUtil.open(s, me.privateKey());
                        } catch (Exception e) {
                            body = "[could not decrypt: " + e.getMessage() + "]";
                        }
                        out.add("[" + rs.getTimestamp("sent_at") + "] " + rs.getString("sender") + ": " + body);
                    }
                }
            }
            try (PreparedStatement ps = c.prepareStatement("UPDATE messages SET is_read=TRUE WHERE recipient_id=?")) {
                ps.setInt(1, me.id());
                ps.executeUpdate();
            }
        }
        return out;
    }
}
