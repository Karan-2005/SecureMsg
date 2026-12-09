package com.mod.securemsg;

import jakarta.mail.*;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import java.util.Properties;

public class EmailService {
    private final Session session;
    private final String from;

    public EmailService() {
        String host = Db.env("SMTP_HOST", "");
        this.from = Db.env("MAIL_FROM", Db.env("SMTP_USER", ""));
        if (host.isEmpty()) { session = null; return; }   // email disabled

        Properties p = new Properties();
        p.put("mail.smtp.host", host);
        p.put("mail.smtp.port", Db.env("SMTP_PORT", "587"));
        p.put("mail.smtp.auth", "true");
        p.put("mail.smtp.starttls.enable", "true");
        String user = Db.env("SMTP_USER", ""), pass = Db.env("SMTP_PASS", "");
        session = Session.getInstance(p, new Authenticator() {
            @Override protected PasswordAuthentication getPasswordAuthentication() {
                return new PasswordAuthentication(user, pass);
            }
        });
    }

    public void notifyNewMessage(String to, String sender) {
        if (session == null) return;
        try {
            Message m = new MimeMessage(session);
            m.setFrom(new InternetAddress(from));
            m.setRecipients(Message.RecipientType.TO, InternetAddress.parse(to));
            m.setSubject("New secure message");
            m.setText("You have a new encrypted message from " + sender + ". Log in to read it.");
            Transport.send(m);
        } catch (MessagingException e) {
            System.err.println("Email notification failed: " + e.getMessage());
        }
    }
}
