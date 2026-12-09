CREATE DATABASE IF NOT EXISTS securemsg;
USE securemsg;

CREATE TABLE IF NOT EXISTS users (
  id              INT AUTO_INCREMENT PRIMARY KEY,
  username        VARCHAR(50)  NOT NULL UNIQUE,
  email           VARCHAR(255) NOT NULL,
  pw_hash         VARBINARY(32) NOT NULL,
  pw_salt         VARBINARY(16) NOT NULL,
  public_key      VARBINARY(600) NOT NULL,   -- RSA public key (X.509)
  enc_private_key BLOB NOT NULL,             -- RSA private key, AES-GCM encrypted with password-derived key
  pk_salt         VARBINARY(16) NOT NULL,
  pk_iv           VARBINARY(12) NOT NULL,
  created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS messages (
  id           BIGINT AUTO_INCREMENT PRIMARY KEY,
  sender_id    INT NOT NULL,
  recipient_id INT NOT NULL,
  wrapped_key  VARBINARY(512) NOT NULL,  -- AES+HMAC keys encrypted with recipient's RSA key
  iv           VARBINARY(16)  NOT NULL,
  ciphertext   MEDIUMBLOB     NOT NULL,
  mac          VARBINARY(32)  NOT NULL,
  is_read      BOOLEAN DEFAULT FALSE,
  sent_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (sender_id)    REFERENCES users(id),
  FOREIGN KEY (recipient_id) REFERENCES users(id),
  INDEX idx_recipient (recipient_id)
);
