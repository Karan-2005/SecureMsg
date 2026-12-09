package com.mod.securemsg;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public final class Db {
    private Db() {}

    public static Connection get() throws SQLException {
        return DriverManager.getConnection(
                env("DB_URL", "jdbc:mysql://localhost:3306/securemsg"),
                env("DB_USER", "root"),
                env("DB_PASS", ""));
    }

    static String env(String key, String def) {
        String v = System.getenv(key);
        return (v == null || v.isBlank()) ? def : v;
    }
}
