package com.mod.securemsg;

import java.io.Console;
import java.util.Arrays;
import java.util.Scanner;

public class Main {
    static final Scanner in = new Scanner(System.in);

    public static void main(String[] args) {
        UserService users = new UserService();
        MessageService msgs = new MessageService(users, new EmailService());
        UserService.Session session = null;

        while (true) {
            System.out.println(session == null
                    ? "\n1) Register  2) Login  0) Exit"
                    : "\n[" + session.username() + "] 1) Send  2) Inbox  3) Logout  0) Exit");
            String choice = prompt("> ");
            try {
                if (choice.equals("0")) return;
                if (session == null) {
                    if (choice.equals("1")) {
                        String u = prompt("Username: "), e = prompt("Email: ");
                        char[] pw = password();
                        users.register(u, e, pw);
                        Arrays.fill(pw, '\0');
                        System.out.println("Registered.");
                    } else if (choice.equals("2")) {
                        String u = prompt("Username: ");
                        char[] pw = password();
                        session = users.login(u, pw);
                        Arrays.fill(pw, '\0');
                        System.out.println("Logged in.");
                    }
                } else {
                    switch (choice) {
                        case "1" -> {
                            String to = prompt("To: "), text = prompt("Message: ");
                            msgs.send(session, to, text);
                            System.out.println("Sent (encrypted).");
                        }
                        case "2" -> {
                            var list = msgs.inbox(session);
                            if (list.isEmpty()) System.out.println("Inbox empty.");
                            list.forEach(System.out::println);
                        }
                        case "3" -> session = null;
                        default -> {}
                    }
                }
            } catch (Exception ex) {
                System.out.println("Error: " + ex.getMessage());
            }
        }
    }

    static String prompt(String p) { System.out.print(p); return in.nextLine().trim(); }

    static char[] password() {
        Console c = System.console();
        return c != null ? c.readPassword("Password: ") : prompt("Password: ").toCharArray();
    }
}
