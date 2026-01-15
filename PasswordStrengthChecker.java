import java.io.FileWriter;
import java.io.IOException;
import java.time.LocalDateTime;
import java.util.Scanner;
import java.util.regex.Pattern;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

class PasswordStrengthChecker {

    private static final int MIN_LENGTH = 8;
    private static final int MAX_LENGTH = 32;

    private static final String[] COMMON_PASSWORDS = {
            "password", "123456", "qwerty", "admin",
            "welcome", "password123", "abc123"
    };

    // ---------- Password Rules ----------
    private static boolean checkLength(String password) {
        return password.length() >= MIN_LENGTH && password.length() <= MAX_LENGTH;
    }

    private static boolean hasUppercase(String password) {
        return Pattern.compile("[A-Z]").matcher(password).find();
    }

    private static boolean hasLowercase(String password) {
        return Pattern.compile("[a-z]").matcher(password).find();
    }

    private static boolean hasDigit(String password) {
        return Pattern.compile("[0-9]").matcher(password).find();
    }

    private static boolean hasSpecialChar(String password) {
        return Pattern.compile("[!@#$%^&*(),.?\":{}|<>]").matcher(password).find();
    }

    private static boolean isCommonPassword(String password) {
        for (String common : COMMON_PASSWORDS) {
            if (password.equalsIgnoreCase(common)) {
                return true;
            }
        }
        return false;
    }

    // ---------- Strength Score ----------
    private static int calculateScore(String password) {
        int score = 0;

        if (checkLength(password)) score++;
        if (hasUppercase(password)) score++;
        if (hasLowercase(password)) score++;
        if (hasDigit(password)) score++;
        if (hasSpecialChar(password)) score++;
        if (!isCommonPassword(password)) score++;

        return score;
    }

    private static String getStrengthLevel(int score) {
        if (score <= 2) return "WEAK";
        else if (score <= 4) return "MEDIUM";
        else return "STRONG";
    }

    // ---------- Password Hashing ----------
    private static String hashPassword(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(password.getBytes());

            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                hexString.append(String.format("%02x", b));
            }
            return hexString.toString();

        } catch (NoSuchAlgorithmException e) {
            return "Hashing Error";
        }
    }

    // ---------- Logging ----------
    private static void logResult(String strength) {
        try (FileWriter writer = new FileWriter("password_log.txt", true)) {
            writer.write(LocalDateTime.now() + " - Password Strength: " + strength + "\n");
        } catch (IOException e) {
            System.out.println("Error writing log file.");
        }
    }

    // ---------- MAIN ----------
    public static void main(String[] args) {

        Scanner sc = new Scanner(System.in);

        System.out.println("=============================================");
        System.out.println("      ADVANCED PASSWORD STRENGTH CHECKER");
        System.out.println("=============================================");
        System.out.print("Enter your password: ");

        String password = sc.nextLine();

        int score = calculateScore(password);
        String strength = getStrengthLevel(score);

        System.out.println("\nPassword Strength Result:");
        System.out.println("-------------------------");
        System.out.println("Strength Level : " + strength);
        System.out.println("Score          : " + score + "/6");

        System.out.println("\nPassword securely hashed using SHA-256.");
        hashPassword(password);

        logResult(strength);
        System.out.println("Result logged successfully.");
        System.out.println("\nThank you for using the Password Strength Checker!");

        sc.close();
    }
}
