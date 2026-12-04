import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Scanner;

public class ZeroAttack {
    
    private static final Scanner scanner = new Scanner(System.in);
    private static final SecureRandom random = new SecureRandom();
    private static final BigInteger TWO = BigInteger.valueOf(2);

//деякі допоміжні функції
    //Generate T для початку атаки
    private static BigInteger GenerateT(BigInteger n) {
        BigInteger t;
        do {t = new BigInteger(n.bitLength(), random);} 
        while (t.signum() <= 0 ||t.compareTo(n) >= 0 ||!t.gcd(n).equals(BigInteger.ONE));
        return t;
    }

    //перевірка чи дільник нетривіальний
    private static boolean isNonTrivial(BigInteger factor,BigInteger n) {
        return factor.compareTo(BigInteger.ONE) > 0 && factor.compareTo(n) < 0;//не 1 не n
    }

//сама атака
    private static void Attack() {

        System.out.println("\nZERO-KNOWLEDGE PROTOCOL ATTACK");
        BigInteger n = readHex(scanner, "Enter modulus n: ");

        if (n.signum() <= 0 || !n.testBit(0)) {
            throw new IllegalArgumentException("Modulus must be a positive odd number.");
        }

        int counter = 0;//рахує спроби
        while (true) {
            counter++;
            BigInteger t = GenerateT(n);//генеруємо t
            BigInteger y = t.multiply(t).mod(n);//y = t^2 mod n

            System.out.println("\nAttempt " + counter);
            printHex("t", t);
            printHex("y", y);
            System.out.println("\nSend y to the server.");
            BigInteger z = readHex(scanner, "Enter server response z: ");//потенційний корінь

            if (z.signum() < 0 || z.compareTo(n) >= 0) {
                System.out.println("Invalid z!");
                continue;
            }

            BigInteger factor1 = t.add(z).gcd(n);
            BigInteger factor2 = t.subtract(z).gcd(n);
            printHex("gcd(t + z, n)", factor1);
            printHex("gcd(t - z, n)", factor2);
            BigInteger p = null;//початкові значення p q
            BigInteger q = null;

            if (isNonTrivial(factor1, n)) {
                p = factor1;
                q = n.divide(p);

            } else if (isNonTrivial(factor2, n)) {
                p = factor2;
                q = n.divide(p);
            }

            if (p != null && q != null) {
                if (p.multiply(q).equals(n)) {
                    System.out.println("\nAttack successfull :3");
                    System.out.println("Number of attempts: " + counter);
                    printHex("p", p);
                    printHex("q", q);
                    printHex("p * q", p.multiply(q));
                    return;
                }
            }
            System.out.println("\nAttack unsuccessful. Generating new t...");
        }
    }

    //для роботи з hex
    private static String toHex(BigInteger value) {
        return value.toString(16).toUpperCase();
    }
    private static void printHex(String label, BigInteger value) {
        System.out.println(label + " = 0x" + toHex(value));
    }

    private static BigInteger readHex(Scanner scanner, String message) {
        System.out.print(message);

        String input = scanner.nextLine().trim();

        if (input.startsWith("0x") || input.startsWith("0X")) {
            input = input.substring(2);
        }//якщо ввели 0x, прибираємо 

        if (input.isEmpty()) {
            throw new IllegalArgumentException("HEX value cannot be empty!");
        }

        return new BigInteger(input, 16);
    }

//мейн
public static void main(String[] args) {
    System.out.println("Zero-Knowledge Protocol Attack");
    Attack();
    scanner.close();
}
}

