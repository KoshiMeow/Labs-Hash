
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.io.*;

public class LabHash1{

    //потрібні константи
    private static final int runs = 200;//не менше 100 запусків тому буде 200
    private static final int preimageLength = 16;//довжина усіченого гешу для атаки прообразів
    private static final int birthdayLength = 32;//довжина усіченого гешу для атаки дн

    private static final Random RANDOM = new Random();

    private static final char[] alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".toCharArray();//алфавіт випадкових суфіксів
    private static final char[] HEX = "0123456789ABCDEF".toCharArray();//алфавіт для переводу у HEX
    record Item(long number, String message, String hash) {}//структура для збереження ID повідомлення+самого повідомлення +його гешу
    record AttackResult(long count,Item firstCollisionA,Item firstCollisionB,List<Item> sample) {}//структура для збереження результату атаки

    //MD5
    private static byte[] md5(String message) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");//MD5 в Java
            return md.digest(message.getBytes(StandardCharsets.UTF_8));//перетворили текст на масив байтів в UTF_8
        } catch (NoSuchAlgorithmException e) {throw new IllegalStateException(e);}
    }


    //обрізаємо MD5 до останніх 16 або 32 бітів; нормальна MD5 має 128 біт
    private static String cutHash(String message,int length) {
        byte[] hash = md5(message);
        int bytes = length / 8;
        StringBuilder result = new StringBuilder();//для переводу у рядок
        for (int i = hash.length - bytes;i < hash.length; i++) {
            int value = hash[i] & 0xff;
            result.append(HEX[value >>> 4]);
            result.append(HEX[value & 15]);
        }
        return result.toString();
    }

    //генеруємо суфікс заданої довжини
    private static String suffix(int length) {
        StringBuilder result = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            result.append(alphabet[RANDOM.nextInt(alphabet.length)]);
        }

        return result.toString();
    }

    //функція для зміни повідомлення для другого варіанта атаки
    private static String  mutateMessage(String message) {
        StringBuilder result = new StringBuilder(message);//копіюємо текст і позиції і працюємо з копіями
        List<Integer> positions = new ArrayList<>();
        for (int i = 0; i < result.length(); i++) {
            positions.add(i);
        }
        Collections.shuffle(positions, RANDOM);

        int changes = 1 + RANDOM.nextInt(result.length()-1);//обрали кількість символів які будемо міняти

        for (int i = 0; i < changes; i++) {
            int position = positions.get(i);
            char oldChar = result.charAt(position);
            char newChar;
            do {newChar = alphabet[RANDOM.nextInt(alphabet.length)];
            } while (newChar == oldChar);//щоб не поміняти на такий же символ
            result.setCharAt(position, newChar);
        }
        return result.toString();
    }

//АТАКИ

    //Атака пошуку прообразу із додаванням послідовних нат чисел
    private static AttackResult preimageNumbers(String originalMessage,int length,boolean keepSample) {
        String targetHash = cutHash(originalMessage, length);
        long count = 0;
        List<Item> sample = new ArrayList<>();

        while (true) {
            count++;
            String candidateMessage = originalMessage + count;//повідомлення+натуральне число
            Item candidate = new Item(count,candidateMessage,cutHash(candidateMessage, length));
            if (keepSample && sample.size() < 30) {sample.add(candidate);}//для зберігання статистики в мейн
            if (candidate.hash().equals(targetHash)) {return new AttackResult(count,candidate,null,sample);}
        }
    }

    //Атака пошуку прообразу із додаванням модифікацією повідомлення    
    private static AttackResult preimageRandom(String originalMessage,int length,boolean keepSample) {
    String targetHash = cutHash(originalMessage, length);
    long count = 0;
    List<Item> sample = new ArrayList<>();
    Set<String> usedMessages = new HashSet<>();
    usedMessages.add(originalMessage);

    while (true) {
        String candidateMessage = mutateMessage(originalMessage);
        if (!usedMessages.add(candidateMessage)) {continue;}
        count++;
        Item candidate = new Item(count,candidateMessage,cutHash(candidateMessage, length));

        if (keepSample && sample.size() < 30) {sample.add(candidate);}
        if (candidate.hash().equals(targetHash)) {return new AttackResult(count,candidate,null,sample);}
    }
    }

    //Атака дня народження із додаванням послідовних нат чисел
    private static AttackResult birthdayNumbers(String originalMessage,int length,boolean keepSample) {

    long count = 0;
    Map<String, Item> seen = new HashMap<>();
    List<Item> sample = new ArrayList<>();
    Item originalItem = new Item(0,originalMessage,cutHash(originalMessage, length));
    seen.put(originalItem.hash(), originalItem);
    if (keepSample) {sample.add(originalItem);}

    while (true) {
        count++;
        String candidateMessage = originalMessage + count;
        Item candidate = new Item(count,candidateMessage,cutHash(candidateMessage, length));
        if (keepSample && sample.size() < 30) {sample.add(candidate);}
        Item previous = seen.get(candidate.hash());
        if (previous != null) {
            return new AttackResult(count,previous,candidate,sample);
        }
        seen.put(candidate.hash(), candidate);
    }
    }

    //Атака днів народження із додаванням модифікацією повідомлення 
    private static AttackResult birthdayRandom(String originalMessage,int length,boolean keepSample) {
    long count = 0;
    Map<String, Item> seen = new HashMap<>();
    Set<String> usedMessages = new HashSet<>();
    List<Item> sample = new ArrayList<>();
    Item originalItem = new Item(0,originalMessage,cutHash(originalMessage, length));
    seen.put(originalItem.hash(), originalItem);
    usedMessages.add(originalMessage);
    if (keepSample) {sample.add(originalItem);}

    while (true) {
        String candidateMessage = mutateMessage(originalMessage);
        if (!usedMessages.add(candidateMessage)) {continue;}
        count++;
        Item candidate = new Item(count,candidateMessage,cutHash(candidateMessage, length));
        if (keepSample && sample.size() < 30) {sample.add(candidate);}
        Item previous = seen.get(candidate.hash());
        if (previous != null) {
            return new AttackResult(count,previous,candidate,sample);
        }
        seen.put(candidate.hash(), candidate);
    }
    }


//УСІЛЯКІ СТАТИСТИЧНІ ЗНАЧЕННЯ
    //маточікування
    private static double firstMoment(long[] values) {
        double sum = 0;
        for (long value : values) {sum += value;}
        return sum / values.length;
    }

    //дисперсія
    private static double secondMoment(long[] values) {
        double average = firstMoment(values);
        double sum = 0;
        for (long value : values) {sum += Math.pow(value - average, 2);}
        return sum / (values.length - 1);//на n-1 бо вибіркова дисперсія
    }

    //довірчий інтервал
    private static double[] confidenceInterval(long[] values) {

        double average = firstMoment(values);
        double d = secondMoment(values);
        double standardError = Math.sqrt(d / values.length);
        double t = 1.972;//критичне значення для 200-1=199 степеней свободи
        double margin = t * standardError;
        return new double[] {average - margin,average + margin};
    }

    //запис статистики у файл
    private static void writeStats(String fileName,String[] names,long[][] results) throws IOException {
        try (PrintWriter writer = new PrintWriter(new OutputStreamWriter(new FileOutputStream(fileName),StandardCharsets.UTF_8))) {
            writer.println("Attack, First Moment, Second Moment, CI Lower, CI Upper");
            for (int i = 0; i < names.length; i++) {
                double average = firstMoment(results[i]);
                double d = secondMoment(results[i]);
                double[] ci = confidenceInterval(results[i]);
                writer.printf(Locale.US,"%s,%.4f,%.4f,%.4f,%.4f%n",names[i],average,d,ci[0],ci[1]);
            }
        }
    }

    //запис кількості ітерацій у файл
    private static void writeCounts(String fileName,String[] names,long[][] results) throws IOException {
        try (PrintWriter writer = new PrintWriter(new OutputStreamWriter(new FileOutputStream(fileName),StandardCharsets.UTF_8))) {
            writer.println("Attack,Run,Iterations");
            for (int i = 0; i < names.length; i++) {
                for (int j = 0; j < results[i].length; j++) {
                    writer.printf("%s,%d,%d%n",names[i],j + 1,results[i][j]);
                }
            }
        }
    }

    //запис інфи про перший запуск у файл
    private static void writeFirstRunDetails(String fileName,String[] names,AttackResult[] results,String[] originalMessages) throws IOException {
        try (PrintWriter writer = new PrintWriter(new FileWriter(fileName))) {
            for (int i = 0; i < names.length; i++) {
                AttackResult result = results[i];
                int bits;
                if (names[i].startsWith("Preimage")) {bits = preimageLength;} 
                else {bits = birthdayLength;}
                writer.println(names[i]);
                String originalMessage = originalMessages[i];
                writer.println("\nOriginal message: " + originalMessage);//записали оригінальне повідомлення
                StringBuilder fullHash = new StringBuilder();
                for (byte b : md5(originalMessage)) {
                    int value = b & 0xFF;
                    fullHash.append(HEX[value >>> 4]);
                    fullHash.append(HEX[value & 0x0F]);}
                writer.println("\nFull MD5: " + fullHash);//записали повний геш
                writer.println("\nSmaller MD5 (" + bits + " bits): " + cutHash(originalMessage, bits));//записали обрізаний геш
                writer.println("\nIterations: " + result.count());

                writer.println("\nFirst checked messages:");//перші 30
                for (Item item : result.sample()) {
                writer.println("ID: " + item.number());
                writer.println("Message: " + item.message());
                writer.println("Hash: " + item.hash());
                writer.println();
                }

                //результати атаки
                if (names[i].startsWith("Preimage")) {
                    writer.println("Found preimage:");
                    writer.println("ID: " + result.firstCollisionA().number());
                    writer.println("Message: " + result.firstCollisionA().message());
                    writer.println("Hash: "+ result.firstCollisionA().hash());} 
                else {
                    writer.println("Found collision:");
                    writer.println("\nFirst one:");
                    writer.println("ID: "+ result.firstCollisionA().number());
                    writer.println("Message: " + result.firstCollisionA().message());
                    writer.println("Hash: "+ result.firstCollisionA().hash());

                    writer.println("\nSecond one:");
                    writer.println("ID: "+ result.firstCollisionB().number());
                    writer.println("Message: "+ result.firstCollisionB().message());
                    writer.println("Hash: "+ result.firstCollisionB().hash());}

                writer.println("\n");
            }
    }
}


//нарешті мейн
    public static void main(String[] args) throws IOException {
        Scanner scanner = new Scanner(System.in, "UTF-8");
        System.out.print("Enter your full name: ");
        String fullName = scanner.nextLine().trim();
        while (fullName.isEmpty()) {
        System.out.println("Full name can't be empty!");
        fullName = scanner.nextLine().trim();
        }
        //зберігаємо результати
        long[] preimageNumbersResults = new long[runs];
        long[] preimageRandomResults = new long[runs];
        long[] birthdayNumbersResults = new long[runs];
        long[] birthdayRandomResults = new long[runs];
        //деталі першого запуску
        AttackResult firstPreimageNumbers = null;
        AttackResult firstPreimageRandom = null;
        AttackResult firstBirthdayNumbers = null;
        AttackResult firstBirthdayRandom = null;
        String[] firstRunOriginalMessages = new String[4];

        for (int run = 0; run < runs; run++) {
            System.out.println("Experiment number "+ (run + 1) + " / " + runs);
            String preimageSuffix = suffix(12);//суфікс для атаки прообразу
            String birthdaySuffix;//суфікс для атаки дн, різні за умовою лабки
            do {birthdaySuffix = suffix(12);} while (birthdaySuffix.equals(preimageSuffix));
            //початкові повідомлення
            String preimageFirst = fullName + preimageSuffix; 
            String birthdayFirst = fullName+ birthdaySuffix;
            //запуск атак
            AttackResult result1 = preimageNumbers(preimageFirst,preimageLength,run == 0);
            preimageNumbersResults[run] = result1.count();
            AttackResult result2 = preimageRandom(preimageFirst,preimageLength,run == 0);
            preimageRandomResults[run] = result2.count();
            AttackResult result3 = birthdayNumbers(birthdayFirst,birthdayLength,run == 0);
            birthdayNumbersResults[run] = result3.count();
            AttackResult result4 = birthdayRandom(birthdayFirst,birthdayLength,run == 0);
            birthdayRandomResults[run] = result4.count();
        
            if (run == 0) {
                firstPreimageNumbers = result1;
                firstPreimageRandom = result2;
                firstBirthdayNumbers = result3;
                firstBirthdayRandom = result4;

                firstRunOriginalMessages[0] = preimageFirst;
                firstRunOriginalMessages[1] = preimageFirst;
                firstRunOriginalMessages[2] = birthdayFirst;
                firstRunOriginalMessages[3] = birthdayFirst;
            }//зберегли деталі першого запуску
        }

        String[] attackNames = {"Preimage Numbers","Preimage Random","Birthday Numbers","Birthday Random"};
        long[][] allResults = {preimageNumbersResults,preimageRandomResults,birthdayNumbersResults,birthdayRandomResults};
        AttackResult[] firstRunResults = {firstPreimageNumbers,firstPreimageRandom,firstBirthdayNumbers,firstBirthdayRandom};
        File directory = new File("hash_results");//створюємо папку
        if (!directory.exists()) {directory.mkdirs();}
        writeCounts("hash_results/experiment_counts.csv",attackNames,allResults);
        writeStats("hash_results/statistics.csv",attackNames,allResults);
        writeFirstRunDetails("hash_results/first_run_details.txt",attackNames,firstRunResults, firstRunOriginalMessages);
        System.out.println("All results is in hash_results.");
        scanner.close();
    }
}