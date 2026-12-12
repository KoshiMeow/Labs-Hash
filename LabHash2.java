import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.DigestException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Locale;
import java.util.Scanner;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class LabHash2 {
    //константи
    private static final int runs = 10000; 
    private static final String file = "hellman_results.csv";//файл з результатами
    private static final int threads = Runtime.getRuntime().availableProcessors();//будуємо таблички потоково для прискорення роботи
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final char[] HEX = "0123456789ABCDEF".toCharArray();
    private static final int[][] K_POWERS = {
            {20, 22, 24},    //1
            {10, 12, 14}     //2
    };
    private static final int[] L_POWERS = {10, 11, 12};
    //константи специфічно для головного потоку, для інших потоків вводимо їх окремо
    private static final MessageDigest MD5 = createMD5();
    //private static final byte[] RMassive = new byte[16];//масив для збереження значень R(x)
    //private static final byte[] MD5RMassive = new byte[16];//масив для збереження значень повного MD5(R(x))

    //лічильники
    private static long hashCount = 0;//кількість обчислень F(x)=h(R(x))
    private static long lookupCount = 0;//кількість звернень до таблиці

    //клас таблиць
    private static final class Table {byte[] salt; long[] pairs;}

    //пара (xi0, xiL)
    private static long pairX(int start, int end) {return ((long) end << 32) | (start & 0xffffffffL);}

    //клас для статистики
    private static final class Stats {
        int successful; 
        int tablesBuilt;
        long buildMs;
        long searchMs;
        long totalLookups;
        long totalSearchHashes;
        byte[][] preimages = new byte[runs][];
        long[] lookups = new long[runs];
        long[] hashes = new long[runs];
    }

    //клас потоку
    private static final class threadContext {

        final MessageDigest md = createMD5();
        final byte[] RMassive = new byte[16];
        final byte[] MD5RMassive = new byte[16];
        long hashCount;
        long lookupCount;
        void setSalt(byte[] salt) {System.arraycopy(salt, 0,RMassive, 0, 12);}
        int next(int x) {
            RMassive[12] = (byte) (x >>> 24);
            RMassive[13] = (byte) (x >>> 16);
            RMassive[14] = (byte) (x >>> 8);
            RMassive[15] = (byte) x;
            md.update(RMassive);
            try {md.digest(MD5RMassive,0,MD5RMassive.length);} 
            catch (DigestException e) {throw new IllegalStateException(e);}
            hashCount++;
            return cutHash(MD5RMassive);
        }

        byte[] preimageOf(int x) {
            byte[] result = RMassive.clone();
            result[12] = (byte) (x >>> 24);
            result[13] = (byte) (x >>> 16);
            result[14] = (byte) (x >>> 8);
            result[15] = (byte) x;
            return result;
        }
    }

    private static final ThreadLocal<threadContext> WORKER = ThreadLocal.withInitial(threadContext::new);

//MD5-функції
    private static MessageDigest createMD5() {
        try { return MessageDigest.getInstance("MD5"); }
        catch (NoSuchAlgorithmException e) { throw new ExceptionInInitializerError(e); }
    }

    private static int cutHash(byte[] hash) {//усічення гешу до 32 біт = 4 байт
        return ((hash[12] & 0xff) << 24) | ((hash[13] & 0xff) << 16)| ((hash[14] & 0xff) << 8)  |  (hash[15] & 0xff);
    }

    private static int hashMessage(byte[] message) {
        return cutHash(MD5.digest(message));
    }


//АЛГОРИТМ 1 - ПОБУДОВА ТАБЛИЦІ
    private static Table buildTable(int K, int L, ExecutorService pool) {
        Table table = new Table(); 
        table.salt = new byte[12];
        RANDOM.nextBytes(table.salt);//хочемо різні солі для кожної таблиці
        table.pairs = new long[K]; //K пар (xi0,xiL)
        int taskCount = Math.min(threads, K);//кількість потоків має бути не більшою за кількість ланцюгів К і офк не більше за кількість ядер
        List<Future<?>> tasks = new ArrayList<>();//список помилок на всяк випадок
        try {
            for (int t = 0; t < taskCount; t++) {//потік t буде відповідати за ланцюги з номерами [from, to)
                final int from = (int) ((long) K*t/taskCount);
                final int to = (int) ((long) K*(t+1)/taskCount);
                tasks.add(pool.submit(() -> {
                    threadContext ctx = WORKER.get();
                    ctx.setSalt(table.salt);
                    for (int i = from; i < to; i++) {
                        int start = RANDOM.nextInt();//xi0
                        int x = start;
                        for (int j = 0; j < L; j++) {//xi,j+1= h(R(xi,j))
                            x = ctx.next(x);
                        }
                            table.pairs[i] = pairX(start, x);//(xi0, xiL)
                        }
                }));
            }
            for (Future<?> task : tasks) {task.get();}//ловимо помилки якщо є

        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        } catch (ExecutionException e) {
            throw new IllegalStateException(e.getCause());
        } 
        Arrays.sort(table.pairs);//сортування за xiL для бінарного пошуку в алгоритмі 2, ось такий от форшедовінг
        return table;
    }
//АЛГОРИТМ 2 - ПОШУК ПРООБРАЗУ 
    private static byte[] searchOneTable(int h, Table table, int L, threadContext ctx) {
        long[] a = table.pairs;//вже відсортовані у алгоритмі 1
        for (int i = L; i >= 1; i--) {
            int y = h;
            for (int j = i + 1; j <= L; j++) {y = ctx.next(y);}
            ctx.lookupCount++;
            long key = (long) y << 32;
            int low = 0;
            int high = a.length;
            while (low < high) {
            int mid = (low + high) >>> 1;
            if (a[mid] < key) {low = mid + 1;} 
            else {high = mid;}
            }
            for (int idx = low;idx < a.length && (int) (a[idx] >>> 32) == y;idx++) {
                int x = (int) a[idx];
                for (int j = 1; j < i; j++) {x = ctx.next(x);}
                if (ctx.next(x) == h) {return ctx.preimageOf(x);}
            }
        }
        return null;
    }

//Одна атака із цільових 18. Шукаємо прообрази 10000 цілей і збираємо статистику
    private static Stats runAttack(int K, int L, int tableCount, int[] targets, ExecutorService pool) {//tableCount 1 або K
        Stats s = new Stats();//збираємо тут preimage, lookups, hashes для кожної цілі
        int remaining = runs;

        for (int t = 0; t < tableCount; t++) {
            if (remaining == 0) {break;}
            //будуємо таблицю
            long t0 = System.currentTimeMillis();//для фіксації часу побудови
            Table table = buildTable(K, L, pool);
            long buildMs = System.currentTimeMillis() - t0;
            s.buildMs += buildMs;
            s.tablesBuilt++;
            if (tableCount == 1) {
                System.out.println("Table take this time to create" + formatTime(buildMs) + ". Searching for preimage.");
            }
            //паралельний пошук
            t0 = System.currentTimeMillis();
            int taskCount = Math.min(threads, runs);
            List<Future<Long>> tasks = new ArrayList<>();
            for (int task = 0; task < taskCount; task++) {
                final int from =(int) ((long) runs * task / taskCount);
                final int to = (int) ((long) runs * (task + 1) / taskCount);
                tasks.add(pool.submit(() -> {
                    threadContext ctx = WORKER.get();
                    ctx.setSalt(table.salt);
                    long found = 0;
                    for (int i = from; i < to; i++) {
                        if (s.preimages[i] != null){continue;}//пропускаємо цілі з вже знайденими прообразами щоб не витрачати час
                        ctx.lookupCount = 0;
                        ctx.hashCount = 0;
                        byte[] p = searchOneTable(targets[i],table,L,ctx);
                        if (p != null) {
                            s.preimages[i] = p;
                            found++;
                        }
                        s.lookups[i] += ctx.lookupCount;
                        s.hashes[i] += ctx.hashCount;
                    }
                    return found;
            }));
        }
        try {
            long foundInTable = 0;
            for (Future<Long> task : tasks) {foundInTable += task.get();}
            s.successful += (int) foundInTable;
            remaining -= (int) foundInTable;
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);}
        catch (ExecutionException e) {throw new IllegalStateException(e.getCause());}
        s.searchMs += System.currentTimeMillis() - t0;
        if (tableCount > 1 && (t + 1) % 1000 == 0) {//вивід прогресу
                System.out.printf(Locale.US,"Tables: %d / %d, successful: %d / %d%n",t + 1,tableCount,s.successful,runs);
            }
        }
        for (int i = 0; i < runs; i++) {//статистика
            s.totalLookups += s.lookups[i];
            s.totalSearchHashes += s.hashes[i];
        }
        return s;
    }

//Запис файлу
    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {sb.append(HEX[(b & 0xff) >>> 4]).append(HEX[b & 15]);}
        return sb.toString();
    }

    private static void writeResults(int mode, int kPower, int lPower, int K, int L,int tableCount, byte[][] messages, int[] targets,Stats s) throws IOException {
        Path summary = Path.of(file);
        boolean header = !Files.exists(summary) || Files.size(summary) == 0;
        String runTime = LocalDateTime.now().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);
        int failed = runs - s.successful;
        try (BufferedWriter w = Files.newBufferedWriter(summary, StandardCharsets.UTF_8,StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            if (header) {
                w.write("run_time,mode,K,L,K_power,L_power,table_count,tables_built,experiments,"
                      + "successful,failed,success_percent,failed_percent,"
                      + "build_time_ms,search_time_ms,total_lookups,total_search_hashes,threads");
                w.newLine();
            }
            w.write(String.join(",",
                    runTime, String.valueOf(mode), String.valueOf(K), String.valueOf(L),
                    String.valueOf(kPower), String.valueOf(lPower),
                    String.valueOf(tableCount), String.valueOf(s.tablesBuilt),
                    String.valueOf(runs), String.valueOf(s.successful), String.valueOf(failed),
                    String.format(Locale.US, "%.4f", s.successful * 100.0 / runs),
                    String.format(Locale.US, "%.4f", failed * 100.0 / runs),
                    String.valueOf(s.buildMs), String.valueOf(s.searchMs),
                    String.valueOf(s.totalLookups), String.valueOf(s.totalSearchHashes),
                    String.valueOf(threads)));
            w.newLine();
        }

        Path details = Path.of(String.format("hellman_targets_mode%d_K%d_L%d.csv",mode, kPower, lPower));
        try (BufferedWriter w = Files.newBufferedWriter(details, StandardCharsets.UTF_8)) {
            w.write("target_index,message_hex,target_hash_hex,found,preimage_hex,lookups,hash_ops");
            w.newLine();
            for (int i = 0; i < runs; i++) {
                boolean found = s.preimages[i] != null;
                w.write(String.join(",",String.valueOf(i + 1),bytesToHex(messages[i]),String.format("%08X", targets[i]),String.valueOf(found),found ? bytesToHex(s.preimages[i]) : "",String.valueOf(s.lookups[i]),String.valueOf(s.hashes[i])));
                w.newLine();
            }
        }
    }
    
    private static String formatTime(long ms) {
        long seconds = ms / 1000;
        long minutes = seconds / 60;
        long hours = minutes / 60;
        seconds %= 60;
        minutes %= 60;
        long milliseconds = ms % 1000;
        return String.format( "%02d:%02d:%02d.%03d", hours, minutes, seconds, milliseconds);
    }

//Мейн
    public static void main(String[] args) {
        final int totalAttacks = K_POWERS.length*K_POWERS[0].length*L_POWERS.length;
        System.out.println("Hellman attack on short MD5");
        System.out.println("Results: " + file + " and hellman_targets_mode*_K*_L*.csv");
        try {Files.deleteIfExists(Path.of(file));} 
        catch (IOException e) {System.out.println("Can't clear " + file + ": " + e.getMessage());}

        long globalStart = System.currentTimeMillis();
        int attackNo = 0;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            for (int mode = 1; mode <= 2; mode++) {
                for (int kPower : K_POWERS[mode - 1]) {
                    for (int lPower : L_POWERS) {
                        attackNo++;
                        int K = 1 << kPower;
                        int L = 1 << lPower;
                        int tableCount = (mode == 1) ? 1 : K;
                        System.out.println();
                        System.out.printf("Attack %d / %d: mode %d, "+ "K = 2^%d, L = 2^%d, tables: %d%n",attackNo,totalAttacks,mode,kPower,lPower,tableCount);
                        //генерація цільових повідомлень
                        byte[][] messages = new byte[runs][32];
                        int[] targets = new int[runs];
                        for (int i = 0; i < runs; i++) {
                            RANDOM.nextBytes(messages[i]);
                            targets[i] = hashMessage(messages[i]);
                        }
                        //початок атаки
                        long start = System.currentTimeMillis();
                        Stats stats = runAttack(K,L,tableCount,targets,pool);
                        long elapsed =System.currentTimeMillis() - start;
                        try {writeResults(mode,kPower,lPower,K, L,tableCount,messages,targets,stats);} 
                        catch (IOException e) {System.out.println("Error writing results: " + e.getMessage());}
                        System.out.printf(Locale.US,"Ready: successful %d / %d (%.2f%%), "+ "time: %s%n",stats.successful,runs,stats.successful * 100.0 / runs,formatTime(elapsed));
                        System.out.println("Tables built: " + stats.tablesBuilt); 
                        System.out.println("Total time: "+ formatTime(System.currentTimeMillis()- globalStart));
                    }
                }
            }
        } finally {pool.shutdown();}

        System.out.println();
        System.out.println("All " + totalAttacks+ " attacks are finished. Total time: "+ formatTime(System.currentTimeMillis() - globalStart));
        System.out.println("Results here: " + file);
    }
}
