package cryptoguard.benchmark;
import cryptoguard.crypto.*;
import cryptoguard.utils.FileUtils;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import javax.crypto.SecretKey;

public final class BenchmarkRunner {
    private BenchmarkRunner() {}
    @FunctionalInterface public interface Operation { Object run() throws Exception; }
    private static volatile Object sink;
    private record Task(String algorithm, String phase, int overhead, Operation operation) {}
    public static void run(List<Path> files, SecretKey hmacKey, SecretKey aesKey, Path directory, int warmups, int trials) throws Exception {
        Files.createDirectories(directory);
        try (PrintWriter raw = new PrintWriter(Files.newBufferedWriter(directory.resolve("benchmark.csv")));
             PrintWriter summary = new PrintWriter(Files.newBufferedWriter(directory.resolve("summary.csv")))) {
            raw.println("algorithm,file_size_bytes,operation,trial,execution_time_ns,storage_overhead_bytes");
            summary.println("algorithm,file_size_bytes,operation,trials,mean_ms,median_ms,stddev_ms,storage_overhead_bytes");
            for (Path file : files) {
                long size = Files.size(file);
                byte[] hash = SHA256.computeHash(file), mac = HMAC256.computeHMAC(file,hmacKey);
                Path encrypted = FileUtils.writeFile(directory.resolve("benchmark_"+size+".enc"), AESGCM.encrypt(file,aesKey));
                int overhead = Math.toIntExact(Files.size(encrypted)-size);
                List<Task> tasks = List.of(
                    new Task("SHA-256","protect",hash.length,()->SHA256.computeHash(file)),
                    new Task("SHA-256","verify",hash.length,()->SHA256.verifyHash(file,hash)),
                    new Task("HMAC-SHA-256","protect",mac.length,()->HMAC256.computeHMAC(file,hmacKey)),
                    new Task("HMAC-SHA-256","verify",mac.length,()->HMAC256.verifyHMAC(file,hmacKey,mac)),
                    new Task("AES-256-GCM","protect",overhead,()->AESGCM.encrypt(file,aesKey)),
                    new Task("AES-256-GCM","verify",overhead,()->AESGCM.verify(encrypted,aesKey)));
                for (int i=0;i<warmups;i++) for (Task task:tasks) sink=task.operation.run();
                long[][] times = new long[tasks.size()][trials];
                List<Integer> order = new ArrayList<>();
                for(int j=0;j<tasks.size();j++) order.add(j);
                Random random = new Random(42);
                for(int i=0;i<trials;i++) {
                    Collections.shuffle(order,random);
                    for(int j:order) {
                        Task task=tasks.get(j);
                        long start=System.nanoTime();
                        Object result=task.operation.run();
                        long elapsed=System.nanoTime()-start;
                        sink=result;
                        if(result instanceof Boolean b && !b) throw new IllegalStateException("Baseline verification failed");
                        times[j][i]=elapsed;
                    }
                }
                for(int j=0;j<tasks.size();j++) {
                    Task t=tasks.get(j); long[] values=times[j];
                    for(int i=0;i<trials;i++) raw.printf(Locale.ROOT,"%s,%d,%s,%d,%d,%d%n",t.algorithm,size,t.phase,i+1,values[i],t.overhead);
                    double mean=Arrays.stream(values).average().orElseThrow();
                    double sd=Math.sqrt(Arrays.stream(values).mapToDouble(v->(v-mean)*(v-mean)).sum()/Math.max(1,trials-1));
                    long[] sorted=values.clone(); Arrays.sort(sorted);
                    double median=(sorted[(trials-1)/2]/2.0+sorted[trials/2]/2.0);
                    summary.printf(Locale.ROOT,"%s,%d,%s,%d,%.6f,%.6f,%.6f,%d%n",t.algorithm,size,t.phase,trials,mean/1e6,median/1e6,sd/1e6,t.overhead);
                }
                Files.delete(encrypted);
                System.out.println("Benchmarked "+size+" bytes");
            }
            if(raw.checkError() || summary.checkError()) throw new IOException("CSV write failed");
        }
    }
}
