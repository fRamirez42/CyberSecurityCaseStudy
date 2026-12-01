package cryptoguard;
import cryptoguard.crypto.*;
import cryptoguard.utils.FileUtils;
import cryptoguard.attacks.TamperSimulator;
import cryptoguard.benchmark.BenchmarkRunner;
import java.nio.file.*;
import java.io.*;
import java.util.*;
import javax.crypto.SecretKey;

public class Main {
    private static void record(PrintWriter out, String algorithm, long size, String scenario, boolean accepted, boolean expected) {
        out.printf("%s,%d,%s,%b,%b,%b%n",algorithm,size,scenario,accepted,expected,accepted==expected);
        System.out.printf("%s | %d | %s | accepted=%b | %s%n",algorithm,size,scenario,accepted,accepted==expected?"PASS":"FAIL");
        if(accepted!=expected) throw new IllegalStateException("Unexpected security test result");
    }
    public static void main(String[] args) throws Exception {
        int trials=args.length>0?Integer.parseInt(args[0]):100;
        if(trials<2 || trials>10000) throw new IllegalArgumentException("Use 2 to 10000 trials");
        int warmups=30;
        Path run=Files.createTempDirectory(Files.createDirectories(Path.of("results")),"run-");
        Path originals=run.resolve("original"), modified=run.resolve("tampered");
        FileUtils.generateStandardTestFiles(originals);
        List<Path> files=List.of(originals.resolve("sample_1KB.bin"),originals.resolve("sample_100KB.bin"),originals.resolve("sample_1MB.bin"));
        SecretKey hmac=HMAC256.generateKey(), aes=AESGCM.generateKey();
        try(PrintWriter out=new PrintWriter(Files.newBufferedWriter(run.resolve("security_results.csv")))) {
            out.println("algorithm,file_size_bytes,scenario,accepted,expected_accepted,test_passed");
            for(Path file:files) {
                long size=Files.size(file);
                Path bad=TamperSimulator.modifyFile(file,modified.resolve(file.getFileName()));
                byte[] hash=SHA256.computeHash(file), mac=HMAC256.computeHMAC(file,hmac);
                record(out,"SHA-256",size,"original",SHA256.verifyHash(file,hash),true);
                record(out,"SHA-256",size,"modified_file",SHA256.verifyHash(bad,hash),false);
                record(out,"SHA-256",size,"checksum_replacement",SHA256.verifyHash(bad,TamperSimulator.replaceChecksum(bad)),true);
                record(out,"HMAC-SHA-256",size,"original",HMAC256.verifyHMAC(file,hmac,mac),true);
                record(out,"HMAC-SHA-256",size,"modified_file",HMAC256.verifyHMAC(bad,hmac,mac),false);
                record(out,"HMAC-SHA-256",size,"wrong_key_forgery",HMAC256.verifyHMAC(bad,hmac,TamperSimulator.forgeHMAC(bad)),false);
                Path encrypted=FileUtils.writeFile(run.resolve("encrypted/"+file.getFileName()+".enc"),AESGCM.encrypt(file,aes));
                if(!Arrays.equals(FileUtils.readFile(file),AESGCM.decrypt(FileUtils.readFile(encrypted),aes))) throw new IllegalStateException("Round trip failed");
                Path badCipher=TamperSimulator.modifyCiphertext(encrypted,modified.resolve(file.getFileName()+".enc"));
                record(out,"AES-256-GCM",size,"original_ciphertext",AESGCM.verify(encrypted,aes),true);
                record(out,"AES-256-GCM",size,"modified_ciphertext",AESGCM.verify(badCipher,aes),false);
            }
            if(out.checkError()) throw new IOException("CSV write failed");
        }
        BenchmarkRunner.run(files,hmac,aes,run,warmups,trials);
        Files.writeString(run.resolve("environment.txt"),"Java: "+System.getProperty("java.version")+"\nVM: "+System.getProperty("java.vm.name")+"\nOS: "+System.getProperty("os.name")+" "+System.getProperty("os.version")+"\nArchitecture: "+System.getProperty("os.arch")+"\nLogical processors: "+Runtime.getRuntime().availableProcessors()+"\nWarmups per operation and size: "+warmups+"\nMeasured trials per operation and size: "+trials+"\n");
        System.out.println("Results saved to: "+run.toAbsolutePath());
    }
}
