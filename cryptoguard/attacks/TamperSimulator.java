package cryptoguard.attacks;
import java.io.IOException;
import java.nio.file.Path;
import cryptoguard.utils.FileUtils;
import cryptoguard.crypto.*;
import java.security.GeneralSecurityException;

public final class TamperSimulator {
    private TamperSimulator() {}
    public static Path modifyFile(Path original, Path destination) throws IOException {
        return FileUtils.createTamperedCopy(original, destination);
    }
    public static byte[] replaceChecksum(Path modified) throws IOException {
        return SHA256.computeHash(modified);
    }
    // Attacker has a different key, not the legitimate authentication key.
    public static byte[] forgeHMAC(Path modified) throws IOException, GeneralSecurityException {
        return HMAC256.computeHMAC(modified, HMAC256.generateKey());
    }
    public static Path modifyCiphertext(Path encrypted, Path destination) throws IOException {
        byte[] data = FileUtils.readFile(encrypted);
        if (data.length <= AESGCM.NONCE_BYTES + AESGCM.TAG_BYTES) throw new IllegalArgumentException("No ciphertext to modify");
        data[AESGCM.NONCE_BYTES] ^= 1;
        return FileUtils.writeFile(destination, data);
    }
}
