package cryptoguard.crypto;
import java.io.IOException;
import java.nio.file.*;
import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

public final class AESGCM {
    private static final SecureRandom RANDOM = new SecureRandom();
    public static final int NONCE_BYTES = 12;
    public static final int TAG_BYTES = 16;
    private AESGCM() {}
    public static SecretKey generateKey() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }
    // Stored format: 12-byte nonce || ciphertext || 16-byte authentication tag.
    public static byte[] encrypt(Path file, SecretKey key) throws IOException, GeneralSecurityException {
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce); // Fresh random nonce for each encryption.
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        byte[] encrypted = cipher.doFinal(Files.readAllBytes(file));
        byte[] packed = Arrays.copyOf(nonce, nonce.length + encrypted.length);
        System.arraycopy(encrypted, 0, packed, nonce.length, encrypted.length);
        return packed;
    }
    public static byte[] decrypt(byte[] packed, SecretKey key) throws GeneralSecurityException {
        if (packed.length < NONCE_BYTES + TAG_BYTES) throw new AEADBadTagException("Truncated data");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, packed, 0, NONCE_BYTES));
        return cipher.doFinal(packed, NONCE_BYTES, packed.length - NONCE_BYTES);
    }
    public static boolean verify(Path encrypted, SecretKey key) throws IOException, GeneralSecurityException {
        try { decrypt(Files.readAllBytes(encrypted), key); return true; }
        catch (AEADBadTagException e) { return false; }
    }
}
