package io.github.sweet77zsx.twofa;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.Assert.*;

public class Easy2FATest {

    /**
     * RFC 6238 Appendix B 官方测试向量（HMAC-SHA1，6 位截取校验）
     */
    @Test
    public void testRfc6238TestVectors() {
        String secret = Base32.encode("12345678901234567890".getBytes(StandardCharsets.US_ASCII));

        assertEquals("287082", Easy2FA.generateCode(secret, 59L * 1000L));
        assertEquals("081804", Easy2FA.generateCode(secret, 1111111109L * 1000L));
        assertEquals("050471", Easy2FA.generateCode(secret, 1111111111L * 1000L));
        assertEquals("005924", Easy2FA.generateCode(secret, 1234567890L * 1000L));
        assertEquals("279037", Easy2FA.generateCode(secret, 2000000000L * 1000L));
    }

    @Test
    public void testGenerateSecretAndVerifyWindow() {
        String secret = Easy2FA.generateSecret();
        assertNotNull(secret);
        assertEquals(32, secret.length());

        long now = 1_700_000_000_000L;
        String currentCode = Easy2FA.generateCode(secret, now);
        String prevCode = Easy2FA.generateCode(secret, now - 30_000L);
        String nextCode = Easy2FA.generateCode(secret, now + 30_000L);
        String expiredCode = Easy2FA.generateCode(secret, now - 90_000L);

        assertTrue(Easy2FA.verify(secret, currentCode, 1, now));
        assertTrue(Easy2FA.verify(secret, prevCode, 1, now));
        assertTrue(Easy2FA.verify(secret, nextCode, 1, now));

        assertFalse(Easy2FA.verify(secret, prevCode, 0, now));
        assertFalse(Easy2FA.verify(secret, expiredCode, 1, now));
        assertFalse(Easy2FA.verify(secret, "00000a", 1, now));
        assertFalse(Easy2FA.verify(secret, "12345", 1, now));
        assertFalse(Easy2FA.verify(secret, null, 1, now));
    }

    @Test
    public void testBuildOtpAuthUriAndQrCode() {
        String secret = "JBSWY3DPEHPK3PXP";
        String uri = Easy2FA.buildOtpAuthUri(secret, "alice@example.com", "MyApp");

        assertEquals(
                "otpauth://totp/MyApp:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=MyApp&digits=6&period=30",
                uri
        );

        String dataUrl = Easy2FA.generateQrCodeBase64(secret, "alice@example.com", "MyApp");
        assertTrue(dataUrl.startsWith("data:image/png;base64,"));

        byte[] png = Base64.getDecoder().decode(dataUrl.substring("data:image/png;base64,".length()));
        assertTrue(png.length > 100);
        assertEquals((byte) 0x89, png[0]);
        assertEquals((byte) 0x50, png[1]);
        assertEquals((byte) 0x4E, png[2]);
        assertEquals((byte) 0x47, png[3]);
    }
}

