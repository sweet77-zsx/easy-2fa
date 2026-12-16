package io.github.sweet77zsx.twofa;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.EnumMap;
import java.util.Map;

/**
 * 极简 2FA (TOTP / RFC 6238) 工具类，引入 JAR 即可直接静态调用。
 * 兼容 Google Authenticator、Microsoft Authenticator 等所有标准动态口令应用。
 */
public final class Easy2FA {

    private static final String HMAC_ALGORITHM = "HmacSHA1";
    private static final int SECRET_BYTES = 20;
    private static final int CODE_DIGITS = 6;
    private static final long TIME_STEP_SECONDS = 30L;
    private static final int DEFAULT_WINDOW = 1;
    private static final int DEFAULT_QR_SIZE = 256;
    private static final int CODE_MODULO = 1_000_000;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private Easy2FA() {
    }

    /**
     * 生成随机 Base32 密钥（160 bit，32 位大写字符），请持久化保存到用户表中。
     *
     * @return 32 位大写 Base32 密钥
     */
    public static String generateSecret() {
        byte[] bytes = new byte[SECRET_BYTES];
        SECURE_RANDOM.nextBytes(bytes);
        return Base32.encode(bytes);
    }

    /**
     * 构造标准 otpauth://totp 绑定链接。
     *
     * @param secret  用户专属 Base32 密钥
     * @param account 用户标识（如用户名、邮箱或手机号）
     * @param issuer  系统/应用名称（显示在 Authenticator 中）
     * @return 标准 otpauth URI 字符串
     */
    public static String buildOtpAuthUri(String secret, String account, String issuer) {
        requireNonBlank(secret, "secret");
        requireNonBlank(account, "account");
        requireNonBlank(issuer, "issuer");

        String label = urlEncode(issuer) + ":" + urlEncode(account);
        return "otpauth://totp/" + label
                + "?secret=" + urlEncode(secret.trim().toUpperCase())
                + "&issuer=" + urlEncode(issuer)
                + "&digits=" + CODE_DIGITS
                + "&period=" + TIME_STEP_SECONDS;
    }

    /**
     * 一行生成绑定二维码 Data URL（默认 256x256），可直接用于前端 img 标签 src 属性。
     *
     * @param secret  用户专属 Base32 密钥
     * @param account 用户标识
     * @param issuer  系统/应用名称
     * @return 形如 data:image/png;base64,... 的字符串
     */
    public static String generateQrCodeBase64(String secret, String account, String issuer) {
        return generateQrCodeBase64(secret, account, issuer, DEFAULT_QR_SIZE);
    }

    /**
     * 生成指定尺寸的绑定二维码 Data URL。
     *
     * @param secret  用户专属 Base32 密钥
     * @param account 用户标识
     * @param issuer  系统/应用名称
     * @param size    二维码宽高像素（正方形）
     * @return 形如 data:image/png;base64,... 的字符串
     */
    public static String generateQrCodeBase64(String secret, String account, String issuer, int size) {
        byte[] png = generateQrCodePng(secret, account, issuer, size);
        return "data:image/png;base64," + Base64.getEncoder().encodeToString(png);
    }

    /**
     * 生成绑定二维码 PNG 原始字节数组。
     *
     * @param secret  用户专属 Base32 密钥
     * @param account 用户标识
     * @param issuer  系统/应用名称
     * @param size    二维码宽高像素（正方形）
     * @return PNG 图片字节数组
     */
    public static byte[] generateQrCodePng(String secret, String account, String issuer, int size) {
        if (size <= 0) {
            throw new IllegalArgumentException("二维码尺寸必须大于 0");
        }
        String uri = buildOtpAuthUri(secret, account, issuer);
        try {
            Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
            hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
            hints.put(EncodeHintType.MARGIN, 1);

            BitMatrix matrix = new QRCodeWriter().encode(uri, BarcodeFormat.QR_CODE, size, size, hints);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(matrix, "PNG", out);
            return out.toByteArray();
        } catch (Exception e) {
            throw new IllegalStateException("生成 2FA 二维码失败", e);
        }
    }

    /**
     * 生成当前时间的 6 位动态验证码。
     *
     * @param secret 用户专属 Base32 密钥
     * @return 6 位数字验证码
     */
    public static String generateCode(String secret) {
        return generateCode(secret, System.currentTimeMillis());
    }

    /**
     * 生成指定毫秒时间戳对应的 6 位动态验证码。
     *
     * @param secret     用户专属 Base32 密钥
     * @param timeMillis Unix 毫秒时间戳
     * @return 6 位数字验证码
     */
    public static String generateCode(String secret, long timeMillis) {
        requireNonBlank(secret, "secret");
        byte[] key = Base32.decode(secret);
        long counter = Math.floorDiv(timeMillis / 1000L, TIME_STEP_SECONDS);
        return generateHotp(key, counter);
    }

    /**
     * 校验用户输入的 6 位动态验证码（默认允许前后 1 个时间窗口，即 ±30 秒时钟偏移）。
     *
     * @param secret 用户专属 Base32 密钥
     * @param code   用户输入的 6 位验证码
     * @return 校验通过返回 true，否则返回 false
     */
    public static boolean verify(String secret, String code) {
        return verify(secret, code, DEFAULT_WINDOW, System.currentTimeMillis());
    }

    /**
     * 校验用户输入的 6 位动态验证码，可自定义时间窗口容错数（window=0 表示严格当前 30 秒）。
     *
     * @param secret 用户专属 Base32 密钥
     * @param code   用户输入的 6 位验证码
     * @param window 前后允许的时间窗口步数
     * @return 校验通过返回 true，否则返回 false
     */
    public static boolean verify(String secret, String code, int window) {
        return verify(secret, code, window, System.currentTimeMillis());
    }

    /**
     * 校验指定时间戳下的 6 位动态验证码。
     *
     * @param secret     用户专属 Base32 密钥
     * @param code       用户输入的 6 位验证码
     * @param window     前后允许的时间窗口步数
     * @param timeMillis Unix 毫秒时间戳
     * @return 校验通过返回 true，否则返回 false
     */
    public static boolean verify(String secret, String code, int window, long timeMillis) {
        if (secret == null || secret.trim().isEmpty() || code == null) {
            return false;
        }
        String cleanCode = code.trim();
        if (cleanCode.length() != CODE_DIGITS || !isAllDigits(cleanCode)) {
            return false;
        }
        if (window < 0) {
            throw new IllegalArgumentException("window 不能小于 0");
        }

        byte[] key = Base32.decode(secret);
        long currentCounter = Math.floorDiv(timeMillis / 1000L, TIME_STEP_SECONDS);
        byte[] inputBytes = cleanCode.getBytes(StandardCharsets.US_ASCII);

        for (int offset = -window; offset <= window; offset++) {
            String candidate = generateHotp(key, currentCounter + offset);
            if (MessageDigest.isEqual(candidate.getBytes(StandardCharsets.US_ASCII), inputBytes)) {
                return true;
            }
        }
        return false;
    }

    private static String generateHotp(byte[] key, long counter) {
        try {
            byte[] data = ByteBuffer.allocate(8).putLong(counter).array();
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
            byte[] hash = mac.doFinal(data);

            int offset = hash[hash.length - 1] & 0x0F;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            int otp = binary % CODE_MODULO;
            return String.format("%0" + CODE_DIGITS + "d", otp);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("计算 TOTP 动态码失败", e);
        }
    }

    private static boolean isAllDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static void requireNonBlank(String value, String name) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException(name + " 不能为空");
        }
    }

    private static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value, "UTF-8").replace("+", "%20");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }
}

