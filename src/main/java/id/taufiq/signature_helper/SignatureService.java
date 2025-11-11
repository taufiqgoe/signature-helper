package id.taufiq.signature_helper;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

@Service
public class SignatureService {

    private final ObjectMapper objectMapper;

    public SignatureService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public String generateSignature(String httpMethod, String relativePathUrl, String b2bAccessToken, String requestBody, String timestamp, String secretKey) {
        return generateHmacSha512Signature(httpMethod,
                relativePathUrl,
                b2bAccessToken,
                requestBody,
                timestamp,
                secretKey);
    }

    private String generateHmacSha512Signature(String httpMethod, String relativePathUrl, String b2bAccessToken, String requestBody, String timestamp, String secretKey) {
        try {
            String minifiedBody = minifyJson(requestBody);
            String hashedBody = sha256Hash(minifiedBody);
            String lowercaseHashedBody = hashedBody.toLowerCase();

            System.out.println("Minified body: " + minifiedBody);

            String stringToSign = httpMethod + ":" +
                    relativePathUrl + ":" +
                    b2bAccessToken + ":" +
                    lowercaseHashedBody + ":" +
                    timestamp.replace(" ", "+");

            System.out.println("Signature payload: " + stringToSign);

            return hmacSha512(stringToSign, secretKey);

        } catch (Exception e) {
            throw new RuntimeException("Error generating signature: " + e.getMessage(), e);
        }
    }

    private String minifyJson(String json) throws IOException {
        if (json == null || json.isEmpty()) {
            return "";
        }
        Object jsonObject = objectMapper.readValue(json, Object.class);
        return objectMapper.writeValueAsString(jsonObject);
    }

    private String sha256Hash(String data) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(data.getBytes(StandardCharsets.UTF_8));
        return bytesToHex(hash);
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder hexString = new StringBuilder();
        for (byte b : bytes) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        return hexString.toString();
    }

    private String hmacSha512(String data, String secretKey)
            throws NoSuchAlgorithmException, InvalidKeyException {
        Mac mac = Mac.getInstance("HmacSHA512");
        SecretKeySpec secretKeySpec = new SecretKeySpec(
                secretKey.getBytes(StandardCharsets.UTF_8),
                "HmacSHA512"
        );
        mac.init(secretKeySpec);
        byte[] hmacBytes = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hmacBytes);
    }
}