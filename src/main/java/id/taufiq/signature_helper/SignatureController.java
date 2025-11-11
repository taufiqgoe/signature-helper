package id.taufiq.signature_helper;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("signatures")
public class SignatureController {

    private final SignatureService signatureService;

    public SignatureController(SignatureService signatureService) {
        this.signatureService = signatureService;
    }

    @PostMapping
    public SignatureResponse generateSignature(
            @RequestParam String httpMethod,
            @RequestParam String relativePathUrl,
            @RequestParam String b2bAccessToken,
            @RequestBody String requestBody,
            @RequestParam String timestamp,
            @RequestParam String secretKey
    ) {
        String signature = signatureService.generateSignature(httpMethod, relativePathUrl, b2bAccessToken, requestBody, timestamp, secretKey);
        return new SignatureResponse(signature);
    }

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    public static class SignatureResponse {
        private String signature;
    }

}
