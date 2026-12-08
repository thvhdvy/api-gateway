package com.thanhnguyen.apigateway.security;

import com.thanhnguyen.apigateway.config.GatewayJwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.boot.util.LambdaSafe;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;

// Xac thuc Jwt
@Component
public class GatewayJwtValidator {

    private final SecretKey signingKey;

    public GatewayJwtValidator(GatewayJwtProperties properties) {
        this.signingKey = buildSigningKey(properties.secret());
    }

    // Ham parse Jwt va lay payload
    public Claims parseAndValidate(String token) throws JwtException {
        return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token).getPayload();
    }

    // Ham tach danh sach role
    @SuppressWarnings("unchecked")
    public List<String> extractRoles(Claims claims) {
        Object rawRoles = claims.get("roles");
        if(rawRoles instanceof List<?> list) {
            return list.stream()
                    .filter(String.class::isInstance)
                    .map(String.class::cast)
                    .toList();
        }
        return List.of();
    }

    private SecretKey buildSigningKey(String secret) {
        byte[] keyBytes;
        if (secret != null && secret.matches("^[0-9a-fA-F]{64}$")) {
            keyBytes = HexFormat.of().parseHex(secret);
        } else {
            keyBytes = secret.getBytes(StandardCharsets.UTF_8);
        }
        return Keys.hmacShaKeyFor(keyBytes);
    }
}
