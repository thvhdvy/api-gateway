package com.thanhnguyen.apigateway.filter;


import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.thanhnguyen.apigateway.config.GatewaySecurityProperties;
import com.thanhnguyen.apigateway.security.GatewayJwtValidator;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
public class JwtAuthenticationGlobalFilter implements GlobalFilter, Ordered {
    public static final String HEADER_USER_ID = "X-User-Id";
    public static final String HEADER_USER_ROLES = "X-User-Roles";
    public static final String HEADER_TOKEN_VERSION = "X-Token-Version";
    private static final String REDIS_JTI_PREFIX = "revoked:jti:";

    private final GatewayJwtValidator jwtValidator;
    private final ReactiveStringRedisTemplate redisTemplate;
    private final GatewaySecurityProperties securityProperties;
    private final ObjectMapper objectMapper;
    private final AntPathMatcher pathMatcher = new AntPathMatcher();

    public JwtAuthenticationGlobalFilter(
            GatewayJwtValidator jwtValidator,
            ReactiveStringRedisTemplate redisTemplate,
            GatewaySecurityProperties securityProperties,
            ObjectMapper objectMapper
    ) {
        this.jwtValidator = jwtValidator;
        this.redisTemplate = redisTemplate;
        this.securityProperties = securityProperties;
        this.objectMapper = objectMapper;
    }


    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getURI().getPath();

        // 1. Kiem tra co nam trong danh sach public paths khong
        if(isPublicPath(path))
        {
            return chain.filter(exchange);
        }

        // 2. Kiem tra Tien to "Bearer ", neu khong tra ve unauthorized
        String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if(authHeader == null || !authHeader.startsWith("Bearer ")){
            return unauthorized(exchange, "GATEWAY_MISSING_TOKEN", "Authorization header bi thieu / khong hop le");
        }

        // 3. Kiem tra phan token
        String token = authHeader.substring(7).trim();
        if(token.isEmpty()){
            return unauthorized(exchange, "GATEWAY_MISSING_TOKEN", "Bearer token dang trong");
        }

        // 4. Kiem tra qua jwt validate
        final Claims claims;
        try {
            claims = jwtValidator.parseAndValidate(token);
        }
        catch (JwtException ex) {
            return unauthorized(exchange, "GATEWAY_INVALID_TOKEN", "Jwt token khong hop le");
        }

        // 5. Kiem tra co jti khong
        String jti = claims.getId();
        if(jti == null || jti.isBlank())
        {
            return unauthorized(exchange, "GATEWAY_INVALID_TOKEN", "Token missing jti claim");
        }

        // 6. Kiem tra jti trong Redis
        String redisKey = REDIS_JTI_PREFIX + jti;
        return redisTemplate.hasKey(redisKey)
                .flatMap(isRevoked -> {
                    if (Boolean.TRUE.equals(isRevoked)) {
                        return unauthorized(exchange, "GATEWAY_TOKEN_REVOKED", "Access token revoked");
                    }

                    String userId = claims.getSubject() != null ? claims.getSubject() : "";
                    List<String> roles = jwtValidator.extractRoles(claims);
                    Object verObj = claims.get("ver");
                    String tokenVersion = verObj != null ? String.valueOf(verObj) : "";

                    // Ghi de len moi header cua request
                    ServerHttpRequest mutatedRequest = request.mutate()
                            .headers(headers -> {
                                headers.remove(HEADER_USER_ID);
                                headers.remove(HEADER_USER_ROLES);
                                headers.remove(HEADER_TOKEN_VERSION);

                                if (!userId.isBlank()) {
                                    headers.add(HEADER_USER_ID, userId);
                                }
                                if (!roles.isEmpty()) {
                                    headers.add(HEADER_USER_ROLES, String.join(",", roles));
                                }
                                if (!tokenVersion.isBlank()) {
                                    headers.add(HEADER_TOKEN_VERSION, tokenVersion);
                                }
                            })
                            .build();

                    return chain.filter(exchange.mutate().request(mutatedRequest).build());
                });
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange, String code, String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setCacheControl(CacheControl.noStore());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("status", HttpStatus.UNAUTHORIZED.value());
        body.put("code", code);
        body.put("message", message);
        body.put("path", exchange.getRequest().getURI().getPath());
        body.put("timestamp", Instant.now().toString());

        byte[] bytes;
        try {
            bytes = objectMapper.writeValueAsBytes(body);
        } catch (JsonProcessingException e) {
            bytes = "{\"success\":false,\"status\":401,\"code\":\"GATEWAY_UNAUTHORIZED\",\"message\":\"Unauthorized\"}"
                    .getBytes(StandardCharsets.UTF_8);
        }

        DataBuffer buffer = response.bufferFactory().wrap(bytes);
        return response.writeWith(Mono.just(buffer));
    }

    private boolean isPublicPath(String path) {
        for(String pattern : securityProperties.safePublicPaths()) {
            if(pathMatcher.match(pattern, path))
                return true;
        }
        return false;
    }

    @Override
    public int getOrder() {
        return -100;
    }
}
