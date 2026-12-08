package com.thanhnguyen.apigateway.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

@ConfigurationProperties(prefix = "app.security")
public record GatewaySecurityProperties(
        List<String> publicPaths
) {
    public List<String> safePublicPaths() {
        return publicPaths == null ? List.of() : publicPaths;
    }
}