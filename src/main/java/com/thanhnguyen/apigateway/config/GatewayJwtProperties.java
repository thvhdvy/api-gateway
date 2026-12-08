package com.thanhnguyen.apigateway.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "app.jwt")
public record GatewayJwtProperties(
        @NotBlank(message = "JWT secret khong duoc de trong")
        String secret
) {
}