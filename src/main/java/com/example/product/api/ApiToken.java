package com.example.product.api;

import jakarta.persistence.*;

import java.time.Instant;

/** A login token for the mobile/web app. Only a hash of the token is stored. */
@Entity
@Table(name = "api_token")
public class ApiToken {
    @Id
    @Column(length = 64)
    private String tokenHash;
    private int userId;
    private Instant expiresAt;

    protected ApiToken() {
    }

    ApiToken(String tokenHash, int userId, Instant expiresAt) {
        this.tokenHash = tokenHash;
        this.userId = userId;
        this.expiresAt = expiresAt;
    }

    public int getUserId() {
        return userId;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }
}
