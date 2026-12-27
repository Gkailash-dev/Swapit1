package com.example.product.api;

import com.example.product.Model.User;
import com.example.product.repository.Userrepo;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

@Service
public class ApiTokenService {
    private static final Duration LIFETIME = Duration.ofDays(30);

    private final ApiTokenRepo tokens;
    private final Userrepo users;
    private final SecureRandom random = new SecureRandom();

    public ApiTokenService(ApiTokenRepo tokens, Userrepo users) {
        this.tokens = tokens;
        this.users = users;
    }

    public String create(User user) {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        tokens.save(new ApiToken(hash(token), user.getId(), Instant.now().plus(LIFETIME)));
        return token;
    }

    public Optional<User> findUser(String token) {
        return tokens.findById(hash(token))
                .filter(t -> t.getExpiresAt().isAfter(Instant.now()))
                .flatMap(t -> users.findById(t.getUserId()));
    }

    public void revoke(String token) {
        tokens.findById(hash(token)).ifPresent(tokens::delete);
    }

    public void revokeAll(int userId) {
        tokens.deleteByUserId(userId);
    }

    /** "ADMIN" or "USER". Some old rows were saved with a ROLE_ prefix. */
    static String roleOf(User user) {
        String role = user.getRole();
        return role == null ? "USER" : role.replaceFirst("^ROLE_", "");
    }

    private static String hash(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
