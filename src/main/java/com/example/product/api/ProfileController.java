package com.example.product.api;

import com.example.product.Model.User;
import com.example.product.repository.Userrepo;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/v1/me")
public class ProfileController {

    record Profile(String displayName, String phone, String email) {
    }

    record PasswordChange(String current, String next) {
    }

    private final Userrepo users;
    private final ApiTokenService tokens;
    private final BCryptPasswordEncoder passwords;

    public ProfileController(Userrepo users, ApiTokenService tokens, BCryptPasswordEncoder passwords) {
        this.users = users;
        this.tokens = tokens;
        this.passwords = passwords;
    }

    @PutMapping
    public ApiController.UserView update(@RequestBody Profile profile, @AuthenticationPrincipal Integer userId) {
        User user = find(userId);
        String name = trimmed(profile.displayName());
        String phone = trimmed(profile.phone());
        if (name != null && name.length() > 50) {
            throw bad("The name can have 50 letters at most");
        }
        if (phone != null && !phone.matches("[0-9]{10}")) {
            throw bad("The phone number must have 10 digits");
        }
        user.setDisplayName(name);
        user.setPhone(phone);
        // A Google account is recognised by its email, so that one never changes
        if (user.getPassword() != null) {
            user.setEmail(ApiController.required(profile.email(), "Email"));
        }
        return ApiController.UserView.of(users.save(user));
    }

    /** Signs out every other device and returns a new login for this one. */
    @PutMapping("/password")
    public ApiController.Session changePassword(@RequestBody PasswordChange change,
                                                @AuthenticationPrincipal Integer userId) {
        User user = find(userId);
        if (user.getPassword() == null) {
            throw bad("You sign in with Google, so there is no password to change");
        }
        if (change.current() == null || !passwords.matches(change.current(), user.getPassword())) {
            throw bad("Your current password is wrong");
        }
        if (change.next() == null || change.next().length() < 6) {
            throw bad("The new password needs at least 6 characters");
        }
        user.setPassword(passwords.encode(change.next()));
        users.save(user);
        tokens.revokeAll(user.getId());
        return new ApiController.Session(tokens.create(user), ApiController.UserView.of(user));
    }

    private User find(Integer id) {
        return users.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Please log in"));
    }

    private static String trimmed(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static ResponseStatusException bad(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
