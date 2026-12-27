package com.example.product.api;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.OptionalInt;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Google sign-in for the website. Google's answer arrives at the backend, so the backend hands the
 * website a short-lived, single-use code that it swaps for a login token.
 */
@Controller
public class WebGoogleLogin {
    private static final String STATE = "webGoogleState";
    private static final Duration CODE_LIFETIME = Duration.ofMinutes(1);

    private record Pending(int userId, Instant expiresAt) {
    }

    private final String webUrl;
    private final Map<String, Pending> codes = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    public WebGoogleLogin(@Value("${app.web-url:http://localhost:5173}") String webUrl) {
        this.webUrl = webUrl.replaceFirst("/$", "");
    }

    /** The website's "Continue with Google" button points here. */
    @GetMapping("/web/google")
    public String start(@RequestParam String state, HttpSession session) {
        session.setAttribute(STATE, state);
        return "redirect:/oauth2/authorization/google";
    }

    public boolean startedFromWebsite(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        return session != null && session.getAttribute(STATE) != null;
    }

    public void succeed(HttpServletRequest request, HttpServletResponse response, int userId) throws IOException {
        String state = (String) request.getSession().getAttribute(STATE);
        codes.values().removeIf(p -> p.expiresAt().isBefore(Instant.now()));
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String code = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        codes.put(code, new Pending(userId, Instant.now().plus(CODE_LIFETIME)));
        request.getSession().invalidate(); // the website uses its token, not a backend session
        String fragment = UriComponentsBuilder.newInstance()
                .queryParam("code", code).queryParam("state", "{state}")
                .encode().buildAndExpand(state).getQuery();
        response.sendRedirect(webUrl + "/auth/google#" + fragment);
    }

    public void fail(HttpServletRequest request, HttpServletResponse response) throws IOException {
        request.getSession().invalidate();
        response.sendRedirect(webUrl + "/login?error=google");
    }

    /** Each code works once. */
    OptionalInt redeem(String code) {
        Pending pending = code == null ? null : codes.remove(code);
        return pending == null || pending.expiresAt().isBefore(Instant.now())
                ? OptionalInt.empty() : OptionalInt.of(pending.userId());
    }
}
