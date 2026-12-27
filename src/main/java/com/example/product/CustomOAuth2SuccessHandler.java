package com.example.product;

import com.example.product.api.WebGoogleLogin;
import com.example.product.Model.User;
import com.example.product.repository.Userrepo;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

@Component
public class CustomOAuth2SuccessHandler implements AuthenticationSuccessHandler {

    private final Userrepo userrepo;
    private final SecurityContextRepository securityContextRepository =
            new HttpSessionSecurityContextRepository();

    private final WebGoogleLogin webLogin;

    public CustomOAuth2SuccessHandler(Userrepo userrepo, WebGoogleLogin webLogin) {
        this.userrepo = userrepo;
        this.webLogin = webLogin;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication)
            throws IOException {

        OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();
        String email = oAuth2User.getAttribute("email");

        if (email == null || !Boolean.TRUE.equals(oAuth2User.getAttribute("email_verified"))) {
            SecurityContextHolder.clearContext();
            securityContextRepository.saveContext(SecurityContextHolder.createEmptyContext(), request, response);
            if (webLogin.startedFromWebsite(request)) {
                webLogin.fail(request, response);
            } else {
                response.sendRedirect("/login?error=true");
            }
            return;
        }

        // ✅ Check for existing user
        User user = userrepo.findFirstByEmailAndPasswordIsNull(email);
        String message;

        if (user == null) {
            // First-time login → create new user
            user = new User();
            user.setUsername(email);
            user.setEmail(email);
            user.setRole("USER");
            userrepo.save(user);
            message = "New user created";
            System.out.println("✅ Created new user: " + email);
        } else {
            // Returning user → use existing data
            message = "Welcome back!";
            System.out.println("👋 Existing user logged in: " + email);
        }

        if (webLogin.startedFromWebsite(request)) {
            SecurityContextHolder.clearContext();
            webLogin.succeed(request, response, user.getId());
            return;
        }

        // ✅ Set authentication context
        // Older Google accounts were saved as "ROLE_USER", so strip the prefix before adding it
        String role = user.getRole().replaceFirst("^ROLE_", "");
        Authentication auth = new UsernamePasswordAuthenticationToken(
                user.getUsername(), null,
                Collections.singletonList(new SimpleGrantedAuthority("ROLE_" + role))
        );
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(auth);
        SecurityContextHolder.setContext(context);
        // Without this the session keeps Google's authorities and /user/** returns 403
        securityContextRepository.saveContext(context, request, response);

        // ✅ Redirect safely
        if ("ADMIN".equals(role)) {
            response.sendRedirect("/admin/dashboard");
        } else {
            response.sendRedirect("/user/user_product?message=" +
                    URLEncoder.encode(message, StandardCharsets.UTF_8));
        }
    }
}
