package com.example.product.api;

import com.example.product.Model.Product;
import com.example.product.Model.User;
import com.example.product.repository.Productrepo;
import com.example.product.repository.Userrepo;
import com.example.product.service.ProductService;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

/** JSON endpoints used by the React Native app in /mobile. */
@RestController
@RequestMapping("/api/v1")
public class ApiController {

    record Credentials(String username, String password) {
    }

    record Registration(String username, String password, String email) {
    }

    /** Never includes the password hash. */
    record UserView(int id, String username, String email, String role) {
        static UserView of(User u) {
            return new UserView(u.getId(), u.getUsername(), u.getEmail(), ApiTokenService.roleOf(u));
        }
    }

    record Session(String token, UserView user) {
    }

    record ProductView(long id, String name, String description, String image, Double price, String quantity,
                       String email, Long phoneNumber, String location) {
        static ProductView of(Product p) {
            // Phones block plain http images, and Cloudinary serves the same file over https
            String image = p.getImage() == null ? null
                    : p.getImage().replaceFirst("^http://res\\.cloudinary\\.com", "https://res.cloudinary.com");
            return new ProductView(p.getId(), p.getName(), p.getDescription(), image, p.getPrice(), p.getQuantity(),
                    p.getEmail(), p.getPhone_number(), p.getLocation());
        }
    }

    private final Userrepo users;
    private final Productrepo products;
    private final ProductService productService;
    private final ApiTokenService tokens;
    private final BCryptPasswordEncoder passwords;

    public ApiController(Userrepo users, Productrepo products, ProductService productService,
                         ApiTokenService tokens, BCryptPasswordEncoder passwords) {
        this.users = users;
        this.products = products;
        this.productService = productService;
        this.tokens = tokens;
        this.passwords = passwords;
    }

    @PostMapping("/auth/register")
    @ResponseStatus(HttpStatus.CREATED)
    public Session register(@RequestBody Registration request) {
        String username = required(request.username(), "Username");
        String password = required(request.password(), "Password");
        String email = required(request.email(), "Email");
        if (users.findByUsernameAndPasswordIsNotNull(username) != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "That username is taken");
        }
        User user = new User();
        user.setUsername(username);
        user.setPassword(passwords.encode(password));
        user.setEmail(email);
        user.setRole("USER"); // never taken from the request
        users.save(user);
        return new Session(tokens.create(user), UserView.of(user));
    }

    @PostMapping("/auth/login")
    public Session login(@RequestBody Credentials request) {
        User user = users.findByUsernameAndPasswordIsNotNull(required(request.username(), "Username").trim());
        if (user == null || !passwords.matches(required(request.password(), "Password"), user.getPassword())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Wrong username or password");
        }
        return new Session(tokens.create(user), UserView.of(user));
    }

    @PostMapping("/auth/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@RequestHeader("Authorization") String authorization) {
        tokens.revoke(authorization.substring(7));
    }

    @GetMapping("/me")
    public UserView me(@AuthenticationPrincipal Integer userId) {
        return users.findById(userId).map(UserView::of)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Please log in"));
    }

    @GetMapping("/products")
    public List<ProductView> products(@RequestParam(required = false) String keyword) {
        List<Product> found = keyword == null || keyword.isBlank()
                ? productService.getallproduct()
                : productService.searchProducts(keyword.trim());
        return found.stream().map(ProductView::of).toList();
    }

    @PostMapping("/products")
    @ResponseStatus(HttpStatus.CREATED)
    public ProductView addProduct(@RequestParam String name, @RequestParam String description,
                                  @RequestParam MultipartFile file, @RequestParam Double price,
                                  @RequestParam String quantity, @RequestParam String email,
                                  @RequestParam("phone_number") Long phoneNumber, @RequestParam String location) {
        if (file.isEmpty() || file.getContentType() == null || !file.getContentType().startsWith("image/")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Choose an image file");
        }
        if (price < 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Price cannot be negative");
        }
        return ProductView.of(productService.addproduct(required(name, "Name"), description, file, price,
                quantity, email, phoneNumber, location));
    }

    @GetMapping("/admin/users")
    public List<UserView> users() {
        return users.findAll().stream().map(UserView::of).toList();
    }

    @DeleteMapping("/admin/users/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteUser(@PathVariable int id, @AuthenticationPrincipal Integer adminId) {
        if (id == adminId) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "You cannot delete your own account");
        }
        User user = users.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No such user"));
        tokens.revokeAll(id);
        users.delete(user);
    }

    @DeleteMapping("/admin/products/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteProduct(@PathVariable long id) {
        if (!products.existsById(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No such product");
        }
        productService.deleteProductById(id);
    }

    private static String required(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, field + " is required");
        }
        return value;
    }
}
