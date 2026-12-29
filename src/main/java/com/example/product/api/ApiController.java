package com.example.product.api;

import com.example.product.Model.Favourite;
import com.example.product.repository.Favouriterepo;
import com.example.product.repository.Messagerepo;
import com.example.product.repository.Reportrepo;
import org.springframework.transaction.annotation.Transactional;
import java.util.Set;
import java.util.stream.Collectors;
import com.example.product.Model.ProductPhoto;
import com.example.product.repository.ProductPhotorepo;
import java.time.Instant;
import com.example.product.CloudinaryService;
import com.example.product.Model.Product;
import com.example.product.Model.User;
import com.example.product.repository.Productrepo;
import com.example.product.repository.Userrepo;
import com.example.product.service.ProductService;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.util.List;

/** JSON endpoints used by the website in /web. */
@RestController
@RequestMapping("/api/v1")
public class ApiController {

    record ProductDetails(String name, String description, Double price, String quantity, String email,
                          Long phoneNumber, String location, String category, String condition,
                          Double latitude, Double longitude, Boolean hidePhone) {
    }

    record Credentials(String username, String password) {
    }

    record Registration(String username, String password, String email) {
    }

    /** Never includes the password hash. */
    record UserView(int id, String username, String email, String role, String displayName, String phone,
                    boolean hasPassword) {
        static UserView of(User u) {
            return new UserView(u.getId(), u.getUsername(), u.getEmail(), ApiTokenService.roleOf(u),
                    u.getDisplayName(), u.getPhone(), u.getPassword() != null);
        }
    }

    record PhotoView(long id, String url) {
    }

    /** Phones block plain http images, and Cloudinary serves the same file over https. */
    static String secure(String url) {
        return url == null ? null : url.replaceFirst("^http://res\\.cloudinary\\.com", "https://res.cloudinary.com");
    }

    record SoldState(boolean sold) {
    }

    record GoogleCode(String code) {
    }

    record Session(String token, UserView user) {
    }

    record ProductView(long id, String name, String description, String image, Double price, String quantity,
                       String email, Long phoneNumber, String location, boolean sold, boolean mine, String category, String condition, Instant createdAt,
                       List<PhotoView> photos, Double latitude, Double longitude, boolean hidePhone,
                       boolean saved, boolean chat) {
        static ProductView of(Product p, Integer viewerId) {
            return of(p, viewerId, List.of(), false);
        }

        static ProductView of(Product p, Integer viewerId, List<PhotoView> photos, boolean saved) {
            boolean mine = viewerId != null && viewerId.equals(p.getOwnerId());
            boolean hidden = Boolean.TRUE.equals(p.getHidePhone());
            // Phones block plain http images, and Cloudinary serves the same file over https
            String image = secure(p.getImage());
            return new ProductView(p.getId(), p.getName(), p.getDescription(), image, p.getPrice(), p.getQuantity(),
                    p.getEmail(), hidden && !mine ? null : p.getPhone_number(), p.getLocation(), Boolean.TRUE.equals(p.getSold()),
                    mine, p.getCategory(),
                    p.getItemCondition(), p.getCreatedAt(), photos, p.getLatitude(), p.getLongitude(), hidden,
                    saved, p.getOwnerId() != null);
        }
    }

    private static final List<String> CATEGORIES =
            List.of("Mobiles", "Electronics", "Furniture", "Vehicles", "Books", "Home", "Fashion", "Other");
    private static final List<String> CONDITIONS = List.of("New", "Like new", "Good", "Used");
    private static final int MAX_EXTRA_PHOTOS = 4;

    private final ProductPhotorepo photos;
    private final Favouriterepo favourites;
    private final Messagerepo messages;
    private final Reportrepo reports;

    private final Userrepo users;
    private final Productrepo products;
    private final ProductService productService;
    private final ApiTokenService tokens;
    private final BCryptPasswordEncoder passwords;
    private final CloudinaryService cloudinary;
    private final WebGoogleLogin google;

    public ApiController(Userrepo users, Productrepo products, ProductService productService,
                         ApiTokenService tokens, BCryptPasswordEncoder passwords,
                         CloudinaryService cloudinary, WebGoogleLogin google, ProductPhotorepo photos,
                         Favouriterepo favourites, Messagerepo messages, Reportrepo reports) {
        this.favourites = favourites;
        this.messages = messages;
        this.reports = reports;
        this.photos = photos;
        this.google = google;
        this.users = users;
        this.products = products;
        this.productService = productService;
        this.tokens = tokens;
        this.passwords = passwords;
        this.cloudinary = cloudinary;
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

    @PostMapping("/auth/google")
    public Session google(@RequestBody GoogleCode request) {
        User user = google.redeem(request.code()).stream()
                .mapToObj(users::findById).flatMap(java.util.Optional::stream).findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Google sign-in expired. Please try again."));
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
    public List<ProductView> products(@RequestParam(required = false) String keyword,
                                      @AuthenticationPrincipal Integer userId) {
        List<Product> found = keyword == null || keyword.isBlank()
                ? productService.allproduct()
                : productService.searchProducts(keyword.trim());
        Set<Long> saved = userId == null ? Set.of() : favourites.findByUserIdOrderByIdDesc(userId).stream()
                .map(Favourite::getProductId).collect(Collectors.toSet());
        return found.stream().map(p -> ProductView.of(p, userId, List.of(), saved.contains(p.getId()))).toList();
    }

    @GetMapping("/products/mine")
    public List<ProductView> myProducts(@AuthenticationPrincipal Integer userId) {
        return products.findByOwnerIdOrderByIdDesc(userId).stream().map(p -> ProductView.of(p, userId)).toList();
    }

    @GetMapping("/products/{id:[0-9]+}")
    public ProductView product(@PathVariable long id, Authentication authentication) {
        Integer userId = authentication == null ? null : (Integer) authentication.getPrincipal();
        ProductView view = ProductView.of(find(id), userId, photos.findByProductIdOrderById(id).stream()
                .map(p -> new PhotoView(p.getId(), secure(p.getUrl()))).toList(),
                userId != null && favourites.findByUserIdAndProductId(userId, id) != null);
        // A sold item is only for its seller and admins, so buyers stop contacting them
        if (view.sold() && !view.mine() && !isAdmin(authentication)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "This item has been sold");
        }
        return view;
    }

    /** Only the seller can mark their item as sold, or put it back on sale. */
    @PutMapping("/products/{id:[0-9]+}/sold")
    public ProductView setSold(@PathVariable long id, @RequestBody SoldState state,
                               @AuthenticationPrincipal Integer userId) {
        Product product = findOwn(id, userId);
        product.setSold(state.sold());
        return ProductView.of(products.save(product), userId);
    }

    @PostMapping("/products")
    @ResponseStatus(HttpStatus.CREATED)
    public ProductView addProduct(@RequestParam String name, @RequestParam String description,
                                  @RequestParam MultipartFile file, @RequestParam Double price,
                                  @RequestParam String quantity, @RequestParam String email,
                                  @RequestParam("phone_number") Long phoneNumber, @RequestParam String location,
                                  @RequestParam(required = false) String category,
                                  @RequestParam(required = false) String condition,
                                  @RequestParam(required = false) Double latitude,
                                  @RequestParam(required = false) Double longitude,
                                  @RequestParam(required = false) Boolean hidePhone,
                                  @AuthenticationPrincipal Integer userId) {
        requireImage(file);
        check(new ProductDetails(name, description, price, quantity, email, phoneNumber, location, category, condition,
                latitude, longitude, hidePhone));
        Product product = productService.addproduct(name, description, file, price, quantity, email,
                phoneNumber, location);
        product.setOwnerId(userId);
        product.setCategory(category);
        product.setItemCondition(condition);
        setPlace(product, latitude, longitude);
        product.setHidePhone(hidePhone);
        return ProductView.of(products.save(product), userId);
    }

    @PutMapping("/products/{id:[0-9]+}")
    public ProductView updateProduct(@PathVariable long id, @RequestBody ProductDetails details,
                                     @AuthenticationPrincipal Integer userId) {
        Product product = findOwn(id, userId);
        check(details);
        product.setName(details.name());
        product.setDescription(details.description());
        product.setPrice(details.price());
        product.setQuantity(details.quantity());
        product.setEmail(details.email());
        product.setPhone_number(details.phoneNumber());
        product.setLocation(details.location());
        product.setCategory(details.category());
        product.setItemCondition(details.condition());
        setPlace(product, details.latitude(), details.longitude());
        product.setHidePhone(details.hidePhone());
        return ProductView.of(products.save(product), userId);
    }

    @PostMapping("/products/{id:[0-9]+}/photo")
    public ProductView updatePhoto(@PathVariable long id, @RequestParam MultipartFile file,
                                   @AuthenticationPrincipal Integer userId) throws IOException {
        Product product = findOwn(id, userId);
        requireImage(file);
        product.setImage(cloudinary.uploadImage(file));
        return ProductView.of(products.save(product), userId);
    }

    @PostMapping("/products/{id:[0-9]+}/photos")
    @ResponseStatus(HttpStatus.CREATED)
    public PhotoView addExtraPhoto(@PathVariable long id, @RequestParam MultipartFile file,
                                   @AuthenticationPrincipal Integer userId) throws IOException {
        findOwn(id, userId);
        requireImage(file);
        if (photos.findByProductIdOrderById(id).size() >= MAX_EXTRA_PHOTOS) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "A listing can have 5 photos at most");
        }
        ProductPhoto photo = new ProductPhoto();
        photo.setProductId(id);
        photo.setUrl(cloudinary.uploadImage(file));
        photos.save(photo);
        return new PhotoView(photo.getId(), secure(photo.getUrl()));
    }

    @DeleteMapping("/products/{id:[0-9]+}/photos/{photoId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void removeExtraPhoto(@PathVariable long id, @PathVariable long photoId,
                                 @AuthenticationPrincipal Integer userId) {
        findOwn(id, userId);
        photos.findById(photoId).filter(p -> p.getProductId() == id).ifPresent(photos::delete);
    }

    /** Sellers can delete their own listings; admins can delete any. */
    @DeleteMapping("/products/{id:[0-9]+}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteProduct(@PathVariable long id, Authentication authentication) {
        Product product = isAdmin(authentication) ? find(id) : findOwn(id, (Integer) authentication.getPrincipal());
        productService.deleteProductById(product.getId());
    }

    private static boolean isAdmin(Authentication authentication) {
        return authentication != null && authentication.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
    }

    private Product find(long id) {
        return products.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No such product"));
    }

    private Product findOwn(long id, Integer userId) {
        Product product = find(id);
        if (!userId.equals(product.getOwnerId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You can only change your own products");
        }
        return product;
    }

    private static void requireImage(MultipartFile file) {
        if (file.isEmpty() || file.getContentType() == null || !file.getContentType().startsWith("image/")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Choose an image file");
        }
    }

    private static void setPlace(Product product, Double latitude, Double longitude) {
        boolean given = latitude != null && longitude != null;
        product.setLatitude(given ? Math.round(latitude * 100) / 100.0 : null);
        product.setLongitude(given ? Math.round(longitude * 100) / 100.0 : null);
    }

    private static void check(ProductDetails details) {
        if ((details.latitude() != null && Math.abs(details.latitude()) > 90)
                || (details.longitude() != null && Math.abs(details.longitude()) > 180)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "That map position is not valid");
        }
        if (details.condition() != null && !CONDITIONS.contains(details.condition())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Choose a condition from the list");
        }
        if (details.category() != null && !CATEGORIES.contains(details.category())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Choose a category from the list");
        }
        required(details.name(), "Name");
        required(details.description(), "Description");
        required(details.quantity(), "Quantity");
        required(details.email(), "Email");
        required(details.location(), "Location");
        if (details.price() == null || details.price() < 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Enter a price of 0 or more");
        }
        if (details.phoneNumber() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Phone number is required");
        }
    }

    @GetMapping("/admin/users")
    public List<UserView> users() {
        return users.findAll().stream().map(UserView::of).toList();
    }

    @Transactional
    @DeleteMapping("/admin/users/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteUser(@PathVariable int id, @AuthenticationPrincipal Integer adminId) {
        if (id == adminId) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "You cannot delete your own account");
        }
        User user = users.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No such user"));
        tokens.revokeAll(id);
        favourites.deleteByUserId(id);
        reports.deleteByReporterId(id);
        messages.deleteByBuyerId(id);
        messages.deleteBySenderId(id);
        users.delete(user);
    }

    static String required(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, field + " is required");
        }
        return value;
    }
}
