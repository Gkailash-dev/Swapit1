# Swapit

A Spring Boot marketplace web app where users can list products, browse and search them, and where admins manage users and listings.

## Features
- User registration and login (Spring Security, BCrypt password hashing)
- Role-based access: `USER` and `ADMIN` dashboards
- Add products with images (uploaded to Cloudinary)
- Browse products by category and search by keyword
- Admin tools: list/delete users, list/delete products
- OAuth2 login success handler
- Railway deployment config

## Tech stack
Java 17 · Spring Boot 3.5 (Web, Data JPA, Security, Thymeleaf) · MySQL · Cloudinary · Lombok · Maven

## Project structure
```
src/main/java/com/example/product/
├── controller/   # Web endpoints (user, admin, product, category)
├── service/      # Business logic and Spring Security user details
├── repository/   # Spring Data JPA repositories
├── Model/        # JPA entities (User, Product, Category, Adminlog)
└── *Config*.java # Security, Cloudinary and OAuth2 configuration
src/main/resources/
├── templates/    # Thymeleaf pages
└── application.properties
```

## Getting started

### Prerequisites
- JDK 17+
- MySQL running locally or remotely
- A [Cloudinary](https://cloudinary.com) account

### Configuration
`application.properties` does not contain secrets. Provide these values yourself, ideally as environment variables or in a local, git-ignored `application-local.properties`:

| Property | Purpose |
|---|---|
| `spring.datasource.url` | MySQL JDBC URL, e.g. `jdbc:mysql://localhost:3306/swapit` |
| `spring.datasource.username` / `spring.datasource.password` | Database credentials |
| `cloudinary.cloud-name` | Cloudinary cloud name |
| `cloudinary.api-key` / `cloudinary.api-secret` | Cloudinary credentials |

Spring Boot maps environment variables automatically, e.g. `SPRING_DATASOURCE_PASSWORD`, `CLOUDINARY_API_SECRET`.

### Run
```bash
./mvnw spring-boot:run
```
The app starts on <http://localhost:8080>.

### Build and test
```bash
./mvnw clean package
```

## Main routes
| Route | Access | Description |
|---|---|---|
| `/` | Public | Redirects to the product listing |
| `/Access_by_customer_product` | Public | Browse products |
| `/product/search` | Public | Search products |
| `/create_user`, `/register` | Public | Sign-up form and submit |
| `/login` | Public | Login |
| `/user/dashboard` | User | User dashboard |
| `/addproduct` | Logged in | Add a product |
| `/admin/dashboard` | Admin | Admin dashboard |
| `/admin/listuser` | Admin | List users |
| `/admin/delete/{id}` | Admin | Delete a user |
| `/admin/delete/product/{id}` | Admin | Delete a product |

## Deployment
`src/main/resources/railway.toml` configures a Railway deploy (Nixpacks, port 8080). Set the configuration variables above in the Railway service settings.

## Known issues / roadmap
- Registration accepts a client-supplied role; it should always assign `USER`.
- CSRF protection is disabled and delete actions use `GET`.
- Credentials were committed in earlier git history and must be rotated.
- Add automated tests and rename classes to standard Java conventions.

## License
No license specified.
