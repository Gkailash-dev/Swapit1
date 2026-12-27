package com.example.product;

import com.example.product.Model.Product;
import com.example.product.repository.Productrepo;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/** Adds ten sample products, only when started with --app.seed-samples=true. */
@Component
@ConditionalOnProperty(name = "app.seed-samples", havingValue = "true")
public class SampleData implements ApplicationRunner {
    private static final String EMAIL = "sample@example.com"; // marks the samples, so they are easy to delete

    private final Productrepo products;

    public SampleData(Productrepo products) {
        this.products = products;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (products.findAll().stream().anyMatch(p -> EMAIL.equals(p.getEmail()))) {
            System.out.println("Sample products are already there");
            return;
        }
        add("Wooden chair", "Teak chair, two years old", 600, "Salem");
        add("Study table", "Sturdy table with one drawer", 1800, "Chennai");
        add("Hero cycle", "Recently serviced", 3200, "Madurai");
        add("Cricket bat", "Lightly used", 850, "Coimbatore");
        add("Desk lamp", "Works well, new bulb", 450, "Chennai");
        add("Mixer grinder", "Three jars included", 1500, "Trichy");
        add("School books", "Class 10 full set", 700, "Salem");
        add("Ceiling fan", "Runs quietly", 900, "Erode");
        add("Office bag", "No tears, all zips work", 500, "Vellore");
        add("Keyboard", "USB keyboard, barely used", 400, "Madurai");
        System.out.println("Added 10 sample products");
    }

    private void add(String name, String description, double price, String location) {
        Product product = new Product();
        product.setName(name);
        product.setDescription(description);
        product.setPrice(price);
        product.setQuantity("1");
        product.setLocation(location);
        product.setEmail(EMAIL);
        product.setPhone_number(9000000000L);
        products.save(product);
    }
}
