package com.example.product.Model;

import jakarta.persistence.*;
import lombok.Data;

/** Extra photos. The cover photo stays on the product itself. */
@Entity
@Data
public class ProductPhoto {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private long id;
    private long productId;
    private String url;
}
