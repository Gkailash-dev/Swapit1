package com.example.product.Model;

import jakarta.persistence.*;
import lombok.Data;

import java.time.Instant;

/** A conversation is one product and one buyer; the other side is the product's owner. */
@Entity
@Data
public class Message {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private long id;
    private long productId;
    private int buyerId;
    private int senderId;
    @Column(length = 500)
    private String text;
    private Instant createdAt;
    private boolean seen;
}
