package com.example.product.repository;

import com.example.product.Model.ProductPhoto;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface ProductPhotorepo extends JpaRepository<ProductPhoto, Long> {
    List<ProductPhoto> findByProductIdOrderById(long productId);

    void deleteByProductId(long productId);
}
