package com.example.product.repository;

import com.example.product.Model.Favourite;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface Favouriterepo extends JpaRepository<Favourite, Long> {
    List<Favourite> findByUserIdOrderByIdDesc(int userId);

    Favourite findByUserIdAndProductId(int userId, long productId);

    void deleteByProductId(long productId);

    void deleteByUserId(int userId);
}
