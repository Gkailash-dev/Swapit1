package com.example.product.api;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.transaction.annotation.Transactional;

public interface ApiTokenRepo extends JpaRepository<ApiToken, String> {
    @Transactional
    void deleteByUserId(int userId);
}
