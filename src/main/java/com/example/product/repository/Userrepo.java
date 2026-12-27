package com.example.product.repository;

import com.example.product.Model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface Userrepo extends JpaRepository<User,Integer> {

   // Password login: accounts created by Google sign-in have no password and are skipped
   User findByUsernameAndPasswordIsNotNull(String username);

   // Google sign-in: never match a password account, because registration does not verify emails
   User findFirstByEmailAndPasswordIsNull(String email);

    String deleteById(int id);

    boolean existsByUsername(String username);
}
