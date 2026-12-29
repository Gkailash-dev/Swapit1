package com.example.product.api;

import com.example.product.Model.Favourite;
import com.example.product.Model.Product;
import com.example.product.repository.Favouriterepo;
import com.example.product.repository.Productrepo;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@RestController
@RequestMapping("/api/v1/products")
public class SavedController {

    record Choice(boolean saved) {
    }

    private final Favouriterepo favourites;
    private final Productrepo products;

    public SavedController(Favouriterepo favourites, Productrepo products) {
        this.favourites = favourites;
        this.products = products;
    }

    @GetMapping("/saved")
    public List<ApiController.ProductView> saved(@AuthenticationPrincipal Integer userId) {
        return favourites.findByUserIdOrderByIdDesc(userId).stream()
                .flatMap(f -> products.findById(f.getProductId()).stream())
                .filter(p -> !Boolean.TRUE.equals(p.getSold()))
                .map(p -> ApiController.ProductView.of(p, userId, List.of(), true))
                .toList();
    }

    @PutMapping("/{id:[0-9]+}/saved")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void save(@PathVariable long id, @RequestBody Choice choice, @AuthenticationPrincipal Integer userId) {
        Favourite existing = favourites.findByUserIdAndProductId(userId, id);
        if (!choice.saved()) {
            if (existing != null) favourites.delete(existing);
            return;
        }
        Product product = products.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No such product"));
        if (existing == null) {
            Favourite favourite = new Favourite();
            favourite.setUserId(userId);
            favourite.setProductId(product.getId());
            favourites.save(favourite);
        }
    }
}
