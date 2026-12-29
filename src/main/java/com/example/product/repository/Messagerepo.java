package com.example.product.repository;

import com.example.product.Model.Message;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface Messagerepo extends JpaRepository<Message, Long> {
    List<Message> findByProductIdAndBuyerIdOrderById(long productId, int buyerId);

    /** Everything I take part in, as buyer or as seller, newest first. */
    @Query("select m from Message m where m.buyerId = :me "
            + "or m.productId in (select p.id from Product p where p.ownerId = :me) order by m.id desc")
    List<Message> findMine(@Param("me") int me);

    @Query("select count(m) from Message m where m.seen = false and m.senderId <> :me and (m.buyerId = :me "
            + "or m.productId in (select p.id from Product p where p.ownerId = :me))")
    long countUnread(@Param("me") int me);

    void deleteByProductId(long productId);

    void deleteByBuyerId(int buyerId);

    void deleteBySenderId(int senderId);
}
