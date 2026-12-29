package com.example.product.api;

import com.example.product.Model.Message;
import com.example.product.Model.Product;
import com.example.product.Model.User;
import com.example.product.repository.Messagerepo;
import com.example.product.repository.Productrepo;
import com.example.product.repository.Userrepo;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Messages between one buyer and the seller of one product. Nobody else can read them. */
@RestController
@RequestMapping("/api/v1/chats")
public class ChatController {

    record Unread(long count) {
    }

    record Summary(long productId, int buyerId, String productName, String otherName, String lastText,
                   Instant lastAt, long unread) {
    }

    record MessageView(long id, String text, boolean mine, Instant createdAt) {
    }

    record Thread(long productId, String productName, String otherName, List<MessageView> messages) {
    }

    record NewMessage(String text) {
    }

    private final Messagerepo messages;
    private final Productrepo products;
    private final Userrepo users;

    public ChatController(Messagerepo messages, Productrepo products, Userrepo users) {
        this.messages = messages;
        this.products = products;
        this.users = users;
    }

    @GetMapping
    public List<Summary> conversations(@AuthenticationPrincipal Integer me) {
        Map<String, List<Message>> grouped = new LinkedHashMap<>();
        for (Message m : messages.findMine(me)) {
            grouped.computeIfAbsent(m.getProductId() + ":" + m.getBuyerId(), k -> new java.util.ArrayList<>()).add(m);
        }
        return grouped.values().stream().map(list -> {
            Message last = list.get(0);
            Product product = products.findById(last.getProductId()).orElse(null);
            if (product == null) return null;
            int other = last.getBuyerId() == me ? product.getOwnerId() : last.getBuyerId();
            long unread = list.stream().filter(m -> !m.isSeen() && m.getSenderId() != me).count();
            return new Summary(last.getProductId(), last.getBuyerId(), product.getName(), name(other),
                    last.getText(), last.getCreatedAt(), unread);
        }).filter(java.util.Objects::nonNull).toList();
    }

    @GetMapping("/unread")
    public Unread unread(@AuthenticationPrincipal Integer me) {
        return new Unread(messages.countUnread(me));
    }

    @GetMapping("/{productId}/{buyerId}")
    public Thread thread(@PathVariable long productId, @PathVariable int buyerId,
                         @AuthenticationPrincipal Integer me) {
        Product product = open(productId, buyerId, me);
        List<Message> list = messages.findByProductIdAndBuyerIdOrderById(productId, buyerId);
        List<Message> fresh = list.stream().filter(m -> !m.isSeen() && m.getSenderId() != me).toList();
        fresh.forEach(m -> m.setSeen(true));
        messages.saveAll(fresh);
        return new Thread(productId, product.getName(), name(me == buyerId ? product.getOwnerId() : buyerId),
                list.stream().map(m -> view(m, me)).toList());
    }

    @PostMapping("/{productId}/{buyerId}")
    @ResponseStatus(HttpStatus.CREATED)
    public MessageView send(@PathVariable long productId, @PathVariable int buyerId,
                            @RequestBody NewMessage body, @AuthenticationPrincipal Integer me) {
        open(productId, buyerId, me);
        String text = ApiController.required(body.text(), "Message").trim();
        if (text.length() > 500) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "A message can have 500 letters at most");
        }
        Message message = new Message();
        message.setProductId(productId);
        message.setBuyerId(buyerId);
        message.setSenderId(me);
        message.setText(text);
        message.setCreatedAt(Instant.now());
        return view(messages.save(message), me);
    }

    /** Checks that I belong to this conversation and that it may exist. */
    private Product open(long productId, int buyerId, int me) {
        Product product = products.findById(productId).orElseThrow(() -> notFound("No such product"));
        Integer seller = product.getOwnerId();
        if (seller == null || !users.existsById(seller) || seller == buyerId) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "There is nobody to chat with here");
        }
        if (me != buyerId && me != seller) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "This is not your conversation");
        }
        // Only the buyer can start one, and only while the item is for sale
        boolean started = !messages.findByProductIdAndBuyerIdOrderById(productId, buyerId).isEmpty();
        if (!started && (me != buyerId || Boolean.TRUE.equals(product.getSold()))) {
            throw notFound("No such conversation");
        }
        return product;
    }

    private String name(int userId) {
        return users.findById(userId)
                .map(u -> u.getDisplayName() != null ? u.getDisplayName() : u.getUsername())
                .orElse("Removed user");
    }

    private static MessageView view(Message m, int me) {
        return new MessageView(m.getId(), m.getText(), m.getSenderId() == me, m.getCreatedAt());
    }

    private static ResponseStatusException notFound(String message) {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, message);
    }
}
