package com.example.product.api;

import com.example.product.Model.Product;
import com.example.product.Model.Report;
import com.example.product.Model.User;
import com.example.product.repository.Productrepo;
import com.example.product.repository.Reportrepo;
import com.example.product.repository.Userrepo;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;

@RestController
@RequestMapping("/api/v1")
public class ReportController {

    record Complaint(String reason) {
    }

    record ReportView(long id, long productId, String productName, String reporter, String reason, Instant createdAt) {
    }

    private final Reportrepo reports;
    private final Productrepo products;
    private final Userrepo users;

    public ReportController(Reportrepo reports, Productrepo products, Userrepo users) {
        this.reports = reports;
        this.products = products;
        this.users = users;
    }

    @PostMapping("/products/{id:[0-9]+}/report")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void report(@PathVariable long id, @RequestBody Complaint complaint,
                       @AuthenticationPrincipal Integer userId) {
        Product product = products.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No such product"));
        if (userId.equals(product.getOwnerId())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "This is your own listing");
        }
        String reason = ApiController.required(complaint.reason(), "Reason");
        // One report per person and listing; a second one replaces the first
        Report report = reports.findByProductIdAndReporterId(id, userId);
        if (report == null) report = new Report();
        report.setProductId(id);
        report.setReporterId(userId);
        report.setReason(reason.substring(0, Math.min(reason.length(), 200)));
        report.setCreatedAt(Instant.now());
        reports.save(report);
    }

    @GetMapping("/admin/reports")
    public List<ReportView> all() {
        return reports.findAllByOrderByIdDesc().stream().map(r -> new ReportView(r.getId(), r.getProductId(),
                products.findById(r.getProductId()).map(Product::getName).orElse("Removed listing"),
                users.findById(r.getReporterId()).map(User::getUsername).orElse("Removed user"),
                r.getReason(), r.getCreatedAt())).toList();
    }

    @DeleteMapping("/admin/reports/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void dismiss(@PathVariable long id) {
        reports.findById(id).ifPresent(reports::delete);
    }
}
