package com.example.product.repository;

import com.example.product.Model.Report;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface Reportrepo extends JpaRepository<Report, Long> {
    List<Report> findAllByOrderByIdDesc();

    Report findByProductIdAndReporterId(long productId, int reporterId);

    void deleteByProductId(long productId);

    void deleteByReporterId(int reporterId);
}
