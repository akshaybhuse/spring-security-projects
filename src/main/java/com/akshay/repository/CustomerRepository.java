package com.akshay.repository;

import com.akshay.entity.CustomerEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CustomerRepository extends JpaRepository<CustomerEntity,Integer> {

    CustomerEntity findByUserName(String userName);
}
