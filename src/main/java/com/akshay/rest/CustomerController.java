package com.akshay.rest;

import com.akshay.dto.CustomerRequestDto;
import com.akshay.entity.CustomerEntity;
import com.akshay.repository.CustomerRepository;
import com.akshay.service.JWTService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class CustomerController {

    private final CustomerRepository customerRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JWTService jwtService;


    @GetMapping("/welcome")
    public ResponseEntity<String> welcomeMsg() {
        return new ResponseEntity<>("Welcome to Spring JWT ", HttpStatus.OK);
    }

    @PostMapping("/register")
    public ResponseEntity<String> registerCustomer(@RequestBody CustomerRequestDto customerRequest) {
        String encodedPwd = passwordEncoder.encode(customerRequest.getPwd());

        CustomerEntity entity = new CustomerEntity();
        entity.setUserName(customerRequest.getUserName());
        entity.setPwd(encodedPwd);
        entity.setPhno(customerRequest.getPhno());

        customerRepository.save(entity);
        return new ResponseEntity<>("Customer registered successfully..." , HttpStatus.CREATED);
    }

    @PostMapping("/login")
    public ResponseEntity<String> login(@RequestBody CustomerRequestDto customerRequest) {

        UsernamePasswordAuthenticationToken token= new UsernamePasswordAuthenticationToken(
                customerRequest.getUserName(),
                customerRequest.getPwd());
        try {
            Authentication authenticate = authenticationManager.authenticate(token);

            if (authenticate.isAuthenticated()){
                String jwtToken = jwtService.generateToken(customerRequest.getUserName());
                return new ResponseEntity<>(jwtToken, HttpStatus.OK);
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
        return new ResponseEntity<>("Invalid credentials", HttpStatus.UNAUTHORIZED);
    }
}
