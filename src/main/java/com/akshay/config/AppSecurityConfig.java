package com.akshay.config;

import com.akshay.filter.AppFilter;
import com.akshay.service.CustomerService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
public class AppSecurityConfig {

    private final CustomerService customerService;
    private final AppFilter appFilter;

    public AppSecurityConfig(CustomerService customerService, AppFilter appFilter) {
        this.customerService = customerService;
        this.appFilter = appFilter;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public AuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider daoAuthenticationProvider = new DaoAuthenticationProvider(customerService);

        daoAuthenticationProvider.setPasswordEncoder(passwordEncoder());
        return daoAuthenticationProvider;
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) {
        return configuration.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity httpSecurity) {

        return httpSecurity
                //Disables CSRF protection,
                // appropriate for your stateless API assuming JWT is sent through the Authorization header, not cookies.
                .csrf(
                        (csrf) -> csrf.disable())

                //Configures endpoint authorization rules.
                .authorizeHttpRequests(
                        (authorizeHttpRequest) -> authorizeHttpRequest

                                //Specifies which endpoints the rules apply to
                                .requestMatchers("/api/register", "/api/login")

                                //Allows access without authentication
                                .permitAll()

                                //Requires authentication for all remaining endpoints
                                .anyRequest().authenticated())

                .sessionManagement(session -> session

                        //Prevents Spring Security from using HTTP sessions to maintain authentication
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                //Registers your custom authentication provider.
                .authenticationProvider(authenticationProvider())

                //This filter will extract the JWT from the request header,
                // validate it and set the authenticated user in the SecurityContextHolder.
                .addFilterBefore(appFilter, UsernamePasswordAuthenticationFilter.class)

                //Builds the SecurityFilterChain object
                .build();

    }
}
