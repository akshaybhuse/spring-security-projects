package com.akshay.filter;

import com.akshay.service.CustomerService;
import com.akshay.service.JWTService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class AppFilter extends OncePerRequestFilter {

    private final JWTService jwtService;
    private final CustomerService customerService;


    public AppFilter(JWTService jwtService, CustomerService customerService) {
        this.jwtService = jwtService;
        this.customerService=customerService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {

        String token =null;
        String userName=null;

        //check authorization header present
        String authHeader = request.getHeader("Authorization");

        //if present, retrieve bearer token
        if (authHeader != null && authHeader.startsWith("Bearer ")){
             token = authHeader.substring(7);
            userName= jwtService.extractUserName(token);

        }
        //validate token
        //if token is valid , update the security context authentication token
        if (userName !=null && SecurityContextHolder.getContext().getAuthentication() == null){

            UserDetails userDetails = customerService.loadUserByUsername(userName);

            if (jwtService.validateToken(token,userDetails)){
                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,
                        userDetails.getAuthorities());

                authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }
        filterChain.doFilter(request,response);
    }
}
