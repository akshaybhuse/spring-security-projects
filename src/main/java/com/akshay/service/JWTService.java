package com.akshay.service;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Service
public class JWTService {

    // Base64 encoded secret key used for signing and verifying JWT
    public static final String SECRET = "123GAVCGDTYUIOPQMNVCGTADDXZC358SFGVCTQPAMZBDY90ZGETWI817652HNBGATQOPZCAVSTYFHNMEYD9087SR";

    // Extract username from JWT token
    public String extractUserName(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    // Extract expiration date from JWT token
    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    // Generic method to extract a specific claim from JWT
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {

        // Extract all claims from the token
        final Claims claims = extractAllClaims(token);

        // Return the requested claim
        return claimsResolver.apply(claims);
    }

    // Verify JWT signature and extract all claims
    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSignKey()) // Set verification key
                .build()                // Build JWT parser
                .parseSignedClaims(token) // Parse and validate JWT
                .getPayload();          // Return JWT claims
    }

    // Check whether the JWT token has expired
    private Boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    // Validate username, signature and token expiration
    public Boolean validateToken(String token, UserDetails userDetails) {
        try {
            final String userName = extractUserName(token);

            return userName.equals(userDetails.getUsername())
                    && !isTokenExpired(token);

        } catch (JwtException | IllegalArgumentException e) {
            return false;
        }
    }

    // Generate JWT token for an authenticated user
    public String generateToken(String userName) {

        // Map to store additional custom claims
        Map<String, Object> claims = new HashMap<>();

        return createToken(claims, userName);
    }

    // Create and sign the JWT token
    private String createToken(Map<String, Object> claims, String userName) {
        return Jwts.builder()
                .claims(claims)       // Add custom claims
                .subject(userName)    // Set username as subject

                // Set token creation time
                .issuedAt(new Date(System.currentTimeMillis()))

                // Set token expiration time (1 minute)
                .expiration(new Date(
                        System.currentTimeMillis() + 1000L * 60 * 1))

                // Sign JWT using secret key and HS256 algorithm
                .signWith(getSignKey(), Jwts.SIG.HS256)

                // Convert JWT into a String
                .compact();
    }

    // Convert Base64 secret into a cryptographic SecretKey
    private SecretKey getSignKey() {

        // Decode Base64 string into byte array
        byte[] keyBytes = Decoders.BASE64.decode(SECRET);

        // Create HMAC secret key from byte array
        return Keys.hmacShaKeyFor(keyBytes);
    }


}
