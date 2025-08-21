package com.example.OAuth20;

import com.example.OAuth20.repository.UserRepository;
import com.example.OAuth20.service.CustomUserDetailsService;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenClaimsContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.web.OAuth2TokenEndpointFilter;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;

import java.io.IOException;
import java.util.*;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenClaimsContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.web.OAuth2TokenEndpointFilter;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.HashMap;
import java.util.Map;

import static org.springframework.security.config.Customizer.withDefaults;

@Configuration
public class AuthorizationServerConfig {


// now redirecting to the react app running on 5173
//    http://localhost:9006/oauth2/authorize?response_type=code&client_id=demo-client&scope=read&redirect_uri=http://localhost:5173/callback&code_challenge=YLWvg3yOVOF4vhnStWXCmVoYHsOvrmZww2S-tZIRVag&code_challenge_method=S256
    @Bean
    public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http) throws Exception {
        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer = new OAuth2AuthorizationServerConfigurer();

        authorizationServerConfigurer
                .tokenEndpoint(tokenEndpoint ->
                        tokenEndpoint.accessTokenResponseHandler(new CustomTokenResponseHandler()));

        RequestMatcher endpointsMatcher = authorizationServerConfigurer.getEndpointsMatcher();

        http
                .securityMatcher(endpointsMatcher)
                .cors(withDefaults()) // ✅ Add this
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .csrf(csrf -> csrf.ignoringRequestMatchers(endpointsMatcher))
                .formLogin(form -> form
                        .loginPage("/login") // URL where credentials are POSTed
                        .permitAll()
                )
                .with(authorizationServerConfigurer, (config) -> {});

        return http.build();
    }













    // 🔒 This is for /login
//    @Bean
//    public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception {
//        http
//                .authorizeHttpRequests(authz -> authz
//                        .requestMatchers("/login", "/error").permitAll()
//                        .anyRequest().authenticated()
//                )
//                .formLogin(form -> form
//                        .loginProcessingUrl("/login") // POST /login from React
//                        .successHandler((request, response, authentication) -> {
//                            // ✅ After login, redirect to authorization endpoint
//                            response.sendRedirect("http://localhost:9006/oauth2/authorize?response_type=code&client_id=demo-client&scope=read&redirect_uri=http://localhost:5173/callback&code_challenge=YLWvg3yOVOF4vhnStWXCmVoYHsOvrmZww2S-tZIRVag&code_challenge_method=S256");
//                        })
//                        .failureHandler((request, response, exception) -> {
//                            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
//                            response.getWriter().write("Login failed:dfdf " + exception.getMessage());
//                        })
//                )
//                .csrf(csrf -> csrf.disable()); // optional: or use cookie-based token
//
//        return http.build();
//    }



// working fine
//   http://localhost:9006/oauth2/authorize?response_type=code&client_id=demo-client&scope=read&redirect_uri=http://localhost:5173/callback&code_challenge=YLWvg3yOVOF4vhnStWXCmVoYHsOvrmZww2S-tZIRVag&code_challenge_method=S256
    @Bean
    SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception {
        http

                .cors(withDefaults()) // ✅ Add this
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/login", "/css/**", "/js/**").permitAll()
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form
                        .loginPage("/login")
                        .failureUrl("/login?error=true") // <-- This enables the error query param
                        .permitAll()
                )

                .csrf(csrf -> csrf.disable()); // optional: or use cookie-based token;

        return http.build();
    }



//
//    @Bean
//    public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) throws Exception {
//        http
//                .cors() // 🔥 Enable CORS
//                .and()
//                .authorizeHttpRequests(authorize -> authorize
//                        .requestMatchers("/login", "/css/**", "/js/**").permitAll()
//                        .anyRequest().authenticated()
//                )
//                .formLogin(form -> form
//                        .loginPage("/login")
//                        .failureUrl("/login?error=true")
//                        .permitAll()
//                )
//                .csrf(csrf -> csrf.disable()); // optional, useful for APIs
//
//        return http.build();
//    }






//
//
//














// App.jx
//    import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
//import CallbackPage from './CallbackPage';
//
//    function App() {
//        return (
//                <Router>
//      <Routes>
//        <Route path="/callback" element={<CallbackPage />} />
//      </Routes>
//    </Router>
//  );
//    }
//
//    export default App;

// CallbackPage.jsx
//import { useEffect, useState } from 'react';
//import { useSearchParams } from 'react-router-dom';
//
//    function CallbackPage() {
//  const [searchParams] = useSearchParams();
//  const [authCode, setAuthCode] = useState('');
//
//        useEffect(() => {
//    const code = searchParams.get('code');
//        if (code) {
//            setAuthCode(code);
//            // Optional: exchange code for token here
//        }
//  }, [searchParams]);
//
//        return (
//                <div>
//      <h5>Authorization Code Received ds: </h5>
//      <p>{authCode}</p>
//    </div>
//  );
//    }
//
//    export default CallbackPage;


    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("demo-client")
//                .clientSecret("{noop}secret123")
//                .clientSecret("$2a$10$1ocXmSAzqSmZb9KD8TG63ubrrYLQgxCTOS2zHYf//KhEdh6Ifdh82")
                .clientSecret("$2a$10$scTRwKSecHwjTuXExwy99Ol3UJmcXCjpTdc5M15PMbeND.HgNNRsy")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
//                .redirectUri("http://localhost:9006/callback")
                .redirectUri("http://localhost:5173/callback")

                .scope("read")
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofSeconds(15000))        // 👈 access_token = 800 sec
                        .refreshTokenTimeToLive(Duration.ofSeconds(25000))     // 👈 refresh_token = 1500 sec
                        .build())
                .build();

        return new InMemoryRegisteredClientRepository(registeredClient);
    }











    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer() {
        return context -> {
            if (context.getTokenType().getValue().equals("access_token")) {
//                String username = context.getPrincipal().getName();
                System.out.println("🎟️ Issuing access token for user: " );
                System.out.println("📦 Scopes: " + context.getAuthorizedScopes());
                JwtClaimsSet.Builder claims = context.getClaims();
                claims.claim("custom_claim_1", "value1");
                claims.claim("custom_claim_2", "value2");
//                 claims.claim("role", "role_admin");   //   @PreAuthorize("hasAuthority('ROLE_role_admin')") // grantedAuthoritiesConverter.setAuthorityPrefix("");  // NO prefix added in the resource server                             or               @PreAuthorize("hasRole('role_admin')")  	authorities.add(new SimpleGrantedAuthority("ROLE_" + role));
                 claims.claim("role", "role_user");   //   @PreAuthorize("hasAuthority('ROLE_role_admin')") // grantedAuthoritiesConverter.setAuthorityPrefix("");  // NO prefix added in the resource server                             or               @PreAuthorize("hasRole('role_admin')")  	authorities.add(new SimpleGrantedAuthority("ROLE_" + role));
//                 claims.claim("scp", "PERM_VIEW_DASHBOARD ");
//                claims.claim("permissions", "viewonly");
                claims.claim("permissions", "POSTONLY");
//                claims.claim("permissions", Arrays.asList("POSTONLY", "VIEWONLY"));
                 String username = context.getPrincipal().getName();
                claims.claim("user_name", username);
            }
        };
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }












    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        try {
            String publicKeyPEM = new String(new ClassPathResource("keys/public_key.pem").getInputStream().readAllBytes());
            String privateKeyPEM = new String(new ClassPathResource("keys/private_key.pem").getInputStream().readAllBytes());

            RSAPublicKey publicKey = PemUtils.readPublicKey(publicKeyPEM);
            RSAPrivateKey privateKey = PemUtils.readPrivateKey(privateKeyPEM);

            RSAKey rsaKey = new RSAKey.Builder(publicKey)
                    .privateKey(privateKey)
                    .keyID("auth-server-key")
                    .build();

            JWKSet jwkSet = new JWKSet(rsaKey);
            return (jwkSelector, securityContext) -> jwkSelector.select(jwkSet);

        } catch (Exception e) {
            throw new IllegalStateException("Failed to load RSA keys", e);
        }
    }




    @Bean
    public FilterRegistrationBean<OncePerRequestFilter> logOAuthRequestsFilter() {
        FilterRegistrationBean<OncePerRequestFilter> registrationBean = new FilterRegistrationBean<>();

        registrationBean.setFilter(new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
                    throws ServletException, IOException {
                String path = request.getRequestURI();
                if (path.contains("/oauth2/token") || path.contains("/oauth2/authorize")) {
                    System.out.println("🔍 Incoming OAuth request: " + path);
                    System.out.println("🔐 Params: " + request.getParameterMap());
                }
                filterChain.doFilter(request, response);
            }
        });

        registrationBean.addUrlPatterns("/*"); // You can narrow this
        return registrationBean;
    }
}
















/*

App.jsx
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import CallbackPage from './CallbackPage';

function App() {
  return (
    <Router>
      <Routes>
        <Route path="/callback" element={<CallbackPage />} />
      </Routes>
    </Router>
  );
}

export default App;












// ==================================================New update d code ================================

// // CallbackPage.jsx
import { useEffect, useState, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';

function CallbackPage() {
  const [searchParams] = useSearchParams();
  const [authCode, setAuthCode] = useState('');
  const [tokenResponse, setTokenResponse] = useState(null);
  const [error, setError] = useState(null);
  const hasFetchedToken = useRef(false); // <-- new ref to prevent double-fetch

  useEffect(() => {
    const code = searchParams.get('code');
    if (code && !hasFetchedToken.current) {
      hasFetchedToken.current = true; // prevent second execution
      console.log('Authorization Code Received:', code);
      setAuthCode(code);

      const clientId = 'demo-client';
      const clientSecret = 'secret123';
      const tokenUrl = 'http://localhost:9006/oauth2/token';
      const redirectUri = 'http://localhost:5173/callback';
      const codeVerifier = 'TNYl-XdKi55wbx1HNjdeTbhu5XqfO7ZgmiLnBRNnku-7KfLsgJfSuhth5qCy0nAV5YaChcM_J3REqQrQQAubOw';

      const body = new URLSearchParams();
      body.append('grant_type', 'authorization_code');
      body.append('code', code);
      body.append('redirect_uri', redirectUri);
      body.append('code_verifier', codeVerifier);

      const basicAuth = btoa(`${clientId}:${clientSecret}`);

      fetch(tokenUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Authorization': `Basic ${basicAuth}`,
        },
        body: body,
        credentials: 'include'
      })
        .then(res => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          return res.json();
        })
        .then(data => {
          console.log('Token Response:', data);
          setTokenResponse(data);
        })
        .catch(err => {
          console.error('Token fetch failed:', err);
          setError(err.message);
        });
    }
  }, [searchParams]);

  return (
    <div style={{ padding: '20px' }}>
      <h2>Authorization Code Callback</h2>
      {authCode ? (
        <div>
          <p><strong>Authorization Code:</strong></p>
          <code style={{ backgroundColor: '#f5f5f5', padding: '10px', display: 'block' }}>
            {authCode}
          </code>
        </div>
      ) : (
        <p>No authorization code received.</p>
      )}
      {tokenResponse && (
        <div style={{ marginTop: '20px' }}>
          <h4>Access Token:</h4>
          <code style={{ backgroundColor: '#e8ffe8', padding: '10px', display: 'block' }}>
            {tokenResponse.access_token}
          </code>
        </div>
      )}
      {error && (
        <div style={{ marginTop: '20px', color: 'red' }}>
          <strong>Error:</strong> {error}
        </div>
      )}
    </div>
  );
}

export default CallbackPage;

 */
