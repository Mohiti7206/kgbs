package com.example.OAuth20;

//public class CORSFilter {
//}

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
//@Slf4j
public class CORSFilter implements Filter {

    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
        // TODO Auto-generated method stub
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {
        System.out.println("====================== I am called ar service ===========================");
//		HttpServletRequest request = (HttpServletRequest) req;
        HttpServletRequest request = (HttpServletRequest) req;
//		log.debug("Http Method: {}, Locale: {}, Server: {}", request.getMethod(), request.getLocale(),
//				request.getServerName());
        HttpServletResponse response = (HttpServletResponse) res;


        response.setHeader("Access-Control-Allow-Origin", "http://localhost:5173");
//		response.setHeader("Access-Control-Allow-Origin", "*");
        response.setHeader("Access-Control-Allow-Credentials", "true");
        //comments by Prateek
//		response.setHeader("Access-Control-Allow-Methods", "GET, PUT, POST, DELETE, PATCH");
        response.setHeader("Access-Control-Allow-Methods", "GET, PUT, POST,  PATCH, DELETE, OPTIONS");
        response.setHeader("Access-Control-Max-Age", "3600");
        response.setHeader("Access-Control-Allow-Headers",
                "Access-Control-Allow-Headers, Origin,Accept, X-Requested-With, Content-Type, Access-Control-Request-Method, Access-Control-Request-Headers,X-Access-Token,XKey,Authorization");


//		response.setHeader("Access-Control-Allow-Headers",
//				"Access-Control-Allow-Headers,Accept, Access-Control-Request-Headers,X-Access-Token,XKey,Authorization");
        System.out.println("====================== I am called auth service 2 ===========================");

        chain.doFilter(req, res);
        System.out.println("request.getMethod() = "+request.getMethod());
        // ✅ Short-circuit CORS preflight requests
        if ("OPTIONS".equalsIgnoreCase(request.getMethod())) {
            response.setStatus(HttpServletResponse.SC_OK);
            return;
        }
    }

    @Override
    public void destroy() {
        // TODO Auto-generated method stub
    }



    private static RSAPublicKey loadPublicKey(String filePath) throws Exception {
        StringBuilder keyBuilder = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (!line.startsWith("-----")) {
                    keyBuilder.append(line);
                }
            }
        }

        byte[] decoded = Base64.getDecoder().decode(keyBuilder.toString());
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(decoded);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return (RSAPublicKey) kf.generatePublic(keySpec);
    }

}

