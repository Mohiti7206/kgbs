package com.example.OAuth20;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;

 @Controller
  public class LoginController {
    @GetMapping("/login")
    public String loginPage() {
        return "login"; // Return login.html (from static or templates folder)
    }
}
