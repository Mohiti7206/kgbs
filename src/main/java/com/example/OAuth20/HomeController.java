package com.example.OAuth20;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;


//http://localhost:9006/home
@RestController
public class HomeController {

    @GetMapping("/home")
    public String home() {
        return "Welcome to the   home page!";
    }
}
