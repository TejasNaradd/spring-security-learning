package com.example.securitydemo;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequiredArgsConstructor
public class HelloController {


    private final AuthenticationManager  authenticationManager;

    @Autowired
    JwtUtils  jwtUtils;

   // @PreAuthorize("hasRole('USER')")
    @GetMapping("/hello")
    public String hello(){
        return "Hello World";
    }

    @GetMapping("/admin/hello")
    public String adminhello(){
        return "Hello Admin";
    }

    @GetMapping("/user/hello")
    public String userhello(){
        return "Hello User";
    }

    @PostMapping("/signin")
    public String login(@RequestBody LoginRequest loginRequest){
        Authentication authentication;

        try{
            authentication=authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            loginRequest.getUsername(),
                            loginRequest.getPassword()
                    )
            );
        } catch (Exception e) {
            e.printStackTrace();
            return "Could not authenticate";
        }

        SecurityContextHolder.getContext().setAuthentication(authentication);

        UserDetails userDetails = (UserDetails) authentication.getPrincipal();

        String jwtToken=jwtUtils.generateTokenFromUsername(userDetails);

        System.out.println(jwtToken);
        return jwtToken;
    }
}
