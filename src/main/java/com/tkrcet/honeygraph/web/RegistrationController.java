package com.tkrcet.honeygraph.web;

import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.config.UserAccounts;
import com.tkrcet.honeygraph.config.UserAccounts.Role;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

/** Self-service sign-up for analyst and admin accounts. */
@Controller
public class RegistrationController {

    private static final Logger log = LoggerFactory.getLogger(RegistrationController.class);

    private final UserAccounts accounts;
    private final HoneyGraphProperties properties;

    public RegistrationController(UserAccounts accounts, HoneyGraphProperties properties) {
        this.accounts = accounts;
        this.properties = properties;
    }

    @GetMapping("/register")
    public String form(@RequestParam(defaultValue = "analyst") String role, Model model) {
        requireEnabled();
        return page(model, "admin".equalsIgnoreCase(role) ? Role.ADMIN : Role.ANALYST);
    }

    @PostMapping("/register")
    public String register(@RequestParam(defaultValue = "") String username,
                           @RequestParam(defaultValue = "") String password,
                           @RequestParam(defaultValue = "") String confirmPassword,
                           @RequestParam(defaultValue = "ANALYST") Role role,
                           Model model) {
        requireEnabled();
        try {
            if (role == Role.ADMIN && !properties.users().adminRegistration()) {
                throw new IllegalArgumentException("Admin sign-up is turned off.");
            }
            String name = accounts.register(username, password, confirmPassword, role);
            log.info("Registered {} account '{}'", role, name);
            return "redirect:/login?registered";
        } catch (IllegalArgumentException e) {
            model.addAttribute("error", e.getMessage());
            model.addAttribute("username", username);
            return page(model, role);
        }
    }

    private String page(Model model, Role role) {
        boolean adminAllowed = properties.users().adminRegistration();
        model.addAttribute("adminRegistrationEnabled", adminAllowed);
        model.addAttribute("role", adminAllowed ? role.name() : Role.ANALYST.name());
        return "register";
    }

    private void requireEnabled() {
        if (!properties.users().registration()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Registration is turned off");
        }
    }
}
