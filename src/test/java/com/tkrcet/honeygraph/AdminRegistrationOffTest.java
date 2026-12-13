package com.tkrcet.honeygraph;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;

@SpringBootTest(properties = {
        "honeygraph.storage.mode=MEMORY",
        "honeygraph.users.admin-password=test-admin",
        "honeygraph.users.analyst-password=test-analyst"})
@AutoConfigureMockMvc
class AdminRegistrationOffTest {

    @Autowired
    MockMvc mvc;

    @Test
    void adminRegistrationIsDisabledByDefaultEvenForAHandMadeRequest() throws Exception {
        mvc.perform(get("/login")).andExpect(content().string(not(containsString("Sign up as Admin"))));
        mvc.perform(get("/register").param("role", "admin"))
                .andExpect(content().string(not(containsString("value=\"ADMIN\""))));
        mvc.perform(post("/register").with(csrf()).param("role", "ADMIN").param("username", "intruder")
                        .param("password", "s3cret-pass").param("confirmPassword", "s3cret-pass"))
                .andExpect(content().string(containsString("Admin sign-up is turned off")));
        mvc.perform(formLogin().user("intruder").password("s3cret-pass")).andExpect(unauthenticated());
    }
}
