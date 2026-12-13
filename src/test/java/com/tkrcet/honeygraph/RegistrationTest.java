package com.tkrcet.honeygraph;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.unauthenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.hamcrest.Matchers.containsString;

@SpringBootTest(properties = {
        "honeygraph.storage.mode=MEMORY",
        "honeygraph.users.admin-password=test-admin",
        "honeygraph.users.analyst-password=test-analyst",
        "honeygraph.users.registration=true",
        "honeygraph.users.admin-registration=true"})
@AutoConfigureMockMvc
class RegistrationTest {

    @Autowired
    MockMvc mvc;

    private ResultActions register(String username, String password, String confirmation) throws Exception {
        return mvc.perform(post("/register").with(csrf())
                .param("username", username).param("password", password).param("confirmPassword", confirmation));
    }

    @Test
    void newUserCanSignInAsAnalystOnly() throws Exception {
        mvc.perform(get("/register")).andExpect(status().isOk());
        register("New.User", "s3cret-pass", "s3cret-pass").andExpect(redirectedUrl("/login?registered"));
        mvc.perform(formLogin().user("new.user").password("s3cret-pass"))
                .andExpect(authenticated().withUsername("new.user").withRoles("ANALYST"));
        mvc.perform(formLogin().user("new.user").password("wrong-pass")).andExpect(unauthenticated());
    }

    @Test
    void adminSignUpGrantsAdminAccess() throws Exception {
        mvc.perform(get("/login")).andExpect(content().string(containsString("Sign up as Admin")));
        mvc.perform(post("/register").with(csrf()).param("role", "ADMIN").param("username", "boss")
                        .param("password", "s3cret-pass").param("confirmPassword", "s3cret-pass"))
                .andExpect(redirectedUrl("/login?registered"));
        mvc.perform(formLogin().user("boss").password("s3cret-pass"))
                .andExpect(authenticated().withUsername("boss").withRoles("ADMIN", "ANALYST"));
    }

    @Test
    void unacceptableInputIsExplained() throws Exception {
        register("admin", "s3cret-pass", "s3cret-pass").andExpect(content().string(containsString("not available")));
        register("Sensor", "s3cret-pass", "s3cret-pass").andExpect(content().string(containsString("not available")));
        register("ab", "s3cret-pass", "s3cret-pass").andExpect(content().string(containsString("Username must be")));
        register("shorty", "short", "short").andExpect(content().string(containsString("at least 8")));
        register("typo", "s3cret-pass", "s3cret-pas5").andExpect(content().string(containsString("do not match")));
        register("twice", "s3cret-pass", "s3cret-pass").andExpect(redirectedUrl("/login?registered"));
        register("TWICE", "other-pass-1", "other-pass-1").andExpect(content().string(containsString("not available")));
    }

    @Test
    void staleFormsReturnToAFreshPage() throws Exception {
        mvc.perform(post("/login").with(csrf().useInvalidToken())).andExpect(redirectedUrl("/login?expired"));
        mvc.perform(post("/register").with(csrf().useInvalidToken())).andExpect(redirectedUrl("/register?expired"));
        mvc.perform(post("/api/v1/sensors").with(csrf().useInvalidToken())).andExpect(status().isForbidden());
    }
}
