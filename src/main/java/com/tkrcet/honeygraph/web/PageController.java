package com.tkrcet.honeygraph.web;

import com.tkrcet.honeygraph.config.HoneyGraphProperties;
import com.tkrcet.honeygraph.store.GraphPersistence;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;

/** Server-rendered pages; data is loaded client-side from the REST API. */
@Controller
public class PageController {

    private final GraphPersistence persistence;

    private final HoneyGraphProperties properties;

    public PageController(GraphPersistence persistence, HoneyGraphProperties properties) {
        this.persistence = persistence;
        this.properties = properties;
    }

    @ModelAttribute("engine")
    String engine() {
        return String.valueOf(persistence.info().get("engine"));
    }

    @ModelAttribute("simulatorEnabled")
    boolean simulatorEnabled() {
        return properties.simulator().enabled();
    }

    @GetMapping("/")
    public String landing() {
        return "landing";
    }

    @GetMapping("/login")
    public String login(Model model) {
        model.addAttribute("registrationEnabled", properties.users().registration());
        model.addAttribute("adminRegistrationEnabled", properties.users().adminRegistration());
        return "login";
    }

    @GetMapping({"/app", "/app/dashboard"})
    public String dashboard(Model model) {
        return page(model, "dashboard");
    }

    @GetMapping("/app/graph")
    public String graph(Model model) {
        return page(model, "graph");
    }

    @GetMapping("/app/actors")
    public String actors(Model model) {
        return page(model, "actors");
    }

    @GetMapping("/app/actors/{ip:.+}")
    public String actor(@PathVariable String ip, Model model) {
        model.addAttribute("ip", ip);
        return page(model, "actor");
    }

    @GetMapping("/app/campaigns")
    public String campaigns(Model model) {
        return page(model, "campaigns");
    }

    @GetMapping("/app/sessions")
    public String sessions(Model model) {
        return page(model, "sessions");
    }

    @GetMapping("/app/sensors")
    public String sensors(Model model) {
        return page(model, "sensors");
    }

    @GetMapping("/app/alerts")
    public String alerts(Model model) {
        return page(model, "alerts");
    }

    @GetMapping("/app/intel")
    public String intel(Model model) {
        return page(model, "intel");
    }

    @GetMapping("/app/iocs")
    public String iocs(Model model) {
        return page(model, "iocs");
    }

    @GetMapping("/app/correlations")
    public String correlations(Model model) {
        return page(model, "correlations");
    }

    @GetMapping("/app/datasets")
    public String datasets(Model model) {
        return page(model, "datasets");
    }

    @GetMapping("/app/jobs")
    public String jobs(Model model) {
        return page(model, "jobs");
    }

    private String page(Model model, String name) {
        model.addAttribute("page", name);
        return "app/" + name;
    }
}
