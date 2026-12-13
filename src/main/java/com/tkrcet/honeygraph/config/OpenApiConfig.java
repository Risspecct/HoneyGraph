package com.tkrcet.honeygraph.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    @Bean
    OpenAPI honeyGraphOpenApi() {
        return new OpenAPI()
                .info(new Info()
                        .title("HoneyGraph Threat Intelligence API")
                        .version("2.0.0")
                        .description("""
                                REST API of the Graph-Based Threat Intelligence Platform for Distributed Honeypot Networks.
                                Sensors push attack sessions to `/api/v1/ingest/**` with the `X-Sensor-Key` header;
                                analysts query the attack graph, campaigns, actors and IOCs with HTTP Basic credentials."""))
                .components(new Components()
                        .addSecuritySchemes("basic", new SecurityScheme().type(SecurityScheme.Type.HTTP).scheme("basic"))
                        .addSecuritySchemes("sensorKey", new SecurityScheme().type(SecurityScheme.Type.APIKEY)
                                .in(SecurityScheme.In.HEADER).name(SecurityConfig.SENSOR_KEY_HEADER)))
                .addSecurityItem(new SecurityRequirement().addList("basic"))
                .addSecurityItem(new SecurityRequirement().addList("sensorKey"));
    }
}
