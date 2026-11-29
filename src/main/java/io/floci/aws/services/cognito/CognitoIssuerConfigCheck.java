package io.floci.aws.services.cognito;

import io.floci.aws.config.EmulatorConfig;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

/** Fails startup on an unusable {@code floci.services.cognito.issuer-base-url}, rather than at the first token. */
@ApplicationScoped
public class CognitoIssuerConfigCheck {

    private final EmulatorConfig config;

    @Inject
    public CognitoIssuerConfigCheck(EmulatorConfig config) {
        this.config = config;
    }

    void onStart(@Observes StartupEvent ignored) {
        config.services().cognito().issuerBaseUrl()
                .filter(value -> !value.isBlank())
                .ifPresent(CognitoIssuer::validate);
    }
}
