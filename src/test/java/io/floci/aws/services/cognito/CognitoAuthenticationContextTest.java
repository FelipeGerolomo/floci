package io.floci.aws.services.cognito;

import io.floci.aws.services.cognito.model.CognitoAuthenticationContext;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CognitoAuthenticationContextTest {

    @Test
    void levelsRequireCompletedFactors() {
        assertContext(List.of("pwd"), 1, List.of("pwd"));
        assertContext(List.of("sms"), 2, List.of("sms"));
        assertContext(List.of("email_otp"), 2, List.of("email_otp"));
        assertContext(List.of("swk"), 3, List.of("swk"));
        assertContext(List.of("hwk"), 3, List.of("hwk"));
        assertContext(List.of("pwd", "sms"), 3, List.of("pwd", "sms", "mfa"));
        assertContext(List.of("pwd", "email_otp"), 3, List.of("pwd", "email_otp", "mfa"));
        assertContext(List.of("pwd", "otp"), 4, List.of("pwd", "otp", "mfa"));
        assertContext(List.of("fed"), 0, List.of("fed"));
    }

    @Test
    void repeatedFactorDoesNotCreateMfa() {
        CognitoAuthenticationContext context = CognitoAuthenticationContext.of("pwd").withFactor("pwd");
        assertEquals(List.of("pwd"), context.amr());
        assertEquals(1, context.level());
    }

    @Test
    void unrecognizedMethodsCannotEnterTrustedContext() {
        assertThrows(IllegalArgumentException.class, () -> CognitoAuthenticationContext.of("mfa"));
        assertThrows(IllegalArgumentException.class, () -> CognitoAuthenticationContext.of("unknown"));
    }

    private static void assertContext(List<String> methods, int level, List<String> amr) {
        CognitoAuthenticationContext context = new CognitoAuthenticationContext(methods);
        assertEquals(level, context.level());
        assertEquals(amr, context.amr());
    }
}
