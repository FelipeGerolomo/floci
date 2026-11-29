package io.floci.aws.services.cognito;

import io.floci.aws.core.common.AwsException;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CognitoAcrConfigurationTest {

    @Test
    void defaultsAndPartialOverrides() {
        Map<String, Map<String, String>> overrides = CognitoAcrConfiguration.validate(
                Map.of("Level2", Map.of("AcrValue", "urn:bank:loa:2")), "ESSENTIALS");

        assertEquals("urn:cognito:loa:1", CognitoAcrConfiguration.value(overrides, 1));
        assertEquals("urn:bank:loa:2", CognitoAcrConfiguration.value(overrides, 2));
        assertEquals(2, CognitoAcrConfiguration.level(overrides, "urn:bank:loa:2"));
        assertEquals(0, CognitoAcrConfiguration.level(overrides, "urn:cognito:loa:2"));
    }

    @Test
    void rejectsDefaultCollisionsAndInvalidValues() {
        assertInvalid(Map.of("Level1", Map.of("AcrValue", "urn:cognito:loa:2")));
        assertInvalid(Map.of("Level5", Map.of("AcrValue", "urn:bank:loa:5")));
        assertInvalid(Map.of("Level1", Map.of("AcrValue", "has space")));
        assertInvalid(Map.of("Level1", Map.of("AcrValue", "has\"quote")));
        assertInvalid(Map.of("Level1", Map.of("AcrValue", "has\\slash")));
        assertInvalid(Map.of("Level1", Map.of("AcrValue", "")));
    }

    @Test
    void rejectsCustomNamesInLitePools() {
        AwsException error = assertThrows(AwsException.class, () -> CognitoAcrConfiguration.validate(
                Map.of("Level1", Map.of("AcrValue", "urn:bank:loa:1")), "LITE"));
        assertEquals("FeatureUnavailableInTierException", error.getErrorCode());
    }

    private static void assertInvalid(Map<String, Map<String, String>> configuration) {
        AwsException error = assertThrows(AwsException.class,
                () -> CognitoAcrConfiguration.validate(configuration, "ESSENTIALS"));
        assertEquals("InvalidParameterException", error.getErrorCode());
    }
}
