package io.floci.aws.services.cognito;

import io.floci.aws.core.common.AwsException;

import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** The four fixed Cognito assurance levels and their configurable token values. */
final class CognitoAcrConfiguration {

    private CognitoAcrConfiguration() {
    }

    static Map<String, Map<String, String>> effective(Map<String, Map<String, String>> overrides) {
        Map<String, Map<String, String>> result = new LinkedHashMap<>();
        for (int level = 1; level <= 4; level++) {
            String key = "Level" + level;
            Map<String, String> configured = overrides == null ? null : overrides.get(key);
            result.put(key, configured == null ? Map.of("AcrValue", "urn:cognito:loa:" + level)
                    : Map.of("AcrValue", configured.get("AcrValue")));
        }
        return result;
    }

    static Map<String, Map<String, String>> validate(Object requested, String tier) {
        if (!(requested instanceof Map<?, ?> entries)) {
            throw invalid("AcrConfiguration must be a map");
        }
        if ("LITE".equals(tier) && !entries.isEmpty()) {
            throw new AwsException("FeatureUnavailableInTierException",
                    "AcrConfiguration requires the Essentials tier or higher", 400);
        }
        Map<String, Map<String, String>> overrides = new HashMap<>();
        for (Map.Entry<?, ?> entry : entries.entrySet()) {
            if (!(entry.getKey() instanceof String key) || !key.matches("Level[1-4]")) {
                throw invalid("AcrConfiguration keys must be Level1 through Level4");
            }
            if (!(entry.getValue() instanceof Map<?, ?> value)
                    || !(value.get("AcrValue") instanceof String acrValue)
                    || !acrValue.matches("[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,64}")) {
                throw invalid("AcrValue must be 1 to 64 characters without spaces, quotes, or backslashes");
            }
            overrides.put(key, Map.of("AcrValue", acrValue));
        }
        Set<String> values = new HashSet<>();
        for (Map<String, String> level : effective(overrides).values()) {
            if (!values.add(level.get("AcrValue"))) {
                throw invalid("AcrValue must be unique across all four levels");
            }
        }
        return overrides;
    }

    static String value(Map<String, Map<String, String>> overrides, int level) {
        return effective(overrides).get("Level" + level).get("AcrValue");
    }

    static int level(Map<String, Map<String, String>> overrides, String value) {
        for (int level = 1; level <= 4; level++) {
            if (value(overrides, level).equals(value)) {
                return level;
            }
        }
        return 0;
    }

    static Map<String, String> validateIdpMapping(Map<String, String> requested) {
        if (requested == null) {
            return null;
        }
        Map<String, String> result = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : requested.entrySet()) {
            if (!entry.getKey().matches("Level[1-4]") || entry.getValue() == null
                    || !entry.getValue().matches("[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,64}")) {
                throw invalid("AcrMapping must map Level1 through Level4 to valid ACR values");
            }
            result.put(entry.getKey(), entry.getValue());
        }
        return result;
    }

    private static AwsException invalid(String message) {
        return new AwsException("InvalidParameterException", message, 400);
    }
}
