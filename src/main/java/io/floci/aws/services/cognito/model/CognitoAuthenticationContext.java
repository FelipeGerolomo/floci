package io.floci.aws.services.cognito.model;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Factors actually verified for one sign-in, in completion order. */
public record CognitoAuthenticationContext(List<String> methods, Integer assertedLevel) {

    private static final Set<String> FACTORS = Set.of("pwd", "otp", "sms", "email_otp", "swk", "hwk", "mfa", "fed");

    public CognitoAuthenticationContext {
        if (methods == null || !FACTORS.containsAll(methods)) {
            throw new IllegalArgumentException("Unknown authentication method");
        }
        if (assertedLevel == null && methods.contains("mfa")) {
            throw new IllegalArgumentException("MFA is derived from verified local factors");
        }
        if (assertedLevel != null && (assertedLevel < 1 || assertedLevel > 4)) {
            throw new IllegalArgumentException("Unknown authentication level");
        }
        methods = List.copyOf(new LinkedHashSet<>(methods));
    }

    /** Whether {@code method} is an authentication method reference a context can hold. */
    public static boolean isKnownMethod(String method) {
        return FACTORS.contains(method);
    }

    public CognitoAuthenticationContext(List<String> methods) {
        this(methods, null);
    }

    public static CognitoAuthenticationContext federated(int level, List<String> methods) {
        return new CognitoAuthenticationContext(methods.isEmpty() ? List.of("fed") : methods, level);
    }

    public static CognitoAuthenticationContext of(String method) {
        return new CognitoAuthenticationContext(List.of(method));
    }

    public CognitoAuthenticationContext withFactor(String method) {
        List<String> completed = new ArrayList<>(methods);
        completed.add(method);
        return new CognitoAuthenticationContext(completed);
    }

    public List<String> amr() {
        if (assertedLevel != null) {
            return methods;
        }
        List<String> result = new ArrayList<>(methods);
        if (methods.size() >= 2 && !methods.contains("fed")) {
            result.add("mfa");
        }
        return List.copyOf(result);
    }

    public int level() {
        if (assertedLevel != null) {
            return assertedLevel;
        }
        if (methods.contains("pwd") && methods.contains("otp")) {
            return 4;
        }
        if (methods.contains("swk") || methods.contains("hwk")
                || (methods.contains("pwd") && (methods.contains("sms") || methods.contains("email_otp")))) {
            return 3;
        }
        if (methods.contains("sms") || methods.contains("email_otp")) {
            return 2;
        }
        return methods.contains("pwd") ? 1 : 0;
    }

    public String serialize() {
        return (assertedLevel == null ? "" : "F" + assertedLevel + ":") + String.join(",", methods);
    }

    public static CognitoAuthenticationContext deserialize(String value) {
        if (value.startsWith("F") && value.length() >= 3 && value.charAt(2) == ':') {
            int level = Character.digit(value.charAt(1), 10);
            return federated(level, List.of(value.substring(3).split(",")));
        }
        return new CognitoAuthenticationContext(List.of(value.split(",")));
    }
}
