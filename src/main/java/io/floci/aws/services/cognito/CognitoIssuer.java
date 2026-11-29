package io.floci.aws.services.cognito;

import java.net.URI;
import java.net.URISyntaxException;

/**
 * The {@code iss} of a user pool's tokens and the {@code issuer} of its OIDC discovery document. By
 * default it is Floci's reachable base URL followed by the pool ID. With
 * {@code floci.services.cognito.issuer-base-url} it is that URL, with {@code {region}} replaced by the
 * pool's region, followed by the pool ID, so it can match AWS's
 * {@code https://cognito-idp.<region>.amazonaws.com/<userPoolId>} while keys stay on Floci's base URL.
 */
final class CognitoIssuer {

    static final String REGION_PLACEHOLDER = "{region}";
    /** Stands in for the placeholder while the configured URL is parsed, as a real region would. */
    private static final String SAMPLE_REGION = "region";

    private final String localBaseUrl;
    private final String issuerBaseUrl;

    /**
     * @param localBaseUrl  Floci's base URL, without a trailing slash
     * @param issuerBaseUrl the configured issuer base URL, or null for the default
     */
    CognitoIssuer(String localBaseUrl, String issuerBaseUrl) {
        this.localBaseUrl = localBaseUrl;
        this.issuerBaseUrl = issuerBaseUrl == null || issuerBaseUrl.isBlank() ? null : validate(issuerBaseUrl);
    }

    /** The issuer of {@code poolId}'s tokens. Pool IDs are {@code <region>_<id>}. */
    String issuer(String poolId) {
        if (issuerBaseUrl == null) {
            return localBaseUrl + "/" + poolId;
        }
        int separator = poolId.indexOf('_');
        String region = separator > 0 ? poolId.substring(0, separator) : poolId;
        return issuerBaseUrl.replace(REGION_PLACEHOLDER, region) + "/" + poolId;
    }

    /** The pool ID {@code issuer} names, or null when it is not an issuer of this form. */
    String poolIdOf(String issuer) {
        if (issuer == null) {
            return null;
        }
        int slash = issuer.lastIndexOf('/');
        if (slash < 0 || slash == issuer.length() - 1) {
            return null;
        }
        String poolId = issuer.substring(slash + 1);
        return issuer(poolId).equals(issuer) ? poolId : null;
    }

    /**
     * The configured issuer base URL without a trailing slash, refused unless it is an absolute
     * {@code http} or {@code https} URL with a host and nothing past it: no user info, path, query or
     * fragment, as an AWS issuer has none before the pool ID.
     */
    static String validate(String configured) {
        String value = configured.strip();
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        URI uri;
        try {
            uri = new URI(value.replace(REGION_PLACEHOLDER, SAMPLE_REGION));
        } catch (URISyntaxException e) {
            throw invalid(configured, "it is not a URL");
        }
        if (!"http".equals(uri.getScheme()) && !"https".equals(uri.getScheme())) {
            throw invalid(configured, "it must be an absolute http or https URL");
        }
        if (uri.getHost() == null) {
            throw invalid(configured, "it has no host");
        }
        if (uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
                || (uri.getRawPath() != null && !uri.getRawPath().isEmpty())) {
            throw invalid(configured, "it may not carry user info, a path, a query or a fragment");
        }
        return value;
    }

    private static IllegalArgumentException invalid(String configured, String reason) {
        return new IllegalArgumentException("floci.services.cognito.issuer-base-url '" + configured
                + "' is invalid: " + reason + ".");
    }
}
