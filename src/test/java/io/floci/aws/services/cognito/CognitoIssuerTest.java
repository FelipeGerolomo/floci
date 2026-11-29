package io.floci.aws.services.cognito;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CognitoIssuerTest {

    private static final String LOCAL = "http://localhost:4566";
    private static final String AWS_FORMAT = "https://cognito-idp.{region}.amazonaws.com";

    @Test
    void unsetKeepsTheBaseUrlIssuer() {
        CognitoIssuer issuer = new CognitoIssuer(LOCAL, null);

        assertEquals(LOCAL + "/us-east-1_abc123", issuer.issuer("us-east-1_abc123"));
        assertEquals("us-east-1_abc123", issuer.poolIdOf(LOCAL + "/us-east-1_abc123"));
    }

    @Test
    void blankIsTheSameAsUnset() {
        assertEquals(LOCAL + "/eu-west-1_x", new CognitoIssuer(LOCAL, "  ").issuer("eu-west-1_x"));
    }

    @Test
    void regionPlaceholderTakesThePoolsRegion() {
        CognitoIssuer issuer = new CognitoIssuer(LOCAL, AWS_FORMAT);

        assertEquals("https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_Ab12Cd34E",
                issuer.issuer("eu-central-1_Ab12Cd34E"));
        assertEquals("eu-central-1_Ab12Cd34E",
                issuer.poolIdOf("https://cognito-idp.eu-central-1.amazonaws.com/eu-central-1_Ab12Cd34E"));
    }

    @Test
    void anIssuerOfAnotherFormNamesNoPool() {
        CognitoIssuer issuer = new CognitoIssuer(LOCAL, AWS_FORMAT);

        assertNull(issuer.poolIdOf(LOCAL + "/us-east-1_abc123"), "the local form is not accepted once configured");
        assertNull(issuer.poolIdOf("https://cognito-idp.us-west-2.amazonaws.com/us-east-1_abc123"),
                "the region must be the pool's");
        assertNull(issuer.poolIdOf("https://cognito-idp.us-east-1.amazonaws.com/"));
        assertNull(issuer.poolIdOf(null));
    }

    @Test
    void trailingSlashIsDropped() {
        assertEquals("https://issuer.example.com/us-east-1_a",
                new CognitoIssuer(LOCAL, "https://issuer.example.com/").issuer("us-east-1_a"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "cognito-idp.{region}.amazonaws.com",
            "ftp://issuer.example.com",
            "https://",
            "https://user@issuer.example.com",
            "https://issuer.example.com/prefix",
            "https://issuer.example.com?x=1",
            "https://issuer.example.com#fragment",
            "https://issuer example.com"
    })
    void unusableUrlsAreRefused(String configured) {
        assertThrows(IllegalArgumentException.class, () -> new CognitoIssuer(LOCAL, configured));
    }
}
