package io.floci.aws.services.cognito;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.floci.aws.testing.IndependentServiceSettingsProfile;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static io.floci.aws.services.cognito.CognitoCustomDomainFixtures.jwtPayload;
import static io.floci.aws.services.cognito.CognitoRestAssuredUtils.cognitoAction;
import static io.floci.aws.services.cognito.CognitoRestAssuredUtils.cognitoJson;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * With {@code floci.services.cognito.issuer-base-url=https://cognito-idp.{region}.amazonaws.com}, user
 * pool tokens and discovery carry AWS's issuer, the keys stay on Floci's base URL, and every check of a
 * token Floci issued accepts the configured issuer. The setting comes from
 * {@link IndependentServiceSettingsProfile}.
 */
@QuarkusTest
@TestProfile(IndependentServiceSettingsProfile.class)
class CognitoIssuerBaseUrlIntegrationTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String PASSWORD = "Issuer1234!";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void tokensAndDiscoveryCarryTheConfiguredIssuer() throws Exception {
        Fixture fixture = fixture("issuer-tokens");
        String expected = "https://cognito-idp.us-east-1.amazonaws.com/" + fixture.poolId();
        JsonNode auth = signIn(fixture);

        assertEquals(expected, jwtPayload(auth.path("AccessToken").asText()).path("iss").asText());
        assertEquals(expected, jwtPayload(auth.path("IdToken").asText()).path("iss").asText());
        JsonNode refreshed = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"REFRESH_TOKEN_AUTH","AuthParameters":{"REFRESH_TOKEN":"%s"}}
                """.formatted(fixture.clientId(), auth.path("RefreshToken").asText())).path("AuthenticationResult");
        assertEquals(expected, jwtPayload(refreshed.path("AccessToken").asText()).path("iss").asText());

        JsonNode discovery = MAPPER.readTree(
                given().get("/" + fixture.poolId() + "/.well-known/openid-configuration")
                        .then().statusCode(200).extract().asString());
        assertEquals(expected, discovery.path("issuer").asText());
        String jwksUri = discovery.path("jwks_uri").asText();
        assertFalse(jwksUri.startsWith("https://cognito-idp."), "keys stay on Floci's base URL: " + jwksUri);
        assertTrue(jwksUri.endsWith("/" + fixture.poolId() + "/.well-known/jwks.json"), jwksUri);
        assertFalse(discovery.path("token_endpoint").asText().startsWith("https://cognito-idp."));
        given().get("/" + fixture.poolId() + "/.well-known/jwks.json").then().statusCode(200)
                .body("keys", hasSize(1));
    }

    @Test
    void tokenChecksAcceptTheConfiguredIssuer() throws Exception {
        Fixture fixture = fixture("issuer-checks");
        JsonNode auth = signIn(fixture);
        String accessToken = auth.path("AccessToken").asText();
        String body = "{\"AccessToken\":\"" + accessToken + "\"}";

        cognitoAction("GetUser", body).then().statusCode(200).body("Username", equalTo("alice"));
        cognitoAction("GetUserAuthFactors", body).then().statusCode(200);
        cognitoAction("ChangePassword", """
                {"AccessToken":"%s","PreviousPassword":"%s","ProposedPassword":"Issuer5678!"}
                """.formatted(accessToken, PASSWORD)).then().statusCode(200);
        JsonNode stepUp = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"alice","ACCESS_TOKEN":"%s","TARGET_ACR_VALUES":"urn:cognito:loa:1",
                 "MAX_AGE":"0"}}
                """.formatted(fixture.clientId(), accessToken));
        assertTrue(stepUp.has("ChallengeName"), "a verified access token starts step-up: " + stepUp);

        cognitoAction("RevokeToken", """
                {"ClientId":"%s","Token":"%s"}
                """.formatted(fixture.clientId(), auth.path("RefreshToken").asText())).then().statusCode(200);
        cognitoAction("GetUser", body).then().statusCode(400).body("__type", equalTo("NotAuthorizedException"));

        String second = signIn(fixture, "Issuer5678!").path("AccessToken").asText();
        cognitoAction("GlobalSignOut", "{\"AccessToken\":\"" + second + "\"}").then().statusCode(200);
        cognitoAction("GetUser", "{\"AccessToken\":\"" + second + "\"}").then().statusCode(400)
                .body("__type", equalTo("NotAuthorizedException"));
    }

    private record Fixture(String poolId, String clientId) {}

    private static Fixture fixture(String name) throws Exception {
        String poolId = cognitoJson("CreateUserPool", """
                {"PoolName":"%s","Policies":{"SignInPolicy":{"AllowedFirstAuthFactors":["PASSWORD"]}}}
                """.formatted(name)).path("UserPool").path("Id").asText();
        String clientId = cognitoJson("CreateUserPoolClient", """
                {"UserPoolId":"%s","ClientName":"%s","EnableTokenRevocation":true,
                 "ExplicitAuthFlows":["ALLOW_USER_PASSWORD_AUTH","ALLOW_USER_AUTH","ALLOW_REFRESH_TOKEN_AUTH"]}
                """.formatted(poolId, name)).path("UserPoolClient").path("ClientId").asText();
        cognitoJson("AdminCreateUser", """
                {"UserPoolId":"%s","Username":"alice","MessageAction":"SUPPRESS"}
                """.formatted(poolId));
        cognitoJson("AdminSetUserPassword", """
                {"UserPoolId":"%s","Username":"alice","Password":"%s","Permanent":true}
                """.formatted(poolId, PASSWORD));
        return new Fixture(poolId, clientId);
    }

    private static JsonNode signIn(Fixture fixture) throws Exception {
        return signIn(fixture, PASSWORD);
    }

    private static JsonNode signIn(Fixture fixture, String password) throws Exception {
        return cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_PASSWORD_AUTH",
                 "AuthParameters":{"USERNAME":"alice","PASSWORD":"%s"}}
                """.formatted(fixture.clientId(), password)).path("AuthenticationResult");
    }
}
