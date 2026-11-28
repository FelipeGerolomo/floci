package io.floci.aws.services.cognito;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.Base64;

import static io.floci.aws.services.cognito.CognitoRestAssuredUtils.cognitoAction;
import static io.floci.aws.services.cognito.CognitoRestAssuredUtils.cognitoJson;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

@QuarkusTest
class CognitoAcrClaimsIntegrationTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Inject
    Clock clock;

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void passwordClaimsSurviveRefreshWithoutChangingAuthTime() throws Exception {
        String poolId = cognitoJson("CreateUserPool", """
                {"PoolName":"acr-claims", "AcrConfiguration":
                 {"Level1":{"AcrValue":"urn:example:loa:1"}}}
                """).path("UserPool").path("Id").asText();
        JsonNode described = cognitoJson("DescribeUserPool", """
                {"UserPoolId":"%s"}
                """.formatted(poolId)).path("UserPool").path("AcrConfiguration");
        assertEquals("urn:example:loa:1", described.path("Level1").path("AcrValue").asText());
        assertEquals("urn:cognito:loa:4", described.path("Level4").path("AcrValue").asText());

        String clientId = cognitoJson("CreateUserPoolClient", """
                {"UserPoolId":"%s","ClientName":"acr-client",
                 "ExplicitAuthFlows":["ALLOW_USER_PASSWORD_AUTH","ALLOW_REFRESH_TOKEN_AUTH"]}
                """.formatted(poolId)).path("UserPoolClient").path("ClientId").asText();
        cognitoJson("AdminCreateUser", """
                {"UserPoolId":"%s","Username":"alice","MessageAction":"SUPPRESS"}
                """.formatted(poolId));
        cognitoJson("AdminSetUserPassword", """
                {"UserPoolId":"%s","Username":"alice","Password":"Perm1234!","Permanent":true}
                """.formatted(poolId));

        JsonNode auth = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_PASSWORD_AUTH",
                 "AuthParameters":{"USERNAME":"alice","PASSWORD":"Perm1234!"}}
                """.formatted(clientId)).path("AuthenticationResult");
        JsonNode access = payload(auth.path("AccessToken").asText());
        JsonNode id = payload(auth.path("IdToken").asText());
        assertEquals("urn:example:loa:1", access.path("acr").asText());
        assertEquals("urn:example:loa:1", id.path("acr").asText());
        assertEquals("pwd", access.path("amr").get(0).asText());
        assertEquals("pwd", id.path("amr").get(0).asText());

        JsonNode refreshed = cognitoJson("GetTokensFromRefreshToken", """
                {"ClientId":"%s","RefreshToken":"%s"}
                """.formatted(clientId, auth.path("RefreshToken").asText())).path("AuthenticationResult");
        JsonNode refreshedAccess = payload(refreshed.path("AccessToken").asText());
        assertEquals(access.path("acr"), refreshedAccess.path("acr"));
        assertEquals(access.path("amr"), refreshedAccess.path("amr"));
        assertEquals(access.path("auth_time"), refreshedAccess.path("auth_time"));
        assertFalse(refreshed.has("RefreshToken"));
    }

    @Test
    void userAuthStepsPasswordSessionUpToTotpAndEnforcesFreshness() throws Exception {
        String poolId = cognitoJson("CreateUserPool", """
                {"PoolName":"step-up-totp"}
                """).path("UserPool").path("Id").asText();
        cognitoJson("SetUserPoolMfaConfig", """
                {"UserPoolId":"%s","MfaConfiguration":"OPTIONAL",
                 "SoftwareTokenMfaConfiguration":{"Enabled":true}}
                """.formatted(poolId));
        String clientId = cognitoJson("CreateUserPoolClient", """
                {"UserPoolId":"%s","ClientName":"step-up-client",
                 "ExplicitAuthFlows":["ALLOW_USER_PASSWORD_AUTH","ALLOW_USER_AUTH","ALLOW_REFRESH_TOKEN_AUTH"]}
                """.formatted(poolId)).path("UserPoolClient").path("ClientId").asText();
        cognitoJson("AdminCreateUser", """
                {"UserPoolId":"%s","Username":"alice","MessageAction":"SUPPRESS"}
                """.formatted(poolId));
        cognitoJson("AdminSetUserPassword", """
                {"UserPoolId":"%s","Username":"alice","Password":"Perm1234!","Permanent":true}
                """.formatted(poolId));
        String accessToken = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_PASSWORD_AUTH",
                 "AuthParameters":{"USERNAME":"alice","PASSWORD":"Perm1234!"}}
                """.formatted(clientId)).path("AuthenticationResult").path("AccessToken").asText();
        cognitoJson("AdminCreateUser", """
                {"UserPoolId":"%s","Username":"bob","MessageAction":"SUPPRESS"}
                """.formatted(poolId));
        cognitoAction("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"bob","ACCESS_TOKEN":"%s",
                 "TARGET_ACR_VALUES":"urn:cognito:loa:4"}}
                """.formatted(clientId, accessToken)).then().statusCode(400)
                .body("__type", equalTo("NotAuthorizedException"));
        cognitoAction("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"alice","ACCESS_TOKEN":"%s"}}
                """.formatted(clientId, accessToken)).then().statusCode(400)
                .body("__type", equalTo("InvalidParameterException"));
        String secret = cognitoJson("AssociateSoftwareToken", """
                {"AccessToken":"%s"}
                """.formatted(accessToken)).path("SecretCode").asText();
        String code = CognitoTotp.code(secret, clock.instant());
        cognitoJson("VerifySoftwareToken", """
                {"AccessToken":"%s","UserCode":"%s"}
                """.formatted(accessToken, code));
        cognitoJson("SetUserMFAPreference", """
                {"AccessToken":"%s","SoftwareTokenMfaSettings":{"Enabled":true,"PreferredMfa":true}}
                """.formatted(accessToken));

        JsonNode challenge = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"alice","ACCESS_TOKEN":"%s",
                 "TARGET_ACR_VALUES":"urn:cognito:loa:4","MAX_AGE":"3600"}}
                """.formatted(clientId, accessToken));
        assertEquals("SOFTWARE_TOKEN_MFA", challenge.path("ChallengeName").asText());
        assertFalse(challenge.has("AuthenticationResult"));
        String session = challenge.path("Session").asText();
        String badCode = code.equals("000000") ? "000001" : "000000";
        cognitoAction("RespondToAuthChallenge", """
                {"ClientId":"%s","ChallengeName":"SOFTWARE_TOKEN_MFA","Session":"%s",
                 "ChallengeResponses":{"USERNAME":"alice","SOFTWARE_TOKEN_MFA_CODE":"%s"}}
                """.formatted(clientId, session, badCode)).then().statusCode(400)
                .body("__type", equalTo("CodeMismatchException"));
        JsonNode stepped = cognitoJson("RespondToAuthChallenge", """
                {"ClientId":"%s","ChallengeName":"SOFTWARE_TOKEN_MFA","Session":"%s",
                 "ChallengeResponses":{"USERNAME":"alice","SOFTWARE_TOKEN_MFA_CODE":"%s"}}
                """.formatted(clientId, session, code)).path("AuthenticationResult");
        JsonNode claims = payload(stepped.path("AccessToken").asText());
        assertEquals("urn:cognito:loa:4", claims.path("acr").asText());
        assertEquals("[\"pwd\",\"otp\",\"mfa\"]", claims.path("amr").toString());
        JsonNode refreshed = cognitoJson("GetTokensFromRefreshToken", """
                {"ClientId":"%s","RefreshToken":"%s"}
                """.formatted(clientId, stepped.path("RefreshToken").asText())).path("AuthenticationResult");
        JsonNode refreshedClaims = payload(refreshed.path("AccessToken").asText());
        assertEquals(claims.path("acr"), refreshedClaims.path("acr"));
        assertEquals(claims.path("amr"), refreshedClaims.path("amr"));
        assertEquals(claims.path("auth_time"), refreshedClaims.path("auth_time"));

        cognitoAction("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"alice","ACCESS_TOKEN":"%s",
                 "TARGET_ACR_VALUES":"urn:cognito:loa:4"}}
                """.formatted(clientId, stepped.path("AccessToken").asText())).then().statusCode(400)
                .body("__type", equalTo("NotAuthorizedException"));

        JsonNode fresh = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"alice","ACCESS_TOKEN":"%s",
                 "TARGET_ACR_VALUES":"urn:cognito:loa:4","MAX_AGE":"0",
                 "PREFERRED_CHALLENGE":"PASSWORD"}}
                """.formatted(clientId, accessToken));
        assertEquals("PASSWORD", fresh.path("ChallengeName").asText());
        assertFalse(fresh.has("AuthenticationResult"));
    }

    @Test
    void stepUpOffersConfiguredSmsOtpWhenNoMessageMfaFactorIsEnabled() throws Exception {
        String poolId = cognitoJson("CreateUserPool", """
                {"PoolName":"step-up-sms-choice",
                 "Policies":{"SignInPolicy":{"AllowedFirstAuthFactors":["PASSWORD","SMS_OTP"]}}}
                """).path("UserPool").path("Id").asText();
        String clientId = cognitoJson("CreateUserPoolClient", """
                {"UserPoolId":"%s","ClientName":"step-up-sms-client",
                 "ExplicitAuthFlows":["ALLOW_USER_PASSWORD_AUTH","ALLOW_USER_AUTH"]}
                """.formatted(poolId)).path("UserPoolClient").path("ClientId").asText();
        cognitoJson("AdminCreateUser", """
                {"UserPoolId":"%s","Username":"alice","MessageAction":"SUPPRESS",
                 "UserAttributes":[{"Name":"phone_number","Value":"+15555550123"},
                                   {"Name":"phone_number_verified","Value":"true"}]}
                """.formatted(poolId));
        cognitoJson("AdminSetUserPassword", """
                {"UserPoolId":"%s","Username":"alice","Password":"Perm1234!","Permanent":true}
                """.formatted(poolId));
        String accessToken = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_PASSWORD_AUTH",
                 "AuthParameters":{"USERNAME":"alice","PASSWORD":"Perm1234!"}}
                """.formatted(clientId)).path("AuthenticationResult").path("AccessToken").asText();
        JsonNode challenge = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_AUTH",
                 "AuthParameters":{"USERNAME":"alice","ACCESS_TOKEN":"%s",
                 "TARGET_ACR_VALUES":"urn:cognito:loa:2"}}
                """.formatted(clientId, accessToken));
        assertEquals("SELECT_CHALLENGE", challenge.path("ChallengeName").asText());
        assertEquals("[\"SMS_OTP\"]", challenge.path("AvailableChallenges").toString());
    }

    @Test
    void rotationKeepsClaimsAndRejectsAUsedRefreshToken() throws Exception {
        String poolId = cognitoJson("CreateUserPool", "{\"PoolName\":\"step-up-rotation\"}")
                .path("UserPool").path("Id").asText();
        String clientId = cognitoJson("CreateUserPoolClient", """
                {"UserPoolId":"%s","ClientName":"rotation",
                 "ExplicitAuthFlows":["ALLOW_USER_PASSWORD_AUTH"],
                 "RefreshTokenRotation":{"Feature":"ENABLED","RetryGracePeriodSeconds":0}}
                """.formatted(poolId)).path("UserPoolClient").path("ClientId").asText();
        cognitoJson("AdminCreateUser", """
                {"UserPoolId":"%s","Username":"rotation-user","MessageAction":"SUPPRESS"}
                """.formatted(poolId));
        cognitoJson("AdminSetUserPassword", """
                {"UserPoolId":"%s","Username":"rotation-user","Password":"Perm1234!","Permanent":true}
                """.formatted(poolId));
        JsonNode initial = cognitoJson("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"USER_PASSWORD_AUTH",
                 "AuthParameters":{"USERNAME":"rotation-user","PASSWORD":"Perm1234!"}}
                """.formatted(clientId)).path("AuthenticationResult");
        String firstRefresh = initial.path("RefreshToken").asText();
        JsonNode first = cognitoJson("GetTokensFromRefreshToken", """
                {"ClientId":"%s","RefreshToken":"%s"}
                """.formatted(clientId, firstRefresh)).path("AuthenticationResult");
        JsonNode originalClaims = payload(initial.path("AccessToken").asText());
        JsonNode firstClaims = payload(first.path("AccessToken").asText());
        assertEquals(originalClaims.path("acr"), firstClaims.path("acr"));
        assertEquals(originalClaims.path("amr"), firstClaims.path("amr"));
        assertEquals(originalClaims.path("auth_time"), firstClaims.path("auth_time"));
        assertFalse(first.path("RefreshToken").asText().equals(firstRefresh));
        cognitoAction("GetTokensFromRefreshToken", """
                {"ClientId":"%s","RefreshToken":"%s"}
                """.formatted(clientId, firstRefresh)).then().statusCode(400)
                .body("__type", equalTo("RefreshTokenReuseException"));
        JsonNode second = cognitoJson("GetTokensFromRefreshToken", """
                {"ClientId":"%s","RefreshToken":"%s"}
                """.formatted(clientId, first.path("RefreshToken").asText())).path("AuthenticationResult");
        JsonNode secondClaims = payload(second.path("AccessToken").asText());
        assertEquals(originalClaims.path("acr"), secondClaims.path("acr"));
        assertEquals(originalClaims.path("amr"), secondClaims.path("amr"));
        assertEquals(originalClaims.path("auth_time"), secondClaims.path("auth_time"));
        cognitoAction("InitiateAuth", """
                {"ClientId":"%s","AuthFlow":"REFRESH_TOKEN_AUTH",
                 "AuthParameters":{"REFRESH_TOKEN":"%s"}}
                """.formatted(clientId, second.path("RefreshToken").asText())).then().statusCode(400);
    }

    private static JsonNode payload(String jwt) throws Exception {
        return MAPPER.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
    }
}
