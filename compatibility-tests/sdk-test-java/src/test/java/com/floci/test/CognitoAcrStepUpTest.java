package com.floci.test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AcrLevelConfigType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.AuthFlowType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ChallengeNameType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.ExplicitAuthFlowsType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.InitiateAuthResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.MessageActionType;
import software.amazon.awssdk.services.cognitoidentityprovider.model.RespondToAuthChallengeResponse;
import software.amazon.awssdk.services.cognitoidentityprovider.model.UserPoolMfaType;

import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class CognitoAcrStepUpTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    void sdkPasswordSessionStepsUpToTotpAndKeepsClaimsOnRefresh() throws Exception {
        try (CognitoIdentityProviderClient cognito = TestFixtures.cognitoClient()) {
            String poolId = cognito.createUserPool(b -> b.poolName("compat-acr-" + UUID.randomUUID())
                    .acrConfiguration(Map.of("Level1", AcrLevelConfigType.builder()
                            .acrValue("urn:compat:loa:1").build())))
                    .userPool().id();
            try {
                assertThat(cognito.describeUserPool(b -> b.userPoolId(poolId)).userPool()
                        .acrConfiguration().get("Level1").acrValue()).isEqualTo("urn:compat:loa:1");
                cognito.setUserPoolMfaConfig(b -> b.userPoolId(poolId)
                        .mfaConfiguration(UserPoolMfaType.OPTIONAL)
                        .softwareTokenMfaConfiguration(m -> m.enabled(true)));
                String clientId = cognito.createUserPoolClient(b -> b.userPoolId(poolId)
                        .clientName("compat-acr-client")
                        .explicitAuthFlows(ExplicitAuthFlowsType.ALLOW_USER_PASSWORD_AUTH,
                                ExplicitAuthFlowsType.ALLOW_USER_AUTH,
                                ExplicitAuthFlowsType.ALLOW_REFRESH_TOKEN_AUTH))
                        .userPoolClient().clientId();
                String username = "step-up-user";
                cognito.adminCreateUser(b -> b.userPoolId(poolId).username(username)
                        .messageAction(MessageActionType.SUPPRESS));
                cognito.adminSetUserPassword(b -> b.userPoolId(poolId).username(username)
                        .password("SdkStepUp123!").permanent(true));
                InitiateAuthResponse password = cognito.initiateAuth(b -> b.clientId(clientId)
                        .authFlow(AuthFlowType.USER_PASSWORD_AUTH)
                        .authParameters(Map.of("USERNAME", username, "PASSWORD", "SdkStepUp123!")));
                String accessToken = password.authenticationResult().accessToken();
                JsonNode before = claims(accessToken);
                assertThat(before.path("acr").asText()).isEqualTo("urn:compat:loa:1");
                assertThat(before.path("amr").toString()).isEqualTo("[\"pwd\"]");

                String secret = cognito.associateSoftwareToken(b -> b.accessToken(accessToken)).secretCode();
                String setupCode = CognitoTotpMfaTest.totp(secret, Instant.now());
                cognito.verifySoftwareToken(b -> b.accessToken(accessToken)
                        .userCode(setupCode));
                cognito.setUserMFAPreference(b -> b.accessToken(accessToken)
                        .softwareTokenMfaSettings(m -> m.enabled(true).preferredMfa(true)));

                InitiateAuthResponse challenge = cognito.initiateAuth(b -> b.clientId(clientId)
                        .authFlow(AuthFlowType.USER_AUTH)
                        .authParameters(Map.of("USERNAME", username, "ACCESS_TOKEN", accessToken,
                                "TARGET_ACR_VALUES", "urn:cognito:loa:4", "MAX_AGE", "3600")));
                assertThat(challenge.challengeName()).isEqualTo(ChallengeNameType.SOFTWARE_TOKEN_MFA);
                String signInCode = CognitoTotpMfaTest.totp(secret, Instant.now());
                RespondToAuthChallengeResponse stepped = cognito.respondToAuthChallenge(b -> b.clientId(clientId)
                        .challengeName(ChallengeNameType.SOFTWARE_TOKEN_MFA)
                        .session(challenge.session())
                        .challengeResponses(Map.of("USERNAME", username,
                                "SOFTWARE_TOKEN_MFA_CODE", signInCode)));
                JsonNode after = claims(stepped.authenticationResult().accessToken());
                assertThat(after.path("acr").asText()).isEqualTo("urn:cognito:loa:4");
                assertThat(after.path("amr").toString()).isEqualTo("[\"pwd\",\"otp\",\"mfa\"]");
                assertThat(after.path("auth_time").asLong()).isGreaterThanOrEqualTo(
                        before.path("auth_time").asLong());

                JsonNode refreshed = claims(cognito.getTokensFromRefreshToken(b -> b.clientId(clientId)
                        .refreshToken(stepped.authenticationResult().refreshToken()))
                        .authenticationResult().accessToken());
                assertThat(refreshed.path("acr")).isEqualTo(after.path("acr"));
                assertThat(refreshed.path("amr")).isEqualTo(after.path("amr"));
                assertThat(refreshed.path("auth_time")).isEqualTo(after.path("auth_time"));
            } finally {
                cognito.deleteUserPool(b -> b.userPoolId(poolId));
            }
        }
    }

    private static JsonNode claims(String jwt) throws Exception {
        return JSON.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
    }
}
