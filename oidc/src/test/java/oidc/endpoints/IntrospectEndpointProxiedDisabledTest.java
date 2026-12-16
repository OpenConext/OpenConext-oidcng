package oidc.endpoints;

import com.github.tomakehurst.wiremock.junit.WireMockRule;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import oidc.AbstractIntegrationTest;
import org.junit.ClassRule;
import org.junit.Test;
import org.springframework.boot.test.context.SpringBootTest;

import java.time.Instant;
import java.util.Date;
import java.util.Map;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static io.restassured.RestAssured.given;
import static org.junit.Assert.assertEquals;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = {
        "cron.node-cron-job-responsible=false",
        "features.proxied-token-introspection=false",
        "proxied-token-introspection.trusted-authorization-servers[0].issuer=https://as2.example.org/",
        "proxied-token-introspection.trusted-authorization-servers[0].jwks-uri=http://localhost:8095/jwks",
        "proxied-token-introspection.trusted-authorization-servers[0].introspection-uri=http://localhost:8095/introspect",
        "proxied-token-introspection.trusted-authorization-servers[0].client-id=as1",
        "proxied-token-introspection.trusted-authorization-servers[0].secret=as1-secret"
    })
public class IntrospectEndpointProxiedDisabledTest extends AbstractIntegrationTest {

    @ClassRule
    public static WireMockRule wireMockRule = new WireMockRule(8095);

    @Test
    public void tokenOfTrustedAuthorizationServer() throws Exception {
        RSAKey rsaKey = new RSAKeyGenerator(2048).keyID("as2-key").generate();
        SignedJWT signedJWT = new SignedJWT(
            new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.getKeyID()).build(),
            new JWTClaimsSet.Builder()
                .issuer("https://as2.example.org/")
                .expirationTime(Date.from(Instant.now().plusSeconds(3600)))
                .build());
        signedJWT.sign(new RSASSASigner(rsaKey));

        Map<String, Object> result = given()
            .when()
            .header("Content-type", "application/x-www-form-urlencoded")
            .auth()
            .preemptive()
            .basic("mock-sp", "secret")
            .formParam("token", signedJWT.serialize())
            .post("oidc/introspect")
            .as(mapTypeRef);

        assertEquals(Map.of("active", false), result);
        verify(0, anyRequestedFor(anyUrl()));
    }

}
