package oidc.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.util.Assert;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@ConfigurationProperties(prefix = "proxied-token-introspection")
@Getter
@Setter
public class TrustedAuthorizationServers {

    private List<TrustedAuthorizationServer> trustedAuthorizationServers = new ArrayList<>();

    public void validate() {
        Set<String> issuers = new HashSet<>();
        trustedAuthorizationServers.forEach(server -> {
            String issuer = server.getIssuer();
            Assert.hasText(issuer, "issuer is required for all trusted-authorization-servers");
            Assert.isTrue(issuers.add(issuer), "Duplicate issuer in the trusted-authorization-servers: " + issuer);
            Assert.hasText(server.getJwksUri(), "jwks-uri is required for trusted Authorization Server " + issuer);
            Assert.hasText(server.getIntrospectionUri(), "introspection-uri is required for trusted Authorization Server " + issuer);
            Assert.hasText(server.getClientId(), "client-id is required for trusted Authorization Server " + issuer);
            Assert.hasText(server.getSecret(), "secret is required for trusted Authorization Server " + issuer);
        });
    }

    @Getter
    @Setter
    public static class TrustedAuthorizationServer {
        private String issuer;
        private String jwksUri;
        private String introspectionUri;
        private String clientId;
        private String secret;

    }

}
