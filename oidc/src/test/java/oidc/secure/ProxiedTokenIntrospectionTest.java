package oidc.secure;

import oidc.config.TrustedAuthorizationServers;
import oidc.config.TrustedAuthorizationServers.TrustedAuthorizationServer;
import oidc.exceptions.UnsupportedJWTException;
import org.junit.Test;

import java.util.List;
import java.util.function.Consumer;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;

public class ProxiedTokenIntrospectionTest {

    private static final String OWN_ISSUER = "https://own.example.org";

    @Test
    public void validConfiguration() {
        assertFalse(proxiedTokenIntrospection(true, server(s -> {
        })).isApplicable("opaque"));
        //Nothing to validate
        proxiedTokenIntrospection(true);
    }

    @Test
    public void requiredFields() {
        List<Consumer<TrustedAuthorizationServer>> consumers = List.of(
            s -> s.setIssuer(null),
            s -> s.setJwksUri(" "),
            s -> s.setIntrospectionUri(null),
            s -> s.setClientId(null),
            s -> s.setSecret("")
        );
        consumers.forEach(consumer -> assertThrows(IllegalArgumentException.class,
            () -> proxiedTokenIntrospection(true, server(consumer))));
    }

    @Test
    public void ownIssuer() {
        assertThrows(IllegalArgumentException.class,
            () -> proxiedTokenIntrospection(true, server(s -> s.setIssuer(OWN_ISSUER))));
    }

    @Test
    public void duplicateIssuer() {
        assertThrows(IllegalArgumentException.class,
            () -> proxiedTokenIntrospection(true, server(s -> {
            }), server(s -> {
            })));
    }

    @Test
    public void insecureUrls() {
        assertThrows(UnsupportedJWTException.class,
            () -> proxiedTokenIntrospection(true, server(s -> s.setJwksUri("http://as.example.org/jwks"))));
        assertThrows(UnsupportedJWTException.class,
            () -> proxiedTokenIntrospection(true, server(s -> s.setIntrospectionUri("http://as.example.org/introspect"))));
    }

    @Test
    public void noValidationWhenDisabled() {
        proxiedTokenIntrospection(false, server(s -> s.setSecret(null)));
    }

    private ProxiedTokenIntrospection proxiedTokenIntrospection(boolean enabled, TrustedAuthorizationServer... servers) {
        TrustedAuthorizationServers trustedAuthorizationServers = new TrustedAuthorizationServers();
        trustedAuthorizationServers.setTrustedAuthorizationServers(List.of(servers));
        return new ProxiedTokenIntrospection(trustedAuthorizationServers, enabled, OWN_ISSUER);
    }

    private TrustedAuthorizationServer server(Consumer<TrustedAuthorizationServer> consumer) {
        TrustedAuthorizationServer server = new TrustedAuthorizationServer();
        server.setIssuer("https://as.example.org");
        server.setJwksUri("https://as.example.org/jwks");
        server.setIntrospectionUri("https://as.example.org/introspect");
        server.setClientId("as1");
        server.setSecret("secret");
        consumer.accept(server);
        return server;
    }

}
