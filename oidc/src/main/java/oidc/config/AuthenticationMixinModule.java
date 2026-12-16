package oidc.config;

import org.springframework.security.saml2.provider.service.authentication.Saml2RedirectAuthenticationRequest;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.annotation.JsonDeserialize;
import tools.jackson.databind.jsontype.TypeDeserializer;
import tools.jackson.databind.module.SimpleModule;

public class AuthenticationMixinModule extends SimpleModule {

    public AuthenticationMixinModule() {
        super.setMixInAnnotation(Saml2RedirectAuthenticationRequest.class, Saml2RedirectAuthenticationRequestMixin.class);
    }

    @JsonDeserialize(using = Saml2RedirectAuthenticationRequestDeserializer.class)
    private static class Saml2RedirectAuthenticationRequestMixin {
    }

    public static class Saml2RedirectAuthenticationRequestDeserializer extends ValueDeserializer<Saml2RedirectAuthenticationRequest> {

        @Override
        public Saml2RedirectAuthenticationRequest deserialize(JsonParser p, DeserializationContext ctxt) {
            //We are not interested in the values, but they must be read to continue with the rest of the session
            ctxt.readTree(p);
            return null;
        }

        @Override
        public Object deserializeWithType(JsonParser p, DeserializationContext ctxt, TypeDeserializer typeDeserializer) {
            return this.deserialize(p, ctxt);
        }
    }

}
