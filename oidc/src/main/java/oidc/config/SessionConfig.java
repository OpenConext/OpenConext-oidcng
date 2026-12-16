package oidc.config;

import oidc.model.User;
import oidc.user.OidcSamlAuthentication;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.mongodb.spring.session.JacksonMongoSessionConverter;
import org.mongodb.spring.session.config.annotation.web.http.EnableMongoHttpSession;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.session.web.http.DefaultCookieSerializer;
import tools.jackson.databind.JacksonModule;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

import java.util.ArrayList;
import java.util.List;

@Configuration
@EnableMongoHttpSession
public class SessionConfig {

    @Bean
    DefaultCookieSerializer cookieSerializer(@Value("${secure_cookie}") boolean secureCookie) {
        DefaultCookieSerializer defaultCookieSerializer = new DefaultCookieSerializer();
        //We don't need same-site as the load-balancer takes care of this
        defaultCookieSerializer.setSameSite(null);
        defaultCookieSerializer.setUseSecureCookie(secureCookie);
        return defaultCookieSerializer;
    }

    @Bean
    JacksonMongoSessionConverter mongoSessionConverter() {
        //Jackson only restores approved types. Spring Security approves its own types and the common collections
        BasicPolymorphicTypeValidator.Builder approvedTypes = BasicPolymorphicTypeValidator.builder()
                .allowIfSubType(OidcSamlAuthentication.class)
                .allowIfSubType(User.class);
        List<JacksonModule> modules = new ArrayList<>(
                SecurityJacksonModules.getModules(getClass().getClassLoader(), approvedTypes));
        modules.add(new AuthenticationMixinModule());
        return new JacksonMongoSessionConverter(modules);
    }

}
