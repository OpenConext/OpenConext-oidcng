package oidc.config;

import com.mongodb.client.model.Filters;
import com.mongodb.client.model.ReplaceOptions;
import com.mongodb.client.model.Updates;
import jakarta.servlet.http.Cookie;
import oidc.AbstractIntegrationTest;
import oidc.model.User;
import oidc.user.OidcSamlAuthentication;
import org.bson.Document;
import org.junit.Test;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.xml.config.XMLObjectProviderRegistry;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.NameID;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.impl.AssertionBuilder;
import org.opensaml.saml.saml2.core.impl.NameIDBuilder;
import org.opensaml.saml.saml2.core.impl.SubjectBuilder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.saml2.core.Saml2Error;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import org.springframework.security.saml2.provider.service.authentication.Saml2RedirectAuthenticationRequest;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.web.WebAttributes;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;

import java.io.IOException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.IntStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Guards the Mongo-backed HTTP session serialization path (Jackson session converter +
 * {@link AuthenticationMixinModule}) end to end: an {@link OidcSamlAuthentication}, exactly as
 * Spring Security stores it under {@link HttpSessionSecurityContextRepository#SPRING_SECURITY_CONTEXT_KEY},
 * must survive a real write-to-Mongo / read-back-from-Mongo round trip via the configured
 * {@code SessionRepository}.
 */
public class MongoSessionSerializationTest extends AbstractIntegrationTest {

    private static final String SAVED_REQUEST = "SPRING_SECURITY_SAVED_REQUEST";

    @Autowired
    @SuppressWarnings("rawtypes")
    private SessionRepository sessionRepository;

    @Test
    public void securityContextWithOidcSamlAuthenticationSurvivesMongoRoundTrip() {
        User user = new User("sub", "urn:collab:person:example.com:admin", "authenticatingAuthority",
                "clientId", new HashMap<>(), Collections.singletonList("acr"));
        Assertion assertion = buildAssertion("urn:collab:person:example.com:admin");
        OidcSamlAuthentication authentication = new OidcSamlAuthentication(assertion, user, "authenticationRequestId");

        SecurityContext securityContext = new SecurityContextImpl(authentication);

        Session session = sessionRepository.createSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, securityContext);
        sessionRepository.save(session);

        Session restoredSession = sessionRepository.findById(session.getId());
        assertNotNull("Session must be readable back from Mongo", restoredSession);

        SecurityContext restoredContext = restoredSession.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertNotNull("SecurityContext attribute must survive (de)serialization", restoredContext);

        Authentication restoredAuthentication = restoredContext.getAuthentication();
        assertTrue("Authentication must deserialize back as OidcSamlAuthentication",
                restoredAuthentication instanceof OidcSamlAuthentication);

        OidcSamlAuthentication restoredOidc = (OidcSamlAuthentication) restoredAuthentication;
        assertEquals(authentication.getName(), restoredOidc.getName());
        assertEquals(user.getSub(), restoredOidc.getUser().getSub());
        assertEquals(user.getUnspecifiedNameId(), restoredOidc.getUser().getUnspecifiedNameId());
        assertTrue(restoredOidc.isAuthenticated());
    }

    @Test
    public void userAttributesSurviveMongoRoundTrip() {
        Map<String, Object> attributes = new HashMap<>();
        attributes.put("email", "jdoe@example.com");
        attributes.put("email_verified", true);
        attributes.put("edumember_is_member_of", new ArrayList<>(List.of("urn:group:1", "urn:group:2")));
        User user = new User("sub", "urn:collab:person:example.com:admin", "authenticatingAuthority",
                "clientId", attributes, new ArrayList<>(List.of("acr1", "acr2")));
        OidcSamlAuthentication authentication = new OidcSamlAuthentication(
                buildAssertion("urn:collab:person:example.com:admin"), user, "authenticationRequestId");

        Session restoredSession = saveAndRestore(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(authentication));

        SecurityContext restoredContext = restoredSession.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        OidcSamlAuthentication restored = (OidcSamlAuthentication) restoredContext.getAuthentication();
        assertEquals(user, restored.getUser());
        assertEquals(user.getUpdatedAt(), restored.getUser().getUpdatedAt());
        assertEquals("authenticationRequestId", restored.getAuthenticationRequestID());
        assertEquals(authentication.getAuthorities(), restored.getAuthorities());
    }

    @Test
    public void savedRequestAndAttemptsSurviveMongoRoundTrip() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/oidc/authorize");
        request.setQueryString("client_id=mock-sp&scope=openid");
        request.setParameter("client_id", "mock-sp");
        request.setParameter("scope", "openid");
        request.addHeader("Accept", "text/html");
        request.addPreferredLocale(Locale.ENGLISH);
        request.setCookies(new Cookie("name", "value"));
        new HttpSessionRequestCache().saveRequest(request, new MockHttpServletResponse());
        DefaultSavedRequest savedRequest = (DefaultSavedRequest) request.getSession().getAttribute(SAVED_REQUEST);
        assertNotNull(savedRequest);

        Session session = sessionRepository.createSession();
        session.setAttribute(SAVED_REQUEST, savedRequest);
        session.setAttribute("attempts", 3);
        sessionRepository.save(session);
        Session restoredSession = sessionRepository.findById(session.getId());

        DefaultSavedRequest restored = restoredSession.getAttribute(SAVED_REQUEST);
        assertEquals(savedRequest.getRedirectUrl(), restored.getRedirectUrl());
        assertEquals(savedRequest.getRequestURI(), restored.getRequestURI());
        assertEquals(savedRequest.getParameterMap().keySet(), restored.getParameterMap().keySet());
        assertArrayEquals(new String[]{"mock-sp"}, restored.getParameterValues("client_id"));
        assertEquals(savedRequest.getHeaderValues("Accept"), restored.getHeaderValues("Accept"));
        assertEquals(savedRequest.getLocales(), restored.getLocales());
        assertEquals(Integer.valueOf(3), restoredSession.getAttribute("attempts"));
    }

    /**
     * Pins the documented behaviour of {@link AuthenticationMixinModule}'s hand-written
     * deserializer: a {@code Saml2RedirectAuthenticationRequest} stored in the session is
     * deliberately nulled out on read rather than faithfully round-tripped. The rest of the
     * session must remain readable.
     */
    @Test
    public void saml2RedirectAuthenticationRequestIsNulledNotThrownOnRestore() {
        RelyingPartyRegistration registration = RelyingPartyRegistration.withRegistrationId("oidcng")
                .entityId("https://sp")
                .assertionConsumerServiceLocation("https://acs")
                .assertingPartyMetadata(metadata -> metadata.entityId("https://idp").singleSignOnServiceLocation("https://sso"))
                .build();
        Saml2RedirectAuthenticationRequest authenticationRequest = Saml2RedirectAuthenticationRequest
                .withRelyingPartyRegistration(registration)
                .samlRequest("samlRequest")
                .build();
        Session session = sessionRepository.createSession();
        session.setAttribute("samlRequest", authenticationRequest);
        //The order in which attributes are stored is not defined, ensure there are attributes before and after
        List<String> names = IntStream.range(0, 20).mapToObj(i -> "attribute" + i).toList();
        names.forEach(name -> session.setAttribute(name, "value"));
        sessionRepository.save(session);

        Session restoredSession = sessionRepository.findById(session.getId());
        assertNotNull(restoredSession);
        assertNull(restoredSession.getAttribute("samlRequest"));
        names.forEach(name -> assertEquals("value", restoredSession.getAttribute(name)));
    }

    /**
     * The session in the file was written by the Jackson 2 based converter that was used up to version 8.7.3. Users
     * that are logged in must remain logged in after an upgrade.
     */
    @Test
    public void sessionWrittenByJackson2ConverterIsRestored() throws IOException {
        Document document = Document.parse(readFile("session/jackson2_session.json"));
        document.put("expireAt", Date.from(Instant.now().plus(30, ChronoUnit.MINUTES)));
        document.put("accessedMillis", System.currentTimeMillis());
        mongoTemplate.getCollection("sessions")
                .replaceOne(Filters.eq("_id", document.get("_id")), document, new ReplaceOptions().upsert(true));

        Session session = sessionRepository.findById(document.getString("_id"));
        assertNotNull(session);

        SecurityContext securityContext = session.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        OidcSamlAuthentication authentication = (OidcSamlAuthentication) securityContext.getAuthentication();
        assertEquals("authenticationRequestId", authentication.getAuthenticationRequestID());
        assertEquals("sub", authentication.getUser().getSub());
        assertEquals(true, authentication.getUser().getAttributes().get("email_verified"));
        assertEquals(List.of("urn:group:1", "urn:group:2"), authentication.getUser().getAttributes().get("edumember_is_member_of"));
        assertEquals(1, authentication.getAuthorities().size());

        DefaultSavedRequest savedRequest = session.getAttribute(SAVED_REQUEST);
        assertArrayEquals(new String[]{"mock-sp"}, savedRequest.getParameterValues("client_id"));
        assertEquals(Integer.valueOf(3), session.getAttribute("attempts"));
    }

    @Test
    public void saml2AuthenticationExceptionSurvivesMongoRoundTrip() {
        Saml2AuthenticationException exception = new Saml2AuthenticationException(
                new Saml2Error("invalid_response", "Invalid response"), new IllegalArgumentException("cause"));

        Session restoredSession = saveAndRestore(WebAttributes.AUTHENTICATION_EXCEPTION, exception);

        Saml2AuthenticationException restored = restoredSession.getAttribute(WebAttributes.AUTHENTICATION_EXCEPTION);
        assertEquals("invalid_response", restored.getSaml2Error().getErrorCode());
        assertEquals("Invalid response", restored.getSaml2Error().getDescription());
    }

    @Test
    public void typeThatIsNotApprovedIsNotRestored() {
        Session session = sessionRepository.createSession();
        session.setAttribute("plainAttribute", "value");
        sessionRepository.save(session);
        assertNotNull(sessionRepository.findById(session.getId()));

        mongoTemplate.getCollection("sessions").updateOne(Filters.eq("_id", session.getId()),
                Updates.set("attrs.notApproved", new Document("@class", "oidc.model.Scope")));

        assertNull("A session with a type that is not approved must not be restored",
                sessionRepository.findById(session.getId()));
    }

    private Session saveAndRestore(String attributeName, Object attributeValue) {
        Session session = sessionRepository.createSession();
        session.setAttribute(attributeName, attributeValue);
        sessionRepository.save(session);
        Session restoredSession = sessionRepository.findById(session.getId());
        assertNotNull("Session must be readable back from Mongo", restoredSession);
        return restoredSession;
    }

    private Assertion buildAssertion(String nameIdValue) {
        XMLObjectProviderRegistry registry = ConfigurationService.get(XMLObjectProviderRegistry.class);
        AssertionBuilder assertionBuilder = (AssertionBuilder) registry.getBuilderFactory()
                .getBuilder(Assertion.DEFAULT_ELEMENT_NAME);
        Assertion assertion = assertionBuilder.buildObject();
        SubjectBuilder subjectBuilder = (SubjectBuilder) registry.getBuilderFactory()
                .getBuilder(Subject.DEFAULT_ELEMENT_NAME);
        Subject subject = subjectBuilder.buildObject();

        NameIDBuilder nameIDBuilder = (NameIDBuilder) registry.getBuilderFactory().getBuilder(NameID.DEFAULT_ELEMENT_NAME);
        NameID nameID = nameIDBuilder.buildObject();
        nameID.setValue(nameIdValue);

        subject.setNameID(nameID);
        assertion.setSubject(subject);
        return assertion;
    }

}
