package eu.gillstrom.gatekeeper.security;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * A role pattern that is not a regular expression stops the start (1.9.0).
 * Until 1.8.0 it was compiled when the first request reached it, so the
 * mistake showed as a failed request in production.
 */
class RolePatternsAtStartTest {

    private static RoleMappingProperties.Mapping mapping(String pattern, String role) {
        RoleMappingProperties.Mapping mapping = new RoleMappingProperties.Mapping();
        mapping.setCnPattern(pattern);
        mapping.setRoles(List.of(role));
        return mapping;
    }

    @Test
    void aPatternThatIsNotARegularExpressionStopsTheStartAndIsNamed() {
        RoleMappingProperties properties = new RoleMappingProperties();
        properties.setMappings(List.of(mapping("^FI-1$", "SUPERVISOR"), mapping("^FE-(1$", "FE")));

        assertThatThrownBy(properties::compilePatterns)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("gatekeeper.security.roles.mappings[1].cn-pattern is not a regular expression: "
                        + "Unclosed group. Refusing to start: the mapping decides who gets a role.")
                .hasCauseInstanceOf(java.util.regex.PatternSyntaxException.class);
    }

    @Test
    void theFirstMappingIsNumberZero() {
        RoleMappingProperties properties = new RoleMappingProperties();
        properties.setMappings(List.of(mapping("[", "SUPERVISOR")));

        assertThatThrownBy(properties::compilePatterns)
                .hasMessageStartingWith("gatekeeper.security.roles.mappings[0].cn-pattern is not");
    }

    @Test
    void validPatternsStartAndDecideTheRole() {
        RoleMappingProperties properties = new RoleMappingProperties();
        properties.setMappings(List.of(mapping("^FI-1$", "SUPERVISOR"), mapping("^FE-1$", "FE")));

        assertThatCode(properties::compilePatterns).doesNotThrowAnyException();

        assertThat(properties.resolve("FI-1")).containsExactly("SUPERVISOR");
        assertThat(properties.resolve("FE-1")).containsExactly("FE");
        assertThat(properties.resolve("FE-10")).isEmpty();
    }

    @Test
    void aMappingWithoutAPatternMatchesNothingAndDoesNotStopTheStart() {
        RoleMappingProperties properties = new RoleMappingProperties();
        properties.setMappings(List.of(mapping(null, "SUPERVISOR"), mapping(" ", "FE")));

        assertThatCode(properties::compilePatterns).doesNotThrowAnyException();
        assertThat(properties.resolve("anyone")).isEmpty();
    }

    @Test
    void aMappingStillMatchesWhenItWasNotCompiledAtStart() {
        RoleMappingProperties.Mapping mapping = mapping("^RAIL-1$", "SETTLEMENT_RAIL");

        assertThat(mapping.matches("RAIL-1")).isTrue();
        assertThat(mapping.matches("RAIL-2")).isFalse();
    }

    @Test
    void theApplicationDoesNotStartOnSuchAPattern() {
        new org.springframework.boot.test.context.runner.ApplicationContextRunner()
                .withUserConfiguration(Bound.class)
                .withPropertyValues("gatekeeper.security.roles.mappings[0].cn-pattern=^FE-(1$",
                        "gatekeeper.security.roles.mappings[0].roles[0]=FE")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause().isInstanceOf(
                            java.util.regex.PatternSyntaxException.class);
                    assertThat(context.getStartupFailure()).hasStackTraceContaining(
                            "gatekeeper.security.roles.mappings[0].cn-pattern is not a regular expression");
                });
        new org.springframework.boot.test.context.runner.ApplicationContextRunner()
                .withUserConfiguration(Bound.class)
                .withPropertyValues("gatekeeper.security.roles.mappings[0].cn-pattern=^FE-1$",
                        "gatekeeper.security.roles.mappings[0].roles[0]=FE")
                .run(context -> assertThat(context.getBean(RoleMappingProperties.class).resolve("FE-1"))
                        .containsExactly("FE"));
    }

    @org.springframework.boot.context.properties.EnableConfigurationProperties(RoleMappingProperties.class)
    static class Bound {
    }

    @Test
    void noMappingsAtAllStart() {
        assertThatCode(new RoleMappingProperties()::compilePatterns).doesNotThrowAnyException();
    }
}
