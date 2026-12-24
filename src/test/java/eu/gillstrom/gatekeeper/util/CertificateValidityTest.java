package eu.gillstrom.gatekeeper.util;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/** {@link CertificateValidity}: both ends of the period are inside it, and "soon" is thirty days. */
class CertificateValidityTest {

    private static final Instant FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant UNTIL = Instant.parse("2027-01-01T00:00:00Z");

    private static CertificateValidity at(Instant now) {
        return CertificateValidity.of(FROM, UNTIL, now);
    }

    @Test
    void theFirstAndTheLastMomentAreInsideThePeriod() {
        assertThat(at(FROM.minusMillis(1))).isEqualTo(CertificateValidity.NOT_YET_VALID);
        assertThat(at(FROM)).isEqualTo(CertificateValidity.VALID);
        assertThat(at(UNTIL)).isEqualTo(CertificateValidity.EXPIRES_SOON);
        assertThat(at(UNTIL.plusMillis(1))).isEqualTo(CertificateValidity.EXPIRED);
    }

    @Test
    void soonIsThirtyDaysOrLess() {
        Instant thirtyDaysBefore = UNTIL.minus(Duration.ofDays(30));

        assertThat(CertificateValidity.SOON).isEqualTo(Duration.ofDays(30));
        assertThat(at(thirtyDaysBefore.minusMillis(1))).isEqualTo(CertificateValidity.VALID);
        assertThat(at(thirtyDaysBefore)).isEqualTo(CertificateValidity.EXPIRES_SOON);
        assertThat(at(thirtyDaysBefore.plusMillis(1))).isEqualTo(CertificateValidity.EXPIRES_SOON);
    }

    @Test
    void aCertificateShorterThanThirtyDaysIsExpiringFromItsFirstMoment() {
        Instant from = Instant.parse("2026-12-24T00:00:00Z");

        assertThat(CertificateValidity.of(from, from.plus(Duration.ofDays(1)), from))
                .isEqualTo(CertificateValidity.EXPIRES_SOON);
    }
}
