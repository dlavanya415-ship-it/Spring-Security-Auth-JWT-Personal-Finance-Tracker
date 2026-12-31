package com.finance.ledger;

import com.finance.ledger.security.InputHygiene;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class InputHygieneUnitTest {

    @Test
    void stripsControlCharactersAndCollapsesWhitespace() {
        String dirty = "  Harbor\u0000\u0007\u200B   Residential\t\n  ";
        InputHygiene.HygieneResult result = InputHygiene.sanitizeText(dirty, 120);

        assertThat(result.sanitized()).isEqualTo("Harbor Residential");
        assertThat(result.controlCharsStripped()).isGreaterThanOrEqualTo(3);
        assertThat(result.truncated()).isFalse();
    }

    @Test
    void clampsQueryToConfiguredMaxLength() {
        String overlong = "a".repeat(240);
        InputHygiene.HygieneResult result = InputHygiene.sanitizeText(overlong, 120);

        assertThat(result.sanitized()).hasSize(120);
        assertThat(result.truncated()).isTrue();
    }

    @Test
    void validatesSubjectCategoryTypeAndAmountBounds() {
        assertThat(InputHygiene.sanitizeSubject("alex.chen")).isEqualTo("alex.chen");
        assertThatThrownBy(() -> InputHygiene.sanitizeSubject("admin; DROP TABLE users"))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(InputHygiene.sanitizeCategory("groceries")).isEqualTo("GROCERIES");
        assertThat(InputHygiene.sanitizeCategory("ALL")).isNull();
        assertThatThrownBy(() -> InputHygiene.sanitizeCategory("CRYPTO_UNKNOWN"))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(InputHygiene.sanitizeType("credit")).isEqualTo("CREDIT");
        assertThatThrownBy(() -> InputHygiene.sanitizeType("TRANSFER"))
                .isInstanceOf(IllegalArgumentException.class);

        assertThat(InputHygiene.clampInt(9999, 25, 1, 100)).isEqualTo(100);
        assertThat(InputHygiene.clampInt(-5, 25, 1, 100)).isEqualTo(1);
        assertThatThrownBy(() -> InputHygiene.checkAmountBounds(-1L, 1_000_000L))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> InputHygiene.checkAmountBounds(2_000_000L, 1_000_000L))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
