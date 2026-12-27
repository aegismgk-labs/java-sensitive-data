package com.aegismgk.sensitivedata;

import static com.aegismgk.sensitivedata.SensitiveNumber.Kind.BANK_ROUTING;
import static com.aegismgk.sensitivedata.SensitiveNumber.Kind.PAYMENT_CARD;
import static com.aegismgk.sensitivedata.SensitiveNumber.Kind.SOCIAL_SECURITY;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** All numbers are published test values or made up to satisfy a checksum. */
class SensitiveNumberTest {

    private static List<SensitiveNumber.Kind> kinds(String text) {
        return SensitiveNumber.scan(text).stream().map(SensitiveNumber.Finding::kind).toList();
    }

    /** {@code prefix} plus the check digit that makes it pass Luhn. */
    private static String luhnValid(String prefix) {
        return IntStream.rangeClosed(0, 9)
                .mapToObj(digit -> prefix + digit)
                .filter(SensitiveNumber::passesLuhn)
                .findFirst()
                .orElseThrow();
    }

    @Test
    void cardNumbersAreFlagged() {
        assertEquals(List.of(PAYMENT_CARD), kinds("4111111111111111"));
        assertEquals(List.of(PAYMENT_CARD), kinds("card 4111 1111 1111 1111 exp soon"));
        assertEquals(List.of(PAYMENT_CARD), kinds("5555-5555-5555-4444"));
        assertEquals(List.of(PAYMENT_CARD), kinds("Amex 378282246310005"));
    }

    @Test
    void cardLookalikesAreNotFlagged() {
        assertEquals(List.of(), kinds("4111111111111112"), "fails Luhn");
        assertEquals(List.of(), kinds(luhnValid("123456789012345")), "first digit 1");
        assertEquals(List.of(), kinds(luhnValid("923456789012345")), "first digit 9");
        assertEquals(List.of(), kinds("411111111111"), "too short");
        assertEquals(List.of(), kinds("0000000000000000"));
        assertEquals(List.of(), kinds("Paid $1,250.00 on 2026-10-02, call 800-555-1234"));
    }

    @Test
    void ssnNeedsDashesOrContext() {
        assertEquals(List.of(SOCIAL_SECURITY), kinds("123-45-6789"));
        assertEquals(List.of(), kinds("234567890"));
        assertEquals(List.of(SOCIAL_SECURITY), kinds("SSN 234567890"));
        assertEquals(List.of(SOCIAL_SECURITY), kinds("social security: 234567890"));
        assertEquals(List.of(SOCIAL_SECURITY), kinds("Social\u00a0Security 234567890"),
                "no-break space");
    }

    @Test
    void neverIssuedSsnsAreNotFlagged() {
        for (String value : List.of("000-12-3456", "666-12-3456", "900-12-3456", "999-12-3456",
                "123-00-4567", "123-45-0000")) {
            assertEquals(List.of(), kinds(value), value);
        }
    }

    @Test
    void routingNumberNeedsChecksumAndContext() {
        assertEquals(List.of(BANK_ROUTING), kinds("routing 021000021"));
        assertEquals(List.of(BANK_ROUTING), kinds("ABA 011000015"));
        assertEquals(List.of(), kinds("021000021"), "could be a confirmation number");
        assertEquals(List.of(), kinds("routing 021000022"), "fails the checksum");
    }

    @Test
    void neighboringNumbersAreBothFound() {
        assertEquals(List.of(PAYMENT_CARD, SOCIAL_SECURITY),
                kinds("4111 1111 1111 1111 123-45-6789"));
    }

    @Test
    void findingPositionsMarkTheNumber() {
        String text = "\uD83D\uDCB3 card 4111 1111 1111 1111.";
        SensitiveNumber.Finding finding = SensitiveNumber.scan(text).get(0);
        assertEquals("4111 1111 1111 1111", text.substring(finding.start(), finding.end()));
    }

    @Test
    void longDigitRunFinishesQuickly() {
        String text = "1 ".repeat(200_000);
        assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> assertEquals(List.of(), kinds(text)));
    }

    @Test
    void numbersNextToEmojiAndCombiningMarks() {
        assertEquals("\uD83D\uDCB3 \u0301 ok",
                SensitiveNumber.removingNewFindings("\uD83D\uDCB3 4111111111111111\u0301 ok", null));
    }

    @Test
    void keptValueIsNotFlaggedAgain() {
        String kept = "conf 4111 1111 1111 1111";
        assertEquals(List.of(), SensitiveNumber.newFindings(kept + " note", kept));
        assertEquals(List.of(SOCIAL_SECURITY),
                SensitiveNumber.newFindings(kept + " 123-45-6789", kept).stream()
                        .map(SensitiveNumber.Finding::kind)
                        .toList());
    }

    @Test
    void findingDoesNotCarryTheDigits() {
        SensitiveNumber.Finding finding = SensitiveNumber.scan("card 4111111111111111").get(0);
        assertFalse(finding.toString().contains("4111"));
    }

    @Test
    void removalStripsOnlyNewNumbers() {
        assertEquals("Card for gas",
                SensitiveNumber.removingNewFindings("Card 4111 1111 1111 1111 for gas", null));
        String kept = "conf 4111111111111111";
        assertEquals(kept, SensitiveNumber.removingNewFindings(kept + " 123-45-6789", kept));
    }

    @Test
    void removalTrimsNoBreakSpaces() {
        assertEquals("paid", SensitiveNumber.removingNewFindings(
                "\u00a04111111111111111\u00a0paid\u00a0", null));
    }

    @Test
    void deeplyNestedNumbersFailQuickly() {
        String text = "4111 1111 ".repeat(20_000) + "123-45-6789 " + "1111 1111 ".repeat(20_000);
        assertTimeoutPreemptively(Duration.ofSeconds(5),
                () -> assertThrows(IllegalArgumentException.class,
                        () -> SensitiveNumber.removingNewFindings(text, null)));
    }

    @Test
    void removalThatJoinsAnotherNumberRemovesThatToo() {
        // Taking out the middle number brings the two halves of a card number together.
        assertEquals("pin end", SensitiveNumber.removingNewFindings(
                "pin 4111 1111 123-45-6789 1111 1111 end", null));
    }
}
